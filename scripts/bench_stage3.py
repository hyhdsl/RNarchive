#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

"""Local Stage 3 compression benchmark helper.

Generates a deterministic mixed payload, runs `rnarchive create` and `test`
for selected formats/thread counts, and prints wall-clock throughput. This is
a manual tuning tool, not a CI gate; use the same host and binary for
before/after comparisons.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import tempfile
import time


def make_payload(total_bytes: int) -> dict[str, bytes]:
    """Returns deterministic compressible, mixed and incompressible files."""
    text_line = b"rnarchive stage3 benchmark payload line with repeating words\n"
    text_size = total_bytes // 2
    mixed_size = total_bytes // 4
    random_size = total_bytes - text_size - mixed_size
    text = (text_line * (text_size // len(text_line) + 1))[:text_size]
    mixed = bytearray()
    seed = b"rnarchive-stage3"
    while len(mixed) < mixed_size:
        seed = hashlib.blake2b(seed).digest()
        mixed.extend(seed)
        mixed.extend(text_line[: len(seed)])
    mixed = bytes(mixed[:mixed_size])
    random = bytearray()
    seed = b"rnarchive-stage3-random"
    while len(random) < random_size:
        seed = hashlib.blake2b(seed).digest()
        random.extend(seed)
    return {
        "text.txt": text,
        "mixed.bin": mixed,
        "random.bin": bytes(random[:random_size]),
    }


def run_command(
    command: list[str], cwd: pathlib.Path
) -> tuple[float, subprocess.CompletedProcess[str]]:
    started = time.perf_counter()
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    elapsed = time.perf_counter() - started
    return elapsed, result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", default="target/release/rnarchive")
    parser.add_argument("--size-mib", type=int, default=32)
    parser.add_argument("--formats", default="7z,tar.xz,zip")
    parser.add_argument("--threads", default="1,2")
    parser.add_argument("--level", type=int, default=6)
    parser.add_argument("--solid", action="store_true")
    parser.add_argument("--7z-dict-size", dest="sevenz_dict_size", default=None)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--baseline", default=None)
    parser.add_argument("--write-baseline", default=None)
    parser.add_argument("--min-throughput-ratio", type=float, default=0.5)
    parser.add_argument("--max-size-growth", type=float, default=1.05)
    args = parser.parse_args()

    binary = pathlib.Path(args.bin).resolve()
    if not binary.is_file():
        raise SystemExit(f"binary not found: {binary}")
    formats = [item.strip() for item in args.formats.split(",") if item.strip()]
    thread_counts = [
        int(item.strip()) for item in args.threads.split(",") if item.strip()
    ]
    if args.size_mib <= 0 or args.rounds <= 0:
        raise SystemExit("--size-mib and --rounds must be positive")
    if args.min_throughput_ratio <= 0:
        raise SystemExit("--min-throughput-ratio must be positive")
    if args.max_size_growth < 1:
        raise SystemExit("--max-size-growth must be at least 1")
    payload = make_payload(args.size_mib * 1024 * 1024)
    total_bytes = sum(len(content) for content in payload.values())

    rows = []
    with tempfile.TemporaryDirectory(prefix="rnarchive-bench-") as temporary:
        root = pathlib.Path(temporary)
        work = root / "work"
        data = work / "data"
        data.mkdir(parents=True)
        for name, content in payload.items():
            (data / name).write_bytes(content)

        for fmt in formats:
            for threads in thread_counts:
                if fmt == "zip" and threads != 1:
                    continue
                for round_index in range(args.rounds):
                    output_name = f"out-{fmt.replace('.', '-')}-t{threads}-r{round_index}"
                    output = f"../{output_name}"
                    create = [str(binary), "create", "-t", fmt, "-o", output]
                    if args.level != 6:
                        create.extend(["-l", str(args.level)])
                    if fmt in {"7z", "tar.xz"} and threads != 1:
                        create.extend(["--threads", str(threads)])
                    if fmt == "7z" and args.sevenz_dict_size:
                        create.extend(
                            ["--7z-dict-size", args.sevenz_dict_size]
                        )
                    if fmt == "7z" and args.solid:
                        create.append("--solid")
                    create.append("data")
                    create_seconds, create_result = run_command(create, work)
                    if create_result.returncode != 0:
                        rows.append(
                            {
                                "format": fmt,
                                "threads": threads,
                                "level": args.level,
                                "round": round_index,
                                "error": (
                                    create_result.stderr + create_result.stdout
                                ).strip(),
                            }
                        )
                        continue
                    archive = root / output_name
                    test_seconds, test_result = run_command(
                        [str(binary), "test", str(archive)], work
                    )
                    if test_result.returncode != 0:
                        rows.append(
                            {
                                "format": fmt,
                                "threads": threads,
                                "level": args.level,
                                "round": round_index,
                                "error": (
                                    test_result.stderr + test_result.stdout
                                ).strip(),
                            }
                        )
                        continue
                    size = archive.stat().st_size
                    rows.append(
                        {
                            "format": fmt,
                            "threads": threads,
                            "level": args.level,
                            "round": round_index,
                            "seconds": create_seconds,
                            "test_seconds": test_seconds,
                            "bytes": size,
                            "mib_per_second": (
                                total_bytes / (1024 * 1024) / create_seconds
                            ),
                        }
                    )

    baseline_rows = None
    if args.baseline:
        baseline = json.loads(pathlib.Path(args.baseline).read_text())
        expected = {
            "size_mib": args.size_mib,
            "level": args.level,
            "formats": formats,
            "threads": thread_counts,
            "7z_dict_size": args.sevenz_dict_size,
        }
        for key, value in expected.items():
            if baseline.get(key) != value:
                raise SystemExit(
                    f"baseline {key} mismatch: {baseline.get(key)!r} != {value!r}"
                )
        baseline_rows = baseline.get("rows", [])
        current_keys = {
            (row["format"], row["threads"], row["round"])
            for row in rows
            if "error" not in row
        }
        expected_keys = {
            (row["format"], row["threads"], row["round"])
            for row in baseline_rows
        }
        if current_keys != expected_keys:
            raise SystemExit(
                f"baseline row keys mismatch: {sorted(current_keys)} != "
                f"{sorted(expected_keys)}"
            )
        failed = False
        current_by_key = {
            (row["format"], row["threads"], row["round"]): row for row in rows
        }
        for baseline_row in baseline_rows:
            key = (
                baseline_row["format"],
                baseline_row["threads"],
                baseline_row["round"],
            )
            current = current_by_key[key]
            size_ratio = current["bytes"] / baseline_row["bytes"]
            speed_ratio = (
                current["mib_per_second"] / baseline_row["mib_per_second"]
            )
            ok = (
                size_ratio <= args.max_size_growth
                and speed_ratio >= args.min_throughput_ratio
            )
            failed |= not ok
            print(
                f"{'PASS' if ok else 'FAIL'} {key[0]} threads={key[1]} "
                f"round={key[2]} size_ratio={size_ratio:.3f} "
                f"speed_ratio={speed_ratio:.3f}"
            )
        if failed:
            raise SystemExit("performance regression gate failed")

    if args.write_baseline:
        data = {
            "version": 1,
            "size_mib": args.size_mib,
            "level": args.level,
            "formats": formats,
            "threads": thread_counts,
            "7z_dict_size": args.sevenz_dict_size,
            "rows": [
                {
                    "format": row["format"],
                    "threads": row["threads"],
                    "round": row["round"],
                    "level": row["level"],
                    "bytes": row["bytes"],
                    "mib_per_second": row["mib_per_second"],
                }
                for row in rows
                if "error" not in row
            ],
        }
        pathlib.Path(args.write_baseline).write_text(
            json.dumps(data, indent=2) + "\n"
        )
        if not args.json:
            print(f"baseline written: {args.write_baseline}")

    if args.json:
        print(json.dumps(rows, indent=2))
        return
    print("format   threads level create_s test_s size_bytes MiB/s")
    for row in rows:
        if "error" in row:
            print(
                f"{row['format']:<8} {row['threads']:>7} {row['level']:>5} "
                f"ERROR: {row['error']}"
            )
            continue
        print(
            f"{row['format']:<8} {row['threads']:>7} {row['level']:>5} "
            f"{row['seconds']:>8.3f} {row['test_seconds']:>6.3f} "
            f"{row['bytes']:>10} {row['mib_per_second']:>7.2f}"
        )


if __name__ == "__main__":
    main()
