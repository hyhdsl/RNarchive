# Repository Automation Workflows

RNarchive uses GitHub Actions for repository automation. These workflows check
the source tree, build and test the supported targets, exercise robustness
tools, and prepare release artifacts. They are development and release
infrastructure; they do not add archive-format support to the product.

The format guides and the [compatibility matrix](compatibility.md) remain the
source of truth for what `rnarchive` can create, read, list, test, or extract.

## Workflow overview

| Workflow | File | Trigger | Purpose | Per-PR gate? |
| --- | --- | --- | --- | --- |
| CI | `.github/workflows/ci.yml` | Push, pull request | Formatting, linting, tests, dependency policy, Windows/Linux builds | Yes |
| Secret Scan | `.github/workflows/gitleaks.yml` | Pull request, push to `main`, schedule, manual | Full-history secret scan with Gitleaks | Yes (`secret-scan`) |
| Fuzz | `.github/workflows/fuzz.yml` | Manual (`workflow_dispatch`) | Bounded coverage-guided XZ fuzz smoke | No |
| Performance | `.github/workflows/perf.yml` | Manual (`workflow_dispatch`) | Stage 3 benchmark baseline comparison | No |
| Release Build | `.github/workflows/release.yml` | `v*` tag push or manual | Build, package, checksum, and attest release artifacts | No |

## CI

`.github/workflows/ci.yml` runs on every push and pull request. Its jobs are:

- **quality** — installs the pinned Rust toolchain and NASM, then runs
  `cargo fmt --all -- --check`, Clippy with all targets/features and
  `-D warnings`, and `cargo test --workspace --locked`.
- **policy** — runs `cargo-deny check` to enforce advisory, license, ban, and
  source policy.
- **windows** — builds and tests the `x86_64-pc-windows-msvc` target and
  smoke-tests the resulting `rnarchive --version` output.
- **linux** — builds and tests the GNU and musl x86-64 targets and smoke-tests
  the resulting `rnarchive --version` output.

These jobs, together with the `secret-scan` check, are the normal review gates
for a pull request. The detailed local equivalents are in the root
[README](../README.md) and [CONTRIBUTING](../CONTRIBUTING.md).

## Secret Scan

`.github/workflows/gitleaks.yml` runs Gitleaks over the complete git history.
It runs on pull requests, pushes to `main`, a daily schedule, and manual
dispatch. Reports are redacted; findings are not copied into pull-request
comments. A finding must be investigated and removed from the relevant
history/configuration rather than suppressed silently.

## Fuzz

`.github/workflows/fuzz.yml` is a manual, bounded smoke run:

- installs the pinned NASM, nightly Rust, and a pinned `cargo-fuzz`;
- builds the `xz` fuzz target;
- runs it for 30 seconds on an Ubuntu runner.

It is intentionally not a per-pull-request gate. Fuzzing is mutation-driven
and has no deterministic pass/fail threshold in the short run; the normal
read-only regression tests and the deterministic XZ mutation matrix remain in
`cargo test`.

The local fuzz instructions and current platform notes are in
[`fuzz/README.md`](../fuzz/README.md). A Windows MSVC host needs the LLVM/Clang
ASAN runtime and may still hit cargo-fuzz's `/include:main` interaction with
the `sevenz-rust2` cdylib dependency; the Linux workflow remains the supported
repeatable path until that upstream tooling interaction is resolved.

## Performance

`.github/workflows/perf.yml` compares a fixed Stage 3 workload against the
checked-in [`scripts/perf_baseline.json`](../scripts/perf_baseline.json):

- 8 MiB deterministic mixed payload;
- level 6, formats `7z`, `tar.xz`, and `zip`;
- one and two worker threads;
- a 4 MiB 7z LZMA2 dictionary.

Normal dispatch fails when throughput falls below 50% of the baseline or output
size grows by more than 5%. A `bootstrap=true` dispatch writes a new baseline
instead; it must be reviewed and committed deliberately. This is a manual
performance regression gate rather than a per-PR timing check, because shared
runner speed varies.

The underlying local command is
[`scripts/bench_stage3.py`](../scripts/bench_stage3.py); the checked-in
baseline is [`scripts/perf_baseline.json`](../scripts/perf_baseline.json).

## Release Build

`.github/workflows/release.yml` builds Linux archives (glibc/musl, DEB/RPM,
AppImage) and Windows MSI/portable artifacts, generates `SHA256SUMS`, and
attests the artifact provenance. It runs on `v*` tag pushes or manual dispatch.
The workflow uploads workflow artifacts; publishing a GitHub Release is a
separate release step and is not implied by this workflow.

The project currently has no stable release or tag. See
[the installation guide](installation.md) and the root
[README](../README.md) for the current status.

## Running workflows locally

The normal source checks are local commands:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

Manual workflows can be started from the GitHub Actions tab or with the
GitHub CLI:

```sh
gh workflow run fuzz.yml --ref main
gh workflow run perf.yml --ref main -f bootstrap=false
```

Use `bootstrap=true` only when intentionally establishing a new performance
baseline.
