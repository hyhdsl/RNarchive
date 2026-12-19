# RNarchive

[![CI](https://github.com/hyhdsl/RNarchive/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hyhdsl/RNarchive/actions/workflows/ci.yml)

📦 **A small, security-minded archive tool core with a command-line interface.**

RNarchive is an in-progress Rust project for creating, extracting, and inspecting archive files. It targets 64-bit x86 systems on Windows and Linux, uses NASM for selected x86-64 hot paths, and keeps format handling separate from platform I/O and optimization kernels. The project is licensed under the GNU GPL, version 3 or later.

> **Status: early preview; v0.1.0 release delayed.** ZIP (Store/Deflate), 7z and tar/tar.gz/tar.bz2/tar.xz support are available through the CLI on Windows and Linux x86-64. Expanded-scope work is in progress: NASM CRC-32, 7z solid/BCJ/Delta/BZip2/Deflate/PPMd/AES-256 creation, ZIP WinZip AES AE-2 and 7z/ZIP split volumes are available now, while further 7z work and final hardening remain and CRC64/XZ is deferred (see [roadmap](help_docs/roadmap.md)). RAR is deferred to a future candidate. This is pre-release software; do not rely on it as a backup tool yet.

## Current and planned v0.1.0 scope

**Available now (early ZIP, 7z and tar-family slices):**

- create, extract, list, inspect, and test ZIP archives using Store and Deflate, with ZIP64, UTF-8/CP437 names (and an explicit legacy-name encoding option for unmarked ZIPs), CRC-32 verification, safe file commits, and WinZip AES AE-2 encryption (`--addpassword`/`--password-file`; AE-1/AE-2 and AES-128/192/256 read). See [ZIP usage](help_docs/zip.md) for the exact limits.
- create, extract, list, inspect, and test raw tar and tar.gz archives using ustar, a bounded PAX subset, and GNU long names; gzip defaults to level 6 with fixed headers. See [tar and gzip usage](help_docs/tar-gzip.md) for the exact limits.
- create, extract, list, inspect, and test tar.bz2 and tar.xz archives. bzip2 defaults to block level 9 and supports concatenated streams; XZ defaults to LZMA2 preset 6 with CRC64. See [tar.bz2 usage](help_docs/tar-bz2.md) and [tar.xz usage](help_docs/tar-xz.md) for levels, checks, filters and memory limits.
- create, extract, list, inspect, and test 7z archives with a documented codec/filter whitelist: COPY/LZMA/LZMA2/BZip2/Deflate/PPMd, BCJ/Delta filters and BCJ2 decoding; LZMA2 creation defaults to level 6 with a 16 MiB dictionary, `--7z-codec` selects other codecs, `--solid` plus repeatable BCJ/Delta `--7z-filter` chains are optional, and AES-256 encryption uses `--addpassword` or `--password-file` with optional `--encrypt-headers`. `--volume-size` creates `.7z.001`/`.zip.001` raw volume sets, and read commands accept the `.001` first volume with contiguous discovery. See [7z usage](help_docs/sevenz.md) for the exact whitelist, password, memory and security rules. Tar-family creation preserves standard hard links; ZIP/7z creation still rejects hard-linked inputs.

**Release and remaining v0.1.0 work:**

- release packages include Windows static/dynamic CRT MSIs and portable SFX EXEs, Linux glibc/musl tar archives, DEB/RPM packages and an AppImage, with SHA-256 and GitHub build provenance; no stable v0.1.0 Release has been published yet;
- v0.1.0 is intentionally delayed while the remaining expanded scope is implemented: further 7z support, NASM kernels and final release hardening; CRC64/XZ is deferred; see [roadmap](help_docs/roadmap.md) for current status;
- the reusable core library and thin CLI are already in use, but the public Rust API is not yet stable.

7z AES-256, ZIP WinZip AES encryption and 7z/ZIP split volumes are available now. In-place archive modification and RAR creation remain outside v0.1.0.

RAR is deferred out of the v0.1.0 scope and listed only as a future candidate. No RAR backend is included; RAR input currently returns `unsupported-feature` and does not enter the v0.1.0 release gate.

## Repository layout

- `crates/rnarchive` — reusable core library with ZIP, 7z and tar-family handling and archive orchestration;
- `crates/rnarchive-io` — confined platform boundary for path validation and safe destination writes;
- `crates/rnarchive-kernels` — Rust reference kernels and future x86 NASM backends;
- `crates/rnarchive-cli` — thin CLI producing the `rnarchive` binary;
- `help_docs/` — public documentation index and guides;
- `docker/` — reproducible Linux development environment.

## Build from source

Prerequisites: Rust 1.100.1 (installed with rustup and pinned by `rust-toolchain.toml`) and NASM 3.02. The x86-64 kernels are assembled from `crates/rnarchive-kernels/src/crc32.asm`; the Debian development image includes the pinned NASM build.

```sh
cargo test --workspace --locked
cargo run -p rnarchive-cli --locked -- --version
```

Example ZIP session (the destination directory must already exist):

```sh
cd path/to/work
rnarchive create -o ../bundle.zip ./directory
rnarchive list ../bundle.zip
rnarchive test ../bundle.zip
mkdir ../extracted
rnarchive extract -C ../extracted ../bundle.zip
```

Example tar/tar.gz session:

```sh
cd path/to/work
rnarchive create -o ../bundle.tar.gz ./directory
rnarchive list ../bundle.tar.gz
rnarchive test ../bundle.tar.gz
mkdir ../extracted-tar
rnarchive extract -C ../extracted-tar ../bundle.tar.gz
```

The version command prints `rnarchive 0.1.0`. The dependency policy is in `deny.toml`. A Debian 12.10 development image is defined in `docker/debian-12.10.Dockerfile`.

The same commands work with `../bundle.tar.bz2` and `../bundle.tar.xz`; see the
format guides for their level and stream rules.

Example 7z session:

```sh
cd path/to/work
rnarchive create -o ../bundle.7z ./directory
rnarchive list ../bundle.7z
rnarchive test ../bundle.7z
mkdir ../extracted-7z
rnarchive extract -C ../extracted-7z ../bundle.7z
```

## Documentation

- [Documentation index](help_docs/README.md)
- [Roadmap and current scope status](help_docs/roadmap.md)
- [Format and metadata compatibility](help_docs/compatibility.md)
- [Installing RNarchive](help_docs/installation.md)
- [Third-party licenses](THIRD_PARTY_LICENSES.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [License](LICENSE)

## Contributors

- Maintainer: [@hyhdsl](https://github.com/hyhdsl)
- Contributions from the community are welcome once the public contribution workflow is established. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Upstream projects and acknowledgments

RNarchive is built with and learns from the following open-source projects. They are not affiliated with RNarchive and do not endorse it:

- [Rust](https://www.rust-lang.org/) — implementation language and toolchain;
- [NASM](https://www.nasm.us/) — x86/x86-64 assembler for optimized kernels;
- current Rust dependencies: `cap-std`, `cap-fs-ext`, `flate2` (with `zlib-rs`), `bzip2` (with `libbz2-rs-sys`), `lzma-rust2` (with `sha2`), `encoding_rs`, `sevenz-rust2` (with `crc32fast`), `ctrlc` (CLI signal handling), `winx` (Windows file metadata), and `clap`; future codec candidates are recorded in the project design notes;
- the developers of the ZIP, 7z, tar, gzip, bzip2, xz, and RAR ecosystems whose formats and reference tools make interoperability testing possible.

RAR support is deferred out of v0.1.0. If RAR is reconsidered in a future version, any official UnRAR would remain a separate program installed and licensed independently; it is not part of this repository or its releases.

## License

RNarchive is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
