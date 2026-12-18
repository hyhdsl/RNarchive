# RNarchive

[![CI](https://github.com/hyhdsl/RNarchive/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hyhdsl/RNarchive/actions/workflows/ci.yml)

📦 **A small, security-minded archive tool core with a command-line interface.**

RNarchive is an in-progress Rust project for creating, extracting, and inspecting archive files. It targets 32-bit and 64-bit x86 systems on Windows and Linux, uses NASM for selected x86 hot paths, and keeps format handling separate from platform I/O and optimization kernels. The project is licensed under the GNU GPL, version 3 or later.

> **Status: early foundation.** There is no usable archive functionality yet. The binary currently provides only the CLI grammar (`--help`, `--version`, and argument validation); archive subcommands return an `unsupported-feature` error. Do not use this repository to process important archives.

## Planned v0.1.0 scope

The following capabilities are planned, not implemented:

- create, extract, list, inspect, and test ZIP, 7z, tar, tar.gz, tar.bz2, and tar.xz archives within a documented compatibility profile;
- read and extract RAR4/RAR5 single-volume, unencrypted archives through a separately installed official UnRAR process (never bundled or linked);
- safe-by-default extraction and creation: no silent overwrite, rejected path escapes and links, bounded memory, and per-file atomic commits;
- a reusable synchronous core library with a thin CLI, and a clear extension path for additional compression algorithms.

Encryption, split/multi-volume archives, in-place archive modification, and RAR creation are outside the v0.1.0 scope.

## Repository layout

- `crates/rnarchive` — reusable core library and planned archive/codec orchestration;
- `crates/rnarchive-io` — planned platform boundary for safe destination writes;
- `crates/rnarchive-kernels` — Rust reference kernels and future x86 NASM backends;
- `crates/rnarchive-cli` — thin CLI producing the `rnarchive` binary;
- `help_docs/` — public documentation index and guides;
- `docker/` — reproducible Linux development environment.

## Build from source

Prerequisites: Rust 1.100.1 (installed with rustup and pinned by `rust-toolchain.toml`). NASM 3.02 is required when x86 assembly kernels are added; it is not yet linked into the bootstrap build.

```sh
cargo test --workspace --locked
cargo run -p rnarchive-cli --locked -- --version
```

The version command currently prints `rnarchive 0.1.0`. The dependency policy is in `deny.toml`. A Debian 12.10 development image is defined in `docker/debian-12.10.Dockerfile`.

## Documentation

- [Documentation index](help_docs/README.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [License](LICENSE)

## Contributors

- Maintainer: [@hyhdsl](https://github.com/hyhdsl)
- Contributions from the community are welcome once the public contribution workflow is established. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Upstream projects and acknowledgments

RNarchive is built with and learns from the following open-source projects. They are not affiliated with RNarchive and do not endorse it:

- [Rust](https://www.rust-lang.org/) — implementation language and toolchain;
- [NASM](https://www.nasm.us/) — x86/x86-64 assembler for planned optimized kernels;
- the Rust compression ecosystem planned for v0.1.0, including `zip`, `tar`, `flate2`/`zlib-rs`, `bzip2`/`libbz2-rs-sys`, `lzma-rust2`, `sevenz-rust2`, and `clap`;
- the developers of the ZIP, 7z, tar, gzip, bzip2, xz, and RAR ecosystems whose formats and reference tools make interoperability testing possible.

Official UnRAR, when chosen by a user, is a separate program installed and licensed independently. It is not part of this repository or its releases.

## License

RNarchive is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
