# RNarchive

[![CI](https://github.com/hyhdsl/RNarchive/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/hyhdsl/RNarchive/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

📦 **A security-minded archive core and command-line tool, written in Rust with NASM x86-64 kernels.**

RNarchive creates, extracts, lists, inspects, and tests archive files. It is
built as a reusable library with a thin CLI: format adapters, confined platform
I/O, and optimization kernels are kept separate so new formats and performance
work do not leak into the command-line surface. RNarchive targets 64-bit x86
Windows and Linux.

> 🚧 **Pre-release status.** RNarchive is under active development and has no
> stable release yet. It is not intended as a backup tool while the remaining
> format, safety, and packaging work is in progress. See the
> [roadmap](help_docs/roadmap.md) and [compatibility matrix](help_docs/compatibility.md)
> for the current implementation status and exact limits.

> [!WARNING]
> **AI-assisted development.** RNarchive is developed with AI coding assistance.
> The maintainer remains responsible for review, licensing, and security. Read
> the [AI Disclosure](AI_DISCLOSURE.md) for scope and limitations.

## ✨ What it provides

- 🗜️ **Archive formats** — ZIP, 7z, tar-family archives (`tar`, `tar.gz`,
  `tar.bz2`, `tar.xz`), and standalone single-file gzip (`.gz`), bzip2
  (`.bz2`), XZ (`.xz`), and LZ4 Frame (`.lz4`), with the exact codec, metadata, and interoperability
  profile documented per format rather than implied by this overview.
  Standalone Brotli (`.br`) uses suffix-only detection as documented.
  Standalone Zstandard (`.zst`) supports standard frames with content checksum.
- 🛠️ **Operations** — `create`, ZIP `modify` (first slice: add/replace/delete),
  `extract`, `list`, `info`, and `test` through a consistent command-line
  interface and a reusable core library.
- 🛡️ **Safety-first extraction** — validated archive paths, confined destination
  handling, explicit conflict policies, bounded resource use, and atomically
  committed files where the format allows. Unsupported entries fail with a
  stable error code instead of falling back to unsafe behavior.
- 🔗 **Link and metadata policies** — standard hard links and symbolic links are
  handled where the format profile supports them; targets and conflicts are
  validated before anything is written.
- 🧰 **Automation** — selection filters, progress reporting, and JSON result /
  progress output for scripted workflows. See the [CLI guides](help_docs/README.md)
  for the supported options in each release.
- 🧩 **Extensible core** — format adapters, platform I/O, and x86-64 kernels are
  independent layers. The public Rust API is still evolving.

## 🗂️ Repository layout

| Path | Purpose |
| --- | --- |
| `crates/rnarchive` | Reusable archive core: format adapters, selection, conflict handling, progress, and orchestration |
| `crates/rnarchive-io` | Confined path validation, temporary files, atomic publication, and platform I/O boundary |
| `crates/rnarchive-kernels` | Rust reference kernels and x86-64 NASM backends |
| `crates/rnarchive-cli` | Thin `rnarchive` command-line binary |
| `help_docs/` | Public user documentation, format guides, and compatibility notes |
| `packaging/` | Windows and Linux MSI, SFX, DEB, RPM, and AppImage packaging |
| `docker/` | Reproducible Linux build environment |
| `fuzz/` | Fuzz targets for parser and archive-entry robustness |
| `scripts/` | Release and documentation generation helpers |

Private planning records are not part of this repository.

## 🚀 Build and quick start

Prerequisites:

- Rust, using the toolchain pinned in `rust-toolchain.toml` (install with
  [rustup](https://rustup.rs/));
- NASM for the x86-64 kernels (the reproducibility notes in
  `docker/debian-12.10.Dockerfile` show a pinned Linux setup);
- a shell compatible with the examples below.

```sh
cargo test --workspace --locked
cargo run -p rnarchive-cli --locked -- --version
cargo run -p rnarchive-cli --locked -- --help
```

Example session:

```sh
rnarchive create -o ../bundle.zip ./directory
rnarchive list ../bundle.zip
rnarchive test ../bundle.zip
mkdir ../extracted
rnarchive extract -C ../extracted ../bundle.zip
```

The destination directory must already exist. The same commands work with 7z
and tar-family archive paths; each format guide documents its own compression,
encryption, volume, and metadata rules.

## 📚 Documentation

- [Documentation index](help_docs/README.md) — entry point for all public guides.
- [Roadmap and current scope](help_docs/roadmap.md) — implemented, planned, and
  deliberately deferred work.
- [Repository automation workflows](help_docs/workflows.md) — CI, secret scan,
  fuzz, performance, and release workflow roles.
- [Compatibility matrix](help_docs/compatibility.md) — supported formats,
  operations, metadata, and known limitations.
- [Installing RNarchive](help_docs/installation.md) — release packages and
  platform notes.
- Format guides: [ZIP](help_docs/zip.md), [7z](help_docs/sevenz.md),
  [tar and gzip](help_docs/tar-gzip.md), [tar.bz2](help_docs/tar-bz2.md),
  [tar.xz](help_docs/tar-xz.md), [standalone gzip](help_docs/gzip.md),
  [standalone bzip2](help_docs/bzip2.md), [standalone XZ](help_docs/xz.md),
  [standalone LZ4](help_docs/lz4.md), [standalone Brotli](help_docs/brotli.md),
  [standalone Zstd](help_docs/zstd.md).
- [Contributing](CONTRIBUTING.md) — workflow, DCO, tests, and documentation rules.
- [Security policy](SECURITY.md) — private vulnerability reporting.
- [License](LICENSE), [NOTICE](NOTICE), and
  [third-party licenses](THIRD_PARTY_LICENSES.md).
- [AI disclosure](AI_DISCLOSURE.md) — how AI-assisted development is used and
  what remains the maintainer's responsibility.

The format guides and compatibility matrix are the source of truth for flags,
codec whitelists, limits, and behavior; this README intentionally stays at the
project-overview level.

## 🛠️ Development

- Contribution changes normally start from `main` and use a short-lived branch.
- Use English for commits, branches, pull requests, reviews, code comments, and
  test names.
- Add tests and update the relevant public documentation in the same pull
  request.
- Run the local checks before opening a pull request:

  ```sh
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
  cargo test --workspace --locked
  ```

- Sign commits with the [Developer Certificate of Origin](https://developercertificate.org/):
  `git commit -s`.
- CI runs formatting, linting, tests, dependency-policy checks, secret scanning,
  and Windows/Linux builds. Path traversal, overwrite, link, limit, and archive
  integrity changes are expected to include adversarial regression tests.
- Report vulnerabilities privately; do not open a public issue for a suspected
  security problem.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow and
[SECURITY.md](SECURITY.md) for reporting.

## 🤝 Contributors

- Maintainer: [@hyhdsl](https://github.com/hyhdsl)
- Community contributions are welcome. For substantial behavior, format,
  dependency, or security changes, open an issue or discussion first.

## ⚖️ License and acknowledgments

RNarchive is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version (**GPL-3.0-or-later**). See [LICENSE](LICENSE),
[NOTICE](NOTICE), and [CONTRIBUTING.md](CONTRIBUTING.md#license-of-contributions).

- Third-party Rust crates remain under their own licenses. Their notices and
  license texts are collected in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md);
  new dependencies require a reviewed, compatible license.
- The project is built with and learns from open-source ecosystems including
  [Rust](https://www.rust-lang.org/) and [NASM](https://www.nasm.us/), the
  Rust crates listed in `Cargo.lock` (including `cap-std`, `flate2`, `bzip2`,
  `lzma-rust2`, `sevenz-rust2`, `encoding_rs`, `ctrlc`, `winx`, and `clap`),
  and the maintainers of the ZIP, 7z, tar, gzip, bzip2, XZ, and RAR formats
  whose tools and specifications make interoperability work possible.
- Release packaging includes the notices for bundled components such as the
  7-Zip SFX module and the AppImage runtime; see the [installation guide](help_docs/installation.md)
  and the packaging directory for the exact components and license texts.
- These projects are independent and do not endorse RNarchive.

When RAR support is available, it uses an external, separately installed
official UnRAR process for read-only access; no UnRAR code is part of this
repository or its releases.
