# RNarchive Documentation

RNarchive is in early bootstrap. This directory will hold the public user and contributor documentation as features are implemented.

## Current documents

- [ZIP usage and limits](zip.md) — the first working archive format slice.
- [tar and gzip usage and limits](tar-gzip.md) — raw tar and tar.gz support, PAX/ustar/GNU name rules, and gzip stream behavior.
- [tar.bz2 usage and limits](tar-bz2.md) — bzip2 levels, concatenated streams, CRCs and tar.bz2 creation/reading rules.
- [tar.xz usage and limits](tar-xz.md) — XZ LZMA2 presets, check types, filters, memory limits and tar.xz creation/reading rules.
- [standalone gzip usage and limits](gzip.md) — single-file `.gz` creation, concatenated members, fixed header and extraction naming rules.
- [standalone bzip2 usage and limits](bzip2.md) — single-file `.bz2` creation, concatenated streams, CRC and trailing-data rules.
- [standalone XZ usage and limits](xz.md) — single-file `.xz` creation, check/filter/memory rules and chunk threads.
- [standalone LZ4 usage and limits](lz4.md) — fixed LZ4 Frame profile, checksum/block-size, concatenated frames and rejection rules.
- [standalone Brotli usage and limits](brotli.md) — suffix-only detection, quality/window, raw-stream integrity and limits.
- [standalone Zstd usage and limits](zstd.md) — standard frame detection, level/checksum/window rules, concatenation and limits.
- [ZIP modification](modify.md) — first-slice add/replace/delete semantics, logical deletion and limits.
- [7z usage and limits](sevenz.md) — whitelist codecs/filters, COPY/LZMA2 creation, solid reading, limits and security rules.
- [Format and metadata compatibility matrix](compatibility.md) — command matrix, read methods, rejected features and metadata restoration.
- [Installing RNarchive](installation.md) — Windows MSI variants, Linux glibc/musl archives, checksum and build provenance guidance.
- [Roadmap and v0.1.0 scope status](roadmap.md) — current implementation versus planned, delayed v0.1.0 work.
- [Repository automation workflows](workflows.md) — CI, secret scan, fuzz,
  performance, and release workflow roles and triggers.
- [Contributing](../CONTRIBUTING.md) — development workflow, DCO, and contribution requirements.
- [Security policy](../SECURITY.md) — private vulnerability reporting and supported versions.
- [License](../LICENSE) — GNU General Public License, version 3 or later.

## Planned documentation

As functionality lands, this directory will contain:

- command-line and format reference for additional archive formats;
- installation and build instructions for supported targets;
- the compatibility profile and known limitations;
- architecture and extension guidance for compression algorithms;
- testing, reproducibility, and release information.

Only documented behavior is supported. Features listed in the root README as planned are not available until the corresponding guide and tests exist.
