# Roadmap and v0.1.0 scope status

This page separates what RNarchive currently implements from what is planned
for the delayed v0.1.0 release. "Planned" does not mean available: the current
CLI still rejects the features listed there with explicit errors.

## Current implementation

- Formats: ZIP, 7z, tar, tar.gz, tar.bz2, tar.xz, standalone gzip (`.gz`),
  standalone bzip2 (`.bz2`), standalone XZ (`.xz`) and standalone LZ4
  (`.lz4`), Brotli (`.br`) and Zstandard (`.zst`).
- Commands: `create`, `modify` (ZIP first slice), `extract`, `list`, `info`, `test`.
- ZIP: Store/Deflate, ZIP64, legacy name decoding via `--zip-name-encoding`;
  WinZip AES AE-2 creation (AES-256) and AE-1/AE-2 read (AES-128/192/256),
  payload-only encryption with visible names, per-entry salts; raw
  `.zip.001` split volumes.
- ZIP modification: unencrypted single-file Store/Deflate/ZIP64 single-volume
  archives; add/replace/delete via temporary prefix copy and central-directory
  rebuild. Delete/replace are logical and leave old local data; encryption,
  split volumes, rename and compaction are later slices. See
  [ZIP modification](modify.md).
 - 7z: LZMA/LZMA2/COPY plus BZip2/Deflate/PPMd creation via `--7z-codec`; AES-256
  payload encryption and optional header encryption via
  `--addpassword`/`--password-file`; documented
  codec/filter whitelist for reading; optional solid blocks and BCJ/Delta
  filters for creation; raw `.7z.001` split volumes.
- tar family: raw tar and gzip/bzip2/XZ wrappers as documented in the format
  guides.
- NASM CRC-32: x86-64 PCLMULQDQ folding with a scalar slicing-by-8 fallback and
  the Rust reference retained for non-x86 and differential testing.
- XZ container: project CRC-32/CRC-64 kernels, LZMA2/filter chains, block
  splitting, and LZMA2 chunk-level parallel decompression.
- Platforms: Windows and Linux x86-64; release packages include MSIs, tar
  archives, DEB/RPM, AppImage and portable 7-Zip SFX.

The detailed compatibility tables and limitations remain in
[compatibility.md](compatibility.md) and the per-format guides.

## Performance candidates (not commitments)

These are tracked performance candidates, not promised v0.1.0 support. They
need a Rust reference baseline, a measured profile, CPU feature detection and a
fallback before any NASM path is enabled.

- **CRC-64 PCLMULQDQ**: profiled after the format work closed; not enabled at
  this time because measured end-to-end gain was below the 10% threshold
  (current CRC-64 ~2.5 GiB/s; XZ create dominated by compression). Current
  CRC-64 remains NASM scalar slicing-by-8.
- **CRC-32/CRC-64 wider kernels** (VPCLMULQDQ/AVX-512): only if large-block
  checksums become a measured bottleneck.
- **XXH32/XXH64**: not scheduled while Zstd/LZ4 checksum calculation remains
  inside their codec dependencies.
- **Scan/path SIMD**: low priority; only driven by real archive-parsing
  profiles.
- **Cryptography and codec bodies**: not a NASM expansion target; they require
  separate security, licensing and interoperability decisions.

## Planned for the delayed v0.1.0

These are planned, not implemented:

- **7z hard-link metadata**: deferred because the selected pure-Rust backend
  exposes no hard-link metadata field; 7z format support is not available.
  Standard **tar hard-link preservation** is implemented now (creation and
  strict, confined extraction); ZIP/7z still reject hard-linked source inputs.
- **Release**: v0.1.0 is delayed until the expanded scope and its security,
  interoperability, fuzz and packaging checks are complete. No stable release
  or tag is currently published.

For detailed project decisions and open questions, see the private project
records; the public docs will only list a feature as supported once it is
implemented and tested.
