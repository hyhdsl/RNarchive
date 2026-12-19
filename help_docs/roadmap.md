# Roadmap and v0.1.0 scope status

This page separates what RNarchive currently implements from what is planned
for the delayed v0.1.0 release. "Planned" does not mean available: the current
CLI still rejects the features listed there with explicit errors.

## Current implementation

- Formats: ZIP, 7z, tar, tar.gz, tar.bz2 and tar.xz.
- Commands: `create`, `extract`, `list`, `info`, `test`.
- ZIP: Store/Deflate, ZIP64, legacy name decoding via `--zip-name-encoding`.
- 7z: LZMA2/COPY plus BZip2/Deflate/PPMd creation via `--7z-codec`; AES-256
  payload encryption and optional header encryption via
  `--addpassword`/`--password-file`; documented
  codec/filter whitelist for reading; optional solid blocks and BCJ/Delta
  filters for creation.
- tar family: raw tar and gzip/bzip2/XZ wrappers as documented in the format
  guides.
- NASM CRC-32: x86-64 PCLMULQDQ folding with a scalar slicing-by-8 fallback and
  the Rust reference retained for non-x86 and differential testing.
- Platforms: Windows and Linux x86-64; release packages include MSIs, tar
  archives, DEB/RPM, AppImage and portable 7-Zip SFX.

The detailed compatibility tables and limitations remain in
[compatibility.md](compatibility.md) and the per-format guides.

## Planned for the delayed v0.1.0

These are planned, not implemented:

- **ZIP encryption**: WinZip AES AE-2 with the interactive `--addpassword`
  prompt (double confirmation) and the non-interactive `--password-file` path;
  ZIP central-directory names remain visible with AE-2. 7z AES-256 is available
  now (interactive/file passwords, payload-only by default, optional header
  encryption). tar-family encryption is not planned.
- **Split volumes**: 7z `.7z.001` series and ZIP `.zip.001` series, with
  automatic discovery of contiguous volumes and rejection of missing or extra
  volumes. Recovery volumes are not planned.
- **7z hard-link metadata**: deferred because the selected pure-Rust backend
  exposes no hard-link metadata field; the available BZip2/Deflate/PPMd,
  solid, BCJ/Delta and AES-256 options are implemented.
- **NASM CRC-64/XZ integration**: deferred until `lzma-rust2` exposes a usable
  XZ check hook (or an upstream contribution is accepted); CRC32 is available
  in the current build.
- **Release**: v0.1.0 is delayed until the expanded scope and its security,
  interoperability, fuzz and packaging checks are complete. No stable release
  or tag is currently published.

For detailed project decisions and open questions, see the private project
records; the public docs will only list a feature as supported once it is
implemented and tested.
