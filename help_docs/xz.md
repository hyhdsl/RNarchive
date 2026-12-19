# Standalone XZ Usage and Limits

RNarchive supports standalone single-file XZ archives (`.xz`) in addition to
tar.xz. Standalone XZ uses the project XZ container reader/writer and
`lzma-rust2` public LZMA2/filter primitives.

## Commands

```text
rnarchive create  [-t xz] -o ../out.xz [-l 0..9] [--threads N] [--reproducible] [--overwrite] <file>
rnarchive list    [--threads N] ../out.xz
rnarchive info    [--threads N] ../out.xz
rnarchive test    [--threads N] ../out.xz
rnarchive extract [-C <dir>] [--threads N] [--overwrite] ../out.xz
```

`-t xz` selects standalone XZ; an output name ending in `.xz` (but not
`.tar.xz`) infers it. `.txz`/`.tar.xz` remain tar-wrapped.

## Creation

- Exactly one regular file input is accepted; directories, symbolic links,
  hard-linked inputs on supported hosts, special files, and multiple inputs
  are rejected.
- Default is LZMA2 preset 6 with the CRC64 XZ check; `--level 0..9` selects a
  preset. The writer uses one LZMA2 filter and no pre-filters.
- `--threads N` (1..=256, default 1) uses the multi-threaded LZMA2 writer for
  standalone XZ; per-worker memory is included in the shared budget.
- Output has no stored filename/timestamp and is committed through the shared
  temporary-file layer; existing output requires `--overwrite`.
- XZ encryption and split volumes are not supported.

## Reading and integrity

- Concatenated XZ streams are accepted; stream padding is zero bytes in a
  multiple of four. Non-zero trailing data or invalid padding is
  `corrupt-data`.
- All project XZ check types (none, CRC32, CRC64, SHA-256), filter chains,
  index/footer validation, and per-block LZMA2 memory limits are enforced.
- `--threads N` uses LZMA2 chunk-level parallel decompression where the
  stream has independent chunks; it does not change check or limit semantics.
- `list` reports one synthetic File entry: archive basename with a trailing
  case-insensitive `.xz` removed, or `.out` appended when absent. `info`
  reports one entry/file and decompressed bytes; `test` validates the stream
  and reports `xz stream validated`.
- Extraction uses the synthetic safe name, shared selection/conflict/progress
  rules, safe owner permissions on Unix, and does not restore a stored mtime
  (XZ has no filename/timestamp field).

## Detection and not supported

- XZ content is detected by its six-byte magic. A decompressed tar header
  routes to tar.xz; `.tar.xz`/`.txz` names are the compatibility fallback for
  tar streams without a header. Other XZ streams are standalone XZ.
- Not supported: standalone `.gz`/`.bz2` in this guide, XZ encryption or
  signatures, non-project check/filter IDs, and output beyond shared limits.

See the [tar.xz guide](tar-xz.md) for the tar wrapper and detailed filter/check
support.
