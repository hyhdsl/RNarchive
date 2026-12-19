# Standalone bzip2 Usage and Limits

RNarchive supports standalone single-file bzip2 archives (`.bz2`) in addition
to tar.bz2. A standalone `.bz2` has no directory or stored filename.

## Commands

```text
rnarchive create  [-t bz2] -o ../out.bz2 [-l 0..9] [--reproducible] [--overwrite] <file>
rnarchive list    ../out.bz2
rnarchive info    ../out.bz2
rnarchive test    ../out.bz2
rnarchive extract [-C <dir>] [--overwrite] ../out.bz2
```

`-t bz2` (alias `-t bzip2`) selects the standalone format; an output name
ending in `.bz2` (but not `.tar.bz2`) infers it. `.tbz2`/`.tar.bz2` remain the
tar-wrapped family.

## Creation

- Exactly one regular file input is accepted; directories, symbolic links,
  hard-linked inputs on supported hosts, special files, and multiple inputs
  are rejected.
- The payload is written through the confined temporary-file/commit layer;
  existing output requires `--overwrite`.
- `--level 0..9` maps to bzip2 block levels; 0 maps to legal level 1; default
  is 9. bzip2 has no stored filename/timestamp header.
- No encryption, split volumes, threads, or 7z/ZIP creation options apply.

## Reading and integrity

- Concatenated bzip2 streams are accepted and validated as one payload;
  bzip2 has no standard trailing padding, so any trailing byte, including zero,
  is rejected as `corrupt-data`. Truncation, bad headers, and block/combined
  CRC failures also fail with `corrupt-data`.
- `list` reports one synthetic File entry. Its name is the archive basename
  with a trailing case-insensitive `.bz2` removed; if absent, `.out` is
  appended. `info` reports one entry, one file, and decompressed bytes; `test`
  validates the stream and reports `bzip2 CRC verified`.
- Decompressed output is bounded by the shared single-entry/total size limits
  and cancellation is polled while reading.
- Extraction uses the synthetic safe name, shared selection/conflict/progress
  rules, safe owner permissions on Unix, and does not restore a stored mtime
  (bzip2 has none).

## Detection and not supported

- Bzip2 content is detected by `BZh`. A decompressed tar header routes to
  tar.bz2; `.tar.bz2`/`.tbz2` names are the compatibility fallback for tar
  streams without a header. Other bzip2 streams are standalone bzip2.
- Not supported: standalone `.gz`/`.xz` in this guide, bzip2 encryption
  (not part of the format), stored filenames, and output beyond shared limits.

See the [tar.bz2 guide](tar-bz2.md) for the tar wrapper.
