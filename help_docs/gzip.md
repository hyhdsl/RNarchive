# Standalone gzip Usage and Limits

RNarchive supports standalone single-file gzip archives (`.gz`) alongside the
tar family and ZIP/7z. A standalone gzip file has no container directory: it
contains exactly one payload stream.

## Commands

```text
rnarchive create  [-t gz] -o ../out.gz [-l 0..9] [--reproducible] [--overwrite] <file>
rnarchive list    ../out.gz
rnarchive info    ../out.gz
rnarchive test    ../out.gz
rnarchive extract [-C <dir>] [--overwrite] ../out.gz
```

`-t gz` (alias `-t gzip`) selects standalone gzip; an output name ending in
`.gz` (but not `.tar.gz`/`.tgz`) infers it. `-t tar.gz`/`.tgz` remains the
tar-wrapped format.

## Creation

- Exactly one regular file input is accepted. Directories, symbolic links,
  hard-linked inputs on supported hosts, special files, and multiple inputs
  are rejected.
- The payload is written through the same confined temporary-file layer as
  other formats; existing output requires `--overwrite`.
- The gzip header has fixed `MTIME=0`, no `FNAME`/`FEXTRA`/`FCOMMENT`/`FHCRC`,
  and `OS=255`. `XFL` is generated from the level. `--reproducible` does not
  change this already fixed header.
- `--level 0..9` maps to Deflate levels; default is 6. Level 0 is a valid
  stored-block Deflate stream, not a separate Store fallback.
- The original input path/name is not stored in the gzip header. The archive
  name, not the source name, determines the synthetic output name at read
  time.
- No encryption, split volumes, threads, or 7z/ZIP creation options apply to
  standalone gzip.

## Reading and integrity

- The reader accepts a strict sequence of gzip members: concatenated members
  are decompressed as one payload, and zero padding after the final member is
  accepted to EOF. Non-zero trailing data, invalid headers, CRC32/ISIZE
  mismatches, and truncation fail with `corrupt-data`.
- Standard gzip header fields, including `FEXTRA`, `FNAME`, `FCOMMENT`, and
  their values, are accepted but never determine an output path or target
  filename.
- The decompressed size is checked against the shared single-entry and total
  size limits while reading; cancellation is polled between chunks.
- `list` reports one synthetic File entry. Its name is the archive basename
  with a trailing case-insensitive `.gz` removed; if the archive has no such
  suffix, `.out` is appended. `info` reports one entry, one regular file, and
  the decompressed byte count. `test` validates the full member/CRC/ISIZE
  stream and reports `gzip CRC verified`.
- Extraction uses the same synthetic name, validated as a single safe relative
  component, and follows the shared selection/conflict/progress rules. On
  Unix the committed file receives safe owner read/write permissions; gzip
  header timestamps are not restored as file mtime.
- `list`, `info`, and `test` traverse the complete stream rather than trusting
  only the gzip ISIZE trailer.

## Detection and not supported

- Gzip content is detected by its `1f 8b` magic. A gzip stream whose first
  decompressed block is a supported tar header is classified as `tar.gz`;
  `.tar.gz`/`.tgz` filenames are also accepted as a compatibility fallback for
  tar streams without a header. Other gzip streams are standalone `gzip`.
- Not supported: `.bz2`/`.xz` standalone files, gzip encryption/signatures,
  gzip header filename/path extraction, ZIP/7z-style metadata, and
  decompression bomb output beyond the shared limits.

See the [tar and gzip guide](tar-gzip.md) for gzip-wrapped tar behavior.
