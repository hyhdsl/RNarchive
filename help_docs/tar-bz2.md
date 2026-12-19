# tar.bz2 Usage and Limits

RNarchive supports tar archives wrapped in bzip2 (`.tar.bz2` and `.tbz2`)
alongside raw tar, tar.gz, tar.xz and [standalone bzip2](bzip2.md). This is still an early preview; do not
rely on it as a backup tool.

## Commands

```text
rnarchive create [-t tar.bz2] -o ../out.tar.bz2 [-l 0..9] [--reproducible] [--overwrite] <inputs...>
rnarchive list    ../out.tar.bz2
rnarchive info    ../out.tar.bz2
rnarchive test    ../out.tar.bz2
rnarchive extract [-C <dir>] [--overwrite] ../out.tar.bz2
```

The reader detects bzip2 by its `BZh` magic. Creation uses `-t tar.bz2`, or
infers the format from `.tar.bz2` / `.tbz2`. Explicit `-t` is authoritative.
An input that is only a bzip2 stream (not a tar payload) fails when the tar
layer parses it.

## Creation

- The default block level is **9**. `-l 0..9` maps to bzip2 block levels;
  `0` maps to the fastest legal level `1`, and `1..=9` are used directly.
- Bzip2 has no timestamp or original-filename header fields. Output is
  deterministic for the same tar input and level.
- The tar layer uses ustar, a bounded PAX subset and GNU long names as in raw
  tar. `--reproducible` fixes tar timestamps and reproducible fields. The tar
  stream ends with the two required zero blocks.
- Output is written through an exclusive temporary file in the destination
  directory and published only after the bzip2 trailer and tar structure are
  complete. Existing output requires `--overwrite`; the destination directory
  must already exist. Traversal, source-change and output-containment rules are
  shared with raw tar and ZIP.

## Reading and integrity

- Concatenated bzip2 streams are accepted and decoded as one continuous tar
  byte stream. Every bzip2 block/combined CRC is checked by the pure-Rust
  `libbz2-rs-sys` backend.
- Truncated streams, malformed headers or CRCs, and trailing bytes (including
  zero bytes; bzip2 has no standard inter-stream padding) fail with
  `corrupt-data`. The error is reported before any entry from a damaged
  region is trusted.
- `test` validates the bzip2 stream and the tar structure/length. Raw tar has
  no per-entry checksum, so `test` cannot detect an arbitrary bit flip inside
  file data once the wrapper and tar structure have validated. The bzip2 CRC
  is not an authenticity mechanism.
- `list`, `info`, `test` and `extract` drain the stream through EOF so a late
  bzip2/tar failure is not hidden by early entry output. Extraction uses the
  same exclusive temporary-file/commit layer as raw tar; a later failure leaves
  already committed files in place and reports the incomplete extraction.

## Not supported

- 7z and standalone `.bz2` (non-tar) operation.
- Encryption, signatures, multi-volume archives, special entries, sparse
  tar, xattrs/ACLs and archive modification.
- Bzip2 levels outside `0..=9`; raw tar accepts no `--level` at all.

See [tar and gzip usage](tar-gzip.md) for the shared tar profile and
[tar.xz usage](tar-xz.md) for the XZ wrapper.
