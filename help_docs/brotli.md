# Standalone Brotli Usage and Limits

RNarchive supports standalone single-file Brotli archives (`.br`) as a raw
RFC 7932 stream. Brotli has **no magic number**, so detection is deliberately
different from the other formats.

## Commands

```text
rnarchive create  [-t br] -o ../out.br [-l 0..9] [--reproducible] [--overwrite] <file>
rnarchive list    ../out.br
rnarchive info    ../out.br
rnarchive test    ../out.br
rnarchive extract [-C <dir>] [--overwrite] ../out.br
```

`-t br` (alias `-t brotli`) selects Brotli creation; an output name ending in
`.br` infers it.

## Detection and naming (ADR-0036)

- Brotli content cannot be identified by a magic number.
- A read is routed to Brotli **only after every known content magic has
  failed and the filename ends in `.br`** (case-insensitive).
- Unknown content without the `.br` suffix is never tried as Brotli.
- No read `--format`/`-t` override is added in this slice; `-t br` is a
  creation option.
- `.tar.br` is not a supported tar wrapper and is not automatically treated as
  tar.
- The output name is the archive basename with a trailing `.br` removed; if
  absent, `.out` is appended.

## Creation

- Exactly one regular file input is accepted; directories, symbolic links,
  hard-linked inputs on supported hosts, special files, and multiple inputs
  are rejected.
- Default quality is 6; `--level 0..=9` maps directly to Brotli quality
  0..=9. Quality 10/11 are not exposed by the CLI in this profile.
- Encoder window (`lgwin`) is fixed at 22 (4 MiB). No dictionary, filename,
  timestamp or container checksum is written.
- `--threads`, encryption, split volumes, 7z/ZIP options and other
  incompatible options are rejected or do not apply. `--reproducible` is
  accepted and does not change the stream metadata.
- Output is written through the shared confined temporary-file/commit layer;
  existing output requires `--overwrite`.

## Reading and integrity

- Only one raw Brotli stream is accepted. A second concatenated stream or
  trailing bytes are rejected; truncation and invalid streams fail with
  `corrupt-data`.
- Brotli has no container checksum, so `test` validates complete stream
  decodability but cannot claim gzip-like CRC integrity or authenticity.
- `list`/`info`/`test` report one synthetic File entry and the decompressed
  byte count; `test` reports `brotli stream validated`.
- Decompressed output is bounded by the shared single-entry/total limits;
  cancellation is polled while reading. A conservative 16 MiB + buffer
  decoder workspace bound is checked against the shared memory budget.
- Extraction uses the synthetic safe name, shared selection/conflict/progress
  semantics, safe owner permissions on Unix, and does not restore a stored
  mtime (none exists).

## Not supported

- Brotli dictionaries, large-window extensions, concatenated streams,
  `tar.br`, encryption/signatures, and content beyond shared limits.
