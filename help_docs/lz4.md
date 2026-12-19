# Standalone LZ4 Frame Usage and Limits

RNarchive supports standalone single-file LZ4 archives (`.lz4`) in the LZ4
**Frame** format. LZ4 block format, legacy frames and tar.lz4 are not part of
this profile.

## Commands

```text
rnarchive create  [-t lz4] -o ../out.lz4 [--reproducible] [--overwrite] <file>
rnarchive list    ../out.lz4
rnarchive info    ../out.lz4
rnarchive test    ../out.lz4
rnarchive extract [-C <dir>] [--overwrite] ../out.lz4
```

`-t lz4` selects the standalone format; an output name ending in `.lz4` infers
it. `--level` is not valid for LZ4 and is rejected as a usage error.

## Creation

- Exactly one regular file input is accepted; directories, symbolic links,
  hard-linked inputs on supported hosts, special files, and multiple inputs
  are rejected.
- Output uses the fixed v0.1.0 profile:
  - LZ4 Frame magic `04 22 4D 18`;
  - 4 MiB maximum block size, independent blocks;
  - content checksum enabled, block checksums disabled;
  - content size written from the source snapshot;
  - no dictionary ID, no stored filename and no timestamp.
- The payload is written through the shared confined temporary-file/commit
  layer; existing output requires `--overwrite`.
- No compression level, threads, encryption, split volumes or 7z/ZIP options
  apply. `--reproducible` is accepted and does not change the already fixed
  frame metadata.

## Reading and integrity

- Standard LZ4 frames are accepted, including concatenated standard frames.
  Legacy frames and skippable frames are rejected with `unsupported-feature`;
  other trailing/invalid data, truncation, bad headers, bad checksums and
  oversized blocks are `corrupt-data`.
- `lz4_flex` reports a frame boundary as an empty read, so the reader restarts
  decoding at the next validated standard frame; `list`/`info`/`test` traverse
  every frame.
- `list` reports one synthetic File entry: archive basename with a trailing
  case-insensitive `.lz4` removed; if absent, `.out` is appended. `info`
  reports one entry/file and total decompressed bytes. `test` validates the
  frame structure and any content/block checksums present; files created by
  RNarchive include a content checksum.
- Decompressed output is bounded by the shared single-entry/total size limits;
  cancellation is polled while reading. Each frame's declared maximum block is
  checked against the LZ4 4 MiB profile limit before decoding.
- Extraction uses the synthetic safe name, shared selection/conflict/progress
  rules, safe owner permissions on Unix, and does not restore a stored mtime
  (none exists).

## Detection and not supported

- Content detection recognizes only the standard LZ4 Frame magic; legacy and
  skippable magics are rejected rather than guessed.
- Not supported: LZ4 block format, legacy frames, skippable frames, external
  dictionaries, tar.lz4, encryption/signatures and content beyond shared
  limits.
