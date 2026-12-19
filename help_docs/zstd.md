# Standalone Zstandard Usage and Limits

RNarchive supports standalone single-file Zstandard archives (`.zst`) using
standard RFC 8878 frames. tar.zst, dictionaries, legacy and magicless frames
are not part of this profile.

## Commands

```text
rnarchive create  [-t zst] -o ../out.zst [-l 0..9] [--reproducible] [--overwrite] <file>
rnarchive list    ../out.zst
rnarchive info    ../out.zst
rnarchive test    ../out.zst
rnarchive extract [-C <dir>] [--overwrite] ../out.zst
```

`-t zst` (alias `-t zstd`) selects the standalone format; an output name ending
in `.zst` infers it. Standard Zstd frame magic is `28 B5 2F FD`.

## Creation

- Exactly one regular file input is accepted; directories, symbolic links,
  hard-linked inputs on supported hosts, special files, and multiple inputs
  are rejected.
- Default level is 6; `--level 0..=9` maps directly to Zstd numeric levels.
  Level 0 uses Zstd's default level (3), not uncompressed mode.
- The writer emits a content size and a trailing XXH64 content checksum.
  There is no dictionary ID, filename or timestamp.
- Output is written through the shared confined temporary-file/commit layer;
  existing output requires `--overwrite`.
- No threads, encryption, split volumes, 7z/ZIP options or dictionary support
  apply. `--reproducible` is accepted and does not change the frame metadata.

## Reading and integrity

- Standard Zstd frames are accepted, including concatenated standard frames;
  skippable frames inside a stream are skipped. A stream must begin with the
  standard magic to be detected.
- The trailing content checksum is verified when present. A checksum mismatch,
  trailing non-frame bytes, truncated frames, bad headers/blocks and
  dictionary-requiring frames are rejected (`corrupt-data` or
  `unsupported-feature` for unsupported features).
- The decoder window is capped by `Limits.max_memory_bytes` (with a 1 MiB
  decoder/buffer reserve, maximum profile window 128 MiB); frames declaring a
  larger window fail with `limit-exceeded`.
- `list` reports one synthetic File entry: archive basename with a trailing
  case-insensitive `.zst` removed; if absent, `.out` is appended. `info`
  reports one entry/file and decompressed bytes. `test` validates the stream
  and content checksum when present.
- Decompressed output is bounded by the shared single-entry/total limits;
  cancellation is polled while reading. Extraction uses the synthetic safe
  name, shared selection/conflict/progress rules, safe owner permissions on
  Unix, and does not restore a stored mtime (none exists).

## Not supported

- Zstd dictionaries, legacy frames, magicless frames, tar.zst, encryption/
  signatures and content beyond shared limits.
