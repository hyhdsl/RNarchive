# tar.xz Usage and Limits

RNarchive supports tar archives wrapped in XZ (`.tar.xz` and `.txz`) alongside
raw tar, tar.gz, tar.bz2 and [standalone XZ](xz.md). This is still an early preview; do not rely on it
as a backup tool.

## Commands

```text
rnarchive create [-t tar.xz] -o ../out.tar.xz [-l 0..9] [--threads N] [--reproducible] [--overwrite] <inputs...>
rnarchive list    [--threads N] ../out.tar.xz
rnarchive info    [--threads N] ../out.tar.xz
rnarchive test    [--threads N] ../out.tar.xz
rnarchive extract [-C <dir>] [--threads N] [--overwrite] ../out.tar.xz
```

The reader detects XZ by its `fd 37 7a 58 5a 00` magic. Creation uses
`-t tar.xz`, or infers the format from `.tar.xz` / `.txz`. Explicit `-t` is
authoritative. An input that is only an XZ stream (not a tar payload) fails
when the tar layer parses it.

## Creation

- Default **LZMA2 preset 6** with the **CRC64** XZ check. `-l 0..9` selects
  the corresponding lzma-rust2 LZMA2 preset; the project XZ container writer
  uses a single LZMA2 filter and no pre-filters for tar creation.
- `--threads N` (1..=256, default 1) selects the multi-threaded LZMA2 encoder;
  per-worker memory is included in the shared budget check. Threads may create
  independent LZMA2 chunks, trading compression ratio for throughput.
- Preset dictionary sizes are 256 KiB (0), 1 MiB (1), 2 MiB (2), 4 MiB (3, 4),
  8 MiB (5, 6), 16 MiB (7), 32 MiB (8) and 64 MiB (9).
- The encoder memory estimate must fit the shared memory budget. The default
  budget is **256 MiB**; presets **0..=7** fit, while presets **8 and 9** are
  rejected with `limit-exceeded` before output is opened (their encoder
  estimates are about 369 MiB and 673 MiB). The level is not silently lowered.
- XZ output has no original filename or timestamp field. Output is
  deterministic for the same tar input, level and options. `--reproducible`
  fixes tar timestamps and reproducible fields; the tar stream ends with the
  two required zero blocks.
- Output uses the shared exclusive temporary-file/commit layer. Existing
  output requires `--overwrite`; the destination directory must already exist.

## Reading and integrity

- Concatenated XZ streams are accepted. XZ stream padding is accepted when it
  is zero bytes in a multiple of four; other trailing bytes are rejected with
  `corrupt-data`.
- Accepted XZ check types are **none, CRC32, CRC64 and SHA-256**. The project
  XZ container layer owns stream/block/index/footer framing and uses project
  CRC32/CRC64 kernels plus SHA-256; LZMA2 and filter codecs come from
  `lzma-rust2` public primitives. Unknown check IDs and unsupported filter IDs
  are reported as `unsupported-feature`. A checksum, footer, index, truncation
  or header failure is `corrupt-data`.
- Accepted filters are LZMA2 plus Delta and the BCJ x86, PowerPC, IA64, ARM,
  ARMThumb, SPARC, ARM64 and RISC-V filters, including valid chains with
  multiple pre-filters. Unsupported filter IDs are rejected rather than
  silently misdecoded.
- Each block's LZMA2 dictionary memory requirement is checked against the
  shared memory budget **before allocation**; an oversized dictionary fails
  with `limit-exceeded`. The default writer budget note above applies to
  compression; decompression only needs the per-block decoder memory.
- `--threads N` on read/list/info/test/extract applies to tar.xz LZMA2
  decompression and uses the parallel LZMA2 reader for multi-chunk streams.
  Per-worker memory is counted against the shared memory budget. Non-tar.xz
  read commands reject the option.
- `test` validates XZ stream/check integrity and the tar structure/length. Raw
  tar has no per-entry checksum, so an individual tar file payload is not
  covered by a per-file checksum. The XZ check is not an authenticity
  mechanism.
- `list`, `info`, `test` and `extract` drain the stream through EOF so a late
  XZ/tar failure is not hidden. Extraction uses the shared exclusive
  temporary-file/commit layer; a later failure leaves already committed files
  in place and reports the incomplete extraction.

## Not supported

- 7z and standalone `.xz` (non-tar) operation.
- XZ encryption, signatures, multi-volume archives, filters outside the
supported set, special entries, sparse tar, xattrs/ACLs and
  archive modification.
- XZ levels outside `0..=9`; raw tar accepts no `--level` at all.

See [tar and gzip usage](tar-gzip.md) for the shared tar profile and
[tar.bz2 usage](tar-bz2.md) for the bzip2 wrapper.
