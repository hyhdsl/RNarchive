# 7z Usage and Limits

> **Current status:** solid creation, BCJ/Delta creation, LZMA/BZip2/Deflate/PPMd
> creation and AES-256 encryption (payloads and optional header) are available.
> ZIP AE-2, split volumes and further 7z work remain planned for the delayed
> v0.1.0 scope; see the [roadmap](roadmap.md).

RNarchive supports a bounded, whitelist-based 7z profile alongside ZIP and the
tar family. This is still an early preview; do not rely on it as a backup tool.

## Commands

```sh
rnarchive create [-t 7z] -o ../out.7z [-l 0..9] [--7z-codec CODEC] [--solid] [--7z-filter FILTER]... [--threads N] [--7z-dict-size SIZE] [--7z-ppmd-order N] [--7z-ppmd-memory SIZE] [--addpassword | --password-file PATH] [--encrypt-headers] [--volume-size SIZE] [--reproducible] [--overwrite] <inputs...>
rnarchive extract [-C destination] [--overwrite] [--password-file PATH] <archive.7z>
rnarchive list <archive.7z> [--password-file PATH]
rnarchive info <archive.7z> [--password-file PATH]
rnarchive test <archive.7z> [--password-file PATH]
```

The reader detects the 7z signature (`37 7a bc af 27 1c`). Creation uses
`-t 7z` or infers the format from `.7z`. Explicit `-t` is authoritative.

## Create

- Default creates a **non-solid** archive with **LZMA2 level 6** and a
  **16 MiB dictionary**. For LZMA2, `--level 0` uses COPY (no compression) and
  levels `1..=9` select LZMA2 quality presets. `--7z-dict-size SIZE` overrides
  the LZMA/LZMA2 dictionary (bytes or K/M/G/T binary suffixes) and is checked
  against the shared memory budget.
- `--threads N` (1..=256, default 1) selects the LZMA2 multi-threaded encoder
  for LZMA2 levels 1..=9; it is rejected for COPY and non-LZMA2 codecs.
  Per-worker memory is included in the budget check. Threads may create
  independent LZMA2 chunks, trading compression ratio for throughput. With
  the default 16 MiB dictionary, level 6 and 2 threads exceed the default
  256 MiB budget; lower the dictionary or level, or use one thread.
- `--solid` packs file payloads into one solid block. The default stays
  non-solid so existing per-file behavior and random access are unchanged.
  Directory-only input falls back to the ordinary per-entry layout. Cancellation
  or failure while writing a solid block abandons the whole block; already
  committed files in earlier blocks are not rolled back by the 7z adapter.
- `--7z-filter FILTER` may be repeated to build a chain; filters run in the
  order given before the selected compressor. Accepted values: `delta`,
  `bcj-x86`, `bcj-ppc`, `bcj-ia64`, `bcj-arm`, `bcj-armthumb`, `bcj-sparc`,
  `bcj-arm64`, `bcj-riscv`. BCJ2 remains decode-only. Repeating the same filter
  is a usage error, and `--solid`/`--7z-filter` are rejected for non-7z output.
- `--7z-codec CODEC` selects the compressor: `lzma2` (default), `lzma`,
  `bzip2`, `deflate` or `ppmd`. LZMA2 keeps the level-0 COPY fallback; explicit
  LZMA uses `--level 0..9` directly as LZMA presets (level 0 is **not** COPY),
  is single-threaded, and uses the shared 16 MiB dictionary default unless
  `--7z-dict-size` overrides it. BZip2 maps level 0 to legal level 1; Deflate
  uses its 0..9 levels; PPMd uses level-selected order/memory presets within
  the shared memory budget. `--7z-ppmd-order`
  (2..=64) and `--7z-ppmd-memory SIZE` override the PPMd order and model
  memory; both are valid only with the PPMd codec and are checked against the
  memory budget.
- Encryption uses AES-256 with a SHA-256-derived key. `--addpassword` prompts
  twice with hidden input (no argv password) and requires matching non-empty
  entries before any output/temporary file is opened. `--password-file PATH`
  is the non-interactive alternative: it reads UTF-8, removes exactly one
  trailing LF/CRLF and rejects an empty result. The two sources are mutually
  exclusive. Plaintext passwords are never accepted in argv.
- Payloads are encrypted by default when a password is supplied. Header/file-
  name encryption is **off by default** and is enabled only with
  `--encrypt-headers`; that flag requires a password. With payload-only
  encryption `list`/`info` still work without a password, while `test` and
  `extract` prompt or need `--password-file`. Header-encrypted archives prompt
  for `list`/`info` too.
- Wrong passwords produce `bad-password`; missing/non-interactive password
  input produces `password-required`. There is no automatic retry after a
  failed supplied password. Content-only AES has no independent password
  authentication tag, so a decode/CRC failure on encrypted payloads is
  reported as `bad-password` with a message that also mentions possible
  corruption.
- Solid, codec and BCJ/Delta filter options combine with payload encryption;
  the effective coder order is filter -> compressor -> AES-256.
- `--reproducible` cannot be combined with 7z encryption because the AES
  salt/IV are random; that combination is a usage error.
- `--volume-size SIZE` creates a 7-Zip-style raw volume set:
  `-o out.7z` writes `out.7z.001`, `out.7z.002`, ...; every volume except the
  last is exactly SIZE bytes. SIZE accepts bytes or binary suffixes
  K/KB/KiB, M/MB/MiB, G/GB/GiB, T/TB/TiB (1024-based). The option is valid
  only for 7z/ZIP creation. Read commands must name the first volume
  (`out.7z.001`); contiguous volumes are concatenated, gaps and trailing extra
  volumes are rejected, and no recovery volumes are created. Encryption,
  solid, filters and header encryption combine with volumes because splitting
  is a byte-slice operation over the completed archive. Publication is
  per-volume; a late commit failure can leave earlier volumes in place.
- Regular files and directories are collected with the same sorting, traversal,
  no-follow, output-containment and source-snapshot checks as ZIP. Source files
  are reopened and checked before/after reading.
- Default preserves source modification times and Unix executable bits/type;
  owner, group, ACLs, extended attributes and Windows-specific security data
  are not stored. Creation/access times are not written.
  `--reproducible` fixes timestamps to 1980-01-01 00:00:00 UTC.
- Output goes through an exclusive temporary file and is published only after
  the 7z header is complete. Existing output requires `--overwrite`; the
  destination directory must already exist. Encoder memory is checked against
  the shared 256 MiB budget before the output is opened; over-budget levels fail
  with `limit-exceeded` rather than lowering the level or dictionary.

## Read, test and extract

- Accepted codecs: COPY, LZMA, LZMA2, BZip2, Deflate and PPMd. Accepted filters: BCJ x86, PowerPC,
  IA64, ARM, ARMThumb, SPARC, ARM64 and RISC-V; Delta; BCJ2 is decode-only.
  The same BCJ/Delta set is generated when selected by `--7z-filter`.
- Solid archives (including AES-encrypted folders) are read; the reader sets a
  single decoding thread. Entry names are Unicode strings and still pass the
  normal path safety, duplicate, control-character and Windows-reserved-name
  checks. Encrypted input uses the password rules above; a wrong password
  never exposes decoded names when the header is encrypted.
- Rejected with an explicit error: unknown or unlisted codecs/filters (Brotli,
  LZ4, Zstd, Swap and other non-whitelisted filters), anti-items, special
  files, non-symbolic-link Windows reparse points, multi-volume/SFX layouts
  and unsafe or duplicate paths. Unix-mode (`0120000`) and Windows
  `IO_REPARSE_TAG_SYMLINK` symbolic links are accepted for read/test/extract;
  their targets are validated with the same strict relative-path policy as
  tar/ZIP. Symbolic-link creation is not supported. The selected pure-Rust 7z
  backend exposes no hard-link
  metadata field, so hard-linked entries cannot be distinguished and are
  materialized as independent regular files (never as host hard links).
- Header parsing uses the shared memory budget. Entry count, name/path limits,
  per-entry and total sizes, and per-decoder dictionary/model memory are
  checked before use; over-limit input fails with `limit-exceeded`.
- `list` and `info` use validated header metadata. `test` decodes every regular
  file and symbolic-link target and verifies the CRC-32/size declared by the
  archive; `extract` uses the
  shared temporary-file/commit layer. A later failure leaves already committed
  files in place and reports the incomplete extraction. CRC is an integrity
  check, not an authenticity mechanism; 7z AES encryption is password-based
  protection, not signed authenticity.
- Extraction restores safe file permissions (owner read/write plus stored
  executable bits on Unix) and modification times where representable.
  Directory modification times are restored after all entries; directory modes
  are restored as owner rwx plus stored executable bits on Unix, never
  group/world read/write bits.

## Not supported

- Multi-volume archives, SFX/self-extracting files, symbolic-link creation,
  non-symbolic-link reparse points and special entries, hard-link preservation,
  sparse/alternate data streams and archive modification.
- Creation methods outside the selected `--7z-codec` set; read methods outside
  the whitelist above.
- `--zip-name-encoding` applies to ZIP only and is rejected for 7z input.
