# Format and Metadata Compatibility Matrix

RNarchive v0.1.0 is an early preview for two x86_64 targets (Windows and Linux).
The followings
tables summarize the implemented CLI surface; format-specific details remain in
the linked guides.

> **Scope status:** v0.1.0 is delayed while further 7z support, NASM kernels and
> final hardening are developed. 7z AES-256, ZIP WinZip AES encryption and
> 7z/ZIP split volumes are implemented now; features not listed as available
> remain unimplemented. The
> tables below describe the current implementation. See the
> [roadmap](roadmap.md).

## Commands by format

| Format | create | extract | list | info | test | Creation defaults and boundaries |
| --- | --- | --- | --- | --- | --- | --- |
| ZIP | yes | yes | yes | yes | yes | Store/Deflate, default level 6, ZIP64; optional read-only legacy name encoding; WinZip AES AE-2 create (AES-256) and AE-1/AE-2 read (AES-128/192/256), payload-only encryption. See [ZIP usage](zip.md). |
| 7z | yes | yes | yes | yes | yes | LZMA2 level 6 default, fixed 16 MiB dictionary; LZMA2 level 0 is COPY; `--7z-codec` can select LZMA/BZip2/Deflate/PPMd; optional solid blocks and repeatable BCJ/Delta filter chains; AES-256 payload encryption with optional header encryption via `--addpassword`/`--password-file`. See [7z usage](sevenz.md). |
| tar | yes | yes | yes | yes | yes | No compression level; ustar with a bounded PAX subset and GNU long names. See [tar and gzip usage](tar-gzip.md). |
| tar.gz | yes | yes | yes | yes | yes | gzip level 6 default, fixed header fields. |
| gzip | yes | yes | yes | yes | yes | Standalone single-file gzip: one regular file input, default Deflate level 6, fixed gzip header, no stored original filename. See [standalone gzip](gzip.md). |
| bzip2 | yes | yes | yes | yes | yes | Standalone single-file bzip2: one regular file input, block level 9 default, no stored filename/timestamp. See [standalone bzip2](bzip2.md). |
| xz | yes | yes | yes | yes | yes | Standalone single-file XZ: project container, preset 6/CRC64 default, optional `--threads` for LZMA2 chunks. See [standalone XZ](xz.md). |
| lz4 | yes | yes | yes | yes | yes | Standalone LZ4 Frame: one regular file input, fixed 4 MiB independent blocks, content checksum/content size enabled, no legacy/skippable frames. See [standalone LZ4](lz4.md). |
| brotli | yes | yes | yes | yes | yes | Standalone raw Brotli: one regular file input, default quality 6, `.br` suffix-only detection (no magic), no container checksum. See [standalone Brotli](brotli.md). |
| zstd | yes | yes | yes | yes | yes | Standalone standard Zstd frames: one regular file input, default level 6, content size and XXH64 content checksum, decoder window capped by limits. See [standalone Zstd](zstd.md). |
| tar.bz2 | yes | yes | yes | yes | yes | bzip2 block level 9 default, 0 maps to 1; concatenated streams read. See [tar.bz2 usage](tar-bz2.md). |
| tar.xz | yes | yes | yes | yes | yes | LZMA2 preset 6/CRC64 default; read check types and filter chains as documented. See [tar.xz usage](tar-xz.md). |

Formats are detected from content; creation infers the extension unless `-t` is
explicit. Gzip/bzip2/XZ content is disambiguated as tar or standalone by a
decompressed tar-header sniff, with `.tar.*`/short aliases as the empty-tar
fallback; see [standalone gzip](gzip.md), [bzip2](bzip2.md), and [XZ](xz.md).
RAR is deferred out of v0.1.0: RAR content is rejected with
`unsupported-feature` and has no backend.

## ZIP modification (first slice)

`rnarchive modify` supports single-file, unencrypted Store/Deflate ZIP
archives (including ZIP64 single-volume archives) with `--add`, `--replace`
and `--delete`. It copies the data prefix before the central directory,
appends new local records, rebuilds the central directory/end records and
preserves untouched raw entries and the archive comment. Delete/replace are
logical: old local data can remain and the file normally does not shrink.
Encrypted or multi-volume archives, SFX/prefixed archives, rename, compaction,
conversion and new/updated symbolic-link entries are not supported. See
[ZIP modification](modify.md).

## Extraction and machine-readable controls

- `extract --include GLOB` / `--exclude GLOB` (repeatable) select entries by
  normalized archive path. `*` matches any sequence including `/`, `?` matches
  one character, matching is case-sensitive, and excludes win. Selection is
  applied by `extract`, `list` and `test`; `info` rejects it. Unselected stream
  entries are still drained and unselected archive entries are not written by
  extraction; ZIP extraction does not decode them. `test` counts and validates
  only selected entries (7z/tar still drain unselected stream data).
- `extract --conflict fail|overwrite|skip|rename|ask` controls existing
  destinations. `fail` is the default; `--overwrite` remains the compatibility
  spelling for `--conflict overwrite` and cannot be combined with `--conflict`.
  `rename` chooses a unique sibling such as `name (1).ext`; `ask` prompts on
  standard error/input. Skips never follow or replace links, directories or
  special entries; overwrite remains restricted to regular files.
- `create`, `extract` and `test` accept `--progress` for human-readable
  start/entry/finish observations on standard error (`create:`, `extract:` or
  `test:` prefix). `list` and `info` reject progress flags.
- `--json-progress` emits newline-delimited JSON progress objects on standard
  error (`{"event":"started",...}`, `entry_started`, `entry_finished`,
  `finished`) for create/extract/test. It is mutually exclusive with
  `--progress`; stdout remains the final result.
- `--json` emits one JSON object (create/extract/info/test) or array (list) on
  standard output. When `--json` is present, runtime and usage failures also
  emit one JSON error envelope on standard error:
  `{"error":{"code":"<stable-code>","message":"..."}}`; the exit code and
  stderr channel are unchanged. Clap help/version output is not an error and is
  not wrapped.
- The core library exposes a synchronous `PasswordProvider` callback for
  extraction/test/create APIs; 7z list/info also accept it when a header needs
  a password. ZIP list/info need no password (WinZip AES encrypts payloads, not
  metadata) and tar has no encryption. It has no CLI flag; the CLI keeps its
  existing `--password-file` and hidden prompt behavior.

## Read methods and rejected features

| Format | Accepted read methods | Explicitly rejected |
| --- | --- | --- |
| ZIP | Store, Deflate; ZIP64; WinZip AES AE-1/AE-2 (AES-128/192/256 read, AES-256 AE-2 create); Unix symbolic links (mode `0120000`, read/extract with strict relative target) | ZipCrypto/strong encryption, header/name encryption, unsupported methods, special entries, ZIP symlink creation, unsafe names, unknown extra fields per profile |
| 7z | COPY, LZMA, LZMA2, BZip2, Deflate, PPMd; Delta, BCJ x86/PowerPC/IA64/ARM/ARMThumb/SPARC/ARM64/RISC-V; BCJ2 decode-only; AES-256 content/header encryption; Unix-mode and Windows reparse symbolic links (read/extract) | Swap/Brotli/LZ4/Zstd and other unlisted methods, non-symbolic-link reparse points/special attributes, symlink creation, unsafe/duplicate paths, missing/wrong passwords |
| tar / tar.gz / tar.bz2 / tar.xz | regular files and directories, standard hard links (typeflag 1), symbolic links (typeflag 2; read/extract/create with a strict relative target), bounded PAX/GNU extensions; gzip/bzip2/XZ wrappers as documented | encryption/signatures, special entries, sparse tar, unknown methods/filters, unsafe paths |
| gzip | one regular-file payload, concatenated gzip members, trailing zero padding, CRC32/ISIZE validation | stored header filename/path extraction, encryption/signatures, special files, non-zero trailing data, truncation, oversized output |
| bzip2 | one regular-file payload, concatenated bzip2 streams, block/combined CRC validation | stored filenames, trailing bytes (including zero), truncation, bad headers/CRCs, oversized output |
| xz | one regular-file payload, concatenated XZ streams, 4-byte stream padding, project check/filter/memory validation | stored filenames/timestamps, encryption/signatures, non-zero trailing data/invalid padding, unknown checks/filters, oversized output |
| lz4 | one regular-file payload, concatenated standard LZ4 frames, content/block checksum validation where present | legacy/skippable frames, dictionaries, block-only input, trailing data, truncation, oversized blocks/output |
| brotli | one raw RFC 7932 stream, quality/profile limits | magic-based detection, dictionaries, concatenated streams, trailing data, truncation, tar.br, checksum claim |
| zstd | standard Zstd frames, concatenated frames and skippable frames after detection; content checksum verification when present | dictionaries, legacy/magicless frames, tar.zst, trailing data, truncation, oversized window/output |

Non-encrypted solid 7z archives and filter chains are read; `--solid` and
`--7z-filter` can create solid/filter 7z folders. Raw 7z/ZIP volume sets
(`.7z.001`/`.zip.001` with `--volume-size`) are supported; SFX/self-extracting
layouts are not supported and SFX content is rejected rather than unwrapped.

## Metadata behavior

| Metadata | Creation | Extraction |
| --- | --- | --- |
| Regular-file mtime | retained, with format precision; `--reproducible` fixes timestamps for ZIP/7z/tar-family creation | restored where representable |
| Regular-file executable bits | stored as the profile's safe mode | restored as owner read/write plus stored executable bits on Unix |
| Directory mtime | retained where the format supports it | restored after all entries are extracted |
| Directory/group/other permissions | directory executable bits only; other group/other bits are not retained | directories restored as owner rwx plus stored executable bits on Unix; group/other read/write bits are not restored |
| Ownership, ACLs, extended attributes, setuid/setgid/sticky | stripped | not restored |

Standalone gzip/bzip2/XZ/LZ4/Brotli/Zstd store no filename, mode, or timestamp; their
synthetic output name comes from the archive basename and extraction does not
restore a stored mtime.

7z hard-link metadata is not exposed by the selected backend: archive entries
cannot be distinguished as hard links and are materialized as independent
regular files (host hard links are never created). Source hard links detectable
on Unix or Windows are rejected at collection time for ZIP/7z. Tar creation
instead preserves standard hard links (typeflag `1`; PAX `linkpath`/GNU `K` on
read) and extraction creates confined host hard links with strict failure
instead of copying data.

Tar symbolic links (typeflag `2`) are read and extracted with a strict policy:
the stored link target must be relative and must not contain `..`; extraction
creates the link without following it. Windows uses the already-materialized
target type and fails strictly when it is unavailable. Creation from host
symbolic links is supported for tar-family archives only (the host target must
also be relative and free of `..`); ZIP/7z symbolic-link creation remains
unsupported.

ZIP symbolic links are recognized from Unix mode `0120000`; the target is the
entry payload, which is decoded and checked for CRC/size before a strict
relative-path check (UTF-8, no `..`, no absolute path) and confined extraction.
ZIP creation still rejects host symlinks.

Whole-archive `fsync`/transactional rollback is not promised. A failure after
some files committed leaves those files in place and reports an incomplete
extraction; use a fresh destination when extracting as a backup.

## Cancellation and failure

The CLI installs a Ctrl+C handler and maps it to a cooperative cancellation
token. Long-running archive operations stop at safe boundaries (between entries
or stream chunks) and report `interrupted`; uncommitted temporary files are
cleaned up, while files already committed remain and are reported as an
incomplete extraction. A forced process termination can still bypass cleanup and
may leave a temporary file or partial destination tree.
