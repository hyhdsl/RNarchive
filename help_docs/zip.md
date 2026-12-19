# ZIP Usage and Limits

> **Current status:** WinZip AES AE-2 creation (AES-256), AE-1/AE-2
> decryption (AES-128/192/256) and raw ZIP volume sets (`.zip.001`/`.002`...)
> are available; see the [roadmap](roadmap.md) for delayed v0.1.0 scope.

RNarchive supports ZIP archives alongside 7z and the tar family. This is an early preview slice, not a complete archive manager.

## Commands

```sh
rnarchive create [-t zip] -o ../out.zip [-l 0..9] [--zip-strategy auto|store|deflate] [--reproducible] [--addpassword | --password-file PATH] [--volume-size SIZE] [--overwrite] <inputs...>
rnarchive modify <archive.zip> -o ../out.zip [--add INPUT]... [--replace NAME=FILE]... [--delete NAME]... [--zip-name-encoding <encoding>]
rnarchive extract [-C destination] [--overwrite] [--password-file PATH] [--zip-name-encoding <encoding>] <archive.zip>
rnarchive list [--password-file PATH] [--zip-name-encoding <encoding>] <archive.zip>
rnarchive info [--password-file PATH] [--zip-name-encoding <encoding>] <archive.zip>
rnarchive test [--password-file PATH] [--zip-name-encoding <encoding>] <archive.zip>
```

The archive format is detected from content, not from the filename. For `create`, the format is taken from `--format`, or inferred from `.zip` when omitted. Input paths must be relative to the current directory and must not contain `..`. The output parent directory must exist, and the output archive must not be inside an input directory or overwrite an input file.

See [ZIP modification](modify.md) for the first-slice add/replace/delete
semantics, logical deletion, limits and unsupported combinations.

## Create

- Recurses into directories, including hidden files and empty directories. Entries are written in deterministic path order.
- Regular files and directories are accepted. Symbolic links, devices, FIFOs, sockets, and other special inputs are rejected rather than followed. Hard-linked inputs are rejected on Unix where the link count is available.
- Default compression is Deflate level 6 with strategy `auto`: `--level 0` stores every file, and levels 1–9 fall back to Store when Deflate does not make a file smaller. `--zip-strategy store` always writes Store; `--zip-strategy deflate` always attempts Deflate and keeps it even when larger. The strategy is valid only for ZIP creation.
- WinZip AES AE-2 encryption is enabled by `--addpassword` (hidden, double
  confirmation) or `--password-file PATH` (UTF-8, removes one trailing LF/CRLF).
  Creation uses AES-256; passwords are never accepted in argv and the two
  sources are mutually exclusive. Encrypted entries use the selected Store or
  Deflate level without the "Deflate did not shrink" fallback and use a fresh
  random salt per file. Directories are not encrypted; zero-length files are
  encrypted with the normal overhead. The archive's central-directory names
  remain visible, as required by WinZip AES.
- The archive is written to a temporary file in the output directory and published only after success. Existing output requires `--overwrite`.
- ZIP64 is used automatically when sizes, offsets, or entry counts need it.
- `--reproducible` fixes entry timestamps to 1980-01-01 00:00:00 UTC. The default preserves each source file's modification time at ZIP's two-second DOS precision. It cannot be combined with encryption because each entry's salt (and therefore bytes) is random; that combination is a usage error.
- `--volume-size SIZE` creates a raw 7-Zip-style ZIP volume set:
  `-o out.zip` writes `out.zip.001`, `out.zip.002`, ...; every volume except the
  last is exactly SIZE bytes. SIZE accepts bytes or binary suffixes
  K/KB/KiB, M/MB/MiB, G/GB/GiB, T/TB/TiB (1024-based); only 7z/ZIP creation
  accepts it. Read commands must name `out.zip.001`; contiguous volumes are
  concatenated, missing gaps and trailing extra volumes are rejected, and no
  recovery volumes exist. ZIP central-directory offsets are offsets in the
  concatenated logical stream. WinZip AES encryption, ZIP64 and name-encoding
  options combine with volumes; publication is per-volume rather than a
  whole-set transaction.
- Only executable bits and the regular/directory type are stored in Unix attributes; owner, group, ACL, extended-attribute, setuid, setgid, and sticky metadata are not stored.

## Extract

- The destination directory must already exist. Default behavior never replaces an existing regular file or directory conflict; use `--overwrite` only when you mean it.
- ZIP entry names are validated before any output is committed. Absolute paths, `..`, backslash-separated names, NUL/control/Windows-reserved names, duplicate entry paths, and special-file entries are rejected. Unix symbolic-link entries (mode `0120000`) are accepted for read/extract as described below.
- Every regular file is decompressed into an exclusive temporary file, checked against the declared size and CRC-32, then committed atomically. A checksum, size, truncation, cancellation, or write failure removes that temporary file and does not publish the destination.
- Unix symbolic links store their relative target as the entry payload. The payload is CRC/size verified, decoded strictly as UTF-8, validated as a relative path without `..`/absolute components, and bounded by the profile path limit; extraction creates the link through the confined destination layer without following it. `test` decodes and validates symlink targets too. Windows requires the already-materialized target type and fails strictly when unavailable (no copy fallback); `--overwrite` only replaces an existing regular file. Creation from host symbolic links, and creation of ZIP symbolic-link entries, remain unsupported.
- ZIP AES payloads are decrypted after the AES extra field (0x9901) validates
  the strength and actual compression method. The reader supports AES-128/192/
  256 and both AE-1 (CRC check after decompression) and AE-2 (zero CRC in the
  header; HMAC-SHA1 authentication code is verified). `list`/`info` show names
  without a password; `test`/`extract` prompt with hidden input when encrypted
  entries are present, or use `--password-file`. A wrong password is
  `bad-password`; missing/non-interactive input is `password-required`; there
  is no automatic retry. ZipCrypto and PKWARE strong encryption remain rejected
  as unsupported.
- `--password-file` follows the same contract as the 7z guide: UTF-8, exactly
  one trailing LF/CRLF removed, empty result rejected, and the password is
  never accepted in argv.
- Extracted files receive safe permissions (owner read/write plus stored executable bits on Unix) and their stored modification time. Directory modification times are restored after all entries are extracted; directory modes are restored as owner rwx plus stored executable bits on Unix, never group/world read/write bits.
- Integrity is not authenticity: CRC-32 detects accidental corruption and some malformed data, not deliberate tampering. WinZip AES adds an HMAC-SHA1-80 authentication code over ciphertext; ZipCrypto, signing and header/name encryption are not supported.

## Legacy filename encodings

ZIP names with the UTF-8 flag (general-purpose bit 11) are always decoded as
strict UTF-8. For names **without** that flag, the default remains the fixed
CP437 table. If an archive was produced by an older tool using another legacy
encoding, pass an explicit override:

```sh
rnarchive list --zip-name-encoding gbk legacy.zip
rnarchive extract --zip-name-encoding gb18030 legacy.zip
```

Accepted encodings are:

```text
cp437
utf-8
gb18030
gbk
big5
shift_jis
euc-kr
windows-1252
```

- The option is read-only and valid only for ZIP commands (`list`, `info`,
  `test`, `extract`); using it on a 7z or tar-family archive or with an unknown
  encoding is a usage error. RAR still reports `unsupported-feature` before the
  option is considered.
- It affects only the interpretation of entry names. File contents are
  decompressed as raw bytes and are never transcoded.
- `utf-8` is useful for an unmarked ZIP that actually contains UTF-8 names;
  decoding is strict, so malformed bytes fail with `corrupt-data` rather than
  being replaced or guessed.
- The option never overrides a set UTF-8 flag. A ZIP Unicode Path extra field
  without the UTF-8 flag is still rejected as unsupported.
- After decoding, the usual path-safety rules apply again: absolute paths,
  `..`, backslashes, NUL/control characters, Windows-reserved names, duplicate
  normalized paths and limits are checked on the decoded names.
- No automatic encoding detection is performed. The tar name-encoding option
  is not part of this ZIP-only feature yet.

## Accepted and rejected ZIP features

- Accepted methods: Store (0) and Deflate (8), including streamed Deflate written with data descriptors; AES method 99 with 0x9901 metadata wrapping those methods.
- Accepted features: ZIP64, UTF-8 names, legacy CP437 names without the UTF-8 flag (or an explicit whitelisted legacy encoding), regular files, directories, Unix symbolic links (read/extract), arbitrary comments, WinZip AES AE-1/AE-2 payload encryption (AES-128/192/256 read; AES-256 AE-2 create).
- Rejected with an explicit error: ZipCrypto/non-AES encryption, PKWARE strong-encryption flags/extra fields, multi-disk archives, SFX/prefixed archives (non-zero ZIP start offset), Deflate64 and all other methods, unknown security/patching flags, local/central-header conflicts, overlapping or out-of-range data, special entries, and duplicate or unsafe entry paths.
- Not supported in this slice: modifying existing archives in place, streaming an archive from standard input or to standard output, and formats other than ZIP.

## Resource behavior

The core applies entry-count, name/path-length, per-entry-size, total-size, and memory-budget checks before extraction. Decompression is streamed with fixed-size buffers and checks actual output against declared sizes. It does not call `fsync`, does not give whole-archive transaction guarantees, and does not automatically delete files already committed if a later entry fails.

## Exit behavior

- `0` success; `1` runtime failure; `2` invalid command usage.
- Errors are written to standard error as `rnarchive: [error-code] message`.
- `list` and `info` write human-readable text to standard output. `test` prints a short verification summary on success. `create` and `extract` are silent on success.
