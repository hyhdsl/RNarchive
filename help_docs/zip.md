# ZIP Usage and Limits

> **Planned, not yet available:** WinZip AES AE-2 encryption and split ZIP
> volumes (`.zip.001` series) are planned for the delayed v0.1.0 scope. This
> guide describes current behavior; see the [roadmap](roadmap.md).

RNarchive supports ZIP archives alongside 7z and the tar family. This is an early preview slice, not a complete archive manager.

## Commands

```sh
rnarchive create [-t zip] -o ../out.zip [-l 0..9] [--reproducible] [--overwrite] <inputs...>
rnarchive extract [-C destination] [--overwrite] [--zip-name-encoding <encoding>] <archive.zip>
rnarchive list [--zip-name-encoding <encoding>] <archive.zip>
rnarchive info [--zip-name-encoding <encoding>] <archive.zip>
rnarchive test [--zip-name-encoding <encoding>] <archive.zip>
```

The archive format is detected from content, not from the filename. For `create`, the format is taken from `--format`, or inferred from `.zip` when omitted. Input paths must be relative to the current directory and must not contain `..`. The output parent directory must exist, and the output archive must not be inside an input directory or overwrite an input file.

## Create

- Recurses into directories, including hidden files and empty directories. Entries are written in deterministic path order.
- Regular files and directories are accepted. Symbolic links, devices, FIFOs, sockets, and other special inputs are rejected rather than followed. Hard-linked inputs are rejected on Unix where the link count is available.
- Default compression is Deflate level 6. `--level 0` stores every file. For levels 1–9, a file falls back to Store when Deflate does not make it smaller.
- The archive is written to a temporary file in the output directory and published only after success. Existing output requires `--overwrite`.
- ZIP64 is used automatically when sizes, offsets, or entry counts need it.
- `--reproducible` fixes entry timestamps to 1980-01-01 00:00:00 UTC. The default preserves each source file's modification time at ZIP's two-second DOS precision.
- Only executable bits and the regular/directory type are stored in Unix attributes; owner, group, ACL, extended-attribute, setuid, setgid, and sticky metadata are not stored.

## Extract

- The destination directory must already exist. Default behavior never replaces an existing regular file or directory conflict; use `--overwrite` only when you mean it.
- ZIP entry names are validated before any output is committed. Absolute paths, `..`, backslash-separated names, NUL/control/Windows-reserved names, duplicate entry paths, symbolic-link entries, and special-file entries are rejected.
- Every regular file is decompressed into an exclusive temporary file, checked against the declared size and CRC-32, then committed atomically. A checksum, size, truncation, cancellation, or write failure removes that temporary file and does not publish the destination.
- Extracted files receive safe permissions (owner read/write plus stored executable bits on Unix) and their stored modification time. Directory modification times are restored after all entries are extracted; directory group/world permission bits are not restored yet.
- Integrity is not authenticity: CRC-32 detects accidental corruption and some malformed data, not deliberate tampering. ZIP signing and encryption are not supported.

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

- Accepted methods: Store (0) and Deflate (8), including streamed Deflate written with data descriptors.
- Accepted features: ZIP64, UTF-8 names, legacy CP437 names without the UTF-8 flag (or an explicit whitelisted legacy encoding), regular files, directories, arbitrary comments.
- Rejected with an explicit error: encryption/strong-encryption flags and extra fields, multi-disk archives, SFX/prefixed archives (non-zero ZIP start offset), Deflate64 and all other methods, unknown security/patching flags, local/central-header conflicts, overlapping or out-of-range data, link/special entries, and duplicate or unsafe entry paths.
- Not supported in this slice: splitting archives, modifying existing archives in place, streaming an archive from standard input or to standard output, and formats other than ZIP.

## Resource behavior

The core applies entry-count, name/path-length, per-entry-size, total-size, and memory-budget checks before extraction. Decompression is streamed with fixed-size buffers and checks actual output against declared sizes. It does not call `fsync`, does not give whole-archive transaction guarantees, and does not automatically delete files already committed if a later entry fails.

## Exit behavior

- `0` success; `1` runtime failure; `2` invalid command usage.
- Errors are written to standard error as `rnarchive: [error-code] message`.
- `list` and `info` write human-readable text to standard output. `test` prints a short verification summary on success. `create` and `extract` are silent on success.
