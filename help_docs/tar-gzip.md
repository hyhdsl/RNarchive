# tar and tar.gz Usage and Limits

RNarchive supports raw tar and gzip-compressed tar (`.tar.gz` / `.tgz`) alongside ZIP, the other tar wrappers, and [standalone single-file gzip](gzip.md). This is still an early preview; do not rely on it as a backup tool. See [tar.bz2 usage](tar-bz2.md) and [tar.xz usage](tar-xz.md) for those wrappers.

## Commands

```sh
rnarchive create [-t tar] -o ../out.tar [--reproducible] [--overwrite] <inputs...>
rnarchive create [-t tar.gz] -o ../out.tar.gz [-l 0..9] [--reproducible] [--overwrite] <inputs...>
rnarchive extract [-C destination] [--overwrite] <archive>
rnarchive list <archive>
rnarchive info <archive>
rnarchive test <archive>
```

Formats are detected from content, not from the filename. A gzip magic starts the tar.gz reader; `BZh` starts the tar.bz2 reader; XZ magic starts the tar.xz reader; ZIP signatures select ZIP; 7z magic selects the 7z reader; other inputs are tried as tar. Creation uses `--format`, or infers `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tar.xz`, or `.txz` (7z is also supported; see [7z usage](sevenz.md)). Explicit `-t` is authoritative.

Input paths must be relative to the current directory and must not contain `..`. The output parent directory must exist, and the output archive must not be inside an input directory or overwrite an input file. The destination directory for extraction must already exist.

## tar creation

- Raw tar has no compression. Passing `--level` with `-t tar` is a usage error.
- Regular files and directories are accepted, including hidden files and empty directories. Inputs are traversed in deterministic path-byte order.
- On Unix raw filename bytes are retained; on Windows names must be valid UTF-8. Creation rejects NUL, control characters, separators inside components and special files. Relative host symbolic links without `..` are accepted and written as standard typeflag `2` entries; they are never followed during collection. Regular files that share a host hard link are accepted: the first archive-order member stores the payload and later members are written as standard typeflag `1` hard-link entries pointing at that stored path. A hard-linked file included alone is stored as an ordinary regular file.
- The writer uses ustar whenever possible and a finite PAX profile only when a field needs it: paths that cannot be split into ustar name/prefix fields, sizes beyond the ustar octal range, and negative, out-of-range, or sub-second modification times.
- Owners are stripped: uid/gid are 0 and user/group names are empty. File/directory type and the executable bit are stored; setuid/setgid/sticky and other permission bits are not retained.
- `--reproducible` fixes entry mtimes to 1980-01-01 00:00:00 UTC in addition to the fixed ownership and deterministic ordering. The default preserves source modification times, including nanoseconds via PAX when needed.
- The archive is written through the same temporary-file/commit layer as ZIP. Existing output requires `--overwrite`; the two zero end-of-archive blocks are written, with no extra padding.

## tar reading and extraction

- Accepted containers: ustar, GNU headers with GNU long names (`L`/`K` entries), and a tested PAX subset. Accepted per-file PAX keys: `path`, `linkpath`, `size`, `mtime` (nanoseconds), and ignored metadata keys `uid`, `gid`, `uname`, `gname`, `atime`, `ctime`, `comment`, `hdrcharset`. Global PAX headers are limited to ignored `comment`, `charset`, and `hdrcharset` keys.
- Hard-link entries (typeflag `1`) carry no data; their linkname (ustar field, PAX `linkpath`, or GNU `K`) must resolve to another regular file entry in the same archive. Targets are normalized with the same absolute/`..`/host-name rules; missing targets, directory targets, self-links and cycles fail with `policy-denied` rather than creating a host link. A target may appear later in the archive because extraction defers link creation until all regular files are committed.
- Symbolic-link entries (typeflag `2`) carry no data; their linkname (ustar field, PAX `linkpath`, or GNU `K`) is normalized with the same absolute/`..`/host-name rules and is stored as a target relative to the link's parent. Extraction creates the link without following it. Linux creates the link even when the target is not present yet; Windows requires the target to already materialize as a regular file or directory and otherwise fails strictly (no copy fallback). Creation from host relative symbolic links is supported for tar-family archives; absolute/`..` targets are rejected at collection time.
- Rejected: GNU sparse entries and sparse PAX keywords, devices, FIFOs, sockets, unknown typeflags, unknown PAX keywords (including vendor/xattr keys), and conflicting PAX/GNU names.
- Zero padding between entries and after the two zero end-of-archive blocks is accepted. A missing second zero block, truncated blocks/data, invalid checksums, non-zero trailing data, and trailing zero padding beyond 64 MiB are rejected.
- Entry names are validated before each entry is written. Absolute paths, `..`, NUL, duplicate normalized paths, and names rejected by the host path policy (including Windows reserved names and backslashes on Windows) are rejected. A leading `./` is normalized; `./` root directory markers are ignored.
- Regular files are streamed into the same exclusive temporary file/commit layer as ZIP. Declared sizes, actual produced bytes, entry counts, name/path lengths, total bytes, PAX metadata (1 MiB cap), and memory budgets are checked. A later failure leaves previously committed files in place and reports `extraction incomplete after N committed files`.
- Hard links are created through the confined destination layer only after their target regular file exists; targets outside the root, missing/non-regular targets, cross-device hard-link failures, conflicts and unsupported filesystems fail the extraction strictly. There is no fallback that silently copies the file as an independent regular file. With `--overwrite`, an existing regular destination may be replaced by a temporary link + rename; directories/symlinks/special destinations and an existing link target that is not an archive regular file are rejected. Symbolic links use the same confined destination layer; an existing regular file is replaced only with `--overwrite`, and existing symlinks/directories are never followed or replaced.
- Extracted files receive safe Unix permissions (owner read/write plus stored executable bits) and stored modification times (nanoseconds where the filesystem supports them). Directory modification times are restored after all entries; directory modes are restored as owner rwx plus stored executable bits, never group/world read/write bits.
- `test` checks tar structure and stream readability only. Raw tar has no per-entry content checksum, so it cannot detect an arbitrary bit flip inside file data; tar.gz additionally relies on gzip's whole-stream CRC-32/ISIZE check. There is still no per-file checksum and CRC is not an authenticity mechanism.

## gzip / tar.gz

- Creation defaults to Deflate level 6; `--level 0..9` maps to the Deflate level (0 is a valid uncompressed Deflate stream). There is no Store fallback for gzip.
- Every gzip member header written by RNarchive has `MTIME=0`, no FNAME/FEXTRA/FCOMMENT/FHCRC, and OS=255 (unknown). The tar entries inside still carry their own times.
- Reading uses strict gzip members: standard FHCRC/FEXTRA/FNAME/FCOMMENT headers are accepted, header filename/time never determines output paths, concatenated gzip members are decoded as one tar stream, and trailing zero padding is accepted. Non-zero trailing bytes, invalid headers, CRC/ISIZE mismatches, and truncation fail with `corrupt-data`.
- `--reproducible` fixes tar entry metadata in addition to the always-fixed gzip header. Gzip output bytes are deterministic for the same inputs, level, and zlib-rs version; there is no promise of identical compressed bytes across different tool versions.

## Not yet supported

- encryption/signatures, multi-volume archives, special entries, sparse tar, xattrs/ACLs, and archive modification.
- Directory group/world read/write permission bits and whole-archive rollback are not restored or promised.
- tar `test` cannot detect arbitrary content corruption; compressed tar wrappers
  check whole-stream CRCs only. Use ZIP when per-entry CRC validation is needed.

RAR support is deferred out of the v0.1.0 scope and is only a future candidate; RAR input currently returns `unsupported-feature`.
