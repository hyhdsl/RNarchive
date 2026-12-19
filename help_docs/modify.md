# ZIP Modification (First Slice)

RNarchive can modify one existing ZIP archive into a new output archive
without writing to the source. This first slice supports **add**, **replace**
and **delete** for single-file, unencrypted ZIP archives using Store/Deflate
(including ZIP64 single-volume archives).

## Command

```text
rnarchive modify <archive> -o <output> [options]
  --add <INPUT>...             add a file or directory tree
  --replace <NAME>=<FILE>...   replace an existing regular-file entry
  --delete <NAME>...           delete an entry by decoded archive name
  -l, --level 0..=9            compression level for new entries (default 6)
  --zip-strategy auto|store|deflate
  --reproducible               fixed timestamps/normalised timestamps for new entries
  --overwrite                  replace an existing output path
  --zip-name-encoding <ENCODING>  source-name decoding for legacy names
  --json                       emit one JSON result object
```

`--add` uses the collected relative input path as the archive name (the same
rule as `create`); directories contribute their directory and child entries.
`--replace NAME=FILE` requires exactly one regular file and an existing
regular-file entry with that decoded name. `--delete NAME` matches the decoded
name; a directory name without its trailing `/` also matches its directory
entry. Deleting a directory entry does not recursively delete its children.

Operations are validated before any output is committed; conflicting or
duplicate operations, adds of existing names, missing replace/delete targets
and non-regular replacement targets are usage errors. New and replaced
entries use the ZIP writer's UTF-8 name profile; untouched legacy names keep
their original bytes and flags.

## Semantics and limits

- The source archive is read-only; the output is built in a same-directory
  temporary file and committed only after all validation and writing succeed.
- Unchanged entries are copied as raw local data and raw central-directory
  records, preserving compressed bytes, extra fields, attributes, timestamps,
  entry comments and the archive comment.
- `replace` appends a new local record and drops the old central record.
  `delete` drops the central record. **Old local data remains in the output**;
  the file normally does not shrink. This is logical deletion, not secure
  erase or physical compaction. A later compact/rewrite slice is separate.
- When all entries are deleted, the output is a canonical empty ZIP (only end
  records and the preserved archive comment).
- ZIP64 single-volume archives and outputs are supported; size/offset/end
  records use existing ZIP64 rules and are never approximated with 32-bit
  fields.
- Not supported in this slice: encrypted archives, split/multi-volume
  archives, SFX/prefixed archives, other compression methods, rename,
  compaction, archive conversion, comment editing, and creating or updating
  symbolic-link entries. Existing symbolic-link entries are preserved only
  when untouched.
- `--threads` is not accepted. `--overwrite` is required to replace an
  existing output; the source and output may be the same path only through the
  same temporary-file/commit path.
- Cancellation is checked while copying and appending; failure/cancellation
  leaves the source and any pre-existing output unchanged and does not publish
  a partial result.

## JSON result

```json
{"operation":"modify","format":"zip","entries":3,"added":1,"replaced":1,"deleted":1,"uncompressed_size":14}
```

The human-readable form reports the final entry count and the add/replace/delete
counts.
