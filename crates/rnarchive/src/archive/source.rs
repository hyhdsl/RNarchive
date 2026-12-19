// SPDX-License-Identifier: GPL-3.0-or-later

//! Filesystem input collection and output-path safety for archive creation.
//!
//! # Why this is shared
//!
//! ZIP, 7z and tar have different name encodings, but they must agree on the
//! security-relevant parts of creation: which inputs are accepted, how the
//! traversal is ordered, how links/special files are refused, how limits are
//! charged, and where the output archive may be placed. This module therefore
//! collects inputs into a format-neutral raw-byte representation first and
//! converts only the archive name to each format's policy.
//!
//! # Guarantees and limits
//!
//! - Inputs are interpreted relative to the process current directory at the
//!   time of collection; absolute paths and any `..` component are rejected.
//! - Directory children are sorted by raw name bytes, giving deterministic
//!   traversals independent of `read_dir` order. Inputs themselves are kept in
//!   caller order.
//! - Entries are collected with `symlink_metadata`; a symbolic link at any
//!   visited path is never followed. ZIP/7z reject symlink inputs; tar accepts
//!   them as Symlink entries only when their target is relative and has no
//!   `..`/absolute component. Special files are rejected.
//!   Regular files with more than one hard link are rejected for ZIP/7z on both
//!   Unix (`nlink`) and Windows (`GetFileInformationByHandle` through the
//!   `winx` compatibility dependency). Tar collection instead groups them by
//!   the same identity and emits one payload plus standard hard-link entries.
//! - Collection is a snapshot, not a lock: another process can still replace a
//!   source file after it is inspected. The format writers reopen the source,
//!   compare size/mtime before and after reading, and fail if the file changed.
//! - This layer never writes. The output path is checked for containment here;
//!   actual publication always goes through `rnarchive-io`'s temporary-file
//!   layer. The canonical-path check is advisory with respect to concurrent
//!   directory renames; the eventual `TargetDir` open provides the write
//!   confinement.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use crate::{EntryKind, ErrorCode, Limits, RnError};

/// A validated input for ZIP creation.
///
/// The stored path is UTF-8 with `/` separators, matching ZIP's name encoding
/// profile. Other fields are the snapshot used by the writer to re-check the
/// source and to restore mtime/executable metadata.
#[derive(Debug, Clone)]
pub struct SourceEntry {
    /// Normalized archive path without a trailing slash; UTF-8 for ZIP.
    pub(crate) stored_path: String,
    /// Whether this is a regular file or a directory.
    pub(crate) kind: EntryKind,
    /// Host filesystem path used to reopen/read the source; not an archive name.
    pub(crate) fs_path: PathBuf,
    /// Snapshot of the source size, zero for directories.
    pub(crate) size: u64,
    /// Snapshot of the source modification time when the OS provides it.
    pub(crate) modified: Option<SystemTime>,
    /// Whether any Unix execute bit was set at collection time.
    pub(crate) executable: bool,
}

impl SourceEntry {
    /// Returns the normalized archive path, without a trailing slash.
    ///
    /// This is the allocator-free view used by tests; the writer accesses the
    /// owned field directly within the crate.
    pub fn stored_path(&self) -> &str {
        &self.stored_path
    }

    /// Returns whether this source is a regular file or directory.
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Returns the snapshot size in bytes (zero for directories).
    ///
    /// The value is not revalidated by this accessor; the writer compares it
    /// with the reopened source and actual bytes read.
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// A validated input for tar creation, retaining raw filename bytes.
///
/// On Unix this can carry non-UTF-8 bytes from the host name; on Windows the
/// bytes are UTF-8. The tar writer decides between raw ustar fields and PAX
/// `path` (which requires UTF-8 for long names) and rejects an unrepresentable
/// combination before writing that entry.
#[derive(Debug, Clone)]
pub struct TarSourceEntry {
    /// Normalized archive path bytes without a trailing slash.
    pub(crate) stored_path: Vec<u8>,
    /// Whether this is a regular file, directory or symbolic link.
    pub(crate) kind: EntryKind,
    /// Host filesystem path used to reopen/read the source.
    pub(crate) fs_path: PathBuf,
    /// Snapshot of the source size, zero for directories.
    pub(crate) size: u64,
    /// Snapshot of the source modification time when available.
    pub(crate) modified: Option<SystemTime>,
    /// Whether any Unix execute bit was set at collection time.
    pub(crate) executable: bool,
    /// For a hard-link member of the input set, the stored path of the first
    /// occurrence in archive order. `None` means this is the primary regular
    /// entry (or an ordinary non-hard-linked file). Only tar creation populates
    /// this; ZIP and 7z still reject hard-linked inputs.
    pub(crate) hard_link_target: Option<Vec<u8>>,
    /// Relative symbolic-link target bytes, normalized without `.` segments.
    /// Only tar creation populates this; it is absent for other entries.
    pub(crate) symlink_target: Option<Vec<u8>>,
}

impl TarSourceEntry {
    /// Returns the normalized archive path bytes, without a trailing slash.
    ///
    /// These are archive-facing bytes, not a host path; on Unix they may contain
    /// non-UTF-8 data.
    pub fn stored_path_bytes(&self) -> &[u8] {
        &self.stored_path
    }

    /// Returns whether this source is a regular file or directory.
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Returns the snapshot size in bytes (zero for directories).
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// Format-neutral collected entry before conversion to a public archive name.
#[derive(Debug, Clone)]
struct RawSourceEntry {
    stored_path: Vec<u8>,
    kind: EntryKind,
    fs_path: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
    executable: bool,
    /// Host file identity when the regular file has more than one hard link.
    /// `None` means the file is not hard-linked or the host offers no stable
    /// identity. We only need identities to group multiply linked tar inputs.
    hard_link_identity: Option<FileIdentity>,
    /// Normalized relative symbolic-link target, only for Symlink entries.
    symlink_target: Option<Vec<u8>>,
}

/// Stable host identity for grouping hard-linked regular files.
///
/// Unix uses device + inode. Windows uses the volume serial number + file
/// index from `GetFileInformationByHandle` through `winx`. The identity is
/// used only within one collection run to choose the first archive member as
/// the regular target; it is never stored in an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileIdentity {
    first: u64,
    second: u64,
}

/// Which archive-name rules the raw collector should enforce for each component.
///
/// This affects only name acceptance and conversion; traversal, output-path
/// checks, link rejection, snapshot capture and limit charging are shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamePolicy {
    /// ZIP/7z names must be valid UTF-8 and use `/` separators; backslash and
    /// Unicode control characters are rejected on every host so the resulting
    /// archive has one unambiguous name interpretation.
    ZipUtf8,
    /// tar retains raw host bytes on Unix (excluding NUL, separators and
    /// ASCII/Unicode controls). On Windows names must be valid UTF-8 and pass
    /// the host-safe component rules, including backslash rejection.
    TarRaw,
}

/// Collects regular files and directories from relative input paths for ZIP/7z
/// (Unicode archive names).
///
/// Inputs must be relative to the current directory and must not contain
/// parent-directory components. Hidden files and empty directories are
/// included. Symlinks and special files are rejected rather than followed.
/// Stored paths are normalized with `/` separators and sorted deterministically.
///
/// # Errors
///
/// Returns `policy-denied` for unsafe or non-portable names, links, special
/// files, absolute inputs, or inputs containing `..`. Returns `already-exists`
/// for duplicate stored paths, `limit-exceeded` for resource limits, and
/// `io-error` when reading filesystem metadata or directories fails.
pub fn collect_sources(inputs: &[PathBuf], limits: &Limits) -> Result<Vec<SourceEntry>, RnError> {
    let raw = collect_raw(inputs, limits, NamePolicy::ZipUtf8, false, false)?;
    raw.into_iter()
        .map(|entry| {
            let stored_path = String::from_utf8(entry.stored_path).map_err(|_| {
                RnError::new(
                    ErrorCode::PolicyDenied,
                    "archive entry names must be valid UTF-8",
                )
            })?;
            Ok(SourceEntry {
                stored_path,
                kind: entry.kind,
                fs_path: entry.fs_path,
                size: entry.size,
                modified: entry.modified,
                executable: entry.executable,
            })
        })
        .collect()
}

/// Collects regular files and directories from relative input paths for tar.
///
/// On Unix, raw filename bytes are retained. On Windows, names must be valid
/// UTF-8. Control characters, NUL, and path separators inside components are
/// rejected. Hidden files, empty directories, special files, duplicate paths,
/// and output-path safety follow the same rules as [`collect_sources`].
/// Symbolic links are accepted as `Symlink` entries when their target is
/// relative and contains no `..`/absolute component; their targets are
/// normalized but never followed. Multiply linked regular files are accepted
/// here: the first archive-order occurrence is the primary, later occurrences
/// carry its stored path in `hard_link_target`.
pub fn collect_tar_sources(
    inputs: &[PathBuf],
    limits: &Limits,
) -> Result<Vec<TarSourceEntry>, RnError> {
    let raw = collect_raw(inputs, limits, NamePolicy::TarRaw, true, true)?;
    // The first archive-order occurrence of a multiply linked inode/identity
    // becomes the primary regular file; later occurrences become tar hard-link
    // entries pointing at that stored path. A hard-linked file included alone
    // is treated as a regular primary file.
    let mut primaries: HashMap<FileIdentity, Vec<u8>> = HashMap::new();
    let mut entries = Vec::with_capacity(raw.len());
    for entry in raw {
        let hard_link_target = if entry.kind == EntryKind::File {
            entry
                .hard_link_identity
                .and_then(|identity| match primaries.get(&identity) {
                    Some(target) => Some(target.clone()),
                    None => {
                        primaries.insert(identity, entry.stored_path.clone());
                        None
                    }
                })
        } else {
            None
        };
        entries.push(TarSourceEntry {
            stored_path: entry.stored_path,
            kind: entry.kind,
            fs_path: entry.fs_path,
            size: entry.size,
            modified: entry.modified,
            executable: entry.executable,
            hard_link_target,
            symlink_target: entry.symlink_target,
        });
    }
    Ok(entries)
}

/// Collects inputs once using the shared traversal and policy hooks for `policy`.
///
/// This is the single recursive implementation behind both public collectors;
/// keeping the policy as a parameter ensures ZIP/7z and tar cannot drift on link
/// rejection, hidden/empty-directory handling or limit accounting.
fn collect_raw(
    inputs: &[PathBuf],
    limits: &Limits,
    policy: NamePolicy,
    allow_hard_links: bool,
    allow_symlinks: bool,
) -> Result<Vec<RawSourceEntry>, RnError> {
    let cwd = std::env::current_dir().map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to read current directory: {error}"),
        )
    })?;
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for input in inputs {
        let prefix = normalize_input(input, policy)?;
        let fs_path = match &prefix {
            Some(prefix) => cwd.join(raw_path_to_fs(prefix)),
            None => cwd.clone(),
        };
        collect_path(
            &fs_path,
            prefix.as_deref(),
            limits,
            policy,
            allow_hard_links,
            allow_symlinks,
            &mut entries,
            &mut seen,
        )?;
    }
    Ok(entries)
}

/// Normalizes a host symbolic-link target for tar storage.
///
/// The target is intentionally restricted to a relative path with only normal
/// components. Absolute roots, Windows prefixes, parent components and empty
/// targets are rejected at collection time so a produced archive cannot carry
/// a link that the strict extraction policy would refuse.
fn normalize_symlink_target(target: &Path, policy: NamePolicy) -> Result<Vec<u8>, RnError> {
    let mut normalized = Vec::new();
    for component in target.components() {
        match component {
            Component::Normal(part) => {
                let bytes = os_str_to_bytes(part, policy)?;
                validate_component(&bytes, policy)?;
                if !normalized.is_empty() {
                    normalized.push(b'/');
                }
                normalized.extend_from_slice(&bytes);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RnError::new(
                    ErrorCode::PolicyDenied,
                    "symbolic-link targets must be relative and must not contain '..'",
                ));
            }
        }
    }
    if normalized.is_empty() {
        return Err(RnError::new(
            ErrorCode::PolicyDenied,
            "symbolic-link target must not be empty",
        ));
    }
    Ok(normalized)
}

/// Ensures an output archive path is not inside an input directory and does
/// not overwrite an input file.
///
/// The output's parent directory must exist. The output file itself may or may
/// not exist. Path comparisons use canonicalized input paths and the
/// canonicalized output parent, with case folding on Windows. Symbolic-link
/// inputs are compared by the link path itself, never by their target, so
/// dangling links can be archived without being followed here.
///
/// This prevents the output archive from being collected as one of its own
/// inputs (a self-including archive that grows forever) and prevents an
/// explicit `--overwrite` from destroying a source file. It compares the
/// *resolved* target, so `./dir/../dir/out.zip` is recognized as inside `dir`.
/// The check is intentionally conservative: an input directory always forbids
/// an output anywhere below it, even if that output would be harmless when the
/// directory is archived without recursive selection (the profile has no
/// selective-exclusion option yet). The check is not a lock; the actual write
/// still uses the capability-layer output path.
pub fn validate_output_path(output: &Path, inputs: &[PathBuf]) -> Result<(), RnError> {
    let file_name = output.file_name().ok_or_else(|| {
        RnError::new(
            ErrorCode::UsageError,
            "output archive path must include a file name",
        )
    })?;
    if output.as_os_str().is_empty() {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "output archive path must not be empty",
        ));
    }
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = fs::canonicalize(parent).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to resolve output parent directory: {error}"),
        )
    })?;
    let target = canonical_parent.join(file_name);
    let target_key = comparison_key(&target);

    for input in inputs {
        let link_metadata = fs::symlink_metadata(input).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!(
                    "failed to inspect input path '{}': {error}",
                    input.display()
                ),
            )
        })?;
        let canonical_input = if link_metadata.file_type().is_symlink() {
            let input_parent = input
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let input_parent = fs::canonicalize(input_parent).map_err(|error| {
                RnError::new(
                    ErrorCode::IoError,
                    format!(
                        "failed to resolve input parent path '{}': {error}",
                        input.display()
                    ),
                )
            })?;
            let name = input.file_name().ok_or_else(|| {
                RnError::new(
                    ErrorCode::PolicyDenied,
                    "input path must name a file, directory or symbolic link",
                )
            })?;
            input_parent.join(name)
        } else {
            fs::canonicalize(input).map_err(|error| {
                RnError::new(
                    ErrorCode::IoError,
                    format!(
                        "failed to resolve input path '{}': {error}",
                        input.display()
                    ),
                )
            })?
        };
        if link_metadata.is_dir() {
            let mut prefix = comparison_key(&canonical_input);
            if !prefix.ends_with(std::path::MAIN_SEPARATOR) {
                prefix.push(std::path::MAIN_SEPARATOR);
            }
            if target_key == comparison_key(&canonical_input) || target_key.starts_with(&prefix) {
                return Err(RnError::new(
                    ErrorCode::PolicyDenied,
                    "output archive must not be inside an input directory",
                ));
            }
        } else if target_key == comparison_key(&canonical_input) {
            return Err(RnError::new(
                ErrorCode::PolicyDenied,
                "output archive must not overwrite an input file",
            ));
        }
    }
    Ok(())
}

/// Normalizes a relative CLI input path into archive path bytes.
///
/// Returns `None` for a path that denotes the current directory itself (empty
/// input is rejected separately). Parent/root/prefix components are rejected
/// before any filesystem access, so `foo/../bar` and absolute paths never reach
/// traversal. `CurDir` components (`.`/leading `./`) are dropped and the
/// remaining validated components are joined with `/` regardless of host
/// separator.
fn normalize_input(input: &Path, policy: NamePolicy) -> Result<Option<Vec<u8>>, RnError> {
    if input.as_os_str().is_empty() {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "input path must not be empty",
        ));
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for component in input.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => {
                let bytes = os_str_to_bytes(name, policy)?;
                validate_component(&bytes, policy)?;
                parts.push(bytes);
            }
            Component::ParentDir => {
                return Err(RnError::new(
                    ErrorCode::PolicyDenied,
                    "input paths must not contain '..'",
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(RnError::new(
                    ErrorCode::PolicyDenied,
                    "input paths must be relative to the current directory",
                ));
            }
        }
    }
    if parts.is_empty() {
        Ok(None)
    } else {
        Ok(Some(join_bytes(&parts, b'/')))
    }
}

/// Joins validated byte components with `separator` into one pre-sized buffer.
///
/// The separator is `/` for archive paths; avoiding String operations is what
/// lets tar preserve non-UTF-8 Unix names.
fn join_bytes(parts: &[Vec<u8>], separator: u8) -> Vec<u8> {
    let total = parts.iter().map(Vec::len).sum::<usize>() + parts.len().saturating_sub(1);
    let mut joined = Vec::with_capacity(total);
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            joined.push(separator);
        }
        joined.extend_from_slice(part);
    }
    joined
}

/// Converts already-joined archive path bytes back into a relative host path
/// for the input side of collection.
///
/// Only used for CLI inputs that passed `normalize_input`; it does not validate.
/// The path is built from native components (on Unix this reconstructs raw
/// bytes; on Windows it uses UTF-8-derived text).
fn raw_path_to_fs(path: &[u8]) -> PathBuf {
    path.split(|&byte| byte == b'/')
        .map(os_bytes_to_os_str)
        .collect()
}

/// Converts one host path component into archive-name bytes according to
/// `policy`.
///
/// On Unix, `TarRaw` preserves the raw byte sequence; ZIP always requires valid
/// UTF-8 because ZIP has a defined Unicode name flag and no raw-name escape in
/// this profile. On non-Unix targets the OS string must be Unicode, so both
/// policies produce UTF-8 bytes. Failure is `policy-denied` rather than a lossy
/// replacement.
fn os_str_to_bytes(name: &std::ffi::OsStr, policy: NamePolicy) -> Result<Vec<u8>, RnError> {
    #[cfg(unix)]
    if policy == NamePolicy::TarRaw {
        use std::os::unix::ffi::OsStrExt;
        return Ok(name.as_bytes().to_vec());
    }
    #[cfg(not(unix))]
    let _ = policy;
    name.to_str()
        .map(|name| name.as_bytes().to_vec())
        .ok_or_else(|| {
            RnError::new(
                ErrorCode::PolicyDenied,
                "archive entry names must be valid UTF-8",
            )
        })
}

#[cfg(unix)]
/// Reconstructs a borrowed Unix `OsStr` from raw bytes without validation.
///
/// Callers only pass components that were already checked to be non-empty and
/// separator-free; `OsStrExt` itself permits any non-NUL bytes.
fn os_bytes_to_os_str(bytes: &[u8]) -> &std::ffi::OsStr {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::OsStr::from_bytes(bytes)
}

#[cfg(not(unix))]
/// Reconstructs a host `OsStr` from UTF-8 bytes for the Windows path builder.
///
/// Invalid UTF-8 should have been rejected by the policy before this helper is
/// reached; returning an empty string on the impossible case keeps this
/// function total without unsafe or panic on untrusted archive bytes.
fn os_bytes_to_os_str(bytes: &[u8]) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(std::str::from_utf8(bytes).unwrap_or(""))
}

/// Enforces format-level component rules before a name becomes an entry.
///
/// Shared rejections: empty/`.`/`..`, `/` inside a component, NUL, and ASCII
/// control bytes. For Unicode-decodable text, Unicode control characters are
/// also rejected. ZIP (and tar on Windows) additionally reject backslash and
/// require valid UTF-8; raw tar on Unix retains arbitrary non-control bytes.
///
/// Valid UTF-8 containing C1 controls is rejected, while arbitrary non-UTF-8
/// tar bytes remain acceptable on Unix. Platform-specific reserved names are
/// checked later by `SafePath` on the destination host, so cross-host policy
/// differences remain explicit.
fn validate_component(bytes: &[u8], policy: NamePolicy) -> Result<(), RnError> {
    // Format-neutral basic checks; `policy`-specific checks follow below.
    let invalid = bytes.is_empty()
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0)
        || bytes.iter().any(|&byte| byte.is_ascii_control());
    let invalid =
        invalid || (bytes.len() == 1 && bytes[0] == b'\\' && policy == NamePolicy::ZipUtf8);
    if invalid {
        return Err(RnError::new(
            ErrorCode::PolicyDenied,
            "input name cannot be represented portably in this archive format",
        ));
    }
    // ZIP always needs a lossless Unicode name; on Windows tar also needs it
    // because the host filesystem cannot round-trip arbitrary byte names.
    let require_unicode = policy == NamePolicy::ZipUtf8 || cfg!(windows);
    if let Ok(text) = std::str::from_utf8(bytes) {
        let unicode_control = text.chars().any(char::is_control);
        let backslash = policy == NamePolicy::ZipUtf8 || cfg!(windows);
        if unicode_control || (backslash && text.contains('\\')) {
            return Err(RnError::new(
                ErrorCode::PolicyDenied,
                "input name cannot be represented portably in this archive format",
            ));
        }
    } else if require_unicode {
        return Err(RnError::new(
            ErrorCode::PolicyDenied,
            "archive entry names must be valid UTF-8",
        ));
    }
    Ok(())
}

/// Recursively visits one input path, adding directories before their sorted
/// children and rejecting links/special files.
///
/// `stored` is `None` only for the implicit root when the caller supplied `.`;
/// that root itself is not emitted as an archive entry. Every visited path uses
/// `symlink_metadata` (not `metadata`) so a symbolic link is observed rather
/// than followed. `read_dir` names are sorted by raw bytes for a deterministic
/// archive regardless of filesystem enumeration order. Metadata is a snapshot
/// for later writer revalidation.
#[allow(clippy::too_many_arguments)]
fn collect_path(
    fs_path: &Path,
    stored: Option<&[u8]>,
    limits: &Limits,
    policy: NamePolicy,
    allow_hard_links: bool,
    allow_symlinks: bool,
    entries: &mut Vec<RawSourceEntry>,
    seen: &mut HashSet<Vec<u8>>,
) -> Result<(), RnError> {
    let metadata = fs::symlink_metadata(fs_path).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to inspect input '{}': {error}", fs_path.display()),
        )
    })?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        if !allow_symlinks {
            return Err(RnError::new(
                ErrorCode::PolicyDenied,
                "symbolic links are not accepted as archive inputs",
            ));
        }
        let stored = stored.ok_or_else(|| {
            RnError::new(
                ErrorCode::PolicyDenied,
                "input path must name a file, directory or symbolic link",
            )
        })?;
        let target = fs::read_link(fs_path).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!(
                    "failed to read symbolic-link target '{}': {error}",
                    fs_path.display()
                ),
            )
        })?;
        let symlink_target = normalize_symlink_target(&target, policy)?;
        return add_entry(
            RawSourceEntry {
                stored_path: stored.to_vec(),
                kind: EntryKind::Symlink,
                fs_path: fs_path.to_path_buf(),
                size: 0,
                modified: metadata.modified().ok(),
                executable: false,
                hard_link_identity: None,
                symlink_target: Some(symlink_target),
            },
            limits,
            entries,
            seen,
        );
    }
    if file_type.is_dir() {
        if let Some(stored) = stored {
            add_entry(
                RawSourceEntry {
                    stored_path: stored.to_vec(),
                    kind: EntryKind::Directory,
                    fs_path: fs_path.to_path_buf(),
                    size: 0,
                    modified: metadata.modified().ok(),
                    executable: false,
                    hard_link_identity: None,
                    symlink_target: None,
                },
                limits,
                entries,
                seen,
            )?;
        }
        let mut children = Vec::new();
        let read_dir = fs::read_dir(fs_path).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!(
                    "failed to read input directory '{}': {error}",
                    fs_path.display()
                ),
            )
        })?;
        for child in read_dir {
            let child = child.map_err(|error| {
                RnError::new(
                    ErrorCode::IoError,
                    format!("failed to read an input directory entry: {error}"),
                )
            })?;
            let name = child.file_name();
            let bytes = os_str_to_bytes(&name, policy)?;
            validate_component(&bytes, policy)?;
            children.push((bytes, child.path()));
        }
        children.sort_by(|left, right| left.0.cmp(&right.0));
        for (name, path) in children {
            let child_stored = match stored {
                Some(stored) => {
                    let mut combined = Vec::with_capacity(stored.len() + 1 + name.len());
                    combined.extend_from_slice(stored);
                    combined.push(b'/');
                    combined.extend_from_slice(&name);
                    combined
                }
                None => name,
            };
            collect_path(
                &path,
                Some(&child_stored),
                limits,
                policy,
                allow_hard_links,
                allow_symlinks,
                entries,
                seen,
            )?;
        }
        return Ok(());
    }
    if !file_type.is_file() {
        return Err(RnError::new(
            ErrorCode::PolicyDenied,
            "only regular files and directories are accepted as archive inputs",
        ));
    }
    let hard_link_identity = file_identity(fs_path, &metadata)?;
    if hard_link_identity.is_some() && !allow_hard_links {
        return Err(RnError::new(
            ErrorCode::PolicyDenied,
            "hard-linked files are not accepted as archive inputs",
        ));
    }
    let stored = stored.ok_or_else(|| {
        RnError::new(
            ErrorCode::PolicyDenied,
            "input path must name a file or directory",
        )
    })?;
    let modified = metadata.modified().ok();
    let executable = is_executable(&metadata);
    add_entry(
        RawSourceEntry {
            stored_path: stored.to_vec(),
            kind: EntryKind::File,
            fs_path: fs_path.to_path_buf(),
            size: metadata.len(),
            modified,
            executable,
            hard_link_identity,
            symlink_target: None,
        },
        limits,
        entries,
        seen,
    )
}

/// Validates one raw entry against limits and duplicate names, then appends it.
///
/// All limit checks happen before pushing, so a failed collection never returns a
/// partial entry list to the caller. Byte counts use the raw archive path with
/// `/` separators; component count counts separators plus one. The total-size
/// accumulation is checked for overflow before comparing with the configured
/// limit. Duplicate detection is by exact raw path (not case-folded) because
/// archive names are case-sensitive containers; host case collisions remain the
/// extraction layer's responsibility.
fn add_entry(
    entry: RawSourceEntry,
    limits: &Limits,
    entries: &mut Vec<RawSourceEntry>,
    seen: &mut HashSet<Vec<u8>>,
) -> Result<(), RnError> {
    let count = entries.len() as u64 + 1;
    limits.check_entries(count)?;
    let name_len = entry.stored_path.len() as u64;
    limits.check_name_bytes(name_len)?;
    let components = entry
        .stored_path
        .iter()
        .filter(|&&byte| byte == b'/')
        .count() as u64
        + 1;
    limits.check_path(name_len, components)?;
    if !seen.insert(entry.stored_path.clone()) {
        return Err(RnError::new(
            ErrorCode::AlreadyExists,
            format!(
                "duplicate archive path '{}'",
                String::from_utf8_lossy(&entry.stored_path)
            ),
        ));
    }
    // The generator recomputes the sum so the limit check covers this candidate
    // together with all previously accepted entries. This is quadratic in the
    // number of entries for the initial implementation; it is bounded by the
    // entry-count limit and can be replaced by a running counter later without
    // changing this validation order.
    let total = entries
        .iter()
        .try_fold(0_u64, |sum, existing| {
            sum.checked_add(existing.size).ok_or(())
        })
        .and_then(|sum| sum.checked_add(entry.size).ok_or(()))
        .map_err(|()| {
            RnError::new(
                ErrorCode::LimitExceeded,
                "total input size exceeds 64-bit range",
            )
        })?;
    limits.check_total_size(total)?;
    if entry.kind == EntryKind::File {
        limits.check_entry_size(entry.size)?;
    }
    entries.push(entry);
    Ok(())
}

#[cfg(unix)]
/// Reads whether the source is executable from its permission bits.
///
/// Any execute bit for user/group/other is treated as an executable source;
/// the archive stores only a single boolean, not the original permission mask.
fn is_executable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
/// Windows has no Unix execute bit; archive creation stores a non-executable
/// default for regular files.
fn is_executable(_metadata: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
/// Returns the identity of a multiply linked regular file on Unix.
///
/// A file with `nlink == 1` needs no grouping metadata and returns `None`.
/// Directories are never hard-link candidates here.
fn file_identity(
    _fs_path: &Path,
    metadata: &std::fs::Metadata,
) -> Result<Option<FileIdentity>, RnError> {
    use std::os::unix::fs::MetadataExt;
    Ok((metadata.nlink() > 1).then_some(FileIdentity {
        first: metadata.dev(),
        second: metadata.ino(),
    }))
}

#[cfg(windows)]
/// Returns the identity of a multiply linked regular file on Windows.
///
/// Stable `std::os::windows::fs::MetadataExt::number_of_links` is not available
/// on the project toolchain, so this reopens the already-inspected regular file
/// and queries its handle information through the safe `winx` wrapper. The
/// source-snapshot check remains the final guard against replacement races.
fn file_identity(
    fs_path: &Path,
    _metadata: &std::fs::Metadata,
) -> Result<Option<FileIdentity>, RnError> {
    let file = fs::File::open(fs_path).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!(
                "failed to inspect input links '{}': {error}",
                fs_path.display()
            ),
        )
    })?;
    let information = winx::winapi_util::file::information(file).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!(
                "failed to inspect input links '{}': {error}",
                fs_path.display()
            ),
        )
    })?;
    Ok((information.number_of_links() > 1).then_some(FileIdentity {
        first: information.volume_serial_number(),
        second: information.file_index(),
    }))
}

#[cfg(not(any(unix, windows)))]
/// Other targets have no stable file identity and use ordinary handling.
fn file_identity(
    _fs_path: &Path,
    _metadata: &std::fs::Metadata,
) -> Result<Option<FileIdentity>, RnError> {
    Ok(None)
}

#[cfg(windows)]
/// Produces a case-folded comparison key for Windows path containment checks.
///
/// Windows resolves names case-insensitively, so output/source comparisons must
/// treat `Dir/out.zip` and `dir/out.zip` alike. Lowercasing is intentionally
/// simple here because both paths come from the same host's canonicalization;
/// it is not used as an archive-name hash.
fn comparison_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

#[cfg(not(windows))]
/// Returns the host-rendered path for exact comparison on Unix.
fn comparison_key(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
