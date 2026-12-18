// SPDX-License-Identifier: GPL-3.0-or-later

//! Filesystem input collection and output-path safety for archive creation.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use crate::{EntryKind, ErrorCode, Limits, RnError};

/// A validated input for ZIP creation.
#[derive(Debug, Clone)]
pub struct SourceEntry {
    pub(crate) stored_path: String,
    pub(crate) kind: EntryKind,
    pub(crate) fs_path: PathBuf,
    pub(crate) size: u64,
    pub(crate) modified: Option<SystemTime>,
    pub(crate) executable: bool,
}

impl SourceEntry {
    /// Returns the normalized archive path, without a trailing slash.
    pub fn stored_path(&self) -> &str {
        &self.stored_path
    }

    /// Returns whether this source is a regular file or directory.
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Returns the declared size in bytes (zero for directories).
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// A validated input for tar creation, retaining raw filename bytes.
#[derive(Debug, Clone)]
pub struct TarSourceEntry {
    pub(crate) stored_path: Vec<u8>,
    pub(crate) kind: EntryKind,
    pub(crate) fs_path: PathBuf,
    pub(crate) size: u64,
    pub(crate) modified: Option<SystemTime>,
    pub(crate) executable: bool,
}

impl TarSourceEntry {
    /// Returns the normalized archive path bytes, without a trailing slash.
    pub fn stored_path_bytes(&self) -> &[u8] {
        &self.stored_path
    }

    /// Returns whether this source is a regular file or directory.
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Returns the declared size in bytes (zero for directories).
    pub const fn size(&self) -> u64 {
        self.size
    }
}

#[derive(Debug, Clone)]
struct RawSourceEntry {
    stored_path: Vec<u8>,
    kind: EntryKind,
    fs_path: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
    executable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamePolicy {
    ZipUtf8,
    TarRaw,
}

/// Collects regular files and directories from relative input paths for ZIP.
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
    let raw = collect_raw(inputs, limits, NamePolicy::ZipUtf8)?;
    raw.into_iter()
        .map(|entry| {
            let stored_path = String::from_utf8(entry.stored_path).map_err(|_| {
                RnError::new(
                    ErrorCode::PolicyDenied,
                    "ZIP entry names must be valid UTF-8",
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
/// rejected. Hidden files, empty directories, links, special files, duplicate
/// paths, and output-path safety follow the same rules as [`collect_sources`].
pub fn collect_tar_sources(
    inputs: &[PathBuf],
    limits: &Limits,
) -> Result<Vec<TarSourceEntry>, RnError> {
    collect_raw(inputs, limits, NamePolicy::TarRaw).map(|raw| {
        raw.into_iter()
            .map(|entry| TarSourceEntry {
                stored_path: entry.stored_path,
                kind: entry.kind,
                fs_path: entry.fs_path,
                size: entry.size,
                modified: entry.modified,
                executable: entry.executable,
            })
            .collect()
    })
}

fn collect_raw(
    inputs: &[PathBuf],
    limits: &Limits,
    policy: NamePolicy,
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
            &mut entries,
            &mut seen,
        )?;
    }
    Ok(entries)
}

/// Ensures an output archive path is not inside an input directory and does
/// not overwrite an input file.
///
/// The output's parent directory must exist. The output file itself may or may
/// not exist. Path comparisons use canonicalized input paths and the
/// canonicalized output parent, with case folding on Windows.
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
        let canonical_input = fs::canonicalize(input).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!(
                    "failed to resolve input path '{}': {error}",
                    input.display()
                ),
            )
        })?;
        let metadata = fs::metadata(&canonical_input).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!(
                    "failed to inspect input path '{}': {error}",
                    input.display()
                ),
            )
        })?;
        if metadata.is_dir() {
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

fn raw_path_to_fs(path: &[u8]) -> PathBuf {
    path.split(|&byte| byte == b'/')
        .map(os_bytes_to_os_str)
        .collect()
}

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
fn os_bytes_to_os_str(bytes: &[u8]) -> &std::ffi::OsStr {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::OsStr::from_bytes(bytes)
}

#[cfg(not(unix))]
fn os_bytes_to_os_str(bytes: &[u8]) -> &std::ffi::OsStr {
    std::ffi::OsStr::new(std::str::from_utf8(bytes).unwrap_or(""))
}

fn validate_component(bytes: &[u8], policy: NamePolicy) -> Result<(), RnError> {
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

fn collect_path(
    fs_path: &Path,
    stored: Option<&[u8]>,
    limits: &Limits,
    policy: NamePolicy,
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
        return Err(RnError::new(
            ErrorCode::PolicyDenied,
            "symbolic links are not accepted as archive inputs",
        ));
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
            collect_path(&path, Some(&child_stored), limits, policy, entries, seen)?;
        }
        return Ok(());
    }
    if !file_type.is_file() {
        return Err(RnError::new(
            ErrorCode::PolicyDenied,
            "only regular files and directories are accepted as archive inputs",
        ));
    }
    if has_multiple_links(&metadata) {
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
        },
        limits,
        entries,
        seen,
    )
}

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
fn is_executable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_metadata: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn has_multiple_links(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink() > 1
}

#[cfg(not(unix))]
fn has_multiple_links(_metadata: &std::fs::Metadata) -> bool {
    false
}

#[cfg(windows)]
fn comparison_key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

#[cfg(not(windows))]
fn comparison_key(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
