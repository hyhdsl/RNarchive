// SPDX-License-Identifier: GPL-3.0-or-later

//! Filesystem input collection and output-path safety for archive creation.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use crate::{EntryKind, ErrorCode, Limits, RnError};

/// A validated input for archive creation.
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

/// Collects regular files and directories from relative input paths.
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
    let cwd = std::env::current_dir().map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to read current directory: {error}"),
        )
    })?;
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for input in inputs {
        let prefix = normalize_input(input)?;
        let fs_path = match &prefix {
            Some(prefix) => cwd.join(prefix_to_fs(prefix)),
            None => cwd.clone(),
        };
        collect_path(&fs_path, prefix.as_deref(), limits, &mut entries, &mut seen)?;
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

fn normalize_input(input: &Path) -> Result<Option<String>, RnError> {
    if input.as_os_str().is_empty() {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "input path must not be empty",
        ));
    }
    let mut parts = Vec::new();
    for component in input.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => {
                let name = name.to_str().ok_or_else(|| {
                    RnError::new(
                        ErrorCode::PolicyDenied,
                        "ZIP entry names must be valid UTF-8",
                    )
                })?;
                validate_component(name)?;
                parts.push(name.to_owned());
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
    Ok(if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    })
}

fn prefix_to_fs(prefix: &str) -> PathBuf {
    prefix.split('/').collect()
}

fn validate_component(name: &str) -> Result<(), RnError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(char::is_control)
    {
        return Err(RnError::new(
            ErrorCode::PolicyDenied,
            "input name cannot be represented portably in a ZIP archive",
        ));
    }
    Ok(())
}

fn collect_path(
    fs_path: &Path,
    stored: Option<&str>,
    limits: &Limits,
    entries: &mut Vec<SourceEntry>,
    seen: &mut HashSet<String>,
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
                SourceEntry {
                    stored_path: stored.to_owned(),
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
            let name = name.to_str().ok_or_else(|| {
                RnError::new(
                    ErrorCode::PolicyDenied,
                    "ZIP entry names must be valid UTF-8",
                )
            })?;
            validate_component(name)?;
            children.push((name.to_owned(), child.path()));
        }
        children.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
        for (name, path) in children {
            let child_stored = match stored {
                Some(stored) => format!("{stored}/{name}"),
                None => name,
            };
            collect_path(&path, Some(&child_stored), limits, entries, seen)?;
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
        SourceEntry {
            stored_path: stored.to_owned(),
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
    entry: SourceEntry,
    limits: &Limits,
    entries: &mut Vec<SourceEntry>,
    seen: &mut HashSet<String>,
) -> Result<(), RnError> {
    let count = entries.len() as u64 + 1;
    limits.check_entries(count)?;
    let name_len = entry.stored_path.len() as u64;
    limits.check_name_bytes(name_len)?;
    let components = entry.stored_path.split('/').count() as u64;
    limits.check_path(name_len, components)?;
    if !seen.insert(entry.stored_path.clone()) {
        return Err(RnError::new(
            ErrorCode::AlreadyExists,
            format!("duplicate archive path '{}'", entry.stored_path),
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
