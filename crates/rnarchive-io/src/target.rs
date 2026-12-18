// SPDX-License-Identifier: GPL-3.0-or-later

//! Confined destination-directory operations.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::IoError;
use crate::IoErrorKind;
use crate::io_error;
use crate::path::SafePath;
use crate::pending::PendingFile;
use crate::policy_error;
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt, OpenOptionsMaybeDirExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, Metadata, OpenOptions};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const MAX_TEMP_ATTEMPTS: u32 = 64;

/// A handle to an existing, user-selected destination directory.
///
/// All entry paths are resolved relative to this handle through the
/// capability-based API in `cap-std`. The methods below additionally refuse to
/// traverse or replace symbolic links or non-regular special files.
#[derive(Debug)]
pub struct TargetDir {
    root: Dir,
}

impl TargetDir {
    /// Opens an existing directory as the confined destination root.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, IoError> {
        let dir = Dir::open_ambient_dir(root.as_ref(), ambient_authority())
            .map_err(|error| io_error("failed to open destination root", error))?;
        Ok(Self { root: dir })
    }

    /// Creates every directory component of `path` without following links.
    ///
    /// Existing directories are accepted. A symlink/reparse point, file, or
    /// other non-directory in any component is rejected.
    pub fn create_dir_all(&self, path: &SafePath) -> Result<(), IoError> {
        let mut current = self
            .root
            .try_clone()
            .map_err(|error| io_error("failed to clone destination root handle", error))?;
        for component in path.components() {
            current = open_or_create_child_dir(&current, component)?;
        }
        Ok(())
    }

    /// Starts an exclusive temporary file for a regular-file destination.
    ///
    /// Missing parent directories are created safely. Unless `overwrite` is
    /// true, any existing destination entry is a conflict. Symlinks/reparse
    /// points and non-regular destinations are rejected even when `overwrite`
    /// is true. The returned [`PendingFile`] must be committed explicitly;
    /// dropping it without committing removes the temporary file.
    pub fn create_file(&self, path: &SafePath, overwrite: bool) -> Result<PendingFile, IoError> {
        let components = path.raw_components();
        let (file_name, parent_components) = components
            .split_last()
            .ok_or_else(|| policy_error("a file path must contain a file name"))?;

        let mut parent = self
            .root
            .try_clone()
            .map_err(|error| io_error("failed to clone destination root handle", error))?;
        for component in parent_components {
            parent = open_or_create_child_dir(&parent, component)?;
        }

        check_file_destination(&parent, file_name, overwrite)?;

        for _ in 0..MAX_TEMP_ATTEMPTS {
            let serial = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_name =
                OsString::from(format!(".rnarchive-{}-{serial}.tmp", std::process::id()));
            let file = open_exclusive_temp(&parent, &temp_name);
            match file {
                Ok(file) => {
                    let tracked_parent = parent.try_clone().map_err(|error| {
                        io_error("failed to clone destination parent handle", error)
                    })?;
                    return Ok(PendingFile::new(
                        tracked_parent,
                        temp_name,
                        file_name.to_os_string(),
                        overwrite,
                        file,
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(io_error("failed to create exclusive temporary file", error));
                }
            }
        }

        Err(IoError::new(
            IoErrorKind::Io,
            "failed to allocate a unique temporary file name",
        ))
    }
}

fn open_exclusive_temp(parent: &Dir, name: &OsStr) -> io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    parent
        .open_with(name, &options)
        .map(cap_std::fs::File::into_std)
}

fn open_or_create_child_dir(parent: &Dir, name: &OsStr) -> Result<Dir, IoError> {
    match parent.symlink_metadata(name) {
        Ok(metadata) => {
            check_existing_dir(&metadata)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match parent.create_dir(name) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(io_error("failed to create destination directory", error));
                }
            }
            let metadata = parent.symlink_metadata(name).map_err(|error| {
                io_error("failed to inspect created destination directory", error)
            })?;
            check_existing_dir(&metadata)?;
        }
        Err(error) => {
            return Err(io_error(
                "failed to inspect destination path component",
                error,
            ));
        }
    }

    open_dir_no_follow(parent, name)
        .map_err(|error| io_error("failed to open destination directory", error))
}

fn check_existing_dir(metadata: &Metadata) -> Result<(), IoError> {
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(policy_error(
            "refusing to follow a symbolic link or reparse point in the destination path",
        ));
    }
    if !file_type.is_dir() {
        return Err(IoError::new(
            IoErrorKind::AlreadyExists,
            "a destination path component exists but is not a directory",
        ));
    }
    Ok(())
}

fn open_dir_no_follow(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .follow(FollowSymlinks::No)
        .maybe_dir(true);
    let file = parent.open_with(name, &options)?;
    Dir::reopen_dir(&file)
}

fn check_file_destination(parent: &Dir, name: &OsStr, overwrite: bool) -> Result<(), IoError> {
    match parent.symlink_metadata(name) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                return Err(policy_error(
                    "refusing to replace a symbolic link or reparse point",
                ));
            }
            if file_type.is_dir() {
                return Err(IoError::new(
                    IoErrorKind::AlreadyExists,
                    "destination file path already exists as a directory",
                ));
            }
            if !file_type.is_file() {
                return Err(policy_error(
                    "refusing to replace a non-regular destination file",
                ));
            }
            if !overwrite {
                return Err(IoError::new(
                    IoErrorKind::AlreadyExists,
                    "destination file already exists",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("failed to inspect destination file", error)),
    }
}
