// SPDX-License-Identifier: GPL-3.0-or-later

//! Confined destination-directory operations.
//!
//! `TargetDir` never joins an untrusted relative path onto an ambient string
//! and asks the OS to resolve it. It starts from an open capability handle to
//! the user-selected root, walks one validated component at a time with
//! `symlink_metadata`, and opens child directories with no-follow semantics.
//! Regular-file writes are published by [`PendingFile`] from the same parent
//! handle. This keeps archive extraction inside the selected directory and
//! turns symlink/reparse points into explicit policy errors.
//!
//! Two names are created inside the parent directory for each output file:
//! the hidden exclusive temporary name and the final leaf name. No user entry
//! path is ever used as a temporary name. `create_file` checks destination
//! policy before writing; publication re-checks the no-overwrite conflict
//! atomically through the [`PendingFile`] commit operation.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use crate::IoError;
use crate::IoErrorKind;
use crate::io_error;
use crate::path::SafePath;
use crate::pending::PendingFile;
use crate::policy_error;
use cap_fs_ext::{
    DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsMaybeDirExt, SystemTimeSpec,
};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, Metadata, OpenOptions};

/// Process-global serial used together with the process ID to name temporary
/// files; it only needs uniqueness, not security, because names are created
/// exclusively and collisions retry.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
/// Upper bound on retries when a global temporary serial collides with a
/// pre-existing name. Collisions are unexpected; failing after 64 attempts
/// avoids an unbounded loop under directory tampering.
const MAX_TEMP_ATTEMPTS: u32 = 64;

/// Classification of a destination path without following its final leaf.
///
/// Extraction conflict handling needs to distinguish a missing path from an
/// existing regular file while preserving the same no-follow boundary as
/// [`TargetDir::create_file`]. Symlinks/reparse points and special files are
/// reported separately and must never be treated as ordinary files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationStatus {
    /// No entry exists at the path (and its parent directories are absent or
    /// are real directories).
    Missing,
    /// A regular file exists at the path.
    File,
    /// A real directory exists at the path.
    Directory,
    /// A symbolic link or reparse point exists at the path; it is not followed.
    Symlink,
    /// A non-regular special entry exists at the path.
    Other,
}

/// Target type hint needed when creating symbolic links on Windows.
///
/// Unix symlink creation does not need this hint. Windows distinguishes file
/// and directory links, so callers must supply the type when it can be
/// determined; callers that cannot determine it must fail rather than guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymlinkKind {
    /// Link to a regular file.
    File,
    /// Link to a directory.
    Directory,
}

/// A handle to an existing, user-selected destination directory.
///
/// All entry paths are resolved relative to this handle through the
/// capability-based API in `cap-std`. The methods below additionally refuse to
/// traverse or replace symbolic links or non-regular special files.
///
/// The root itself is opened once with ambient authority because it is the
/// user-selected destination. Descendant operations use only the stored `Dir`
/// handle, so a rename/symlink swap of an ancestor outside the handle cannot
/// redirect traversal. The target directory must already exist; callers choose
/// it explicitly (the CLI's `-C`/default `.`).
#[derive(Debug)]
pub struct TargetDir {
    root: Dir,
}

impl TargetDir {
    /// Opens an existing directory as the confined destination root.
    ///
    /// This is the only operation that consumes an ambient path. It does not
    /// create the root; a caller that wants a new destination must create it
    /// explicitly before extraction. The returned handle is tied to the opened
    /// directory object, not to a name that can later be retargeted.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, IoError> {
        let dir = Dir::open_ambient_dir(root.as_ref(), ambient_authority())
            .map_err(|error| io_error("failed to open destination root", error))?;
        Ok(Self { root: dir })
    }

    /// Creates every directory component of `path` without following links.
    ///
    /// Existing directories are accepted. A symlink/reparse point, file, or
    /// other non-directory in any component is rejected.
    ///
    /// The walk is sequential from the root handle; each next child is opened
    /// relative to the previous child handle, so a path cannot escape through
    /// `..` or a link. The final component may be newly created; after
    /// creation its metadata is checked again before the no-follow open.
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

    /// Sets the modification time of an existing destination directory.
    ///
    /// Every component is opened without following symbolic links/reparse
    /// points, then the final directory handle (not an ambient path) receives
    /// the timestamp. This is intended for deferred directory metadata after
    /// all child entries have been committed. Missing directories, links and
    /// non-directory conflicts fail; this method never creates a directory.
    pub fn set_dir_modified_time(
        &self,
        path: &SafePath,
        modified: SystemTime,
    ) -> Result<(), IoError> {
        let mut current = self
            .root
            .try_clone()
            .map_err(|error| io_error("failed to clone destination root handle", error))?;
        for component in path.components() {
            current = open_existing_child_dir(&current, component)?;
        }
        current
            .set_mtime(
                Path::new("."),
                SystemTimeSpec::Absolute(cap_std::time::SystemTime::from_std(modified)),
            )
            .map_err(|error| io_error("failed to set destination directory time", error))
    }

    /// Sets permissions on an existing destination directory.
    ///
    /// The caller supplies a safe mode (never an archive's raw mode). Every
    /// component is opened without following symbolic links/reparse points and
    /// the final directory handle receives the mode, intended for deferred
    /// directory metadata after child entries are committed.
    #[cfg(unix)]
    pub fn set_dir_permissions(&self, path: &SafePath, mode: u32) -> Result<(), IoError> {
        use std::os::unix::fs::PermissionsExt;

        let mut current = self
            .root
            .try_clone()
            .map_err(|error| io_error("failed to clone destination root handle", error))?;
        for component in path.components() {
            current = open_existing_child_dir(&current, component)?;
        }
        current
            .set_permissions(
                Path::new("."),
                cap_std::fs::Permissions::from_std(std::fs::Permissions::from_mode(mode)),
            )
            .map_err(|error| io_error("failed to set destination directory permissions", error))
    }

    /// Starts an exclusive temporary file for a regular-file destination.
    ///
    /// Missing parent directories are created safely. Unless `overwrite` is
    /// true, any existing destination entry is a conflict. Symlinks/reparse
    /// points and non-regular destinations are rejected even when `overwrite`
    /// is true. The returned [`PendingFile`] must be committed explicitly;
    /// dropping it without committing removes the temporary file.
    ///
    /// # Temporary naming and retries
    ///
    /// The temporary name is `.rnarchive-<pid>-<serial>.tmp`, created with
    /// `create_new(true)` (and mode `0600` on Unix) in the destination's
    /// parent. The process ID plus a process-global atomic serial makes names
    /// unique within normal operation; if an unrelated or crashed process
    /// already holds that name, `AlreadyExists` retries up to
    /// `MAX_TEMP_ATTEMPTS` times. The destination is checked before
    /// allocation and then again at commit (atomically for no-overwrite).
    pub fn create_file(&self, path: &SafePath, overwrite: bool) -> Result<PendingFile, IoError> {
        // Split off the final leaf; every preceding component must be (or
        // become) a directory. SafePath guarantees at least one component.
        let components = path.raw_components();
        let (file_name, parent_components) = components
            .split_last()
            .ok_or_else(|| policy_error("a file path must contain a file name"))?;

        let mut parent = self
            .root
            .try_clone()
            .map_err(|error| io_error("failed to clone destination root handle", error))?;
        // Open/create parents through child handles only.
        for component in parent_components {
            parent = open_or_create_child_dir(&parent, component)?;
        }

        // Reject links/special entries and (unless overwriting) existing
        // regular files before creating a temporary file. The no-overwrite
        // conflict is re-checked atomically by PendingFile's hard-link commit.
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

    /// Creates an uncommitted scratch file in the root directory.
    ///
    /// Multi-volume creation first writes the complete archive into a hidden
    /// temporary file, then copies fixed-size slices into final volume
    /// destinations. The scratch file has no destination name and is never
    /// published; dropping the returned value removes it. This keeps the
    /// temporary archive inside the confined directory without inventing a
    /// visible intermediate filename.
    pub fn create_scratch_file(&self) -> Result<PendingFile, IoError> {
        for _ in 0..MAX_TEMP_ATTEMPTS {
            let serial = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_name =
                OsString::from(format!(".rnarchive-{}-{serial}.tmp", std::process::id()));
            let file = open_exclusive_temp(&self.root, &temp_name);
            match file {
                Ok(file) => {
                    let parent = self.root.try_clone().map_err(|error| {
                        io_error("failed to clone destination root handle", error)
                    })?;
                    return Ok(PendingFile::new(
                        parent,
                        temp_name.clone(),
                        temp_name,
                        false,
                        file,
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(io_error("failed to create exclusive scratch file", error));
                }
            }
        }
        Err(IoError::new(
            IoErrorKind::Io,
            "failed to allocate a unique scratch file name",
        ))
    }

    /// Classifies a confined destination path without following its final leaf.
    ///
    /// Existing parent components are traversed through capability handles;
    /// a missing parent means the destination is `Missing`. A symlink/reparse
    /// point or non-directory in a parent component is rejected exactly as it
    /// would be during extraction. The returned status is advisory: a
    /// subsequent `create_file`/hard-link operation still enforces the final
    /// policy atomically at publication time.
    pub fn destination_status(&self, path: &SafePath) -> Result<DestinationStatus, IoError> {
        let components = path.raw_components();
        let (file_name, parent_components) = components
            .split_last()
            .ok_or_else(|| policy_error("a destination path must contain a file name"))?;
        let mut parent = self
            .root
            .try_clone()
            .map_err(|error| io_error("failed to clone destination root handle", error))?;
        for component in parent_components {
            match parent.symlink_metadata(component) {
                Ok(metadata) => {
                    let file_type = metadata.file_type();
                    if file_type.is_symlink() || !file_type.is_dir() {
                        return Err(policy_error(
                            "a destination path component exists but is not a directory",
                        ));
                    }
                    parent = open_existing_child_dir(&parent, component)?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Ok(DestinationStatus::Missing);
                }
                Err(error) => {
                    return Err(io_error("failed to inspect destination path", error));
                }
            }
        }
        match parent.symlink_metadata(file_name) {
            Ok(metadata) => {
                let file_type = metadata.file_type();
                if file_type.is_symlink() {
                    Ok(DestinationStatus::Symlink)
                } else if file_type.is_file() {
                    Ok(DestinationStatus::File)
                } else if file_type.is_dir() {
                    Ok(DestinationStatus::Directory)
                } else {
                    Ok(DestinationStatus::Other)
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(DestinationStatus::Missing),
            Err(error) => Err(io_error("failed to inspect destination file", error)),
        }
    }

    /// Creates a symbolic link inside the destination root.
    ///
    /// `target` is the link's stored relative target, already validated by the
    /// archive layer; this method revalidates it through [`SafePath`] so a
    /// caller cannot introduce an absolute or parent-traversing target. The
    /// target is not resolved here and may refer to a path created later.
    ///
    /// `kind` is required on Windows to choose a file or directory symbolic
    /// link. Unix ignores it because the platform has a single symlink type.
    /// Creation uses capability handles and never follows the destination;
    /// conflicts follow the same regular-file-only overwrite policy as
    /// [`Self::create_file`]. The temporary-link + rename path for overwrite
    /// is only used for an existing regular file.
    pub fn symlink(
        &self,
        target: &Path,
        link: &SafePath,
        overwrite: bool,
        kind: SymlinkKind,
    ) -> Result<(), IoError> {
        let target = SafePath::parse(target)?;
        if target.as_path().is_absolute() {
            return Err(policy_error("symbolic-link target must be relative"));
        }
        let components = link.raw_components();
        let (link_name, parent_components) = components
            .split_last()
            .ok_or_else(|| policy_error("symbolic-link destination must contain a file name"))?;
        let mut parent = self
            .root
            .try_clone()
            .map_err(|error| io_error("failed to clone destination root handle", error))?;
        for component in parent_components {
            parent = open_or_create_child_dir(&parent, component)?;
        }
        check_file_destination(&parent, link_name, overwrite)?;
        if !overwrite {
            create_symlink(&parent, target.as_path(), link_name, kind)
                .map_err(|error| io_error("failed to create symbolic link", error))?;
            return Ok(());
        }
        for _ in 0..MAX_TEMP_ATTEMPTS {
            let serial = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_name =
                OsString::from(format!(".rnarchive-{}-{serial}.tmp", std::process::id()));
            match create_symlink(&parent, target.as_path(), &temp_name, kind) {
                Ok(()) => {
                    if let Err(error) = parent.rename(&temp_name, &parent, link_name) {
                        let _ = parent.remove_file(&temp_name);
                        return Err(io_error("failed to publish symbolic link", error));
                    }
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(io_error("failed to create temporary symbolic link", error));
                }
            }
        }
        Err(IoError::new(
            IoErrorKind::Io,
            "failed to allocate a unique symbolic-link temporary name",
        ))
    }

    /// Creates one host hard link inside the destination root.
    ///
    /// Both paths are normalized confined paths. The source must already exist
    /// as a regular file (not a symlink/reparse point or directory); its parent
    /// is opened without following links. The destination parent is created
    /// safely like [`Self::create_file`]. With `overwrite == false` the link is
    /// created directly and an existing destination is an atomic conflict;
    /// with `overwrite == true` a temporary hard link is created and renamed
    /// over an existing regular destination using the same publication rule as
    /// `PendingFile::commit`.
    ///
    /// Cross-device links and filesystems without hard-link support fail with
    /// `io-error`; this method never falls back to copying data.
    pub fn hard_link(
        &self,
        target: &SafePath,
        link: &SafePath,
        overwrite: bool,
    ) -> Result<(), IoError> {
        if target == link {
            return Err(policy_error(
                "hard-link destination must differ from its target",
            ));
        }
        let target_components = target.raw_components();
        let (target_name, target_parent_components) = target_components
            .split_last()
            .ok_or_else(|| policy_error("hard-link target must contain a file name"))?;
        let link_components = link.raw_components();
        let (link_name, link_parent_components) = link_components
            .split_last()
            .ok_or_else(|| policy_error("hard-link destination must contain a file name"))?;

        let mut target_parent = self
            .root
            .try_clone()
            .map_err(|error| io_error("failed to clone destination root handle", error))?;
        for component in target_parent_components {
            target_parent = open_existing_child_dir(&target_parent, component)?;
        }
        let metadata = target_parent
            .symlink_metadata(target_name)
            .map_err(|error| io_error("failed to inspect hard-link target", error))?;
        let target_type = metadata.file_type();
        if target_type.is_symlink() || !target_type.is_file() {
            return Err(policy_error(
                "hard-link target must be an existing regular file",
            ));
        }

        let mut link_parent = self
            .root
            .try_clone()
            .map_err(|error| io_error("failed to clone destination root handle", error))?;
        for component in link_parent_components {
            link_parent = open_or_create_child_dir(&link_parent, component)?;
        }
        check_file_destination(&link_parent, link_name, overwrite)?;

        if !overwrite {
            target_parent
                .hard_link(target_name, &link_parent, link_name)
                .map_err(|error| io_error("failed to create hard link", error))?;
            return Ok(());
        }

        for _ in 0..MAX_TEMP_ATTEMPTS {
            let serial = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_name =
                OsString::from(format!(".rnarchive-{}-{serial}.tmp", std::process::id()));
            match target_parent.hard_link(target_name, &link_parent, &temp_name) {
                Ok(()) => {
                    if let Err(error) = link_parent.rename(&temp_name, &link_parent, link_name) {
                        let _ = link_parent.remove_file(&temp_name);
                        return Err(io_error("failed to publish hard link", error));
                    }
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(io_error("failed to create temporary hard link", error));
                }
            }
        }
        Err(IoError::new(
            IoErrorKind::Io,
            "failed to allocate a unique hard-link temporary name",
        ))
    }
}

/// Creates a brand-new temporary file with `create_new(true)` so an existing
/// name/link is never opened or truncated. Unix starts from mode 0600; archive
/// adapters apply a safe final mode before commit. The returned std handle is
/// converted from the capability-opened file for metadata setters and seeking,
/// while publication still goes through the retained parent capability `Dir`.
fn open_exclusive_temp(parent: &Dir, name: &OsStr) -> io::Result<std::fs::File> {
    // Exclusive create is both the collision check and the protection against
    // following an attacker-controlled existing name. Unix starts at mode
    // 0600; archive adapters apply safe final modes before commit.
    let mut options = OpenOptions::new();
    // Read access supports the hidden scratch file used by multi-volume
    // creation; ordinary PendingFile callers still only write/seek. The
    // exclusive-create semantics and final publication policy are unchanged.
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    parent
        .open_with(name, &options)
        .map(cap_std::fs::File::into_std)
}

/// Returns a handle to the existing or newly created child directory `name`.
///
/// The function first inspects the child without following links, creates it
/// only on `NotFound`, then re-inspects and opens it with `FollowSymlinks::No`.
/// The re-check plus no-follow open closes the common create/race window where
/// another process substitutes a link between metadata lookup and open.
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

/// Opens an existing child directory without following links.
///
/// Unlike [`open_or_create_child_dir`], a missing component is an error. The
/// metadata check rejects links, files and other non-directories before the
/// no-follow open, matching the destination policy for metadata operations.
fn open_existing_child_dir(parent: &Dir, name: &OsStr) -> Result<Dir, IoError> {
    let metadata = parent
        .symlink_metadata(name)
        .map_err(|error| io_error("failed to inspect destination directory", error))?;
    check_existing_dir(&metadata)?;
    open_dir_no_follow(parent, name)
        .map_err(|error| io_error("failed to open destination directory", error))
}

/// Rejects a path component that is not a real directory.
///
/// A symlink/reparse point is a policy violation; an existing regular file or
/// other non-directory is reported as a destination conflict. Keeping these
/// classes separate lets callers distinguish "dangerous link" from "the
/// destination tree already has a conflicting object".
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

/// Opens a child directory relative to `parent` without following a final
/// symlink/reparse point.
///
/// `maybe_dir(true)` permits opening a directory as the requested handle and
/// `reopen_dir` converts the capability-opened file into a `Dir` handle. The
/// open is relative to the parent handle, so it never consults a global path.
fn open_dir_no_follow(parent: &Dir, name: &OsStr) -> io::Result<Dir> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .follow(FollowSymlinks::No)
        .maybe_dir(true);
    let file = parent.open_with(name, &options)?;
    Dir::reopen_dir(&file)
}

/// Creates one symbolic link through a capability directory handle.
#[cfg(not(windows))]
fn create_symlink(parent: &Dir, target: &Path, name: &OsStr, _kind: SymlinkKind) -> io::Result<()> {
    parent.symlink(target, name)
}

/// Creates one file or directory symbolic link on Windows.
#[cfg(windows)]
fn create_symlink(parent: &Dir, target: &Path, name: &OsStr, kind: SymlinkKind) -> io::Result<()> {
    match kind {
        SymlinkKind::File => parent.symlink_file(target, name),
        SymlinkKind::Directory => parent.symlink_dir(target, name),
    }
}

/// Applies the destination rules for a regular-file leaf before writing.
///
/// - missing destination: allowed;
/// - symlink/reparse point: policy error (never followed/replaced);
/// - directory or other non-regular entry: conflict/policy error;
/// - existing regular file: allowed only when `overwrite` is true.
///
/// This is a preflight check. The no-overwrite commit uses an atomic hard link
/// so a file that appears after this check is not silently replaced.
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
