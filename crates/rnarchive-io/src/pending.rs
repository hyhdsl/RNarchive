// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-file temporary output and explicit commit.

use std::ffi::OsString;
use std::fmt;
use std::fs::{File, FileTimes, Permissions};
use std::io::{self, Seek, SeekFrom, Write};
use std::time::SystemTime;

use crate::io_error;
use crate::{IoError, IoErrorKind};
use cap_std::fs::Dir;

/// A temporary file that becomes visible at its destination only on commit.
///
/// Writes go to a hidden temporary file in the destination's parent directory.
/// Callers must finish writing and verify the content before calling
/// [`PendingFile::commit`]. Dropping an uncommitted value or calling
/// [`PendingFile::abort`] removes the temporary file and leaves the destination
/// untouched.
pub struct PendingFile {
    parent: Dir,
    temp_name: OsString,
    dest_name: OsString,
    file: Option<File>,
    overwrite: bool,
    finished: bool,
}

impl PendingFile {
    pub(crate) fn new(
        parent: Dir,
        temp_name: OsString,
        dest_name: OsString,
        overwrite: bool,
        file: File,
    ) -> Self {
        Self {
            parent,
            temp_name,
            dest_name,
            file: Some(file),
            overwrite,
            finished: false,
        }
    }

    /// Flushes buffered writes and atomically publishes the destination.
    ///
    /// Without `overwrite`, publication uses a hard link that fails if the
    /// destination exists; the temporary name is then removed. With
    /// `overwrite`, the temporary file is renamed over the checked regular
    /// file. No whole-archive transaction or `fsync`/power-loss durability is
    /// implied.
    ///
    /// # Errors
    ///
    /// Returns `already-exists` if a no-overwrite destination raced into
    /// existence, or `io-error` for a failed flush/link/rename. On error the
    /// temporary file is cleaned up by `Drop`.
    pub fn commit(mut self) -> Result<(), IoError> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| IoError::new(IoErrorKind::Io, "temporary file is unavailable"))?;
        file.flush()
            .map_err(|error| io_error("failed to flush temporary file", error))?;
        drop(file);

        if self.overwrite {
            self.parent
                .rename(&self.temp_name, &self.parent, &self.dest_name)
                .map_err(|error| io_error("failed to replace destination file", error))?;
        } else {
            self.parent
                .hard_link(&self.temp_name, &self.parent, &self.dest_name)
                .map_err(|error| io_error("failed to publish destination file", error))?;
            // The destination is already permanently published. A leftover
            // temporary name is only a cleanup concern and must not turn a
            // successful commit into an apparent failure.
            let _ = self.parent.remove_file(&self.temp_name);
        }
        self.finished = true;
        Ok(())
    }

    /// Removes the temporary file without publishing the destination.
    pub fn abort(mut self) -> Result<(), IoError> {
        self.file.take();
        let result = self.parent.remove_file(&self.temp_name);
        self.finished = true;
        result.map_err(|error| io_error("failed to remove temporary file", error))
    }

    /// Applies permissions to the temporary file before it is published.
    ///
    /// The permissions stay attached to the file across the hard-link or
    /// rename commit. Callers must not include setuid/setgid bits.
    pub fn set_permissions(&self, permissions: Permissions) -> Result<(), IoError> {
        self.file
            .as_ref()
            .ok_or_else(|| IoError::new(IoErrorKind::Io, "temporary file is closed"))?
            .set_permissions(permissions)
            .map_err(|error| io_error("failed to set temporary file permissions", error))
    }

    /// Sets the modification time of the temporary file before publication.
    pub fn set_modified_time(&self, modified: SystemTime) -> Result<(), IoError> {
        let times = FileTimes::new().set_modified(modified);
        self.file
            .as_ref()
            .ok_or_else(|| IoError::new(IoErrorKind::Io, "temporary file is closed"))?
            .set_times(times)
            .map_err(|error| io_error("failed to set temporary file time", error))
    }

    /// Truncates the temporary file while it is still uncommitted.
    pub fn truncate(&mut self, length: u64) -> Result<(), IoError> {
        self.file
            .as_ref()
            .ok_or_else(|| IoError::new(IoErrorKind::Io, "temporary file is closed"))?
            .set_len(length)
            .map_err(|error| io_error("failed to truncate temporary file", error))
    }
}

impl Write for PendingFile {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file is closed"))?
            .write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file is closed"))?
            .flush()
    }
}

impl Seek for PendingFile {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file is closed"))?
            .seek(position)
    }
}

impl fmt::Debug for PendingFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingFile")
            .field("temp_name", &self.temp_name)
            .field("dest_name", &self.dest_name)
            .field("overwrite", &self.overwrite)
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl Drop for PendingFile {
    fn drop(&mut self) {
        if !self.finished {
            // Close the handle before deleting it so Windows can remove the file.
            self.file.take();
            let _ = self.parent.remove_file(&self.temp_name);
        }
    }
}
