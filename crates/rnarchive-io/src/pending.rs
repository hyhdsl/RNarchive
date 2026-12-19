// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-file temporary output and explicit commit.
//!
//! A [`PendingFile`] pairs a standard-library file handle with the parent
//! capability directory, the temporary name and the final destination name.
//! Keeping all four together is what makes cleanup reliable: even if the
//! caller never reaches `commit`, dropping the value closes the handle and
//! removes only the temporary name in the same directory. Destination
//! visibility is controlled exclusively by [`PendingFile::commit`].

use std::ffi::OsString;
use std::fmt;
use std::fs::{File, FileTimes, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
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
    /// Confined handle to the directory containing both names.
    parent: Dir,
    /// Exclusive hidden temporary name in `parent`.
    temp_name: OsString,
    /// Final leaf name in the same `parent` directory.
    dest_name: OsString,
    /// Open write handle; `None` after commit/abort or after the handle is closed.
    file: Option<File>,
    /// Whether commit may replace an existing regular destination.
    overwrite: bool,
    /// Set once the temporary file has been published or explicitly aborted.
    /// It prevents `Drop` from touching the destination after a successful commit.
    finished: bool,
}

impl PendingFile {
    /// Assembles a pending file from pieces created by `TargetDir`.
    ///
    /// Crate-private because it trusts its caller to have created `file`
    /// exclusively under `parent/temp_name`, chosen `dest_name` in the same
    /// directory, and checked destination policy. `file` is a standard-library
    /// handle converted from the capability-opened file so metadata setters
    /// (`set_permissions`, `set_times`, `set_len`) remain available before
    /// publication.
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
    /// The no-overwrite path deliberately uses `hard_link` rather than a
    /// check-then-rename pair: link creation is the atomic conflict check, so
    /// a destination that appears between creation and commit causes
    /// `already-exists` instead of being silently replaced. The temporary name
    /// is the same file (one inode), so metadata applied before commit applies
    /// to the published destination. On a filesystem without hard-link support
    /// the commit fails closed rather than falling back to a racy overwrite.
    ///
    /// In overwrite mode, the destination policy was checked when the pending
    /// file was created; the final rename replaces whatever regular file is
    /// present at that name. Callers needing stronger protection against a
    /// concurrent replacement must not use overwrite mode.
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
    ///
    /// The open handle is dropped first so Windows can unlink the file. After
    /// this call `Drop` does nothing. A removal failure is reported as
    /// `io-error`; the destination was never touched.
    pub fn abort(mut self) -> Result<(), IoError> {
        self.file.take();
        let result = self.parent.remove_file(&self.temp_name);
        self.finished = true;
        result.map_err(|error| io_error("failed to remove temporary file", error))
    }

    /// Applies permissions to the temporary file before it is published.
    ///
    /// The permissions stay attached to the file across the hard-link or
    /// rename commit. Callers must not include setuid/setgid bits. On Unix the
    /// caller supplies a safe final mode (for example owner read/write plus
    /// stored executable bits); on Windows the platform permissions model
    /// applies. This must be called before `commit`; the handle is closed by
    /// then.
    pub fn set_permissions(&self, permissions: Permissions) -> Result<(), IoError> {
        self.file
            .as_ref()
            .ok_or_else(|| IoError::new(IoErrorKind::Io, "temporary file is closed"))?
            .set_permissions(permissions)
            .map_err(|error| io_error("failed to set temporary file permissions", error))
    }

    /// Sets the modification time of the temporary file before publication.
    ///
    /// Only mtime is set explicitly; the access time is left to the OS. Some
    /// filesystems or platforms round timestamps, so success means the OS
    /// accepted the request, not that arbitrary nanosecond precision survived.
    pub fn set_modified_time(&self, modified: SystemTime) -> Result<(), IoError> {
        let times = FileTimes::new().set_modified(modified);
        self.file
            .as_ref()
            .ok_or_else(|| IoError::new(IoErrorKind::Io, "temporary file is closed"))?
            .set_times(times)
            .map_err(|error| io_error("failed to set temporary file time", error))
    }

    /// Truncates the temporary file while it is still uncommitted.
    ///
    /// ZIP creation uses this after deciding that a Deflate stream is not
    /// smaller than the source: it rewinds to the reserved local-header data
    /// offset, truncates, and rewrites the payload as Store before patching the
    /// header. Truncation does not change the current file position.
    pub fn truncate(&mut self, length: u64) -> Result<(), IoError> {
        self.file
            .as_ref()
            .ok_or_else(|| IoError::new(IoErrorKind::Io, "temporary file is closed"))?
            .set_len(length)
            .map_err(|error| io_error("failed to truncate temporary file", error))
    }
}

impl Write for PendingFile {
    /// Writes through the still-open temporary handle; callers must not use
    /// this after `commit`/`abort` (the handle is closed).
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file is closed"))?
            .write(buffer)
    }

    /// Flushes the temporary handle's standard-library buffer (if any).
    fn flush(&mut self) -> io::Result<()> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file is closed"))?
            .flush()
    }
}

impl Read for PendingFile {
    /// Reads from the temporary handle.
    ///
    /// Used by multi-volume creation to split a completed single-stream
    /// archive without reopening the hidden temporary path. The cursor is the
    /// same one as [`Seek`]; callers rewind before copying.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file is closed"))?
            .read(buffer)
    }
}

impl Seek for PendingFile {
    /// Seeks the temporary handle, used by ZIP's in-place header patching and
    /// Store fallback. Publishing always remains an explicit separate step.
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("temporary file is closed"))?
            .seek(position)
    }
}

impl fmt::Debug for PendingFile {
    /// Formats names/policy state without exposing the OS handle or content.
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
    /// Closes and removes an uncommitted temporary file, ignoring cleanup
    /// errors because drop cannot report them. Published and explicitly
    /// aborted values have already set `finished`.
    fn drop(&mut self) {
        if !self.finished {
            // Close the handle before deleting it so Windows can remove the file.
            self.file.take();
            let _ = self.parent.remove_file(&self.temp_name);
        }
    }
}
