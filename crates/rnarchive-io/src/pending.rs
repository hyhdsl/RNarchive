// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-file temporary output and explicit commit.

use std::ffi::OsString;
use std::fmt;
use std::io::{self, Write};

use cap_std::fs::{Dir, File};
use rnarchive::{ErrorCode, RnError};

use crate::io_error;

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
    pub fn commit(mut self) -> Result<(), RnError> {
        let mut file = self.file.take().ok_or_else(|| {
            RnError::new(ErrorCode::InternalError, "temporary file is unavailable")
        })?;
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
    pub fn abort(mut self) -> Result<(), RnError> {
        self.file.take();
        let result = self.parent.remove_file(&self.temp_name);
        self.finished = true;
        result.map_err(|error| io_error("failed to remove temporary file", error))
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
