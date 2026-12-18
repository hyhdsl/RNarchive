// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Platform I/O boundary for RNarchive.
//!
//! This crate owns logical path validation, confined destination traversal,
//! exclusive temporary-file creation, and per-file commit/cleanup. Archive
//! adapters must use this layer instead of writing to user destinations
//! directly.

mod path;
mod pending;
mod target;

pub use path::SafePath;
pub use pending::PendingFile;
pub use target::TargetDir;

use std::fmt;
use std::io;

/// Broad error classification produced by the platform I/O layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoErrorKind {
    /// Operating-system or filesystem failure.
    Io,
    /// A destination already exists and cannot be replaced.
    AlreadyExists,
    /// A path or destination policy rejected the operation.
    PolicyDenied,
}

/// Error returned by the platform I/O layer.
///
/// The archive facade maps these classes onto the public `rnarchive::ErrorCode`
/// values. This keeps the dependency direction `rnarchive -> rnarchive-io`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoError {
    kind: IoErrorKind,
    message: String,
}

impl IoError {
    /// Creates an error with a class and an English diagnostic message.
    pub fn new(kind: IoErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Returns the error class.
    pub const fn kind(&self) -> IoErrorKind {
        self.kind
    }

    /// Returns the diagnostic message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for IoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for IoError {}

pub(crate) fn io_error(context: &str, error: io::Error) -> IoError {
    let kind = match error.kind() {
        io::ErrorKind::AlreadyExists => IoErrorKind::AlreadyExists,
        _ => IoErrorKind::Io,
    };
    IoError::new(kind, format!("{context}: {error}"))
}

pub(crate) fn policy_error(message: &str) -> IoError {
    IoError::new(IoErrorKind::PolicyDenied, message)
}
