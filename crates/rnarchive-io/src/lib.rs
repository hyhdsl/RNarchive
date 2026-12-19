// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Platform I/O boundary for RNarchive.
//!
//! This crate owns logical path validation, confined destination traversal,
//! exclusive temporary-file creation, and per-file commit/cleanup. Archive
//! adapters must use this layer instead of writing to user destinations
//! directly.
//!
//! # Layers and guarantees
//!
//! - [`SafePath`] is a host-validated, normalized relative path. It rejects
//!   traversal, rooted/prefixed paths, NUL and platform-specific names. It is
//!   the only path type accepted by destination operations.
//! - [`TargetDir`] holds a capability handle to an existing destination root
//!   and resolves every descendant through `cap-std` handles, never through a
//!   process-global path lookup. Directory traversal refuses symlinks/reparse
//!   points and non-directories.
//! - [`PendingFile`] writes to a same-directory exclusive temporary file. A
//!   destination becomes visible only through an explicit `commit` after the
//!   caller has verified content and applied metadata. Dropping an uncommitted
//!   file removes the temporary file.
//!
//! These guarantees are per-file and process-level: there is no whole-archive
//! transaction, no `fsync`/power-loss promise, and no portability promise for
//! filesystems that cannot provide atomic hard-link or rename replacement.
//! Path policy is host-specific (for example, Windows reserved-name checks do
//! not reject colons in Unix filenames).

mod path;
mod pending;
mod target;

pub use path::SafePath;
pub use pending::PendingFile;
pub use target::{DestinationStatus, SymlinkKind, TargetDir};

use std::fmt;
use std::io;

/// Broad error classification produced by the platform I/O layer.
///
/// The set is intentionally smaller than the public `rnarchive::ErrorCode`
/// vocabulary: this layer does not know about archive formats or codecs, so it
/// only distinguishes filesystem failures, destination conflicts and policy
/// rejections. The facade maps these variants one-to-one into the public error
/// codes.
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

    /// Returns the English diagnostic message.
    ///
    /// Context is already included by the helper that constructed the error
    /// (for example, `failed to open destination root: ...`); callers should
    /// not parse this text.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for IoError {
    /// Displays only the contextual message; the class is exposed via `kind()`
    /// and is mapped to the public code by the core facade.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for IoError {}

/// Wraps an operating-system error with operation context and conflict class.
///
/// Only `AlreadyExists` is singled out because overwrite policy depends on it;
/// all other `std::io::ErrorKind` values become `IoErrorKind::Io`. The original
/// OS message is retained after the context prefix to aid diagnosis.
pub(crate) fn io_error(context: &str, error: io::Error) -> IoError {
    let kind = match error.kind() {
        io::ErrorKind::AlreadyExists => IoErrorKind::AlreadyExists,
        _ => IoErrorKind::Io,
    };
    IoError::new(kind, format!("{context}: {error}"))
}

/// Constructs a path/destination-policy rejection.
pub(crate) fn policy_error(message: &str) -> IoError {
    IoError::new(IoErrorKind::PolicyDenied, message)
}
