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

use std::io;

use rnarchive::{ErrorCode, RnError};

pub(crate) fn io_error(context: &str, error: io::Error) -> RnError {
    let code = match error.kind() {
        io::ErrorKind::AlreadyExists => ErrorCode::AlreadyExists,
        _ => ErrorCode::IoError,
    };
    RnError::new(code, format!("{context}: {error}"))
}

pub(crate) fn policy_error(message: &str) -> RnError {
    RnError::new(ErrorCode::PolicyDenied, message)
}
