// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Core library for RNarchive.
//!
//! The public API is experimental and may change before version 1.0. This
//! crate owns the format-independent contracts:
//!
//! - stable error classes and exit-code mapping in [`error`];
//! - the small file/directory entry model in [`entry`];
//! - backend capability advertisement, cooperative progress and cancellation;
//! - resource limits shared by all adapters in [`limit`];
//! - format adapters in [`archive`]: ZIP, 7z, tar, tar.gz, tar.bz2 and tar.xz.
//!
//! # Architecture boundary
//!
//! Format adapters parse untrusted bytes and orchestrate codecs, checksums and
//! policy checks. They do not write to user destinations directly: every
//! regular file and archive output goes through `rnarchive-io`'s
//! [`rnarchive_io::TargetDir`] and [`rnarchive_io::PendingFile`], which own
//! confined path resolution, exclusive temporary files and atomic publication.
//! Platform I/O errors are translated into [`RnError`] at this boundary so the
//! dependency direction stays `rnarchive -> rnarchive-io`.
//!
//! High-level crates forbid `unsafe`; compute kernels live in
//! `rnarchive-kernels`. A format adapter must treat declared sizes and names as
//! untrusted input, enforce [`Limits`], validate names before each write, and
//! verify content before committing a [`rnarchive_io::PendingFile`].

pub mod archive;
pub mod cancel;
pub mod capability;
pub mod entry;
pub mod error;
pub mod limit;
pub mod operation;
pub mod progress;

pub use cancel::CancelToken;
pub use capability::{Capability, CapabilitySet};
pub use entry::{Entry, EntryKind};
pub use error::{ErrorCode, RnError};
pub use limit::Limits;
pub use operation::{
    ConflictContext, ConflictDecision, ConflictPolicy, ConflictResolver, CreateControl,
    ExtractOptions, PasswordContext, PasswordProvider, PasswordPurpose, ResolvedDestination,
    Selection, TestOptions,
};
pub use progress::{NoProgress, Operation, ProgressEvent, ProgressSink};

/// Package version of the core library, as compiled from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    /// The compiled package version must never be an accidental empty string.
    fn package_version_is_not_empty() {
        assert!(!VERSION.is_empty());
    }
}
