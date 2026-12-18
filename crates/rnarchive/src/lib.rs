// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Core library for RNarchive.
//!
//! The public API is experimental and may change before version 1.0.
//! This crate owns the stable error, entry, capability, progress, cancellation,
//! and limit models. Archive format adapters will build on these types in later
//! milestones.

pub mod archive;
pub mod cancel;
pub mod capability;
pub mod entry;
pub mod error;
pub mod limit;
pub mod progress;

pub use cancel::CancelToken;
pub use capability::{Capability, CapabilitySet};
pub use entry::{Entry, EntryKind};
pub use error::{ErrorCode, RnError};
pub use limit::Limits;
pub use progress::{NoProgress, Operation, ProgressEvent, ProgressSink};

/// Package version of the core library.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn package_version_is_not_empty() {
        assert!(!VERSION.is_empty());
    }
}
