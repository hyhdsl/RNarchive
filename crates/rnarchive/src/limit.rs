// SPDX-License-Identifier: GPL-3.0-or-later

//! Resource limits shared by archive adapters and the I/O layer.
//!
//! [`Limits`] is a plain value object: adapters call its `check_*` methods
//! before allocating, declaring progress totals, or exposing entry data. The
//! checks are inclusive (a value equal to the limit is accepted) and return
//! `limit-exceeded` with the measured value and limit in the message.
//!
//! These methods are policy checks, not enforcement by themselves. In
//! particular:
//!
//! - `max_entries` counts logical entries; adapters may separately bound
//!   metadata/extension records with the same numeric budget;
//! - `max_entry_size` and `max_total_size` must be checked both against
//!   declared sizes and against actual produced bytes;
//! - `max_memory_bytes` is a workspace/codec budget and does not replace
//!   streaming or per-read size caps.
//!
//! All arithmetic that accumulates sizes must use checked addition before
//! calling these methods, so overflow cannot wrap into a passing check.

use crate::error::{ErrorCode, RnError};

/// Initial resource limits for v0.1.0.
///
/// These defaults are conservative starting values. They will be calibrated
/// against real archives and stress tests before the format profile is
/// finalized. Callers may lower individual fields for tests or stricter
/// policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum number of entries in one archive.
    pub max_entries: u64,
    /// Maximum encoded logical name length of one entry, in bytes.
    pub max_name_bytes: u64,
    /// Maximum total logical path length, in bytes.
    pub max_path_bytes: u64,
    /// Maximum number of path components in one entry.
    pub max_path_components: u64,
    /// Maximum declared or produced size of one regular file, in bytes.
    pub max_entry_size: u64,
    /// Maximum cumulative bytes for all entries.
    pub max_total_size: u64,
    /// Maximum planned codec/workspace memory, in bytes.
    pub max_memory_bytes: u64,
}

impl Default for Limits {
    /// Returns the initial v0.1.0 policy values (1,000,000 entries, 4 KiB
    /// names, 32 KiB paths, 256 components, 1 TiB per entry, 8 TiB total,
    /// 256 MiB workspace memory). These are starting values for tests and will
    /// be calibrated in the profile.
    fn default() -> Self {
        Self {
            max_entries: 1_000_000,
            max_name_bytes: 4_096,
            max_path_bytes: 32_768,
            max_path_components: 256,
            max_entry_size: 1 << 40,
            max_total_size: 8 * (1 << 40),
            max_memory_bytes: 256 * 1024 * 1024,
        }
    }
}

impl Limits {
    /// Checks an entry count.
    pub fn check_entries(&self, entries: u64) -> Result<(), RnError> {
        self.check("entry count", entries, self.max_entries)
    }

    /// Checks one encoded logical name length.
    pub fn check_name_bytes(&self, bytes: u64) -> Result<(), RnError> {
        self.check("entry name length", bytes, self.max_name_bytes)
    }

    /// Checks total logical path length and component count.
    pub fn check_path(&self, bytes: u64, components: u64) -> Result<(), RnError> {
        self.check("path length", bytes, self.max_path_bytes)?;
        self.check("path component count", components, self.max_path_components)
    }

    /// Checks one regular file size.
    pub fn check_entry_size(&self, bytes: u64) -> Result<(), RnError> {
        self.check("entry size", bytes, self.max_entry_size)
    }

    /// Checks cumulative regular-file bytes for an archive.
    pub fn check_total_size(&self, bytes: u64) -> Result<(), RnError> {
        self.check("total uncompressed size", bytes, self.max_total_size)
    }

    /// Checks a codec or workspace memory budget.
    pub fn check_memory(&self, bytes: u64) -> Result<(), RnError> {
        self.check("memory budget", bytes, self.max_memory_bytes)
    }

    /// Shared inclusive check producing a `limit-exceeded` error with measured
    /// value and policy limit in its English diagnostic.
    fn check(&self, what: &str, actual: u64, limit: u64) -> Result<(), RnError> {
        if actual > limit {
            Err(RnError::new(
                ErrorCode::LimitExceeded,
                format!("{what} ({actual}) exceeds limit ({limit})"),
            ))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Limits;
    use crate::ErrorCode;

    /// Builds intentionally small limits to test boundary behavior.
    fn tiny_limits() -> Limits {
        Limits {
            max_entries: 2,
            max_name_bytes: 4,
            max_path_bytes: 8,
            max_path_components: 2,
            max_entry_size: 10,
            max_total_size: 15,
            max_memory_bytes: 32,
        }
    }

    #[test]
    /// Values equal to limits are accepted; one more is limit-exceeded.
    fn inclusive_boundaries_are_accepted_and_excess_is_rejected() {
        let limits = tiny_limits();
        assert!(limits.check_entries(2).is_ok());
        assert!(limits.check_name_bytes(4).is_ok());
        assert!(limits.check_path(8, 2).is_ok());
        assert!(limits.check_entry_size(10).is_ok());
        assert!(limits.check_total_size(15).is_ok());
        assert!(limits.check_memory(32).is_ok());

        assert_eq!(
            limits.check_entries(3).unwrap_err().code(),
            ErrorCode::LimitExceeded
        );
        assert_eq!(
            limits.check_name_bytes(5).unwrap_err().code(),
            ErrorCode::LimitExceeded
        );
        assert_eq!(
            limits.check_path(9, 1).unwrap_err().code(),
            ErrorCode::LimitExceeded
        );
        assert_eq!(
            limits.check_path(8, 3).unwrap_err().code(),
            ErrorCode::LimitExceeded
        );
        assert_eq!(
            limits.check_entry_size(11).unwrap_err().code(),
            ErrorCode::LimitExceeded
        );
        assert_eq!(
            limits.check_total_size(16).unwrap_err().code(),
            ErrorCode::LimitExceeded
        );
        assert_eq!(
            limits.check_memory(33).unwrap_err().code(),
            ErrorCode::LimitExceeded
        );
    }

    #[test]
    /// Default policy values are positive, ordered and fit the documented model.
    fn default_limits_are_positive_and_fit_64_bit_arithmetic() {
        let limits = Limits::default();
        assert!(limits.max_entries > 0);
        assert!(limits.max_name_bytes <= limits.max_path_bytes);
        assert!(limits.max_entry_size <= limits.max_total_size);
        assert!(limits.max_memory_bytes > 0);
    }
}
