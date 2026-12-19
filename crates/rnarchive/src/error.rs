// SPDX-License-Identifier: GPL-3.0-or-later

//! Stable error classification and exit semantics.
//!
//! Two layers are intentionally separate:
//!
//! - [`ErrorCode`] is the machine-readable contract. Its [`ErrorCode::as_str`]
//!   values and [`ErrorCode::exit_code`] mapping are stable for scripts.
//! - [`RnError::message`] is an English human diagnostic. Wording may improve
//!   between releases and must not be parsed.
//!
//! Format adapters choose the most specific class available. I/O failures that
//! are not conflicts stay `io-error`; malformed archive data must not be
//! reported as a generic I/O error, and resource exhaustion is always
//! `limit-exceeded`. [`RnError::usage`] is the only constructor that maps to
//! exit code 2; all other errors map to exit code 1.

use std::fmt;

/// Stable machine-readable error classes.
///
/// The CLI prints the identifier from [`ErrorCode::as_str`] in square brackets.
/// Human-readable messages may change; these identifiers and exit codes are
/// part of the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Invalid command-line usage.
    UsageError,
    /// Operating-system input/output failure.
    IoError,
    /// A destination already exists and overwrite was not requested.
    AlreadyExists,
    /// An operation was rejected by the path or extraction policy.
    PolicyDenied,
    /// An operation was cancelled or interrupted.
    Interrupted,
    /// The input is not a structurally valid archive.
    InvalidFormat,
    /// The archive data is truncated, inconsistent, or otherwise corrupt.
    CorruptData,
    /// A computed checksum did not match the archive's expected value.
    ChecksumMismatch,
    /// The archive requires a compression method outside the accepted profile.
    UnsupportedMethod,
    /// The archive requires an unsupported feature or the build lacks it.
    UnsupportedFeature,
    /// A configured resource limit was exceeded.
    LimitExceeded,
    /// The operation needs a password that was not supplied.
    PasswordRequired,
    /// The supplied password could not decrypt the archive (or the encrypted
    /// header could not be authenticated).
    BadPassword,
    /// The optional external RAR backend is not available.
    BackendUnavailable,
    /// The optional external RAR backend failed.
    BackendFailed,
    /// An invariant of this implementation failed.
    InternalError,
}

impl ErrorCode {
    /// Returns the stable lowercase identifier used in diagnostic output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UsageError => "usage-error",
            Self::IoError => "io-error",
            Self::AlreadyExists => "already-exists",
            Self::PolicyDenied => "policy-denied",
            Self::Interrupted => "interrupted",
            Self::InvalidFormat => "invalid-format",
            Self::CorruptData => "corrupt-data",
            Self::ChecksumMismatch => "checksum-mismatch",
            Self::UnsupportedMethod => "unsupported-method",
            Self::UnsupportedFeature => "unsupported-feature",
            Self::LimitExceeded => "limit-exceeded",
            Self::PasswordRequired => "password-required",
            Self::BadPassword => "bad-password",
            Self::BackendUnavailable => "backend-unavailable",
            Self::BackendFailed => "backend-failed",
            Self::InternalError => "internal-error",
        }
    }

    /// Returns the process exit code associated with this error class.
    ///
    /// Usage errors use 2, consistent with common CLI conventions. Every other
    /// error uses 1. Success is represented by the absence of an error (0).
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::UsageError => 2,
            _ => 1,
        }
    }
}

impl fmt::Display for ErrorCode {
    /// Displays the stable lowercase identifier (without brackets).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Error returned by RNarchive library and CLI operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RnError {
    code: ErrorCode,
    message: String,
}

impl RnError {
    /// Creates an error with a stable code and an English diagnostic message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Creates a command-line usage error.
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::UsageError, message)
    }

    /// Returns the stable error class.
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the human-readable diagnostic message.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the process exit code associated with this error.
    pub const fn exit_code(&self) -> u8 {
        self.code.exit_code()
    }
}

impl fmt::Display for RnError {
    /// Displays the canonical `[code] message` diagnostic envelope.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "[{}] {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for RnError {}

impl From<std::io::Error> for RnError {
    /// Preserves `AlreadyExists` for overwrite classification; other OS/io
    /// failures become `IoError` with the original message.
    fn from(error: std::io::Error) -> Self {
        // `std::io::Error` only exposes a small portable kind set. Preserve the
        // one classification that affects overwrite policy; every other OS
        // failure remains an ordinary I/O error and keeps the OS message.
        let code = match error.kind() {
            std::io::ErrorKind::AlreadyExists => ErrorCode::AlreadyExists,
            _ => ErrorCode::IoError,
        };
        Self::new(code, error.to_string())
    }
}

impl From<rnarchive_io::IoError> for RnError {
    /// Translates the platform layer's three error classes into public codes.
    fn from(error: rnarchive_io::IoError) -> Self {
        // The I/O crate cannot depend on core (that would create a cycle), so
        // it carries its own small error enum. This is the single translation
        // point between the platform-layer classes and the public error codes.
        let code = match error.kind() {
            rnarchive_io::IoErrorKind::Io => ErrorCode::IoError,
            rnarchive_io::IoErrorKind::AlreadyExists => ErrorCode::AlreadyExists,
            rnarchive_io::IoErrorKind::PolicyDenied => ErrorCode::PolicyDenied,
        };
        Self::new(code, error.message().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{ErrorCode, RnError};

    #[test]
    /// Every enum variant has a distinct stable identifier.
    fn every_error_has_a_unique_identifier() {
        let codes = [
            ErrorCode::UsageError,
            ErrorCode::IoError,
            ErrorCode::AlreadyExists,
            ErrorCode::PolicyDenied,
            ErrorCode::Interrupted,
            ErrorCode::InvalidFormat,
            ErrorCode::CorruptData,
            ErrorCode::ChecksumMismatch,
            ErrorCode::UnsupportedMethod,
            ErrorCode::UnsupportedFeature,
            ErrorCode::LimitExceeded,
            ErrorCode::PasswordRequired,
            ErrorCode::BadPassword,
            ErrorCode::BackendUnavailable,
            ErrorCode::BackendFailed,
            ErrorCode::InternalError,
        ];
        let mut identifiers: Vec<&str> = codes.iter().map(|code| code.as_str()).collect();
        identifiers.sort_unstable();
        identifiers.dedup();
        assert_eq!(identifiers.len(), codes.len());
    }

    #[test]
    /// Only usage errors use exit code 2; all runtime classes use 1.
    fn usage_errors_exit_with_two_and_other_errors_with_one() {
        assert_eq!(ErrorCode::UsageError.exit_code(), 2);
        for code in [
            ErrorCode::IoError,
            ErrorCode::AlreadyExists,
            ErrorCode::PolicyDenied,
            ErrorCode::Interrupted,
            ErrorCode::InvalidFormat,
            ErrorCode::CorruptData,
            ErrorCode::ChecksumMismatch,
            ErrorCode::UnsupportedMethod,
            ErrorCode::UnsupportedFeature,
            ErrorCode::LimitExceeded,
            ErrorCode::PasswordRequired,
            ErrorCode::BadPassword,
            ErrorCode::BackendUnavailable,
            ErrorCode::BackendFailed,
            ErrorCode::InternalError,
        ] {
            assert_eq!(code.exit_code(), 1, "unexpected exit code for {code}");
        }
    }

    #[test]
    /// Display uses the documented `[code] message` shape and exit code.
    fn display_contains_stable_code_and_message() {
        let error = RnError::new(ErrorCode::PolicyDenied, "destination is outside root");
        assert_eq!(
            error.to_string(),
            "[policy-denied] destination is outside root"
        );
        assert_eq!(error.exit_code(), 1);
    }

    #[test]
    /// The std::io conversion preserves AlreadyExists and maps other kinds to IoError.
    fn io_errors_keep_conflict_classification() {
        let error: RnError =
            std::io::Error::new(std::io::ErrorKind::AlreadyExists, "exists").into();
        assert_eq!(error.code(), ErrorCode::AlreadyExists);
        let other: RnError = std::io::Error::new(std::io::ErrorKind::NotFound, "missing").into();
        assert_eq!(other.code(), ErrorCode::IoError);
    }
}
