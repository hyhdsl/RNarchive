// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Core library for RNarchive.
//!
//! The public API is experimental and may change before version 1.0.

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
