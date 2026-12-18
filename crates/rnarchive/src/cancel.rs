// SPDX-License-Identifier: GPL-3.0-or-later

//! Cooperative cancellation without an async runtime.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{ErrorCode, RnError};

/// A cheaply cloneable cooperative cancellation flag.
///
/// All clones share the same state. Long-running operations should poll
/// [`CancelToken::check`] at safe boundaries and stop without committing the
/// in-progress output.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    /// Creates a new, non-cancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cancellation. This is idempotent.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Returns an `interrupted` error if cancellation has been requested.
    pub fn check(&self) -> Result<(), RnError> {
        if self.is_cancelled() {
            Err(RnError::new(ErrorCode::Interrupted, "operation cancelled"))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CancelToken;
    use crate::ErrorCode;

    #[test]
    fn clones_share_cancellation_state() {
        let first = CancelToken::new();
        let second = first.clone();
        assert!(first.check().is_ok());
        second.cancel();
        let error = first.check().expect_err("cancel must be observed");
        assert_eq!(error.code(), ErrorCode::Interrupted);
        assert!(second.is_cancelled());
    }

    #[test]
    fn cancellation_is_checked_from_another_thread() {
        let token = CancelToken::new();
        let remote = token.clone();
        let worker = std::thread::spawn(move || remote.cancel());
        worker.join().expect("worker must finish");
        assert!(token.is_cancelled());
    }
}
