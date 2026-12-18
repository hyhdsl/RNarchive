// SPDX-License-Identifier: GPL-3.0-or-later

//! Cooperative cancellation without an async runtime.
//!
//! Cancellation is a request, not a preemption mechanism. Operations poll the
//! token at safe boundaries (between entries and between stream chunks); a
//! token cannot interrupt a blocking kernel I/O call or an assembly kernel.
//! Handlers should unwind through normal error paths so uncommitted temporary
//! files are dropped and cleaned up.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{ErrorCode, RnError};

/// A cheaply cloneable cooperative cancellation flag.
///
/// All clones share the same state. Long-running operations should poll
/// [`CancelToken::check`] at safe boundaries and stop without committing the
/// in-progress output. A cancellation observed after a previous file has
/// already committed does not roll that file back; callers must report the
/// operation as incomplete rather than as a whole-archive rollback.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    /// Creates a new, non-cancelled token.
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cancellation. This is idempotent and safe from any thread.
    ///
    /// The release-store pairs with the acquire-load in
    /// [`CancelToken::is_cancelled`], so a thread that observes `true` also sees
    /// writes performed before the cancelling thread called this method.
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
    /// Clones share one atomic flag; cancelling through one clone interrupts all.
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
    /// Another thread can request cancellation through its clone.
    fn cancellation_is_checked_from_another_thread() {
        let token = CancelToken::new();
        let remote = token.clone();
        let worker = std::thread::spawn(move || remote.cancel());
        worker.join().expect("worker must finish");
        assert!(token.is_cancelled());
    }
}
