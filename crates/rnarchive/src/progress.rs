// SPDX-License-Identifier: GPL-3.0-or-later

//! Synchronous progress reporting primitives for current and future frontends.

use std::path::PathBuf;

use crate::entry::EntryKind;

/// The kind of long-running archive operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    /// Create a new archive.
    Create,
    /// Extract an archive.
    Extract,
    /// Verify archive integrity.
    Test,
}

/// A progress observation emitted by an archive operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgressEvent {
    /// An operation started with optional totals from archive metadata.
    Started {
        /// Kind of operation.
        operation: Operation,
        /// Total number of entries if known and trustworthy.
        total_entries: Option<u64>,
        /// Total uncompressed bytes if known and trustworthy.
        total_bytes: Option<u64>,
    },
    /// Processing of one entry started.
    EntryStarted {
        /// Zero-based entry index within this operation.
        index: u64,
        /// Logical archive path.
        path: PathBuf,
        /// Entry kind.
        kind: EntryKind,
    },
    /// Processing of one entry finished successfully.
    EntryFinished {
        /// Zero-based entry index within this operation.
        index: u64,
        /// Logical archive path.
        path: PathBuf,
        /// Entry kind.
        kind: EntryKind,
        /// Actual bytes produced or consumed for this entry.
        bytes: u64,
    },
    /// The operation completed all entries successfully.
    Finished {
        /// Number of entries processed.
        entries: u64,
    },
}

/// Receives progress events synchronously on the calling thread.
///
/// Implementations must not panic and should remain cheap; UI layers can queue
/// or throttle inside their implementation.
pub trait ProgressSink {
    /// Handles one progress event.
    fn report(&mut self, event: &ProgressEvent);
}

/// A progress sink that intentionally ignores every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoProgress;

impl ProgressSink for NoProgress {
    fn report(&mut self, _event: &ProgressEvent) {}
}

#[cfg(test)]
mod tests {
    use super::{NoProgress, Operation, ProgressEvent, ProgressSink};
    use crate::entry::EntryKind;
    use std::path::PathBuf;

    struct Collector(Vec<ProgressEvent>);

    impl ProgressSink for Collector {
        fn report(&mut self, event: &ProgressEvent) {
            self.0.push(event.clone());
        }
    }

    #[test]
    fn custom_sinks_receive_ordered_events() {
        let mut sink = Collector(Vec::new());
        let path = PathBuf::from("dir/file.txt");
        let events = [
            ProgressEvent::Started {
                operation: Operation::Extract,
                total_entries: Some(1),
                total_bytes: Some(3),
            },
            ProgressEvent::EntryStarted {
                index: 0,
                path: path.clone(),
                kind: EntryKind::File,
            },
            ProgressEvent::EntryFinished {
                index: 0,
                path,
                kind: EntryKind::File,
                bytes: 3,
            },
            ProgressEvent::Finished { entries: 1 },
        ];
        for event in &events {
            sink.report(event);
        }
        assert_eq!(sink.0, events);
        NoProgress.report(&events[0]);
    }
}
