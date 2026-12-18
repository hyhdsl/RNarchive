// SPDX-License-Identifier: GPL-3.0-or-later

//! Minimal archive-entry domain model.

use std::path::{Path, PathBuf};

/// The kinds of archive entries supported by the v0.1.0 profile.
///
/// Links, devices, and other special entries are intentionally not
/// representable; format adapters must reject them before creating an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
}

/// A logical archive entry independent of any specific archive format.
///
/// Paths are logical relative paths as presented by an archive adapter. They
/// are not trusted or validated until `rnarchive-io` accepts them for use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    path: PathBuf,
    kind: EntryKind,
    size: Option<u64>,
}

impl Entry {
    /// Creates a regular-file entry with its declared uncompressed size.
    pub fn file(path: impl Into<PathBuf>, size: u64) -> Self {
        Self {
            path: path.into(),
            kind: EntryKind::File,
            size: Some(size),
        }
    }

    /// Creates a directory entry.
    pub fn directory(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            kind: EntryKind::Directory,
            size: None,
        }
    }

    /// Returns the logical archive path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the entry kind.
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Returns the declared uncompressed size for regular files.
    pub const fn size(&self) -> Option<u64> {
        self.size
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, EntryKind};

    #[test]
    fn file_entries_carry_declared_size() {
        let entry = Entry::file("docs/readme.txt", 42);
        assert_eq!(entry.kind(), EntryKind::File);
        assert_eq!(entry.path().to_str(), Some("docs/readme.txt"));
        assert_eq!(entry.size(), Some(42));
    }

    #[test]
    fn directory_entries_have_no_declared_size() {
        let entry = Entry::directory("docs/empty");
        assert_eq!(entry.kind(), EntryKind::Directory);
        assert_eq!(entry.size(), None);
    }
}
