// SPDX-License-Identifier: GPL-3.0-or-later

//! Destination-write security regressions for `rnarchive-io`.
//!
//! Each test gets an isolated temporary root and uses the same public
//! `SafePath`/`TargetDir`/`PendingFile` API as archive adapters. Tests cover
//! commit/cleanup, overwrite races, conflicts, no-follow directory traversal,
//! link rejection and (on Unix) raw-byte names.

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rnarchive_io::{IoError, IoErrorKind, SafePath, TargetDir};

/// Serializes temporary directory names within this test process.
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Per-test unique temporary destination root.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a fresh directory under the OS temp directory.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-io-test-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temporary test root");
        Self { path }
    }

    /// Returns the temporary root path.
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    /// Best-effort recursive cleanup after each test.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Builds a SafePath from a known-safe test string.
fn safe(path: &str) -> SafePath {
    SafePath::parse(path).expect("test path should be safe")
}

/// Recursively collects any leftover `.rnarchive-*` temporary names.
fn temp_names(root: &Path) -> Vec<OsString> {
    let mut names = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).expect("read test directory") {
            let entry = entry.expect("read test entry");
            let name = entry.file_name();
            let metadata = fs::symlink_metadata(entry.path()).expect("stat test entry");
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                pending.push(entry.path());
            }
            if name.to_string_lossy().starts_with(".rnarchive-") {
                names.push(name);
            }
        }
    }
    names
}

#[test]
/// Nested files commit through the temporary layer and leave no temp names.
fn nested_file_commits_cleanly_without_temporary_leftovers() {
    let root = TempDir::new();
    let target = TargetDir::open(root.path()).expect("open target root");
    let mut pending = target
        .create_file(&safe("dirs/nested/file.txt"), false)
        .expect("create pending file");
    pending.write_all(b"hello archive").expect("write payload");
    pending.commit().expect("commit file");

    assert_eq!(
        fs::read(root.path().join("dirs/nested/file.txt")).expect("read committed file"),
        b"hello archive"
    );
    assert!(temp_names(root.path()).is_empty());
}

#[test]
/// Existing regular files require explicit overwrite; the old content survives
/// a rejected no-overwrite attempt.
fn existing_destination_requires_explicit_overwrite() {
    let root = TempDir::new();
    let target = TargetDir::open(root.path()).expect("open target root");
    fs::write(root.path().join("existing.txt"), b"original").expect("seed file");

    let error = match target.create_file(&safe("existing.txt"), false) {
        Ok(_) => panic!("existing destination must be rejected"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), IoErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(root.path().join("existing.txt")).expect("read original"),
        b"original"
    );
    assert!(temp_names(root.path()).is_empty());

    let mut pending = target
        .create_file(&safe("existing.txt"), true)
        .expect("explicit overwrite allowed");
    pending.write_all(b"replacement").expect("write payload");
    pending.commit().expect("commit overwrite");
    assert_eq!(
        fs::read(root.path().join("existing.txt")).expect("read replacement"),
        b"replacement"
    );
    assert!(temp_names(root.path()).is_empty());
}

#[test]
/// Dropping or explicitly aborting an uncommitted file removes the temp file
/// and never publishes the destination.
fn dropped_and_aborted_writes_never_publish_destination() {
    let root = TempDir::new();
    let target = TargetDir::open(root.path()).expect("open target root");
    let destination = root.path().join("never.txt");

    {
        let mut pending = target
            .create_file(&safe("never.txt"), false)
            .expect("create pending file");
        pending.write_all(b"partial").expect("write partial data");
    }
    assert!(!destination.exists());
    assert!(temp_names(root.path()).is_empty());

    let mut pending = target
        .create_file(&safe("never.txt"), false)
        .expect("create pending file");
    pending.write_all(b"also partial").expect("write data");
    pending.abort().expect("abort pending file");
    assert!(!destination.exists());
    assert!(temp_names(root.path()).is_empty());
}

#[test]
/// Aborting after a simulated verification failure leaves no published file or
/// temporary name (checksum verification itself is adapter-level).
fn failed_verification_does_not_commit() {
    let root = TempDir::new();
    let target = TargetDir::open(root.path()).expect("open target root");
    let mut pending = target
        .create_file(&safe("unverified.bin"), false)
        .expect("create pending file");
    pending
        .write_all(b"damaged payload")
        .expect("write payload");
    let verification: Result<(), IoError> =
        Err(IoError::new(IoErrorKind::Io, "test verification failed"));
    if let Err(error) = verification {
        assert_eq!(error.kind(), IoErrorKind::Io);
        pending.abort().expect("abort after failed verification");
    }
    assert!(!root.path().join("unverified.bin").exists());
    assert!(temp_names(root.path()).is_empty());
}

#[test]
/// A racing destination creator wins: no-overwrite commit must fail with
/// `already-exists` and keep the winner's bytes intact.
fn racing_no_overwrite_commit_never_replaces_the_winner() {
    let root = TempDir::new();
    let target = TargetDir::open(root.path()).expect("open target root");
    let mut first = target
        .create_file(&safe("race.txt"), false)
        .expect("create first pending file");
    let mut second = target
        .create_file(&safe("race.txt"), false)
        .expect("create second pending file");
    first.write_all(b"winner").expect("write first payload");
    second.write_all(b"loser").expect("write second payload");
    first.commit().expect("first commit should succeed");
    let error = second.commit().expect_err("second commit must fail");
    assert_eq!(error.kind(), IoErrorKind::AlreadyExists);
    assert_eq!(
        fs::read(root.path().join("race.txt")).expect("read winner"),
        b"winner"
    );
    assert!(temp_names(root.path()).is_empty());
}

#[test]
/// A file cannot be used as a directory, and a directory cannot be replaced as
/// a regular file.
fn file_and_directory_conflicts_are_rejected() {
    let root = TempDir::new();
    let target = TargetDir::open(root.path()).expect("open target root");
    fs::write(root.path().join("blocking"), b"file").expect("seed file");
    let error = target
        .create_dir_all(&safe("blocking/child"))
        .expect_err("a file cannot be used as a parent directory");
    assert_eq!(error.kind(), IoErrorKind::AlreadyExists);
    assert!(!root.path().join("blocking/child").exists());

    fs::create_dir(root.path().join("occupied")).expect("seed directory");
    let error = match target.create_file(&safe("occupied"), true) {
        Ok(_) => panic!("a directory cannot be replaced by a file"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), IoErrorKind::AlreadyExists);
    assert!(root.path().join("occupied").is_dir());
    assert!(temp_names(root.path()).is_empty());
}

#[test]
/// `create_dir_all` accepts existing real directories and reports conflict on
/// non-directory components.
fn existing_directories_are_accepted_by_create_dir_all() {
    let root = TempDir::new();
    let target = TargetDir::open(root.path()).expect("open target root");
    target
        .create_dir_all(&safe("one/two"))
        .expect("create nested directories");
    target
        .create_dir_all(&safe("one/two"))
        .expect("existing directories are accepted");
    assert!(root.path().join("one/two").is_dir());
}

#[test]
/// Symlink/reparse points in path components or at the destination are rejected
/// both for directory creation and regular-file creation (including overwrite).
fn symlink_path_components_and_destinations_are_rejected() {
    let root = TempDir::new();
    let outside = TempDir::new();
    fs::write(outside.path().join("secret.txt"), b"do not touch").expect("seed outside file");

    if create_dir_link(&outside.path().join("target"), &root.path().join("link")).is_err() {
        eprintln!("skipping symlink regression: this environment cannot create directory symlinks");
        return;
    }
    let target = TargetDir::open(root.path()).expect("open target root");
    let error = target
        .create_file(&safe("link/escaped.txt"), false)
        .expect_err("symlinked parent must be rejected");
    assert_eq!(error.kind(), IoErrorKind::PolicyDenied);
    assert!(!outside.path().join("escaped.txt").exists());

    let error = target
        .create_dir_all(&safe("link/inner"))
        .expect_err("symlinked parent directory must be rejected");
    assert_eq!(error.kind(), IoErrorKind::PolicyDenied);
    assert!(!outside.path().join("target/inner").exists());

    if create_file_link(
        &outside.path().join("secret.txt"),
        &root.path().join("link-file.txt"),
    )
    .is_ok()
    {
        let error = match target.create_file(&safe("link-file.txt"), true) {
            Ok(_) => panic!("symlink destination must be rejected even with overwrite"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), IoErrorKind::PolicyDenied);
        assert_eq!(
            fs::read(outside.path().join("secret.txt")).expect("read outside file"),
            b"do not touch"
        );
    }
    assert!(temp_names(root.path()).is_empty());
}

#[cfg(unix)]
/// Creates a directory symlink on Unix for the traversal-rejection test.
fn create_dir_link(original: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(original, link)
}

#[cfg(windows)]
/// Creates a directory symlink/reparse point on Windows for the same test.
fn create_dir_link(original: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(original, link)
}

#[cfg(unix)]
/// Creates a file symlink on Unix for the destination-rejection test.
fn create_file_link(original: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(original, link)
}

#[cfg(windows)]
/// Creates a file symlink/reparse point on Windows for the same test.
fn create_file_link(original: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(original, link)
}

#[cfg(unix)]
#[test]
/// Raw non-UTF-8 Unix names remain distinct byte-for-byte through a confined
/// directory/file commit, verifying the platform boundary preserves bytes.
fn unix_raw_byte_names_round_trip_through_destination() {
    use std::os::unix::ffi::OsStringExt;

    let root = TempDir::new();
    let target = TargetDir::open(root.path()).expect("open target root");
    let raw_name = OsString::from_vec(Vec::from(&b"raw-\xff.bin"[..]));
    let path = SafePath::parse(Path::new(&raw_name)).expect("raw Unix name is allowed");
    let mut pending = target.create_file(&path, false).expect("create raw file");
    pending.write_all(b"raw").expect("write raw file");
    pending.commit().expect("commit raw file");
    assert_eq!(
        fs::read(root.path().join(&raw_name)).expect("read raw file"),
        b"raw"
    );
}

#[test]
/// Existing destination directories can receive a deferred modification time
/// through a no-follow directory handle; missing directories are not created.
fn directory_modified_time_is_set_without_creating_paths() {
    let root = TempDir::new();
    let target = TargetDir::open(root.path()).expect("open target root");
    let directory = safe("nested/dir");
    target
        .create_dir_all(&directory)
        .expect("create nested destination directory");
    let expected = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    target
        .set_dir_modified_time(&directory, expected)
        .expect("set directory mtime");
    let actual = fs::metadata(root.path().join("nested").join("dir"))
        .expect("stat directory")
        .modified()
        .expect("read directory mtime");
    let difference = if actual >= expected {
        actual.duration_since(expected)
    } else {
        expected.duration_since(actual)
    }
    .expect("time difference");
    assert!(
        difference < Duration::from_secs(2),
        "mtime difference: {difference:?}"
    );

    let missing = target
        .set_dir_modified_time(&safe("missing/dir"), expected)
        .expect_err("missing directory must not be created");
    let _ = missing;
    assert!(!root.path().join("missing").exists());
}
