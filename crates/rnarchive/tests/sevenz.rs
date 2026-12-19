// SPDX-License-Identifier: GPL-3.0-or-later

//! 7z fixtures and reader/extraction regression tests.
//!
//! The binary fixtures are small archives generated with the official
//! 7-Zip `7zr`/`7za` tools from local test data. They cover solid LZMA2,
//! COPY/LZMA, Delta, BCJ2 and BCJ x86/PowerPC/IA64/ARM/ARMThumb/SPARC/ARM64/
//! RISC-V, a 16 MiB LZMA2 dictionary, an encrypted header, non-whitelisted
//! Swap2/BZip2/PPMd/Deflate methods, and a malformed payload CRC. Product-created
//! archives are exercised through the CLI tests too.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rnarchive::archive::sevenz::{
    SevenZArchive, info_sevenz_file_with_provider, list_sevenz_file_with_provider,
};
use rnarchive::{
    CancelToken, EntryKind, ErrorCode, Limits, PasswordContext, PasswordProvider, PasswordPurpose,
};
use rnarchive_io::TargetDir;
use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderConfiguration, EncoderMethod};

/// Serializes temporary directory names within this test process.
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Per-test unique temporary directory, removed when dropped.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a fresh temporary directory with a serialized name.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-sevenz-test-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temporary directory");
        Self { path }
    }

    /// Returns the temporary directory root.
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

/// 7zr-generated fixture bytes, compiled into the test binary.
const SOLID: &[u8] = include_bytes!("fixtures/sevenz/solid.7z");
const BCJ2: &[u8] = include_bytes!("fixtures/sevenz/bcj2.7z");
const COPY: &[u8] = include_bytes!("fixtures/sevenz/copy.7z");
const LZMA: &[u8] = include_bytes!("fixtures/sevenz/lzma.7z");
const LZMA2: &[u8] = include_bytes!("fixtures/sevenz/lzma2.7z");
const DELTA: &[u8] = include_bytes!("fixtures/sevenz/delta.7z");
const BCJ_PPC: &[u8] = include_bytes!("fixtures/sevenz/bcj-ppc.7z");
const BCJ_IA64: &[u8] = include_bytes!("fixtures/sevenz/bcj-ia64.7z");
const BCJ_ARM: &[u8] = include_bytes!("fixtures/sevenz/bcj-arm.7z");
const BCJ_ARMTHUMB: &[u8] = include_bytes!("fixtures/sevenz/bcj-armthumb.7z");
const BCJ_SPARC: &[u8] = include_bytes!("fixtures/sevenz/bcj-sparc.7z");
const BCJ_ARM64: &[u8] = include_bytes!("fixtures/sevenz/bcj-arm64.7z");
const BCJ_RISCV: &[u8] = include_bytes!("fixtures/sevenz/bcj-riscv.7z");
const BCJ_X86: &[u8] = include_bytes!("fixtures/sevenz/bcj-x86.7z");
const LZMA2_16M: &[u8] = include_bytes!("fixtures/sevenz/lzma2-16m.7z");
const BZIP2: &[u8] = include_bytes!("fixtures/sevenz/bzip2.7z");
const PPMD: &[u8] = include_bytes!("fixtures/sevenz/ppmd.7z");
const DEFLATE: &[u8] = include_bytes!("fixtures/sevenz/deflate.7z");
const ENCRYPTED: &[u8] = include_bytes!("fixtures/sevenz/encrypted.7z");
const SWAP2: &[u8] = include_bytes!("fixtures/sevenz/swap2.7z");

/// Opens fixture bytes with default limits.
fn open_all(
    bytes: &'static [u8],
) -> Result<SevenZArchive<Cursor<&'static [u8]>>, rnarchive::RnError> {
    SevenZArchive::open(Cursor::new(bytes), &Limits::default())
}

/// Asserts one public error code from a fallible test operation.
fn assert_code<T: std::fmt::Debug>(result: Result<T, rnarchive::RnError>, code: ErrorCode) {
    let error = result.expect_err("operation must fail");
    assert_eq!(error.code(), code, "{error}");
}

/// Builds a small COPY-compressed 7z from explicit entry metadata/data.
fn build_custom_7z(entries: Vec<(ArchiveEntry, Vec<u8>)>) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("create writer");
    writer.set_encrypt_header(false);
    writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::COPY)]);
    for (entry, data) in entries {
        writer
            .push_archive_entry(entry, Some(Cursor::new(data)))
            .expect("push entry");
    }
    writer.finish().expect("finish writer").into_inner()
}

#[test]
/// Solid LZMA2 and BCJ2 archives list, test and extract with shared metadata.
fn solid_and_bcj2_fixtures_test_and_extract() {
    for (bytes, expected_entries, expected_files) in [(SOLID, 5_usize, 3_u64), (BCJ2, 4, 3)] {
        let mut archive = open_all(bytes).expect("open fixture");
        assert_eq!(archive.entries().len(), expected_entries);
        let names: Vec<&str> = archive.entries().iter().map(|entry| entry.name()).collect();
        assert!(names.contains(&"alpha.txt"));
        assert!(names.contains(&"sub/note.txt"));
        let summary = archive.test(&CancelToken::new()).expect("test fixture");
        assert_eq!(summary.files, expected_files);
        assert_eq!(summary.bytes, 5007);
        let info = archive.info();
        assert_eq!(info.entries, expected_entries as u64);
        assert_eq!(info.files, expected_files);
        assert_eq!(info.file_bytes, 5007);
    }

    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    let mut archive = open_all(BCJ2).expect("open BCJ2 fixture");
    let expected_directory_mtime = archive
        .entries()
        .iter()
        .find(|entry| entry.name() == "sub")
        .and_then(|entry| entry.modified())
        .and_then(|time| time.to_system_time())
        .expect("fixture directory mtime");
    let extracted = archive
        .extract(&target, false, &CancelToken::new())
        .expect("extract BCJ2 fixture");
    assert_eq!(extracted.files, 3);
    assert_eq!(extracted.bytes, 5007);
    assert_eq!(fs::read(temp.path().join("alpha.txt")).unwrap().len(), 5000);
    assert_eq!(
        fs::read(temp.path().join("sub/note.txt")).unwrap(),
        b"note 7z"
    );
    assert_eq!(fs::read(temp.path().join("sub/empty.txt")).unwrap(), b"");
    assert!(temp.path().join("sub").is_dir());
    let actual_directory_mtime = fs::metadata(temp.path().join("sub"))
        .expect("stat directory")
        .modified()
        .expect("directory mtime");
    let difference = if actual_directory_mtime >= expected_directory_mtime {
        actual_directory_mtime.duration_since(expected_directory_mtime)
    } else {
        expected_directory_mtime.duration_since(actual_directory_mtime)
    }
    .expect("time difference");
    assert!(
        difference < Duration::from_secs(2),
        "7z directory mtime difference: {difference:?}"
    );
}

#[test]
/// All whitelisted codecs and filter variants are readable and valid.
fn whitelisted_method_and_filter_fixtures_are_accepted() {
    for (bytes, label) in [
        (COPY, "copy"),
        (LZMA, "lzma"),
        (LZMA2, "lzma2"),
        (BZIP2, "bzip2"),
        (PPMD, "ppmd"),
        (DEFLATE, "deflate"),
        (DELTA, "delta"),
        (BCJ_X86, "x86"),
        (BCJ_PPC, "ppc"),
        (BCJ_IA64, "ia64"),
        (BCJ_ARM, "arm"),
        (BCJ_ARMTHUMB, "armthumb"),
        (BCJ_SPARC, "sparc"),
        (BCJ_ARM64, "arm64"),
        (BCJ_RISCV, "riscv"),
    ] {
        let mut archive = open_all(bytes).expect(label);
        let listed = archive.entries();
        assert_eq!(listed.len(), 1, "{label}");
        assert_eq!(listed[0].kind(), EntryKind::File, "{label}");
        assert_eq!(listed[0].name(), "alpha.txt", "{label}");
        let summary = archive.test(&CancelToken::new()).expect(label);
        assert_eq!(summary.files, 1, "{label}");
        assert_eq!(summary.bytes, 5000, "{label}");
    }
}

#[test]
/// Encrypted headers require a password; unlisted filters are still rejected.
fn encrypted_and_unlisted_filters_are_rejected() {
    assert_code(open_all(ENCRYPTED).map(|_| ()), ErrorCode::PasswordRequired);
    assert_code(open_all(SWAP2).map(|_| ()), ErrorCode::UnsupportedMethod);
}

#[test]
/// Limits apply to entry count, declared sizes and decoder memory.
fn limits_are_enforced_before_exposure_and_decode() {
    let limits = Limits {
        max_entries: 4,
        ..Limits::default()
    };
    assert_code(
        SevenZArchive::open(Cursor::new(SOLID), &limits).map(|_| ()),
        ErrorCode::LimitExceeded,
    );
    let limits = Limits {
        max_entry_size: 100,
        ..Limits::default()
    };
    assert_code(
        SevenZArchive::open(Cursor::new(SOLID), &limits).map(|_| ()),
        ErrorCode::LimitExceeded,
    );
    let limits = Limits {
        max_total_size: 100,
        ..Limits::default()
    };
    assert_code(
        SevenZArchive::open(Cursor::new(SOLID), &limits).map(|_| ()),
        ErrorCode::LimitExceeded,
    );
    let limits = Limits {
        max_memory_bytes: 1024 * 1024,
        ..Limits::default()
    };
    let mut archive =
        SevenZArchive::open(Cursor::new(LZMA2_16M), &limits).expect("header fits memory limit");
    assert_code(archive.test(&CancelToken::new()), ErrorCode::LimitExceeded);
}

#[test]
/// Truncated and structurally corrupt archives fail without silent success.
fn truncated_archive_fails() {
    let mut truncated = SOLID.to_vec();
    truncated.truncate(truncated.len() - 8);
    assert_code(
        SevenZArchive::open(Cursor::new(truncated), &Limits::default()).map(|_| ()),
        ErrorCode::CorruptData,
    );
}

#[test]
/// A corrupted COPY payload is detected through the entry CRC.
fn corrupted_payload_fails_crc() {
    let mut corrupted = COPY.to_vec();
    corrupted[40] ^= 0xFF;
    let mut archive = SevenZArchive::open(Cursor::new(corrupted), &Limits::default())
        .expect("header remains valid");
    assert_code(archive.test(&CancelToken::new()), ErrorCode::CorruptData);
}

#[test]
/// Names and special attributes outside the profile are rejected at open.
fn unsafe_names_and_link_attributes_are_rejected() {
    for name in ["../escape.txt", "dir\\file.txt"] {
        let bytes = build_custom_7z(vec![(ArchiveEntry::new_file(name), b"bad".to_vec())]);
        assert_code(
            SevenZArchive::open(Cursor::new(bytes), &Limits::default()).map(|_| ()),
            ErrorCode::PolicyDenied,
        );
    }

    let mut device = ArchiveEntry::new_file("device");
    device.has_windows_attributes = true;
    device.windows_attributes = 0x8000 | (0o020000 << 16) | 0x20;
    let bytes = build_custom_7z(vec![(device, Vec::new())]);
    assert_code(
        SevenZArchive::open(Cursor::new(bytes), &Limits::default()).map(|_| ()),
        ErrorCode::PolicyDenied,
    );
}

/// Builds a Windows `IO_REPARSE_TAG_SYMLINK` payload with one relative target.
fn reparse_symlink(target: &str) -> Vec<u8> {
    let name: Vec<u8> = target.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut payload = Vec::new();
    payload.extend_from_slice(&0xA000_000Cu32.to_le_bytes());
    payload.extend_from_slice(&(12_u16 + name.len() as u16).to_le_bytes());
    payload.extend_from_slice(&0_u16.to_le_bytes());
    payload.extend_from_slice(&0_u16.to_le_bytes());
    payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
    payload.extend_from_slice(&0_u16.to_le_bytes());
    payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
    payload.extend_from_slice(&1_u32.to_le_bytes());
    payload.extend_from_slice(&name);
    payload
}

#[test]
/// Unix-mode and Windows-reparse 7z symbolic links parse, test and extract
/// through the strict relative-target path.
fn symlinks_parse_test_and_extract() {
    let target = ArchiveEntry::new_file("a.txt");
    let mut unix_link = ArchiveEntry::new_file("link");
    unix_link.has_windows_attributes = true;
    unix_link.windows_attributes = 0x8000 | (0o120777 << 16) | 0x20;
    let mut reparse_link = ArchiveEntry::new_file("wlink");
    reparse_link.has_windows_attributes = true;
    reparse_link.windows_attributes = 0x420;
    let bytes = build_custom_7z(vec![
        (target, b"payload".to_vec()),
        (unix_link, b"a.txt".to_vec()),
        (reparse_link, reparse_symlink("a.txt")),
    ]);
    let mut archive =
        SevenZArchive::open(Cursor::new(bytes), &Limits::default()).expect("open symlink archive");
    assert_eq!(archive.entries().len(), 3);
    assert_eq!(archive.entries()[1].kind(), EntryKind::Symlink);
    assert_eq!(archive.entries()[2].kind(), EntryKind::Symlink);
    assert!(archive.entries()[2].is_reparse_symlink());
    let info = archive.info();
    assert_eq!(info.files, 1);
    assert_eq!(info.directories, 0);
    assert_eq!(info.symlinks, 2);
    let tested = archive
        .test(&CancelToken::new())
        .expect("test symlink archive");
    assert_eq!(tested.files, 1);
    assert_eq!(tested.bytes, 7);

    #[cfg(unix)]
    {
        let temp = TempDir::new();
        let target_dir = TargetDir::open(temp.path()).expect("open target");
        archive
            .extract(&target_dir, false, &CancelToken::new())
            .expect("extract symlink archive");
        for name in ["link", "wlink"] {
            let path = temp.path().join(name);
            assert!(
                fs::symlink_metadata(&path)
                    .expect("symlink metadata")
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(
                fs::read_link(&path).expect("read link"),
                PathBuf::from("a.txt")
            );
        }
    }
}

#[test]
/// A pre-cancelled extraction stops before creating any file.
fn cancelled_extraction_commits_nothing() {
    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    let cancel = CancelToken::new();
    cancel.cancel();
    let mut archive = open_all(SOLID).expect("open fixture");
    assert_code(
        archive.extract(&target, false, &cancel),
        ErrorCode::Interrupted,
    );
    assert_eq!(
        fs::read_dir(temp.path()).expect("read destination").count(),
        0
    );
}

#[test]
/// Header-encrypted 7z metadata prompts through PasswordProvider exactly when
/// the header password is empty.
fn provider_supplies_header_encrypted_7z_password() {
    struct Provider {
        calls: u64,
    }

    impl PasswordProvider for Provider {
        fn provide(&mut self, context: &PasswordContext<'_>) -> Result<String, rnarchive::RnError> {
            assert_eq!(context.purpose, PasswordPurpose::Read);
            self.calls += 1;
            Ok("secret".to_owned())
        }
    }

    let temp = TempDir::new();
    let archive_path = temp.path().join("encrypted.7z");
    fs::write(&archive_path, ENCRYPTED).expect("write fixture");
    let mut provider = Provider { calls: 0 };
    let entries = list_sevenz_file_with_provider(
        &archive_path,
        &mut provider,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("list with provider");
    assert_eq!(provider.calls, 1);
    assert!(!entries.is_empty());
    let info = info_sevenz_file_with_provider(&archive_path, &mut provider, &Limits::default())
        .expect("info with provider");
    assert_eq!(provider.calls, 2);
    assert_eq!(info.entries, entries.len() as u64);
}
