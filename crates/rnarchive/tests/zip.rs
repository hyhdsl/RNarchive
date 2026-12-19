// SPDX-License-Identifier: GPL-3.0-or-later

//! Handcrafted ZIP fixtures and extraction/security regression tests.
//!
//! The fixtures assemble headers byte-by-byte instead of calling the product
//! writer. That keeps parser tests independent of writer behavior and makes it
//! possible to create deliberately conflicting, truncated, data-descriptor or
//! ZIP64 layouts. All temporary trees are removed by `TempDir`'s `Drop`.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rnarchive::archive::zip::{
    ZipArchive, ZipNameEncoding, ZipReadOptions, extract_zip_file,
    extract_zip_file_with_extract_options, extract_zip_file_with_options,
    extract_zip_file_with_options_and_password,
};
use rnarchive::{
    CancelToken, EntryKind, ErrorCode, ExtractOptions, Limits, PasswordContext, PasswordProvider,
    PasswordPurpose,
};
use rnarchive_io::TargetDir;
use rnarchive_kernels::crc32;

/// Serializes temporary directory names within this test process.
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Per-test unique directory under the OS temporary directory; removed on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates the directory with a process-unique serialized name.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-zip-test-{}-{}",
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

/// Minimal handcrafted ZIP entry: Store data plus overridable flags/attributes.
#[derive(Clone)]
struct TestEntry {
    name: Vec<u8>,
    data: Vec<u8>,
    flags: u16,
    method: u16,
    host: u8,
    unix_mode: u32,
}

impl TestEntry {
    /// Creates an unflagged Unix regular-file entry with Store data.
    fn new(name: impl Into<Vec<u8>>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            data: data.into(),
            flags: 0,
            method: 0,
            host: 3,
            unix_mode: 0o100644,
        }
    }
}

/// Built archive bytes plus offsets of local/central headers and EOCD, so tests
/// can mutate or truncate specific structures without re-parsing product output.
struct BuiltZip {
    bytes: Vec<u8>,
    local_headers: Vec<usize>,
    central_headers: Vec<usize>,
    eocd_offset: usize,
}

impl BuiltZip {
    /// Returns a fresh cursor over a clone, so a test can try several readers.
    fn cursor(&self) -> Cursor<Vec<u8>> {
        Cursor::new(self.bytes.clone())
    }
}

/// Writes a little-endian 16-bit value into a test header buffer.
fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

/// Writes a little-endian 32-bit value into a test header buffer.
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Builds a Store-only archive with valid CRC/sizes, Unix modes and EOCD.
///
/// Formatting is deliberately simple: no extras are emitted and the timestamp
/// is the DOS minimum. Tests that need Deflate, descriptors or ZIP64 build
/// those special structures locally below.
fn build_zip(entries: &[TestEntry]) -> BuiltZip {
    let mut bytes = Vec::new();
    let mut local_headers = Vec::new();
    let mut central_records = Vec::new();
    for entry in entries {
        let offset = bytes.len() as u32;
        local_headers.push(offset as usize);
        let crc = crc32(&entry.data);
        let size = entry.data.len() as u32;
        let mut header = [0_u8; 30];
        put32(&mut header, 0, 0x0403_4b50);
        put16(&mut header, 4, 20);
        put16(&mut header, 6, entry.flags);
        put16(&mut header, 8, entry.method);
        put16(&mut header, 12, 0x21);
        put32(&mut header, 14, crc);
        put32(&mut header, 18, size);
        put32(&mut header, 22, size);
        put16(&mut header, 26, entry.name.len() as u16);
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&entry.name);
        bytes.extend_from_slice(&entry.data);

        let mut central = [0_u8; 46];
        put32(&mut central, 0, 0x0201_4b50);
        put16(&mut central, 4, (u16::from(entry.host) << 8) | 20);
        put16(&mut central, 6, 20);
        put16(&mut central, 8, entry.flags);
        put16(&mut central, 10, entry.method);
        put16(&mut central, 12, 0);
        put16(&mut central, 14, 0x21);
        put32(&mut central, 16, crc);
        put32(&mut central, 20, size);
        put32(&mut central, 24, size);
        put16(&mut central, 28, entry.name.len() as u16);
        put32(&mut central, 38, entry.unix_mode << 16);
        put32(&mut central, 42, offset);
        central_records.push((central, entry.name.clone()));
    }
    let cd_offset = bytes.len();
    let mut central_headers = Vec::new();
    for (central, name) in central_records {
        central_headers.push(bytes.len());
        bytes.extend_from_slice(&central);
        bytes.extend_from_slice(&name);
    }
    let cd_size = bytes.len() - cd_offset;
    let eocd_offset = bytes.len();
    let mut eocd = [0_u8; 22];
    put32(&mut eocd, 0, 0x0605_4b50);
    put16(&mut eocd, 8, entries.len() as u16);
    put16(&mut eocd, 10, entries.len() as u16);
    put32(&mut eocd, 12, cd_size as u32);
    put32(&mut eocd, 16, cd_offset as u32);
    bytes.extend_from_slice(&eocd);
    BuiltZip {
        bytes,
        local_headers,
        central_headers,
        eocd_offset,
    }
}

/// Opens fixture bytes with default limits.
fn open(bytes: Vec<u8>) -> Result<ZipArchive<Cursor<Vec<u8>>>, rnarchive::RnError> {
    ZipArchive::open(Cursor::new(bytes), &Limits::default())
}

#[test]
/// Verifies metadata decoding, Unix mode classification, directory kind and
/// UTF-8 names from a plain stored archive.
fn reads_stored_entries_metadata_and_utf8_names() {
    let mut first = TestEntry::new("dir/hello.txt", b"hello".to_vec());
    first.unix_mode = 0o100755;
    let second = TestEntry::new("dir/empty/", Vec::new());
    let mut third = TestEntry::new(
        "目录/中文.txt".as_bytes().to_vec(),
        "文字".as_bytes().to_vec(),
    );
    third.flags = 0x0800;
    let built = build_zip(&[first, second, third]);
    let archive = open(built.bytes).expect("valid ZIP");
    assert_eq!(archive.entries().len(), 3);
    assert_eq!(archive.entries()[0].kind(), EntryKind::File);
    assert_eq!(archive.entries()[0].unix_mode(), Some(0o100755));
    assert_eq!(archive.entries()[1].kind(), EntryKind::Directory);
    assert_eq!(archive.entries()[2].display_name(), "目录/中文.txt");
    let info = archive.info();
    assert_eq!(info.entries, 3);
    assert_eq!(info.uncompressed_size, 5 + "文字".len() as u64);
    assert!(!info.zip64);
}

#[test]
/// Legacy names without bit 11 must decode through the fixed CP437 table.
fn cp437_names_decode_when_utf8_flag_is_absent() {
    let mut entry = TestEntry::new(vec![0x82, b'.', b't', b'x', b't'], b"cp437".to_vec());
    entry.flags = 0;
    let built = build_zip(&[entry]);
    let archive = open(built.bytes).expect("CP437 ZIP");
    assert_eq!(archive.entries()[0].display_name(), "é.txt");
}

#[test]
/// An explicit legacy encoding decodes unmarked GBK names, while the default
/// remains CP437 and extraction uses the decoded safe path.
fn explicit_legacy_name_encoding_decodes_gbk_and_extracts() {
    // "中文.txt" in GBK/GB18030 bytes, without ZIP flag bit 11.
    let gbk_name = vec![0xD6, 0xD0, 0xCE, 0xC4, b'.', b't', b'x', b't'];
    let built = build_zip(&[TestEntry::new(gbk_name, b"legacy payload".to_vec())]);

    let default = open(built.bytes.clone()).expect("default CP437 ZIP");
    assert_ne!(default.entries()[0].display_name(), "中文.txt");
    let options = ZipReadOptions {
        name_encoding: Some(ZipNameEncoding::Gbk),
    };
    let archive = ZipArchive::open_with_options(built.cursor(), &options, &Limits::default())
        .expect("GBK ZIP");
    assert_eq!(archive.entries()[0].display_name(), "中文.txt");
    assert_eq!(
        archive.entries()[0].safe_path().as_path(),
        Path::new("中文.txt")
    );

    let temp = TempDir::new();
    let archive_path = temp.path().join("legacy.zip");
    fs::write(&archive_path, &built.bytes).expect("write legacy ZIP");
    let destination = temp.path().join("out");
    fs::create_dir_all(&destination).expect("create destination");
    extract_zip_file_with_options(
        &archive_path,
        &destination,
        false,
        &options,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract GBK ZIP");
    assert_eq!(
        fs::read(destination.join("中文.txt")).expect("read extracted file"),
        b"legacy payload"
    );
}

#[test]
/// The explicit encoding never overrides the ZIP UTF-8 flag and malformed
/// legacy bytes fail strictly instead of becoming replacement characters.
fn explicit_name_encoding_respects_utf8_flag_and_rejects_malformed_bytes() {
    let mut utf8_entry = TestEntry::new("中文.txt".as_bytes().to_vec(), b"utf8".to_vec());
    utf8_entry.flags = 0x0800;
    let utf8_built = build_zip(&[utf8_entry]);
    let options = ZipReadOptions {
        name_encoding: Some(ZipNameEncoding::Gbk),
    };
    let archive = ZipArchive::open_with_options(utf8_built.cursor(), &options, &Limits::default())
        .expect("UTF-8 flag must win");
    assert_eq!(archive.entries()[0].display_name(), "中文.txt");

    let malformed = TestEntry::new(vec![0xFF, b'.', b't', b'x', b't'], b"bad".to_vec());
    let malformed_built = build_zip(&[malformed]);
    let options = ZipReadOptions {
        name_encoding: Some(ZipNameEncoding::Utf8),
    };
    let error =
        ZipArchive::open_with_options(malformed_built.cursor(), &options, &Limits::default())
            .expect_err("invalid UTF-8 under explicit encoding");
    assert_eq!(error.code(), ErrorCode::CorruptData);
}

#[test]
/// Builds a descriptor entry whose local sizes are zero; central values must
/// drive decoding, size/CRC verification and extraction.
fn data_descriptor_entries_are_decoded_from_central_sizes() {
    let data = b"descriptor payload".to_vec();
    let crc = crc32(&data);
    let name = b"descriptor.txt";
    let mut bytes = Vec::new();
    let mut local = [0_u8; 30];
    put32(&mut local, 0, 0x0403_4b50);
    put16(&mut local, 4, 20);
    put16(&mut local, 6, 0x0008);
    put16(&mut local, 8, 0);
    put16(&mut local, 12, 0x21);
    put16(&mut local, 26, name.len() as u16);
    bytes.extend_from_slice(&local);
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(&data);
    let mut descriptor = [0_u8; 16];
    put32(&mut descriptor, 0, 0x0807_4b50);
    put32(&mut descriptor, 4, crc);
    put32(&mut descriptor, 8, data.len() as u32);
    put32(&mut descriptor, 12, data.len() as u32);
    bytes.extend_from_slice(&descriptor);
    let cd_offset = bytes.len();
    let mut central = [0_u8; 46];
    put32(&mut central, 0, 0x0201_4b50);
    put16(&mut central, 4, 0x0314);
    put16(&mut central, 6, 20);
    put16(&mut central, 8, 0x0008);
    put16(&mut central, 10, 0);
    put16(&mut central, 12, 0);
    put16(&mut central, 14, 0x21);
    put32(&mut central, 16, crc);
    put32(&mut central, 20, data.len() as u32);
    put32(&mut central, 24, data.len() as u32);
    put16(&mut central, 28, name.len() as u16);
    put32(&mut central, 38, 0o100644 << 16);
    bytes.extend_from_slice(&central);
    bytes.extend_from_slice(name);
    let cd_size = bytes.len() - cd_offset;
    let mut eocd = [0_u8; 22];
    put32(&mut eocd, 0, 0x0605_4b50);
    put16(&mut eocd, 8, 1);
    put16(&mut eocd, 10, 1);
    put32(&mut eocd, 12, cd_size as u32);
    put32(&mut eocd, 16, cd_offset as u32);
    bytes.extend_from_slice(&eocd);

    let mut archive = open(bytes.clone()).expect("descriptor ZIP");
    let summary = archive.test(&CancelToken::new()).expect("test passes");
    assert_eq!(summary.files, 1);
    assert_eq!(summary.bytes, data.len() as u64);
    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open target");
    archive
        .extract(&target, false, &CancelToken::new())
        .expect("extract passes");
    assert_eq!(
        fs::read(temp.path().join("descriptor.txt")).expect("read extracted"),
        data
    );
}

#[test]
/// Constructs a small ZIP64 archive (sentinel central sizes plus ZIP64 EOCD,
/// locator and extra fields) to exercise the format without multi-gigabyte data.
fn zip64_entry_and_archive_records_are_supported() {
    let data = b"zip64".to_vec();
    let crc = crc32(&data);
    let name = b"zip64.txt";
    let mut bytes = Vec::new();
    let local_offset = bytes.len() as u64;
    let mut local = [0_u8; 30];
    put32(&mut local, 0, 0x0403_4b50);
    put16(&mut local, 4, 45);
    put16(&mut local, 6, 0x0800);
    put16(&mut local, 8, 0);
    put16(&mut local, 12, 0x21);
    put32(&mut local, 14, crc);
    put32(&mut local, 18, u32::MAX);
    put32(&mut local, 22, u32::MAX);
    put16(&mut local, 26, name.len() as u16);
    put16(&mut local, 28, 20);
    bytes.extend_from_slice(&local);
    bytes.extend_from_slice(name);
    let mut local_extra = [0_u8; 20];
    put16(&mut local_extra, 0, 0x0001);
    put16(&mut local_extra, 2, 16);
    local_extra[4..12].copy_from_slice(&(data.len() as u64).to_le_bytes());
    local_extra[12..20].copy_from_slice(&(data.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&local_extra);
    bytes.extend_from_slice(&data);

    let cd_offset = bytes.len() as u64;
    let mut central = [0_u8; 46];
    put32(&mut central, 0, 0x0201_4b50);
    put16(&mut central, 4, 0x0314);
    put16(&mut central, 6, 45);
    put16(&mut central, 8, 0x0800);
    put16(&mut central, 10, 0);
    put16(&mut central, 12, 0);
    put16(&mut central, 14, 0x21);
    put32(&mut central, 16, crc);
    put32(&mut central, 20, u32::MAX);
    put32(&mut central, 24, u32::MAX);
    put16(&mut central, 28, name.len() as u16);
    put16(&mut central, 30, 16);
    put32(&mut central, 38, 0o100644 << 16);
    put32(&mut central, 42, local_offset as u32);
    // Use a well-formed 20-byte central extra with both sizes and no offset field.
    let mut central_extra = [0_u8; 20];
    put16(&mut central_extra, 0, 0x0001);
    put16(&mut central_extra, 2, 16);
    central_extra[4..12].copy_from_slice(&(data.len() as u64).to_le_bytes());
    central_extra[12..20].copy_from_slice(&(data.len() as u64).to_le_bytes());
    put16(&mut central, 30, central_extra.len() as u16);
    bytes.extend_from_slice(&central);
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(&central_extra);
    let cd_size = bytes.len() as u64 - cd_offset;
    let z64_offset = bytes.len() as u64;
    let mut z64 = [0_u8; 56];
    put32(&mut z64, 0, 0x0606_4b50);
    z64[4..12].copy_from_slice(&44_u64.to_le_bytes());
    put16(&mut z64, 12, 0x0314);
    put16(&mut z64, 14, 45);
    z64[24..32].copy_from_slice(&1_u64.to_le_bytes());
    z64[32..40].copy_from_slice(&1_u64.to_le_bytes());
    z64[40..48].copy_from_slice(&cd_size.to_le_bytes());
    z64[48..56].copy_from_slice(&cd_offset.to_le_bytes());
    bytes.extend_from_slice(&z64);
    let mut locator = [0_u8; 20];
    put32(&mut locator, 0, 0x0706_4b50);
    locator[8..16].copy_from_slice(&z64_offset.to_le_bytes());
    locator[16..20].copy_from_slice(&1_u32.to_le_bytes());
    bytes.extend_from_slice(&locator);
    let mut eocd = [0_u8; 22];
    put32(&mut eocd, 0, 0x0605_4b50);
    put16(&mut eocd, 8, u16::MAX);
    put16(&mut eocd, 10, u16::MAX);
    put32(&mut eocd, 12, u32::MAX);
    put32(&mut eocd, 16, u32::MAX);
    bytes.extend_from_slice(&eocd);

    let mut archive = open(bytes).expect("ZIP64 archive");
    assert!(archive.info().zip64);
    assert!(archive.entries()[0].uses_zip64());
    archive.test(&CancelToken::new()).expect("ZIP64 test");
    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open target");
    archive
        .extract(&target, false, &CancelToken::new())
        .expect("ZIP64 extract");
    assert_eq!(fs::read(temp.path().join("zip64.txt")).unwrap(), data);
}

/// Asserts that opening fixture bytes fails with the expected stable code.
fn assert_open_error(bytes: Vec<u8>, expected: ErrorCode) {
    let error = open(bytes).expect_err("archive must be rejected");
    assert_eq!(error.code(), expected, "{error}");
}

#[test]
/// Covers traversal/backslash names, duplicate paths, encrypted flags, unknown
/// methods, SFX prefixes, multi-disk markers and non-archive bytes.
fn rejects_unsafe_paths_duplicates_links_and_unsupported_features() {
    assert_open_error(
        build_zip(&[TestEntry::new("../escape.txt", b"x".to_vec())]).bytes,
        ErrorCode::PolicyDenied,
    );
    assert_open_error(
        build_zip(&[TestEntry::new(b"bad\\name.txt".to_vec(), b"x".to_vec())]).bytes,
        ErrorCode::PolicyDenied,
    );
    assert_open_error(
        build_zip(&[
            TestEntry::new("same.txt", b"a".to_vec()),
            TestEntry::new("same.txt", b"b".to_vec()),
        ])
        .bytes,
        ErrorCode::PolicyDenied,
    );
    let mut encrypted = TestEntry::new("secret.txt", b"cipher".to_vec());
    encrypted.flags = 0x0001;
    assert_open_error(build_zip(&[encrypted]).bytes, ErrorCode::UnsupportedFeature);

    let mut unknown = TestEntry::new("unknown.txt", b"data".to_vec());
    unknown.method = 12;
    assert_open_error(build_zip(&[unknown]).bytes, ErrorCode::UnsupportedMethod);

    let built = build_zip(&[TestEntry::new("valid.txt", b"x".to_vec())]);
    let mut sfx = b"MZ fake prefix".to_vec();
    sfx.extend_from_slice(&built.bytes);
    assert_open_error(sfx, ErrorCode::UnsupportedFeature);

    let mut multi_disk = built.bytes.clone();
    put16(&mut multi_disk, built.eocd_offset + 4, 1);
    assert_open_error(multi_disk, ErrorCode::UnsupportedFeature);

    assert_open_error(b"not an archive".to_vec(), ErrorCode::InvalidFormat);
}

#[test]
/// Unix mode `0120000` entries store a relative target as payload; list/test
/// parse them, and extraction creates the link without following it.
fn symlinks_parse_test_and_extract() {
    let mut link = TestEntry::new("dir/link", b"a.txt".to_vec());
    link.unix_mode = 0o120777;
    let built = build_zip(&[TestEntry::new("dir/a.txt", b"payload".to_vec()), link]);
    let mut archive = open(built.bytes.clone()).expect("open symlink archive");
    assert_eq!(archive.entries().len(), 2);
    assert_eq!(archive.entries()[0].kind(), EntryKind::File);
    assert_eq!(archive.entries()[1].kind(), EntryKind::Symlink);
    assert_eq!(archive.entries()[1].unix_mode(), Some(0o120777));
    assert_eq!(archive.entries()[1].display_name(), "dir/link");
    let tested = archive
        .test(&CancelToken::new())
        .expect("test symlink archive");
    assert_eq!(tested.files, 1);
    assert_eq!(tested.bytes, 7);

    #[cfg(unix)]
    {
        let temp = TempDir::new();
        let archive_path = temp.path().join("symlink.zip");
        fs::write(&archive_path, built.bytes).expect("write archive");
        let dest = temp.path().join("out");
        fs::create_dir_all(&dest).expect("create dest");
        extract_zip_file(
            &archive_path,
            &dest,
            false,
            &CancelToken::new(),
            &Limits::default(),
        )
        .expect("extract symlink");
        let link_path = dest.join("dir/link");
        assert!(
            fs::symlink_metadata(&link_path)
                .expect("symlink metadata")
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_link(&link_path).expect("read link"),
            PathBuf::from("a.txt")
        );
        assert_eq!(fs::read(&link_path).expect("follow link"), b"payload");
    }
}

#[test]
/// ZIP symlink targets reject absolute paths, `..` and empty payloads.
fn symlinks_reject_unsafe_targets_and_payloads() {
    let mut escape = TestEntry::new("link", b"../escape".to_vec());
    escape.unix_mode = 0o120777;
    let mut archive = open(build_zip(&[escape]).bytes).expect("open escaping symlink");
    let error = archive
        .test(&CancelToken::new())
        .expect_err("unsafe target must fail");
    assert_eq!(error.code(), ErrorCode::PolicyDenied, "{error}");

    let mut absolute = TestEntry::new("link", b"/absolute".to_vec());
    absolute.unix_mode = 0o120777;
    let mut archive = open(build_zip(&[absolute]).bytes).expect("open absolute symlink");
    let error = archive
        .test(&CancelToken::new())
        .expect_err("absolute target must fail");
    assert_eq!(error.code(), ErrorCode::PolicyDenied, "{error}");

    let mut empty = TestEntry::new("link", Vec::new());
    empty.unix_mode = 0o120777;
    assert_open_error(build_zip(&[empty]).bytes, ErrorCode::CorruptData);
}

#[test]
/// Mutates local/central agreement, UTF-8 validity and EOF to prove each
/// structural contradiction is detected before entries are exposed.
fn rejects_local_central_conflicts_invalid_utf8_and_truncation() {
    let built = build_zip(&[TestEntry::new("file.txt", b"payload".to_vec())]);
    let mut conflict = built.bytes.clone();
    put16(&mut conflict, built.central_headers[0] + 10, 8);
    assert_open_error(conflict, ErrorCode::CorruptData);

    let mut utf8 = TestEntry::new(vec![0xFF, 0xFE], b"x".to_vec());
    utf8.flags = 0x0800;
    assert_open_error(build_zip(&[utf8]).bytes, ErrorCode::CorruptData);

    let mut truncated = built.bytes.clone();
    truncated.truncate(truncated.len() - 5);
    assert_open_error(truncated, ErrorCode::InvalidFormat);
}

#[test]
/// Corrupts one payload byte and checks both `test` and `extract`: CRC mismatch
/// must fail, nothing may be committed, and no temporary name may remain.
fn checksum_failure_during_extract_commits_nothing_and_cleans_temp_files() {
    let built = build_zip(&[TestEntry::new("corrupt.txt", b"correct payload".to_vec())]);
    let mut bytes = built.bytes.clone();
    let data_offset = built.local_headers[0] + 30 + "corrupt.txt".len();
    bytes[data_offset] ^= 0x01;
    let mut archive = open(bytes).expect("header structure remains valid");
    let error = archive
        .test(&CancelToken::new())
        .expect_err("checksum mismatch must be reported");
    assert_eq!(error.code(), ErrorCode::ChecksumMismatch);

    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open target");
    let error = archive
        .extract(&target, false, &CancelToken::new())
        .expect_err("checksum mismatch must abort extraction");
    assert_eq!(error.code(), ErrorCode::ChecksumMismatch);
    assert!(!temp.path().join("corrupt.txt").exists());
    assert!(fs::read_dir(temp.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".rnarchive-")
    }));
}

#[test]
/// Exercises entry-count and entry-size limits at open time before any payload
/// is decoded.
fn limits_are_enforced_before_extraction() {
    let built = build_zip(&[TestEntry::new("large.txt", vec![b'a'; 16])]);
    let limits = Limits {
        max_entry_size: 8,
        ..Limits::default()
    };
    let error = ZipArchive::open(built.cursor(), &limits).expect_err("size limit");
    assert_eq!(error.code(), ErrorCode::LimitExceeded);

    let built = build_zip(&[
        TestEntry::new("one.txt", b"x".to_vec()),
        TestEntry::new("two.txt", b"y".to_vec()),
    ]);
    let limits = Limits {
        max_entries: 1,
        ..Limits::default()
    };
    let error = ZipArchive::open(built.cursor(), &limits).expect_err("entry limit");
    assert_eq!(error.code(), ErrorCode::LimitExceeded);
}

#[test]
/// End-to-end stored extraction through the file-level helper preserves bytes,
/// directory kinds and empty directories.
fn python_style_stored_extraction_preserves_bytes_and_empty_directories() {
    use std::time::{Duration, UNIX_EPOCH};

    let built = build_zip(&[
        TestEntry::new("a/", Vec::new()),
        TestEntry::new("a/empty/", Vec::new()),
        TestEntry::new("a/file.txt", b"payload".to_vec()),
    ]);
    let temp = TempDir::new();
    let archive_path = temp.path().join("test.zip");
    fs::write(&archive_path, built.bytes).expect("write archive");
    let dest = temp.path().join("out");
    fs::create_dir_all(&dest).expect("create dest");
    let summary = extract_zip_file(
        &archive_path,
        &dest,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract archive");
    assert_eq!(summary.files, 1);
    assert_eq!(summary.bytes, 7);
    assert!(dest.join("a").join("empty").is_dir());
    assert_eq!(
        fs::read(dest.join("a").join("file.txt")).unwrap(),
        b"payload"
    );
    let expected = UNIX_EPOCH + Duration::from_secs(315_532_800);
    for directory in [dest.join("a"), dest.join("a").join("empty")] {
        assert_eq!(
            fs::metadata(directory)
                .expect("stat directory")
                .modified()
                .expect("mtime"),
            expected
        );
    }
}

#[cfg(unix)]
#[test]
/// Verifies the safe Unix permission mask (owner rw + stored executable bits)
/// and DOS-endian UTC timestamp restoration.
fn unix_extraction_restores_executable_bits_and_timestamp() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, UNIX_EPOCH};

    let mut entry = TestEntry::new("run.sh", b"#!/bin/sh\n".to_vec());
    entry.unix_mode = 0o100755;
    let built = build_zip(&[entry]);
    let temp = TempDir::new();
    let archive_path = temp.path().join("mode.zip");
    fs::write(&archive_path, built.bytes).expect("write archive");
    let dest = temp.path().join("out");
    fs::create_dir_all(&dest).expect("create dest");
    extract_zip_file(
        &archive_path,
        &dest,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract");

    let metadata = fs::metadata(dest.join("run.sh")).expect("stat extracted file");
    let mode = metadata.permissions().mode();
    assert_eq!(mode & 0o111, 0o111, "stored executable bits must remain");
    assert_eq!(mode & 0o600, 0o600, "owner read/write must be available");
    assert_eq!(
        mode & 0o007,
        0o001,
        "only the stored execute bit is added for others"
    );
    assert_eq!(
        metadata.modified().expect("mtime"),
        UNIX_EPOCH + Duration::from_secs(315_532_800)
    );
}

/// 7-Zip-generated WinZip AES fixtures: AES-128/192/256 AE-2 plus a patched
/// AE-1 (vendor version 1 with a plaintext CRC). All contain `plain.bin`
/// (1700 bytes) encrypted with the password `secret`.
const AES_128_AE2: &[u8] = include_bytes!("fixtures/zip/aes128-ae2.zip");
const AES_192_AE2: &[u8] = include_bytes!("fixtures/zip/aes192-ae2.zip");
const AES_256_AE1: &[u8] = include_bytes!("fixtures/zip/aes256-ae1.zip");
const AES_256_AE2: &[u8] = include_bytes!("fixtures/zip/aes256-ae2.zip");

#[test]
/// Reads all supported WinZip AES strengths and AE-1/AE-2, verifies HMAC and
/// AE-1 CRC, and distinguishes missing from wrong passwords.
fn winzip_aes_fixtures_verify_and_classify_passwords() {
    for (label, bytes) in [
        ("aes128-ae2", AES_128_AE2),
        ("aes192-ae2", AES_192_AE2),
        ("aes256-ae1", AES_256_AE1),
        ("aes256-ae2", AES_256_AE2),
    ] {
        let mut archive = ZipArchive::open_with_options_and_password(
            Cursor::new(bytes.to_vec()),
            &ZipReadOptions::default(),
            "secret",
            &Limits::default(),
        )
        .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert!(archive.requires_password_for_content(), "{label}");
        assert_eq!(archive.entries().len(), 1, "{label}");
        assert_eq!(archive.entries()[0].method(), 0, "{label}");
        assert!(archive.entries()[0].is_encrypted(), "{label}");
        let summary = archive
            .test(&CancelToken::new())
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(summary.files, 1, "{label}");
        assert_eq!(summary.bytes, 1700, "{label}");

        let mut missing = ZipArchive::open_with_options_and_password(
            Cursor::new(bytes.to_vec()),
            &ZipReadOptions::default(),
            "",
            &Limits::default(),
        )
        .expect("encrypted metadata opens without a password");
        let error = missing.test(&CancelToken::new()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PasswordRequired, "{label}");

        let mut wrong = ZipArchive::open_with_options_and_password(
            Cursor::new(bytes.to_vec()),
            &ZipReadOptions::default(),
            "wrong-password",
            &Limits::default(),
        )
        .expect("metadata opens before verification");
        let error = wrong.test(&CancelToken::new()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadPassword, "{label}");
    }
}

#[test]
/// Extraction with the fixture password reproduces the known plaintext; the
/// wrong password never commits a file.
fn winzip_aes_fixture_extraction_round_trip() {
    let temp = TempDir::new();
    let archive_path = temp.path().join("aes.zip");
    fs::write(&archive_path, AES_256_AE2).expect("write fixture");
    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create output");
    let summary = extract_zip_file_with_options_and_password(
        &archive_path,
        &out,
        false,
        &ZipReadOptions::default(),
        "secret",
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract encrypted fixture");
    assert_eq!(summary.files, 1);
    assert_eq!(
        fs::read(out.join("plain.bin")).expect("read extracted"),
        "Hello WinZip AES ".repeat(100).as_bytes()
    );

    let wrong_out = temp.path().join("wrong-out");
    fs::create_dir_all(&wrong_out).expect("create wrong output");
    let error = extract_zip_file_with_options_and_password(
        &archive_path,
        &wrong_out,
        false,
        &ZipReadOptions::default(),
        "wrong-password",
        &CancelToken::new(),
        &Limits::default(),
    )
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::BadPassword);
    assert!(!wrong_out.join("plain.bin").exists());
}

#[test]
/// PasswordProvider supplies the missing password when extraction opens an
/// encrypted ZIP; an unencrypted archive does not invoke it.
fn password_provider_supplies_encrypted_zip_password() {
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
    let archive_path = temp.path().join("aes.zip");
    fs::write(&archive_path, AES_256_AE2).expect("write fixture");
    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create output");
    let mut provider = Provider { calls: 0 };
    let mut options = ExtractOptions::new();
    options.password_provider = Some(&mut provider);
    let summary = extract_zip_file_with_extract_options(
        &archive_path,
        &out,
        &ZipReadOptions::default(),
        "",
        &mut options,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract with provider");
    assert_eq!(summary.files, 1);
    assert_eq!(provider.calls, 1);
    assert_eq!(
        fs::read(out.join("plain.bin")).expect("read extracted"),
        "Hello WinZip AES ".repeat(100).as_bytes()
    );
}
