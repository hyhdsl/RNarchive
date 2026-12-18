// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rnarchive::archive::zip::{ZipArchive, extract_zip_file};
use rnarchive::{CancelToken, EntryKind, ErrorCode, Limits};
use rnarchive_io::TargetDir;
use rnarchive_kernels::crc32;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-zip-test-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temporary directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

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

struct BuiltZip {
    bytes: Vec<u8>,
    local_headers: Vec<usize>,
    central_headers: Vec<usize>,
    eocd_offset: usize,
}

impl BuiltZip {
    fn cursor(&self) -> Cursor<Vec<u8>> {
        Cursor::new(self.bytes.clone())
    }
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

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

fn open(bytes: Vec<u8>) -> Result<ZipArchive<Cursor<Vec<u8>>>, rnarchive::RnError> {
    ZipArchive::open(Cursor::new(bytes), &Limits::default())
}

#[test]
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
fn cp437_names_decode_when_utf8_flag_is_absent() {
    let mut entry = TestEntry::new(vec![0x82, b'.', b't', b'x', b't'], b"cp437".to_vec());
    entry.flags = 0;
    let built = build_zip(&[entry]);
    let archive = open(built.bytes).expect("CP437 ZIP");
    assert_eq!(archive.entries()[0].display_name(), "é.txt");
}

#[test]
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

fn assert_open_error(bytes: Vec<u8>, expected: ErrorCode) {
    let error = open(bytes).expect_err("archive must be rejected");
    assert_eq!(error.code(), expected, "{error}");
}

#[test]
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
    let mut link = TestEntry::new("link", Vec::new());
    link.unix_mode = 0o120777;
    assert_open_error(build_zip(&[link]).bytes, ErrorCode::PolicyDenied);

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
fn python_style_stored_extraction_preserves_bytes_and_empty_directories() {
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
    let summary =
        extract_zip_file(&archive_path, &dest, false, &Limits::default()).expect("extract archive");
    assert_eq!(summary.files, 1);
    assert_eq!(summary.bytes, 7);
    assert!(dest.join("a").join("empty").is_dir());
    assert_eq!(
        fs::read(dest.join("a").join("file.txt")).unwrap(),
        b"payload"
    );
}

#[cfg(unix)]
#[test]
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
    extract_zip_file(&archive_path, &dest, false, &Limits::default()).expect("extract");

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
