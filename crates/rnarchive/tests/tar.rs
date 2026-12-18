// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use rnarchive::archive::tar::{
    TarTime, extract_tar, extract_tar_gz, read_tar_entries, read_tar_gz_entries, test_tar,
    test_tar_gz,
};
use rnarchive::{CancelToken, EntryKind, ErrorCode, Limits, RnError};
use rnarchive_io::TargetDir;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-tar-test-{}-{}",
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
struct Entry {
    name: Vec<u8>,
    prefix: Vec<u8>,
    data: Vec<u8>,
    typeflag: u8,
    mode: u32,
    mtime: i64,
    size_override: Option<u64>,
    gnu: bool,
}

impl Entry {
    fn new(name: impl Into<Vec<u8>>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            prefix: Vec::new(),
            data: data.into(),
            typeflag: b'0',
            mode: 0o644,
            mtime: 0,
            size_override: None,
            gnu: false,
        }
    }

    fn dir(name: impl Into<Vec<u8>>) -> Self {
        let mut entry = Self::new(name, Vec::new());
        entry.typeflag = b'5';
        entry.mode = 0o755;
        entry
    }

    fn special(name: impl Into<Vec<u8>>, typeflag: u8, data: impl Into<Vec<u8>>) -> Self {
        let mut entry = Self::new(name, data);
        entry.typeflag = typeflag;
        entry
    }

    fn pax(name: impl Into<Vec<u8>>, payload: Vec<u8>) -> Self {
        Self::special(name, b'x', payload)
    }
}

fn put_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    field[..width].copy_from_slice(text.as_bytes());
    field[width] = 0;
}

fn header(entry: &Entry) -> [u8; 512] {
    let mut block = [0_u8; 512];
    block[..entry.name.len()].copy_from_slice(&entry.name);
    block[100..108].fill(0);
    put_octal(&mut block[100..108], u64::from(entry.mode & 0o7777));
    put_octal(&mut block[108..116], 0);
    put_octal(&mut block[116..124], 0);
    put_octal(
        &mut block[124..136],
        entry.size_override.unwrap_or(entry.data.len() as u64),
    );
    put_octal(&mut block[136..148], entry.mtime.max(0) as u64);
    block[148..156].fill(b' ');
    block[156] = entry.typeflag;
    if entry.gnu {
        block[257..265].copy_from_slice(b"ustar  \0");
    } else {
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        block[345..345 + entry.prefix.len()].copy_from_slice(&entry.prefix);
    }
    let checksum: u64 = block.iter().map(|&byte| u64::from(byte)).sum();
    let text = format!("{checksum:06o}\0 ");
    block[148..156].copy_from_slice(text.as_bytes());
    block
}

fn append_entry(bytes: &mut Vec<u8>, entry: &Entry) {
    bytes.extend_from_slice(&header(entry));
    bytes.extend_from_slice(&entry.data);
    let padding = (512 - entry.data.len() % 512) % 512;
    bytes.resize(bytes.len() + padding, 0);
}

fn build_tar(entries: &[Entry]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for entry in entries {
        append_entry(&mut bytes, entry);
    }
    bytes.extend_from_slice(&[0_u8; 1024]);
    bytes
}

fn pax_record(key: &str, value: &[u8]) -> Vec<u8> {
    let body = key.len() + 1 + value.len() + 1;
    let mut digits = 1;
    loop {
        let total = digits + 1 + body;
        if total.to_string().len() == digits {
            let mut record = Vec::new();
            record.extend_from_slice(format!("{total} ").as_bytes());
            record.extend_from_slice(key.as_bytes());
            record.push(b'=');
            record.extend_from_slice(value);
            record.push(b'\n');
            return record;
        }
        digits = total.to_string().len();
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    encoder.write_all(data).expect("write gzip data");
    encoder.finish().expect("finish gzip")
}

fn entries(bytes: Vec<u8>) -> Result<Vec<rnarchive::archive::tar::TarEntry>, RnError> {
    read_tar_entries(Cursor::new(bytes), &Limits::default())
}

fn assert_code<T: std::fmt::Debug>(result: Result<T, RnError>, code: ErrorCode) {
    let error = result.expect_err("operation must fail");
    assert_eq!(error.code(), code, "{error}");
}

#[test]
fn reads_ustar_prefix_gnu_longname_and_pax_path() {
    let mut prefixed = Entry::new(b"file-with-a-long-name.txt".to_vec(), b"prefix".to_vec());
    prefixed.prefix = b"a/long/prefix".to_vec();
    let longname = format!("gnu/{}-name.txt", "n".repeat(120));
    let mut gnu_long = Entry::new(b"placeholder", b"gnu".to_vec());
    gnu_long.gnu = true;
    let mut gnu_longname_record = Entry::new(b"GNULongName", Vec::new());
    gnu_longname_record.typeflag = b'L';
    gnu_longname_record.data = longname.as_bytes().to_vec();
    gnu_longname_record.data.push(0);
    let pax_path = "pax/".to_owned() + &"p".repeat(150) + ".txt";
    let mut pax_header = Entry::pax(b"PaxHeaders/0001", pax_record("path", pax_path.as_bytes()));
    pax_header.mode = 0o644;
    let pax_entry = Entry::new(b"placeholder", b"pax".to_vec());
    let tar = build_tar(&[
        prefixed,
        gnu_longname_record,
        gnu_long,
        pax_header,
        pax_entry,
    ]);
    let entries = entries(tar).expect("parse supported names");
    let names: Vec<String> = entries.iter().map(|entry| entry.display_name()).collect();
    assert_eq!(names[0], "a/long/prefix/file-with-a-long-name.txt");
    assert_eq!(names[1], longname);
    assert_eq!(names[2], pax_path);
}

#[test]
fn pax_mtime_size_uid_and_global_comment_are_understood() {
    let mut pax = pax_record("mtime", b"1700000000.123456789");
    pax.extend_from_slice(&pax_record("size", b"4"));
    pax.extend_from_slice(&pax_record("uid", b"1000"));
    pax.extend_from_slice(&pax_record("uname", b"ignored"));
    let mut global = Entry::special(b"pax.global", b'g', pax_record("comment", b"hello"));
    global.mode = 0o644;
    let mut pax_header = Entry::pax(b"PaxHeaders/0001", pax);
    pax_header.mode = 0o644;
    let mut main = Entry::new(b"placeholder", b"data".to_vec());
    main.size_override = Some(0);
    let tar = build_tar(&[global, pax_header, main]);
    let entries = entries(tar).expect("parse PAX metadata");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].size(), 4);
    assert_eq!(entries[0].display_name(), "placeholder");
    assert_eq!(
        entries[0].modified(),
        Some(TarTime::new(1_700_000_000, 123_456_789).unwrap())
    );
    assert_eq!(entries[0].mode(), 0o644);
    assert_eq!(entries[0].kind(), EntryKind::File);
}

#[test]
fn rejects_links_special_sparse_and_unknown_pax_keywords() {
    for typeflag in *b"12346" {
        assert_code(
            entries(build_tar(&[Entry::special(
                b"special",
                typeflag,
                b"payload".to_vec(),
            )])),
            ErrorCode::PolicyDenied,
        );
    }
    assert_code(
        entries(build_tar(&[Entry::special(
            b"sparse",
            b'S',
            b"data".to_vec(),
        )])),
        ErrorCode::UnsupportedFeature,
    );
    let mut unknown = Entry::pax(b"PaxHeaders/0001", pax_record("SCHILY.xattr.user.x", b"v"));
    unknown.mode = 0o644;
    let mut main = Entry::new(b"file.txt", b"x".to_vec());
    main.mode = 0o644;
    assert_code(
        entries(build_tar(&[unknown, main])),
        ErrorCode::UnsupportedFeature,
    );
    let mut global = Entry::special(b"pax.global", b'g', pax_record("path", b"evil"));
    global.mode = 0o644;
    assert_code(entries(build_tar(&[global])), ErrorCode::UnsupportedFeature);
    let mut bad_mtime = Entry::pax(b"PaxHeaders/0001", pax_record("mtime", b"not-a-time"));
    bad_mtime.mode = 0o644;
    let mut main = Entry::new(b"file.txt", b"x".to_vec());
    main.mode = 0o644;
    assert_code(
        entries(build_tar(&[bad_mtime, main])),
        ErrorCode::CorruptData,
    );
}

#[test]
fn rejects_unsafe_names_duplicates_and_malformed_headers() {
    for name in [
        b"../escape.txt".to_vec(),
        b"/absolute.txt".to_vec(),
        b"a/../../escape".to_vec(),
    ] {
        assert_code(
            entries(build_tar(&[Entry::new(name, b"x".to_vec())])),
            ErrorCode::PolicyDenied,
        );
    }
    assert_code(
        entries(build_tar(&[
            Entry::new(b"same.txt", b"a".to_vec()),
            Entry::new(b"./same.txt", b"b".to_vec()),
        ])),
        ErrorCode::PolicyDenied,
    );
    let mut bad_checksum = build_tar(&[Entry::new(b"file.txt", b"x".to_vec())]);
    bad_checksum[0] ^= 1;
    assert_code(entries(bad_checksum), ErrorCode::CorruptData);
    let mut bad_magic = build_tar(&[Entry::new(b"file.txt", b"x".to_vec())]);
    bad_magic[257] = b'X';
    assert_code(entries(bad_magic), ErrorCode::InvalidFormat);
    assert_code(
        entries(b"plain text, not a tar archive".to_vec()),
        ErrorCode::InvalidFormat,
    );
    let mut truncated = build_tar(&[Entry::new(b"file.txt", b"payload".to_vec())]);
    truncated.truncate(600);
    assert_code(entries(truncated), ErrorCode::CorruptData);
    assert_eq!(
        entries(build_tar(&[Entry::dir(b"dir".to_vec())]))
            .expect("directory entry")
            .len(),
        1
    );
    let mut bad_dir = Entry::dir(b"dir");
    bad_dir.data = b"unexpected".to_vec();
    assert_code(entries(build_tar(&[bad_dir])), ErrorCode::CorruptData);
}

#[test]
fn trailing_data_rules_accept_zero_padding_and_reject_non_zero_bytes() {
    let mut tar = build_tar(&[Entry::new(b"file.txt", b"payload".to_vec())]);
    tar.extend_from_slice(&[0_u8; 1024]);
    assert_eq!(entries(tar).expect("zero padding").len(), 1);
    let mut with_garbage = build_tar(&[Entry::new(b"file.txt", b"payload".to_vec())]);
    with_garbage.extend_from_slice(&[0_u8; 512]);
    with_garbage.extend_from_slice(b"junk trailing data");
    assert_code(entries(with_garbage), ErrorCode::CorruptData);
    let mut only_one_zero_block = build_tar(&[Entry::new(b"file.txt", b"payload".to_vec())]);
    only_one_zero_block.truncate(only_one_zero_block.len() - 512);
    assert_code(entries(only_one_zero_block), ErrorCode::CorruptData);
}

#[test]
fn root_directory_markers_are_ignored_and_names_are_normalized() {
    let tar = build_tar(&[
        Entry::dir(b"./".to_vec()),
        Entry::dir(b"./dir/".to_vec()),
        Entry::new(b"./dir/file.txt", b"x".to_vec()),
    ]);
    let entries = entries(tar).expect("root marker and dot paths");
    let names: Vec<String> = entries.iter().map(|entry| entry.display_name()).collect();
    assert_eq!(names, vec!["./dir/", "./dir/file.txt"]);
    assert_eq!(entries[0].kind(), EntryKind::Directory);
    assert_eq!(entries[1].safe_path().as_path(), Path::new("dir/file.txt"));
}

#[test]
fn limits_are_checked_before_entry_data_is_exposed() {
    let tar = build_tar(&[
        Entry::new(b"first.txt", b"12345678".to_vec()),
        Entry::new(b"second.txt", b"x".to_vec()),
    ]);
    let first_only = Limits {
        max_entries: 1,
        ..Limits::default()
    };
    assert_eq!(entries(tar.clone()).expect("default limits").len(), 2);
    assert_code(
        read_tar_entries(Cursor::new(tar.clone()), &first_only).map(|_| ()),
        ErrorCode::LimitExceeded,
    );
    let small_entry = Limits {
        max_entry_size: 4,
        ..Limits::default()
    };
    assert_code(
        read_tar_entries(Cursor::new(tar.clone()), &small_entry).map(|_| ()),
        ErrorCode::LimitExceeded,
    );
    let small_total = Limits {
        max_total_size: 8,
        ..Limits::default()
    };
    assert_code(
        read_tar_entries(Cursor::new(tar), &small_total).map(|_| ()),
        ErrorCode::LimitExceeded,
    );
}

#[test]
fn gzip_concatenated_members_and_zero_padding_are_accepted() {
    let tar = build_tar(&[
        Entry::new(b"dir/first.txt", b"first payload".to_vec()),
        Entry::dir(b"dir/empty/".to_vec()),
        Entry::new(b"dir/second.txt", b"second payload".to_vec()),
    ]);
    let split = tar.len() / 2;
    let mut concatenated = gzip(&tar[..split]);
    concatenated.extend_from_slice(&gzip(&tar[split..]));
    concatenated.extend_from_slice(&[0_u8; 13]);
    let entries = read_tar_gz_entries(Cursor::new(concatenated.clone()), &Limits::default())
        .expect("concatenated gzip stream");
    assert_eq!(entries.len(), 3);
    let summary = test_tar_gz(Cursor::new(concatenated.clone()), &Limits::default())
        .expect("test concatenated stream");
    assert_eq!(summary.files, 2);
    let mut with_garbage = concatenated.clone();
    with_garbage.extend_from_slice(b"junk");
    assert_code(
        read_tar_gz_entries(Cursor::new(with_garbage), &Limits::default()).map(|_| ()),
        ErrorCode::CorruptData,
    );
}

#[test]
fn gzip_checksum_and_truncation_fail_without_committing_files() {
    let tar = build_tar(&[Entry::new(b"file.txt", b"payload".to_vec())]);
    let mut gz = gzip(&tar);
    let last = gz.len() - 1;
    gz[last] ^= 1;
    assert_code(
        test_tar_gz(Cursor::new(gz), &Limits::default()).map(|_| ()),
        ErrorCode::CorruptData,
    );
    let mut truncated = gzip(&tar);
    truncated.truncate(truncated.len() - 3);
    assert_code(
        test_tar_gz(Cursor::new(truncated), &Limits::default()).map(|_| ()),
        ErrorCode::CorruptData,
    );
    let summary = test_tar(Cursor::new(tar.clone()), &Limits::default()).expect("raw tar test");
    assert_eq!(summary.files, 1);
    let mut raw_truncated = tar;
    raw_truncated.truncate(600);
    assert_code(
        test_tar(Cursor::new(raw_truncated), &Limits::default()).map(|_| ()),
        ErrorCode::CorruptData,
    );
}

#[test]
fn extraction_commits_files_and_reports_incomplete_after_later_failure() {
    let tar = build_tar(&[Entry::new(b"first.txt", b"first payload".to_vec())]);
    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    let summary = extract_tar(
        Cursor::new(tar),
        &target,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract");
    assert_eq!(summary.files, 1);
    assert_eq!(summary.bytes, 13);
    assert_eq!(
        fs::read(temp.path().join("first.txt")).unwrap(),
        b"first payload"
    );

    let conflict = build_tar(&[Entry::new(b"first.txt", b"replacement".to_vec())]);
    let error = extract_tar(
        Cursor::new(conflict.clone()),
        &target,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect_err("no overwrite");
    assert_eq!(error.code(), ErrorCode::AlreadyExists);
    assert_eq!(
        fs::read(temp.path().join("first.txt")).unwrap(),
        b"first payload"
    );
    extract_tar(
        Cursor::new(conflict),
        &target,
        true,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("overwrite");
    assert_eq!(
        fs::read(temp.path().join("first.txt")).unwrap(),
        b"replacement"
    );

    let partial = build_tar(&[
        Entry::new(b"second.txt", b"second".to_vec()),
        Entry::new(b"../escape.txt", b"evil".to_vec()),
    ]);
    let destination = temp.path().join("partial");
    fs::create_dir_all(&destination).expect("create partial destination");
    let partial_target = TargetDir::open(&destination).expect("open partial destination");
    let error = extract_tar(
        Cursor::new(partial),
        &partial_target,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect_err("later invalid path");
    assert_eq!(error.code(), ErrorCode::PolicyDenied);
    assert!(
        error
            .message()
            .contains("extraction incomplete after 1 committed files"),
        "{error}"
    );
    assert_eq!(fs::read(destination.join("second.txt")).unwrap(), b"second");
    assert!(!temp.path().join("escape.txt").exists());
}

#[test]
fn tar_gz_extracts_the_same_tree_and_rejects_corrupt_members() {
    let tar = build_tar(&[
        Entry::dir(b"bundle/".to_vec()),
        Entry::new(b"bundle/file.txt", b"gzip payload".to_vec()),
        Entry::dir(b"bundle/empty/".to_vec()),
    ]);
    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    let summary = extract_tar_gz(
        Cursor::new(gzip(&tar)),
        &target,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract tar.gz");
    assert_eq!(summary.files, 1);
    assert_eq!(
        fs::read(temp.path().join("bundle").join("file.txt")).unwrap(),
        b"gzip payload"
    );
    assert!(temp.path().join("bundle").join("empty").is_dir());
}

#[test]
fn cancelled_extraction_commits_nothing() {
    let tar = build_tar(&[Entry::new(b"cancelled.txt", b"payload".to_vec())]);
    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    let cancel = CancelToken::new();
    cancel.cancel();
    let error = extract_tar(
        Cursor::new(tar),
        &target,
        false,
        &cancel,
        &Limits::default(),
    )
    .expect_err("cancelled extraction");
    assert_eq!(error.code(), ErrorCode::Interrupted);
    assert!(!temp.path().join("cancelled.txt").exists());
}

#[test]
fn gzip_optional_headers_are_accepted_but_do_not_determine_paths() {
    let tar = build_tar(&[Entry::new(b"real/path.txt", b"content".to_vec())]);
    let mut encoder = GzBuilder::new()
        .mtime(123_456_789)
        .filename("evil-name-from-gzip")
        .comment("ignored comment")
        .extra(vec![1, 2, 3, 4])
        .write(Vec::new(), Compression::new(6));
    encoder.write_all(&tar).expect("write gzip payload");
    let gz = encoder.finish().expect("finish gzip");
    let entries = read_tar_gz_entries(Cursor::new(gz), &Limits::default()).expect("read gzip");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].display_name(), "real/path.txt");
    assert_eq!(entries[0].safe_path().as_path(), Path::new("real/path.txt"));
}

#[cfg(unix)]
#[test]
fn unix_extraction_restores_executable_bits_and_mtime() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, UNIX_EPOCH};

    let mut entry = Entry::new(b"run.sh", b"#!/bin/sh\n".to_vec());
    entry.mode = 0o755;
    entry.mtime = 1_700_000_000;
    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    extract_tar(
        Cursor::new(build_tar(&[entry])),
        &target,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract");
    let metadata = fs::metadata(temp.path().join("run.sh")).expect("stat");
    let mode = metadata.permissions().mode();
    assert_eq!(mode & 0o111, 0o111);
    assert_eq!(mode & 0o600, 0o600);
    assert_eq!(mode & 0o007, 0o001);
    assert_eq!(
        metadata.modified().expect("mtime"),
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    );
}
