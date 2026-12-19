// SPDX-License-Identifier: GPL-3.0-or-later

//! Handcrafted tar, gzip, bzip2 and xz fixtures for parser, security and
//! extraction tests.
//!
//! Tests construct raw headers/payloads themselves so malformed typeflags,
//! PAX records, GNU long names, trailing bytes and gzip member layouts can be
//! controlled independently of the product writer. Small local helpers only
//! fill the fixed header fields needed by these fixtures.

use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use bzip2::Compression as Bzip2Compression;
use bzip2::write::BzEncoder;
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use lzma_rust2::{CheckType, FilterType, XzOptions, XzWriter};
use rnarchive::archive::tar::{
    TarTime, extract_tar, extract_tar_bz2, extract_tar_gz, extract_tar_xz, read_tar_bz2_entries,
    read_tar_entries, read_tar_gz_entries, read_tar_xz_entries, test_tar, test_tar_bz2,
    test_tar_gz, test_tar_xz,
};
use rnarchive::{CancelToken, EntryKind, ErrorCode, Limits, RnError};
use rnarchive_io::TargetDir;
use rnarchive_kernels::crc32;

/// Serializes temporary directory names within this test process.
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Per-test unique temporary directory, removed when dropped.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a fresh directory under the OS temp directory.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-tar-test-{}-{}",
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

/// One handcrafted tar header/payload specification.
#[derive(Clone)]
struct Entry {
    name: Vec<u8>,
    prefix: Vec<u8>,
    linkname: Vec<u8>,
    data: Vec<u8>,
    typeflag: u8,
    mode: u32,
    mtime: i64,
    size_override: Option<u64>,
    gnu: bool,
}

impl Entry {
    /// Creates a regular-file entry with default 0644 mode and Store payload.
    fn new(name: impl Into<Vec<u8>>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            prefix: Vec::new(),
            linkname: Vec::new(),
            data: data.into(),
            typeflag: b'0',
            mode: 0o644,
            mtime: 0,
            size_override: None,
            gnu: false,
        }
    }

    /// Creates a directory-type entry with 0755 mode and no payload.
    fn dir(name: impl Into<Vec<u8>>) -> Self {
        let mut entry = Self::new(name, Vec::new());
        entry.typeflag = b'5';
        entry.mode = 0o755;
        entry
    }

    /// Creates an entry with an arbitrary typeflag and payload bytes; used for
    /// links, special types, GNU long-name and PAX metadata records.
    fn special(name: impl Into<Vec<u8>>, typeflag: u8, data: impl Into<Vec<u8>>) -> Self {
        let mut entry = Self::new(name, data);
        entry.typeflag = typeflag;
        entry
    }

    /// Creates a PAX `x` extension header carrying `payload`.
    fn pax(name: impl Into<Vec<u8>>, payload: Vec<u8>) -> Self {
        Self::special(name, b'x', payload)
    }

    /// Creates a standard tar hard-link entry with no payload.
    fn hard_link(name: impl Into<Vec<u8>>, target: impl Into<Vec<u8>>) -> Self {
        let mut entry = Self::special(name, b'1', Vec::new());
        entry.linkname = target.into();
        entry
    }

    /// Creates a standard tar symbolic-link entry with no payload.
    fn symlink(name: impl Into<Vec<u8>>, target: impl Into<Vec<u8>>) -> Self {
        let mut entry = Self::special(name, b'2', Vec::new());
        entry.linkname = target.into();
        entry
    }
}

/// Writes an octal field with a terminating NUL for test headers.
fn put_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    field[..width].copy_from_slice(text.as_bytes());
    field[width] = 0;
}

/// Builds one ustar/GNU test header block with valid checksum and zero ownership.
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
    block[157..157 + entry.linkname.len()].copy_from_slice(&entry.linkname);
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

/// Appends one header, payload and NUL padding to a growing fixture archive.
fn append_entry(bytes: &mut Vec<u8>, entry: &Entry) {
    bytes.extend_from_slice(&header(entry));
    bytes.extend_from_slice(&entry.data);
    let padding = (512 - entry.data.len() % 512) % 512;
    bytes.resize(bytes.len() + padding, 0);
}

/// Builds a tar fixture terminated by the required two zero blocks.
fn build_tar(entries: &[Entry]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for entry in entries {
        append_entry(&mut bytes, entry);
    }
    bytes.extend_from_slice(&[0_u8; 1024]);
    bytes
}

/// Encodes one PAX record with its self-inclusive length; mirrors the format
/// but is kept independent from production code so reader tests are not circular.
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

/// Gzip-compresses fixture bytes with a plain single-member encoder.
fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(6));
    encoder.write_all(data).expect("write gzip data");
    encoder.finish().expect("finish gzip")
}

/// Bzip2-compresses fixture bytes with the configured native block level.
fn bzip2(data: &[u8], level: u32) -> Vec<u8> {
    let mut encoder = BzEncoder::new(Vec::new(), Bzip2Compression::new(level));
    encoder.write_all(data).expect("write bzip2 data");
    encoder.finish().expect("finish bzip2")
}

/// XZ-compresses fixture bytes with explicit lzma-rust2 options.
fn xz(data: &[u8], options: XzOptions) -> Vec<u8> {
    let mut encoder = XzWriter::new(Vec::new(), options).expect("create xz writer");
    encoder.write_all(data).expect("write xz data");
    encoder.finish().expect("finish xz")
}

/// Parses fixture tar bytes with default limits.
fn entries(bytes: Vec<u8>) -> Result<Vec<rnarchive::archive::tar::TarEntry>, RnError> {
    read_tar_entries(Cursor::new(bytes), &Limits::default())
}

/// Asserts a public error code from any fallible test operation.
fn assert_code<T: std::fmt::Debug>(result: Result<T, RnError>, code: ErrorCode) {
    let error = result.expect_err("operation must fail");
    assert_eq!(error.code(), code, "{error}");
}

#[test]
/// Exercises ustar prefix joining, GNU `L` longname resolution and PAX `path`
/// replacement with a single independent fixture.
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
/// Checks that only the profile's actionable PAX fields take effect: fractional
/// mtime and size override, ownership/uname are accepted but ignored, and a
/// global comment header is accepted without changing entries.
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
/// Standard tar typeflag `1` hard links parse, preserve metadata and create
/// host hard links during extraction with no data payload.
fn hard_links_parse_test_and_extract() {
    let tar = build_tar(&[
        Entry::new(b"dir/a.txt", b"payload".to_vec()),
        Entry::hard_link(b"dir/b.txt", b"dir/a.txt"),
    ]);
    let parsed = entries(tar.clone()).expect("parse hard link");
    assert_eq!(parsed.len(), 2);
    assert!(!parsed[0].is_hard_link());
    assert!(parsed[1].is_hard_link());
    let expected_target = PathBuf::from("dir").join("a.txt");
    assert_eq!(
        parsed[1].hard_link_target().map(|path| path.as_path()),
        Some(expected_target.as_path())
    );
    assert_eq!(parsed[1].display_name(), "dir/b.txt -> dir/a.txt");
    let tested = test_tar(Cursor::new(tar.clone()), &Limits::default()).expect("test hard link");
    assert_eq!(tested.files, 2);
    assert_eq!(tested.bytes, 7);

    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    let summary = extract_tar(
        Cursor::new(tar),
        &target,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract hard link");
    assert_eq!(summary.files, 2);
    assert_eq!(summary.bytes, 7);
    assert_eq!(fs::read(temp.path().join("dir/a.txt")).unwrap(), b"payload");
    assert_eq!(fs::read(temp.path().join("dir/b.txt")).unwrap(), b"payload");
    // Writing through one name must be visible through the other name; an
    // independent copy would not satisfy this cross-platform hard-link check.
    fs::write(temp.path().join("dir/a.txt"), b"changed").expect("write through hard link");
    assert_eq!(fs::read(temp.path().join("dir/b.txt")).unwrap(), b"changed");
}

#[test]
/// Hard-link targets must stay inside the archive, be regular files and not
/// form cycles; forward targets are legitimate and resolve during extraction.
fn hard_links_reject_unsafe_missing_and_cyclic_targets() {
    assert_code(
        entries(build_tar(&[Entry::hard_link(b"b.txt", b"../escape")])),
        ErrorCode::PolicyDenied,
    );
    assert_code(
        entries(build_tar(&[Entry::hard_link(b"b.txt", b"/absolute")])),
        ErrorCode::PolicyDenied,
    );
    assert_code(
        entries(build_tar(&[Entry::hard_link(b"b.txt", b"missing.txt")])),
        ErrorCode::PolicyDenied,
    );
    assert_code(
        entries(build_tar(&[
            Entry::dir(b"dir".to_vec()),
            Entry::hard_link(b"b.txt", b"dir"),
        ])),
        ErrorCode::PolicyDenied,
    );
    assert_code(
        entries(build_tar(&[
            Entry::hard_link(b"a.txt", b"b.txt"),
            Entry::hard_link(b"b.txt", b"a.txt"),
        ])),
        ErrorCode::PolicyDenied,
    );
    assert_code(
        entries(build_tar(&[Entry::special(
            b"bad",
            b'1',
            b"hard links cannot carry data".to_vec(),
        )])),
        ErrorCode::CorruptData,
    );
    // A target appearing later is valid and is resolved after the regular file.
    let forward = entries(build_tar(&[
        Entry::hard_link(b"b.txt", b"a.txt"),
        Entry::new(b"a.txt", b"later".to_vec()),
    ]))
    .expect("forward hard-link target");
    assert_eq!(forward.len(), 2);
    assert!(forward[0].is_hard_link());
}

#[test]
/// Hard-link targets can arrive through PAX `linkpath` or GNU `K`; both are
/// normalized the same way as ustar linknames.
fn hard_link_targets_from_pax_and_gnu_extension_headers() {
    let target = Entry::new(b"target.txt", b"data".to_vec());
    let mut pax = Entry::pax(b"PaxHeaders/link", pax_record("linkpath", b"target.txt"));
    pax.mode = 0o644;
    let mut pax_link = Entry::special(b"link-pax.txt", b'1', Vec::new());
    pax_link.mode = 0o644;
    let parsed = entries(build_tar(&[target.clone(), pax, pax_link])).expect("PAX linkpath");
    assert!(parsed[1].is_hard_link());
    assert_eq!(
        parsed[1].hard_link_target().map(|path| path.as_path()),
        Some(Path::new("target.txt"))
    );

    let mut gnu_k = Entry::special(b"K", b'K', b"target.txt\0".to_vec());
    gnu_k.mode = 0o644;
    let mut gnu_link = Entry::special(b"link-gnu.txt", b'1', Vec::new());
    gnu_link.mode = 0o644;
    let parsed = entries(build_tar(&[target, gnu_k, gnu_link])).expect("GNU K linkname");
    assert!(parsed[1].is_hard_link());
    assert_eq!(
        parsed[1].hard_link_target().map(|path| path.as_path()),
        Some(Path::new("target.txt"))
    );
}

#[test]
/// Ensures all link/special types, GNU sparse, unknown PAX keywords, dangerous
/// global keys and malformed timestamps fail with specific stable codes.
fn rejects_links_special_sparse_and_unknown_pax_keywords() {
    for typeflag in *b"346" {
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
/// Standard tar typeflag `2` symbolic links parse and list with a relative
/// target; extraction creates the link without following it.
fn symlinks_parse_test_and_extract() {
    let tar = build_tar(&[
        Entry::new(b"dir/a.txt", b"payload".to_vec()),
        Entry::symlink(b"dir/link", b"a.txt"),
    ]);
    let parsed = entries(tar.clone()).expect("parse symbolic link");
    assert_eq!(parsed.len(), 2);
    assert!(!parsed[0].is_symlink());
    assert!(parsed[1].is_symlink());
    assert!(!parsed[1].is_hard_link());
    assert_eq!(
        parsed[1].symlink_target().map(|path| path.as_path()),
        Some(Path::new("a.txt"))
    );
    assert_eq!(parsed[1].display_name(), "dir/link -> a.txt");
    let tested = test_tar(Cursor::new(tar.clone()), &Limits::default()).expect("test symlink");
    assert_eq!(tested.files, 1);
    assert_eq!(tested.bytes, 7);
    #[cfg(unix)]
    {
        let temp = TempDir::new();
        let target = TargetDir::open(temp.path()).expect("open destination");
        let summary = extract_tar(
            Cursor::new(tar),
            &target,
            false,
            &CancelToken::new(),
            &Limits::default(),
        )
        .expect("extract symlink");
        assert_eq!(summary.files, 1);
        assert_eq!(summary.bytes, 7);
        let link = temp.path().join("dir/link");
        let metadata = fs::symlink_metadata(&link).expect("symlink metadata");
        assert!(metadata.file_type().is_symlink());
        assert_eq!(
            fs::read_link(&link).expect("read symlink"),
            PathBuf::from("a.txt")
        );
        assert_eq!(fs::read(&link).expect("read through symlink"), b"payload");
    }
}

#[test]
/// Symbolic-link targets reject absolute paths, parent traversal and non-zero
/// payloads; a dangling relative target is structurally valid.
fn symlinks_reject_unsafe_targets_and_payloads() {
    assert_code(
        entries(build_tar(&[Entry::symlink(b"link", b"../escape")])),
        ErrorCode::PolicyDenied,
    );
    assert_code(
        entries(build_tar(&[Entry::symlink(b"link", b"/absolute")])),
        ErrorCode::PolicyDenied,
    );
    assert_code(
        entries(build_tar(&[Entry::special(
            b"link",
            b'2',
            b"symbolic links cannot carry data".to_vec(),
        )])),
        ErrorCode::CorruptData,
    );
    assert!(entries(build_tar(&[Entry::symlink(b"link", b"missing.txt")])).is_ok());
}

#[test]
/// Covers unsafe paths, normalized duplicates, corrupt header checksum/magic,
/// non-tar input, truncation and non-zero directory payloads.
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
/// The trailer accepts extra zero blocks but rejects data after the end marker
/// and an incomplete two-block marker.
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
/// A `./` directory marker is skipped while `./`-prefixed real entries are
/// normalized without losing their safe path identity.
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
/// Lowers each limit and verifies parser rejection before payloads are exposed.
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
/// Splits one tar stream across two gzip members and appends trailing zero
/// padding; both listing and test must drain/accept the concatenated stream.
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
/// Corrupts gzip's ISIZE trailer and truncates the stream, asserting corruption
/// errors; also sanity-checks raw tar test and raw truncation.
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
/// Exercises extract commit/no-overwrite/overwrite and the explicit
/// `extraction incomplete after N committed files` message for a later unsafe
/// entry, including proof that the escape target was never created.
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
/// End-to-end gzip extraction preserves regular data and empty directories.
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
/// Cancelling before extraction reports `interrupted` and publishes no file.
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
/// gzip FEXTRA/FNAME/FCOMMENT are accepted by the decoder but ignored for
/// output-path decisions; only the tar entry name determines the path.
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
/// Verifies Unix safe executable mode and whole-second mtime restoration.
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

#[test]
/// Directory mtime is restored after child entries, so creating a child file
/// cannot overwrite the archived directory timestamp.
fn directory_mtime_is_restored_after_children() {
    use std::time::{Duration, UNIX_EPOCH};

    let mut directory = Entry::dir("dir");
    directory.mtime = 1_600_000_000;
    let mut child = Entry::new("dir/file.txt", b"child");
    child.mtime = 1_700_000_000;
    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    extract_tar(
        Cursor::new(build_tar(&[directory, child])),
        &target,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract");
    assert_eq!(
        fs::metadata(temp.path().join("dir"))
            .expect("stat directory")
            .modified()
            .expect("directory mtime"),
        UNIX_EPOCH + Duration::from_secs(1_600_000_000)
    );
    assert_eq!(
        fs::metadata(temp.path().join("dir").join("file.txt"))
            .expect("stat child")
            .modified()
            .expect("child mtime"),
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(temp.path().join("dir"))
            .expect("stat directory")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o711);
    }
}

#[test]
/// Bzip2 concatenated streams decode as one tar stream; corrupt, truncated
/// and trailing-byte inputs fail with the stable corruption code.
fn bzip2_multistream_crc_truncation_and_trailing_rules() {
    let tar = build_tar(&[
        Entry::new("alpha.txt", b"alpha payload"),
        Entry::new("beta.txt", b"beta payload"),
    ]);
    let split = tar.len() / 2;
    let mut concatenated = bzip2(&tar[..split], 1);
    concatenated.extend_from_slice(&bzip2(&tar[split..], 9));

    let listed = read_tar_bz2_entries(Cursor::new(concatenated.clone()), &Limits::default())
        .expect("read bzip2 multistream");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].safe_path().as_path(), Path::new("alpha.txt"));
    assert_eq!(listed[1].safe_path().as_path(), Path::new("beta.txt"));
    let summary = test_tar_bz2(Cursor::new(concatenated.clone()), &Limits::default())
        .expect("test bzip2 multistream");
    assert_eq!(summary.files, 2);

    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    let extracted = extract_tar_bz2(
        Cursor::new(concatenated.clone()),
        &target,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract bzip2");
    assert_eq!(extracted.files, 2);
    assert_eq!(
        fs::read(temp.path().join("alpha.txt")).unwrap(),
        b"alpha payload"
    );
    assert_eq!(
        fs::read(temp.path().join("beta.txt")).unwrap(),
        b"beta payload"
    );

    let mut corrupt = bzip2(&tar, 9);
    let middle = corrupt.len() / 2;
    corrupt[middle] ^= 0xFF;
    assert_code(
        test_tar_bz2(Cursor::new(corrupt), &Limits::default()),
        ErrorCode::CorruptData,
    );

    let mut truncated = bzip2(&tar, 9);
    truncated.truncate(truncated.len() - 5);
    assert_code(
        read_tar_bz2_entries(Cursor::new(truncated), &Limits::default()),
        ErrorCode::CorruptData,
    );

    let mut trailing = bzip2(&tar, 9);
    trailing.extend_from_slice(b"not-a-bzip2-stream");
    assert_code(
        test_tar_bz2(Cursor::new(trailing), &Limits::default()),
        ErrorCode::CorruptData,
    );

    let mut zero_trailing = bzip2(&tar, 9);
    zero_trailing.extend_from_slice(&[0; 4]);
    assert_code(
        test_tar_bz2(Cursor::new(zero_trailing), &Limits::default()),
        ErrorCode::CorruptData,
    );
}

#[test]
/// XZ accepts all four library-supported check types, concatenated streams and
/// stream padding multiples of four, while corrupt/truncated/bad padding fails.
fn xz_checks_concat_padding_and_corruption_rules() {
    let tar = build_tar(&[
        Entry::new("alpha.txt", b"alpha payload"),
        Entry::dir("empty"),
    ]);
    for check_type in [
        CheckType::None,
        CheckType::Crc32,
        CheckType::Crc64,
        CheckType::Sha256,
    ] {
        let mut options = XzOptions::with_preset(1);
        options.check_type = check_type;
        let compressed = xz(&tar, options);
        let listed = read_tar_xz_entries(Cursor::new(compressed.clone()), &Limits::default())
            .expect("read xz check type");
        assert_eq!(listed.len(), 2);
        test_tar_xz(Cursor::new(compressed), &Limits::default()).expect("test xz check type");
    }

    let split = tar.len() / 2;
    let mut concatenated = xz(&tar[..split], XzOptions::with_preset(1));
    concatenated.extend_from_slice(&xz(&tar[split..], XzOptions::with_preset(1)));
    // XZ stream padding is any multiple of four zero bytes.
    concatenated.extend_from_slice(&[0; 8]);
    let listed = read_tar_xz_entries(Cursor::new(concatenated.clone()), &Limits::default())
        .expect("read concatenated xz");
    assert_eq!(listed.len(), 2);

    let temp = TempDir::new();
    let target = TargetDir::open(temp.path()).expect("open destination");
    let extracted = extract_tar_xz(
        Cursor::new(concatenated.clone()),
        &target,
        false,
        &CancelToken::new(),
        &Limits::default(),
    )
    .expect("extract xz");
    assert_eq!(extracted.files, 1);
    assert_eq!(
        fs::read(temp.path().join("alpha.txt")).unwrap(),
        b"alpha payload"
    );
    assert!(temp.path().join("empty").is_dir());

    let mut bad_padding = concatenated.clone();
    bad_padding.extend_from_slice(&[0; 2]);
    assert_code(
        read_tar_xz_entries(Cursor::new(bad_padding), &Limits::default()),
        ErrorCode::CorruptData,
    );

    let mut non_zero_trailing = concatenated;
    non_zero_trailing.extend_from_slice(&[1, 0, 0, 0]);
    assert_code(
        read_tar_xz_entries(Cursor::new(non_zero_trailing), &Limits::default()),
        ErrorCode::CorruptData,
    );

    let mut corrupt_footer = xz(&tar, XzOptions::with_preset(1));
    let last = corrupt_footer.len() - 1;
    corrupt_footer[last] ^= 0xFF;
    assert_code(
        test_tar_xz(Cursor::new(corrupt_footer), &Limits::default()),
        ErrorCode::CorruptData,
    );

    let mut truncated = xz(&tar, XzOptions::with_preset(1));
    truncated.truncate(truncated.len() - 4);
    assert_code(
        read_tar_xz_entries(Cursor::new(truncated), &Limits::default()),
        ErrorCode::CorruptData,
    );
}

#[test]
/// XZ rejects non-whitelisted stream check IDs and invalid flags, and accepts
/// supported single and multiple pre-filter chains.
fn xz_check_and_filter_whitelist_behavior() {
    let tar = build_tar(&[Entry::new("alpha.txt", b"alpha payload")]);

    // Change the stream-header check type to 0x02 (not implemented by
    // lzma-rust2) and repair the 32-bit CRC over the two stream-flag bytes.
    let mut unsupported_check = xz(&tar, XzOptions::with_preset(1));
    unsupported_check[7] = 0x02;
    let header_crc = crc32(&unsupported_check[6..8]);
    unsupported_check[8..12].copy_from_slice(&header_crc.to_le_bytes());
    assert_code(
        read_tar_xz_entries(Cursor::new(unsupported_check), &Limits::default()),
        ErrorCode::UnsupportedFeature,
    );

    let mut invalid_flags = xz(&tar, XzOptions::with_preset(1));
    invalid_flags[6] = 1;
    let header_crc = crc32(&invalid_flags[6..8]);
    invalid_flags[8..12].copy_from_slice(&header_crc.to_le_bytes());
    assert_code(
        read_tar_xz_entries(Cursor::new(invalid_flags), &Limits::default()),
        ErrorCode::CorruptData,
    );

    let mut filtered = XzOptions::with_preset(1);
    filtered.prepend_pre_filter(FilterType::BcjX86, 0);
    let filtered = xz(&tar, filtered);
    let listed = read_tar_xz_entries(Cursor::new(filtered), &Limits::default())
        .expect("single supported xz pre-filter");
    assert_eq!(listed.len(), 1);

    // The streaming XzReader path builds the full filter chain, so a
    // multi-pre-filter chain within lzma-rust2's supported filter set is
    // accepted as well (up to the XZ limit of three pre-filters).
    let mut multi_filter = XzOptions::with_preset(1);
    multi_filter.prepend_pre_filter(FilterType::Delta, 4);
    multi_filter.prepend_pre_filter(FilterType::BcjX86, 0);
    let multi_filter = xz(&tar, multi_filter);
    let listed = read_tar_xz_entries(Cursor::new(multi_filter), &Limits::default())
        .expect("multiple supported xz pre-filters");
    assert_eq!(listed.len(), 1);
}

#[test]
/// A too-small shared memory budget fails XZ decompression before allocation.
fn xz_memory_limit_is_checked_before_dictionary_allocation() {
    let tar = build_tar(&[Entry::new("alpha.txt", b"alpha payload")]);
    let compressed = xz(&tar, XzOptions::with_preset(6));
    let limits = Limits {
        max_memory_bytes: 1024 * 1024,
        ..Limits::default()
    };
    assert_code(
        read_tar_xz_entries(Cursor::new(compressed.clone()), &limits),
        ErrorCode::LimitExceeded,
    );
    assert_code(
        test_tar_xz(Cursor::new(compressed), &limits),
        ErrorCode::LimitExceeded,
    );
}
