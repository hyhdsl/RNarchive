// SPDX-License-Identifier: GPL-3.0-or-later

//! Black-box tests that run the built `rnarchive` executable.
//!
//! Each test uses a fresh temporary tree; `run_in` sets the process current
//! directory so relative input/output rules are exercised exactly as a user
//! would experience them. Output assertions focus on stable codes, exit status
//! and the human-readable table phrases used in the public CLI contract.

use std::fs;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use rnarchive::Limits;
use rnarchive::archive::zip::ZipArchive;

/// Serializes temporary directory names within this test process.
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

/// Per-test unique directory removed when dropped.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Creates a fresh temporary directory with a serialized name.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-cli-test-{}-{}",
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
    /// Best-effort recursive cleanup; test assertions determine failures.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Runs the binary with `args` from the test process current directory.
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rnarchive"))
        .args(args)
        .output()
        .expect("run rnarchive")
}

/// Runs the binary with a specified working directory (for relative paths).
fn run_in(directory: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rnarchive"))
        .current_dir(directory)
        .args(args)
        .output()
        .expect("run rnarchive")
}

/// Runs the binary with a working directory and piped standard input.
fn run_in_with_input(directory: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rnarchive"))
        .current_dir(directory)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rnarchive");
    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(input.as_bytes())
        .expect("write piped stdin");
    child.wait_with_output().expect("wait for rnarchive")
}

/// Decodes process output for tolerant string assertions.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Writes a little-endian 16-bit value into a minimal ZIP fixture buffer.
fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

/// Writes a little-endian 32-bit value into a minimal ZIP fixture buffer.
fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Writes a Store ZIP with one empty file and an unmarked raw name.
///
/// Used to exercise legacy-name decoding without relying on a product writer
/// (which only emits UTF-8 names) or on external tools in CI.
fn write_legacy_zip(path: &Path, name: &[u8]) {
    let mut bytes = Vec::new();
    let mut local = [0_u8; 30];
    put_u32(&mut local, 0, 0x0403_4b50);
    put_u16(&mut local, 4, 20);
    put_u16(&mut local, 6, 0);
    put_u16(&mut local, 8, 0);
    put_u16(&mut local, 12, 0x21);
    put_u32(&mut local, 14, 0);
    put_u32(&mut local, 18, 0);
    put_u32(&mut local, 22, 0);
    put_u16(&mut local, 26, name.len() as u16);
    bytes.extend_from_slice(&local);
    bytes.extend_from_slice(name);
    let cd_offset = bytes.len() as u32;

    let mut central = [0_u8; 46];
    put_u32(&mut central, 0, 0x0201_4b50);
    put_u16(&mut central, 4, 0x0314);
    put_u16(&mut central, 6, 20);
    put_u16(&mut central, 8, 0);
    put_u16(&mut central, 10, 0);
    put_u16(&mut central, 12, 0);
    put_u16(&mut central, 14, 0x21);
    put_u32(&mut central, 16, 0);
    put_u32(&mut central, 20, 0);
    put_u32(&mut central, 24, 0);
    put_u16(&mut central, 28, name.len() as u16);
    put_u32(&mut central, 38, 0o100644 << 16);
    put_u32(&mut central, 42, 0);
    bytes.extend_from_slice(&central);
    bytes.extend_from_slice(name);
    let cd_size = bytes.len() as u32 - cd_offset;

    let mut eocd = [0_u8; 22];
    put_u32(&mut eocd, 0, 0x0605_4b50);
    put_u16(&mut eocd, 8, 1);
    put_u16(&mut eocd, 10, 1);
    put_u32(&mut eocd, 12, cd_size);
    put_u32(&mut eocd, 16, cd_offset);
    bytes.extend_from_slice(&eocd);
    fs::write(path, bytes).expect("write legacy ZIP fixture");
}

#[test]
/// `--help`/`--version` are non-error stdout output and exit zero.
fn version_and_help_succeed_on_stdout() {
    let version = run(&["--version"]);
    assert!(version.status.success());
    assert_eq!(text(&version.stdout).trim(), "rnarchive 0.1.0");
    assert!(version.stderr.is_empty());

    let help = run(&["--help"]);
    assert!(help.status.success());
    let help_text = text(&help.stdout);
    for command in ["create", "extract", "list", "info", "test"] {
        assert!(help_text.contains(command), "help should mention {command}");
    }
    assert!(
        help_text.contains("x86-64"),
        "help should advertise the current x86-64 target"
    );
    for command in ["extract", "list", "info", "test"] {
        let sub_help = run(&[command, "--help"]);
        assert!(sub_help.status.success());
        assert!(
            !text(&sub_help.stdout).contains("--unrar"),
            "{command} help should hide the deferred --unrar placeholder"
        );
        assert!(sub_help.stderr.is_empty());
    }
    assert!(help.stderr.is_empty());
}

#[test]
/// No arguments and an unknown subcommand are usage errors (exit 2, stderr code).
fn missing_and_unknown_commands_are_usage_errors() {
    for args in [vec![], vec!["not-a-command"]] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(text(&output.stderr).contains("[usage-error]"));
    }
}

#[test]
/// Clap-level validation (level range, missing output, unknown extension) maps
/// to the stable usage-error envelope.
fn malformed_create_arguments_are_usage_errors() {
    let invalid_level = run(&["create", "-o", "out.zip", "-l", "10", "input"]);
    assert_eq!(invalid_level.status.code(), Some(2));
    assert!(text(&invalid_level.stderr).contains("[usage-error]"));

    let missing_output = run(&["create", "input"]);
    assert_eq!(missing_output.status.code(), Some(2));
    assert!(text(&missing_output.stderr).contains("[usage-error]"));

    let unknown_extension = run(&["create", "-o", "out.unknown", "input"]);
    assert_eq!(unknown_extension.status.code(), Some(2));
    assert!(text(&unknown_extension.stderr).contains("[usage-error]"));
}

#[test]
/// A deferred RAR archive is unsupported-feature, while a plain non-archive
/// read fails as invalid-format without creating files.
fn unsupported_formats_and_non_zip_files_fail_cleanly() {
    let temp = TempDir::new();
    let rar = temp.path().join("archive.rar");
    fs::write(&rar, b"Rar!\x1a\x07\x00").expect("write RAR magic");
    let rar_text = rar.to_string_lossy().into_owned();
    let output = run(&["list", &rar_text]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("[unsupported-feature]"));

    let plain = temp.path().join("plain.txt");
    fs::write(&plain, b"this is not an archive").expect("write plain file");
    let plain_text = plain.to_string_lossy().into_owned();
    let listed = run(&["list", &plain_text]);
    assert_eq!(listed.status.code(), Some(1));
    assert!(text(&listed.stderr).contains("[invalid-format]"));
}

#[test]
/// `--zip-name-encoding` is read-only, ZIP-specific, strict, and defaults to
/// CP437; legacy GBK names decode and extract only when explicitly selected.
fn zip_name_encoding_decodes_legacy_names_and_rejects_misuse() {
    let temp = TempDir::new();
    let archive = temp.path().join("legacy.zip");
    // "中文.txt" encoded as GBK bytes without the ZIP UTF-8 flag.
    write_legacy_zip(&archive, &[0xD6, 0xD0, 0xCE, 0xC4, b'.', b't', b'x', b't']);
    let archive_text = archive.to_string_lossy().into_owned();

    let default_list = run(&["list", &archive_text]);
    assert!(default_list.status.success());
    assert!(!text(&default_list.stdout).contains("中文.txt"));

    let decoded_list = run(&["list", "--zip-name-encoding", "gbk", &archive_text]);
    assert!(
        decoded_list.status.success(),
        "{}",
        text(&decoded_list.stderr)
    );
    assert!(text(&decoded_list.stdout).contains("中文.txt"));

    let tested = run(&["test", "--zip-name-encoding", "gb18030", &archive_text]);
    assert!(tested.status.success(), "{}", text(&tested.stderr));
    let inspected = run(&["info", "--zip-name-encoding", "gbk", &archive_text]);
    assert!(inspected.status.success(), "{}", text(&inspected.stderr));

    let strict = run(&["list", "--zip-name-encoding", "utf-8", &archive_text]);
    assert_eq!(strict.status.code(), Some(1));
    assert!(text(&strict.stderr).contains("[corrupt-data]"));

    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create destination");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run(&[
        "extract",
        "--zip-name-encoding",
        "gbk",
        "-C",
        &out_text,
        &archive_text,
    ]);
    assert!(extracted.status.success(), "{}", text(&extracted.stderr));
    assert!(out.join("中文.txt").exists());

    let unknown = run(&[
        "list",
        "--zip-name-encoding",
        "not-an-encoding",
        &archive_text,
    ]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(text(&unknown.stderr).contains("[usage-error]"));

    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create input directory");
    fs::write(input.join("a.txt"), b"tar").expect("write tar input");
    let created = run_in(&work, &["create", "-o", "../plain.tar", "data"]);
    assert!(created.status.success(), "{}", text(&created.stderr));
    let tar_path = temp.path().join("plain.tar");
    let tar_text = tar_path.to_string_lossy().into_owned();
    let wrong_format = run(&["list", "--zip-name-encoding", "gbk", &tar_text]);
    assert_eq!(wrong_format.status.code(), Some(2));
    assert!(text(&wrong_format.stderr).contains("[usage-error]"));
}

#[test]
/// Full ZIP CLI round trip: create, list, info, test, extract, no-overwrite
/// conflict and explicit overwrite replace verified regular files.
fn zip_commands_round_trip_and_respect_no_overwrite() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input_dir = work.join("dir");
    let out = temp.path().join("out");
    fs::create_dir_all(input_dir.join("nested")).expect("create nested input");
    fs::create_dir_all(input_dir.join("empty-dir")).expect("create empty input directory");
    fs::create_dir_all(&out).expect("create destination");
    let payload = b"hello from rnarchive\n".repeat(40);
    fs::write(input_dir.join("hello.txt"), &payload).expect("write source");
    fs::write(input_dir.join("nested").join("empty.txt"), b"").expect("write empty source");

    let archive = temp.path().join("sample.zip");
    let archive_text = archive.to_string_lossy().into_owned();

    let created = run_in(&work, &["create", "-o", "../sample.zip", "dir"]);
    assert!(
        created.status.success(),
        "create failed: {}",
        text(&created.stderr)
    );
    assert!(created.stdout.is_empty());
    assert!(archive.exists());

    let listed = run(&["list", &archive_text]);
    assert!(listed.status.success());
    let list_text = text(&listed.stdout);
    for expected in [
        "dir/",
        "dir/empty-dir/",
        "dir/hello.txt",
        "dir/nested/empty.txt",
    ] {
        assert!(list_text.contains(expected), "missing entry {expected}");
    }

    let info = run(&["info", &archive_text]);
    assert!(info.status.success());
    let info_text = text(&info.stdout);
    assert!(info_text.contains("Format: ZIP"));
    assert!(info_text.contains("Entries: 5"));

    let tested = run(&["test", &archive_text]);
    assert!(tested.status.success());
    assert!(text(&tested.stdout).contains("OK: 2 files"));

    let out_text = out.to_string_lossy().into_owned();
    let extracted = run(&["extract", "-C", &out_text, &archive_text]);
    assert!(
        extracted.status.success(),
        "extract failed: {}",
        text(&extracted.stderr)
    );
    assert_eq!(
        fs::read(out.join("dir").join("hello.txt")).expect("read extracted file"),
        payload
    );
    assert_eq!(
        fs::read(out.join("dir").join("nested").join("empty.txt")).expect("read empty file"),
        b""
    );
    assert!(out.join("dir").join("empty-dir").is_dir());

    fs::write(out.join("dir").join("hello.txt"), b"local edit").expect("edit extracted file");
    let conflicted = run(&["extract", "-C", &out_text, &archive_text]);
    assert_eq!(conflicted.status.code(), Some(1));
    assert!(text(&conflicted.stderr).contains("[already-exists]"));
    assert_eq!(
        fs::read(out.join("dir").join("hello.txt")).expect("read preserved local file"),
        b"local edit"
    );

    let overwritten = run(&["extract", "--overwrite", "-C", &out_text, &archive_text]);
    assert!(
        overwritten.status.success(),
        "overwrite extract failed: {}",
        text(&overwritten.stderr)
    );
    assert_eq!(
        fs::read(out.join("dir").join("hello.txt")).expect("read restored file"),
        payload
    );
}

#[test]
/// Inspects product ZIP bytes directly: level 0 Store, default Deflate for
/// compressible data, Store fallback for incompressible data, reproducible
/// byte equality, self-inclusion/conflict rejection.
fn zip_creation_uses_profile_methods_and_reproducible_mode() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create input directory");
    fs::write(input.join("text.txt"), b"abcabcabc ".repeat(200)).expect("write compressible file");
    let mut pseudo_random = Vec::with_capacity(8192);
    let mut state = 0x1234_5678_u32;
    for _ in 0..8192 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        pseudo_random.push((state >> 24) as u8);
    }
    fs::write(input.join("bytes.bin"), &pseudo_random).expect("write incompressible file");

    let created = run_in(&work, &["create", "-o", "../default.zip", "data"]);
    assert!(created.status.success(), "{}", text(&created.stderr));
    let archive_path = temp.path().join("default.zip");
    let archive = ZipArchive::open(
        File::open(&archive_path).expect("open archive"),
        &Limits::default(),
    )
    .expect("parse created archive");
    let text_entry = archive
        .entries()
        .iter()
        .find(|entry| entry.display_name() == "data/text.txt")
        .expect("text entry");
    let random_entry = archive
        .entries()
        .iter()
        .find(|entry| entry.display_name() == "data/bytes.bin")
        .expect("random entry");
    assert_eq!(
        text_entry.method(),
        8,
        "compressible text should use Deflate"
    );
    assert_eq!(
        random_entry.method(),
        0,
        "incompressible data should fall back to Store"
    );
    assert!(text_entry.compressed_size() < text_entry.uncompressed_size());

    let stored = run_in(&work, &["create", "-l", "0", "-o", "../stored.zip", "data"]);
    assert!(stored.status.success(), "{}", text(&stored.stderr));
    let archive = ZipArchive::open(
        File::open(temp.path().join("stored.zip")).expect("open stored archive"),
        &Limits::default(),
    )
    .expect("parse stored archive");
    for entry in archive
        .entries()
        .iter()
        .filter(|entry| entry.kind() == rnarchive::EntryKind::File)
    {
        assert_eq!(entry.method(), 0, "level 0 must store every file");
    }

    let reproducible_one = run_in(
        &work,
        &[
            "create",
            "-l",
            "6",
            "--reproducible",
            "-o",
            "../repro-one.zip",
            "data",
        ],
    );
    let reproducible_two = run_in(
        &work,
        &[
            "create",
            "-l",
            "6",
            "--reproducible",
            "-o",
            "../repro-two.zip",
            "data",
        ],
    );
    assert!(
        reproducible_one.status.success(),
        "{}",
        text(&reproducible_one.stderr)
    );
    assert!(
        reproducible_two.status.success(),
        "{}",
        text(&reproducible_two.stderr)
    );
    assert_eq!(
        fs::read(temp.path().join("repro-one.zip")).unwrap(),
        fs::read(temp.path().join("repro-two.zip")).unwrap()
    );
    let archive = ZipArchive::open(
        File::open(temp.path().join("repro-one.zip")).expect("open reproducible archive"),
        &Limits::default(),
    )
    .expect("parse reproducible archive");
    assert!(archive.entries().iter().all(|entry| {
        entry.modified().map(|time| time.to_string()).as_deref() == Some("1980-01-01 00:00:00")
    }));

    let inside = run_in(&work, &["create", "-o", "data/self.zip", "data"]);
    assert_eq!(inside.status.code(), Some(1));
    assert!(text(&inside.stderr).contains("[policy-denied]"));
    assert!(!input.join("self.zip").exists());

    let conflict = run_in(&work, &["create", "-o", "../default.zip", "data"]);
    assert_eq!(conflict.status.code(), Some(1));
    assert!(text(&conflict.stderr).contains("[already-exists]"));
}

#[test]
/// Full tar/tar.gz/tgz round trip including PAX long names, gzip fixed header
/// fields, info/test messages, no-overwrite/overwrite, level validation,
/// reproducibility, trailing garbage rejection and gzip zero-padding acceptance.
fn tar_and_tar_gz_commands_round_trip_and_use_fixed_gzip_header() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(input.join("nested")).expect("create nested input");
    fs::create_dir_all(input.join("empty-dir")).expect("create empty input dir");
    let long_name = format!("{}.txt", "long-".to_owned() + &"x".repeat(110));
    let payload = b"tar and gzip payload ".repeat(80);
    fs::write(input.join("hello.txt"), &payload).expect("write source");
    fs::write(input.join("nested").join(&long_name), b"long name").expect("write long source");
    fs::write(input.join("nested").join("empty.txt"), b"").expect("write empty source");

    let created_tar = run_in(&work, &["create", "-o", "../sample.tar", "data"]);
    assert!(
        created_tar.status.success(),
        "tar create failed: {}",
        text(&created_tar.stderr)
    );
    let created_gz = run_in(&work, &["create", "-o", "../sample.tar.gz", "data"]);
    assert!(
        created_gz.status.success(),
        "tar.gz create failed: {}",
        text(&created_gz.stderr)
    );
    let created_tgz = run_in(&work, &["create", "-o", "../sample.tgz", "data"]);
    assert!(
        created_tgz.status.success(),
        "tgz create failed: {}",
        text(&created_tgz.stderr)
    );
    let tar_path = temp.path().join("sample.tar");
    let gz_path = temp.path().join("sample.tar.gz");
    let tgz_path = temp.path().join("sample.tgz");

    let tar_text = tar_path.to_string_lossy().into_owned();
    let gz_text = gz_path.to_string_lossy().into_owned();
    let tgz_text = tgz_path.to_string_lossy().into_owned();
    let listed_tar = run(&["list", &tar_text]);
    assert!(listed_tar.status.success());
    let list_text = text(&listed_tar.stdout);
    for expected in ["data/hello.txt", "data/empty-dir/", "data/nested/empty.txt"] {
        assert!(list_text.contains(expected), "missing tar entry {expected}");
    }
    assert!(
        list_text.contains(&long_name),
        "long PAX path should be listed"
    );
    let listed_gz = run(&["list", &gz_text]);
    assert!(listed_gz.status.success());
    assert_eq!(text(&listed_gz.stdout), list_text);
    let listed_tgz = run(&["list", &tgz_text]);
    assert!(listed_tgz.status.success());
    assert_eq!(text(&listed_tgz.stdout), list_text);

    let info_tar = run(&["info", &tar_text]);
    assert!(info_tar.status.success());
    assert!(text(&info_tar.stdout).contains("Format: tar\n"));
    assert!(text(&info_tar.stdout).contains("Regular files: 3"));
    let info_gz = run(&["info", &gz_text]);
    assert!(info_gz.status.success());
    assert!(text(&info_gz.stdout).contains("Format: tar.gz\n"));

    let tested_tar = run(&["test", &tar_text]);
    assert!(tested_tar.status.success());
    assert!(text(&tested_tar.stdout).contains("tar has no per-file checksum"));
    let tested_gz = run(&["test", &gz_text]);
    assert!(tested_gz.status.success());
    assert!(text(&tested_gz.stdout).contains("gzip CRC verified"));

    let gz_bytes = fs::read(&gz_path).expect("read gzip file");
    assert_eq!(&gz_bytes[0..2], &[0x1f, 0x8b]);
    assert_eq!(
        gz_bytes[3] & 0x1f,
        0,
        "gzip flags must omit FNAME/FEXTRA/FCOMMENT/FHCRC"
    );
    assert_eq!(&gz_bytes[4..8], &[0, 0, 0, 0], "gzip MTIME must be zero");
    assert_eq!(gz_bytes[9], 255, "gzip OS must be unknown (255)");

    let out_tar = temp.path().join("out-tar");
    let out_gz = temp.path().join("out-gz");
    fs::create_dir_all(&out_tar).expect("create output dir");
    fs::create_dir_all(&out_gz).expect("create output dir");
    let out_tar_text = out_tar.to_string_lossy().into_owned();
    let out_gz_text = out_gz.to_string_lossy().into_owned();
    let extracted_tar = run(&["extract", "-C", &out_tar_text, &tar_text]);
    assert!(
        extracted_tar.status.success(),
        "tar extract failed: {}",
        text(&extracted_tar.stderr)
    );
    let extracted_gz = run(&["extract", "-C", &out_gz_text, &tgz_text]);
    assert!(
        extracted_gz.status.success(),
        "tar.gz extract failed: {}",
        text(&extracted_gz.stderr)
    );
    for destination in [&out_tar, &out_gz] {
        assert_eq!(
            fs::read(destination.join("data").join("hello.txt")).unwrap(),
            payload
        );
        assert_eq!(
            fs::read(destination.join("data").join("nested").join(&long_name)).unwrap(),
            b"long name"
        );
        assert_eq!(
            fs::read(destination.join("data").join("nested").join("empty.txt")).unwrap(),
            b""
        );
        assert!(destination.join("data").join("empty-dir").is_dir());
    }

    fs::write(out_tar.join("data").join("hello.txt"), b"local edit").expect("edit extracted");
    let conflict = run(&["extract", "-C", &out_tar_text, &tar_text]);
    assert_eq!(conflict.status.code(), Some(1));
    assert!(text(&conflict.stderr).contains("[already-exists]"));
    let overwrite = run(&["extract", "--overwrite", "-C", &out_tar_text, &tar_text]);
    assert!(overwrite.status.success());
    assert_eq!(
        fs::read(out_tar.join("data").join("hello.txt")).unwrap(),
        payload
    );

    let bad_level = run_in(&work, &["create", "-l", "1", "-o", "../bad.tar", "data"]);
    assert_eq!(bad_level.status.code(), Some(2));
    assert!(text(&bad_level.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("bad.tar").exists());
    let inside = run_in(&work, &["create", "-o", "data/self.tar", "data"]);
    assert_eq!(inside.status.code(), Some(1));
    assert!(text(&inside.stderr).contains("[policy-denied]"));
    assert!(!input.join("self.tar").exists());
    let conflict = run_in(&work, &["create", "-o", "../sample.tar", "data"]);
    assert_eq!(conflict.status.code(), Some(1));
    assert!(text(&conflict.stderr).contains("[already-exists]"));
    let level_zero_gz = run_in(
        &work,
        &["create", "-l", "0", "-o", "../zero.tar.gz", "data"],
    );
    assert!(
        level_zero_gz.status.success(),
        "tar.gz level 0 failed: {}",
        text(&level_zero_gz.stderr)
    );

    let reproducible_tar_one = run_in(
        &work,
        &["create", "--reproducible", "-o", "../repro-one.tar", "data"],
    );
    let reproducible_tar_two = run_in(
        &work,
        &["create", "--reproducible", "-o", "../repro-two.tar", "data"],
    );
    assert!(reproducible_tar_one.status.success());
    assert!(reproducible_tar_two.status.success());
    assert_eq!(
        fs::read(temp.path().join("repro-one.tar")).unwrap(),
        fs::read(temp.path().join("repro-two.tar")).unwrap()
    );
    let reproducible_gz_one = run_in(
        &work,
        &[
            "create",
            "--reproducible",
            "-o",
            "../repro-one.tar.gz",
            "data",
        ],
    );
    let reproducible_gz_two = run_in(
        &work,
        &[
            "create",
            "--reproducible",
            "-o",
            "../repro-two.tar.gz",
            "data",
        ],
    );
    assert!(reproducible_gz_one.status.success());
    assert!(reproducible_gz_two.status.success());
    assert_eq!(
        fs::read(temp.path().join("repro-one.tar.gz")).unwrap(),
        fs::read(temp.path().join("repro-two.tar.gz")).unwrap()
    );
    let listed_repro = run(&[
        "list",
        &temp.path().join("repro-one.tar.gz").to_string_lossy(),
    ]);
    assert!(listed_repro.status.success());
    assert!(text(&listed_repro.stdout).contains("1980-01-01 00:00:00"));

    let mut tar_garbage = fs::read(&tar_path).unwrap();
    tar_garbage.extend_from_slice(b"junk");
    let garbage_tar = temp.path().join("garbage.tar");
    fs::write(&garbage_tar, tar_garbage).unwrap();
    let garbage_tar_text = garbage_tar.to_string_lossy().into_owned();
    let tested_garbage_tar = run(&["test", &garbage_tar_text]);
    assert_eq!(tested_garbage_tar.status.code(), Some(1));
    assert!(text(&tested_garbage_tar.stderr).contains("[corrupt-data]"));

    let mut gz_garbage = fs::read(&gz_path).unwrap();
    gz_garbage.extend_from_slice(b"junk");
    let garbage_gz = temp.path().join("garbage.tar.gz");
    fs::write(&garbage_gz, gz_garbage).unwrap();
    let garbage_gz_text = garbage_gz.to_string_lossy().into_owned();
    let tested_garbage_gz = run(&["test", &garbage_gz_text]);
    assert_eq!(tested_garbage_gz.status.code(), Some(1));
    assert!(text(&tested_garbage_gz.stderr).contains("[corrupt-data]"));

    let mut padded_gz = fs::read(&gz_path).unwrap();
    padded_gz.extend_from_slice(&[0_u8; 17]);
    let padded_gz_path = temp.path().join("padded.tar.gz");
    fs::write(&padded_gz_path, padded_gz).unwrap();
    let padded_text = padded_gz_path.to_string_lossy().into_owned();
    let tested_padded = run(&["test", &padded_text]);
    assert!(
        tested_padded.status.success(),
        "{}",
        text(&tested_padded.stderr)
    );
}

#[test]
/// Full tar.bz2/tar.xz round trip including inferred compound/alias
/// extensions, BZh/xz magic, info/test messages, level mapping, XZ memory
/// budget rejection, reproducibility, trailing-data rules and extraction.
fn tar_bz2_and_tar_xz_commands_round_trip() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(input.join("nested")).expect("create nested input");
    let payload = b"tar bzip2 and xz payload ".repeat(80);
    fs::write(input.join("hello.txt"), &payload).expect("write source");
    fs::write(input.join("nested").join("note.txt"), b"nested note").expect("write nested");
    fs::write(input.join("nested").join("empty.txt"), b"").expect("write empty");

    for output in [
        "../sample.tar.bz2",
        "../sample.tbz2",
        "../sample.tar.xz",
        "../sample.txz",
    ] {
        let created = run_in(&work, &["create", "-o", output, "data"]);
        assert!(
            created.status.success(),
            "create {output} failed: {}",
            text(&created.stderr)
        );
    }

    let bz2_path = temp.path().join("sample.tar.bz2");
    let tbz2_path = temp.path().join("sample.tbz2");
    let xz_path = temp.path().join("sample.tar.xz");
    let txz_path = temp.path().join("sample.txz");
    let bz2_bytes = fs::read(&bz2_path).expect("read bzip2 file");
    assert_eq!(&bz2_bytes[0..3], b"BZh");
    assert_eq!(&bz2_bytes[0..4], b"BZh9", "bzip2 default block level is 9");
    assert_eq!(fs::read(&tbz2_path).unwrap(), bz2_bytes);
    let xz_bytes = fs::read(&xz_path).expect("read xz file");
    assert_eq!(&xz_bytes[0..6], &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]);
    assert_eq!(xz_bytes[7], 0x04, "xz default check is CRC64");
    assert_eq!(fs::read(&txz_path).unwrap(), xz_bytes);

    let bz2_text = bz2_path.to_string_lossy().into_owned();
    let tbz2_text = tbz2_path.to_string_lossy().into_owned();
    let xz_text = xz_path.to_string_lossy().into_owned();
    let txz_text = txz_path.to_string_lossy().into_owned();
    let listed_bz2 = run(&["list", &bz2_text]);
    assert!(listed_bz2.status.success());
    let list_text = text(&listed_bz2.stdout);
    for expected in [
        "data/hello.txt",
        "data/nested/note.txt",
        "data/nested/empty.txt",
    ] {
        assert!(list_text.contains(expected), "missing tar entry {expected}");
    }
    let listed_tbz2 = run(&["list", &tbz2_text]);
    let listed_xz = run(&["list", &xz_text]);
    let listed_txz = run(&["list", &txz_text]);
    assert!(
        listed_tbz2.status.success() && listed_xz.status.success() && listed_txz.status.success()
    );
    assert_eq!(text(&listed_tbz2.stdout), list_text);
    assert_eq!(text(&listed_xz.stdout), list_text);
    assert_eq!(text(&listed_txz.stdout), list_text);

    let info_bz2 = run(&["info", &bz2_text]);
    assert!(info_bz2.status.success());
    assert!(text(&info_bz2.stdout).contains("Format: tar.bz2\n"));
    let info_xz = run(&["info", &xz_text]);
    assert!(info_xz.status.success());
    assert!(text(&info_xz.stdout).contains("Format: tar.xz\n"));

    let tested_bz2 = run(&["test", &bz2_text]);
    assert!(tested_bz2.status.success());
    assert!(text(&tested_bz2.stdout).contains("bzip2 CRC verified"));
    let tested_xz = run(&["test", &xz_text]);
    assert!(tested_xz.status.success());
    assert!(text(&tested_xz.stdout).contains("xz stream validated"));

    let out_bz2 = temp.path().join("out-bz2");
    let out_xz = temp.path().join("out-xz");
    fs::create_dir_all(&out_bz2).expect("create bzip2 output dir");
    fs::create_dir_all(&out_xz).expect("create xz output dir");
    let out_bz2_text = out_bz2.to_string_lossy().into_owned();
    let out_xz_text = out_xz.to_string_lossy().into_owned();
    let extracted_bz2 = run(&["extract", "-C", &out_bz2_text, &bz2_text]);
    assert!(
        extracted_bz2.status.success(),
        "tar.bz2 extract failed: {}",
        text(&extracted_bz2.stderr)
    );
    let extracted_xz = run(&["extract", "-C", &out_xz_text, &xz_text]);
    assert!(
        extracted_xz.status.success(),
        "tar.xz extract failed: {}",
        text(&extracted_xz.stderr)
    );
    for destination in [&out_bz2, &out_xz] {
        assert_eq!(
            fs::read(destination.join("data").join("hello.txt")).unwrap(),
            payload
        );
        assert_eq!(
            fs::read(destination.join("data").join("nested").join("note.txt")).unwrap(),
            b"nested note"
        );
        assert_eq!(
            fs::read(destination.join("data").join("nested").join("empty.txt")).unwrap(),
            b""
        );
    }

    // bzip2 level 0 maps to the fastest legal block level 1; level 9 is the
    // default and must also succeed.
    let zero_bz2 = run_in(
        &work,
        &["create", "-l", "0", "-o", "../zero.tar.bz2", "data"],
    );
    let one_bz2 = run_in(
        &work,
        &["create", "-l", "1", "-o", "../one.tar.bz2", "data"],
    );
    assert!(zero_bz2.status.success());
    assert!(one_bz2.status.success());
    assert_eq!(
        fs::read(temp.path().join("zero.tar.bz2")).unwrap(),
        fs::read(temp.path().join("one.tar.bz2")).unwrap(),
        "bzip2 level 0 must map to level 1"
    );
    let nine_bz2 = run_in(
        &work,
        &["create", "-l", "9", "-o", "../nine.tar.bz2", "data"],
    );
    assert!(nine_bz2.status.success(), "{}", text(&nine_bz2.stderr));
    let zero_xz = run_in(
        &work,
        &["create", "-l", "0", "-o", "../zero.tar.xz", "data"],
    );
    assert!(zero_xz.status.success(), "{}", text(&zero_xz.stderr));

    // Preset 8 needs about 369 MiB for encoding and the default shared budget
    // is 256 MiB; it must fail before opening output.
    let too_large = run_in(
        &work,
        &["create", "-l", "8", "-o", "../too-large.tar.xz", "data"],
    );
    assert_eq!(too_large.status.code(), Some(1));
    assert!(text(&too_large.stderr).contains("[limit-exceeded]"));
    assert!(!temp.path().join("too-large.tar.xz").exists());

    for (prefix, ext) in [("repro-bz2", "tar.bz2"), ("repro-xz", "tar.xz")] {
        let one = run_in(
            &work,
            &[
                "create",
                "--reproducible",
                "-o",
                &format!("../{prefix}-one.{ext}"),
                "data",
            ],
        );
        let two = run_in(
            &work,
            &[
                "create",
                "--reproducible",
                "-o",
                &format!("../{prefix}-two.{ext}"),
                "data",
            ],
        );
        assert!(one.status.success(), "{}", text(&one.stderr));
        assert!(two.status.success(), "{}", text(&two.stderr));
        assert_eq!(
            fs::read(temp.path().join(format!("{prefix}-one.{ext}"))).unwrap(),
            fs::read(temp.path().join(format!("{prefix}-two.{ext}"))).unwrap()
        );
    }
    let listed_repro = run(&[
        "list",
        &temp.path().join("repro-bz2-one.tar.bz2").to_string_lossy(),
    ]);
    assert!(listed_repro.status.success());
    assert!(text(&listed_repro.stdout).contains("1980-01-01 00:00:00"));

    for (name, mut bytes) in [
        ("garbage.tar.bz2", bz2_bytes.clone()),
        ("garbage.tar.xz", xz_bytes.clone()),
    ] {
        bytes.extend_from_slice(b"junk");
        let path = temp.path().join(name);
        fs::write(&path, bytes).unwrap();
        let output = run(&["test", &path.to_string_lossy()]);
        assert_eq!(output.status.code(), Some(1), "{name}");
        assert!(text(&output.stderr).contains("[corrupt-data]"), "{name}");
    }

    let mut padded_xz = xz_bytes;
    padded_xz.extend_from_slice(&[0_u8; 8]);
    let padded_xz_path = temp.path().join("padded.tar.xz");
    fs::write(&padded_xz_path, padded_xz).unwrap();
    let padded_text = padded_xz_path.to_string_lossy().into_owned();
    let tested_padded = run(&["test", &padded_text]);
    assert!(
        tested_padded.status.success(),
        "{}",
        text(&tested_padded.stderr)
    );
}

#[test]
/// Tuning flags are accepted by the formats that own them and the resulting
/// archives still verify.
fn tuning_options_round_trip() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create input");
    fs::write(input.join("payload.txt"), b"tuning payload ".repeat(200)).expect("write source");

    let cases = [
        (
            "tuned-xz.tar.xz",
            vec![
                "create",
                "-t",
                "tar.xz",
                "--threads",
                "2",
                "-o",
                "../tuned-xz.tar.xz",
                "data/payload.txt",
            ],
        ),
        (
            "tuned.7z",
            vec![
                "create",
                "-t",
                "7z",
                "--threads",
                "2",
                "--7z-dict-size",
                "4K",
                "-o",
                "../tuned.7z",
                "data/payload.txt",
            ],
        ),
        (
            "tuned-ppmd.7z",
            vec![
                "create",
                "-t",
                "7z",
                "--7z-codec",
                "ppmd",
                "--7z-ppmd-order",
                "6",
                "--7z-ppmd-memory",
                "1M",
                "-o",
                "../tuned-ppmd.7z",
                "data/payload.txt",
            ],
        ),
        (
            "tuned-store.zip",
            vec![
                "create",
                "-t",
                "zip",
                "--zip-strategy",
                "store",
                "-o",
                "../tuned-store.zip",
                "data/payload.txt",
            ],
        ),
        (
            "tuned-deflate.zip",
            vec![
                "create",
                "-t",
                "zip",
                "--zip-strategy",
                "deflate",
                "-o",
                "../tuned-deflate.zip",
                "data/payload.txt",
            ],
        ),
    ];

    for (output, args) in cases {
        let created = run_in(&work, &args);
        assert!(
            created.status.success(),
            "create {output} failed: {}",
            text(&created.stderr)
        );
        let tested = run(&["test", &temp.path().join(output).to_string_lossy()]);
        assert!(
            tested.status.success(),
            "test {output} failed: {}",
            text(&tested.stderr)
        );
    }

    let xz_path = temp.path().join("tuned-xz.tar.xz");
    let xz_text = xz_path.to_string_lossy().into_owned();
    let tested = run(&["test", "--threads", "2", &xz_text]);
    assert!(
        tested.status.success(),
        "threaded test failed: {}",
        text(&tested.stderr)
    );
    let listed = run(&["list", "--threads", "2", &xz_text]);
    assert!(
        listed.status.success(),
        "threaded list failed: {}",
        text(&listed.stderr)
    );
    let extract_dir = temp.path().join("extract");
    fs::create_dir(&extract_dir).expect("create extract destination");
    let extract_text = extract_dir.to_string_lossy().into_owned();
    let extracted = run(&["extract", "--threads", "2", "-C", &extract_text, &xz_text]);
    assert!(
        extracted.status.success(),
        "threaded extract failed: {}",
        text(&extracted.stderr)
    );

    let store = fs::read(temp.path().join("tuned-store.zip")).expect("read store ZIP");
    assert_eq!(
        u16::from_le_bytes([store[8], store[9]]),
        0,
        "--zip-strategy store must write Store entries"
    );
    let deflate = fs::read(temp.path().join("tuned-deflate.zip")).expect("read deflate ZIP");
    assert_eq!(
        u16::from_le_bytes([deflate[8], deflate[9]]),
        8,
        "--zip-strategy deflate must write Deflate entries"
    );
}

#[test]
/// Standalone gzip creation, detection, listing, testing, extraction,
/// concatenation, trailing-padding rules and failure classification.
fn standalone_gzip_commands_round_trip() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create input");
    let payload = b"standalone gzip payload ".repeat(120);
    fs::write(input.join("hello.txt"), &payload).expect("write source");
    fs::write(input.join("second.txt"), b"second gzip payload").expect("write second");

    let created = run_in(
        &work,
        &["create", "-t", "gz", "-o", "../sample.gz", "data/hello.txt"],
    );
    assert!(
        created.status.success(),
        "gzip create failed: {}",
        text(&created.stderr)
    );
    let archive = temp.path().join("sample.gz");
    let bytes = fs::read(&archive).expect("read gzip");
    assert_eq!(&bytes[..2], &[0x1f, 0x8b]);
    assert_eq!(bytes[3] & 0x1f, 0, "gzip flags must omit optional headers");
    assert_eq!(&bytes[4..8], &[0, 0, 0, 0], "gzip MTIME must be zero");
    assert_eq!(bytes[9], 255, "gzip OS must be unknown (255)");

    let listed = run_in(&work, &["list", "../sample.gz"]);
    assert!(
        listed.status.success(),
        "gzip list failed: {}",
        text(&listed.stderr)
    );
    let listed_text = text(&listed.stdout);
    assert!(listed_text.contains("sample"), "missing gzip entry name");
    assert!(listed_text.contains(&payload.len().to_string()));

    let info = run_in(&work, &["info", "../sample.gz"]);
    assert!(
        info.status.success(),
        "gzip info failed: {}",
        text(&info.stderr)
    );
    assert!(text(&info.stdout).contains("Format: gzip"));
    assert!(text(&info.stdout).contains(&format!("File bytes: {}", payload.len())));

    let tested = run_in(&work, &["test", "../sample.gz"]);
    assert!(
        tested.status.success(),
        "gzip test failed: {}",
        text(&tested.stderr)
    );
    assert!(text(&tested.stdout).contains("gzip CRC verified"));

    let out = temp.path().join("out");
    fs::create_dir(&out).expect("create output directory");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run_in(&work, &["extract", "-C", &out_text, "../sample.gz"]);
    assert!(
        extracted.status.success(),
        "gzip extract failed: {}",
        text(&extracted.stderr)
    );
    assert_eq!(fs::read(out.join("sample")).unwrap(), payload);

    // Inference from .gz, and the gzip alias for -t.
    let inferred = run_in(&work, &["create", "-o", "../inferred.gz", "data/hello.txt"]);
    assert!(
        inferred.status.success(),
        "gzip inference failed: {}",
        text(&inferred.stderr)
    );
    let alias = run_in(
        &work,
        &[
            "create",
            "-t",
            "gzip",
            "-o",
            "../alias.gz",
            "data/hello.txt",
        ],
    );
    assert!(
        alias.status.success(),
        "gzip alias failed: {}",
        text(&alias.stderr)
    );

    // Concatenated members are one stream; trailing zero padding is accepted.
    let first = run_in(
        &work,
        &["create", "-t", "gz", "-o", "../first.gz", "data/hello.txt"],
    );
    let second = run_in(
        &work,
        &[
            "create",
            "-t",
            "gz",
            "-o",
            "../second.gz",
            "data/second.txt",
        ],
    );
    assert!(first.status.success() && second.status.success());
    let mut concatenated = fs::read(temp.path().join("first.gz")).unwrap();
    concatenated.extend_from_slice(&fs::read(temp.path().join("second.gz")).unwrap());
    concatenated.extend_from_slice(&[0_u8; 5]);
    let concatenated_path = temp.path().join("concatenated.gz");
    fs::write(&concatenated_path, &concatenated).unwrap();
    let concatenated_text = concatenated_path.to_string_lossy().into_owned();
    let tested_concat = run(&["test", &concatenated_text]);
    assert!(
        tested_concat.status.success(),
        "concatenated gzip failed: {}",
        text(&tested_concat.stderr)
    );
    let extracted_concat = run(&["extract", "-C", &out_text, &concatenated_text]);
    assert!(extracted_concat.status.success());
    let mut expected = payload.clone();
    expected.extend_from_slice(b"second gzip payload");
    assert_eq!(fs::read(out.join("concatenated")).unwrap(), expected);

    // Non-zero trailing garbage, truncation, and multiple inputs are rejected.
    let mut garbage = fs::read(&archive).unwrap();
    garbage.extend_from_slice(b"junk");
    let garbage_path = temp.path().join("garbage.gz");
    fs::write(&garbage_path, garbage).unwrap();
    let tested_garbage = run(&["test", &garbage_path.to_string_lossy()]);
    assert_eq!(tested_garbage.status.code(), Some(1));
    assert!(text(&tested_garbage.stderr).contains("[corrupt-data]"));

    let mut truncated = fs::read(&archive).unwrap();
    truncated.pop();
    let truncated_path = temp.path().join("truncated.gz");
    fs::write(&truncated_path, truncated).unwrap();
    let tested_truncated = run(&["test", &truncated_path.to_string_lossy()]);
    assert_eq!(tested_truncated.status.code(), Some(1));
    assert!(text(&tested_truncated.stderr).contains("[corrupt-data]"));

    let multiple = run_in(
        &work,
        &[
            "create",
            "-t",
            "gz",
            "-o",
            "../multiple.gz",
            "data/hello.txt",
            "data/second.txt",
        ],
    );
    assert!(!multiple.status.success());
    assert!(text(&multiple.stderr).contains("exactly one regular file"));

    fs::write(input.join("empty.txt"), b"").expect("write empty source");
    let empty = run_in(
        &work,
        &["create", "-t", "gz", "-o", "../empty.gz", "data/empty.txt"],
    );
    assert!(
        empty.status.success(),
        "empty gzip failed: {}",
        text(&empty.stderr)
    );
    let empty_test = run_in(&work, &["test", "../empty.gz"]);
    assert!(
        empty_test.status.success(),
        "empty gzip test failed: {}",
        text(&empty_test.stderr)
    );
    let empty_info = run_in(&work, &["info", "../empty.gz"]);
    assert!(empty_info.status.success());
    assert!(text(&empty_info.stdout).contains("File bytes: 0"));

    let directory = run_in(&work, &["create", "-t", "gz", "-o", "../dir.gz", "data"]);
    assert!(!directory.status.success());
    assert!(text(&directory.stderr).contains("exactly one regular file"));
}

#[test]
/// Standalone bzip2 and XZ follow the same single-file surface while keeping
/// their format-specific multi-stream, padding, thread and error rules.
fn standalone_bzip2_and_xz_commands_round_trip() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create input");
    let payload = b"standalone bzip2 and xz payload ".repeat(150);
    fs::write(input.join("hello.txt"), &payload).expect("write source");
    fs::write(input.join("second.txt"), b"second").expect("write second source");

    for (format, suffix) in [("bz2", "bz2"), ("bzip2", "bz2"), ("xz", "xz")] {
        let output = format!("../sample-{format}.{suffix}");
        let created = run_in(
            &work,
            &["create", "-t", format, "-o", &output, "data/hello.txt"],
        );
        assert!(
            created.status.success(),
            "create {format} failed: {}",
            text(&created.stderr)
        );
    }

    let bz2 = temp.path().join("sample-bz2.bz2");
    let bz2_bytes = fs::read(&bz2).expect("read bz2");
    assert_eq!(&bz2_bytes[..3], b"BZh");
    let xz = temp.path().join("sample-xz.xz");
    let xz_bytes = fs::read(&xz).expect("read xz");
    assert_eq!(&xz_bytes[..6], &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]);

    for path in [&bz2, &xz] {
        let path_text = path.to_string_lossy().into_owned();
        let listed = run(&["list", &path_text]);
        assert!(
            listed.status.success(),
            "list failed: {}",
            text(&listed.stderr)
        );
        assert!(text(&listed.stdout).contains("sample-"));
        let info = run(&["info", &path_text]);
        assert!(info.status.success());
        let tested = run(&["test", &path_text]);
        assert!(tested.status.success());
    }
    assert!(text(&run(&["info", &bz2.to_string_lossy()]).stdout).contains("Format: bzip2"));
    assert!(text(&run(&["info", &xz.to_string_lossy()]).stdout).contains("Format: xz"));

    let out = temp.path().join("out");
    fs::create_dir(&out).expect("create out");
    let out_text = out.to_string_lossy().into_owned();
    for (path, expected_name) in [(&bz2, "sample-bz2"), (&xz, "sample-xz")] {
        let extracted = run(&["extract", "-C", &out_text, &path.to_string_lossy()]);
        assert!(
            extracted.status.success(),
            "extract failed: {}",
            text(&extracted.stderr)
        );
        assert_eq!(fs::read(out.join(expected_name)).unwrap(), payload);
    }

    // XZ accepts chunk threads and 4-byte stream padding.
    let threaded = run_in(
        &work,
        &[
            "create",
            "-t",
            "xz",
            "--threads",
            "2",
            "-o",
            "../threaded.xz",
            "data/hello.txt",
        ],
    );
    assert!(
        threaded.status.success(),
        "threaded xz failed: {}",
        text(&threaded.stderr)
    );
    let threaded_path = temp.path().join("threaded.xz");
    let mut padded = fs::read(&threaded_path).unwrap();
    padded.extend_from_slice(&[0_u8; 4]);
    let padded_path = temp.path().join("padded.xz");
    fs::write(&padded_path, padded).unwrap();
    assert!(
        run(&["test", &padded_path.to_string_lossy()])
            .status
            .success()
    );
    assert!(
        run(&["test", "--threads", "2", &threaded_path.to_string_lossy()])
            .status
            .success()
    );

    // Bzip2 has no trailing padding and rejects concatenated-vs-garbage checks
    // through its stream CRC rules.
    let mut bz2_zero = fs::read(&bz2).unwrap();
    bz2_zero.push(0);
    let bz2_zero_path = temp.path().join("zero.bz2");
    fs::write(&bz2_zero_path, bz2_zero).unwrap();
    let failed = run(&["test", &bz2_zero_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let mut xz_junk = fs::read(&xz).unwrap();
    xz_junk.extend_from_slice(b"junk");
    let xz_junk_path = temp.path().join("junk.xz");
    fs::write(&xz_junk_path, xz_junk).unwrap();
    let failed = run(&["test", &xz_junk_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let multiple = run_in(
        &work,
        &[
            "create",
            "-t",
            "bz2",
            "-o",
            "../multiple.bz2",
            "data/hello.txt",
            "data/second.txt",
        ],
    );
    assert!(!multiple.status.success());
    assert!(text(&multiple.stderr).contains("exactly one regular file"));
}

#[test]
/// Standalone LZ4 Frame: fixed profile flags, concatenated standard frames,
/// checksum/limits behavior and rejection of legacy/skippable frames.
fn standalone_lz4_commands_round_trip() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create input");
    let payload = b"standalone LZ4 frame payload ".repeat(150);
    fs::write(input.join("hello.txt"), &payload).expect("write source");
    fs::write(input.join("second.txt"), b"second LZ4 payload").expect("write second");
    fs::write(input.join("empty.txt"), b"").expect("write empty");

    let created = run_in(
        &work,
        &[
            "create",
            "-t",
            "lz4",
            "-o",
            "../sample.lz4",
            "data/hello.txt",
        ],
    );
    assert!(
        created.status.success(),
        "LZ4 create failed: {}",
        text(&created.stderr)
    );
    let sample = temp.path().join("sample.lz4");
    let bytes = fs::read(&sample).expect("read LZ4");
    assert_eq!(&bytes[..4], &[0x04, 0x22, 0x4D, 0x18]);
    assert_eq!(
        bytes[4], 0x6C,
        "LZ4 FLG must select version, independent blocks, content size and content checksum"
    );
    assert_eq!(bytes[5], 0x70, "LZ4 BD must select the 4 MiB block maximum");

    let listed = run_in(&work, &["list", "../sample.lz4"]);
    assert!(
        listed.status.success(),
        "LZ4 list failed: {}",
        text(&listed.stderr)
    );
    assert!(text(&listed.stdout).contains("sample"));
    let info = run_in(&work, &["info", "../sample.lz4"]);
    assert!(info.status.success());
    assert!(text(&info.stdout).contains("Format: lz4"));
    assert!(text(&info.stdout).contains(&format!("File bytes: {}", payload.len())));
    let tested = run_in(&work, &["test", "../sample.lz4"]);
    assert!(
        tested.status.success(),
        "LZ4 test failed: {}",
        text(&tested.stderr)
    );
    assert!(text(&tested.stdout).contains("lz4 frame validated"));

    let out = temp.path().join("out");
    fs::create_dir(&out).expect("create output");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run_in(&work, &["extract", "-C", &out_text, "../sample.lz4"]);
    assert!(
        extracted.status.success(),
        "LZ4 extract failed: {}",
        text(&extracted.stderr)
    );
    assert_eq!(fs::read(out.join("sample")).unwrap(), payload);

    let inferred = run_in(
        &work,
        &["create", "-o", "../inferred.lz4", "data/hello.txt"],
    );
    assert!(
        inferred.status.success(),
        "LZ4 inference failed: {}",
        text(&inferred.stderr)
    );

    let empty = run_in(
        &work,
        &[
            "create",
            "-t",
            "lz4",
            "-o",
            "../empty.lz4",
            "data/empty.txt",
        ],
    );
    assert!(
        empty.status.success(),
        "empty LZ4 failed: {}",
        text(&empty.stderr)
    );
    let empty_test = run_in(&work, &["test", "../empty.lz4"]);
    assert!(
        empty_test.status.success(),
        "empty LZ4 test failed: {}",
        text(&empty_test.stderr)
    );
    let empty_info = run_in(&work, &["info", "../empty.lz4"]);
    assert!(empty_info.status.success());
    assert!(text(&empty_info.stdout).contains("File bytes: 0"));

    let first = run_in(
        &work,
        &[
            "create",
            "-t",
            "lz4",
            "-o",
            "../first.lz4",
            "data/hello.txt",
        ],
    );
    let second = run_in(
        &work,
        &[
            "create",
            "-t",
            "lz4",
            "-o",
            "../second.lz4",
            "data/second.txt",
        ],
    );
    assert!(first.status.success() && second.status.success());
    let mut concatenated = fs::read(temp.path().join("first.lz4")).unwrap();
    concatenated.extend_from_slice(&fs::read(temp.path().join("second.lz4")).unwrap());
    let concatenated_path = temp.path().join("concatenated.lz4");
    fs::write(&concatenated_path, &concatenated).unwrap();
    let concatenated_text = concatenated_path.to_string_lossy().into_owned();
    let tested_concat = run(&["test", &concatenated_text]);
    assert!(
        tested_concat.status.success(),
        "concatenated LZ4 failed: {}",
        text(&tested_concat.stderr)
    );
    let extracted_concat = run(&["extract", "-C", &out_text, &concatenated_text]);
    assert!(extracted_concat.status.success());
    let mut expected = payload.clone();
    expected.extend_from_slice(b"second LZ4 payload");
    assert_eq!(fs::read(out.join("concatenated")).unwrap(), expected);

    let mut garbage = fs::read(&sample).unwrap();
    garbage.extend_from_slice(b"junk");
    let garbage_path = temp.path().join("garbage.lz4");
    fs::write(&garbage_path, garbage).unwrap();
    let failed = run(&["test", &garbage_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let mut truncated = fs::read(&sample).unwrap();
    truncated.pop();
    let truncated_path = temp.path().join("truncated.lz4");
    fs::write(&truncated_path, truncated).unwrap();
    let failed = run(&["test", &truncated_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let legacy_path = temp.path().join("legacy.lz4");
    fs::write(&legacy_path, [0x02, 0x21, 0x4C, 0x18, 0, 0, 0, 0]).unwrap();
    let failed = run(&["list", &legacy_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[unsupported-feature]"));

    let mut skippable = fs::read(&sample).unwrap();
    skippable.extend_from_slice(&[0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0]);
    let skippable_path = temp.path().join("skippable.lz4");
    fs::write(&skippable_path, skippable).unwrap();
    let failed = run(&["test", &skippable_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[unsupported-feature]"));

    let bad_level = run_in(
        &work,
        &[
            "create",
            "-t",
            "lz4",
            "-l",
            "1",
            "-o",
            "../bad.lz4",
            "data/hello.txt",
        ],
    );
    assert_eq!(bad_level.status.code(), Some(2));
    assert!(text(&bad_level.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("bad.lz4").exists());

    let multiple = run_in(
        &work,
        &[
            "create",
            "-t",
            "lz4",
            "-o",
            "../multiple.lz4",
            "data/hello.txt",
            "data/second.txt",
        ],
    );
    assert!(!multiple.status.success());
    assert!(text(&multiple.stderr).contains("exactly one regular file"));
    let directory = run_in(&work, &["create", "-t", "lz4", "-o", "../dir.lz4", "data"]);
    assert!(!directory.status.success());
    assert!(text(&directory.stderr).contains("exactly one regular file"));
}

#[test]
/// Standalone Brotli: suffix-only detection, quality/level mapping, trailing
/// and truncation rejection, and shared single-file behavior.
fn standalone_brotli_commands_round_trip() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create input");
    let payload = b"standalone Brotli stream payload ".repeat(150);
    fs::write(input.join("hello.txt"), &payload).expect("write source");
    fs::write(input.join("second.txt"), b"second Brotli payload").expect("write second");
    fs::write(input.join("empty.txt"), b"").expect("write empty");

    let created = run_in(
        &work,
        &["create", "-t", "br", "-o", "../sample.br", "data/hello.txt"],
    );
    assert!(
        created.status.success(),
        "Brotli create failed: {}",
        text(&created.stderr)
    );
    let sample = temp.path().join("sample.br");
    assert!(sample.exists());

    let listed = run_in(&work, &["list", "../sample.br"]);
    assert!(
        listed.status.success(),
        "Brotli list failed: {}",
        text(&listed.stderr)
    );
    assert!(text(&listed.stdout).contains("sample"));
    let info = run_in(&work, &["info", "../sample.br"]);
    assert!(info.status.success());
    assert!(text(&info.stdout).contains("Format: brotli"));
    assert!(text(&info.stdout).contains(&format!("File bytes: {}", payload.len())));
    let tested = run_in(&work, &["test", "../sample.br"]);
    assert!(
        tested.status.success(),
        "Brotli test failed: {}",
        text(&tested.stderr)
    );
    assert!(text(&tested.stdout).contains("brotli stream validated"));

    let out = temp.path().join("out");
    fs::create_dir(&out).expect("create output");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run_in(&work, &["extract", "-C", &out_text, "../sample.br"]);
    assert!(
        extracted.status.success(),
        "Brotli extract failed: {}",
        text(&extracted.stderr)
    );
    assert_eq!(fs::read(out.join("sample")).unwrap(), payload);

    let inferred = run_in(&work, &["create", "-o", "../inferred.br", "data/hello.txt"]);
    assert!(
        inferred.status.success(),
        "Brotli inference failed: {}",
        text(&inferred.stderr)
    );
    let alias = run_in(
        &work,
        &[
            "create",
            "-t",
            "brotli",
            "-o",
            "../alias.br",
            "data/hello.txt",
        ],
    );
    assert!(
        alias.status.success(),
        "Brotli alias failed: {}",
        text(&alias.stderr)
    );
    let quality = run_in(
        &work,
        &[
            "create",
            "-t",
            "br",
            "-l",
            "0",
            "-o",
            "../q0.br",
            "data/hello.txt",
        ],
    );
    assert!(
        quality.status.success(),
        "Brotli quality 0 failed: {}",
        text(&quality.stderr)
    );
    assert!(
        run(&["test", &temp.path().join("q0.br").to_string_lossy()])
            .status
            .success()
    );

    let empty = run_in(
        &work,
        &["create", "-t", "br", "-o", "../empty.br", "data/empty.txt"],
    );
    assert!(
        empty.status.success(),
        "empty Brotli failed: {}",
        text(&empty.stderr)
    );
    assert!(
        run(&["test", &temp.path().join("empty.br").to_string_lossy()])
            .status
            .success()
    );

    let mut garbage = fs::read(&sample).unwrap();
    garbage.extend_from_slice(b"junk");
    let garbage_path = temp.path().join("garbage.br");
    fs::write(&garbage_path, garbage).unwrap();
    let failed = run(&["test", &garbage_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let mut truncated = fs::read(&sample).unwrap();
    truncated.pop();
    let truncated_path = temp.path().join("truncated.br");
    fs::write(&truncated_path, truncated).unwrap();
    let failed = run(&["test", &truncated_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let invalid_path = temp.path().join("invalid.br");
    fs::write(&invalid_path, b"not a Brotli stream").unwrap();
    let failed = run(&["list", &invalid_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let threaded = run_in(
        &work,
        &[
            "create",
            "-t",
            "br",
            "--threads",
            "2",
            "-o",
            "../threaded.br",
            "data/hello.txt",
        ],
    );
    assert_eq!(threaded.status.code(), Some(2));
    assert!(text(&threaded.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("threaded.br").exists());

    let multiple = run_in(
        &work,
        &[
            "create",
            "-t",
            "br",
            "-o",
            "../multiple.br",
            "data/hello.txt",
            "data/second.txt",
        ],
    );
    assert!(!multiple.status.success());
    assert!(text(&multiple.stderr).contains("exactly one regular file"));
    let directory = run_in(&work, &["create", "-t", "br", "-o", "../dir.br", "data"]);
    assert!(!directory.status.success());
    assert!(text(&directory.stderr).contains("exactly one regular file"));
}

#[test]
/// Standalone Zstd: standard magic detection, level mapping, concatenated
/// frames, skippable frames after a standard frame, and corrupt-data errors.
fn standalone_zstd_commands_round_trip() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create input");
    let payload = b"standalone Zstd frame payload ".repeat(150);
    fs::write(input.join("hello.txt"), &payload).expect("write source");
    fs::write(input.join("second.txt"), b"second Zstd payload").expect("write second");
    fs::write(input.join("empty.txt"), b"").expect("write empty");

    let created = run_in(
        &work,
        &[
            "create",
            "-t",
            "zst",
            "-o",
            "../sample.zst",
            "data/hello.txt",
        ],
    );
    assert!(
        created.status.success(),
        "Zstd create failed: {}",
        text(&created.stderr)
    );
    let sample = temp.path().join("sample.zst");
    assert_eq!(&fs::read(&sample).unwrap()[..4], &[0x28, 0xB5, 0x2F, 0xFD]);

    let listed = run_in(&work, &["list", "../sample.zst"]);
    assert!(
        listed.status.success(),
        "Zstd list failed: {}",
        text(&listed.stderr)
    );
    assert!(text(&listed.stdout).contains("sample"));
    let info = run_in(&work, &["info", "../sample.zst"]);
    assert!(info.status.success());
    assert!(text(&info.stdout).contains("Format: zstd"));
    assert!(text(&info.stdout).contains(&format!("File bytes: {}", payload.len())));
    let tested = run_in(&work, &["test", "../sample.zst"]);
    assert!(
        tested.status.success(),
        "Zstd test failed: {}",
        text(&tested.stderr)
    );
    assert!(text(&tested.stdout).contains("zstd stream validated"));

    let out = temp.path().join("out");
    fs::create_dir(&out).expect("create output");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run_in(&work, &["extract", "-C", &out_text, "../sample.zst"]);
    assert!(
        extracted.status.success(),
        "Zstd extract failed: {}",
        text(&extracted.stderr)
    );
    assert_eq!(fs::read(out.join("sample")).unwrap(), payload);

    let inferred = run_in(
        &work,
        &["create", "-o", "../inferred.zst", "data/hello.txt"],
    );
    assert!(
        inferred.status.success(),
        "Zstd inference failed: {}",
        text(&inferred.stderr)
    );
    let alias = run_in(
        &work,
        &[
            "create",
            "-t",
            "zstd",
            "-o",
            "../alias.zst",
            "data/hello.txt",
        ],
    );
    assert!(
        alias.status.success(),
        "Zstd alias failed: {}",
        text(&alias.stderr)
    );
    let threaded = run_in(
        &work,
        &[
            "create",
            "-t",
            "zst",
            "--threads",
            "2",
            "-o",
            "../threaded.zst",
            "data/hello.txt",
        ],
    );
    assert_eq!(threaded.status.code(), Some(2));
    assert!(text(&threaded.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("threaded.zst").exists());
    let zero = run_in(
        &work,
        &[
            "create",
            "-t",
            "zst",
            "-l",
            "0",
            "-o",
            "../zero.zst",
            "data/hello.txt",
        ],
    );
    assert!(
        zero.status.success(),
        "Zstd level 0 failed: {}",
        text(&zero.stderr)
    );
    assert!(
        run(&["test", &temp.path().join("zero.zst").to_string_lossy()])
            .status
            .success()
    );

    let empty = run_in(
        &work,
        &[
            "create",
            "-t",
            "zst",
            "-o",
            "../empty.zst",
            "data/empty.txt",
        ],
    );
    assert!(
        empty.status.success(),
        "empty Zstd failed: {}",
        text(&empty.stderr)
    );
    assert!(
        run(&["test", &temp.path().join("empty.zst").to_string_lossy()])
            .status
            .success()
    );

    let first = run_in(
        &work,
        &[
            "create",
            "-t",
            "zst",
            "-o",
            "../first.zst",
            "data/hello.txt",
        ],
    );
    let second = run_in(
        &work,
        &[
            "create",
            "-t",
            "zst",
            "-o",
            "../second.zst",
            "data/second.txt",
        ],
    );
    assert!(first.status.success() && second.status.success());
    let mut concatenated = fs::read(temp.path().join("first.zst")).unwrap();
    concatenated.extend_from_slice(&fs::read(temp.path().join("second.zst")).unwrap());
    let concatenated_path = temp.path().join("concatenated.zst");
    fs::write(&concatenated_path, &concatenated).unwrap();
    let concatenated_text = concatenated_path.to_string_lossy().into_owned();
    let tested_concat = run(&["test", &concatenated_text]);
    assert!(
        tested_concat.status.success(),
        "concatenated Zstd failed: {}",
        text(&tested_concat.stderr)
    );
    let extracted_concat = run(&["extract", "-C", &out_text, &concatenated_text]);
    assert!(extracted_concat.status.success());
    let mut expected = payload.clone();
    expected.extend_from_slice(b"second Zstd payload");
    assert_eq!(fs::read(out.join("concatenated")).unwrap(), expected);

    let mut skippable = fs::read(&sample).unwrap();
    skippable.extend_from_slice(&[0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0]);
    let skippable_path = temp.path().join("skippable.zst");
    fs::write(&skippable_path, skippable).unwrap();
    assert!(
        run(&["test", &skippable_path.to_string_lossy()])
            .status
            .success()
    );

    let mut garbage = fs::read(&sample).unwrap();
    garbage.extend_from_slice(b"junk");
    let garbage_path = temp.path().join("garbage.zst");
    fs::write(&garbage_path, garbage).unwrap();
    let failed = run(&["test", &garbage_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let mut truncated = fs::read(&sample).unwrap();
    truncated.pop();
    let truncated_path = temp.path().join("truncated.zst");
    fs::write(&truncated_path, truncated).unwrap();
    let failed = run(&["test", &truncated_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let mut bad_checksum = fs::read(&sample).unwrap();
    let last = bad_checksum.len() - 1;
    bad_checksum[last] ^= 0xFF;
    let bad_checksum_path = temp.path().join("bad-checksum.zst");
    fs::write(&bad_checksum_path, bad_checksum).unwrap();
    let failed = run(&["test", &bad_checksum_path.to_string_lossy()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(text(&failed.stderr).contains("[corrupt-data]"));

    let multiple = run_in(
        &work,
        &[
            "create",
            "-t",
            "zst",
            "-o",
            "../multiple.zst",
            "data/hello.txt",
            "data/second.txt",
        ],
    );
    assert!(!multiple.status.success());
    assert!(text(&multiple.stderr).contains("exactly one regular file"));
    let directory = run_in(&work, &["create", "-t", "zst", "-o", "../dir.zst", "data"]);
    assert!(!directory.status.success());
    assert!(text(&directory.stderr).contains("exactly one regular file"));
}

#[test]
/// ZIP modification: add/replace/delete through a temporary output, source
/// immutability, same-path overwrite, conflict/usage errors and encrypted
/// archive rejection.
fn zip_modify_commands_round_trip() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create modify input");
    fs::write(input.join("a.txt"), b"alpha").expect("write a");
    fs::write(input.join("b.txt"), b"bravo").expect("write b");
    fs::write(work.join("new.txt"), b"charlie").expect("write replacement");

    let original = temp.path().join("original.zip");
    let original_text = original.to_string_lossy().into_owned();
    let created = run_in(&work, &["create", "-o", &original_text, "data"]);
    assert!(created.status.success(), "{}", text(&created.stderr));
    let original_bytes = fs::read(&original).unwrap();

    let modified = temp.path().join("modified.zip");
    let modified_text = modified.to_string_lossy().into_owned();
    let changed = run_in(
        &work,
        &[
            "modify",
            &original_text,
            "-o",
            &modified_text,
            "--add",
            "new.txt",
            "--replace",
            "data/a.txt=new.txt",
            "--delete",
            "data/b.txt",
            "--json",
        ],
    );
    assert!(
        changed.status.success(),
        "modify failed: {}",
        text(&changed.stderr)
    );
    assert!(text(&changed.stdout).contains("\"operation\":\"modify\""));
    assert!(text(&changed.stdout).contains("\"entries\":3"));
    assert!(text(&changed.stdout).contains("\"added\":1"));
    assert!(text(&changed.stdout).contains("\"replaced\":1"));
    assert!(text(&changed.stdout).contains("\"deleted\":1"));
    assert_eq!(fs::read(&original).unwrap(), original_bytes);

    let listed = run(&["list", &modified_text]);
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    assert!(text(&listed.stdout).contains("data/a.txt"));
    assert!(text(&listed.stdout).contains("new.txt"));
    assert!(!text(&listed.stdout).contains("data/b.txt"));
    let tested = run(&["test", &modified_text]);
    assert!(tested.status.success(), "{}", text(&tested.stderr));
    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create modify output dir");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run(&["extract", "-C", &out_text, &modified_text]);
    assert!(extracted.status.success(), "{}", text(&extracted.stderr));
    assert_eq!(
        fs::read(out.join("data").join("a.txt")).unwrap(),
        b"charlie"
    );
    assert_eq!(fs::read(out.join("new.txt")).unwrap(), b"charlie");

    let conflict = run_in(
        &work,
        &[
            "modify",
            &original_text,
            "-o",
            &modified_text,
            "--add",
            "new.txt",
        ],
    );
    assert_eq!(conflict.status.code(), Some(1));
    assert!(text(&conflict.stderr).contains("[already-exists]"));
    let overwritten = run_in(
        &work,
        &[
            "modify",
            &original_text,
            "-o",
            &modified_text,
            "--delete",
            "data/b.txt",
            "--overwrite",
        ],
    );
    assert!(
        overwritten.status.success(),
        "{}",
        text(&overwritten.stderr)
    );

    let missing = run_in(
        &work,
        &[
            "modify",
            &original_text,
            "-o",
            "../missing.zip",
            "--delete",
            "absent",
        ],
    );
    assert_eq!(missing.status.code(), Some(2));
    assert!(text(&missing.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("missing.zip").exists());
    let duplicate = run_in(
        &work,
        &[
            "modify",
            &original_text,
            "-o",
            "../duplicate.zip",
            "--delete",
            "data/b.txt",
            "--replace",
            "data/b.txt=new.txt",
        ],
    );
    assert_eq!(duplicate.status.code(), Some(2));
    assert!(!temp.path().join("duplicate.zip").exists());

    let existing_add = run_in(
        &work,
        &[
            "modify",
            &original_text,
            "-o",
            "../existing-add.zip",
            "--add",
            "data/a.txt",
        ],
    );
    assert_eq!(existing_add.status.code(), Some(2));
    assert!(text(&existing_add.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("existing-add.zip").exists());

    let inplace = temp.path().join("inplace.zip");
    fs::copy(&original, &inplace).unwrap();
    let inplace_text = inplace.to_string_lossy().into_owned();
    let replaced_in_place = run_in(
        &work,
        &[
            "modify",
            &inplace_text,
            "-o",
            &inplace_text,
            "--add",
            "new.txt",
            "--overwrite",
        ],
    );
    assert!(
        replaced_in_place.status.success(),
        "{}",
        text(&replaced_in_place.stderr)
    );
    assert!(run(&["test", &inplace_text]).status.success());
    assert!(text(&run(&["list", &inplace_text]).stdout).contains("new.txt"));

    fs::write(temp.path().join("pass.txt"), b"modify-secret\n").expect("write password");
    let encrypted = run_in(
        &work,
        &[
            "create",
            "--password-file",
            "../pass.txt",
            "-o",
            "../encrypted.zip",
            "data",
        ],
    );
    assert!(encrypted.status.success(), "{}", text(&encrypted.stderr));
    let encrypted_modify = run_in(
        &work,
        &[
            "modify",
            &temp.path().join("encrypted.zip").to_string_lossy(),
            "-o",
            "../encrypted-modified.zip",
            "--delete",
            "data/a.txt",
        ],
    );
    assert_eq!(encrypted_modify.status.code(), Some(1));
    assert!(text(&encrypted_modify.stderr).contains("[unsupported-feature]"));
    assert!(!temp.path().join("encrypted-modified.zip").exists());
}

#[test]
/// Full 7z CLI round trip: inferred/explicit creation, COPY and LZMA2 levels,
/// listing/info/test, extraction, no-overwrite/overwrite, reproducibility and
/// empty files/directories.
fn sevenz_commands_round_trip_and_levels() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(input.join("nested")).expect("create nested input");
    fs::create_dir_all(input.join("empty-dir")).expect("create empty input dir");
    let payload = b"7z payload ".repeat(300);
    fs::write(input.join("hello.txt"), &payload).expect("write source");
    fs::write(input.join("nested").join("empty.txt"), b"").expect("write empty source");
    fs::write(input.join("nested").join("note.txt"), b"nested note").expect("write nested");

    let created = run_in(&work, &["create", "-o", "../sample.7z", "data"]);
    assert!(created.status.success(), "{}", text(&created.stderr));
    let copy_created = run_in(
        &work,
        &["create", "-t", "7z", "-l", "0", "-o", "../copy.7z", "data"],
    );
    assert!(
        copy_created.status.success(),
        "{}",
        text(&copy_created.stderr)
    );
    let high_created = run_in(&work, &["create", "-l", "9", "-o", "../high.7z", "data"]);
    assert!(
        high_created.status.success(),
        "{}",
        text(&high_created.stderr)
    );

    let sample = temp.path().join("sample.7z");
    let copy = temp.path().join("copy.7z");
    let high = temp.path().join("high.7z");
    let sample_text = sample.to_string_lossy().into_owned();
    let copy_text = copy.to_string_lossy().into_owned();
    let high_text = high.to_string_lossy().into_owned();
    assert_eq!(
        &fs::read(&sample).unwrap()[0..6],
        &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]
    );

    let listed = run(&["list", &sample_text]);
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    let list_text = text(&listed.stdout);
    for expected in ["data/hello.txt", "data/nested/empty.txt", "data/empty-dir"] {
        assert!(list_text.contains(expected), "missing 7z entry {expected}");
    }
    let listed_copy = run(&["list", &copy_text]);
    let listed_high = run(&["list", &high_text]);
    assert!(listed_copy.status.success() && listed_high.status.success());
    assert_eq!(text(&listed_copy.stdout), list_text);
    assert_eq!(text(&listed_high.stdout), list_text);

    let info = run(&["info", &sample_text]);
    assert!(info.status.success());
    let info_text = text(&info.stdout);
    assert!(info_text.contains("Format: 7z\n"));
    assert!(info_text.contains("Regular files: 3"));
    let tested = run(&["test", &sample_text]);
    assert!(tested.status.success());
    assert!(text(&tested.stdout).contains("verified"));

    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create output dir");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run(&["extract", "-C", &out_text, &sample_text]);
    assert!(
        extracted.status.success(),
        "7z extract failed: {}",
        text(&extracted.stderr)
    );
    assert_eq!(
        fs::read(out.join("data").join("hello.txt")).unwrap(),
        payload
    );
    assert_eq!(
        fs::read(out.join("data").join("nested").join("note.txt")).unwrap(),
        b"nested note"
    );
    assert_eq!(
        fs::read(out.join("data").join("nested").join("empty.txt")).unwrap(),
        b""
    );
    assert!(out.join("data").join("empty-dir").is_dir());

    let conflict = run(&["extract", "-C", &out_text, &sample_text]);
    assert_eq!(conflict.status.code(), Some(1));
    assert!(text(&conflict.stderr).contains("[already-exists]"));
    let overwrite = run(&["extract", "--overwrite", "-C", &out_text, &sample_text]);
    assert!(overwrite.status.success(), "{}", text(&overwrite.stderr));

    for (prefix, suffix) in [("repro-one", "7z"), ("repro-two", "7z")] {
        let output = run_in(
            &work,
            &[
                "create",
                "--reproducible",
                "-o",
                &format!("../{prefix}.{suffix}"),
                "data",
            ],
        );
        assert!(output.status.success(), "{}", text(&output.stderr));
    }
    assert_eq!(
        fs::read(temp.path().join("repro-one.7z")).unwrap(),
        fs::read(temp.path().join("repro-two.7z")).unwrap()
    );
    let repro_one = temp.path().join("repro-one.7z");
    let repro_one_text = repro_one.to_string_lossy().into_owned();
    let repro_list = run(&["list", &repro_one_text]);
    assert!(repro_list.status.success());
    assert!(text(&repro_list.stdout).contains("1980-01-01 00:00:00"));

    let bad_level = run_in(&work, &["create", "-l", "10", "-o", "../bad.7z", "data"]);
    assert_eq!(bad_level.status.code(), Some(2));
    assert!(text(&bad_level.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("bad.7z").exists());

    // Solid creation is opt-in and must still round trip through the same
    // reader/extractor path; it also verifies that directory entries and empty
    // files can coexist in one solid folder.
    let solid_created = run_in(&work, &["create", "--solid", "-o", "../solid.7z", "data"]);
    assert!(
        solid_created.status.success(),
        "solid create failed: {}",
        text(&solid_created.stderr)
    );
    let solid_path = temp.path().join("solid.7z");
    let solid_text = solid_path.to_string_lossy().into_owned();
    let solid_tested = run(&["test", &solid_text]);
    assert!(
        solid_tested.status.success(),
        "solid test failed: {}",
        text(&solid_tested.stderr)
    );
    let solid_out = temp.path().join("out-solid");
    fs::create_dir_all(&solid_out).expect("create solid output dir");
    let solid_out_text = solid_out.to_string_lossy().into_owned();
    let solid_extracted = run(&["extract", "-C", &solid_out_text, &solid_text]);
    assert!(
        solid_extracted.status.success(),
        "solid extract failed: {}",
        text(&solid_extracted.stderr)
    );
    assert_eq!(
        fs::read(solid_out.join("data").join("hello.txt")).unwrap(),
        payload
    );

    // A repeated filter is a usage error, and both 7z-only options must be
    // rejected before creating a non-7z output.
    let duplicate_filter = run_in(
        &work,
        &[
            "create",
            "--7z-filter",
            "delta",
            "--7z-filter",
            "delta",
            "-o",
            "../duplicate-filter.7z",
            "data",
        ],
    );
    assert_eq!(duplicate_filter.status.code(), Some(2));
    assert!(text(&duplicate_filter.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("duplicate-filter.7z").exists());

    let bad_filter_target = run_in(
        &work,
        &[
            "create",
            "--7z-filter",
            "delta",
            "-o",
            "../bad-filter.zip",
            "data",
        ],
    );
    assert_eq!(bad_filter_target.status.code(), Some(2));
    assert!(text(&bad_filter_target.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("bad-filter.zip").exists());

    let bad_solid_target = run_in(
        &work,
        &["create", "--solid", "-o", "../bad-solid.zip", "data"],
    );
    assert_eq!(bad_solid_target.status.code(), Some(2));
    assert!(text(&bad_solid_target.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("bad-solid.zip").exists());

    // Filter chains are applied in data-flow order; the 7z reader must decode
    // the resulting folder chain and reproduce the source bytes.
    let filter_created = run_in(
        &work,
        &[
            "create",
            "--7z-filter",
            "delta",
            "--7z-filter",
            "bcj-x86",
            "-o",
            "../filtered.7z",
            "data",
        ],
    );
    assert!(
        filter_created.status.success(),
        "filter create failed: {}",
        text(&filter_created.stderr)
    );
    let filtered_path = temp.path().join("filtered.7z");
    let filtered_text = filtered_path.to_string_lossy().into_owned();
    let filter_tested = run(&["test", &filtered_text]);
    assert!(
        filter_tested.status.success(),
        "filter test failed: {}",
        text(&filter_tested.stderr)
    );
    let filter_out = temp.path().join("out-filtered");
    fs::create_dir_all(&filter_out).expect("create filtered output dir");
    let filter_out_text = filter_out.to_string_lossy().into_owned();
    let filter_extracted = run(&["extract", "-C", &filter_out_text, &filtered_text]);
    assert!(
        filter_extracted.status.success(),
        "filter extract failed: {}",
        text(&filter_extracted.stderr)
    );
    assert_eq!(
        fs::read(filter_out.join("data").join("hello.txt")).unwrap(),
        payload
    );

    // Browser/7-Zip interoperability for the additional creation codecs:
    // every codec must create, verify, extract and reproduce the source.
    for codec in ["lzma", "bzip2", "deflate", "ppmd"] {
        let codec_created = run_in(
            &work,
            &[
                "create",
                "--7z-codec",
                codec,
                "-o",
                &format!("../codec-{codec}.7z"),
                "data",
            ],
        );
        assert!(
            codec_created.status.success(),
            "codec {codec} create failed: {}",
            text(&codec_created.stderr)
        );
        let codec_path = temp.path().join(format!("codec-{codec}.7z"));
        let codec_text = codec_path.to_string_lossy().into_owned();
        let codec_tested = run(&["test", &codec_text]);
        assert!(
            codec_tested.status.success(),
            "codec {codec} test failed: {}",
            text(&codec_tested.stderr)
        );
        let codec_out = temp.path().join(format!("out-codec-{codec}"));
        fs::create_dir_all(&codec_out).expect("create codec output dir");
        let codec_out_text = codec_out.to_string_lossy().into_owned();
        let codec_extracted = run(&["extract", "-C", &codec_out_text, &codec_text]);
        assert!(
            codec_extracted.status.success(),
            "codec {codec} extract failed: {}",
            text(&codec_extracted.stderr)
        );
        assert_eq!(
            fs::read(codec_out.join("data").join("hello.txt")).unwrap(),
            payload
        );
    }

    let threaded_lzma = run_in(
        &work,
        &[
            "create",
            "--7z-codec",
            "lzma",
            "--threads",
            "2",
            "-o",
            "../threaded-lzma.7z",
            "data",
        ],
    );
    assert_eq!(threaded_lzma.status.code(), Some(2));
    assert!(text(&threaded_lzma.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("threaded-lzma.7z").exists());

    let lzma_tuned = run_in(
        &work,
        &[
            "create",
            "--7z-codec",
            "lzma",
            "-l",
            "0",
            "--7z-dict-size",
            "4M",
            "-o",
            "../lzma-tuned.7z",
            "data",
        ],
    );
    assert!(
        lzma_tuned.status.success(),
        "LZMA level-0/dictionary create failed: {}",
        text(&lzma_tuned.stderr)
    );
    let lzma_tuned_path = temp.path().join("lzma-tuned.7z");
    let lzma_tuned_test = run(&["test", &lzma_tuned_path.to_string_lossy()]);
    assert!(
        lzma_tuned_test.status.success(),
        "LZMA level-0/dictionary test failed: {}",
        text(&lzma_tuned_test.stderr)
    );

    let bad_codec_target = run_in(
        &work,
        &[
            "create",
            "--7z-codec",
            "bzip2",
            "-o",
            "../bad-codec.zip",
            "data",
        ],
    );
    assert_eq!(bad_codec_target.status.code(), Some(2));
    assert!(text(&bad_codec_target.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("bad-codec.zip").exists());

    // PPMd level 9 needs 256 MiB model memory plus wrapper overhead, so the
    // shared default 256 MiB budget must reject it before output creation.
    let over_budget_ppmd = run_in(
        &work,
        &[
            "create",
            "--7z-codec",
            "ppmd",
            "-l",
            "9",
            "-o",
            "../over-budget-ppmd.7z",
            "data",
        ],
    );
    assert_eq!(over_budget_ppmd.status.code(), Some(1));
    assert!(
        text(&over_budget_ppmd.stderr).contains("[limit-exceeded]"),
        "{}",
        text(&over_budget_ppmd.stderr)
    );
    assert!(!temp.path().join("over-budget-ppmd.7z").exists());
}

#[test]
/// 7z AES-256: password-file creation/read, content-only vs header encryption,
/// wrong-password classification and pre-output argument validation.
fn sevenz_encryption_passwords() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create encrypted input");
    let payload = b"encrypted payload ".repeat(400);
    fs::write(input.join("secret.txt"), &payload).expect("write secret payload");
    fs::write(temp.path().join("pass.txt"), b"s3cret\n").expect("write password file");
    fs::write(temp.path().join("wrong.txt"), b"wrong-password\n").expect("write wrong password");

    let created = run_in(
        &work,
        &[
            "create",
            "--password-file",
            "../pass.txt",
            "-o",
            "../content.7z",
            "data",
        ],
    );
    assert!(created.status.success(), "{}", text(&created.stderr));

    // Content-only encryption keeps names visible, so metadata commands work
    // without prompting for the secret.
    let content_path = temp.path().join("content.7z");
    let content_text = content_path.to_string_lossy().into_owned();
    let listed = run(&["list", &content_text]);
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    assert!(text(&listed.stdout).contains("data/secret.txt"));
    let info = run(&["info", &content_text]);
    assert!(info.status.success(), "{}", text(&info.stderr));
    assert!(text(&info.stdout).contains("Format: 7z\n"));

    let tested = run_in(
        &work,
        &["test", "--password-file", "../pass.txt", &content_text],
    );
    assert!(tested.status.success(), "{}", text(&tested.stderr));
    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create encrypted extraction dir");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run_in(
        &work,
        &[
            "extract",
            "--password-file",
            "../pass.txt",
            "-C",
            &out_text,
            &content_text,
        ],
    );
    assert!(extracted.status.success(), "{}", text(&extracted.stderr));
    assert_eq!(
        fs::read(out.join("data").join("secret.txt")).unwrap(),
        payload
    );

    // Wrong content passwords surface the requested stable bad-password class
    // even though AES-CBC payloads are authenticated only through LZMA2/CRC.
    let wrong_test = run_in(
        &work,
        &["test", "--password-file", "../wrong.txt", &content_text],
    );
    assert_eq!(wrong_test.status.code(), Some(1));
    assert!(text(&wrong_test.stderr).contains("[bad-password]"));

    let header_created = run_in(
        &work,
        &[
            "create",
            "--password-file",
            "../pass.txt",
            "--encrypt-headers",
            "-o",
            "../header.7z",
            "data",
        ],
    );
    assert!(
        header_created.status.success(),
        "{}",
        text(&header_created.stderr)
    );
    let header_path = temp.path().join("header.7z");
    let header_text = header_path.to_string_lossy().into_owned();
    let header_list = run_in(
        &work,
        &["list", "--password-file", "../pass.txt", &header_text],
    );
    assert!(
        header_list.status.success(),
        "{}",
        text(&header_list.stderr)
    );
    assert!(text(&header_list.stdout).contains("data/secret.txt"));
    let header_test = run_in(
        &work,
        &["test", "--password-file", "../pass.txt", &header_text],
    );
    assert!(
        header_test.status.success(),
        "{}",
        text(&header_test.stderr)
    );
    let header_wrong = run_in(
        &work,
        &["test", "--password-file", "../wrong.txt", &header_text],
    );
    assert_eq!(header_wrong.status.code(), Some(1));
    assert!(text(&header_wrong.stderr).contains("[bad-password]"));

    // Both password sources are mutually exclusive; header encryption requires
    // a password; and password switches never reach a format without encryption.
    let both_sources = run_in(
        &work,
        &[
            "create",
            "--addpassword",
            "--password-file",
            "../pass.txt",
            "-o",
            "../both.7z",
            "data",
        ],
    );
    assert_eq!(both_sources.status.code(), Some(2));
    assert!(text(&both_sources.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("both.7z").exists());

    let missing_password = run_in(
        &work,
        &["create", "--encrypt-headers", "-o", "../missing.7z", "data"],
    );
    assert_eq!(missing_password.status.code(), Some(2));
    assert!(text(&missing_password.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("missing.7z").exists());

    let reproducible = run_in(
        &work,
        &[
            "create",
            "--reproducible",
            "--password-file",
            "../pass.txt",
            "-o",
            "../repro.7z",
            "data",
        ],
    );
    assert_eq!(reproducible.status.code(), Some(2));
    assert!(text(&reproducible.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("repro.7z").exists());

    let non_encrypted_format = run_in(
        &work,
        &[
            "create",
            "--password-file",
            "../pass.txt",
            "-o",
            "../bad.tar",
            "data",
        ],
    );
    assert_eq!(non_encrypted_format.status.code(), Some(2));
    assert!(text(&non_encrypted_format.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("bad.tar").exists());
}

#[test]
/// ZIP WinZip AES AE-2: password-file round trip, visible names, wrong-password
/// classification, header/reproducible rejection and non-encryptable targets.
fn zip_encryption_passwords() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create encrypted ZIP input");
    let payload = b"encrypted zip payload ".repeat(300);
    fs::write(input.join("secret.txt"), &payload).expect("write secret payload");
    fs::write(temp.path().join("pass.txt"), b"zip-secret\n").expect("write password file");
    fs::write(temp.path().join("wrong.txt"), b"wrong-password\n").expect("write wrong password");

    let created = run_in(
        &work,
        &[
            "create",
            "--password-file",
            "../pass.txt",
            "-o",
            "../encrypted.zip",
            "data",
        ],
    );
    assert!(created.status.success(), "{}", text(&created.stderr));
    let archive_path = temp.path().join("encrypted.zip");
    let archive = archive_path.to_string_lossy().into_owned();

    // ZIP AES encrypts payloads only; names remain visible to metadata reads.
    let listed = run(&["list", &archive]);
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    assert!(text(&listed.stdout).contains("data/secret.txt"));
    let info = run(&["info", &archive]);
    assert!(info.status.success(), "{}", text(&info.stderr));
    assert!(text(&info.stdout).contains("Format: ZIP\n"));

    let tested = run_in(&work, &["test", "--password-file", "../pass.txt", &archive]);
    assert!(tested.status.success(), "{}", text(&tested.stderr));
    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create ZIP extraction dir");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run_in(
        &work,
        &[
            "extract",
            "--password-file",
            "../pass.txt",
            "-C",
            &out_text,
            &archive,
        ],
    );
    assert!(extracted.status.success(), "{}", text(&extracted.stderr));
    assert_eq!(
        fs::read(out.join("data").join("secret.txt")).unwrap(),
        payload
    );

    let wrong = run_in(
        &work,
        &["test", "--password-file", "../wrong.txt", &archive],
    );
    assert_eq!(wrong.status.code(), Some(1));
    assert!(text(&wrong.stderr).contains("[bad-password]"));

    let no_password = run_in(
        &work,
        &[
            "create",
            "--encrypt-headers",
            "--password-file",
            "../pass.txt",
            "-o",
            "../headers.zip",
            "data",
        ],
    );
    assert_eq!(no_password.status.code(), Some(2));
    assert!(text(&no_password.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("headers.zip").exists());

    let reproducible = run_in(
        &work,
        &[
            "create",
            "--reproducible",
            "--password-file",
            "../pass.txt",
            "-o",
            "../repro-encrypted.zip",
            "data",
        ],
    );
    assert_eq!(reproducible.status.code(), Some(2));
    assert!(text(&reproducible.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("repro-encrypted.zip").exists());

    let both = run_in(
        &work,
        &[
            "create",
            "--addpassword",
            "--password-file",
            "../pass.txt",
            "-o",
            "../both.zip",
            "data",
        ],
    );
    assert_eq!(both.status.code(), Some(2));
    assert!(text(&both.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("both.zip").exists());

    let tar = run_in(
        &work,
        &[
            "create",
            "--password-file",
            "../pass.txt",
            "-o",
            "../encrypted.tar",
            "data",
        ],
    );
    assert_eq!(tar.status.code(), Some(2));
    assert!(text(&tar.stderr).contains("[usage-error]"));
    assert!(!temp.path().join("encrypted.tar").exists());
}

/// Deterministic pseudo-random payload so compressed archives span several
/// small test volumes.
fn volume_test_payload() -> Vec<u8> {
    let mut payload = vec![0_u8; 20_000];
    let mut state = 0x1234_5678_u32;
    for byte in &mut payload {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        *byte = (state >> 16) as u8;
    }
    payload
}

/// Collects `split.<ext>.*` volume paths in numeric order.
fn volume_paths(directory: &Path, stem: &str) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(directory)
        .expect("list volume directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(stem))
        })
        .collect();
    paths.sort();
    paths
}

#[test]
/// 7z/ZIP raw volumes: creation, `.001` reads, extraction, missing-gap and
/// extra-trailing-volume errors.
fn sevenz_and_zip_volumes_round_trip_and_errors() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create volume input");
    let payload = volume_test_payload();
    fs::write(input.join("big.bin"), &payload).expect("write volume payload");

    for extension in ["7z", "zip"] {
        let archive = temp.path().join(format!("split.{extension}"));
        let archive_text = archive.to_string_lossy().into_owned();
        let output = format!("../split.{extension}");
        let created = run_in(
            &work,
            &["create", "--volume-size", "4K", "-o", &output, "data"],
        );
        assert!(created.status.success(), "{}", text(&created.stderr));

        let volumes = volume_paths(temp.path(), &format!("split.{extension}."));
        assert!(volumes.len() > 1, "{extension} must span multiple volumes");
        let first = format!("{archive_text}.001");
        assert_eq!(volumes[0], PathBuf::from(&first));

        let listed = run(&["list", &first]);
        assert!(listed.status.success(), "{}", text(&listed.stderr));
        assert!(text(&listed.stdout).contains("data/big.bin"));
        let tested = run(&["test", &first]);
        assert!(tested.status.success(), "{}", text(&tested.stderr));
        let out = temp.path().join(format!("out-{extension}"));
        fs::create_dir_all(&out).expect("create volume output");
        let out_text = out.to_string_lossy().into_owned();
        let extracted = run(&["extract", "-C", &out_text, &first]);
        assert!(extracted.status.success(), "{}", text(&extracted.stderr));
        assert_eq!(fs::read(out.join("data").join("big.bin")).unwrap(), payload);

        // A missing middle volume is reported by discovery instead of being
        // silently skipped or concatenated out of order.
        let second = volumes[1].clone();
        let hold = second.with_extension("hold");
        fs::rename(&second, &hold).expect("hide second volume");
        let missing = run(&["test", &first]);
        assert_eq!(missing.status.code(), Some(1));
        assert!(
            text(&missing.stderr).contains("missing volume"),
            "{}",
            text(&missing.stderr)
        );
        fs::rename(&hold, &second).expect("restore second volume");

        // A copied extra trailing volume must be rejected: 7z checks its
        // declared total length and ZIP rejects the unreferenced central
        // directory/end-record gap.
        let last = volumes.last().expect("last volume");
        let extra = format!("{}.{:03}", archive_text, volumes.len() + 1);
        fs::copy(last, &extra).expect("copy extra volume");
        let extra_error = run(&["test", &first]);
        assert_eq!(extra_error.status.code(), Some(1));
        let extra_text = text(&extra_error.stderr);
        assert!(
            extra_text.contains("volume") || extra_text.contains("central directory"),
            "{extra_text}"
        );
        fs::remove_file(&extra).expect("remove extra volume");
    }
}

#[test]
/// AES-encrypted 7z and ZIP volume sets remain readable and password-checked.
fn encrypted_volumes_round_trip() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    fs::create_dir_all(&input).expect("create encrypted volume input");
    let payload = volume_test_payload();
    fs::write(input.join("big.bin"), &payload).expect("write encrypted volume payload");
    let pass = temp.path().join("pass.txt");
    let wrong = temp.path().join("wrong.txt");
    fs::write(&pass, b"volume-secret\n").expect("write volume password");
    fs::write(&wrong, b"wrong-password\n").expect("write wrong volume password");
    let pass_text = pass.to_string_lossy().into_owned();
    let wrong_text = wrong.to_string_lossy().into_owned();

    for extension in ["7z", "zip"] {
        let output = format!("../encrypted.{extension}");
        let created = run_in(
            &work,
            &[
                "create",
                "--volume-size",
                "4K",
                "--password-file",
                &pass_text,
                "-o",
                &output,
                "data",
            ],
        );
        assert!(created.status.success(), "{}", text(&created.stderr));
        let first = temp
            .path()
            .join(format!("encrypted.{extension}.001"))
            .to_string_lossy()
            .into_owned();
        let tested = run(&["test", "--password-file", &pass_text, &first]);
        assert!(tested.status.success(), "{}", text(&tested.stderr));
        let listed = run(&["list", "--password-file", &pass_text, &first]);
        assert!(listed.status.success(), "{}", text(&listed.stderr));

        let out = temp.path().join(format!("out-encrypted-{extension}"));
        fs::create_dir_all(&out).expect("create encrypted volume output");
        let out_text = out.to_string_lossy().into_owned();
        let extracted = run(&[
            "extract",
            "--password-file",
            &pass_text,
            "-C",
            &out_text,
            &first,
        ]);
        assert!(extracted.status.success(), "{}", text(&extracted.stderr));
        assert_eq!(fs::read(out.join("data").join("big.bin")).unwrap(), payload);

        let wrong_run = run(&["test", "--password-file", &wrong_text, &first]);
        assert_eq!(wrong_run.status.code(), Some(1));
        assert!(text(&wrong_run.stderr).contains("[bad-password]"));
    }
}

#[test]
/// Tar preserves hard-linked sources as standard typeflag-1 entries, while
/// ZIP/7z still reject hard-linked inputs before output creation.
fn hard_linked_inputs_are_tar_preserved_and_zip7z_rejected() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    fs::create_dir_all(&work).expect("create work directory");
    fs::write(work.join("a.txt"), b"hard-link payload").expect("write source");
    fs::hard_link(work.join("a.txt"), work.join("b.txt")).expect("create hard link");

    let output = run_in(
        &work,
        &["create", "-t", "7z", "-o", "../hard.7z", "a.txt", "b.txt"],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("[policy-denied]"));
    assert!(!temp.path().join("hard.7z").exists());

    let zip = run_in(
        &work,
        &["create", "-t", "zip", "-o", "../hard.zip", "a.txt", "b.txt"],
    );
    assert_eq!(zip.status.code(), Some(1));
    assert!(text(&zip.stderr).contains("[policy-denied]"));
    assert!(!temp.path().join("hard.zip").exists());

    let tar_created = run_in(
        &work,
        &["create", "-t", "tar", "-o", "../hard.tar", "a.txt", "b.txt"],
    );
    assert!(
        tar_created.status.success(),
        "{}",
        text(&tar_created.stderr)
    );
    let tar_path = temp.path().join("hard.tar");
    let tar_text = tar_path.to_string_lossy().into_owned();
    let listed = run(&["list", &tar_text]);
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    assert!(text(&listed.stdout).contains("a.txt"));
    assert!(text(&listed.stdout).contains("b.txt -> a.txt"));

    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create tar output");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run(&["extract", "-C", &out_text, &tar_text]);
    assert!(extracted.status.success(), "{}", text(&extracted.stderr));
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"hard-link payload");
    assert_eq!(fs::read(out.join("b.txt")).unwrap(), b"hard-link payload");
    fs::write(out.join("a.txt"), b"changed").expect("write through tar hard link");
    assert_eq!(fs::read(out.join("b.txt")).unwrap(), b"changed");
}

#[test]
#[cfg(unix)]
/// Tar accepts relative host symlinks and preserves typeflag 2; unsafe targets
/// are rejected and ZIP/7z continue to reject symbolic-link inputs.
fn tar_symlink_inputs_round_trip_and_unsafe_targets_fail() {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new();
    let work = temp.path().join("work");
    fs::create_dir_all(&work).expect("create work directory");
    fs::write(work.join("a.txt"), b"symlink payload").expect("write source");
    symlink("a.txt", work.join("link")).expect("create symlink");

    let zip = run_in(&work, &["create", "-t", "zip", "-o", "../link.zip", "link"]);
    assert_eq!(zip.status.code(), Some(1));
    assert!(text(&zip.stderr).contains("[policy-denied]"));
    assert!(!temp.path().join("link.zip").exists());

    let created = run_in(
        &work,
        &["create", "-t", "tar", "-o", "../link.tar", "a.txt", "link"],
    );
    assert!(created.status.success(), "{}", text(&created.stderr));
    let tar_path = temp.path().join("link.tar");
    let tar_text = tar_path.to_string_lossy().into_owned();
    let listed = run(&["list", &tar_text]);
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    assert!(text(&listed.stdout).contains("link -> a.txt"));

    let out = temp.path().join("out");
    fs::create_dir_all(&out).expect("create output directory");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run(&["extract", "-C", &out_text, &tar_text]);
    assert!(extracted.status.success(), "{}", text(&extracted.stderr));
    assert!(
        fs::symlink_metadata(out.join("link"))
            .expect("symlink metadata")
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_link(out.join("link")).expect("read link"),
        PathBuf::from("a.txt")
    );
    assert_eq!(
        fs::read(out.join("link")).expect("follow link"),
        b"symlink payload"
    );

    symlink("../outside", work.join("escape")).expect("create escaping symlink");
    let unsafe_created = run_in(
        &work,
        &["create", "-t", "tar", "-o", "../escape.tar", "escape"],
    );
    assert_eq!(unsafe_created.status.code(), Some(1));
    assert!(text(&unsafe_created.stderr).contains("[policy-denied]"));
    assert!(!temp.path().join("escape.tar").exists());
}

#[test]
/// An executable/self-extracting prefix is rejected before ZIP or 7z parsing.
fn self_extracting_prefix_is_rejected() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    fs::create_dir_all(&work).expect("create work directory");
    fs::write(work.join("input.txt"), b"sfx payload").expect("write source");
    let created = run_in(&work, &["create", "-o", "../plain.7z", "input.txt"]);
    assert!(created.status.success(), "{}", text(&created.stderr));

    let mut sfx = b"MZ".to_vec();
    sfx.extend_from_slice(&fs::read(temp.path().join("plain.7z")).unwrap());
    let sfx_path = temp.path().join("fake-sfx.exe");
    fs::write(&sfx_path, sfx).expect("write prefixed archive");
    let sfx_text = sfx_path.to_string_lossy().into_owned();
    let listed = run(&["list", &sfx_text]);
    assert_eq!(listed.status.code(), Some(1));
    assert!(text(&listed.stderr).contains("[unsupported-feature]"));
    let extracted = run(&["extract", "-C", &temp.path().to_string_lossy(), &sfx_text]);
    assert_eq!(extracted.status.code(), Some(1));
    assert!(text(&extracted.stderr).contains("[unsupported-feature]"));
}

#[cfg(unix)]
#[test]
/// On Unix a non-UTF-8 source filename survives tar create/test/extract.
fn unix_tar_preserves_non_utf8_file_names() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let temp = TempDir::new();
    let work = temp.path().join("work");
    let input = work.join("data");
    let out = temp.path().join("out");
    fs::create_dir_all(&input).expect("create input");
    fs::create_dir_all(&out).expect("create output");
    let raw_name = b"raw-\xff-name.txt".to_vec();
    let source_name = OsString::from_vec(raw_name.clone());
    fs::write(input.join(&source_name), b"raw bytes name").expect("write raw name file");
    let created = run_in(&work, &["create", "-o", "../raw.tar", "data"]);
    assert!(
        created.status.success(),
        "raw-name tar create failed: {}",
        text(&created.stderr)
    );
    let archive = temp.path().join("raw.tar");
    let archive_text = archive.to_string_lossy().into_owned();
    let tested = run(&["test", &archive_text]);
    assert!(tested.status.success(), "{}", text(&tested.stderr));
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run(&["extract", "-C", &out_text, &archive_text]);
    assert!(
        extracted.status.success(),
        "raw-name extraction failed: {}",
        text(&extracted.stderr)
    );
    assert_eq!(
        fs::read(out.join("data").join(OsString::from_vec(raw_name))).unwrap(),
        b"raw bytes name"
    );
}

#[test]
/// Extract selection, rename conflict, progress and JSON result work together.
fn extract_selection_conflict_progress_and_json() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let out = temp.path().join("out");
    fs::create_dir_all(work.join("dir")).expect("create input directory");
    fs::create_dir_all(out.join("dir")).expect("create output directory");
    fs::write(work.join("dir/a.txt"), b"new text").expect("write selected file");
    fs::write(work.join("dir/b.bin"), b"not selected").expect("write unselected file");
    fs::write(out.join("dir/a.txt"), b"old text").expect("write existing destination");

    let created = run_in(&work, &["create", "-t", "tar", "-o", "../a.tar", "dir"]);
    assert!(created.status.success(), "{}", text(&created.stderr));
    let created_json = run_in(
        &work,
        &[
            "create",
            "-t",
            "tar",
            "-o",
            "../json.tar",
            "--progress",
            "--json",
            "dir",
        ],
    );
    assert!(
        created_json.status.success(),
        "{}",
        text(&created_json.stderr)
    );
    let created_json_text = text(&created_json.stdout);
    assert!(created_json_text.contains("\"operation\":\"create\""));
    assert!(created_json_text.contains("\"format\":\"tar\""));
    let created_progress = text(&created_json.stderr);
    assert!(created_progress.contains("create: started"));
    assert!(created_progress.contains("create: finished"));
    let archive = temp.path().join("a.tar");
    let archive_text = archive.to_string_lossy().into_owned();
    let out_text = out.to_string_lossy().into_owned();

    let listed = run(&["list", "--json", &archive_text]);
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    let listed_text = text(&listed.stdout);
    assert!(listed_text.starts_with('['));
    assert!(listed_text.contains("\"name\":\"dir/a.txt\""));
    assert!(listed_text.contains("\"kind\":\"file\""));

    let info = run(&["info", "--json", &archive_text]);
    assert!(info.status.success(), "{}", text(&info.stderr));
    assert!(text(&info.stdout).contains("\"format\":\"tar\""));

    let tested = run(&["test", "--json", &archive_text]);
    assert!(tested.status.success(), "{}", text(&tested.stderr));
    assert!(text(&tested.stdout).contains("\"operation\":\"test\""));

    let extracted = run_in(
        &work,
        &[
            "extract",
            "-C",
            &out_text,
            "--include",
            "*.txt",
            "--conflict",
            "rename",
            "--progress",
            "--json",
            &archive_text,
        ],
    );
    assert!(extracted.status.success(), "{}", text(&extracted.stderr));
    let result = text(&extracted.stdout);
    assert!(result.contains("\"operation\":\"extract\""));
    assert!(result.contains("\"files\":1"));
    assert!(result.contains("\"bytes\":8"));
    let progress = text(&extracted.stderr);
    assert!(progress.contains("extract: started"));
    assert!(progress.contains("extract: finished"));
    assert_eq!(fs::read(out.join("dir/a.txt")).unwrap(), b"old text");
    assert_eq!(fs::read(out.join("dir/a (1).txt")).unwrap(), b"new text");
    assert!(!out.join("dir/b.bin").exists());
}

#[test]
/// Skip leaves a destination untouched; overwrite replaces only regular files;
/// conflicting conflict flags are rejected as usage errors.
fn extract_conflict_skip_overwrite_and_usage_error() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let out = temp.path().join("out");
    fs::create_dir_all(&work).expect("create input directory");
    fs::create_dir_all(&out).expect("create output directory");
    fs::write(work.join("a.txt"), b"new").expect("write source");
    fs::write(out.join("a.txt"), b"old").expect("write existing");
    let created = run_in(&work, &["create", "-t", "tar", "-o", "../a.tar", "a.txt"]);
    assert!(created.status.success(), "{}", text(&created.stderr));
    let archive = temp.path().join("a.tar");
    let archive_text = archive.to_string_lossy().into_owned();
    let out_text = out.to_string_lossy().into_owned();

    let conflict = run(&[
        "extract",
        "--overwrite",
        "--conflict",
        "skip",
        "-C",
        &out_text,
        &archive_text,
    ]);
    assert_eq!(conflict.status.code(), Some(2));
    assert!(text(&conflict.stderr).contains("[usage-error]"));
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"old");

    let skipped = run(&[
        "extract",
        "--conflict",
        "skip",
        "-C",
        &out_text,
        &archive_text,
    ]);
    assert!(skipped.status.success(), "{}", text(&skipped.stderr));
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"old");

    let overwritten = run(&[
        "extract",
        "--conflict",
        "overwrite",
        "-C",
        &out_text,
        &archive_text,
    ]);
    assert!(
        overwritten.status.success(),
        "{}",
        text(&overwritten.stderr)
    );
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"new");
}

#[test]
/// Selection and conflict controls are format-neutral, including ZIP and 7z.
fn extract_selection_and_rename_work_for_zip_and_sevenz() {
    for format in ["zip", "7z"] {
        let temp = TempDir::new();
        let work = temp.path().join("work");
        let out = temp.path().join("out");
        fs::create_dir_all(work.join("dir")).expect("create input directory");
        fs::create_dir_all(out.join("dir")).expect("create output directory");
        fs::write(work.join("dir/a.txt"), b"archive text").expect("write selected file");
        fs::write(work.join("dir/b.bin"), b"ignored").expect("write unselected file");
        fs::write(out.join("dir/a.txt"), b"existing").expect("write existing destination");
        let created = run_in(
            &work,
            &[
                "create",
                "-t",
                format,
                "-o",
                &format!("../a.{format}"),
                "dir",
            ],
        );
        assert!(
            created.status.success(),
            "{format} create: {}",
            text(&created.stderr)
        );
        let archive = temp.path().join(format!("a.{format}"));
        let out_text = out.to_string_lossy().into_owned();
        let extracted = run(&[
            "extract",
            "-C",
            &out_text,
            "--include",
            "*.txt",
            "--conflict",
            "rename",
            &archive.to_string_lossy(),
        ]);
        assert!(
            extracted.status.success(),
            "{format} extract: {}",
            text(&extracted.stderr)
        );
        assert_eq!(fs::read(out.join("dir/a.txt")).unwrap(), b"existing");
        assert_eq!(
            fs::read(out.join("dir/a (1).txt")).unwrap(),
            b"archive text"
        );
        assert!(!out.join("dir/b.bin").exists());
    }
}

#[test]
/// The ask conflict callback reads an answer from standard input.
fn extract_conflict_ask_reads_stdin() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    let out = temp.path().join("out");
    fs::create_dir_all(&work).expect("create input directory");
    fs::create_dir_all(&out).expect("create output directory");
    fs::write(work.join("a.txt"), b"new").expect("write source");
    fs::write(out.join("a.txt"), b"old").expect("write existing destination");
    let created = run_in(&work, &["create", "-t", "tar", "-o", "../a.tar", "a.txt"]);
    assert!(created.status.success(), "{}", text(&created.stderr));
    let archive = temp.path().join("a.tar");
    let out_text = out.to_string_lossy().into_owned();
    let extracted = run_in_with_input(
        &work,
        &[
            "extract",
            "--conflict",
            "ask",
            "-C",
            &out_text,
            &archive.to_string_lossy(),
        ],
        "r\n",
    );
    assert!(extracted.status.success(), "{}", text(&extracted.stderr));
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"old");
    assert_eq!(fs::read(out.join("a (1).txt")).unwrap(), b"new");
    assert!(text(&extracted.stderr).contains("destination exists"));
}

#[test]
/// list and test apply the same include/exclude selection; test reports progress.
fn list_and_test_apply_selection_and_test_progress() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    fs::create_dir_all(&work).expect("create work directory");
    fs::write(work.join("a.txt"), b"alpha").expect("write a");
    fs::write(work.join("b.bin"), b"binary").expect("write b");
    let created = run_in(
        &work,
        &["create", "-t", "tar", "-o", "../a.tar", "a.txt", "b.bin"],
    );
    assert!(created.status.success(), "{}", text(&created.stderr));
    let archive = temp.path().join("a.tar");
    let archive_text = archive.to_string_lossy().into_owned();

    let listed = run(&["list", "--json", "--include", "*.txt", &archive_text]);
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    let listed_text = text(&listed.stdout);
    assert!(listed_text.contains("\"name\":\"a.txt\""));
    assert!(!listed_text.contains("b.bin"));

    let tested = run(&[
        "test",
        "--json",
        "--progress",
        "--include",
        "*.txt",
        &archive_text,
    ]);
    assert!(tested.status.success(), "{}", text(&tested.stderr));
    let tested_text = text(&tested.stdout);
    assert!(tested_text.contains("\"files\":1"));
    let progress = text(&tested.stderr);
    assert!(progress.contains("test: started"));
    assert!(progress.contains("test: finished"));

    let info = run(&["info", "--include", "*.txt", &archive_text]);
    assert_eq!(info.status.code(), Some(2));
    assert!(text(&info.stderr).contains("[usage-error]"));

    let list_progress = run(&["list", "--progress", &archive_text]);
    assert_eq!(list_progress.status.code(), Some(2));
    assert!(text(&list_progress.stderr).contains("[usage-error]"));
}

#[test]
/// ZIP and 7z test selection counts only selected entries and emits progress.
fn test_selection_and_progress_work_for_zip_and_sevenz() {
    for format in ["zip", "7z"] {
        let temp = TempDir::new();
        let work = temp.path().join("work");
        fs::create_dir_all(&work).expect("create work directory");
        fs::write(work.join("a.txt"), b"alpha").expect("write a");
        fs::write(work.join("b.bin"), b"binary").expect("write b");
        let created = run_in(
            &work,
            &[
                "create",
                "-t",
                format,
                "-o",
                &format!("../a.{format}"),
                "a.txt",
                "b.bin",
            ],
        );
        assert!(
            created.status.success(),
            "{format} create: {}",
            text(&created.stderr)
        );
        let archive = temp.path().join(format!("a.{format}"));
        let tested = run(&[
            "test",
            "--json",
            "--progress",
            "--include",
            "*.txt",
            &archive.to_string_lossy(),
        ]);
        assert!(
            tested.status.success(),
            "{format} test: {}",
            text(&tested.stderr)
        );
        assert!(text(&tested.stdout).contains("\"files\":1"));
        let progress = text(&tested.stderr);
        assert!(progress.contains("test: started"));
        assert!(progress.contains("test: finished"));
    }
}

#[test]
/// JSON progress uses newline-delimited objects on stderr; failures with
/// --json use a JSON error envelope on stderr and preserve the exit code.
fn json_progress_and_error_envelope() {
    let temp = TempDir::new();
    let work = temp.path().join("work");
    fs::create_dir_all(&work).expect("create work directory");
    fs::write(work.join("a.txt"), b"alpha").expect("write a");
    let created = run_in(
        &work,
        &[
            "create",
            "-t",
            "zip",
            "-o",
            "../a.zip",
            "--json-progress",
            "--json",
            "a.txt",
        ],
    );
    assert!(created.status.success(), "{}", text(&created.stderr));
    assert!(text(&created.stdout).contains("\"operation\":\"create\""));
    let progress = text(&created.stderr);
    assert!(progress.contains("\"event\":\"started\""));
    assert!(progress.contains("\"event\":\"entry_finished\""));
    assert!(progress.contains("\"event\":\"finished\""));

    let missing = run(&["extract", "--json", "missing-archive.zip"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(text(&missing.stderr).contains("\"error\""));
    assert!(text(&missing.stderr).contains("\"code\":\"io-error\""));

    let conflicting = run(&[
        "extract",
        "--json",
        "--progress",
        "--json-progress",
        "a.zip",
    ]);
    assert_eq!(conflicting.status.code(), Some(2));
    assert!(text(&conflicting.stderr).contains("\"code\":\"usage-error\""));
}
