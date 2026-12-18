// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use rnarchive::Limits;
use rnarchive::archive::zip::ZipArchive;

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-cli-test-{}-{}",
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

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rnarchive"))
        .args(args)
        .output()
        .expect("run rnarchive")
}

fn run_in(directory: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rnarchive"))
        .current_dir(directory)
        .args(args)
        .output()
        .expect("run rnarchive")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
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
    assert!(help.stderr.is_empty());
}

#[test]
fn missing_and_unknown_commands_are_usage_errors() {
    for args in [vec![], vec!["not-a-command"]] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(text(&output.stderr).contains("[usage-error]"));
    }
}

#[test]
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
fn unsupported_formats_and_non_zip_files_fail_cleanly() {
    let temp = TempDir::new();
    let output = run_in(
        temp.path(),
        &["create", "-t", "7z", "-o", "out.7z", "input.txt"],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("[unsupported-feature]"));
    assert!(!temp.path().join("out.7z").exists());

    let plain = temp.path().join("plain.txt");
    fs::write(&plain, b"this is not an archive").expect("write plain file");
    let plain_text = plain.to_string_lossy().into_owned();
    let listed = run(&["list", &plain_text]);
    assert_eq!(listed.status.code(), Some(1));
    assert!(text(&listed.stderr).contains("[invalid-format]"));
}

#[test]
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
