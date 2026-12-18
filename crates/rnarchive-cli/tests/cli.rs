// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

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
}

#[test]
fn valid_commands_report_unavailable_feature_without_writing_files() {
    let temp = TempDir::new();
    let output_path = temp.path().join("not-created.zip");
    let output_path_text = output_path.to_string_lossy().into_owned();
    let output = run(&["create", "-o", &output_path_text, "source.txt"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(text(&output.stderr).contains("[unsupported-feature]"));
    assert!(!output_path.exists());

    let archive = temp.path().join("missing.zip");
    let archive_text = archive.to_string_lossy().into_owned();
    let destination = temp.path().join("out");
    let destination_text = destination.to_string_lossy().into_owned();
    for args in [
        vec![
            "extract".to_owned(),
            "-C".to_owned(),
            destination_text,
            archive_text.clone(),
        ],
        vec!["list".to_owned(), archive_text.clone()],
        vec!["info".to_owned(), archive_text.clone()],
        vec!["test".to_owned(), archive_text],
    ] {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = run(&refs);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(text(&output.stderr).contains("[unsupported-feature]"));
    }
    assert!(!destination.exists());
}
