// SPDX-License-Identifier: GPL-3.0-or-later

//! Password acquisition and file parsing for the 7z CLI paths.
//!
//! Secrets never enter argv or durable configuration here. Interactive input
//! uses `rpassword` so terminal echo is disabled; scripts should use
//! `--password-file`. Error text never echoes a password value.

use std::fs;
use std::path::Path;

use rnarchive::archive::sevenz::Password;
use rnarchive::{ErrorCode, RnError};

/// Reads a UTF-8 password file and removes at most one trailing newline.
///
/// A final `\n` or `\r\n` is treated as the line terminator produced by
/// ordinary editors/`echo`; all other bytes, including internal newlines, are
/// preserved. The resulting password must be non-empty. Invalid UTF-8 is a
/// usage error because the backend's public `Password` type models a Unicode
/// UTF-16 password, not arbitrary bytes.
pub fn parse_password_file(path: &Path) -> Result<Password, RnError> {
    let mut bytes = fs::read(path).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to read password file '{}': {error}", path.display()),
        )
    })?;
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(bytes.len() - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(bytes.len() - 1);
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        RnError::usage("password file must contain valid UTF-8; arbitrary bytes are not supported")
    })?;
    if text.is_empty() {
        return Err(RnError::new(
            ErrorCode::PasswordRequired,
            "password file is empty",
        ));
    }
    Ok(Password::from(text.as_str()))
}

/// Prompts for a new password twice and rejects empty or mismatched input.
///
/// Prompt I/O failures (for example a non-interactive session) become
/// `password-required` and point callers at `--password-file`. Mismatch is a
/// usage error because both inputs came from valid but conflicting argv-less
/// user interaction; no archive output is opened before this function returns.
pub fn prompt_new_password() -> Result<Password, RnError> {
    let first = prompt_hidden("7z password: ")?;
    let second = prompt_hidden("Confirm 7z password: ")?;
    if first.is_empty() {
        return Err(RnError::new(
            ErrorCode::PasswordRequired,
            "password must not be empty",
        ));
    }
    if first != second {
        return Err(RnError::usage(
            "password confirmation does not match; no archive was created",
        ));
    }
    Ok(Password::from(first.as_str()))
}

/// Prompts once for an existing archive password.
///
/// Empty input fails with `password-required`; the caller maps a successful
/// prompt to `bad-password` if decryption still fails. There is deliberately
/// no automatic retry loop (confirmed project decision), avoiding repeated
/// attempts and keeping failed runs deterministic.
pub fn prompt_existing_password() -> Result<Password, RnError> {
    let password = prompt_hidden("7z password: ")?;
    if password.is_empty() {
        return Err(RnError::new(
            ErrorCode::PasswordRequired,
            "password must not be empty",
        ));
    }
    Ok(Password::from(password.as_str()))
}

/// Reads hidden terminal input and normalizes prompt I/O errors.
fn prompt_hidden(prompt: &str) -> Result<String, RnError> {
    rpassword::prompt_password(prompt).map_err(|error| {
        RnError::new(
            ErrorCode::PasswordRequired,
            format!(
                "password is required but hidden input is unavailable: {error}; use --password-file"
            ),
        )
    })
}

/// Resolves the optional password for 7z creation.
///
/// `--addpassword` and `--password-file` are mutually exclusive; both
/// sources are resolved before the archive output/temporary file is opened.
pub fn resolve_create_password(
    addpassword: bool,
    password_file: Option<&Path>,
) -> Result<Option<Password>, RnError> {
    if addpassword && password_file.is_some() {
        return Err(RnError::usage(
            "--addpassword and --password-file are mutually exclusive",
        ));
    }
    if addpassword {
        return Ok(Some(prompt_new_password()?));
    }
    password_file.map(parse_password_file).transpose()
}

/// Loads an explicitly supplied read password, if any.
pub fn resolve_read_password(password_file: Option<&Path>) -> Result<Option<Password>, RnError> {
    password_file.map(parse_password_file).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The password-file contract preserves internal newlines and removes only
    /// one line terminator. This is the property scripts rely on when using
    /// `echo`/editor-created files.
    #[test]
    fn password_file_removes_one_trailing_line_ending() {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-password-test-{}.txt",
            std::process::id()
        ));
        fs::write(&path, b"line1\nline2\r\n").expect("write password fixture");
        let password = parse_password_file(&path).expect("parse password");
        assert_eq!(
            password.as_slice(),
            "line1\nline2"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        );
        let _ = fs::remove_file(&path);
    }

    /// An empty password file is rejected before any archive operation.
    #[test]
    fn empty_password_file_is_rejected() {
        let path = std::env::temp_dir().join(format!(
            "rnarchive-empty-password-test-{}.txt",
            std::process::id()
        ));
        fs::write(&path, b"\r\n").expect("write empty password fixture");
        let error = parse_password_file(&path).expect_err("empty password must fail");
        assert_eq!(error.code(), ErrorCode::PasswordRequired);
        let _ = fs::remove_file(&path);
    }
}
