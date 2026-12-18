// SPDX-License-Identifier: GPL-3.0-or-later

//! Logical archive-path validation.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use rnarchive::RnError;

use crate::policy_error;

/// A validated relative path that is safe to place under a destination root.
///
/// Construction rejects absolute paths, prefixes, parent-directory components,
/// NUL bytes, empty paths, and platform-specific unsafe component names. CurDir
/// (`.`) components are removed and the remaining components are normalized.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SafePath {
    components: Vec<OsString>,
    normalized: PathBuf,
}

impl SafePath {
    /// Validates and normalizes an archive-provided relative path for this host.
    pub fn parse(path: impl AsRef<Path>) -> Result<Self, RnError> {
        let mut components = Vec::new();
        for component in path.as_ref().components() {
            match component {
                Component::Normal(part) => {
                    validate_platform_component(part)?;
                    components.push(part.to_os_string());
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(policy_error(
                        "parent-directory components are not allowed in entry paths",
                    ));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(policy_error(
                        "absolute or prefixed paths are not allowed in entry paths",
                    ));
                }
            }
        }
        if components.is_empty() {
            return Err(policy_error(
                "an entry path must contain at least one normal component",
            ));
        }
        let normalized = components.iter().collect::<PathBuf>();
        Ok(Self {
            components,
            normalized,
        })
    }

    /// Returns the normalized relative path.
    pub fn as_path(&self) -> &Path {
        &self.normalized
    }

    /// Iterates over validated normal components.
    pub fn components(&self) -> impl Iterator<Item = &OsStr> {
        self.components.iter().map(OsString::as_os_str)
    }

    /// Returns the number of normal components.
    pub fn component_count(&self) -> u64 {
        self.components.len() as u64
    }

    /// Returns the raw validated component storage for this crate.
    pub(crate) fn raw_components(&self) -> &[OsString] {
        &self.components
    }
}

impl fmt::Display for SafePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.normalized.display())
    }
}

impl AsRef<Path> for SafePath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

#[cfg(unix)]
fn validate_platform_component(component: &OsStr) -> Result<(), RnError> {
    use std::os::unix::ffi::OsStrExt;
    if component.as_bytes().contains(&0) {
        Err(policy_error("NUL bytes are not allowed in entry paths"))
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn validate_platform_component(component: &OsStr) -> Result<(), RnError> {
    validate_windows_component(component)
}

#[cfg(any(windows, test))]
fn validate_windows_component(component: &OsStr) -> Result<(), RnError> {
    let Some(text) = component.to_str() else {
        return Err(policy_error(
            "Windows path components must be valid Unicode",
        ));
    };
    if text.is_empty() || text == "." || text == ".." {
        return Err(policy_error("empty or dot path components are not allowed"));
    }
    if text.ends_with(' ') || text.ends_with('.') {
        return Err(policy_error(
            "Windows path components must not end with a space or dot",
        ));
    }
    if text.chars().any(|character| {
        character <= '\u{1f}'
            || matches!(
                character,
                '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'
            )
    }) {
        return Err(policy_error(
            "Windows path components contain reserved or separator characters",
        ));
    }
    let base = text.split('.').next().unwrap_or(text);
    if is_reserved_windows_name(base) {
        return Err(policy_error(
            "Windows reserved device names are not allowed",
        ));
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn is_reserved_windows_name(base: &str) -> bool {
    let upper = base.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    if matches!(
        upper.as_str(),
        "COM¹" | "COM²" | "COM³" | "LPT¹" | "LPT²" | "LPT³"
    ) {
        return true;
    }
    if upper.len() == 4 {
        let bytes = upper.as_bytes();
        return (bytes.starts_with(b"COM") || bytes.starts_with(b"LPT"))
            && matches!(bytes[3], b'1'..=b'9');
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{SafePath, validate_windows_component};
    use std::ffi::OsStr;

    #[test]
    fn normal_paths_are_normalized() {
        let path = SafePath::parse("./a/./b//c").expect("safe path");
        assert_eq!(path.as_path(), std::path::Path::new("a/b/c"));
        assert_eq!(path.components().count(), 3);
        assert_eq!(path.component_count(), 3);
    }

    #[test]
    fn absolute_parent_and_root_paths_are_rejected() {
        for invalid in [
            "",
            ".",
            "..",
            "../outside",
            "a/../../outside",
            "/etc/passwd",
            "a/..",
            "a\\..\\b",
        ] {
            let result = SafePath::parse(invalid);
            if cfg!(windows) || invalid != "a\\..\\b" {
                assert!(result.is_err(), "expected rejection for {invalid}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn nul_bytes_are_rejected_on_unix() {
        use std::os::unix::ffi::OsStringExt;
        let invalid = std::ffi::OsString::from_vec(b"a/b\0c".to_vec());
        let error = SafePath::parse(invalid).expect_err("NUL must be rejected");
        assert_eq!(error.code(), rnarchive::ErrorCode::PolicyDenied);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_names_are_preserved_on_unix() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let raw = std::ffi::OsString::from_vec(b"docs/\xff.bin".to_vec());
        let path = SafePath::parse(&raw).expect("non-UTF-8 Unix name is valid");
        assert_eq!(path.as_path().as_os_str().as_bytes(), b"docs/\xff.bin");
    }

    #[test]
    fn windows_device_names_and_stream_separators_are_rejected() {
        for invalid in [
            "CON",
            "con.txt",
            "NUL",
            "COM1",
            "COM9.log",
            "LPT3",
            "prn.tar",
            "CONIN$",
            "COM¹",
            "LPT²",
            "name:stream",
            "trailing.",
            "trailing ",
            "a?b",
            "a*b",
            "a<b",
            "a>b",
            "a|b",
            "a\"b",
            "control\u{1f}",
        ] {
            assert!(
                validate_windows_component(OsStr::new(invalid)).is_err(),
                "expected Windows rejection for {invalid:?}"
            );
        }
    }

    #[test]
    fn ordinary_windows_names_are_accepted() {
        for valid in ["normal.txt", "COM10", "null.txt.txt", "报告.txt", "a b"] {
            assert!(
                validate_windows_component(OsStr::new(valid)).is_ok(),
                "expected Windows acceptance for {valid:?}"
            );
        }
    }
}
