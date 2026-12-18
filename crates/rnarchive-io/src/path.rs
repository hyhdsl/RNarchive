// SPDX-License-Identifier: GPL-3.0-or-later

//! Logical archive-path validation.
//!
//! Archive names are untrusted text/bytes from a container. [`SafePath`]
//! converts them into a normalized relative path using only `Normal`
//! components, rejecting anything that could escape a destination root or be
//! reinterpreted by the host filesystem. Validation happens at parse time and
//! the normalized components are reused by destination operations, so later
//! traversal cannot silently reinterpret the original spelling.
//!
//! Policy is intentionally host-specific:
//!
//! - Unix accepts arbitrary non-NUL bytes (including non-UTF-8 names), because
//!   the filesystem can represent them losslessly.
//! - Windows requires valid Unicode and rejects reserved characters, trailing
//!   dots/spaces, device names and stream/separator syntax that Win32 can
//!   reinterpret or alias.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use crate::IoError;
use crate::policy_error;

/// A validated relative path that is safe to place under a destination root.
///
/// Construction rejects absolute paths, prefixes, parent-directory components,
/// NUL bytes, empty paths, and platform-specific unsafe component names. CurDir
/// (`.`) components are removed and the remaining components are normalized.
/// Empty component runs (for example `a//b`) are collapsed by the standard
/// `Path::components` iterator. The original archive spelling is not retained;
/// adapters keep their own raw display name where listings need it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SafePath {
    /// Validated normal components in traversal order.
    components: Vec<OsString>,
    /// Cached relative path assembled from `components` for the public API.
    normalized: PathBuf,
}

impl SafePath {
    /// Validates and normalizes an archive-provided relative path for this host.
    ///
    /// Components are checked as parsed, before normalization, so an invalid
    /// spelling cannot be hidden by `.` removal. At least one normal component
    /// is required; `.`/empty paths and paths made only of `.` segments are
    /// rejected. The operation is allocation-light and cannot touch the
    /// filesystem.
    ///
    /// # Errors
    ///
    /// Returns `IoErrorKind::PolicyDenied` for any invalid component or path
    /// shape. The message identifies the broad reason but is not a stable API.
    pub fn parse(path: impl AsRef<Path>) -> Result<Self, IoError> {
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

    /// Returns the normalized relative path assembled from validated components.
    pub fn as_path(&self) -> &Path {
        &self.normalized
    }

    /// Iterates over validated normal components in traversal order.
    ///
    /// The yielded `OsStr` references are host-native. On Unix they may contain
    /// arbitrary non-NUL bytes; on Windows they are valid Unicode.
    pub fn components(&self) -> impl Iterator<Item = &OsStr> {
        self.components.iter().map(OsString::as_os_str)
    }

    /// Returns the number of normal components in the normalized path.
    ///
    /// This is used by the archive adapters against
    /// `Limits::max_path_components`; it is a `u64` to match the limit model
    /// even on 32-bit targets.
    pub fn component_count(&self) -> u64 {
        self.components.len() as u64
    }

    /// Returns the raw validated component storage for this crate.
    ///
    /// `TargetDir` uses this to split a file path into its parent components
    /// and final name without converting back through a process-global path
    /// lookup. The slice is already normalized and NUL-free.
    pub(crate) fn raw_components(&self) -> &[OsString] {
        &self.components
    }
}

impl fmt::Display for SafePath {
    /// Formats the normalized path for diagnostics.
    ///
    /// This is lossy for non-UTF-8 Unix names (via `Path::display`); listings
    /// needing exact byte visibility must use the adapter's escaped display
    /// helper instead.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.normalized.display())
    }
}

impl AsRef<Path> for SafePath {
    /// Exposes the normalized relative path for APIs that accept `AsRef<Path>`.
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

#[cfg(unix)]
/// Validates one Unix path component.
///
/// Unix permits any byte except NUL in a filename and treats `/` as a
/// separator (already split by `Path::components`). Preserving raw bytes is
/// required for lossless tar/zip-name round trips on this platform.
fn validate_platform_component(component: &OsStr) -> Result<(), IoError> {
    use std::os::unix::ffi::OsStrExt;
    if component.as_bytes().contains(&0) {
        Err(policy_error("NUL bytes are not allowed in entry paths"))
    } else {
        Ok(())
    }
}

#[cfg(windows)]
/// Validates one Windows path component using Win32 alias rules.
fn validate_platform_component(component: &OsStr) -> Result<(), IoError> {
    validate_windows_component(component)
}

#[cfg(any(windows, test))]
/// Applies the Windows filename policy to one already-split component.
///
/// The checks mirror Win32 reinterpretation hazards: non-Unicode names cannot
/// be passed through consistently; trailing spaces/dots are stripped by Win32;
/// ASCII control characters, separators and the `<>:"/\|?*` set are illegal or
/// alternate-stream syntax; reserved DOS device names (including superscript
/// digit variants and names with extensions such as `CON.txt`) alias devices.
fn validate_windows_component(component: &OsStr) -> Result<(), IoError> {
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
/// Returns whether `base` (the part before the first dot) is a reserved DOS
/// device name.
///
/// Matching is ASCII case-insensitive. `COM1`..`COM9`, `LPT1`..`LPT9`, their
/// superscript-one/two/three forms and the console aliases are rejected; names
/// such as `COM10` or `null.txt.txt` are ordinary names.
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
    /// Repeated `.`/separators collapse into the documented normalized path.
    fn normal_paths_are_normalized() {
        let path = SafePath::parse("./a/./b//c").expect("safe path");
        assert_eq!(path.as_path(), std::path::Path::new("a/b/c"));
        assert_eq!(path.components().count(), 3);
        assert_eq!(path.component_count(), 3);
    }

    #[test]
    /// Empty, dot-only, parent and rooted/prefixed inputs are rejected.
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
    /// A NUL byte inside a Unix component is rejected as policy-denied.
    fn nul_bytes_are_rejected_on_unix() {
        use std::os::unix::ffi::OsStringExt;
        let invalid = std::ffi::OsString::from_vec(b"a/b\0c".to_vec());
        let error = SafePath::parse(invalid).expect_err("NUL must be rejected");
        assert_eq!(error.kind(), crate::IoErrorKind::PolicyDenied);
    }

    #[cfg(unix)]
    #[test]
    /// Non-UTF-8 Unix components are preserved byte-for-byte through the type.
    fn non_utf8_names_are_preserved_on_unix() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let raw = std::ffi::OsString::from_vec(b"docs/\xff.bin".to_vec());
        let path = SafePath::parse(&raw).expect("non-UTF-8 Unix name is valid");
        assert_eq!(path.as_path().as_os_str().as_bytes(), b"docs/\xff.bin");
    }

    #[test]
    /// Windows device aliases, stream colons, trailing dots/spaces, wildcards
    /// and control characters are rejected by the platform policy helper.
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
    /// Ordinary names, COM10 (beyond reserved range) and multi-dot names pass.
    fn ordinary_windows_names_are_accepted() {
        for valid in ["normal.txt", "COM10", "null.txt.txt", "报告.txt", "a b"] {
            assert!(
                validate_windows_component(OsStr::new(valid)).is_ok(),
                "expected Windows acceptance for {valid:?}"
            );
        }
    }
}
