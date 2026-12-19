// SPDX-License-Identifier: GPL-3.0-or-later

//! Format-independent extraction controls.
//!
//! The first interaction layer deliberately stays small: entry selection,
//! destination conflict policy, a conflict callback and progress events. The
//! same types are intended to be used by the CLI today and by a future TUI/GUI
//! without parsing human-readable CLI output. Format adapters still own their
//! container parsing, validation and codecs; these controls only decide which
//! entries are processed and how an existing destination is handled.
//!
//! # Safety boundary
//!
//! Selection never bypasses path validation, size limits or CRC checks for
//! entries that are actually extracted. Conflict resolution never writes
//! directly to the host: it only chooses a validated [`SafePath`] and a
//! replace flag, and every resulting file still goes through
//! `rnarchive-io`'s confined [`TargetDir`] and [`rnarchive_io::PendingFile`].
//! Rename candidates are revalidated by [`SafePath`]; symlinks and special
//! destinations are never followed or replaced.

use std::path::Path;

use rnarchive_io::{DestinationStatus, SafePath, TargetDir};

use crate::entry::EntryKind;
use crate::error::{ErrorCode, RnError};
use crate::progress::{Operation, ProgressEvent, ProgressSink};

/// One glob pattern used by [`Selection`].
///
/// `*` matches any sequence (including `/`), `?` matches one character and
/// every other character is literal. Patterns are matched against the full
/// normalized archive path with `/` separators; this intentionally makes
/// `*.txt` useful for nested files without requiring shell-specific rules.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pattern {
    /// Pattern characters in a platform-independent form.
    characters: Vec<char>,
}

impl Pattern {
    /// Parses one non-empty pattern and normalizes Windows separators.
    fn parse(pattern: &str) -> Result<Self, RnError> {
        let normalized = pattern.replace('\\', "/");
        if normalized.is_empty() {
            return Err(RnError::usage("selection pattern must not be empty"));
        }
        Ok(Self {
            characters: normalized.chars().collect(),
        })
    }

    /// Matches a normalized path using a greedy wildcard scan.
    ///
    /// This is the classic two-pointer wildcard algorithm: `*` remembers the
    /// most recent fallback position while `?` consumes one character. It is
    /// deterministic and avoids recursive backtracking on hostile patterns.
    fn matches(&self, text: &str) -> bool {
        let text: Vec<char> = text.chars().collect();
        let mut pattern_index = 0_usize;
        let mut text_index = 0_usize;
        let mut star_index: Option<usize> = None;
        let mut star_text_index = 0_usize;
        while text_index < text.len() {
            if pattern_index < self.characters.len()
                && (self.characters[pattern_index] == '?'
                    || self.characters[pattern_index] == text[text_index])
            {
                pattern_index += 1;
                text_index += 1;
            } else if pattern_index < self.characters.len() && self.characters[pattern_index] == '*'
            {
                star_index = Some(pattern_index);
                star_text_index = text_index;
                pattern_index += 1;
            } else if let Some(star) = star_index {
                pattern_index = star + 1;
                star_text_index += 1;
                text_index = star_text_index;
            } else {
                return false;
            }
        }
        while pattern_index < self.characters.len() && self.characters[pattern_index] == '*' {
            pattern_index += 1;
        }
        pattern_index == self.characters.len()
    }
}

/// A selection of archive entries by include/exclude glob patterns.
///
/// An empty include list means "include everything"; any matching exclude wins
/// over includes. Matching is case-sensitive and applies to the normalized
/// archive path, not to a host display string. A directory is treated as an
/// independent entry; selecting a file below it still creates needed parent
/// directories during extraction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    include: Vec<Pattern>,
    exclude: Vec<Pattern>,
}

impl Selection {
    /// Selects every entry.
    pub fn all() -> Self {
        Self::default()
    }

    /// Compiles include/exclude patterns from CLI or API callers.
    ///
    /// Empty pattern strings are rejected as usage errors instead of being
    /// silently ignored, because an ignored exclude pattern can look like a
    /// security boundary. The caller may pass no patterns to mean "all".
    pub fn from_patterns(include: &[String], exclude: &[String]) -> Result<Self, RnError> {
        Ok(Self {
            include: include
                .iter()
                .map(|pattern| Pattern::parse(pattern))
                .collect::<Result<Vec<_>, _>>()?,
            exclude: exclude
                .iter()
                .map(|pattern| Pattern::parse(pattern))
                .collect::<Result<Vec<_>, _>>()?,
        })
    }

    /// Returns whether no include or exclude pattern is active.
    pub fn is_unrestricted(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    /// Returns whether an archive path passes this selection.
    pub fn matches(&self, path: &Path) -> bool {
        let text = normalize_match_path(path);
        if self.exclude.iter().any(|pattern| pattern.matches(&text)) {
            return false;
        }
        self.include.is_empty() || self.include.iter().any(|pattern| pattern.matches(&text))
    }
}

/// Normalizes an archive path for wildcard matching.
///
/// `SafePath` and archive paths use platform separators; patterns are written
/// with `/`. Invalid Unicode is rendered lossily only for matching; it never
/// changes the path used for extraction.
fn normalize_match_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Policy for an existing destination during extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    /// Refuse the extraction with the existing destination error (default).
    #[default]
    Fail,
    /// Replace an existing regular file; directories/links are still rejected.
    Overwrite,
    /// Leave the existing destination untouched and continue.
    Skip,
    /// Choose a new sibling name such as `file (1).txt`.
    Rename,
    /// Ask the supplied [`ConflictResolver`] for a decision.
    Ask,
}

/// Decision returned by a [`ConflictResolver`] for one existing destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictDecision {
    /// Abort the operation with `already-exists`.
    Fail,
    /// Replace an existing regular file.
    Overwrite,
    /// Leave the existing destination untouched.
    Skip,
    /// Create a sibling with a generated unique name.
    Rename,
}

/// Context passed to a conflict callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictContext<'a> {
    /// Normalized destination path that already exists.
    pub path: &'a Path,
    /// Archive entry kind (currently file or directory).
    pub kind: EntryKind,
    /// Existing destination classification, without following its leaf.
    pub existing: DestinationStatus,
}

/// Synchronous callback for [`ConflictPolicy::Ask`].
///
/// The callback runs on the operation thread and must not call back into the
/// archive operation that invoked it. It returns a policy decision; it cannot
/// supply a path, so generated names and confinement remain owned by the core.
pub trait ConflictResolver {
    /// Resolves one existing destination conflict.
    fn resolve(&mut self, context: &ConflictContext<'_>) -> ConflictDecision;
}

/// Why a password is being requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordPurpose {
    /// A read/extract/test operation needs an archive password.
    Read,
    /// A create operation needs a new password.
    Create,
}

/// Context passed to a password callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordContext<'a> {
    /// Archive or output path associated with the operation.
    pub path: &'a Path,
    /// Whether the password is for reading or creation.
    pub purpose: PasswordPurpose,
}

/// Synchronous callback used by a frontend to obtain a password when needed.
///
/// The callback runs on the operation thread and must not call back into the
/// archive operation that invoked it. It returns a UTF-8 password or a typed
/// error; an empty return value is treated like a missing password by callers.
pub trait PasswordProvider {
    /// Supplies one password for the requested operation/path.
    fn provide(&mut self, context: &PasswordContext<'_>) -> Result<String, RnError>;
}

/// Options for an extraction operation.
///
/// The struct is intentionally format-neutral. Callers keep one mutable
/// instance for the operation so progress and conflict callbacks retain state
/// across entries. Old `overwrite: bool` APIs map to this type internally.
pub struct ExtractOptions<'a> {
    /// Entry selection applied before extraction.
    pub selection: Selection,
    /// Policy for existing destinations.
    pub conflict: ConflictPolicy,
    /// Required only when `conflict` is [`ConflictPolicy::Ask`].
    pub conflict_resolver: Option<&'a mut dyn ConflictResolver>,
    /// Optional progress sink receiving per-entry events.
    pub progress: Option<&'a mut dyn ProgressSink>,
    /// Optional callback used when a read operation first needs a password.
    pub password_provider: Option<&'a mut dyn PasswordProvider>,
    /// Optional tar.xz decompression worker count (1..=256).
    pub threads: u32,
}

impl<'a> ExtractOptions<'a> {
    /// Creates default options: all entries, fail on conflicts, no callbacks.
    pub fn new() -> Self {
        Self {
            selection: Selection::all(),
            conflict: ConflictPolicy::Fail,
            conflict_resolver: None,
            progress: None,
            password_provider: None,
            threads: 1,
        }
    }

    /// Creates options compatible with the old `overwrite: bool` API.
    pub fn from_overwrite(overwrite: bool) -> Self {
        let mut options = Self::new();
        options.conflict = if overwrite {
            ConflictPolicy::Overwrite
        } else {
            ConflictPolicy::Fail
        };
        options
    }

    /// Returns whether an entry path is selected.
    pub fn selects(&self, path: &Path) -> bool {
        self.selection.matches(path)
    }

    /// Reports a started event to the configured sink.
    pub fn emit_started(&mut self, total_entries: Option<u64>, total_bytes: Option<u64>) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::Started {
                operation: Operation::Extract,
                total_entries,
                total_bytes,
            });
        }
    }

    /// Reports that one selected entry started processing.
    pub fn emit_entry_started(&mut self, index: u64, path: &Path, kind: EntryKind) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::EntryStarted {
                index,
                path: path.to_path_buf(),
                kind,
            });
        }
    }

    /// Reports that one selected entry finished processing.
    pub fn emit_entry_finished(&mut self, index: u64, path: &Path, kind: EntryKind, bytes: u64) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::EntryFinished {
                index,
                path: path.to_path_buf(),
                kind,
                bytes,
            });
        }
    }

    /// Reports successful completion.
    pub fn emit_finished(&mut self, entries: u64) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::Finished { entries });
        }
    }

    /// Resolves one file destination against the configured conflict policy.
    ///
    /// Returns `Ok(None)` for a skipped destination, or the actual safe path and
    /// whether `PendingFile` may replace an existing regular file. The target's
    /// `create_file`/`hard_link` remains the final race-safe authority.
    pub fn resolve_file_destination(
        &mut self,
        target: &TargetDir,
        path: &SafePath,
        kind: EntryKind,
    ) -> Result<Option<ResolvedDestination>, RnError> {
        let existing = target.destination_status(path)?;
        if existing == DestinationStatus::Missing {
            return Ok(Some(ResolvedDestination {
                path: path.clone(),
                overwrite: false,
            }));
        }
        match self.conflict {
            ConflictPolicy::Fail => Ok(Some(ResolvedDestination {
                path: path.clone(),
                overwrite: false,
            })),
            ConflictPolicy::Overwrite => Ok(Some(ResolvedDestination {
                path: path.clone(),
                overwrite: true,
            })),
            ConflictPolicy::Skip => Ok(None),
            ConflictPolicy::Rename => self.renamed_destination(target, path),
            ConflictPolicy::Ask => {
                let Some(resolver) = self.conflict_resolver.as_deref_mut() else {
                    return Err(RnError::new(
                        ErrorCode::PolicyDenied,
                        "conflict policy is ask but no conflict resolver was supplied",
                    ));
                };
                let decision = resolver.resolve(&ConflictContext {
                    path: path.as_path(),
                    kind,
                    existing,
                });
                match decision {
                    ConflictDecision::Fail => Err(RnError::new(
                        ErrorCode::AlreadyExists,
                        format!("destination already exists: '{}'", path.as_path().display()),
                    )),
                    ConflictDecision::Overwrite => Ok(Some(ResolvedDestination {
                        path: path.clone(),
                        overwrite: true,
                    })),
                    ConflictDecision::Skip => Ok(None),
                    ConflictDecision::Rename => self.renamed_destination(target, path),
                }
            }
        }
    }

    /// Generates a unique sibling destination for a rename conflict.
    fn renamed_destination(
        &self,
        target: &TargetDir,
        path: &SafePath,
    ) -> Result<Option<ResolvedDestination>, RnError> {
        for attempt in 1_u64..=10_000 {
            let candidate = rename_candidate(path, attempt).ok_or_else(|| {
                RnError::new(
                    ErrorCode::PolicyDenied,
                    "rename conflict policy requires a non-UTF-8-safe path name that cannot be generated",
                )
            })?;
            if target.destination_status(&candidate)? == DestinationStatus::Missing {
                return Ok(Some(ResolvedDestination {
                    path: candidate,
                    overwrite: false,
                }));
            }
        }
        Err(RnError::new(
            ErrorCode::LimitExceeded,
            "could not find a free rename destination after 10000 attempts",
        ))
    }
}

/// Options for a read-only integrity test.
///
/// Test is structurally like extraction but writes nothing: selection filters
/// which entries are counted/validated, and progress uses [`Operation::Test`].
/// Callers keep one mutable instance so progress state spans the operation.
pub struct TestOptions<'a> {
    /// Entry selection applied before validation/counting.
    pub selection: Selection,
    /// Optional progress sink receiving per-entry events.
    pub progress: Option<&'a mut dyn ProgressSink>,
    /// Optional callback used when a read operation first needs a password.
    pub password_provider: Option<&'a mut dyn PasswordProvider>,
    /// Optional tar.xz decompression worker count (1..=256).
    pub threads: u32,
}

impl<'a> TestOptions<'a> {
    /// Creates default options: all entries, no progress and no provider.
    pub fn new() -> Self {
        Self {
            selection: Selection::all(),
            progress: None,
            password_provider: None,
            threads: 1,
        }
    }

    /// Returns whether an entry path is selected.
    pub fn selects(&self, path: &Path) -> bool {
        self.selection.matches(path)
    }

    /// Reports a started event to the configured sink.
    pub fn emit_started(&mut self, total_entries: Option<u64>, total_bytes: Option<u64>) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::Started {
                operation: Operation::Test,
                total_entries,
                total_bytes,
            });
        }
    }

    /// Reports that one selected entry started processing.
    pub fn emit_entry_started(&mut self, index: u64, path: &Path, kind: EntryKind) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::EntryStarted {
                index,
                path: path.to_path_buf(),
                kind,
            });
        }
    }

    /// Reports that one selected entry finished processing.
    pub fn emit_entry_finished(&mut self, index: u64, path: &Path, kind: EntryKind, bytes: u64) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::EntryFinished {
                index,
                path: path.to_path_buf(),
                kind,
                bytes,
            });
        }
    }

    /// Reports successful completion.
    pub fn emit_finished(&mut self, entries: u64) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::Finished { entries });
        }
    }
}

impl Default for TestOptions<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Options for archive creation progress.
///
/// Creation has no selection/conflict state; the only shared control is the
/// progress sink. Format-specific options remain in `ZipCreateOptions`,
/// `SevenZCreateOptions` and `TarCreateOptions`.
pub struct CreateControl<'a> {
    /// Optional progress sink receiving per-entry events.
    pub progress: Option<&'a mut dyn ProgressSink>,
    /// Optional callback used when encryption is requested without an explicit
    /// password.
    pub password_provider: Option<&'a mut dyn PasswordProvider>,
    /// Whether the caller requested encrypted output. When true and no
    /// explicit password is supplied, `password_provider` is consulted once.
    pub encrypt: bool,
}

impl<'a> CreateControl<'a> {
    /// Creates a control with no progress sink.
    pub fn new() -> Self {
        Self {
            progress: None,
            password_provider: None,
            encrypt: false,
        }
    }

    /// Resolves a creation password before any output is opened.
    ///
    /// An explicit non-empty password always wins and never invokes the
    /// provider. If encryption was requested and the explicit password is
    /// absent or empty, the provider is consulted exactly once; it must return
    /// a non-empty password. Without an encryption request, no provider call or
    /// password is produced.
    pub fn resolve_create_password(
        &mut self,
        path: &Path,
        explicit: Option<&str>,
        requested: bool,
    ) -> Result<Option<String>, RnError> {
        if let Some(password) = explicit.filter(|password| !password.is_empty()) {
            return Ok(Some(password.to_owned()));
        }
        self.request_provider_password(path, requested)
    }

    /// Consults the creation password provider when requested.
    ///
    /// This is the shared half of password resolution for formats that use a
    /// typed password value (7z) instead of UTF-8 text (ZIP). It still rejects
    /// an empty provider result and consumes the provider once.
    pub fn request_provider_password(
        &mut self,
        path: &Path,
        requested: bool,
    ) -> Result<Option<String>, RnError> {
        if !requested {
            return Ok(None);
        }
        let Some(provider) = self.password_provider.take() else {
            return Err(RnError::new(
                ErrorCode::PasswordRequired,
                "encryption was requested but no password provider was supplied",
            ));
        };
        let password = provider.provide(&PasswordContext {
            path,
            purpose: PasswordPurpose::Create,
        })?;
        if password.is_empty() {
            return Err(RnError::new(
                ErrorCode::PasswordRequired,
                "password provider returned an empty creation password",
            ));
        }
        Ok(Some(password))
    }

    /// Reports a started event to the configured sink.
    pub fn emit_started(&mut self, total_entries: Option<u64>, total_bytes: Option<u64>) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::Started {
                operation: Operation::Create,
                total_entries,
                total_bytes,
            });
        }
    }

    /// Reports that one entry started being written.
    pub fn emit_entry_started(&mut self, index: u64, path: &Path, kind: EntryKind) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::EntryStarted {
                index,
                path: path.to_path_buf(),
                kind,
            });
        }
    }

    /// Reports that one entry was written.
    pub fn emit_entry_finished(&mut self, index: u64, path: &Path, kind: EntryKind, bytes: u64) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::EntryFinished {
                index,
                path: path.to_path_buf(),
                kind,
                bytes,
            });
        }
    }

    /// Reports successful completion.
    pub fn emit_finished(&mut self, entries: u64) {
        if let Some(sink) = self.progress.as_deref_mut() {
            sink.report(&ProgressEvent::Finished { entries });
        }
    }
}

impl Default for CreateControl<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for ExtractOptions<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Actual destination chosen for one extracted file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDestination {
    /// Safe normalized path, possibly renamed.
    pub path: SafePath,
    /// Whether an existing regular file may be replaced.
    pub overwrite: bool,
}

/// Builds the `attempt`-th sibling candidate for a rename conflict.
///
/// The extension is preserved (`a.tar.gz` -> `a.tar (1).gz`). The candidate is
/// revalidated through [`SafePath::parse`], so host-specific reserved names
/// and component rules still apply. Non-UTF-8 file names cannot be represented
/// by this text-based policy and fail explicitly instead of silently changing
/// the bytes.
fn rename_candidate(path: &SafePath, attempt: u64) -> Option<SafePath> {
    let original = path.as_path();
    let file_name = original.file_name()?.to_str()?;
    let stem = original.file_stem()?.to_str()?;
    let extension = original
        .extension()
        .and_then(|extension| extension.to_str());
    let candidate_name = match extension {
        Some(extension) if !extension.is_empty() => {
            format!("{stem} ({attempt}).{extension}")
        }
        _ => format!("{stem} ({attempt})"),
    };
    let _ = file_name;
    let parent = original.parent().unwrap_or_else(|| Path::new(""));
    SafePath::parse(parent.join(candidate_name)).ok()
}

#[cfg(test)]
mod tests {
    use super::{CreateControl, PasswordContext, PasswordProvider, PasswordPurpose, Selection};

    #[test]
    /// An empty selection matches every path and wildcard matching includes
    /// nested archive paths while excludes take precedence.
    fn selection_matches_paths_and_excludes_win() {
        let all = Selection::all();
        assert!(all.matches(std::path::Path::new("dir/file.txt")));
        let selected = Selection::from_patterns(&["*.txt".to_owned()], &["secret/*".to_owned()])
            .expect("valid selection");
        assert!(selected.matches(std::path::Path::new("dir/file.txt")));
        assert!(!selected.matches(std::path::Path::new("secret/file.txt")));
        assert!(!selected.matches(std::path::Path::new("dir/file.bin")));
        let named = Selection::from_patterns(&["dir/*".to_owned()], &[]).expect("valid selection");
        assert!(named.matches(std::path::Path::new("dir/nested/file.txt")));
    }

    #[test]
    /// Empty patterns are rejected instead of being silently ignored.
    fn empty_patterns_are_usage_errors() {
        let error = Selection::from_patterns(&["".to_owned()], &[]).expect_err("empty include");
        assert_eq!(error.code(), crate::ErrorCode::UsageError);
        let error = Selection::from_patterns(&[], &["".to_owned()]).expect_err("empty exclude");
        assert_eq!(error.code(), crate::ErrorCode::UsageError);
    }

    #[test]
    /// Creation password resolution uses the provider only for a requested
    /// encryption without an explicit password and consumes it once.
    fn creation_password_provider_is_request_scoped() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct Provider {
            calls: Rc<Cell<u64>>,
        }

        impl PasswordProvider for Provider {
            fn provide(&mut self, context: &PasswordContext<'_>) -> Result<String, crate::RnError> {
                assert_eq!(context.purpose, PasswordPurpose::Create);
                self.calls.set(self.calls.get() + 1);
                Ok("secret".to_owned())
            }
        }

        let calls = Rc::new(Cell::new(0));
        let mut provider = Provider {
            calls: Rc::clone(&calls),
        };
        let mut control = CreateControl::new();
        control.password_provider = Some(&mut provider);
        let path = std::path::Path::new("out.zip");
        assert_eq!(
            control
                .resolve_create_password(path, Some("explicit"), true)
                .expect("explicit password"),
            Some("explicit".to_owned())
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(
            control
                .resolve_create_password(path, None, false)
                .expect("no request"),
            None
        );
        assert_eq!(calls.get(), 0);
        assert_eq!(
            control
                .resolve_create_password(path, None, true)
                .expect("provider password"),
            Some("secret".to_owned())
        );
        assert_eq!(calls.get(), 1);
        let error = control
            .resolve_create_password(path, None, true)
            .expect_err("provider consumed");
        assert_eq!(error.code(), crate::ErrorCode::PasswordRequired);
    }
}
