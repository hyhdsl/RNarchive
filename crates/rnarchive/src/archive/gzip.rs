// SPDX-License-Identifier: GPL-3.0-or-later

//! Standalone single-file gzip support.
//!
//! This module owns the strict member/padding reader, the fixed-header
//! single-file writer, and the single-entry list/info/test/extract facade. The
//! tar adapter reuses `GzipReader` for its gzip wrapper so both paths accept
//! the same member and trailing-data rules.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use flate2::bufread::GzDecoder;
use flate2::{Compression, GzBuilder};
use rnarchive_io::{SafePath, TargetDir};

use crate::archive::source::{SourceEntry, collect_sources, validate_output_path};
use crate::archive::tar::is_tar_header;
use crate::operation::{CreateControl, ExtractOptions, TestOptions};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

/// Options controlling standalone gzip creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GzipCreateOptions {
    /// Deflate level 0..=9; 0 is a legal stored-block Deflate stream.
    pub level: u8,
}

impl Default for GzipCreateOptions {
    fn default() -> Self {
        Self { level: 6 }
    }
}

/// Summary of standalone gzip creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GzipCreateSummary {
    /// Always one for a single-file gzip.
    pub entries: u64,
    /// Uncompressed payload bytes.
    pub file_bytes: u64,
}

/// One synthetic entry in a standalone gzip archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GzipEntry {
    /// Synthetic output name derived from the archive filename.
    name: String,
    /// Decompressed payload size.
    size: u64,
}

impl GzipEntry {
    /// Returns the synthetic output name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the decompressed payload size.
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// Archive-level summary for standalone gzip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GzipInfo {
    /// Always one.
    pub entries: u64,
    /// Always one regular file.
    pub files: u64,
    /// Decompressed payload bytes.
    pub file_bytes: u64,
}

/// Summary of a standalone gzip integrity test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GzipTestSummary {
    /// One selected file, or zero when the selection excludes it.
    pub files: u64,
    /// Decompressed bytes for selected files.
    pub bytes: u64,
}

/// Summary of standalone gzip extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GzipExtractSummary {
    /// One committed file, or zero when the selection excludes it.
    pub files: u64,
    /// Committed payload bytes.
    pub bytes: u64,
}

/// Strict streaming gzip member reader.
///
/// Concatenated members are accepted. After the final member, zero padding to
/// EOF is accepted; non-zero trailing data is rejected. Each member's header,
/// CRC32 and ISIZE are validated by `flate2`.
pub(crate) struct GzipReader<R: Read> {
    decoder: Option<GzDecoder<BufReader<R>>>,
    finished: bool,
}

impl<R: Read> GzipReader<R> {
    /// Creates a reader positioned at the first gzip member.
    pub(crate) fn new(inner: R) -> Self {
        Self {
            decoder: Some(GzDecoder::new(BufReader::new(inner))),
            finished: false,
        }
    }
}

impl<R: Read> Read for GzipReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.finished {
            return Ok(0);
        }
        loop {
            let result = match self.decoder.as_mut() {
                Some(decoder) => decoder.read(buffer),
                None => {
                    self.finished = true;
                    return Ok(0);
                }
            };
            let count = result?;
            if count != 0 {
                return Ok(count);
            }
            let decoder = self
                .decoder
                .take()
                .ok_or_else(|| io::Error::other("gzip decoder state is missing"))?;
            let mut reader = decoder.into_inner();
            let mut saw_padding = false;
            loop {
                let (zeros, finished, next_member) = {
                    let available = reader.fill_buf()?;
                    if available.is_empty() {
                        (0, true, false)
                    } else if available[0] == 0 {
                        (
                            available.iter().take_while(|&&byte| byte == 0).count(),
                            false,
                            false,
                        )
                    } else if saw_padding {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "non-zero trailing data after gzip zero padding",
                        ));
                    } else {
                        (0, false, true)
                    }
                };
                if zeros != 0 {
                    reader.consume(zeros);
                    saw_padding = true;
                    continue;
                }
                if finished {
                    self.finished = true;
                    return Ok(0);
                }
                if next_member {
                    self.decoder = Some(GzDecoder::new(reader));
                    break;
                }
            }
        }
    }
}

/// Maps gzip decoding failures to archive corruption or raw I/O failure.
pub(crate) fn map_gzip_error(error: io::Error) -> RnError {
    match error.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            RnError::new(
                ErrorCode::CorruptData,
                format!("gzip stream is invalid: {error}"),
            )
        }
        _ => io_failure("failed to read gzip stream", error),
    }
}

/// Returns whether the decompressed gzip prefix is a valid tar header.
///
/// Used only to disambiguate gzip streams that are tar wrappers from standalone
/// single-file gzip. It reads at most 512 decompressed bytes and does not
/// consume the caller's reader beyond that prefix.
pub fn gzip_contains_tar<R: Read>(reader: R) -> Result<bool, RnError> {
    let mut reader = GzipReader::new(reader);
    let mut block = [0_u8; 512];
    let mut filled = 0;
    while filled < block.len() {
        let count = reader.read(&mut block[filled..]).map_err(map_gzip_error)?;
        if count == 0 {
            return Ok(false);
        }
        filled += count;
    }
    Ok(is_tar_header(&block))
}

/// Creates a standalone gzip file containing exactly one regular input file.
pub fn create_gzip_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &GzipCreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<GzipCreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_gzip_file_with_control(
        output_path,
        inputs,
        overwrite,
        options,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a standalone gzip file with optional progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_gzip_file_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &GzipCreateOptions,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<GzipCreateSummary, RnError> {
    if control.encrypt {
        return Err(RnError::usage(
            "standalone gzip creation does not support encryption",
        ));
    }
    if options.level > 9 {
        return Err(RnError::usage(
            "gzip compression level must be between 0 and 9",
        ));
    }
    validate_output_path(output_path, inputs)?;
    let sources = collect_sources(inputs, limits)?;
    if sources.len() != 1 || sources[0].kind != EntryKind::File {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "standalone gzip creation requires exactly one regular file input",
        ));
    }
    let source = &sources[0];
    let source = source.clone();
    let source_path = Path::new(&source.stored_path);
    let file_name = output_path
        .file_name()
        .ok_or_else(|| RnError::usage("output archive path must include a file name"))?;
    let parent = output_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let safe_name = SafePath::parse(Path::new(file_name))?;
    let target = TargetDir::open(parent)?;
    let mut pending = target.create_file(&safe_name, overwrite)?;
    control.emit_started(Some(1), Some(source.size));
    control.emit_entry_started(0, source_path, EntryKind::File);
    let mut input = File::open(&source.fs_path).map_err(|error| {
        read_failure(
            &format!("failed to open source file '{}'", source.fs_path.display()),
            error,
        )
    })?;
    verify_source_snapshot(
        &source,
        &input
            .metadata()
            .map_err(|error| read_failure("failed to read source metadata", error))?,
    )?;
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(&mut pending, Compression::new(u32::from(options.level)));
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut written = 0_u64;
    loop {
        cancel.check()?;
        let count = input
            .read(&mut buffer)
            .map_err(|error| read_failure("failed to read source file", error))?;
        if count == 0 {
            break;
        }
        encoder.write_all(&buffer[..count]).map_err(write_failure)?;
        written = written
            .checked_add(count as u64)
            .ok_or_else(|| limit_error("source size overflows"))?;
        if written > source.size {
            return Err(source_changed("source file grew while archiving"));
        }
    }
    verify_source_after_read(
        &source,
        &input
            .metadata()
            .map_err(|error| read_failure("failed to read source metadata", error))?,
    )?;
    if written != source.size {
        return Err(source_changed("source file size changed while archiving"));
    }
    encoder.finish().map_err(write_failure)?;
    pending.commit()?;
    control.emit_entry_finished(0, source_path, EntryKind::File, written);
    control.emit_finished(1);
    Ok(GzipCreateSummary {
        entries: 1,
        file_bytes: written,
    })
}

/// Lists the synthetic single entry of a standalone gzip file.
pub fn list_gzip_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<GzipEntry>, RnError> {
    let (name, _) = gzip_entry_name(archive_path)?;
    let size = scan_gzip_file(archive_path, cancel, limits)?;
    Ok(vec![GzipEntry { name, size }])
}

/// Returns archive-level metadata for a standalone gzip file.
pub fn info_gzip_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<GzipInfo, RnError> {
    let size = scan_gzip_file(archive_path, cancel, limits)?;
    Ok(GzipInfo {
        entries: 1,
        files: 1,
        file_bytes: size,
    })
}

/// Validates a standalone gzip file.
pub fn test_gzip_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<GzipTestSummary, RnError> {
    let size = scan_gzip_file(archive_path, cancel, limits)?;
    Ok(GzipTestSummary {
        files: 1,
        bytes: size,
    })
}

/// Validates a standalone gzip file with selection and progress options.
pub fn test_gzip_file_with_options(
    archive_path: &Path,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<GzipTestSummary, RnError> {
    let (name, _) = gzip_entry_name(archive_path)?;
    let size = scan_gzip_file(archive_path, cancel, limits)?;
    let selected = options.selection.matches(Path::new(&name));
    let files = u64::from(selected);
    let bytes = if selected { size } else { 0 };
    options.emit_started(Some(1), Some(size));
    if selected {
        options.emit_entry_started(0, Path::new(&name), EntryKind::File);
        options.emit_entry_finished(0, Path::new(&name), EntryKind::File, size);
    }
    options.emit_finished(files);
    Ok(GzipTestSummary { files, bytes })
}

/// Extracts a standalone gzip file to its synthetic archive name.
pub fn extract_gzip_file(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<GzipExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_gzip_file_with_options(archive_path, destination, &mut options, cancel, limits)
}

/// Extracts a standalone gzip file with explicit selection/conflict controls.
pub fn extract_gzip_file_with_options(
    archive_path: &Path,
    destination: &Path,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<GzipExtractSummary, RnError> {
    let (_name, safe_path) = gzip_entry_name(archive_path)?;
    if !options.selection.matches(safe_path.as_path()) {
        return Ok(GzipExtractSummary { files: 0, bytes: 0 });
    }
    let target = TargetDir::open(destination)?;
    options.emit_started(Some(1), None);
    options.emit_entry_started(0, safe_path.as_path(), EntryKind::File);
    let Some(destination) =
        options.resolve_file_destination(&target, &safe_path, EntryKind::File)?
    else {
        options.emit_entry_finished(0, safe_path.as_path(), EntryKind::File, 0);
        return Ok(GzipExtractSummary { files: 0, bytes: 0 });
    };
    let mut pending = target.create_file(&destination.path, destination.overwrite)?;
    let file = File::open(archive_path).map_err(|error| {
        read_failure(
            &format!("failed to open gzip archive '{}'", archive_path.display()),
            error,
        )
    })?;
    let mut reader = GzipReader::new(file);
    let mut buffer = [0_u8; 64 * 1024];
    let mut written = 0_u64;
    loop {
        cancel.check()?;
        let count = reader.read(&mut buffer).map_err(map_gzip_error)?;
        if count == 0 {
            break;
        }
        pending.write_all(&buffer[..count]).map_err(write_failure)?;
        written = written
            .checked_add(count as u64)
            .ok_or_else(|| limit_error("gzip output size overflows"))?;
        limits.check_entry_size(written)?;
        limits.check_total_size(written)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        pending.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    pending.commit()?;
    options.emit_entry_finished(0, safe_path.as_path(), EntryKind::File, written);
    options.emit_finished(1);
    Ok(GzipExtractSummary {
        files: 1,
        bytes: written,
    })
}

/// Scans and validates the complete gzip stream, returning decompressed bytes.
fn scan_gzip_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<u64, RnError> {
    let file = File::open(archive_path).map_err(|error| {
        read_failure(
            &format!("failed to open gzip archive '{}'", archive_path.display()),
            error,
        )
    })?;
    let mut reader = GzipReader::new(file);
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        cancel.check()?;
        let count = reader.read(&mut buffer).map_err(map_gzip_error)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| limit_error("gzip output size overflows"))?;
        limits.check_entry_size(total)?;
        limits.check_total_size(total)?;
    }
    Ok(total)
}

/// Derives the synthetic output name from the archive basename.
fn gzip_entry_name(archive_path: &Path) -> Result<(String, SafePath), RnError> {
    let raw = archive_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            RnError::usage("standalone gzip archive path must have a UTF-8 file name")
        })?;
    let lower = raw.to_ascii_lowercase();
    let name = if lower.ends_with(".gz") {
        raw[..raw.len() - 3].to_owned()
    } else {
        format!("{raw}.out")
    };
    if name.is_empty() {
        return Err(RnError::usage(
            "standalone gzip archive name does not produce an output file name",
        ));
    }
    let safe = SafePath::parse(Path::new(&name))?;
    Ok((name, safe))
}

/// Verifies a reopened source against its collection snapshot.
fn verify_source_snapshot(
    source: &SourceEntry,
    metadata: &std::fs::Metadata,
) -> Result<(), RnError> {
    if !metadata.is_file()
        || metadata.len() != source.size
        || metadata.modified().ok() != source.modified
    {
        return Err(source_changed(
            "source file changed before it could be archived",
        ));
    }
    Ok(())
}

/// Verifies a source after its full payload was consumed.
fn verify_source_after_read(
    source: &SourceEntry,
    metadata: &std::fs::Metadata,
) -> Result<(), RnError> {
    if !metadata.is_file()
        || metadata.len() != source.size
        || metadata.modified().ok() != source.modified
    {
        return Err(source_changed("source file changed while archiving"));
    }
    Ok(())
}

fn source_changed(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::IoError, message.into())
}

fn read_failure(context: &str, error: io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

fn io_failure(context: &str, error: io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

fn write_failure(error: io::Error) -> RnError {
    RnError::new(
        ErrorCode::IoError,
        format!("failed to write gzip stream: {error}"),
    )
}

fn limit_error(message: &str) -> RnError {
    RnError::new(ErrorCode::LimitExceeded, message)
}

#[cfg(test)]
mod tests {
    use super::{gzip_entry_name, list_gzip_file};
    use crate::{CancelToken, ErrorCode, Limits};
    use flate2::{Compression, GzBuilder};
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_gzip(payload: &[u8]) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "rnarchive-gzip-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).expect("create temp directory");
        let path = directory.join("payload.gz");
        let mut encoder = GzBuilder::new()
            .mtime(0)
            .operating_system(255)
            .write(Vec::new(), Compression::new(1));
        encoder.write_all(payload).expect("write gzip payload");
        fs::write(&path, encoder.finish().expect("finish gzip")).expect("write gzip file");
        path
    }

    #[test]
    /// The synthetic output name strips one final .gz case-insensitively.
    fn synthetic_output_name_is_derived_from_archive_name() {
        let (name, safe) = gzip_entry_name(std::path::Path::new("dir/hello.TXT.GZ")).unwrap();
        assert_eq!(name, "hello.TXT");
        assert_eq!(safe.as_path(), std::path::Path::new("hello.TXT"));
        let (name, safe) = gzip_entry_name(std::path::Path::new("archive")).unwrap();
        assert_eq!(name, "archive.out");
        assert_eq!(safe.as_path(), std::path::Path::new("archive.out"));
    }

    #[test]
    /// Decompressed output is bounded by the shared entry-size limit.
    fn list_enforces_size_limits() {
        let payload = vec![0_u8; 128];
        let path = temp_gzip(&payload);
        let limits = Limits {
            max_entry_size: 8,
            ..Default::default()
        };
        let error = list_gzip_file(&path, &CancelToken::new(), &limits).unwrap_err();
        assert_eq!(error.code(), ErrorCode::LimitExceeded);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    /// A cancelled read stops before publishing any result.
    fn list_observes_cancellation() {
        let path = temp_gzip(&[7_u8; 128]);
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = list_gzip_file(&path, &cancel, &Limits::default()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Interrupted);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
