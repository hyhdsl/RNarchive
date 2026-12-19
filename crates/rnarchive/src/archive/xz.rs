// SPDX-License-Identifier: GPL-3.0-or-later

//! Standalone single-file XZ support.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use rnarchive_io::{SafePath, TargetDir};

use crate::archive::single_file;
use crate::archive::source::{SourceEntry, collect_sources, validate_output_path};
use crate::archive::tar::is_tar_header;
use crate::archive::xz_container::{XzReader, XzWriteOptions, XzWriter, map_reader_error};
use crate::operation::{CreateControl, ExtractOptions, TestOptions};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

/// Options controlling standalone XZ creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XzCreateOptions {
    /// LZMA2 preset 0..=9.
    pub level: u8,
    /// LZMA2 compression worker threads (1..=256).
    pub threads: u32,
}

impl Default for XzCreateOptions {
    fn default() -> Self {
        Self {
            level: 6,
            threads: 1,
        }
    }
}

/// Summary of standalone XZ creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XzCreateSummary {
    /// Always one.
    pub entries: u64,
    /// Uncompressed payload bytes.
    pub file_bytes: u64,
}

/// One synthetic entry in a standalone XZ archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XzEntry {
    name: String,
    size: u64,
}

impl XzEntry {
    /// Returns the synthetic output name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the decompressed payload size.
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// Archive-level summary for standalone XZ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XzInfo {
    /// Always one.
    pub entries: u64,
    /// Always one regular file.
    pub files: u64,
    /// Decompressed payload bytes.
    pub file_bytes: u64,
}

/// Summary of a standalone XZ integrity test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XzTestSummary {
    /// One selected file, or zero when selection excludes it.
    pub files: u64,
    /// Decompressed bytes for selected files.
    pub bytes: u64,
}

/// Summary of standalone XZ extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XzExtractSummary {
    /// One committed file, or zero when selection excludes it.
    pub files: u64,
    /// Committed payload bytes.
    pub bytes: u64,
}

/// Returns whether the decompressed XZ prefix is a valid tar header.
pub fn xz_contains_tar<R: Read>(reader: R) -> Result<bool, RnError> {
    let mut reader = XzReader::new(reader, &Limits::default(), true, &CancelToken::new());
    let mut block = [0_u8; 512];
    let mut filled = 0;
    while filled < block.len() {
        let count = reader
            .read(&mut block[filled..])
            .map_err(map_reader_error)?;
        if count == 0 {
            return Ok(false);
        }
        filled += count;
    }
    Ok(is_tar_header(&block))
}

/// Creates a standalone XZ file containing exactly one regular input file.
pub fn create_xz_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &XzCreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<XzCreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_xz_file_with_control(
        output_path,
        inputs,
        overwrite,
        options,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a standalone XZ file with progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_xz_file_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &XzCreateOptions,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<XzCreateSummary, RnError> {
    if control.encrypt {
        return Err(RnError::usage(
            "standalone XZ creation does not support encryption",
        ));
    }
    if options.level > 9 || !(1..=256).contains(&options.threads) {
        return Err(RnError::usage(
            "XZ level must be 0..=9 and threads must be 1..=256",
        ));
    }
    validate_output_path(output_path, inputs)?;
    let sources = collect_sources(inputs, limits)?;
    if sources.len() != 1 || sources[0].kind != EntryKind::File {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "standalone XZ creation requires exactly one regular file input",
        ));
    }
    let source = sources[0].clone();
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
    let mut write_options = XzWriteOptions::with_preset(u32::from(options.level));
    let base_memory = u64::from(write_options.lzma.lzma_options.get_memory_usage());
    let memory = base_memory
        .checked_mul(u64::from(options.threads))
        .and_then(|bytes| bytes.checked_mul(1024))
        .and_then(|bytes| bytes.checked_add(1 << 20))
        .ok_or_else(|| limit_error("XZ encoder memory estimate overflows"))?;
    limits.check_memory(memory)?;
    write_options.threads = options.threads;
    let mut encoder = XzWriter::new(&mut pending, write_options)?;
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
        encoder.write_data(&buffer[..count])?;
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
    encoder.finish()?;
    pending.commit()?;
    control.emit_entry_finished(0, source_path, EntryKind::File, written);
    control.emit_finished(1);
    Ok(XzCreateSummary {
        entries: 1,
        file_bytes: written,
    })
}

/// Lists the synthetic single entry of a standalone XZ file with one decoder.
pub fn list_xz_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<XzEntry>, RnError> {
    list_xz_file_with_threads(archive_path, cancel, limits, 1)
}

/// Lists the synthetic single entry with an explicit reader worker count.
pub fn list_xz_file_with_threads(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
    threads: u32,
) -> Result<Vec<XzEntry>, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".xz")?;
    let size = scan_xz_file(archive_path, cancel, limits, threads)?;
    Ok(vec![XzEntry { name, size }])
}

/// Returns archive-level metadata for a standalone XZ file.
pub fn info_xz_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<XzInfo, RnError> {
    info_xz_file_with_threads(archive_path, cancel, limits, 1)
}

/// Returns archive-level metadata with an explicit reader worker count.
pub fn info_xz_file_with_threads(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
    threads: u32,
) -> Result<XzInfo, RnError> {
    let size = scan_xz_file(archive_path, cancel, limits, threads)?;
    Ok(XzInfo {
        entries: 1,
        files: 1,
        file_bytes: size,
    })
}

/// Validates a standalone XZ file.
pub fn test_xz_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<XzTestSummary, RnError> {
    let size = scan_xz_file(archive_path, cancel, limits, 1)?;
    Ok(XzTestSummary {
        files: 1,
        bytes: size,
    })
}

/// Validates a standalone XZ file with selection/progress options.
pub fn test_xz_file_with_options(
    archive_path: &Path,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<XzTestSummary, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".xz")?;
    let size = scan_xz_file(archive_path, cancel, limits, options.threads)?;
    let selected = options.selection.matches(Path::new(&name));
    let files = u64::from(selected);
    let bytes = if selected { size } else { 0 };
    options.emit_started(Some(1), Some(size));
    if selected {
        options.emit_entry_started(0, Path::new(&name), EntryKind::File);
        options.emit_entry_finished(0, Path::new(&name), EntryKind::File, size);
    }
    options.emit_finished(files);
    Ok(XzTestSummary { files, bytes })
}

/// Extracts a standalone XZ file to its synthetic output name.
pub fn extract_xz_file(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<XzExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_xz_file_with_options(archive_path, destination, &mut options, cancel, limits)
}

/// Extracts a standalone XZ file with explicit options and reader threads.
pub fn extract_xz_file_with_options(
    archive_path: &Path,
    destination: &Path,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<XzExtractSummary, RnError> {
    let (_, safe_path) = single_file::output_name(archive_path, ".xz")?;
    let file = single_file::open_archive(archive_path, "XZ")?;
    let reader = XzReader::new(file, limits, true, cancel).with_threads(options.threads);
    let (files, bytes) = single_file::extract_reader(
        reader,
        destination,
        &safe_path,
        options,
        cancel,
        limits,
        map_reader_error,
    )?;
    Ok(XzExtractSummary { files, bytes })
}

fn scan_xz_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
    threads: u32,
) -> Result<u64, RnError> {
    let file = single_file::open_archive(archive_path, "XZ")?;
    let reader = XzReader::new(file, limits, true, cancel).with_threads(threads);
    single_file::scan_reader(reader, cancel, limits, map_reader_error)
}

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

fn limit_error(message: &str) -> RnError {
    RnError::new(ErrorCode::LimitExceeded, message)
}
