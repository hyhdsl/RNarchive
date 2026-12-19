// SPDX-License-Identifier: GPL-3.0-or-later

//! Standalone single-file bzip2 support.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use bzip2::Compression as Bzip2Compression;
use bzip2::read::MultiBzDecoder;
use bzip2::write::BzEncoder;
use rnarchive_io::{SafePath, TargetDir};

use crate::archive::single_file;
use crate::archive::source::{SourceEntry, collect_sources, validate_output_path};
use crate::archive::tar::is_tar_header;
use crate::operation::{CreateControl, ExtractOptions, TestOptions};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

/// Options controlling standalone bzip2 creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzip2CreateOptions {
    /// Block level 0..=9; 0 maps to legal level 1.
    pub level: u8,
}

impl Default for Bzip2CreateOptions {
    fn default() -> Self {
        Self { level: 9 }
    }
}

/// Summary of standalone bzip2 creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzip2CreateSummary {
    /// Always one.
    pub entries: u64,
    /// Uncompressed payload bytes.
    pub file_bytes: u64,
}

/// One synthetic entry in a standalone bzip2 archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bzip2Entry {
    name: String,
    size: u64,
}

impl Bzip2Entry {
    /// Returns the synthetic output name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the decompressed payload size.
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// Archive-level summary for standalone bzip2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzip2Info {
    /// Always one.
    pub entries: u64,
    /// Always one regular file.
    pub files: u64,
    /// Decompressed payload bytes.
    pub file_bytes: u64,
}

/// Summary of a standalone bzip2 integrity test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzip2TestSummary {
    /// One selected file, or zero when selection excludes it.
    pub files: u64,
    /// Decompressed bytes for selected files.
    pub bytes: u64,
}

/// Summary of standalone bzip2 extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzip2ExtractSummary {
    /// One committed file, or zero when selection excludes it.
    pub files: u64,
    /// Committed payload bytes.
    pub bytes: u64,
}

/// Maps bzip2 stream failures to stable archive errors.
pub(crate) fn map_bzip2_error(error: io::Error) -> RnError {
    match error.kind() {
        io::ErrorKind::Unsupported => RnError::new(
            ErrorCode::UnsupportedFeature,
            format!("bzip2 feature is not supported: {error}"),
        ),
        io::ErrorKind::OutOfMemory => {
            RnError::new(ErrorCode::LimitExceeded, "bzip2 memory limit exceeded")
        }
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            RnError::new(
                ErrorCode::CorruptData,
                format!("bzip2 stream is invalid: {error}"),
            )
        }
        _ => io_failure("failed to read bzip2 stream", error),
    }
}

/// Returns whether the decompressed bzip2 prefix is a valid tar header.
pub fn bzip2_contains_tar<R: Read>(reader: R) -> Result<bool, RnError> {
    let mut reader = MultiBzDecoder::new(reader);
    let mut block = [0_u8; 512];
    let mut filled = 0;
    while filled < block.len() {
        let count = reader.read(&mut block[filled..]).map_err(map_bzip2_error)?;
        if count == 0 {
            return Ok(false);
        }
        filled += count;
    }
    Ok(is_tar_header(&block))
}

/// Creates a standalone bzip2 file containing exactly one regular input file.
pub fn create_bzip2_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &Bzip2CreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Bzip2CreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_bzip2_file_with_control(
        output_path,
        inputs,
        overwrite,
        options,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a standalone bzip2 file with progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_bzip2_file_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &Bzip2CreateOptions,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Bzip2CreateSummary, RnError> {
    if control.encrypt {
        return Err(RnError::usage(
            "standalone bzip2 creation does not support encryption",
        ));
    }
    if options.level > 9 {
        return Err(RnError::usage(
            "bzip2 compression level must be between 0 and 9",
        ));
    }
    validate_output_path(output_path, inputs)?;
    let sources = collect_sources(inputs, limits)?;
    if sources.len() != 1 || sources[0].kind != EntryKind::File {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "standalone bzip2 creation requires exactly one regular file input",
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
    let bzip_level = if options.level == 0 {
        1
    } else {
        u32::from(options.level)
    };
    let mut encoder = BzEncoder::new(&mut pending, Bzip2Compression::new(bzip_level));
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
    Ok(Bzip2CreateSummary {
        entries: 1,
        file_bytes: written,
    })
}

/// Lists the synthetic single entry of a standalone bzip2 file.
pub fn list_bzip2_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<Bzip2Entry>, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".bz2")?;
    let size = scan_bzip2_file(archive_path, cancel, limits)?;
    Ok(vec![Bzip2Entry { name, size }])
}

/// Returns archive-level metadata for a standalone bzip2 file.
pub fn info_bzip2_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Bzip2Info, RnError> {
    let size = scan_bzip2_file(archive_path, cancel, limits)?;
    Ok(Bzip2Info {
        entries: 1,
        files: 1,
        file_bytes: size,
    })
}

/// Validates a standalone bzip2 file.
pub fn test_bzip2_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Bzip2TestSummary, RnError> {
    let size = scan_bzip2_file(archive_path, cancel, limits)?;
    Ok(Bzip2TestSummary {
        files: 1,
        bytes: size,
    })
}

/// Validates a standalone bzip2 file with selection/progress options.
pub fn test_bzip2_file_with_options(
    archive_path: &Path,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Bzip2TestSummary, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".bz2")?;
    let size = scan_bzip2_file(archive_path, cancel, limits)?;
    let selected = options.selection.matches(Path::new(&name));
    let files = u64::from(selected);
    let bytes = if selected { size } else { 0 };
    options.emit_started(Some(1), Some(size));
    if selected {
        options.emit_entry_started(0, Path::new(&name), EntryKind::File);
        options.emit_entry_finished(0, Path::new(&name), EntryKind::File, size);
    }
    options.emit_finished(files);
    Ok(Bzip2TestSummary { files, bytes })
}

/// Extracts a standalone bzip2 file to its synthetic output name.
pub fn extract_bzip2_file(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Bzip2ExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_bzip2_file_with_options(archive_path, destination, &mut options, cancel, limits)
}

/// Extracts a standalone bzip2 file with explicit options.
pub fn extract_bzip2_file_with_options(
    archive_path: &Path,
    destination: &Path,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Bzip2ExtractSummary, RnError> {
    let (_, safe_path) = single_file::output_name(archive_path, ".bz2")?;
    let file = single_file::open_archive(archive_path, "bzip2")?;
    let (files, bytes) = single_file::extract_reader(
        MultiBzDecoder::new(file),
        destination,
        &safe_path,
        options,
        cancel,
        limits,
        map_bzip2_error,
    )?;
    Ok(Bzip2ExtractSummary { files, bytes })
}

fn scan_bzip2_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<u64, RnError> {
    let file = single_file::open_archive(archive_path, "bzip2")?;
    single_file::scan_reader(MultiBzDecoder::new(file), cancel, limits, map_bzip2_error)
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

fn write_failure(error: io::Error) -> RnError {
    RnError::new(
        ErrorCode::IoError,
        format!("failed to write bzip2 stream: {error}"),
    )
}

fn io_failure(context: &str, error: io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

fn limit_error(message: &str) -> RnError {
    RnError::new(ErrorCode::LimitExceeded, message)
}
