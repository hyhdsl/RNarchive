// SPDX-License-Identifier: GPL-3.0-or-later

//! Standalone single-file Zstandard support.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use rnarchive_io::{SafePath, TargetDir};
use structured_zstd::decoding::errors::FrameDecoderError;
use structured_zstd::decoding::{ContentChecksum, FrameDecoder, StreamingDecoder};
use structured_zstd::encoding::{CompressionLevel, StreamingEncoder};

use crate::archive::single_file;
use crate::archive::source::{SourceEntry, collect_sources, validate_output_path};
use crate::operation::{CreateControl, ExtractOptions, TestOptions};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

/// Zstd decoder's default/admitted window ceiling used by this profile.
const ZSTD_WINDOW_BYTES: u64 = 1 << 27;
/// Budget reserved for decoder buffers and the streaming frame state.
const ZSTD_DECODER_OVERHEAD_BYTES: u64 = 1 << 20;
/// Smallest window a standard Zstd frame can declare.
const ZSTD_MIN_WINDOW_BYTES: u64 = 1024;

/// Options controlling standalone Zstd creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdCreateOptions {
    /// Zstd numeric level 0..=9; 0 uses the Zstd default level (3).
    pub level: u8,
}

impl Default for ZstdCreateOptions {
    fn default() -> Self {
        Self { level: 6 }
    }
}

/// Summary of standalone Zstd creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdCreateSummary {
    /// Always one.
    pub entries: u64,
    /// Uncompressed payload bytes.
    pub file_bytes: u64,
}

/// One synthetic entry in a standalone Zstd file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZstdEntry {
    name: String,
    size: u64,
}

impl ZstdEntry {
    /// Returns the synthetic output name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the decompressed payload size.
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// Archive-level summary for standalone Zstd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdInfo {
    /// Always one.
    pub entries: u64,
    /// Always one regular file.
    pub files: u64,
    /// Decompressed payload bytes.
    pub file_bytes: u64,
}

/// Summary of a standalone Zstd integrity test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdTestSummary {
    /// One selected file, or zero when selection excludes it.
    pub files: u64,
    /// Decompressed bytes for selected files.
    pub bytes: u64,
}

/// Summary of standalone Zstd extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdExtractSummary {
    /// One committed file, or zero when selection excludes it.
    pub files: u64,
    /// Committed payload bytes.
    pub bytes: u64,
}

fn map_zstd_error(error: io::Error) -> RnError {
    if let Some(frame_error) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<FrameDecoderError>())
    {
        return match frame_error {
            FrameDecoderError::WindowSizeTooBig { .. }
            | FrameDecoderError::WindowCeilingOutOfRange { .. } => RnError::new(
                ErrorCode::LimitExceeded,
                "Zstd window exceeds the memory budget",
            ),
            FrameDecoderError::DictNotProvided { .. }
            | FrameDecoderError::DictIdMismatch { .. } => RnError::new(
                ErrorCode::UnsupportedFeature,
                "Zstd dictionaries are not supported",
            ),
            _ => RnError::new(
                ErrorCode::CorruptData,
                format!("Zstd stream is invalid: {error}"),
            ),
        };
    }
    match error.kind() {
        io::ErrorKind::Unsupported => RnError::new(
            ErrorCode::UnsupportedFeature,
            format!("Zstd feature is not supported: {error}"),
        ),
        io::ErrorKind::OutOfMemory => {
            RnError::new(ErrorCode::LimitExceeded, "Zstd memory limit exceeded")
        }
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            RnError::new(
                ErrorCode::CorruptData,
                format!("Zstd stream is invalid: {error}"),
            )
        }
        _ => io_failure("failed to read Zstd stream", error),
    }
}

/// Creates a standalone Zstd file containing exactly one regular input file.
pub fn create_zstd_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &ZstdCreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ZstdCreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_zstd_file_with_control(
        output_path,
        inputs,
        overwrite,
        options,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a standalone Zstd file with progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_zstd_file_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &ZstdCreateOptions,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ZstdCreateSummary, RnError> {
    if control.encrypt {
        return Err(RnError::usage(
            "standalone Zstd creation does not support encryption",
        ));
    }
    if options.level > 9 {
        return Err(RnError::usage(
            "Zstd compression level must be between 0 and 9",
        ));
    }
    validate_output_path(output_path, inputs)?;
    let sources = collect_sources(inputs, limits)?;
    if sources.len() != 1 || sources[0].kind != EntryKind::File {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "standalone Zstd creation requires exactly one regular file input",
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
    let mut encoder = StreamingEncoder::new(
        &mut pending,
        CompressionLevel::from_level(i32::from(options.level)),
    );
    encoder
        .set_content_checksum(true)
        .map_err(|error| write_failure("failed to configure Zstd checksum", error))?;
    encoder
        .set_pledged_content_size(source.size)
        .map_err(|error| write_failure("failed to configure Zstd content size", error))?;
    encoder
        .set_content_size_flag(true)
        .map_err(|error| write_failure("failed to configure Zstd content size", error))?;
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
        encoder
            .write_all(&buffer[..count])
            .map_err(|error| write_failure("failed to write Zstd stream", error))?;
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
    encoder
        .finish()
        .map_err(|error| write_failure("failed to finish Zstd stream", error))?;
    pending.commit()?;
    control.emit_entry_finished(0, source_path, EntryKind::File, written);
    control.emit_finished(1);
    Ok(ZstdCreateSummary {
        entries: 1,
        file_bytes: written,
    })
}

/// Lists the synthetic single entry of a standalone Zstd file.
pub fn list_zstd_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<ZstdEntry>, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".zst")?;
    let size = scan_zstd_file(archive_path, cancel, limits)?;
    Ok(vec![ZstdEntry { name, size }])
}

/// Returns archive-level metadata for a standalone Zstd file.
pub fn info_zstd_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ZstdInfo, RnError> {
    let size = scan_zstd_file(archive_path, cancel, limits)?;
    Ok(ZstdInfo {
        entries: 1,
        files: 1,
        file_bytes: size,
    })
}

/// Validates a standalone Zstd file.
pub fn test_zstd_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ZstdTestSummary, RnError> {
    let size = scan_zstd_file(archive_path, cancel, limits)?;
    Ok(ZstdTestSummary {
        files: 1,
        bytes: size,
    })
}

/// Validates a standalone Zstd file with selection/progress options.
pub fn test_zstd_file_with_options(
    archive_path: &Path,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ZstdTestSummary, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".zst")?;
    let size = scan_zstd_file(archive_path, cancel, limits)?;
    let selected = options.selection.matches(Path::new(&name));
    let files = u64::from(selected);
    let bytes = if selected { size } else { 0 };
    options.emit_started(Some(1), Some(size));
    if selected {
        options.emit_entry_started(0, Path::new(&name), EntryKind::File);
        options.emit_entry_finished(0, Path::new(&name), EntryKind::File, size);
    }
    options.emit_finished(files);
    Ok(ZstdTestSummary { files, bytes })
}

/// Extracts a standalone Zstd file to its synthetic output name.
pub fn extract_zstd_file(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ZstdExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_zstd_file_with_options(archive_path, destination, &mut options, cancel, limits)
}

/// Extracts a standalone Zstd file with explicit options.
pub fn extract_zstd_file_with_options(
    archive_path: &Path,
    destination: &Path,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ZstdExtractSummary, RnError> {
    let (_, safe_path) = single_file::output_name(archive_path, ".zst")?;
    let window = zstd_window_limit(limits)?;
    let file = single_file::open_archive(archive_path, "Zstd")?;
    let reader = zstd_decoder(file, window)?;
    let (files, bytes) = single_file::extract_reader(
        reader,
        destination,
        &safe_path,
        options,
        cancel,
        limits,
        map_zstd_error,
    )?;
    Ok(ZstdExtractSummary { files, bytes })
}

fn scan_zstd_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<u64, RnError> {
    let window = zstd_window_limit(limits)?;
    let file = single_file::open_archive(archive_path, "Zstd")?;
    let reader = zstd_decoder(file, window)?;
    single_file::scan_reader(reader, cancel, limits, map_zstd_error)
}

fn zstd_window_limit(limits: &Limits) -> Result<u64, RnError> {
    let available = limits
        .max_memory_bytes
        .saturating_sub(ZSTD_DECODER_OVERHEAD_BYTES)
        .min(ZSTD_WINDOW_BYTES);
    if available < ZSTD_MIN_WINDOW_BYTES {
        return Err(limit_error(
            "Zstd decoder memory budget is below the minimum window size",
        ));
    }
    limits.check_memory(available.saturating_add(ZSTD_DECODER_OVERHEAD_BYTES))?;
    Ok(available)
}

fn zstd_decoder(
    file: File,
    window: u64,
) -> Result<StreamingDecoder<BufReader<File>, FrameDecoder>, RnError> {
    let mut decoder = FrameDecoder::new();
    decoder.set_content_checksum(ContentChecksum::Verify);
    decoder
        .set_max_window_size(window)
        .map_err(|error| limit_error(&format!("Zstd window limit is invalid: {error:?}")))?;
    Ok(StreamingDecoder::new_with_decoder(
        BufReader::new(file),
        decoder,
    ))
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

fn write_failure(context: &str, error: io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

fn io_failure(context: &str, error: io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

fn limit_error(message: &str) -> RnError {
    RnError::new(ErrorCode::LimitExceeded, message)
}

#[cfg(test)]
mod tests {
    use super::list_zstd_file;
    use crate::{CancelToken, ErrorCode, Limits};
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use structured_zstd::encoding::{CompressionLevel, StreamingEncoder};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_zstd(payload: &[u8]) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "rnarchive-zstd-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).expect("create temp directory");
        let path = directory.join("payload.zst");
        let mut encoder = StreamingEncoder::new(Vec::new(), CompressionLevel::from_level(1));
        encoder.write_all(payload).expect("write Zstd payload");
        fs::write(&path, encoder.finish().expect("finish Zstd")).expect("write Zstd file");
        path
    }

    #[test]
    /// Decompressed Zstd output is bounded by the shared entry-size limit.
    fn list_enforces_size_limits() {
        let path = temp_zstd(&[0_u8; 128]);
        let limits = Limits {
            max_entry_size: 8,
            ..Default::default()
        };
        let error = list_zstd_file(&path, &CancelToken::new(), &limits).unwrap_err();
        assert_eq!(error.code(), ErrorCode::LimitExceeded);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    /// A cancelled read stops before publishing any result.
    fn list_observes_cancellation() {
        let path = temp_zstd(&[7_u8; 128]);
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = list_zstd_file(&path, &cancel, &Limits::default()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Interrupted);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
