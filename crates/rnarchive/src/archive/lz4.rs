// SPDX-License-Identifier: GPL-3.0-or-later

//! Standalone single-file LZ4 Frame support.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use lz4_flex::frame::{
    BlockMode, BlockSize, Error as Lz4FrameError, FrameDecoder, FrameEncoder, FrameInfo,
};
use rnarchive_io::{SafePath, TargetDir};

use crate::archive::single_file;
use crate::archive::source::{SourceEntry, collect_sources, validate_output_path};
use crate::operation::{CreateControl, ExtractOptions, TestOptions};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

/// Standard LZ4 Frame magic (`04 22 4D 18` in little endian).
const LZ4_FRAME_MAGIC: u32 = 0x184D_2204;
/// Legacy LZ4 frame magic; not part of this profile.
const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102;
/// LZ4 skippable-frame magic range.
const LZ4_SKIPPABLE_MIN: u32 = 0x184D_2A50;
const LZ4_SKIPPABLE_MAX: u32 = 0x184D_2A5F;
/// Profile block size (4 MiB maximum LZ4 block).
const LZ4_BLOCK_SIZE: BlockSize = BlockSize::Max4MB;
/// Profile block size in bytes, used by the container validator.
const LZ4_BLOCK_BYTES: u64 = 4 * 1024 * 1024;
/// Conservative decoder workspace bound for the 4 MiB independent/linked
/// block buffers (two blocks plus the 64 KiB window).
const LZ4_READER_MEMORY_BYTES: u64 = 8 * 1024 * 1024 + 64 * 1024;

/// Options controlling standalone LZ4 creation.
///
/// The v0.1.0 LZ4 profile is intentionally fixed: Frame format, 4 MiB
/// independent blocks, content checksum enabled, no block checksums, no
/// dictionary ID, and no stored source name/timestamp.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lz4CreateOptions;

/// Summary of standalone LZ4 creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lz4CreateSummary {
    /// Always one for a single-file LZ4 frame stream.
    pub entries: u64,
    /// Uncompressed payload bytes.
    pub file_bytes: u64,
}

/// One synthetic entry in a standalone LZ4 file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lz4Entry {
    name: String,
    size: u64,
}

impl Lz4Entry {
    /// Returns the synthetic output name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the decompressed payload size.
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// Archive-level summary for standalone LZ4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lz4Info {
    /// Always one.
    pub entries: u64,
    /// Always one regular file.
    pub files: u64,
    /// Decompressed payload bytes.
    pub file_bytes: u64,
}

/// Summary of a standalone LZ4 integrity test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lz4TestSummary {
    /// One selected file, or zero when selection excludes it.
    pub files: u64,
    /// Decompressed bytes for selected files.
    pub bytes: u64,
}

/// Summary of standalone LZ4 extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lz4ExtractSummary {
    /// One committed file, or zero when selection excludes it.
    pub files: u64,
    /// Committed payload bytes.
    pub bytes: u64,
}

/// `lz4_flex::frame::FrameDecoder` reports end-of-frame as `Ok(0)`, which a
/// plain `Read` caller (including `read_to_end`) treats as end-of-stream. This
/// wrapper restarts the decoder at each subsequent standard frame and only
/// reports EOF after the underlying buffered reader is exhausted.
struct Lz4FrameReader<R: BufRead> {
    decoder: Option<FrameDecoder<R>>,
    finished: bool,
}

impl<R: BufRead> Lz4FrameReader<R> {
    fn new(reader: R) -> Self {
        Self {
            decoder: Some(FrameDecoder::new(reader)),
            finished: false,
        }
    }
}

impl<R: BufRead> Read for Lz4FrameReader<R> {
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
            match result {
                Ok(0) => {
                    let mut reader = self
                        .decoder
                        .take()
                        .ok_or_else(|| io::Error::other("LZ4 decoder state is missing"))?
                        .into_inner();
                    if reader.fill_buf()?.is_empty() {
                        self.finished = true;
                        return Ok(0);
                    }
                    self.decoder = Some(FrameDecoder::new(reader));
                }
                other => return other,
            }
        }
    }
}

/// Maps LZ4 Frame decoding failures to stable archive errors.
fn map_lz4_error(error: io::Error) -> RnError {
    if let Some(frame_error) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Lz4FrameError>())
    {
        return match frame_error {
            Lz4FrameError::UnsupportedBlocksize(value) => RnError::new(
                ErrorCode::UnsupportedFeature,
                format!("LZ4 frame block size is not supported: {value}"),
            ),
            Lz4FrameError::UnsupportedVersion(value) => RnError::new(
                ErrorCode::UnsupportedFeature,
                format!("LZ4 frame version is not supported: {value}"),
            ),
            Lz4FrameError::SkippableFrame(_) => RnError::new(
                ErrorCode::UnsupportedFeature,
                "LZ4 skippable frames are not supported",
            ),
            Lz4FrameError::DictionaryNotSupported => RnError::new(
                ErrorCode::UnsupportedFeature,
                "LZ4 external dictionaries are not supported",
            ),
            Lz4FrameError::IoError(_) => io_failure("failed to read LZ4 stream", error),
            Lz4FrameError::CompressionError(_)
            | Lz4FrameError::DecompressionError(_)
            | Lz4FrameError::WrongMagicNumber
            | Lz4FrameError::ReservedBitsSet
            | Lz4FrameError::InvalidBlockInfo
            | Lz4FrameError::BlockTooBig
            | Lz4FrameError::HeaderChecksumError
            | Lz4FrameError::BlockChecksumError
            | Lz4FrameError::ContentChecksumError
            | Lz4FrameError::ContentLengthError { .. } => RnError::new(
                ErrorCode::CorruptData,
                format!("LZ4 frame is invalid: {error}"),
            ),
            _ => RnError::new(
                ErrorCode::CorruptData,
                format!("LZ4 frame is invalid: {error}"),
            ),
        };
    }
    match error.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            RnError::new(
                ErrorCode::CorruptData,
                format!("LZ4 frame is invalid: {error}"),
            )
        }
        _ => io_failure("failed to read LZ4 stream", error),
    }
}

/// Creates a standalone LZ4 Frame file containing one regular input file.
pub fn create_lz4_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &Lz4CreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Lz4CreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_lz4_file_with_control(
        output_path,
        inputs,
        overwrite,
        options,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a standalone LZ4 Frame file with progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_lz4_file_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    _options: &Lz4CreateOptions,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Lz4CreateSummary, RnError> {
    if control.encrypt {
        return Err(RnError::usage(
            "standalone LZ4 creation does not support encryption",
        ));
    }
    validate_output_path(output_path, inputs)?;
    let sources = collect_sources(inputs, limits)?;
    if sources.len() != 1 || sources[0].kind != EntryKind::File {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "standalone LZ4 creation requires exactly one regular file input",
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
    let frame_info = FrameInfo::new()
        .block_size(LZ4_BLOCK_SIZE)
        .block_mode(BlockMode::Independent)
        .block_checksums(false)
        .content_checksum(true)
        .content_size(Some(source.size));
    let mut encoder = FrameEncoder::with_frame_info(frame_info, &mut pending);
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
            .map_err(|error| write_failure("failed to write LZ4 stream", error))?;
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
        .map_err(|error| write_failure("failed to finish LZ4 stream", error.into()))?;
    pending.commit()?;
    control.emit_entry_finished(0, source_path, EntryKind::File, written);
    control.emit_finished(1);
    Ok(Lz4CreateSummary {
        entries: 1,
        file_bytes: written,
    })
}

/// Lists the synthetic single entry of a standalone LZ4 file.
pub fn list_lz4_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<Lz4Entry>, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".lz4")?;
    let size = scan_lz4_file(archive_path, cancel, limits)?;
    Ok(vec![Lz4Entry { name, size }])
}

/// Returns archive-level metadata for a standalone LZ4 file.
pub fn info_lz4_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Lz4Info, RnError> {
    let size = scan_lz4_file(archive_path, cancel, limits)?;
    Ok(Lz4Info {
        entries: 1,
        files: 1,
        file_bytes: size,
    })
}

/// Validates a standalone LZ4 file.
pub fn test_lz4_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Lz4TestSummary, RnError> {
    let size = scan_lz4_file(archive_path, cancel, limits)?;
    Ok(Lz4TestSummary {
        files: 1,
        bytes: size,
    })
}

/// Validates a standalone LZ4 file with selection/progress options.
pub fn test_lz4_file_with_options(
    archive_path: &Path,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Lz4TestSummary, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".lz4")?;
    let size = scan_lz4_file(archive_path, cancel, limits)?;
    let selected = options.selection.matches(Path::new(&name));
    let files = u64::from(selected);
    let bytes = if selected { size } else { 0 };
    options.emit_started(Some(1), Some(size));
    if selected {
        options.emit_entry_started(0, Path::new(&name), EntryKind::File);
        options.emit_entry_finished(0, Path::new(&name), EntryKind::File, size);
    }
    options.emit_finished(files);
    Ok(Lz4TestSummary { files, bytes })
}

/// Extracts a standalone LZ4 file to its synthetic output name.
pub fn extract_lz4_file(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Lz4ExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_lz4_file_with_options(archive_path, destination, &mut options, cancel, limits)
}

/// Extracts a standalone LZ4 file with explicit options.
pub fn extract_lz4_file_with_options(
    archive_path: &Path,
    destination: &Path,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Lz4ExtractSummary, RnError> {
    let (_, safe_path) = single_file::output_name(archive_path, ".lz4")?;
    validate_lz4_frames(archive_path, cancel)?;
    limits.check_memory(LZ4_READER_MEMORY_BYTES)?;
    let file = single_file::open_archive(archive_path, "LZ4")?;
    let reader = Lz4FrameReader::new(BufReader::new(file));
    let (files, bytes) = single_file::extract_reader(
        reader,
        destination,
        &safe_path,
        options,
        cancel,
        limits,
        map_lz4_error,
    )?;
    Ok(Lz4ExtractSummary { files, bytes })
}

fn scan_lz4_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<u64, RnError> {
    validate_lz4_frames(archive_path, cancel)?;
    limits.check_memory(LZ4_READER_MEMORY_BYTES)?;
    let file = single_file::open_archive(archive_path, "LZ4")?;
    single_file::scan_reader(
        Lz4FrameReader::new(BufReader::new(file)),
        cancel,
        limits,
        map_lz4_error,
    )
}

/// Validates every frame marker and block layout before decoding.
///
/// `lz4_flex` decodes concatenated standard frames, but its reader also
/// accepts the legacy magic and reports skippable frames only as a generic
/// error. This profile accepts only standard LZ4 Frame streams and rejects
/// legacy/skippable frames explicitly, including when they follow a valid
/// standard frame.
fn validate_lz4_frames(archive_path: &Path, cancel: &CancelToken) -> Result<(), RnError> {
    let mut file = single_file::open_archive(archive_path, "LZ4")?;
    let file_len = file
        .metadata()
        .map_err(|error| {
            read_failure(
                &format!(
                    "failed to read LZ4 archive metadata '{}'",
                    archive_path.display()
                ),
                error,
            )
        })?
        .len();
    let mut position = 0_u64;
    let mut frames = 0_u64;
    loop {
        cancel.check()?;
        if position == file_len {
            break;
        }
        if position.saturating_add(4) > file_len {
            return Err(corrupt_lz4("truncated LZ4 frame magic"));
        }
        file.seek(SeekFrom::Start(position))
            .map_err(|error| read_failure("failed to seek LZ4 stream", error))?;
        let mut magic_bytes = [0_u8; 4];
        file.read_exact(&mut magic_bytes)
            .map_err(|error| read_failure("failed to read LZ4 frame magic", error))?;
        let magic = u32::from_le_bytes(magic_bytes);
        if magic != LZ4_FRAME_MAGIC {
            return Err(
                if magic == LZ4_LEGACY_MAGIC
                    || (LZ4_SKIPPABLE_MIN..=LZ4_SKIPPABLE_MAX).contains(&magic)
                {
                    RnError::new(
                        ErrorCode::UnsupportedFeature,
                        "only standard LZ4 frames are supported (legacy and skippable frames are rejected)",
                    )
                } else {
                    corrupt_lz4("invalid LZ4 frame magic")
                },
            );
        }
        position += 4;
        if position.saturating_add(3) > file_len {
            return Err(corrupt_lz4("truncated LZ4 frame header"));
        }
        file.seek(SeekFrom::Start(position))
            .map_err(|error| read_failure("failed to seek LZ4 header", error))?;
        let mut flags = [0_u8; 2];
        file.read_exact(&mut flags)
            .map_err(|error| read_failure("failed to read LZ4 frame header", error))?;
        let flg = flags[0];
        let bd = flags[1];
        if flg & 0xC0 != 0x40 || flg & 0x02 != 0 {
            return Err(corrupt_lz4("invalid LZ4 frame flags"));
        }
        if bd & 0x8F != 0 {
            return Err(corrupt_lz4("invalid LZ4 block descriptor"));
        }
        let block_code = (bd & 0x70) >> 4;
        if !(4..=7).contains(&block_code) {
            return Err(unsupported_lz4("unsupported LZ4 block size"));
        }
        let max_block = match block_code {
            4 => 64 * 1024,
            5 => 256 * 1024,
            6 => 1024 * 1024,
            _ => LZ4_BLOCK_BYTES,
        };
        if flg & 0x01 != 0 {
            return Err(unsupported_lz4(
                "LZ4 external dictionaries are not supported",
            ));
        }
        position += 2;
        if flg & 0x08 != 0 {
            if position.saturating_add(8) > file_len {
                return Err(corrupt_lz4("truncated LZ4 content size"));
            }
            position += 8;
        }
        if position.saturating_add(1) > file_len {
            return Err(corrupt_lz4("truncated LZ4 header checksum"));
        }
        position += 1;
        let block_checksums = flg & 0x10 != 0;
        let content_checksum = flg & 0x04 != 0;
        loop {
            cancel.check()?;
            if position.saturating_add(4) > file_len {
                return Err(corrupt_lz4("truncated LZ4 block header"));
            }
            file.seek(SeekFrom::Start(position))
                .map_err(|error| read_failure("failed to seek LZ4 block", error))?;
            let mut size_bytes = [0_u8; 4];
            file.read_exact(&mut size_bytes)
                .map_err(|error| read_failure("failed to read LZ4 block header", error))?;
            let block_word = u32::from_le_bytes(size_bytes);
            position += 4;
            if block_word == 0 {
                break;
            }
            let block_len = u64::from(block_word & 0x7FFF_FFFF);
            if block_len > max_block {
                return Err(corrupt_lz4("LZ4 block exceeds its declared maximum size"));
            }
            let skip = block_len
                .checked_add(u64::from(block_checksums) * 4)
                .ok_or_else(|| limit_error("LZ4 block size overflows"))?;
            position = position
                .checked_add(skip)
                .ok_or_else(|| limit_error("LZ4 block offset overflows"))?;
            if position > file_len {
                return Err(corrupt_lz4("truncated LZ4 block"));
            }
        }
        if content_checksum {
            if position.saturating_add(4) > file_len {
                return Err(corrupt_lz4("truncated LZ4 content checksum"));
            }
            position += 4;
        }
        frames = frames
            .checked_add(1)
            .ok_or_else(|| limit_error("LZ4 frame count overflows"))?;
    }
    if frames == 0 {
        return Err(corrupt_lz4("empty LZ4 stream has no frame"));
    }
    Ok(())
}

fn corrupt_lz4(message: &str) -> RnError {
    RnError::new(ErrorCode::CorruptData, message)
}

fn unsupported_lz4(message: &str) -> RnError {
    unsupported_feature(message)
}

fn unsupported_feature(message: &str) -> RnError {
    RnError::new(ErrorCode::UnsupportedFeature, message)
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
    use super::list_lz4_file;
    use crate::{CancelToken, ErrorCode, Limits};
    use lz4_flex::frame::{BlockMode, BlockSize, FrameEncoder, FrameInfo};
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_lz4(payload: &[u8]) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "rnarchive-lz4-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).expect("create temp directory");
        let path = directory.join("payload.lz4");
        let info = FrameInfo::new()
            .block_size(BlockSize::Max4MB)
            .block_mode(BlockMode::Independent)
            .content_checksum(true)
            .content_size(Some(payload.len() as u64));
        let mut encoder = FrameEncoder::with_frame_info(info, Vec::new());
        encoder.write_all(payload).expect("write LZ4 payload");
        fs::write(&path, encoder.finish().expect("finish LZ4")).expect("write LZ4 file");
        path
    }

    #[test]
    /// Decompressed LZ4 output is bounded by the shared entry-size limit.
    fn list_enforces_size_limits() {
        let path = temp_lz4(&[0_u8; 128]);
        let limits = Limits {
            max_entry_size: 8,
            ..Default::default()
        };
        let error = list_lz4_file(&path, &CancelToken::new(), &limits).unwrap_err();
        assert_eq!(error.code(), ErrorCode::LimitExceeded);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    /// A cancelled read stops before publishing any result.
    fn list_observes_cancellation() {
        let path = temp_lz4(&[7_u8; 128]);
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = list_lz4_file(&path, &cancel, &Limits::default()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Interrupted);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
