// SPDX-License-Identifier: GPL-3.0-or-later

//! Standalone single-file Brotli support.
//!
//! Brotli is a raw RFC 7932 stream with no magic, filename, timestamp or
//! container checksum. Per ADR-0036, only the `.br` filename suffix routes
//! input to this adapter; it is never selected from content sniffing.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use brotli::{CompressorWriter, Decompressor};
use rnarchive_io::{SafePath, TargetDir};

use crate::archive::single_file;
use crate::archive::source::{SourceEntry, collect_sources, validate_output_path};
use crate::operation::{CreateControl, ExtractOptions, TestOptions};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

/// Profile encoder window (`lgwin`); 4 MiB accepted by standard Brotli decoders.
const BROTLI_LGWIN: u32 = 22;
/// Conservative Brotli decoder workspace bound (standard 24-bit maximum window
/// plus stream buffers).
const BROTLI_READER_MEMORY_BYTES: u64 = 16 * 1024 * 1024 + 64 * 1024;
/// Encoder input buffer size passed to `brotli::CompressorWriter`.
const BROTLI_BUFFER_BYTES: usize = 4096;

/// Options controlling standalone Brotli creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrotliCreateOptions {
    /// Brotli quality 0..=9 (the CLI `--level` range).
    pub quality: u8,
}

impl Default for BrotliCreateOptions {
    fn default() -> Self {
        Self { quality: 6 }
    }
}

/// Summary of standalone Brotli creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrotliCreateSummary {
    /// Always one.
    pub entries: u64,
    /// Uncompressed payload bytes.
    pub file_bytes: u64,
}

/// One synthetic entry in a standalone Brotli file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrotliEntry {
    name: String,
    size: u64,
}

impl BrotliEntry {
    /// Returns the synthetic output name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the decompressed payload size.
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// Archive-level summary for standalone Brotli.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrotliInfo {
    /// Always one.
    pub entries: u64,
    /// Always one regular file.
    pub files: u64,
    /// Decompressed payload bytes.
    pub file_bytes: u64,
}

/// Summary of a standalone Brotli integrity test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrotliTestSummary {
    /// One selected file, or zero when selection excludes it.
    pub files: u64,
    /// Decompressed bytes for selected files.
    pub bytes: u64,
}

/// Summary of standalone Brotli extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrotliExtractSummary {
    /// One committed file, or zero when selection excludes it.
    pub files: u64,
    /// Committed payload bytes.
    pub bytes: u64,
}

/// Wraps the Brotli decoder so a successful stream must exhaust the underlying
/// reader. Raw Brotli has no framing marker that would otherwise make trailing
/// data distinguishable from a stream boundary.
struct BrotliReader<R: BufRead> {
    decoder: Option<Decompressor<R>>,
    finished: bool,
}

impl<R: BufRead> BrotliReader<R> {
    fn new(reader: R) -> Self {
        Self {
            decoder: Some(Decompressor::new(reader, BROTLI_BUFFER_BYTES)),
            finished: false,
        }
    }
}

impl<R: BufRead> Read for BrotliReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.finished {
            return Ok(0);
        }
        let count = match self.decoder.as_mut() {
            Some(decoder) => decoder.read(buffer)?,
            None => {
                self.finished = true;
                return Ok(0);
            }
        };
        if count != 0 {
            return Ok(count);
        }
        // A zero read can still leave unconsumed bytes in the Brotli decoder's
        // own lookahead buffer. Probe once; after a completed stream it must
        // return zero without producing output, and then the underlying reader
        // must be at EOF.
        let decoder = self
            .decoder
            .as_mut()
            .ok_or_else(|| io::Error::other("Brotli decoder state is missing"))?;
        let mut probe = [0_u8; 1];
        match decoder.read(&mut probe)? {
            0 => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Brotli stream state is invalid",
                ));
            }
        }
        let mut reader = self
            .decoder
            .take()
            .ok_or_else(|| io::Error::other("Brotli decoder state is missing"))?
            .into_inner();
        if reader.fill_buf()?.is_empty() {
            self.finished = true;
            Ok(0)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing data after Brotli stream",
            ))
        }
    }
}

fn map_brotli_error(error: io::Error) -> RnError {
    match error.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            RnError::new(
                ErrorCode::CorruptData,
                format!("Brotli stream is invalid: {error}"),
            )
        }
        _ => io_failure("failed to read Brotli stream", error),
    }
}

/// Creates a standalone Brotli file containing exactly one regular input file.
pub fn create_brotli_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &BrotliCreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<BrotliCreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_brotli_file_with_control(
        output_path,
        inputs,
        overwrite,
        options,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a standalone Brotli file with progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_brotli_file_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &BrotliCreateOptions,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<BrotliCreateSummary, RnError> {
    if control.encrypt {
        return Err(RnError::usage(
            "standalone Brotli creation does not support encryption",
        ));
    }
    if options.quality > 9 {
        return Err(RnError::usage("Brotli quality must be between 0 and 9"));
    }
    validate_output_path(output_path, inputs)?;
    let sources = collect_sources(inputs, limits)?;
    if sources.len() != 1 || sources[0].kind != EntryKind::File {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "standalone Brotli creation requires exactly one regular file input",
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
    let mut encoder = CompressorWriter::new(
        &mut pending,
        BROTLI_BUFFER_BYTES,
        u32::from(options.quality),
        BROTLI_LGWIN,
    );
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
            .map_err(|error| write_failure("failed to write Brotli stream", error))?;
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
        .map_err(|error| write_failure("failed to finish Brotli stream", error))?;
    pending.commit()?;
    control.emit_entry_finished(0, source_path, EntryKind::File, written);
    control.emit_finished(1);
    Ok(BrotliCreateSummary {
        entries: 1,
        file_bytes: written,
    })
}

/// Lists the synthetic single entry of a standalone Brotli file.
pub fn list_brotli_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<BrotliEntry>, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".br")?;
    let size = scan_brotli_file(archive_path, cancel, limits)?;
    Ok(vec![BrotliEntry { name, size }])
}

/// Returns archive-level metadata for a standalone Brotli file.
pub fn info_brotli_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<BrotliInfo, RnError> {
    let size = scan_brotli_file(archive_path, cancel, limits)?;
    Ok(BrotliInfo {
        entries: 1,
        files: 1,
        file_bytes: size,
    })
}

/// Validates a standalone Brotli file.
pub fn test_brotli_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<BrotliTestSummary, RnError> {
    let size = scan_brotli_file(archive_path, cancel, limits)?;
    Ok(BrotliTestSummary {
        files: 1,
        bytes: size,
    })
}

/// Validates a standalone Brotli file with selection/progress options.
pub fn test_brotli_file_with_options(
    archive_path: &Path,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<BrotliTestSummary, RnError> {
    let (name, _) = single_file::output_name(archive_path, ".br")?;
    let size = scan_brotli_file(archive_path, cancel, limits)?;
    let selected = options.selection.matches(Path::new(&name));
    let files = u64::from(selected);
    let bytes = if selected { size } else { 0 };
    options.emit_started(Some(1), Some(size));
    if selected {
        options.emit_entry_started(0, Path::new(&name), EntryKind::File);
        options.emit_entry_finished(0, Path::new(&name), EntryKind::File, size);
    }
    options.emit_finished(files);
    Ok(BrotliTestSummary { files, bytes })
}

/// Extracts a standalone Brotli file to its synthetic output name.
pub fn extract_brotli_file(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<BrotliExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_brotli_file_with_options(archive_path, destination, &mut options, cancel, limits)
}

/// Extracts a standalone Brotli file with explicit options.
pub fn extract_brotli_file_with_options(
    archive_path: &Path,
    destination: &Path,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<BrotliExtractSummary, RnError> {
    let (_, safe_path) = single_file::output_name(archive_path, ".br")?;
    limits.check_memory(BROTLI_READER_MEMORY_BYTES)?;
    let file = single_file::open_archive(archive_path, "Brotli")?;
    let reader = BrotliReader::new(BufReader::new(file));
    let (files, bytes) = single_file::extract_reader(
        reader,
        destination,
        &safe_path,
        options,
        cancel,
        limits,
        map_brotli_error,
    )?;
    Ok(BrotliExtractSummary { files, bytes })
}

fn scan_brotli_file(
    archive_path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<u64, RnError> {
    limits.check_memory(BROTLI_READER_MEMORY_BYTES)?;
    let file = single_file::open_archive(archive_path, "Brotli")?;
    let reader = BrotliReader::new(BufReader::new(file));
    single_file::scan_reader(reader, cancel, limits, map_brotli_error)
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
    use super::list_brotli_file;
    use crate::{CancelToken, ErrorCode, Limits};
    use brotli::CompressorWriter;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_brotli(payload: &[u8]) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "rnarchive-brotli-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).expect("create temp directory");
        let path = directory.join("payload.br");
        let mut encoder = CompressorWriter::new(Vec::new(), 4096, 6, 22);
        encoder.write_all(payload).expect("write Brotli payload");
        fs::write(&path, encoder.finish().expect("finish Brotli")).expect("write Brotli file");
        path
    }

    #[test]
    /// Decompressed Brotli output is bounded by the shared entry-size limit.
    fn list_enforces_size_limits() {
        let path = temp_brotli(&[0_u8; 128]);
        let limits = Limits {
            max_entry_size: 8,
            ..Default::default()
        };
        let error = list_brotli_file(&path, &CancelToken::new(), &limits).unwrap_err();
        assert_eq!(error.code(), ErrorCode::LimitExceeded);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    /// A cancelled read stops before publishing any result.
    fn list_observes_cancellation() {
        let path = temp_brotli(&[7_u8; 128]);
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = list_brotli_file(&path, &cancel, &Limits::default()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Interrupted);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
