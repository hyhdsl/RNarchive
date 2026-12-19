// SPDX-License-Identifier: GPL-3.0-or-later

//! XZ container framing for the Stage 3 CRC64/XZ technical line.
//!
//! This module owns stream/block headers, check fields, block padding, index
//! and footer framing. LZMA2/filter compression itself is delegated to
//! `lzma-rust2`'s public writer primitives; no fork or private API is used.
//! Checks use the project kernels (`rnarchive-kernels` CRC32/CRC64) and
//! RustCrypto SHA-256. `tar.xz` production reads/writes use this container
//! layer; old `lzma-rust2` XZ readers/writers remain only as differential test
//! references.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use lzma_rust2::filter::bcj::{BcjReader, BcjWriter};
use lzma_rust2::filter::delta::{DeltaReader, DeltaWriter};
use lzma_rust2::{
    FilterConfig, FilterType, Lzma2Options, Lzma2Reader, Lzma2ReaderMt, Lzma2Writer, Lzma2WriterMt,
    LzmaOptions, lzma2_get_memory_usage,
};
use rnarchive_kernels::{Crc32, Crc64, crc32};
use sha2::{Digest, Sha256};

use crate::{CancelToken, ErrorCode, Limits, RnError};

const XZ_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const XZ_FOOTER_MAGIC: [u8; 2] = [0x59, 0x5A];
const STREAM_FLAGS: [u8; 2] = [0x00, 0x00];

/// XZ integrity check type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XzCheck {
    /// No check bytes.
    None,
    /// IEEE CRC-32, four little-endian bytes.
    Crc32,
    /// CRC-64/XZ, eight little-endian bytes.
    Crc64,
    /// SHA-256, 32 bytes.
    Sha256,
}

impl XzCheck {
    /// Returns the XZ stream-flags byte.
    pub const fn id(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::Crc32 => 0x01,
            Self::Crc64 => 0x04,
            Self::Sha256 => 0x0A,
        }
    }

    /// Returns the check-field size in bytes.
    pub const fn size(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32 => 4,
            Self::Crc64 => 8,
            Self::Sha256 => 32,
        }
    }

    fn from_id(id: u8) -> io::Result<Self> {
        match id {
            0x00 => Ok(Self::None),
            0x01 => Ok(Self::Crc32),
            0x04 => Ok(Self::Crc64),
            0x0A => Ok(Self::Sha256),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported XZ check type",
            )),
        }
    }
}

/// Options for the XZ writer.
#[derive(Debug, Clone)]
pub struct XzWriteOptions {
    /// Check type written in stream flags and after each block.
    pub check: XzCheck,
    /// Pre-filters in header order; the terminating LZMA2 filter is appended.
    pub filters: Vec<FilterConfig>,
    /// LZMA2 encoder options.
    pub lzma: Lzma2Options,
    /// Optional uncompressed block size; `None` writes one block per stream.
    pub block_size: Option<u64>,
    /// LZMA2 compression worker threads (1..=256).
    pub threads: u32,
}

impl Default for XzWriteOptions {
    fn default() -> Self {
        Self::with_preset(6)
    }
}

impl XzWriteOptions {
    /// Creates options with the given LZMA preset and CRC64 check.
    pub fn with_preset(preset: u32) -> Self {
        Self {
            check: XzCheck::Crc64,
            filters: Vec::new(),
            lzma: Lzma2Options::with_preset(preset),
            block_size: None,
            threads: 1,
        }
    }
}

/// Streaming XZ writer backed by project container framing and lzma-rust2
/// public LZMA2/filter writers.
///
/// Blocks are split at `XzWriteOptions::block_size` when set. The API is
/// intentionally separate from `lzma_rust2::XzWriter` until the container pair
/// passes differential and reference-tool validation.
pub struct XzWriter<W: Write> {
    inner: Option<W>,
    chain: Option<FilterWriter<W>>,
    options: XzWriteOptions,
    checksum: Checksum,
    header_written: bool,
    block_header_size: u64,
    block_uncompressed: u64,
    index_records: Vec<(u64, u64)>,
    finished: bool,
}

impl<W: Write> XzWriter<W> {
    /// Creates a new streaming XZ writer.
    pub fn new(inner: W, options: XzWriteOptions) -> Result<Self, RnError> {
        validate_options(&options)?;
        let checksum = Checksum::new(options.check);
        Ok(Self {
            inner: Some(inner),
            chain: None,
            options,
            checksum,
            header_written: false,
            block_header_size: 0,
            block_uncompressed: 0,
            index_records: Vec::new(),
            finished: false,
        })
    }

    /// Writes uncompressed data, reporting errors through the crate error type.
    pub fn write_data(&mut self, data: &[u8]) -> Result<(), RnError> {
        if self.finished {
            return Err(RnError::new(
                ErrorCode::InternalError,
                "XZ writer is already finished",
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        self.ensure_header()?;
        if self.chain.is_none() {
            self.start_block()?;
        }
        let mut remaining = data;
        while !remaining.is_empty() {
            if self.chain.is_none() {
                self.start_block()?;
            }
            let limit = match self.options.block_size {
                Some(size) => usize::try_from(size.saturating_sub(self.block_uncompressed))
                    .unwrap_or(usize::MAX)
                    .min(remaining.len()),
                None => remaining.len(),
            };
            let chunk = &remaining[..limit];
            let chain = self.chain.as_mut().ok_or_else(|| {
                RnError::new(ErrorCode::InternalError, "XZ writer chain is missing")
            })?;
            chain.write_all(chunk).map_err(|error| {
                RnError::new(
                    ErrorCode::IoError,
                    format!("failed to write XZ block data: {error}"),
                )
            })?;
            self.checksum.update(chunk);
            self.block_uncompressed = self
                .block_uncompressed
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| RnError::new(ErrorCode::LimitExceeded, "XZ input size overflows"))?;
            remaining = &remaining[limit..];
            if self
                .options
                .block_size
                .is_some_and(|size| self.block_uncompressed >= size)
            {
                self.finish_block()?;
            }
        }
        Ok(())
    }

    /// Flushes the stream, block check, index and footer and returns the inner
    /// writer.
    pub fn finish(mut self) -> Result<W, RnError> {
        if self.finished {
            return Err(RnError::new(
                ErrorCode::InternalError,
                "XZ writer is already finished",
            ));
        }
        self.finished = true;
        self.ensure_header()?;

        self.finish_block()?;
        let mut output = self
            .inner
            .take()
            .ok_or_else(|| RnError::new(ErrorCode::InternalError, "XZ inner writer is missing"))?;

        write_index(&mut output, &self.index_records, self.options.check)?;
        write_footer(&mut output, &self.index_records, self.options.check)?;
        Ok(output)
    }

    fn finish_block(&mut self) -> Result<(), RnError> {
        let Some(chain) = self.chain.take() else {
            return Ok(());
        };
        let counting = chain.finish()?;
        let compressed = counting.count;
        let mut output = counting.inner;
        let check = self.checksum.finalize();
        let content_size = self
            .block_header_size
            .checked_add(compressed)
            .and_then(|value| value.checked_add(check.len() as u64))
            .ok_or_else(|| RnError::new(ErrorCode::LimitExceeded, "XZ block size overflows"))?;
        let padding = (4 - (content_size % 4)) % 4;
        output
            .write_all(&[0_u8; 3][..padding as usize])
            .map_err(|error| {
                RnError::new(
                    ErrorCode::IoError,
                    format!("failed to write XZ block padding: {error}"),
                )
            })?;
        output.write_all(&check).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to write XZ block check: {error}"),
            )
        })?;
        self.index_records
            .push((content_size, self.block_uncompressed));
        self.inner = Some(output);
        self.block_uncompressed = 0;
        Ok(())
    }

    fn ensure_header(&mut self) -> Result<(), RnError> {
        if self.header_written {
            return Ok(());
        }
        let output = self
            .inner
            .as_mut()
            .ok_or_else(|| RnError::new(ErrorCode::InternalError, "XZ inner writer is missing"))?;
        write_stream_header(output, self.options.check)?;
        self.header_written = true;
        Ok(())
    }

    fn start_block(&mut self) -> Result<(), RnError> {
        let filters = all_filters(&self.options);
        let dict_size = self.options.lzma.lzma_options.dict_size;
        let header = block_header(&filters, dict_size)?;
        {
            let output = self.inner.as_mut().ok_or_else(|| {
                RnError::new(ErrorCode::InternalError, "XZ inner writer is missing")
            })?;
            output.write_all(&header).map_err(|error| {
                RnError::new(
                    ErrorCode::IoError,
                    format!("failed to write XZ block header: {error}"),
                )
            })?;
        }
        self.block_header_size = header.len() as u64;
        self.block_uncompressed = 0;
        self.checksum = Checksum::new(self.options.check);
        let inner = self
            .inner
            .take()
            .ok_or_else(|| RnError::new(ErrorCode::InternalError, "XZ inner writer is missing"))?;
        let chain = FilterWriter::create(
            CountingWriter::new(inner),
            &filters,
            &self.options.lzma.lzma_options,
            self.options.threads,
        )?;
        self.chain = Some(chain);
        Ok(())
    }
}

impl<W: Write> Write for XzWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.write_data(buffer)
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(chain) = self.chain.as_mut() {
            chain.flush()?;
        }
        Ok(())
    }
}

/// Writer-chain state mirroring the public lzma-rust2 filter writers.
enum FilterWriter<W: Write> {
    Counting(CountingWriter<W>),
    Lzma2(Box<Lzma2Writer<Box<FilterWriter<W>>>>),
    Lzma2Mt(Box<Lzma2WriterMt<Box<FilterWriter<W>>>>),
    Delta(Box<DeltaWriter<Box<FilterWriter<W>>>>),
    Bcj(Box<BcjWriter<Box<FilterWriter<W>>>>),
}

impl<W: Write> FilterWriter<W> {
    fn create(
        inner: CountingWriter<W>,
        filters: &[FilterConfig],
        lzma: &LzmaOptions,
        threads: u32,
    ) -> Result<Self, RnError> {
        let mut chain = Self::Counting(inner);
        for config in filters.iter().rev() {
            chain = match config.filter_type {
                FilterType::Delta => Self::Delta(Box::new(DeltaWriter::new(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjX86 => Self::Bcj(Box::new(BcjWriter::new_x86(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjPpc => Self::Bcj(Box::new(BcjWriter::new_ppc(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjIa64 => Self::Bcj(Box::new(BcjWriter::new_ia64(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjArm => Self::Bcj(Box::new(BcjWriter::new_arm(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjArmThumb => Self::Bcj(Box::new(BcjWriter::new_arm_thumb(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjSparc => Self::Bcj(Box::new(BcjWriter::new_sparc(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjArm64 => Self::Bcj(Box::new(BcjWriter::new_arm64(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjRiscv => Self::Bcj(Box::new(BcjWriter::new_riscv(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::Lzma2 if threads > 1 => {
                    let mut options = Lzma2Options {
                        lzma_options: lzma.clone(),
                        ..Default::default()
                    };
                    options.chunk_size = NonZeroU64::new(u64::from(lzma.dict_size));
                    Self::Lzma2Mt(Box::new(
                        Lzma2WriterMt::new(Box::new(chain), options, threads).map_err(|error| {
                            RnError::new(
                                ErrorCode::IoError,
                                format!("failed to create XZ LZMA2 MT writer: {error}"),
                            )
                        })?,
                    ))
                }
                FilterType::Lzma2 => Self::Lzma2(Box::new(Lzma2Writer::new(
                    Box::new(chain),
                    Lzma2Options {
                        lzma_options: lzma.clone(),
                        ..Default::default()
                    },
                ))),
            };
        }
        Ok(chain)
    }

    fn finish(self) -> Result<CountingWriter<W>, RnError> {
        match self {
            Self::Counting(writer) => Ok(writer),
            Self::Lzma2(writer) => {
                let inner = writer.finish().map_err(|error| {
                    RnError::new(
                        ErrorCode::IoError,
                        format!("failed to finish XZ LZMA2 stream: {error}"),
                    )
                })?;
                (*inner).finish()
            }
            Self::Lzma2Mt(writer) => {
                let inner = writer.finish().map_err(|error| {
                    RnError::new(
                        ErrorCode::IoError,
                        format!("failed to finish XZ LZMA2 MT stream: {error}"),
                    )
                })?;
                (*inner).finish()
            }
            Self::Delta(writer) => {
                let inner = writer.into_inner();
                (*inner).finish()
            }
            Self::Bcj(writer) => {
                let inner = writer.finish().map_err(|error| {
                    RnError::new(
                        ErrorCode::IoError,
                        format!("failed to finish XZ BCJ filter: {error}"),
                    )
                })?;
                (*inner).finish()
            }
        }
    }
}

impl<W: Write> Write for FilterWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Counting(writer) => writer.write(buffer),
            Self::Lzma2(writer) => writer.write(buffer),
            Self::Lzma2Mt(writer) => writer.write(buffer),
            Self::Delta(writer) => writer.write(buffer),
            Self::Bcj(writer) => writer.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Counting(writer) => writer.flush(),
            Self::Lzma2(writer) => writer.flush(),
            Self::Lzma2Mt(writer) => writer.flush(),
            Self::Delta(writer) => writer.flush(),
            Self::Bcj(writer) => writer.flush(),
        }
    }
}

struct CountingWriter<W> {
    inner: W,
    count: u64,
}

impl<W> CountingWriter<W> {
    fn new(inner: W) -> Self {
        Self { inner, count: 0 }
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buffer)?;
        self.count = self.count.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

enum Checksum {
    None,
    Crc32(Crc32),
    Crc64(Crc64),
    Sha256(Sha256),
}

impl Checksum {
    fn new(check: XzCheck) -> Self {
        match check {
            XzCheck::None => Self::None,
            XzCheck::Crc32 => Self::Crc32(Crc32::new()),
            XzCheck::Crc64 => Self::Crc64(Crc64::new()),
            XzCheck::Sha256 => Self::Sha256(Sha256::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::None => {}
            Self::Crc32(crc) => crc.update(data),
            Self::Crc64(crc) => crc.update(data),
            Self::Sha256(sha) => sha.update(data),
        }
    }

    fn finalize(&mut self) -> Vec<u8> {
        match std::mem::replace(self, Self::None) {
            Self::None => Vec::new(),
            Self::Crc32(crc) => crc.finalize().to_le_bytes().to_vec(),
            Self::Crc64(crc) => crc.finalize().to_le_bytes().to_vec(),
            Self::Sha256(sha) => sha.finalize().to_vec(),
        }
    }
}

fn validate_options(options: &XzWriteOptions) -> Result<(), RnError> {
    if options.block_size == Some(0) {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "XZ block size must be greater than zero",
        ));
    }
    if !(1..=256).contains(&options.threads) {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "XZ worker threads must be between 1 and 256",
        ));
    }
    if options.filters.len() > 3 {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "XZ supports at most three pre-filters plus LZMA2",
        ));
    }
    for filter in &options.filters {
        match filter.filter_type {
            FilterType::Lzma2 => {
                return Err(RnError::new(
                    ErrorCode::UsageError,
                    "XZ pre-filter list must not contain LZMA2",
                ));
            }
            FilterType::Delta if !(1..=256).contains(&filter.property) => {
                return Err(RnError::new(
                    ErrorCode::UsageError,
                    "XZ Delta distance must be between 1 and 256",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn all_filters(options: &XzWriteOptions) -> Vec<FilterConfig> {
    let mut filters = options.filters.clone();
    filters.push(FilterConfig {
        filter_type: FilterType::Lzma2,
        property: options.lzma.lzma_options.dict_size,
    });
    filters
}

fn block_header(filters: &[FilterConfig], dict_size: u32) -> Result<Vec<u8>, RnError> {
    let mut data = Vec::new();
    data.push((filters.len() - 1) as u8);
    for filter in filters {
        let id = match filter.filter_type {
            FilterType::Delta => 0x03,
            FilterType::BcjX86 => 0x04,
            FilterType::BcjPpc => 0x05,
            FilterType::BcjIa64 => 0x06,
            FilterType::BcjArm => 0x07,
            FilterType::BcjArmThumb => 0x08,
            FilterType::BcjSparc => 0x09,
            FilterType::BcjArm64 => 0x0A,
            FilterType::BcjRiscv => 0x0B,
            FilterType::Lzma2 => 0x21,
        };
        encode_vli(id, &mut data);
        match filter.filter_type {
            FilterType::Delta => {
                encode_vli(1, &mut data);
                data.push((filter.property - 1) as u8);
            }
            FilterType::BcjX86
            | FilterType::BcjPpc
            | FilterType::BcjIa64
            | FilterType::BcjArm
            | FilterType::BcjArmThumb
            | FilterType::BcjSparc
            | FilterType::BcjArm64
            | FilterType::BcjRiscv => {
                if filter.property == 0 {
                    encode_vli(0, &mut data);
                } else {
                    encode_vli(4, &mut data);
                    data.extend_from_slice(&filter.property.to_le_bytes());
                }
            }
            FilterType::Lzma2 => {
                encode_vli(1, &mut data);
                data.push(encode_lzma2_dict_size(dict_size)?);
            }
        }
    }
    let total = 1 + data.len() + 4;
    let header_size = total.div_ceil(4) * 4;
    let size_byte = (header_size / 4 - 1) as u8;
    let padding = header_size - 1 - data.len() - 4;
    let mut crc_input = Vec::with_capacity(header_size - 4);
    crc_input.push(size_byte);
    crc_input.extend_from_slice(&data);
    crc_input.resize(crc_input.len() + padding, 0);
    let crc = crc32(&crc_input);
    let mut header = crc_input;
    header.extend_from_slice(&crc.to_le_bytes());
    Ok(header)
}

fn write_stream_header<W: Write>(writer: &mut W, check: XzCheck) -> Result<(), RnError> {
    let mut flags = STREAM_FLAGS;
    flags[1] = check.id();
    writer.write_all(&XZ_MAGIC).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to write XZ header: {error}"),
        )
    })?;
    writer.write_all(&flags).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to write XZ flags: {error}"),
        )
    })?;
    writer
        .write_all(&crc32(&flags).to_le_bytes())
        .map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to write XZ header CRC: {error}"),
            )
        })
}

fn write_index<W: Write>(
    writer: &mut W,
    records: &[(u64, u64)],
    check: XzCheck,
) -> Result<(), RnError> {
    let mut data = Vec::new();
    encode_vli(records.len() as u64, &mut data);
    for &(unpadded, uncompressed) in records {
        encode_vli(unpadded, &mut data);
        encode_vli(uncompressed, &mut data);
    }
    let padding = (4 - ((1 + data.len()) % 4)) % 4;
    let mut crc_input = Vec::with_capacity(1 + data.len() + padding);
    crc_input.push(0);
    crc_input.extend_from_slice(&data);
    crc_input.resize(crc_input.len() + padding, 0);
    let crc = crc32(&crc_input);
    writer.write_all(&crc_input).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to write XZ index: {error}"),
        )
    })?;
    writer.write_all(&crc.to_le_bytes()).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to write XZ index CRC: {error}"),
        )
    })?;
    let _ = check;
    Ok(())
}

fn write_footer<W: Write>(
    writer: &mut W,
    records: &[(u64, u64)],
    check: XzCheck,
) -> Result<(), RnError> {
    let mut index_size = 1 + vli_len(records.len() as u64);
    for &(unpadded, uncompressed) in records {
        index_size += vli_len(unpadded) + vli_len(uncompressed);
    }
    index_size += (4 - (index_size % 4)) % 4;
    index_size += 4;
    let backward_size = ((index_size / 4) - 1) as u32;
    let mut flags = STREAM_FLAGS;
    flags[1] = check.id();
    let mut crc_input = Vec::with_capacity(6);
    crc_input.extend_from_slice(&backward_size.to_le_bytes());
    crc_input.extend_from_slice(&flags);
    writer
        .write_all(&crc32(&crc_input).to_le_bytes())
        .map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to write XZ footer CRC: {error}"),
            )
        })?;
    writer
        .write_all(&backward_size.to_le_bytes())
        .map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to write XZ footer size: {error}"),
            )
        })?;
    writer.write_all(&flags).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to write XZ footer flags: {error}"),
        )
    })?;
    writer.write_all(&XZ_FOOTER_MAGIC).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to write XZ footer magic: {error}"),
        )
    })
}

fn encode_vli(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn vli_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

fn encode_lzma2_dict_size(dict_size: u32) -> Result<u8, RnError> {
    if dict_size < 4096 {
        return Err(RnError::new(
            ErrorCode::UsageError,
            "XZ LZMA2 dictionary size is too small",
        ));
    }
    if dict_size == u32::MAX {
        return Ok(40);
    }
    for prop in 0_u8..40 {
        let base = 2 | u32::from(prop & 1);
        let size = base << (prop / 2 + 11);
        if size >= dict_size {
            return Ok(prop);
        }
    }
    Err(RnError::new(
        ErrorCode::UsageError,
        "XZ LZMA2 dictionary size is too large",
    ))
}

/// Buffered reader shared by the container parser and an optional
/// multi-threaded LZMA2 decoder. The compressed-byte count lets the container
/// recover block boundaries without unwrapping the decoder chain.
struct SharedReader<R> {
    inner: Arc<Mutex<BufReader<R>>>,
    count: Arc<AtomicU64>,
}

impl<R> Clone for SharedReader<R> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            count: Arc::clone(&self.count),
        }
    }
}

impl<R: Read> SharedReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BufReader::new(inner))),
            count: Arc::new(AtomicU64::new(0)),
        }
    }

    fn read_count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    fn peek_byte(&self) -> io::Result<Option<u8>> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("XZ shared reader lock is poisoned"))?;
        let buffer = inner.fill_buf()?;
        Ok(buffer.first().copied())
    }

    fn consume_byte(&self) -> io::Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("XZ shared reader lock is poisoned"))?;
        inner.consume(1);
        Ok(())
    }
}

impl<R: Read> Read for SharedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("XZ shared reader lock is poisoned"))?;
        let count = inner.read(buffer)?;
        self.count.fetch_add(count as u64, Ordering::Relaxed);
        Ok(count)
    }
}

/// Streaming XZ reader using project checks and lzma-rust2 public decoders.
pub struct XzReader<R: Read> {
    inner: SharedReader<R>,
    block: Option<FilterReader<R>>,
    state: ReaderState,
    check: XzCheck,
    checksum: Checksum,
    index_records: Vec<(u64, u64)>,
    block_header_size: u64,
    block_uncompressed: u64,
    block_read_start: u64,
    expected_compressed: Option<u64>,
    expected_uncompressed: Option<u64>,
    allow_multiple_streams: bool,
    mem_limit_kb: u32,
    threads: u32,
    cancel: CancelToken,
    finished: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReaderState {
    StreamHeader,
    BlockStart,
    InterStream,
    Finished,
}

impl<R: Read> XzReader<R> {
    /// Creates an XZ reader with the project memory budget and cancellation
    /// token. Parsing starts lazily on the first read.
    pub fn new(
        inner: R,
        limits: &Limits,
        allow_multiple_streams: bool,
        cancel: &CancelToken,
    ) -> Self {
        let mem_limit_kb = u32::try_from(limits.max_memory_bytes / 1024)
            .unwrap_or(u32::MAX - 1)
            .min(u32::MAX - 1);
        Self {
            inner: SharedReader::new(inner),
            block: None,
            state: ReaderState::StreamHeader,
            check: XzCheck::Crc64,
            checksum: Checksum::None,
            index_records: Vec::new(),
            block_header_size: 0,
            block_uncompressed: 0,
            block_read_start: 0,
            expected_compressed: None,
            expected_uncompressed: None,
            allow_multiple_streams,
            mem_limit_kb,
            threads: 1,
            cancel: cancel.clone(),
            finished: false,
        }
    }

    /// Sets the LZMA2 decoder worker count (clamped to 1..=256).
    pub fn with_threads(mut self, threads: u32) -> Self {
        self.threads = threads.clamp(1, 256);
        self
    }

    /// Reads decoded bytes and maps XZ errors to stable crate error codes.
    pub fn read_data(&mut self, buffer: &mut [u8]) -> Result<usize, RnError> {
        self.read_inner(buffer).map_err(map_reader_error)
    }

    fn read_inner(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.finished {
            return Ok(0);
        }
        loop {
            self.cancel
                .check()
                .map_err(|error| io::Error::new(io::ErrorKind::Interrupted, error.to_string()))?;
            if let Some(block) = self.block.as_mut() {
                let count = block.read(buffer)?;
                if count > 0 {
                    self.checksum.update(&buffer[..count]);
                    self.block_uncompressed = self
                        .block_uncompressed
                        .checked_add(count as u64)
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "XZ output size overflows")
                        })?;
                    return Ok(count);
                }
                self.finish_block()?;
                continue;
            }
            match self.state {
                ReaderState::StreamHeader => {
                    self.parse_stream_header()?;
                    self.state = ReaderState::BlockStart;
                }
                ReaderState::BlockStart => {
                    let first = self.read_byte()?;
                    if first == 0 {
                        self.parse_index_and_footer()?;
                        self.state = ReaderState::InterStream;
                    } else {
                        self.start_block(first)?;
                    }
                }
                ReaderState::InterStream => {
                    if self.finish_after_stream()? {
                        self.finished = true;
                        self.state = ReaderState::Finished;
                        return Ok(0);
                    }
                    self.state = ReaderState::StreamHeader;
                }
                ReaderState::Finished => return Ok(0),
            }
        }
    }

    fn parse_stream_header(&mut self) -> io::Result<()> {
        let mut header = [0_u8; 12];
        self.read_required(&mut header)?;
        if header[..6] != XZ_MAGIC {
            return Err(corrupt_io("invalid XZ stream header magic"));
        }
        if header[6] != 0 {
            return Err(corrupt_io("reserved XZ stream flags are set"));
        }
        let check = XzCheck::from_id(header[7])?;
        let expected = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        if crc32(&header[6..8]) != expected {
            return Err(corrupt_io("XZ stream header CRC32 mismatch"));
        }
        self.check = check;
        self.checksum = Checksum::None;
        self.index_records.clear();
        Ok(())
    }

    fn start_block(&mut self, first_size_byte: u8) -> io::Result<()> {
        let header_size = (usize::from(first_size_byte) + 1) * 4;
        let mut header = vec![0_u8; header_size];
        header[0] = first_size_byte;
        self.read_required(&mut header[1..])?;
        let crc_offset = header_size - 4;
        let expected = u32::from_le_bytes([
            header[crc_offset],
            header[crc_offset + 1],
            header[crc_offset + 2],
            header[crc_offset + 3],
        ]);
        if crc32(&header[..crc_offset]) != expected {
            return Err(corrupt_io("XZ block header CRC32 mismatch"));
        }
        let (filters, compressed, uncompressed) = parse_block_header(&header[1..crc_offset])?;
        self.block_read_start = self.inner.read_count();
        let chain = FilterReader::create(
            self.inner.clone(),
            &filters,
            self.mem_limit_kb,
            self.threads,
        )?;
        self.block = Some(chain);
        self.block_header_size = header_size as u64;
        self.block_uncompressed = 0;
        self.expected_compressed = compressed;
        self.expected_uncompressed = uncompressed;
        self.checksum = Checksum::new(self.check);
        Ok(())
    }

    fn finish_block(&mut self) -> io::Result<()> {
        let chain = self
            .block
            .take()
            .ok_or_else(|| io::Error::other("XZ block is missing"))?;
        drop(chain);
        let compressed = self
            .inner
            .read_count()
            .checked_sub(self.block_read_start)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "XZ block count underflow")
            })?;
        let check_size = self.check.size() as u64;
        let content_size = self
            .block_header_size
            .checked_add(compressed)
            .and_then(|value| value.checked_add(check_size))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "XZ block size overflows"))?;
        let padding = (4 - (content_size % 4)) % 4;
        let mut padding_bytes = [0_u8; 3];
        self.inner
            .read_exact(&mut padding_bytes[..padding as usize])
            .map_err(|error| truncated_io("XZ block padding", error))?;
        if padding_bytes[..padding as usize]
            .iter()
            .any(|&byte| byte != 0)
        {
            return Err(corrupt_io("XZ block padding is not zero"));
        }
        let mut check_bytes = [0_u8; 32];
        self.inner
            .read_exact(&mut check_bytes[..check_size as usize])
            .map_err(|error| truncated_io("XZ block check", error))?;
        let actual = self.checksum.finalize();
        if actual != check_bytes[..check_size as usize] {
            return Err(corrupt_io("XZ block check mismatch"));
        }
        if self
            .expected_compressed
            .is_some_and(|expected| expected != compressed)
        {
            return Err(corrupt_io("XZ block compressed size does not match header"));
        }
        if self
            .expected_uncompressed
            .is_some_and(|expected| expected != self.block_uncompressed)
        {
            return Err(corrupt_io(
                "XZ block uncompressed size does not match header",
            ));
        }
        self.index_records
            .push((content_size, self.block_uncompressed));
        self.block_uncompressed = 0;
        Ok(())
    }

    fn parse_index_and_footer(&mut self) -> io::Result<()> {
        let mut index = Vec::new();
        index.push(0_u8);
        let count = self.read_vli_into(&mut index)?;
        if count != self.index_records.len() as u64 {
            return Err(corrupt_io("XZ index record count does not match blocks"));
        }
        let expected_records = self.index_records.clone();
        for &(expected_unpadded, expected_uncompressed) in &expected_records {
            let unpadded = self.read_vli_into(&mut index)?;
            let uncompressed = self.read_vli_into(&mut index)?;
            if unpadded != expected_unpadded || uncompressed != expected_uncompressed {
                return Err(corrupt_io("XZ index record does not match block"));
            }
        }
        let padding = (4 - (index.len() % 4)) % 4;
        let mut padding_bytes = [0_u8; 3];
        self.read_required(&mut padding_bytes[..padding])?;
        if padding_bytes[..padding].iter().any(|&byte| byte != 0) {
            return Err(corrupt_io("XZ index padding is not zero"));
        }
        index.extend_from_slice(&padding_bytes[..padding]);
        let mut crc_bytes = [0_u8; 4];
        self.read_required(&mut crc_bytes)?;
        let expected_crc = u32::from_le_bytes(crc_bytes);
        if crc32(&index) != expected_crc {
            return Err(corrupt_io("XZ index CRC32 mismatch"));
        }
        let index_size = index.len() as u64 + 4;
        let mut footer = [0_u8; 12];
        self.read_required(&mut footer)?;
        if footer[10..12] != XZ_FOOTER_MAGIC {
            return Err(corrupt_io("invalid XZ stream footer magic"));
        }
        if footer[8] != 0 {
            return Err(corrupt_io("reserved XZ footer flags are set"));
        }
        if XzCheck::from_id(footer[9])? != self.check {
            return Err(corrupt_io("XZ footer check type does not match header"));
        }
        let expected_footer_crc = u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]);
        if crc32(&footer[4..10]) != expected_footer_crc {
            return Err(corrupt_io("XZ footer CRC32 mismatch"));
        }
        let backward_size = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
        let expected_index_size = (u64::from(backward_size) + 1) * 4;
        if expected_index_size != index_size {
            return Err(corrupt_io("XZ footer index size is inconsistent"));
        }
        self.index_records.clear();
        Ok(())
    }

    fn finish_after_stream(&mut self) -> io::Result<bool> {
        let mut zeros = 0_u64;
        loop {
            let Some(byte) = self.inner.peek_byte()? else {
                if !zeros.is_multiple_of(4) {
                    return Err(corrupt_io("XZ stream padding is not a multiple of four"));
                }
                return Ok(true);
            };
            if byte == 0 {
                self.inner.consume_byte()?;
                zeros = zeros.checked_add(1).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "XZ padding overflows")
                })?;
                continue;
            }
            if !zeros.is_multiple_of(4) {
                return Err(corrupt_io("XZ stream padding is not a multiple of four"));
            }
            if !self.allow_multiple_streams {
                return Err(corrupt_io("trailing data after XZ stream"));
            }
            return Ok(false);
        }
    }

    fn read_byte(&mut self) -> io::Result<u8> {
        let mut byte = [0_u8; 1];
        self.read_required(&mut byte)?;
        Ok(byte[0])
    }

    fn read_required(&mut self, buffer: &mut [u8]) -> io::Result<()> {
        self.inner
            .read_exact(buffer)
            .map_err(|error| truncated_io("XZ stream", error))
    }

    fn read_vli_into(&mut self, output: &mut Vec<u8>) -> io::Result<u64> {
        let mut value = 0_u64;
        let mut shift = 0_u32;
        for _ in 0..9 {
            let byte = self.read_byte()?;
            output.push(byte);
            value |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err(corrupt_io("XZ variable-length integer is too long"))
    }
}

impl<R: Read> Read for XzReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.read_inner(buffer)
    }
}

/// Decodes a variable-length integer from a block header slice.
fn decode_vli(data: &[u8], offset: &mut usize) -> io::Result<u64> {
    let mut value = 0_u64;
    let mut shift = 0_u32;
    for _ in 0..9 {
        let Some(&byte) = data.get(*offset) else {
            return Err(corrupt_io("truncated XZ block header"));
        };
        *offset += 1;
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(corrupt_io("XZ block variable-length integer is too long"))
}

fn parse_block_header(data: &[u8]) -> io::Result<(Vec<FilterConfig>, Option<u64>, Option<u64>)> {
    let Some(&flags) = data.first() else {
        return Err(corrupt_io("XZ block header is empty"));
    };
    if flags & 0x3C != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "reserved XZ block flag bits are set",
        ));
    }
    let filter_count = usize::from(flags & 0x03) + 1;
    let mut offset = 1;
    let compressed = if flags & 0x40 != 0 {
        Some(decode_vli(data, &mut offset)?)
    } else {
        None
    };
    let uncompressed = if flags & 0x80 != 0 {
        Some(decode_vli(data, &mut offset)?)
    } else {
        None
    };
    let mut filters: Vec<FilterConfig> = Vec::with_capacity(filter_count);
    for index in 0..filter_count {
        let id = decode_vli(data, &mut offset)?;
        let filter_type = match id {
            0x03 => FilterType::Delta,
            0x04 => FilterType::BcjX86,
            0x05 => FilterType::BcjPpc,
            0x06 => FilterType::BcjIa64,
            0x07 => FilterType::BcjArm,
            0x08 => FilterType::BcjArmThumb,
            0x09 => FilterType::BcjSparc,
            0x0A => FilterType::BcjArm64,
            0x0B => FilterType::BcjRiscv,
            0x21 => FilterType::Lzma2,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unsupported XZ block filter",
                ));
            }
        };
        let property_size = usize::try_from(decode_vli(data, &mut offset)?)
            .map_err(|_| corrupt_io("XZ filter properties size overflows"))?;
        let end = offset
            .checked_add(property_size)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| corrupt_io("truncated XZ filter properties"))?;
        let properties = &data[offset..end];
        offset = end;
        let property = match filter_type {
            FilterType::Delta => {
                if properties.len() != 1 {
                    return Err(corrupt_io("invalid XZ Delta properties size"));
                }
                u32::from(properties[0]) + 1
            }
            FilterType::BcjX86
            | FilterType::BcjPpc
            | FilterType::BcjIa64
            | FilterType::BcjArm
            | FilterType::BcjArmThumb
            | FilterType::BcjSparc
            | FilterType::BcjArm64
            | FilterType::BcjRiscv => match properties.len() {
                0 => 0,
                4 => {
                    let value = u32::from_le_bytes([
                        properties[0],
                        properties[1],
                        properties[2],
                        properties[3],
                    ]);
                    if !value.is_multiple_of(bcj_alignment(filter_type)) {
                        return Err(corrupt_io("XZ BCJ start offset is not aligned"));
                    }
                    value
                }
                _ => return Err(corrupt_io("invalid XZ BCJ properties size")),
            },
            FilterType::Lzma2 => {
                if properties.len() != 1 || properties[0] > 40 {
                    return Err(corrupt_io("invalid XZ LZMA2 properties"));
                }
                let prop = properties[0];
                if prop == 40 {
                    u32::MAX
                } else {
                    (2 | u32::from(prop & 1)) << (prop / 2 + 11)
                }
            }
        };
        if filter_type == FilterType::Lzma2 && index + 1 != filter_count {
            return Err(corrupt_io("LZMA2 must be the last XZ block filter"));
        }
        if filter_type != FilterType::Lzma2
            && filters.iter().any(|f| f.filter_type == FilterType::Lzma2)
        {
            return Err(corrupt_io("XZ block has filters after LZMA2"));
        }
        filters.push(FilterConfig {
            filter_type,
            property,
        });
    }
    if filters.last().map(|filter| filter.filter_type) != Some(FilterType::Lzma2) {
        return Err(corrupt_io(
            "XZ block is missing the terminating LZMA2 filter",
        ));
    }
    if data[offset..].iter().any(|&byte| byte != 0) {
        return Err(corrupt_io("XZ block header padding is not zero"));
    }
    Ok((filters, compressed, uncompressed))
}

fn bcj_alignment(filter: FilterType) -> u32 {
    match filter {
        FilterType::BcjX86 => 1,
        FilterType::BcjPpc | FilterType::BcjArm | FilterType::BcjSparc | FilterType::BcjArm64 => 4,
        FilterType::BcjIa64 => 16,
        FilterType::BcjArmThumb | FilterType::BcjRiscv => 2,
        _ => 1,
    }
}

enum FilterReader<R: Read> {
    Base(SharedReader<R>),
    Lzma2(Box<Lzma2Reader<Box<FilterReader<R>>>>),
    Lzma2Mt(Box<Lzma2ReaderMt<Box<FilterReader<R>>>>),
    Delta(Box<DeltaReader<Box<FilterReader<R>>>>),
    Bcj(Box<BcjReader<Box<FilterReader<R>>>>),
}

impl<R: Read> FilterReader<R> {
    fn create(
        inner: SharedReader<R>,
        filters: &[FilterConfig],
        mem_limit_kb: u32,
        threads: u32,
    ) -> io::Result<Self> {
        let mut chain = Self::Base(inner);
        for config in filters.iter().rev() {
            chain = match config.filter_type {
                FilterType::Delta => Self::Delta(Box::new(DeltaReader::new(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjX86 => Self::Bcj(Box::new(BcjReader::new_x86(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjPpc => Self::Bcj(Box::new(BcjReader::new_ppc(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjIa64 => Self::Bcj(Box::new(BcjReader::new_ia64(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjArm => Self::Bcj(Box::new(BcjReader::new_arm(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjArmThumb => Self::Bcj(Box::new(BcjReader::new_arm_thumb(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjSparc => Self::Bcj(Box::new(BcjReader::new_sparc(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjArm64 => Self::Bcj(Box::new(BcjReader::new_arm64(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::BcjRiscv => Self::Bcj(Box::new(BcjReader::new_riscv(
                    Box::new(chain),
                    config.property as usize,
                ))),
                FilterType::Lzma2 if threads > 1 => {
                    let per_worker = u64::from(lzma2_get_memory_usage(config.property));
                    let total = per_worker.checked_mul(u64::from(threads)).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::OutOfMemory,
                            "XZ LZMA2 MT memory estimate overflows",
                        )
                    })?;
                    if total > u64::from(mem_limit_kb) {
                        return Err(io::Error::new(
                            io::ErrorKind::OutOfMemory,
                            format!(
                                "XZ LZMA2 MT memory estimate {total} KiB exceeds limit {mem_limit_kb} KiB"
                            ),
                        ));
                    }
                    Self::Lzma2Mt(Box::new(Lzma2ReaderMt::new(
                        Box::new(chain),
                        config.property,
                        None,
                        threads,
                    )))
                }
                FilterType::Lzma2 => Self::Lzma2(Box::new(
                    Lzma2Reader::new_mem_limit(
                        Box::new(chain),
                        config.property,
                        mem_limit_kb,
                        None,
                    )
                    .map_err(|error| {
                        io::Error::new(error.kind(), format!("XZ LZMA2 decoder: {error}"))
                    })?,
                )),
            };
        }
        Ok(chain)
    }
}

impl<R: Read> Read for FilterReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Base(reader) => reader.read(buffer),
            Self::Lzma2(reader) => reader.read(buffer),
            Self::Lzma2Mt(reader) => reader.read(buffer),
            Self::Delta(reader) => reader.read(buffer),
            Self::Bcj(reader) => reader.read(buffer),
        }
    }
}

fn corrupt_io(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn truncated_io(what: &str, error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        corrupt_io(format!("truncated {what}"))
    } else {
        error
    }
}

pub(crate) fn map_reader_error(error: io::Error) -> RnError {
    match error.kind() {
        io::ErrorKind::Interrupted => RnError::new(ErrorCode::Interrupted, "operation cancelled"),
        io::ErrorKind::Unsupported => {
            RnError::new(ErrorCode::UnsupportedFeature, error.to_string())
        }
        io::ErrorKind::OutOfMemory => RnError::new(
            ErrorCode::LimitExceeded,
            format!("xz memory limit exceeded: {error}"),
        ),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            RnError::new(ErrorCode::CorruptData, error.to_string())
        }
        _ => RnError::new(ErrorCode::IoError, error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::{XzCheck, XzReader, XzWriteOptions, XzWriter};
    use crate::{CancelToken, ErrorCode, Limits};
    use lzma_rust2::{
        CheckType, FilterConfig, XzOptions, XzReader as OldXzReader, XzWriter as OldXzWriter,
    };
    use std::io::{Cursor, Read, Write};

    fn decode(bytes: Vec<u8>) -> Vec<u8> {
        let mut reader = OldXzReader::new(Cursor::new(bytes), true);
        let mut output = Vec::new();
        reader
            .read_to_end(&mut output)
            .expect("old XZ reader decodes");
        output
    }

    #[test]
    /// All check types produce streams accepted by the existing XZ reader.
    fn check_types_round_trip_through_old_reader() {
        let data = b"hello xz container \x00\x01\x02 payload".repeat(17);
        for check in [
            XzCheck::None,
            XzCheck::Crc32,
            XzCheck::Crc64,
            XzCheck::Sha256,
        ] {
            let mut options = XzWriteOptions::with_preset(1);
            options.check = check;
            let mut writer = XzWriter::new(Vec::new(), options).expect("writer");
            writer.write_data(&data).expect("write");
            let bytes = writer.finish().expect("finish");
            assert_eq!(decode(bytes), data, "check {check:?}");
        }
    }

    #[test]
    /// Empty input is still a valid header/index/footer stream.
    fn empty_stream_round_trips() {
        let writer = XzWriter::new(Vec::new(), XzWriteOptions::default()).expect("writer");
        let bytes = writer.finish().expect("finish");
        assert!(decode(bytes).is_empty());
    }

    #[test]
    /// A public Delta filter chain is accepted by both sides.
    fn delta_filter_round_trips() {
        let data: Vec<u8> = (0..4096).map(|index| (index % 251) as u8).collect();
        let mut options = XzWriteOptions::with_preset(1);
        options.filters = vec![FilterConfig::new_delta(1)];
        let mut writer = XzWriter::new(Vec::new(), options).expect("writer");
        writer.write_data(&data).expect("write");
        let bytes = writer.finish().expect("finish");
        assert_eq!(decode(bytes), data);
    }

    #[test]
    /// Invalid pre-filter configuration is rejected before writing.
    fn invalid_filter_options_are_rejected() {
        let options = XzWriteOptions {
            filters: vec![FilterConfig {
                filter_type: lzma_rust2::FilterType::Lzma2,
                property: 0,
            }],
            ..Default::default()
        };
        assert!(XzWriter::new(Vec::new(), options).is_err());

        let options = XzWriteOptions {
            filters: vec![FilterConfig::new_delta(257)],
            ..Default::default()
        };
        assert!(XzWriter::new(Vec::new(), options).is_err());
    }

    #[test]
    /// A configured block size creates multiple index records and still
    /// round-trips through the old reader.
    fn block_splitting_round_trips() {
        let data: Vec<u8> = (0..5000).map(|index| (index % 251) as u8).collect();
        let mut options = XzWriteOptions::with_preset(1);
        options.block_size = Some(1024);
        let mut writer = XzWriter::new(Vec::new(), options).expect("writer");
        writer.write_data(&data).expect("write");
        let bytes = writer.finish().expect("finish");
        assert_eq!(decode(bytes), data);
    }

    #[test]
    /// Multi-threaded LZMA2 output remains a valid single XZ stream.
    fn multithreaded_writer_round_trips() {
        let data: Vec<u8> = (0..64 * 1024).map(|index| (index % 251) as u8).collect();
        let mut options = XzWriteOptions::with_preset(1);
        options.threads = 2;
        let mut writer = XzWriter::new(Vec::new(), options).expect("writer");
        writer.write_data(&data).expect("write");
        let bytes = writer.finish().expect("finish");
        assert_eq!(decode(bytes), data);
    }

    #[test]
    /// Multi-chunk LZMA2 streams decode through the parallel reader path with
    /// all project checks and filters intact.
    fn multithreaded_reader_round_trips() {
        let data: Vec<u8> = (0..2 * 1024 * 1024)
            .map(|index| (index % 251) as u8)
            .collect();
        let mut options = XzWriteOptions::with_preset(0);
        options.threads = 2;
        let mut writer = XzWriter::new(Vec::new(), options).expect("writer");
        writer.write_data(&data).expect("write");
        let bytes = writer.finish().expect("finish");
        let mut reader = XzReader::new(
            Cursor::new(bytes),
            &Limits::default(),
            true,
            &CancelToken::new(),
        )
        .with_threads(2);
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).expect("reader");
        assert_eq!(decoded, data);
    }

    #[test]
    /// Reusing the returned writer to append a second stream produces valid
    /// concatenated XZ streams for the project reader.
    fn concatenated_writer_streams_round_trip() {
        let mut first = XzWriter::new(Vec::new(), XzWriteOptions::with_preset(1)).expect("writer");
        first.write_data(b"first").expect("write first");
        let bytes = first.finish().expect("finish first");
        let mut second = XzWriter::new(bytes, XzWriteOptions::with_preset(1)).expect("writer");
        second.write_data(b"second").expect("write second");
        let bytes = second.finish().expect("finish second");
        let mut reader = XzReader::new(
            Cursor::new(bytes),
            &Limits::default(),
            true,
            &CancelToken::new(),
        );
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).expect("reader");
        assert_eq!(decoded, b"firstsecond");
    }

    fn our_stream(data: &[u8], check: XzCheck) -> Vec<u8> {
        let mut options = XzWriteOptions::with_preset(1);
        options.check = check;
        let mut writer = XzWriter::new(Vec::new(), options).expect("writer");
        writer.write_data(data).expect("write");
        writer.finish().expect("finish")
    }

    fn old_stream(data: &[u8], check: CheckType) -> Vec<u8> {
        let mut options = XzOptions::with_preset(1);
        options.set_check_sum_type(check);
        let mut writer = OldXzWriter::new(Vec::new(), options).expect("old writer");
        writer.write_all(data).expect("old write");
        writer.finish().expect("old finish")
    }

    #[test]
    /// The project reader decodes its own writer for every check type.
    fn reader_round_trips_project_writer() {
        let data = b"xz reader payload \x00\x01\xfe".repeat(23);
        for check in [
            XzCheck::None,
            XzCheck::Crc32,
            XzCheck::Crc64,
            XzCheck::Sha256,
        ] {
            let bytes = our_stream(&data, check);
            let mut reader = XzReader::new(
                Cursor::new(bytes),
                &Limits::default(),
                true,
                &CancelToken::new(),
            );
            let mut decoded = Vec::new();
            reader.read_to_end(&mut decoded).expect("reader decodes");
            assert_eq!(decoded, data, "check {check:?}");
        }
    }

    #[test]
    /// The project reader is interoperable with the old lzma-rust2 writer.
    fn reader_decodes_old_writer() {
        let data = b"old writer interoperability payload".repeat(31);
        for (check, old_check) in [
            (XzCheck::None, CheckType::None),
            (XzCheck::Crc32, CheckType::Crc32),
            (XzCheck::Crc64, CheckType::Crc64),
            (XzCheck::Sha256, CheckType::Sha256),
        ] {
            let bytes = old_stream(&data, old_check);
            let mut reader = XzReader::new(
                Cursor::new(bytes),
                &Limits::default(),
                true,
                &CancelToken::new(),
            );
            let mut decoded = Vec::new();
            reader
                .read_to_end(&mut decoded)
                .expect("reader decodes old");
            assert_eq!(decoded, data, "old check {check:?}");
        }
    }

    #[test]
    /// The project reader applies a Delta filter chain written by the old
    /// encoder.
    fn reader_decodes_old_writer_with_delta() {
        let data: Vec<u8> = (0..8192).map(|index| (index % 251) as u8).collect();
        let mut options = XzOptions::with_preset(1);
        options.filters.push(FilterConfig::new_delta(1));
        let mut writer = OldXzWriter::new(Vec::new(), options).expect("old writer");
        writer.write_all(&data).expect("old write");
        let bytes = writer.finish().expect("old finish");
        let mut reader = XzReader::new(
            Cursor::new(bytes),
            &Limits::default(),
            true,
            &CancelToken::new(),
        );
        let mut decoded = Vec::new();
        reader
            .read_to_end(&mut decoded)
            .expect("reader decodes delta");
        assert_eq!(decoded, data);
    }

    #[test]
    /// Concatenated streams and four-zero stream padding are accepted.
    fn reader_decodes_concatenated_streams_with_padding() {
        let first = our_stream(b"first stream", XzCheck::Crc64);
        let second = our_stream(b"second stream", XzCheck::Sha256);
        let mut bytes = first;
        bytes.extend_from_slice(&[0_u8; 4]);
        bytes.extend_from_slice(&second);
        let mut reader = XzReader::new(
            Cursor::new(bytes),
            &Limits::default(),
            true,
            &CancelToken::new(),
        );
        let mut decoded = Vec::new();
        reader
            .read_to_end(&mut decoded)
            .expect("reader decodes concatenation");
        assert_eq!(decoded, b"first streamsecond stream");
    }

    #[test]
    /// Stream-header corruption is reported as corrupt data.
    fn reader_rejects_corrupt_stream_header() {
        let mut bytes = our_stream(b"payload", XzCheck::Crc64);
        bytes[11] ^= 0x55;
        let mut reader = XzReader::new(
            Cursor::new(bytes),
            &Limits::default(),
            true,
            &CancelToken::new(),
        );
        let error = reader
            .read_data(&mut [0_u8; 16])
            .expect_err("corrupt header must fail");
        assert_eq!(error.code(), ErrorCode::CorruptData);
    }

    #[test]
    /// Truncations and representative byte mutations never panic and always
    /// terminate through the reader state machine.
    fn reader_handles_truncation_and_mutation_matrix() {
        let data = b"mutation matrix payload ".repeat(40);
        let bytes = our_stream(&data, XzCheck::Crc64);
        for length in 0..bytes.len() {
            let mut reader = XzReader::new(
                Cursor::new(bytes[..length].to_vec()),
                &Limits::default(),
                true,
                &CancelToken::new(),
            );
            let mut output = Vec::new();
            let _ = reader.read_to_end(&mut output);
        }
        for index in [
            0,
            5,
            6,
            7,
            8,
            11,
            12,
            13,
            16,
            bytes.len() / 2,
            bytes.len() - 1,
        ] {
            let mut mutated = bytes.clone();
            mutated[index] ^= 0x55;
            let mut reader = XzReader::new(
                Cursor::new(mutated),
                &Limits::default(),
                true,
                &CancelToken::new(),
            );
            let mut output = Vec::new();
            let _ = reader.read_to_end(&mut output);
        }
    }
}
