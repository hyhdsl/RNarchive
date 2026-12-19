// SPDX-License-Identifier: GPL-3.0-or-later

//! XZ container framing for the Stage 3 CRC64/XZ technical line.
//!
//! This module owns stream/block headers, check fields, block padding, index
//! and footer framing. LZMA2/filter compression itself is delegated to
//! `lzma-rust2`'s public writer primitives; no fork or private API is used.
//! Checks use the project kernels (`rnarchive-kernels` CRC32/CRC64) and
//! RustCrypto SHA-256. The existing `tar.xz` path is intentionally not wired
//! to this module until the container pair is validated against the old
//! reader/writer and reference tools.

use std::io::{self, Write};

use lzma_rust2::filter::bcj::BcjWriter;
use lzma_rust2::filter::delta::DeltaWriter;
use lzma_rust2::{FilterConfig, FilterType, Lzma2Options, Lzma2Writer, LzmaOptions};
use rnarchive_kernels::{Crc32, Crc64, crc32};
use sha2::{Digest, Sha256};

use crate::{ErrorCode, RnError};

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
        }
    }
}

/// Streaming XZ writer backed by project container framing and lzma-rust2
/// public LZMA2/filter writers.
///
/// The current slice writes one block per stream. The API is intentionally
/// separate from `lzma_rust2::XzWriter` until the container pair passes
/// differential and reference-tool validation.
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
        let chain = self
            .chain
            .as_mut()
            .ok_or_else(|| RnError::new(ErrorCode::InternalError, "XZ writer chain is missing"))?;
        chain.write_all(data).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to write XZ block data: {error}"),
            )
        })?;
        self.checksum.update(data);
        self.block_uncompressed = self
            .block_uncompressed
            .checked_add(data.len() as u64)
            .ok_or_else(|| RnError::new(ErrorCode::LimitExceeded, "XZ input size overflows"))?;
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

        let mut output = if let Some(chain) = self.chain.take() {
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
            output
        } else {
            self.inner.take().ok_or_else(|| {
                RnError::new(ErrorCode::InternalError, "XZ inner writer is missing")
            })?
        };

        write_index(&mut output, &self.index_records, self.options.check)?;
        write_footer(&mut output, &self.index_records, self.options.check)?;
        Ok(output)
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
    Delta(Box<DeltaWriter<Box<FilterWriter<W>>>>),
    Bcj(Box<BcjWriter<Box<FilterWriter<W>>>>),
}

impl<W: Write> FilterWriter<W> {
    fn create(
        inner: CountingWriter<W>,
        filters: &[FilterConfig],
        lzma: &LzmaOptions,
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
            Self::Delta(writer) => writer.write(buffer),
            Self::Bcj(writer) => writer.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Counting(writer) => writer.flush(),
            Self::Lzma2(writer) => writer.flush(),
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

#[cfg(test)]
mod tests {
    use super::{XzCheck, XzWriteOptions, XzWriter};
    use lzma_rust2::{FilterConfig, XzReader};
    use std::io::{Cursor, Read};

    fn decode(bytes: Vec<u8>) -> Vec<u8> {
        let mut reader = XzReader::new(Cursor::new(bytes), true);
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
}
