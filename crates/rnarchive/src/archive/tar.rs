// SPDX-License-Identifier: GPL-3.0-or-later

//! Tar and tar.gz adapters for the v0.1.0 profile.
//!
//! Read support covers ustar, the tested PAX metadata subset, GNU long names,
//! regular files and directories. Write support uses a finite PAX profile and
//! falls back to ustar whenever every field fits. Links, special entries,
//! GNU sparse entries, unknown metadata, non-zero trailing data and truncated
//! streams are rejected.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::bufread::GzDecoder;
use flate2::{Compression, GzBuilder};
use rnarchive_io::{PendingFile, SafePath, TargetDir};

use crate::archive::source::{TarSourceEntry, collect_tar_sources, validate_output_path};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

const BLOCK_SIZE: usize = 512;
const COPY_BUFFER_SIZE: usize = 64 * 1024;
const USTAR_OCTAL_MAX: u64 = 0o77777777777;
const MAX_META_BYTES: u64 = 1 << 20;
const MAX_TRAILING_PADDING_BYTES: u64 = 64 * 1024 * 1024;
const TAR_MAGIC: &[u8] = b"ustar\0";
const TAR_VERSION: &[u8] = b"00";
const GNU_MAGIC: &[u8] = b"ustar  \0";
const TYPE_REGULAR: u8 = b'0';
const TYPE_CONTIGUOUS: u8 = b'7';
const TYPE_DIRECTORY: u8 = b'5';
const TYPE_PAX_EXTENDED: u8 = b'x';
const TYPE_PAX_GLOBAL: u8 = b'g';
const TYPE_GNU_LONGNAME: u8 = b'L';
const TYPE_GNU_LONGLINK: u8 = b'K';
const TYPE_GNU_SPARSE: u8 = b'S';
const MAX_DISPLAY_BYTES: usize = 4096;

/// UTC timestamp with nanosecond precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TarTime {
    seconds: i64,
    nanos: u32,
}

impl TarTime {
    /// Creates a timestamp when `nanos` is a valid nanosecond count.
    pub fn new(seconds: i64, nanos: u32) -> Option<Self> {
        (nanos < 1_000_000_000).then_some(Self { seconds, nanos })
    }

    fn from_system_time(time: Option<SystemTime>) -> Option<Self> {
        let time = time?;
        match time.duration_since(UNIX_EPOCH) {
            Ok(duration) => Some(Self {
                seconds: i64::try_from(duration.as_secs()).ok()?,
                nanos: duration.subsec_nanos(),
            }),
            Err(error) => {
                let duration = error.duration();
                let seconds = i64::try_from(duration.as_secs()).ok()?;
                if duration.subsec_nanos() == 0 {
                    Some(Self {
                        seconds: -seconds,
                        nanos: 0,
                    })
                } else {
                    Some(Self {
                        seconds: seconds.checked_add(1)?.checked_neg()?,
                        nanos: 1_000_000_000 - duration.subsec_nanos(),
                    })
                }
            }
        }
    }

    /// Returns the UTC seconds component (can be negative before 1970).
    pub const fn seconds(self) -> i64 {
        self.seconds
    }

    /// Returns the nanosecond component in `0..1_000_000_000`.
    pub const fn nanoseconds(self) -> u32 {
        self.nanos
    }

    /// Converts the timestamp to a `SystemTime`.
    pub fn to_system_time(self) -> Option<SystemTime> {
        if self.seconds >= 0 {
            UNIX_EPOCH.checked_add(Duration::new(self.seconds as u64, self.nanos))
        } else {
            UNIX_EPOCH
                .checked_sub(Duration::from_secs(self.seconds.unsigned_abs()))
                .and_then(|time| time.checked_add(Duration::from_nanos(u64::from(self.nanos))))
        }
    }

    fn to_pax_value(self) -> String {
        if self.nanos == 0 {
            return self.seconds.to_string();
        }
        let fraction = if self.seconds >= 0 {
            format!("{:09}", self.nanos)
        } else {
            format!("{:09}", 1_000_000_000 - self.nanos)
        };
        let fraction = fraction.trim_end_matches('0');
        if self.seconds >= 0 {
            format!("{}.{}", self.seconds, fraction)
        } else {
            let magnitude = self.seconds.unsigned_abs();
            let whole = if self.nanos == 0 {
                magnitude
            } else {
                magnitude - 1
            };
            format!("-{whole}.{fraction}")
        }
    }

    fn from_pax_value(value: &[u8]) -> Result<Self, RnError> {
        let text =
            std::str::from_utf8(value).map_err(|_| corrupt("PAX mtime is not valid ASCII"))?;
        let (negative, body) = match text.as_bytes().first() {
            Some(b'-') => (true, &text[1..]),
            Some(b'+') => (false, &text[1..]),
            _ => (false, text),
        };
        let (whole_text, fraction_text) = match body.split_once('.') {
            Some((whole, fraction)) => (whole, Some(fraction)),
            None => (body, None),
        };
        if whole_text.is_empty() || !whole_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(corrupt("PAX mtime has an invalid integer part"));
        }
        let whole = whole_text
            .parse::<i128>()
            .map_err(|_| corrupt("PAX mtime is out of range"))?;
        let mut nanos = 0_u32;
        if let Some(fraction) = fraction_text {
            if fraction.is_empty()
                || fraction.len() > 9
                || !fraction.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(corrupt("PAX mtime has an invalid fractional part"));
            }
            let mut padded = fraction.to_owned();
            while padded.len() < 9 {
                padded.push('0');
            }
            nanos = padded
                .parse::<u32>()
                .map_err(|_| corrupt("PAX mtime fraction is out of range"))?;
        }
        let mut seconds = if negative { -whole } else { whole };
        if negative && nanos != 0 {
            seconds -= 1;
            nanos = 1_000_000_000 - nanos;
        }
        let seconds =
            i64::try_from(seconds).map_err(|_| corrupt("PAX mtime seconds are out of range"))?;
        Self::new(seconds, nanos).ok_or_else(|| corrupt("PAX mtime fraction is invalid"))
    }
}

impl std::fmt::Display for TarTime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let days = self.seconds.div_euclid(86_400);
        let day_seconds = self.seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = day_seconds / 3600;
        let minute = (day_seconds % 3600) / 60;
        let second = day_seconds % 60;
        if (0..=9999).contains(&year) {
            write!(
                formatter,
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                year, month, day, hour, minute, second
            )?;
            if self.nanos != 0 {
                write!(formatter, ".{:09}", self.nanos)?;
            }
            Ok(())
        } else {
            write!(formatter, "{} (UTC seconds)", self.seconds)
        }
    }
}

/// Options controlling tar/tar.gz creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TarCreateOptions {
    /// Fixes timestamps and optional header fields for reproducible output.
    pub reproducible: bool,
    /// `None` writes raw tar; `Some(0..=9)` writes gzip around the tar stream.
    pub gzip_level: Option<u8>,
}

/// Summary of completed tar/tar.gz creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarCreateSummary {
    /// Number of file and directory entries written.
    pub entries: u64,
    /// Total regular-file bytes written.
    pub file_bytes: u64,
}

/// Summary of completed tar/tar.gz extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarExtractSummary {
    /// Number of regular files committed.
    pub files: u64,
    /// Total uncompressed bytes committed.
    pub bytes: u64,
}

/// Summary of completed tar/tar.gz structural testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarTestSummary {
    /// Number of regular files visited.
    pub files: u64,
    /// Total regular-file bytes visited.
    pub bytes: u64,
}

/// A parsed tar entry.
#[derive(Debug, Clone)]
pub struct TarEntry {
    name: Vec<u8>,
    path: SafePath,
    kind: EntryKind,
    mode: u32,
    size: u64,
    modified: Option<TarTime>,
}

impl TarEntry {
    /// Returns the validated destination path.
    pub fn safe_path(&self) -> &SafePath {
        &self.path
    }

    /// Returns whether this is a regular file or directory.
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Returns permission bits stored by the tar header.
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    /// Returns the declared uncompressed size.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns the decoded modification time.
    pub const fn modified(&self) -> Option<TarTime> {
        self.modified
    }

    /// Returns the archive name with unsafe bytes escaped for display.
    pub fn display_name(&self) -> String {
        let mut display = escape_display(&self.name);
        if self.kind == EntryKind::Directory && !display.ends_with('/') {
            display.push('/');
        }
        display
    }
}

struct PlainSource<R: Read> {
    inner: R,
}

impl<R: Read> PlainSource<R> {
    fn new(inner: R) -> Self {
        Self { inner }
    }
}

trait ByteSource {
    fn read_bytes(&mut self, buffer: &mut [u8]) -> Result<usize, RnError>;
}

impl<R: Read> ByteSource for PlainSource<R> {
    fn read_bytes(&mut self, buffer: &mut [u8]) -> Result<usize, RnError> {
        self.inner
            .read(buffer)
            .map_err(|error| io_failure("failed to read tar archive", error))
    }
}

struct GzipSource<R: Read> {
    decoder: Option<GzDecoder<BufReader<R>>>,
    finished: bool,
}

impl<R: Read> GzipSource<R> {
    fn new(inner: R) -> Self {
        Self {
            decoder: Some(GzDecoder::new(BufReader::new(inner))),
            finished: false,
        }
    }
}

impl<R: Read> ByteSource for GzipSource<R> {
    fn read_bytes(&mut self, buffer: &mut [u8]) -> Result<usize, RnError> {
        if buffer.is_empty() || self.finished {
            return Ok(0);
        }
        loop {
            let result = match self.decoder.as_mut() {
                Some(decoder) => decoder.read(buffer).map_err(map_gzip_error),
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
                .ok_or_else(|| internal_error("gzip decoder state is missing"))?;
            let mut reader = decoder.into_inner();
            let mut saw_padding = false;
            loop {
                let (zeros, finished, next_member) = {
                    let available = reader
                        .fill_buf()
                        .map_err(|error| io_failure("failed to read gzip stream", error))?;
                    if available.is_empty() {
                        (0, true, false)
                    } else if available[0] == 0 {
                        (
                            available.iter().take_while(|&&byte| byte == 0).count(),
                            false,
                            false,
                        )
                    } else if saw_padding {
                        return Err(RnError::new(
                            ErrorCode::CorruptData,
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

fn map_gzip_error(error: io::Error) -> RnError {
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

enum ReadBlock {
    Full(Box<[u8; BLOCK_SIZE]>),
    Partial,
    Eof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderMagic {
    Ustar,
    Gnu,
}

struct HeaderFields {
    name: Vec<u8>,
    prefix: Vec<u8>,
    mode: u32,
    size: u64,
    mtime: i64,
    typeflag: u8,
    magic: HeaderMagic,
}

#[derive(Debug, Default)]
struct PaxOverrides {
    path: Option<Vec<u8>>,
    size: Option<u64>,
    mtime: Option<TarTime>,
}

struct TarReader<S: ByteSource> {
    source: S,
    limits: Limits,
    remaining: u64,
    padding_remaining: u64,
    blocks_read: u64,
    entry_count: u64,
    extension_count: u64,
    total_size: u64,
    seen: HashSet<PathBuf>,
    ended: bool,
}

impl<S: ByteSource> TarReader<S> {
    fn new(source: S, limits: &Limits) -> Self {
        Self {
            source,
            limits: *limits,
            remaining: 0,
            padding_remaining: 0,
            blocks_read: 0,
            entry_count: 0,
            extension_count: 0,
            total_size: 0,
            seen: HashSet::new(),
            ended: false,
        }
    }

    fn read_block(&mut self) -> Result<ReadBlock, RnError> {
        let mut block = [0_u8; BLOCK_SIZE];
        let mut filled = 0_usize;
        while filled < BLOCK_SIZE {
            let count = self.source.read_bytes(&mut block[filled..])?;
            if count == 0 {
                return Ok(if filled == 0 {
                    ReadBlock::Eof
                } else {
                    ReadBlock::Partial
                });
            }
            filled += count;
        }
        Ok(ReadBlock::Full(Box::new(block)))
    }

    fn read_exact_source(&mut self, buffer: &mut [u8]) -> Result<(), RnError> {
        let mut filled = 0_usize;
        while filled < buffer.len() {
            let count = self.source.read_bytes(&mut buffer[filled..])?;
            if count == 0 {
                return Err(corrupt("tar stream is truncated"));
            }
            filled += count;
        }
        Ok(())
    }

    fn consume_zero_padding(&mut self, size: u64) -> Result<(), RnError> {
        let padding = padding_for(size);
        if padding == 0 {
            return Ok(());
        }
        let mut buffer = [0_u8; BLOCK_SIZE];
        self.read_exact_source(&mut buffer[..padding as usize])?;
        Ok(())
    }

    fn read_meta_payload(&mut self, size: u64) -> Result<Vec<u8>, RnError> {
        if size > MAX_META_BYTES {
            return Err(RnError::new(
                ErrorCode::LimitExceeded,
                format!("tar extended header ({size} bytes) exceeds metadata limit"),
            ));
        }
        self.limits.check_memory(size)?;
        let size = usize::try_from(size)
            .map_err(|_| limit_error("tar extended header is too large for this platform"))?;
        let mut data = vec![0_u8; size];
        self.read_exact_source(&mut data)?;
        self.consume_zero_padding(size as u64)?;
        Ok(data)
    }

    fn count_extension_header(&mut self) -> Result<(), RnError> {
        self.extension_count = self
            .extension_count
            .checked_add(1)
            .ok_or_else(|| limit_error("tar extension header count overflows"))?;
        self.limits.check_entries(self.extension_count)
    }

    fn next_entry(&mut self) -> Result<Option<TarEntry>, RnError> {
        if self.ended {
            return Ok(None);
        }
        if self.remaining != 0 || self.padding_remaining != 0 {
            return Err(RnError::new(
                ErrorCode::InternalError,
                "previous tar entry data was not fully consumed",
            ));
        }
        let mut pending = PaxOverrides::default();
        let mut gnu_longname: Option<Vec<u8>> = None;
        loop {
            let first_block = self.blocks_read == 0;
            let block = match self.read_block()? {
                ReadBlock::Full(block) => block,
                ReadBlock::Partial | ReadBlock::Eof => {
                    if first_block {
                        return Err(invalid_format("file is too small to be a tar archive"));
                    }
                    return Err(corrupt(
                        "tar archive ended before its end-of-archive marker",
                    ));
                }
            };
            self.blocks_read = self
                .blocks_read
                .checked_add(1)
                .ok_or_else(|| limit_error("tar block count overflows"))?;
            if block.iter().all(|&byte| byte == 0) {
                if pending.path.is_some()
                    || pending.size.is_some()
                    || pending.mtime.is_some()
                    || gnu_longname.is_some()
                {
                    return Err(corrupt("a tar extended header is not followed by an entry"));
                }
                match self.read_block()? {
                    ReadBlock::Full(second) if second.iter().all(|&byte| byte == 0) => {}
                    _ => {
                        return Err(corrupt(
                            "tar archive has an incomplete or non-zero end-of-archive marker",
                        ));
                    }
                }
                let mut trailing_padding = 0_u64;
                loop {
                    match self.read_block()? {
                        ReadBlock::Eof => break,
                        ReadBlock::Full(tail) if tail.iter().all(|&byte| byte == 0) => {
                            trailing_padding = trailing_padding
                                .checked_add(BLOCK_SIZE as u64)
                                .ok_or_else(|| limit_error("tar trailing padding overflows"))?;
                            if trailing_padding > MAX_TRAILING_PADDING_BYTES {
                                return Err(limit_error(
                                    "tar trailing zero padding exceeds its limit",
                                ));
                            }
                        }
                        ReadBlock::Full(_) => {
                            return Err(corrupt(
                                "non-zero trailing data after tar end-of-archive marker",
                            ));
                        }
                        ReadBlock::Partial => {
                            return Err(corrupt("truncated tar zero padding"));
                        }
                    }
                }
                self.ended = true;
                return Ok(None);
            }

            let header = parse_header(block.as_ref(), first_block)?;
            match header.typeflag {
                TYPE_PAX_EXTENDED => {
                    self.count_extension_header()?;
                    let data = self.read_meta_payload(header.size)?;
                    let overrides = parse_pax_records(&data, false)?;
                    apply_overrides(&mut pending, overrides)?;
                    continue;
                }
                TYPE_PAX_GLOBAL => {
                    self.count_extension_header()?;
                    let data = self.read_meta_payload(header.size)?;
                    let _ = parse_pax_records(&data, true)?;
                    continue;
                }
                TYPE_GNU_LONGNAME => {
                    self.count_extension_header()?;
                    let data = self.read_meta_payload(header.size)?;
                    if gnu_longname.is_some() {
                        return Err(corrupt("multiple GNU long names for one entry"));
                    }
                    gnu_longname = Some(parse_gnu_longname(&data, &self.limits)?);
                    continue;
                }
                TYPE_GNU_LONGLINK => {
                    return Err(unsupported_feature("GNU long link names are not supported"));
                }
                TYPE_GNU_SPARSE => {
                    return Err(unsupported_feature(
                        "GNU sparse tar entries are not supported",
                    ));
                }
                _ => {}
            }

            let mut kind = match header.typeflag {
                TYPE_REGULAR | 0 | TYPE_CONTIGUOUS => EntryKind::File,
                TYPE_DIRECTORY => EntryKind::Directory,
                b'1' => {
                    return Err(policy_error("hard-link tar entries are not supported"));
                }
                b'2' => {
                    return Err(policy_error("symbolic-link tar entries are not supported"));
                }
                b'3' | b'4' | b'6' => {
                    return Err(policy_error("special-file tar entries are not supported"));
                }
                other => {
                    return Err(RnError::new(
                        ErrorCode::UnsupportedFeature,
                        format!("unsupported tar entry type 0x{other:02x}"),
                    ));
                }
            };

            if pending.path.is_some() && gnu_longname.is_some() {
                return Err(corrupt("conflicting PAX path and GNU long-name metadata"));
            }
            let name = if let Some(path) = pending.path.take() {
                path
            } else if let Some(longname) = gnu_longname.take() {
                longname
            } else if header.magic == HeaderMagic::Ustar && !header.prefix.is_empty() {
                let mut joined = header.prefix;
                joined.push(b'/');
                joined.extend_from_slice(&header.name);
                joined
            } else {
                header.name
            };
            let size = pending.size.unwrap_or(header.size);
            if kind == EntryKind::File && name.ends_with(b"/") {
                if size != 0 {
                    return Err(corrupt("tar directory-like entry has non-zero data size"));
                }
                kind = EntryKind::Directory;
            }
            if kind == EntryKind::Directory && size != 0 {
                return Err(corrupt("tar directory entry has non-zero data size"));
            }
            let modified = pending
                .mtime
                .take()
                .or_else(|| TarTime::new(header.mtime, 0));
            let Some(path) = normalize_entry_name(&name, kind, &self.limits)? else {
                pending = PaxOverrides::default();
                continue;
            };
            let name_len = name.len() as u64;
            self.limits.check_name_bytes(name_len)?;
            self.limits.check_path(name_len, path.component_count())?;
            if kind == EntryKind::File {
                self.limits.check_entry_size(size)?;
                self.total_size = self
                    .total_size
                    .checked_add(size)
                    .ok_or_else(|| limit_error("total tar entry size overflows"))?;
                self.limits.check_total_size(self.total_size)?;
            }
            self.entry_count = self
                .entry_count
                .checked_add(1)
                .ok_or_else(|| limit_error("tar entry count overflows"))?;
            self.limits.check_entries(self.entry_count)?;
            if !self.seen.insert(path.as_path().to_path_buf()) {
                return Err(policy_error("duplicate tar entry path"));
            }
            self.remaining = size;
            self.padding_remaining = padding_for(size);
            return Ok(Some(TarEntry {
                name,
                path,
                kind,
                mode: header.mode,
                size,
                modified,
            }));
        }
    }

    fn read_data(&mut self, buffer: &mut [u8]) -> Result<usize, RnError> {
        if self.remaining == 0 || buffer.is_empty() {
            return Ok(0);
        }
        let limit = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        let max = buffer.len().min(limit);
        let count = self.source.read_bytes(&mut buffer[..max])?;
        if count == 0 {
            return Err(corrupt("tar entry data is truncated"));
        }
        self.remaining -= count as u64;
        Ok(count)
    }

    fn skip_data(&mut self) -> Result<(), RnError> {
        let mut buffer = [0_u8; COPY_BUFFER_SIZE];
        while self.remaining != 0 {
            let _ = self.read_data(&mut buffer)?;
        }
        if self.padding_remaining != 0 {
            let mut padding = [0_u8; BLOCK_SIZE];
            self.read_exact_source(&mut padding[..self.padding_remaining as usize])?;
            self.padding_remaining = 0;
        }
        Ok(())
    }
}

fn apply_overrides(pending: &mut PaxOverrides, overrides: PaxOverrides) -> Result<(), RnError> {
    if let Some(path) = overrides.path
        && pending.path.replace(path).is_some()
    {
        return Err(corrupt("duplicate PAX path metadata"));
    }
    if let Some(size) = overrides.size
        && pending.size.replace(size).is_some()
    {
        return Err(corrupt("duplicate PAX size metadata"));
    }
    if let Some(mtime) = overrides.mtime
        && pending.mtime.replace(mtime).is_some()
    {
        return Err(corrupt("duplicate PAX mtime metadata"));
    }
    Ok(())
}

fn parse_header(block: &[u8; BLOCK_SIZE], first_block: bool) -> Result<HeaderFields, RnError> {
    let magic = if &block[257..263] == TAR_MAGIC && &block[263..265] == TAR_VERSION {
        Some(HeaderMagic::Ustar)
    } else if &block[257..265] == GNU_MAGIC {
        Some(HeaderMagic::Gnu)
    } else {
        None
    };
    let magic = match magic {
        Some(magic) => magic,
        None if first_block => {
            return Err(invalid_format("file is not a supported tar archive"));
        }
        None => {
            return Err(unsupported_feature(
                "unsupported tar header magic or format",
            ));
        }
    };
    if !checksum_matches(block) {
        return Err(corrupt("tar header checksum mismatch"));
    }
    let name = trimmed_c_string(&block[0..100]);
    let prefix = if magic == HeaderMagic::Ustar {
        trimmed_c_string(&block[345..500])
    } else {
        Vec::new()
    };
    let mode = parse_number(&block[100..108], false)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| corrupt("tar header mode is invalid"))?;
    let size = parse_number(&block[124..136], false)
        .and_then(|value| u64::try_from(value).ok())
        .ok_or_else(|| corrupt("tar header size is invalid"))?;
    let mtime = parse_number(&block[136..148], true)
        .and_then(|value| i64::try_from(value).ok())
        .ok_or_else(|| corrupt("tar header mtime is invalid"))?;
    Ok(HeaderFields {
        name,
        prefix,
        mode: mode & 0o7777,
        size,
        mtime,
        typeflag: block[156],
        magic,
    })
}

fn checksum_matches(block: &[u8; BLOCK_SIZE]) -> bool {
    let Some(stored) = parse_number(&block[148..156], false) else {
        return false;
    };
    let mut unsigned = 0_u64;
    let mut signed = 0_i64;
    for (index, &byte) in block.iter().enumerate() {
        let byte = if (148..156).contains(&index) {
            b' '
        } else {
            byte
        };
        unsigned += u64::from(byte);
        signed += i64::from(i8::from_ne_bytes([byte]));
    }
    stored == i128::from(unsigned) || (stored < 0 && stored == i128::from(signed))
}

fn parse_number(field: &[u8], allow_negative: bool) -> Option<i128> {
    if field.is_empty() {
        return None;
    }
    if field[0] & 0x80 != 0 {
        let negative = field[0] & 0x40 != 0;
        if negative && !allow_negative {
            return None;
        }
        let mut value = i128::from(field[0] & 0x3f);
        if negative {
            value -= 64;
        }
        for &byte in &field[1..] {
            value = value.checked_mul(256)?.checked_add(i128::from(byte))?;
        }
        return Some(value);
    }
    let trimmed = field
        .iter()
        .copied()
        .skip_while(|&byte| byte == b' ' || byte == 0)
        .collect::<Vec<_>>();
    let end = trimmed
        .iter()
        .position(|&byte| byte == 0 || byte == b' ')
        .unwrap_or(trimmed.len());
    if trimmed[end..].iter().any(|&byte| byte != 0 && byte != b' ') {
        return None;
    }
    if end == 0 {
        return Some(0);
    }
    let digits = &trimmed[..end];
    let (negative, digits) = match digits.first() {
        Some(b'-') if allow_negative => (true, &digits[1..]),
        Some(b'+') => (false, &digits[1..]),
        _ => (false, digits),
    };
    if digits.is_empty() {
        return None;
    }
    let mut value = 0_i128;
    for &digit in digits {
        if !(b'0'..=b'7').contains(&digit) {
            return None;
        }
        value = value
            .checked_mul(8)?
            .checked_add(i128::from(digit - b'0'))?;
    }
    Some(if negative { -value } else { value })
}

fn trimmed_c_string(field: &[u8]) -> Vec<u8> {
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(field.len());
    field[..end].to_vec()
}

fn parse_pax_records(data: &[u8], global: bool) -> Result<PaxOverrides, RnError> {
    let mut result = PaxOverrides::default();
    let mut position = 0_usize;
    while position < data.len() {
        let space = data[position..]
            .iter()
            .position(|&byte| byte == b' ')
            .ok_or_else(|| corrupt("PAX record has no length separator"))?;
        let length_text = std::str::from_utf8(&data[position..position + space])
            .map_err(|_| corrupt("PAX record length is not ASCII"))?;
        if length_text.is_empty() || !length_text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(corrupt("PAX record length is invalid"));
        }
        let length = length_text
            .parse::<usize>()
            .map_err(|_| corrupt("PAX record length is out of range"))?;
        if length <= space + 3
            || position
                .checked_add(length)
                .is_none_or(|end| end > data.len())
        {
            return Err(corrupt("PAX record length is invalid or out of range"));
        }
        let record = &data[position..position + length];
        if record.last() != Some(&b'\n') {
            return Err(corrupt("PAX record is not newline-terminated"));
        }
        let body = &record[space + 1..length - 1];
        let equals = body
            .iter()
            .position(|&byte| byte == b'=')
            .ok_or_else(|| corrupt("PAX record has no '=' separator"))?;
        let key_bytes = &body[..equals];
        let value = &body[equals + 1..];
        if key_bytes.is_empty() || key_bytes.iter().any(|&byte| !(0x21..=0x7e).contains(&byte)) {
            return Err(corrupt("PAX record keyword is invalid"));
        }
        let key = std::str::from_utf8(key_bytes).map_err(|_| corrupt("PAX keyword is invalid"))?;
        if global {
            match key {
                "comment" | "charset" | "hdrcharset" => {}
                _ => {
                    return Err(unsupported_feature(format!(
                        "PAX global keyword '{key}' is not supported"
                    )));
                }
            }
        } else {
            match key {
                "path" => {
                    if value.is_empty() {
                        return Err(corrupt("PAX path is empty"));
                    }
                    if result.path.replace(value.to_vec()).is_some() {
                        return Err(corrupt("duplicate PAX path keyword"));
                    }
                }
                "size" => {
                    let text =
                        std::str::from_utf8(value).map_err(|_| corrupt("PAX size is not ASCII"))?;
                    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(corrupt("PAX size is invalid"));
                    }
                    let size = text
                        .parse::<u64>()
                        .map_err(|_| corrupt("PAX size is out of range"))?;
                    if result.size.replace(size).is_some() {
                        return Err(corrupt("duplicate PAX size keyword"));
                    }
                }
                "mtime" => {
                    let time = TarTime::from_pax_value(value)?;
                    if result.mtime.replace(time).is_some() {
                        return Err(corrupt("duplicate PAX mtime keyword"));
                    }
                }
                "linkpath" => {
                    return Err(unsupported_feature(
                        "PAX linkpath is not supported because link entries are rejected",
                    ));
                }
                "uid" | "gid" | "uname" | "gname" | "atime" | "ctime" | "comment"
                | "hdrcharset" => {}
                key if key.starts_with("GNU.sparse.") => {
                    return Err(unsupported_feature(format!(
                        "PAX sparse keyword '{key}' is not supported"
                    )));
                }
                key => {
                    return Err(unsupported_feature(format!(
                        "PAX keyword '{key}' is not supported"
                    )));
                }
            }
        }
        position += length;
    }
    Ok(result)
}

fn parse_gnu_longname(data: &[u8], limits: &Limits) -> Result<Vec<u8>, RnError> {
    let end = data
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| corrupt("GNU long name is not NUL-terminated"))?;
    if data[end + 1..].iter().any(|&byte| byte != 0) {
        return Err(corrupt(
            "GNU long name has non-zero bytes after its terminator",
        ));
    }
    let name = data[..end].to_vec();
    if name.is_empty() {
        return Err(corrupt("GNU long name is empty"));
    }
    limits.check_name_bytes(name.len() as u64)?;
    Ok(name)
}

fn normalize_entry_name(
    name: &[u8],
    kind: EntryKind,
    limits: &Limits,
) -> Result<Option<SafePath>, RnError> {
    if name.is_empty() || name.contains(&0) {
        return Err(policy_error("tar entry name is empty or contains NUL"));
    }
    if name.starts_with(b"/") {
        return Err(policy_error("absolute tar entry paths are not supported"));
    }
    let mut has_real_component = false;
    for component in name.split(|&byte| byte == b'/') {
        if component.is_empty() || component == b"." {
            continue;
        }
        if component == b".." {
            return Err(policy_error("tar entry path contains '..'"));
        }
        has_real_component = true;
    }
    if !has_real_component {
        if kind == EntryKind::Directory {
            return Ok(None);
        }
        return Err(policy_error("tar archive entry has an empty path"));
    }
    limits.check_name_bytes(name.len() as u64)?;
    #[cfg(unix)]
    let safe = {
        use std::os::unix::ffi::OsStrExt;
        let os = std::ffi::OsStr::from_bytes(name);
        SafePath::parse(Path::new(os))?
    };
    #[cfg(not(unix))]
    let safe = {
        let text = std::str::from_utf8(name)
            .map_err(|_| policy_error("tar entry name is not valid UTF-8 on this platform"))?;
        if text.contains('\\') {
            return Err(policy_error(
                "backslash separators are not accepted in tar entry names on this platform",
            ));
        }
        SafePath::parse(Path::new(text))?
    };
    Ok(Some(safe))
}

fn escape_display(bytes: &[u8]) -> String {
    let mut result = String::new();
    let mut position = 0_usize;
    while position < bytes.len() && result.len() < MAX_DISPLAY_BYTES {
        let byte = bytes[position];
        if byte.is_ascii() {
            if byte < 0x20 || byte == 0x7f {
                use std::fmt::Write as _;
                let _ = write!(result, "\\x{byte:02x}");
            } else {
                result.push(char::from(byte));
            }
            position += 1;
            continue;
        }
        match std::str::from_utf8(&bytes[position..]) {
            Ok(text) => {
                for character in text.chars() {
                    if character.is_control() {
                        use std::fmt::Write as _;
                        let _ = write!(result, "\\u{{{:04X}}}", character as u32);
                    } else {
                        result.push(character);
                    }
                }
                position = bytes.len();
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    if let Ok(text) = std::str::from_utf8(&bytes[position..position + valid]) {
                        for character in text.chars() {
                            if character.is_control() {
                                use std::fmt::Write as _;
                                let _ = write!(result, "\\u{{{:04X}}}", character as u32);
                            } else {
                                result.push(character);
                            }
                        }
                    }
                    position += valid;
                } else {
                    use std::fmt::Write as _;
                    let invalid = error.error_len().unwrap_or(bytes.len() - position);
                    for invalid_byte in &bytes[position..position + invalid] {
                        let _ = write!(result, "\\x{invalid_byte:02x}");
                    }
                    position += invalid;
                }
            }
        }
    }
    if position < bytes.len() {
        result.push_str("...");
    }
    result
}

fn padding_for(size: u64) -> u64 {
    (BLOCK_SIZE as u64 - size % BLOCK_SIZE as u64) % BLOCK_SIZE as u64
}

struct UstarName {
    name: Vec<u8>,
    prefix: Vec<u8>,
}

fn split_ustar_name(name: &[u8]) -> Option<UstarName> {
    if name.is_empty() {
        return None;
    }
    if name.len() <= 100 {
        return Some(UstarName {
            name: name.to_vec(),
            prefix: Vec::new(),
        });
    }
    let max_prefix = name.len().saturating_sub(2).min(155);
    for split in (1..=max_prefix).rev() {
        if name[split] != b'/' {
            continue;
        }
        let suffix = &name[split + 1..];
        if suffix.is_empty() || suffix.len() > 100 {
            continue;
        }
        let prefix = &name[..split];
        if prefix.is_empty() || prefix.len() > 155 {
            continue;
        }
        return Some(UstarName {
            name: suffix.to_vec(),
            prefix: prefix.to_vec(),
        });
    }
    None
}

fn write_octal(field: &mut [u8], value: u64, label: &str) -> Result<(), RnError> {
    let width = field.len() - 1;
    let max = if width >= 22 {
        u64::MAX
    } else {
        (1_u64 << (3 * width)) - 1
    };
    if value > max {
        return Err(limit_error(&format!(
            "tar {label} does not fit in its header field"
        )));
    }
    let text = format!("{value:0width$o}");
    if text.len() != width {
        return Err(limit_error(&format!(
            "tar {label} does not fit in its header field"
        )));
    }
    field[..width].copy_from_slice(text.as_bytes());
    field[width] = 0;
    Ok(())
}

fn build_header(
    name_field: &[u8],
    prefix: &[u8],
    mode: u32,
    size: u64,
    mtime: u64,
    typeflag: u8,
) -> Result<[u8; BLOCK_SIZE], RnError> {
    if name_field.len() > 100 || prefix.len() > 155 {
        return Err(policy_error("tar header name fields are too long"));
    }
    let mut block = [0_u8; BLOCK_SIZE];
    block[..name_field.len()].copy_from_slice(name_field);
    write_octal(&mut block[100..108], u64::from(mode & 0o7777), "mode")?;
    write_octal(&mut block[108..116], 0, "uid")?;
    write_octal(&mut block[116..124], 0, "gid")?;
    write_octal(&mut block[124..136], size, "size")?;
    write_octal(&mut block[136..148], mtime, "mtime")?;
    block[148..156].fill(b' ');
    block[156] = typeflag;
    block[257..263].copy_from_slice(TAR_MAGIC);
    block[263..265].copy_from_slice(TAR_VERSION);
    write_octal(&mut block[329..337], 0, "devmajor")?;
    write_octal(&mut block[337..345], 0, "devminor")?;
    block[345..345 + prefix.len()].copy_from_slice(prefix);
    let checksum: u64 = block.iter().map(|&byte| u64::from(byte)).sum();
    let checksum_text = format!("{checksum:06o}\0 ");
    block[148..156].copy_from_slice(checksum_text.as_bytes());
    Ok(block)
}

fn pax_record(key: &str, value: &[u8]) -> Result<Vec<u8>, RnError> {
    let body_len = key.len() + 1 + value.len() + 1;
    let mut digits = 1_usize;
    loop {
        let total = digits + 1 + body_len;
        let actual_digits = total.to_string().len();
        if actual_digits == digits {
            let mut record = Vec::with_capacity(total);
            record.extend_from_slice(format!("{total} ").as_bytes());
            record.extend_from_slice(key.as_bytes());
            record.push(b'=');
            record.extend_from_slice(value);
            record.push(b'\n');
            return Ok(record);
        }
        digits = actual_digits;
    }
}

fn make_pax_payload(
    name: &[u8],
    size: u64,
    time: TarTime,
    needs_path: bool,
    needs_size: bool,
    needs_mtime: bool,
) -> Result<Option<Vec<u8>>, RnError> {
    let mut records: Vec<(&str, Vec<u8>)> = Vec::new();
    if needs_mtime {
        records.push(("mtime", time.to_pax_value().into_bytes()));
    }
    if needs_path {
        let path_text = std::str::from_utf8(name)
            .map_err(|_| policy_error("long tar paths must be valid UTF-8 for PAX"))?;
        records.push(("path", path_text.as_bytes().to_vec()));
    }
    if needs_size {
        records.push(("size", size.to_string().into_bytes()));
    }
    if records.is_empty() {
        return Ok(None);
    }
    records.sort_by(|left, right| left.0.cmp(right.0));
    let mut payload = Vec::new();
    for (key, value) in records {
        payload.extend_from_slice(&pax_record(key, &value)?);
    }
    if payload.len() as u64 > MAX_META_BYTES {
        return Err(limit_error("tar PAX metadata exceeds the metadata limit"));
    }
    Ok(Some(payload))
}

fn write_tar_stream<W: Write>(
    writer: &mut W,
    sources: &[TarSourceEntry],
    options: &TarCreateOptions,
    cancel: &CancelToken,
) -> Result<TarCreateSummary, RnError> {
    let mut entries = 0_u64;
    let mut file_bytes = 0_u64;
    for source in sources {
        cancel.check()?;
        let mut name = source.stored_path.clone();
        if source.kind == EntryKind::Directory {
            name.push(b'/');
        }
        let time = if options.reproducible {
            TarTime::new(315_532_800, 0)
                .ok_or_else(|| internal_error("fixed tar time is invalid"))?
        } else {
            TarTime::from_system_time(source.modified)
                .or_else(|| TarTime::new(0, 0))
                .ok_or_else(|| internal_error("source modification time cannot be represented"))?
        };
        let mode = match source.kind {
            EntryKind::Directory => 0o755,
            EntryKind::File if source.executable => 0o755,
            EntryKind::File => 0o644,
        };
        let ustar_name = split_ustar_name(&name);
        let needs_path = ustar_name.is_none();
        let needs_size = source.size > USTAR_OCTAL_MAX;
        let needs_mtime = time.seconds < 0
            || u64::try_from(time.seconds).is_ok_and(|value| value > USTAR_OCTAL_MAX)
            || time.nanos != 0;
        let pax_payload = make_pax_payload(
            &name,
            source.size,
            time,
            needs_path,
            needs_size,
            needs_mtime,
        )?;
        if let Some(payload) = &pax_payload {
            let header_name = format!("PaxHeaders/entry-{entries:08}");
            let pax_header = build_header(
                header_name.as_bytes(),
                &[],
                0o644,
                payload.len() as u64,
                0,
                TYPE_PAX_EXTENDED,
            )?;
            writer
                .write_all(&pax_header)
                .map_err(|error| write_failure("failed to write PAX header", error))?;
            writer
                .write_all(payload)
                .map_err(|error| write_failure("failed to write PAX metadata", error))?;
            write_zero_padding(writer, payload.len() as u64)?;
        }
        let (name_field, prefix) = match (&ustar_name, needs_path) {
            (Some(ustar), false) => (ustar.name.as_slice(), ustar.prefix.as_slice()),
            _ => {
                let placeholder = format!("PaxEntry-{entries:08}");
                // The placeholder is short ASCII, so its bytes live in this
                // local buffer until the header block has been built.
                let header = build_header(
                    placeholder.as_bytes(),
                    &[],
                    mode,
                    if needs_size { 0 } else { source.size },
                    if needs_mtime {
                        0
                    } else {
                        u64::try_from(time.seconds).unwrap_or(0)
                    },
                    if source.kind == EntryKind::Directory {
                        TYPE_DIRECTORY
                    } else {
                        TYPE_REGULAR
                    },
                )?;
                writer
                    .write_all(&header)
                    .map_err(|error| write_failure("failed to write tar header", error))?;
                write_source_entry(writer, source, cancel)?;
                entries = entries
                    .checked_add(1)
                    .ok_or_else(|| limit_error("tar entry count overflows"))?;
                if source.kind == EntryKind::File {
                    file_bytes = file_bytes
                        .checked_add(source.size)
                        .ok_or_else(|| limit_error("tar file byte count overflows"))?;
                }
                continue;
            }
        };
        let header = build_header(
            name_field,
            prefix,
            mode,
            if needs_size { 0 } else { source.size },
            if needs_mtime {
                0
            } else {
                u64::try_from(time.seconds).unwrap_or(0)
            },
            if source.kind == EntryKind::Directory {
                TYPE_DIRECTORY
            } else {
                TYPE_REGULAR
            },
        )?;
        writer
            .write_all(&header)
            .map_err(|error| write_failure("failed to write tar header", error))?;
        write_source_entry(writer, source, cancel)?;
        entries = entries
            .checked_add(1)
            .ok_or_else(|| limit_error("tar entry count overflows"))?;
        if source.kind == EntryKind::File {
            file_bytes = file_bytes
                .checked_add(source.size)
                .ok_or_else(|| limit_error("tar file byte count overflows"))?;
        }
    }
    let trailer = [0_u8; BLOCK_SIZE * 2];
    writer
        .write_all(&trailer)
        .map_err(|error| write_failure("failed to write tar trailer", error))?;
    writer
        .flush()
        .map_err(|error| write_failure("failed to flush tar output", error))?;
    Ok(TarCreateSummary {
        entries,
        file_bytes,
    })
}

fn write_zero_padding<W: Write>(writer: &mut W, size: u64) -> Result<(), RnError> {
    let padding = padding_for(size) as usize;
    if padding != 0 {
        writer
            .write_all(&[0_u8; BLOCK_SIZE][..padding])
            .map_err(|error| write_failure("failed to write tar padding", error))?;
    }
    Ok(())
}

fn write_source_entry<W: Write>(
    writer: &mut W,
    source: &TarSourceEntry,
    cancel: &CancelToken,
) -> Result<(), RnError> {
    if source.kind == EntryKind::Directory {
        return Ok(());
    }
    let mut file = File::open(&source.fs_path).map_err(|error| {
        io_failure(
            &format!("failed to open source file '{}'", source.fs_path.display()),
            error,
        )
    })?;
    let initial = file
        .metadata()
        .map_err(|error| read_failure("failed to inspect source", error))?;
    verify_source_snapshot(source, &initial)?;
    let mut written = 0_u64;
    let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
    loop {
        cancel.check()?;
        let count = file
            .read(&mut buffer)
            .map_err(|error| read_failure("failed to read source", error))?;
        if count == 0 {
            break;
        }
        writer
            .write_all(&buffer[..count])
            .map_err(|error| write_failure("failed to write tar entry data", error))?;
        written = written
            .checked_add(count as u64)
            .ok_or_else(|| limit_error("tar source size overflows"))?;
        if written > source.size {
            return Err(source_changed("source file grew while archiving"));
        }
    }
    let final_metadata = file
        .metadata()
        .map_err(|error| read_failure("failed to re-inspect source", error))?;
    if written != source.size
        || !final_metadata.is_file()
        || final_metadata.len() != source.size
        || final_metadata.modified().ok() != source.modified
    {
        return Err(source_changed("source file changed while archiving"));
    }
    write_zero_padding(writer, source.size)?;
    Ok(())
}

fn verify_source_snapshot(
    source: &TarSourceEntry,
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

/// Creates a tar or tar.gz archive at `output_path` through the confined output layer.
pub fn create_tar_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &TarCreateOptions,
    limits: &Limits,
) -> Result<TarCreateSummary, RnError> {
    if let Some(level) = options.gzip_level
        && level > 9
    {
        return Err(RnError::usage(
            "gzip compression level must be between 0 and 9",
        ));
    }
    validate_output_path(output_path, inputs)?;
    let sources = collect_tar_sources(inputs, limits)?;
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
    let cancel = CancelToken::new();
    let summary = if let Some(level) = options.gzip_level {
        let mut encoder = GzBuilder::new()
            .mtime(0)
            .operating_system(255)
            .write(&mut pending, Compression::new(u32::from(level)));
        let summary = write_tar_stream(&mut encoder, &sources, options, &cancel)?;
        encoder
            .finish()
            .map_err(|error| write_failure("failed to finish gzip stream", error))?;
        summary
    } else {
        write_tar_stream(&mut pending, &sources, options, &cancel)?
    };
    pending.commit()?;
    Ok(summary)
}

/// Lists all entries of a raw tar or tar.gz file after validating the whole stream.
pub fn list_tar_file(path: &Path, gzip: bool, limits: &Limits) -> Result<Vec<TarEntry>, RnError> {
    let file = open_archive_file(path)?;
    if gzip {
        read_entries_from_source(GzipSource::new(file), limits)
    } else {
        read_entries_from_source(PlainSource::new(file), limits)
    }
}

/// Tests structural integrity of a raw tar or tar.gz file.
pub fn test_tar_file(path: &Path, gzip: bool, limits: &Limits) -> Result<TarTestSummary, RnError> {
    let file = open_archive_file(path)?;
    if gzip {
        test_from_source(GzipSource::new(file), limits)
    } else {
        test_from_source(PlainSource::new(file), limits)
    }
}

/// Extracts a raw tar or tar.gz file into an existing confined directory.
pub fn extract_tar_file(
    archive_path: &Path,
    destination: &Path,
    gzip: bool,
    overwrite: bool,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    let file = open_archive_file(archive_path)?;
    let target = TargetDir::open(destination)?;
    let cancel = CancelToken::new();
    if gzip {
        extract_from_source(GzipSource::new(file), &target, overwrite, &cancel, limits)
    } else {
        extract_from_source(PlainSource::new(file), &target, overwrite, &cancel, limits)
    }
}

/// Reads entries from a raw tar stream, draining the complete stream.
pub fn read_tar_entries<R: Read>(reader: R, limits: &Limits) -> Result<Vec<TarEntry>, RnError> {
    read_entries_from_source(PlainSource::new(reader), limits)
}

/// Reads entries from a tar.gz stream, draining and validating all gzip members.
pub fn read_tar_gz_entries<R: Read>(reader: R, limits: &Limits) -> Result<Vec<TarEntry>, RnError> {
    read_entries_from_source(GzipSource::new(reader), limits)
}

/// Tests a raw tar stream without writing output.
pub fn test_tar<R: Read>(reader: R, limits: &Limits) -> Result<TarTestSummary, RnError> {
    test_from_source(PlainSource::new(reader), limits)
}

/// Tests a tar.gz stream without writing output.
pub fn test_tar_gz<R: Read>(reader: R, limits: &Limits) -> Result<TarTestSummary, RnError> {
    test_from_source(GzipSource::new(reader), limits)
}

/// Extracts a raw tar stream into an existing confined directory.
pub fn extract_tar<R: Read>(
    reader: R,
    target: &TargetDir,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    extract_from_source(PlainSource::new(reader), target, overwrite, cancel, limits)
}

/// Extracts a tar.gz stream into an existing confined directory.
pub fn extract_tar_gz<R: Read>(
    reader: R,
    target: &TargetDir,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    extract_from_source(GzipSource::new(reader), target, overwrite, cancel, limits)
}

fn read_entries_from_source<S: ByteSource>(
    source: S,
    limits: &Limits,
) -> Result<Vec<TarEntry>, RnError> {
    let mut reader = TarReader::new(source, limits);
    let mut entries = Vec::new();
    while let Some(entry) = reader.next_entry()? {
        entries.push(entry);
        reader.skip_data()?;
    }
    Ok(entries)
}

fn test_from_source<S: ByteSource>(source: S, limits: &Limits) -> Result<TarTestSummary, RnError> {
    let mut reader = TarReader::new(source, limits);
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    while let Some(entry) = reader.next_entry()? {
        if entry.kind == EntryKind::File {
            files += 1;
            bytes = bytes
                .checked_add(entry.size)
                .ok_or_else(|| limit_error("tar byte count overflows"))?;
        }
        reader.skip_data()?;
    }
    Ok(TarTestSummary { files, bytes })
}

fn extract_from_source<S: ByteSource>(
    source: S,
    target: &TargetDir,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    let mut reader = TarReader::new(source, limits);
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    loop {
        cancel.check()?;
        let entry = match reader.next_entry() {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(error) => return Err(incomplete_extraction(error, files)),
        };
        let result = (|| -> Result<(), RnError> {
            match entry.kind {
                EntryKind::Directory => {
                    reader.skip_data()?;
                    target.create_dir_all(&entry.path)?;
                }
                EntryKind::File => {
                    let mut pending = target.create_file(&entry.path, overwrite)?;
                    let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
                    let mut written = 0_u64;
                    loop {
                        cancel.check()?;
                        let count = reader.read_data(&mut buffer)?;
                        if count == 0 {
                            break;
                        }
                        pending.write_all(&buffer[..count]).map_err(|error| {
                            RnError::new(
                                ErrorCode::IoError,
                                format!("failed to write extracted tar data: {error}"),
                            )
                        })?;
                        written = written
                            .checked_add(count as u64)
                            .ok_or_else(|| limit_error("extracted byte count overflows"))?;
                        if written > entry.size {
                            return Err(corrupt("tar entry produced more bytes than declared"));
                        }
                    }
                    reader.skip_data()?;
                    if written != entry.size {
                        return Err(corrupt("tar entry data is shorter than its declared size"));
                    }
                    apply_tar_metadata(&pending, &entry)?;
                    pending.commit()?;
                    files += 1;
                    bytes = bytes
                        .checked_add(written)
                        .ok_or_else(|| limit_error("extracted byte count overflows"))?;
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            return Err(incomplete_extraction(error, files));
        }
    }
    Ok(TarExtractSummary { files, bytes })
}

fn apply_tar_metadata(pending: &PendingFile, entry: &TarEntry) -> Result<(), RnError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let safe_mode = 0o600 | (entry.mode & 0o111);
        pending.set_permissions(std::fs::Permissions::from_mode(safe_mode))?;
    }
    if let Some(modified) = entry.modified.and_then(TarTime::to_system_time) {
        pending.set_modified_time(modified)?;
    }
    Ok(())
}

fn incomplete_extraction(error: RnError, committed_files: u64) -> RnError {
    if committed_files == 0 {
        error
    } else {
        RnError::new(
            error.code(),
            format!(
                "extraction incomplete after {committed_files} committed files: {}",
                error.message()
            ),
        )
    }
}

fn open_archive_file(path: &Path) -> Result<File, RnError> {
    File::open(path).map_err(|error| {
        io_failure(
            &format!("failed to open archive '{}'", path.display()),
            error,
        )
    })
}

#[cfg(test)]
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn invalid_format(message: &str) -> RnError {
    RnError::new(ErrorCode::InvalidFormat, message)
}

fn corrupt(message: &str) -> RnError {
    RnError::new(ErrorCode::CorruptData, message)
}

fn unsupported_feature(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::UnsupportedFeature, message)
}

fn policy_error(message: &str) -> RnError {
    RnError::new(ErrorCode::PolicyDenied, message)
}

fn limit_error(message: &str) -> RnError {
    RnError::new(ErrorCode::LimitExceeded, message)
}

fn source_changed(message: &str) -> RnError {
    RnError::new(ErrorCode::IoError, message)
}

fn internal_error(message: &str) -> RnError {
    RnError::new(ErrorCode::InternalError, message)
}

fn io_failure(context: &str, error: io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

fn read_failure(context: &str, error: io::Error) -> RnError {
    io_failure(context, error)
}

fn write_failure(context: &str, error: io::Error) -> RnError {
    io_failure(context, error)
}

#[cfg(test)]
mod tests {
    use super::{
        TarTime, build_header, civil_from_days, days_from_civil, escape_display, padding_for,
        parse_pax_records, pax_record,
    };

    #[test]
    fn time_conversion_round_trips_and_formats() {
        for days in [-10_000, -1, 0, 1, 10_957, 20_000, 46_000] {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), days);
        }
        let time = TarTime::new(1_787_000_000, 123_000_000).expect("time");
        assert_eq!(time.to_string(), "2026-08-17 20:53:20.123000000");
        assert_eq!(
            TarTime::from_pax_value(time.to_pax_value().as_bytes()).expect("parse"),
            time
        );
        let negative = TarTime::new(-1, 500_000_000).expect("negative time");
        assert_eq!(negative.to_pax_value(), "-0.5");
        assert_eq!(
            TarTime::from_pax_value(negative.to_pax_value().as_bytes()).expect("parse"),
            negative
        );
    }

    #[test]
    fn pax_records_reject_unknown_keywords_and_parse_common_ones() {
        let mut valid = pax_record("path", b"hello/world.txt").expect("record");
        valid.extend_from_slice(&pax_record("mtime", b"1234.5").expect("record"));
        let parsed = parse_pax_records(&valid, false).expect("common PAX keys");
        assert_eq!(parsed.path.as_deref(), Some(b"hello/world.txt".as_slice()));
        assert_eq!(
            parsed.mtime,
            Some(TarTime::new(1234, 500_000_000).expect("time"))
        );
        let unknown = pax_record("x-vendor", b"x").expect("record");
        assert_eq!(
            parse_pax_records(&unknown, false)
                .expect_err("unknown keyword")
                .code(),
            crate::ErrorCode::UnsupportedFeature
        );
    }

    #[test]
    fn header_checksum_and_padding_helpers() {
        let header = build_header(b"hello.txt", &[], 0o644, 5, 0, b'0').expect("header");
        assert_eq!(&header[257..263], b"ustar\0");
        assert!(super::checksum_matches(&header));
        assert_eq!(padding_for(0), 0);
        assert_eq!(padding_for(1), 511);
        assert_eq!(padding_for(512), 0);
        let mut base256 = [0_u8; 12];
        base256[0] = 0x80;
        base256[11] = 5;
        assert_eq!(super::parse_number(&base256, false), Some(5));
    }

    #[test]
    fn display_escapes_controls_and_invalid_bytes() {
        assert_eq!(escape_display(b"plain.txt"), "plain.txt");
        assert_eq!(escape_display(b"bad\nname"), r"bad\x0aname");
        assert!(escape_display(&[0xff, b'a']).contains("\\xff"));
    }
}
