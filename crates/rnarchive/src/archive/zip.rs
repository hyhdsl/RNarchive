// SPDX-License-Identifier: GPL-3.0-or-later

//! ZIP container reader and writer for the v0.1.0 profile.
//!
//! Supported: Store, raw Deflate, ZIP64, UTF-8 names, CP437 name fallback,
//! regular files, directories, and per-entry CRC-32 verification.
//! Unsupported: encryption, multi-disk archives, prefixed/SFX archives,
//! Deflate64 and other methods, links and special entries.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use rnarchive_io::{PendingFile, SafePath, TargetDir};
use rnarchive_kernels::Crc32;

use crate::archive::cp437;
use crate::archive::source::{SourceEntry, collect_sources, validate_output_path};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

const LFH_SIGNATURE: u32 = 0x0403_4b50;
const CDH_SIGNATURE: u32 = 0x0201_4b50;
const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const ZIP64_EOCD_SIGNATURE: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
const ZIP64_EXTRA_ID: u16 = 0x0001;
const AES_EXTRA_ID: u16 = 0x9901;
const STRONG_ENCRYPTION_EXTRA_ID: u16 = 0x0017;
const UNICODE_PATH_EXTRA_ID: u16 = 0x7075;
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const FLAG_UTF8: u16 = 0x0800;
const ALLOWED_FLAGS: u16 = FLAG_DATA_DESCRIPTOR | FLAG_UTF8 | 0x0006;
const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const ZIP64_U32_LIMIT: u64 = u32::MAX as u64;
const MAX_EOCD_SIZE: usize = 22 + 65_535;
const COPY_BUFFER_SIZE: usize = 64 * 1024;
const UNIX_HOST: u8 = 3;
const VERSION_MADE_BY: u16 = 0x0314;
const FILE_TYPE_MASK: u32 = 0o170000;
const FILE_TYPE_REGULAR: u32 = 0o100000;
const FILE_TYPE_DIRECTORY: u32 = 0o040000;
const FILE_TYPE_SYMLINK: u32 = 0o120000;
const DEFAULT_DIRECTORY_MODE: u32 = 0o040755;
const DEFAULT_FILE_MODE: u32 = 0o100644;
const EXECUTABLE_FILE_MODE: u32 = 0o100755;

/// Broken-down UTC DOS timestamp stored by a ZIP entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ZipTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl ZipTime {
    const MIN: Self = Self {
        year: 1980,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    };
    const MAX: Self = Self {
        year: 2107,
        month: 12,
        day: 31,
        hour: 23,
        minute: 59,
        second: 58,
    };

    fn from_system_time(time: Option<SystemTime>, reproducible: bool) -> Self {
        if reproducible {
            return Self::MIN;
        }
        let Some(time) = time else {
            return Self::MIN;
        };
        let Ok(duration) = time.duration_since(UNIX_EPOCH) else {
            return Self::MIN;
        };
        let seconds = duration.as_secs();
        let days = (seconds / 86_400) as i64;
        let day_seconds = seconds % 86_400;
        let (year, month, day) = civil_from_days(days);
        if year < 1980 {
            return Self::MIN;
        }
        if year > 2107 {
            return Self::MAX;
        }
        Self {
            year: year as u16,
            month: month as u8,
            day: day as u8,
            hour: (day_seconds / 3600) as u8,
            minute: ((day_seconds % 3600) / 60) as u8,
            second: ((day_seconds % 60) & !1) as u8,
        }
    }

    fn from_dos(date: u16, time: u16) -> Option<Self> {
        let year = 1980 + (date >> 9);
        let month = ((date >> 5) & 0x0F) as u8;
        let day = (date & 0x1F) as u8;
        let hour = ((time >> 11) & 0x1F) as u8;
        let minute = ((time >> 5) & 0x3F) as u8;
        let second_pair = (time & 0x1F) as u8;
        if !(1..=12).contains(&month)
            || day == 0
            || u16::from(day) > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second_pair > 29
        {
            return None;
        }
        Some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second: second_pair * 2,
        })
    }

    fn to_dos(self) -> (u16, u16) {
        let date = ((self.year - 1980) << 9) | (u16::from(self.month) << 5) | u16::from(self.day);
        let time = (u16::from(self.hour) << 11)
            | (u16::from(self.minute) << 5)
            | u16::from(self.second / 2);
        (date, time)
    }

    /// Converts this timestamp to a UTC `SystemTime`.
    pub fn to_system_time(self) -> Option<SystemTime> {
        let days = days_from_civil(
            i64::from(self.year),
            i64::from(self.month),
            i64::from(self.day),
        );
        let seconds = days.checked_mul(86_400)?
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second);
        let seconds = u64::try_from(seconds).ok()?;
        UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
    }
}

impl std::fmt::Display for ZipTime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// Options controlling ZIP creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipCreateOptions {
    /// Deflate level 1..9; 0 stores entries without compression.
    pub level: u8,
    /// Fixes timestamps to 1980-01-01 00:00:00 UTC for reproducible output.
    pub reproducible: bool,
}

impl Default for ZipCreateOptions {
    fn default() -> Self {
        Self {
            level: 6,
            reproducible: false,
        }
    }
}

/// Summary of a completed ZIP creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreateSummary {
    /// Number of entries written.
    pub entries: u64,
    /// Total uncompressed bytes of regular files.
    pub uncompressed_size: u64,
    /// Total compressed bytes of regular files.
    pub compressed_size: u64,
}

/// Summary of a completed ZIP extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractSummary {
    /// Number of regular files committed.
    pub files: u64,
    /// Total uncompressed bytes committed.
    pub bytes: u64,
}

/// Summary of a completed ZIP integrity test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestSummary {
    /// Number of regular files verified.
    pub files: u64,
    /// Total uncompressed bytes verified.
    pub bytes: u64,
}

/// Archive-level information derived from the central directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipInfo {
    /// Number of entries.
    pub entries: u64,
    /// Total declared uncompressed bytes of regular files.
    pub uncompressed_size: u64,
    /// Total declared compressed bytes of regular files.
    pub compressed_size: u64,
    /// Whether ZIP64 records are used.
    pub zip64: bool,
    /// Archive comment length in bytes.
    pub comment_length: u16,
}

/// A parsed ZIP entry with validated local header information.
#[derive(Debug, Clone)]
pub struct ZipEntry {
    name: String,
    name_bytes: Vec<u8>,
    path: SafePath,
    kind: EntryKind,
    method: u16,
    flags: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    data_offset: u64,
    modified: Option<ZipTime>,
    unix_mode: Option<u32>,
    uses_zip64: bool,
}

impl ZipEntry {
    /// Returns the validated destination path.
    pub fn safe_path(&self) -> &SafePath {
        &self.path
    }

    /// Returns whether this is a regular file or directory.
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Returns the compression method ID.
    pub const fn method(&self) -> u16 {
        self.method
    }

    /// Returns the declared uncompressed size.
    pub const fn uncompressed_size(&self) -> u64 {
        self.uncompressed_size
    }

    /// Returns the compressed data size.
    pub const fn compressed_size(&self) -> u64 {
        self.compressed_size
    }

    /// Returns the expected CRC-32.
    pub const fn crc32(&self) -> u32 {
        self.crc32
    }

    /// Returns the decoded modification time when the DOS fields are valid.
    pub const fn modified(&self) -> Option<ZipTime> {
        self.modified
    }

    /// Returns the Unix mode bits stored by a Unix host, if any.
    pub const fn unix_mode(&self) -> Option<u32> {
        self.unix_mode
    }

    /// Returns whether this entry uses ZIP64 fields.
    pub const fn uses_zip64(&self) -> bool {
        self.uses_zip64
    }

    /// Returns the archive name with control characters escaped for display.
    pub fn display_name(&self) -> String {
        escape_display(&self.name)
    }
}

/// An opened ZIP archive with validated central and local headers.
#[derive(Debug)]
pub struct ZipArchive<R> {
    reader: R,
    entries: Vec<ZipEntry>,
    zip64: bool,
    comment_length: u16,
}

impl<R: Read + Seek> ZipArchive<R> {
    /// Opens and validates a ZIP archive without writing any output.
    pub fn open(mut reader: R, limits: &Limits) -> Result<Self, RnError> {
        let archive_len = reader
            .seek(SeekFrom::End(0))
            .map_err(|error| io_failure("failed to determine archive length", error))?;
        if archive_len < 22 {
            return Err(invalid_format("file is too small to be a ZIP archive"));
        }

        let tail_len = usize::try_from(archive_len.min(MAX_EOCD_SIZE as u64))
            .map_err(|_| invalid_format("archive is too large for this platform"))?;
        let tail_start = archive_len - tail_len as u64;
        let mut tail = vec![0_u8; tail_len];
        read_exact_at(&mut reader, tail_start, &mut tail, archive_len)?;
        let rel_eocd = find_eocd(&tail)
            .ok_or_else(|| invalid_format("end of central directory record not found"))?;
        let eocd_offset = tail_start + rel_eocd as u64;
        let eocd = &tail[rel_eocd..rel_eocd + 22];

        let mut disk_number = u32::from(le_u16(eocd, 4));
        let mut cd_disk_number = u32::from(le_u16(eocd, 6));
        let disk_entries16 = le_u16(eocd, 8);
        let total_entries16 = le_u16(eocd, 10);
        let cd_size32 = le_u32(eocd, 12);
        let cd_offset32 = le_u32(eocd, 16);
        let comment_length = le_u16(eocd, 20);
        let mut total_entries = u64::from(total_entries16);
        let mut cd_size = u64::from(cd_size32);
        let mut cd_offset = u64::from(cd_offset32);
        let needs_zip64 = disk_entries16 == u16::MAX
            || total_entries16 == u16::MAX
            || cd_size32 == u32::MAX
            || cd_offset32 == u32::MAX;
        let mut zip64 = false;
        let mut boundary = eocd_offset;

        if needs_zip64 {
            if eocd_offset < 20 {
                return Err(corrupt("ZIP64 locator is missing"));
            }
            let mut locator = [0_u8; 20];
            read_exact_at(&mut reader, eocd_offset - 20, &mut locator, archive_len)?;
            if le_u32(&locator, 0) != ZIP64_LOCATOR_SIGNATURE {
                return Err(corrupt("ZIP64 locator signature is invalid"));
            }
            if le_u32(&locator, 4) != 0 || le_u32(&locator, 16) != 1 {
                return Err(unsupported_feature(
                    "multi-disk ZIP archives are not supported",
                ));
            }
            let z64_offset = le_u64(&locator, 8);
            let locator_offset = eocd_offset - 20;
            if z64_offset
                .checked_add(56)
                .is_none_or(|end| end > locator_offset)
            {
                return Err(corrupt("ZIP64 end of central directory is out of range"));
            }
            let mut z64 = [0_u8; 56];
            read_exact_at(&mut reader, z64_offset, &mut z64, archive_len)?;
            if le_u32(&z64, 0) != ZIP64_EOCD_SIGNATURE {
                return Err(corrupt(
                    "ZIP64 end of central directory signature is invalid",
                ));
            }
            let record_size = le_u64(&z64, 4);
            if record_size < 44
                || z64_offset
                    .checked_add(12)
                    .and_then(|value| value.checked_add(record_size))
                    .is_none_or(|end| end > locator_offset)
            {
                return Err(corrupt(
                    "ZIP64 end of central directory record size is invalid",
                ));
            }
            disk_number = le_u32(&z64, 16);
            cd_disk_number = le_u32(&z64, 20);
            let disk_entries64 = le_u64(&z64, 24);
            total_entries = le_u64(&z64, 32);
            cd_size = le_u64(&z64, 40);
            cd_offset = le_u64(&z64, 48);
            if disk_entries64 != total_entries {
                return Err(unsupported_feature(
                    "multi-disk ZIP archives are not supported",
                ));
            }
            zip64 = true;
            boundary = z64_offset;
        } else if u64::from(disk_entries16) != u64::from(total_entries16) {
            return Err(unsupported_feature(
                "multi-disk ZIP archives are not supported",
            ));
        }
        if disk_number != 0 || cd_disk_number != 0 {
            return Err(unsupported_feature(
                "multi-disk ZIP archives are not supported",
            ));
        }

        let mut first = [0_u8; 4];
        read_exact_at(&mut reader, 0, &mut first, archive_len)?;
        let first_signature = le_u32(&first, 0);
        let is_empty = total_entries == 0
            && cd_size == 0
            && cd_offset == 0
            && first_signature == EOCD_SIGNATURE
            && eocd_offset == 0;
        if !is_empty && first_signature != LFH_SIGNATURE {
            return Err(unsupported_feature(
                "prefixed or self-extracting ZIP archives are not supported",
            ));
        }
        if is_empty {
            return Ok(Self {
                reader,
                entries: Vec::new(),
                zip64,
                comment_length,
            });
        }

        let cd_end = cd_offset
            .checked_add(cd_size)
            .filter(|&end| end <= boundary)
            .ok_or_else(|| corrupt("central directory is outside ZIP data"))?;
        if total_entries > limits.max_entries {
            return Err(RnError::new(
                ErrorCode::LimitExceeded,
                format!("ZIP entry count ({total_entries}) exceeds limit"),
            ));
        }
        if total_entries > cd_size / 46 {
            return Err(corrupt(
                "central directory entry count exceeds its recorded size",
            ));
        }

        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        let mut total_uncompressed = 0_u64;
        let mut pos = cd_offset;
        for _ in 0..total_entries {
            if pos.checked_add(46).is_none_or(|end| end > cd_end) {
                return Err(corrupt("central directory is truncated"));
            }
            let mut fixed = [0_u8; 46];
            read_exact_at(&mut reader, pos, &mut fixed, archive_len)?;
            if le_u32(&fixed, 0) != CDH_SIGNATURE {
                return Err(corrupt("central directory header signature is invalid"));
            }
            let version_made_by = le_u16(&fixed, 4);
            let flags = le_u16(&fixed, 8);
            let method = le_u16(&fixed, 10);
            let dos_time = le_u16(&fixed, 12);
            let dos_date = le_u16(&fixed, 14);
            let crc = le_u32(&fixed, 16);
            let compressed32 = le_u32(&fixed, 20);
            let uncompressed32 = le_u32(&fixed, 24);
            let name_len = u64::from(le_u16(&fixed, 28));
            let extra_len = u64::from(le_u16(&fixed, 30));
            let entry_comment_len = u64::from(le_u16(&fixed, 32));
            let disk_start16 = le_u16(&fixed, 34);
            let external_attributes = le_u32(&fixed, 38);
            let local_offset32 = le_u32(&fixed, 42);

            let next = pos
                .checked_add(46)
                .and_then(|value| value.checked_add(name_len))
                .and_then(|value| value.checked_add(extra_len))
                .and_then(|value| value.checked_add(entry_comment_len))
                .filter(|&end| end <= cd_end)
                .ok_or_else(|| corrupt("central directory entry extends past its boundary"))?;
            let name_bytes = read_vec_at(&mut reader, pos + 46, name_len, archive_len)?;
            let extra_bytes =
                read_vec_at(&mut reader, pos + 46 + name_len, extra_len, archive_len)?;
            pos = next;

            if flags & !ALLOWED_FLAGS != 0 {
                return Err(RnError::new(
                    ErrorCode::UnsupportedFeature,
                    format!(
                        "unsupported ZIP flags 0x{flags:04x} (encryption or patching is not supported)"
                    ),
                ));
            }
            if method != METHOD_STORE && method != METHOD_DEFLATE {
                return Err(RnError::new(
                    ErrorCode::UnsupportedMethod,
                    format!("ZIP compression method {method} is not supported"),
                ));
            }
            let name = decode_name(&name_bytes, flags & FLAG_UTF8 != 0)?;
            validate_entry_name(&name)?;

            let needs_uncompressed = uncompressed32 == u32::MAX;
            let needs_compressed = compressed32 == u32::MAX;
            let needs_offset = local_offset32 == u32::MAX;
            let needs_disk = disk_start16 == u16::MAX;
            let extra = parse_extra(
                &extra_bytes,
                needs_uncompressed,
                needs_compressed,
                needs_offset,
                needs_disk,
                flags & FLAG_UTF8 != 0,
            )?;
            let uncompressed_size = if needs_uncompressed {
                extra
                    .uncompressed
                    .ok_or_else(|| corrupt("ZIP64 uncompressed size is missing"))?
            } else {
                u64::from(uncompressed32)
            };
            let compressed_size = if needs_compressed {
                extra
                    .compressed
                    .ok_or_else(|| corrupt("ZIP64 compressed size is missing"))?
            } else {
                u64::from(compressed32)
            };
            let local_header_offset = if needs_offset {
                extra
                    .local_offset
                    .ok_or_else(|| corrupt("ZIP64 local header offset is missing"))?
            } else {
                u64::from(local_offset32)
            };
            let disk_start = if needs_disk {
                extra
                    .disk_start
                    .ok_or_else(|| corrupt("ZIP64 disk number is missing"))?
            } else {
                u32::from(disk_start16)
            };
            if disk_start != 0 {
                return Err(unsupported_feature(
                    "multi-disk ZIP archives are not supported",
                ));
            }

            let (unix_mode, is_directory) =
                classify_attributes(version_made_by, external_attributes, name.ends_with('/'))?;
            let trimmed_name = if name.ends_with('/') {
                &name[..name.len() - 1]
            } else {
                &name[..]
            };
            if trimmed_name.is_empty() {
                return Err(policy_error("ZIP entry name must not be empty"));
            }
            let path = SafePath::parse(Path::new(trimmed_name))?;
            let name_len_u64 = name_bytes.len() as u64;
            let path_len = path.as_path().to_string_lossy().len() as u64;
            limits.check_name_bytes(name_len_u64)?;
            limits.check_path(path_len, path.component_count())?;
            limits.check_entry_size(uncompressed_size)?;
            if !is_directory {
                total_uncompressed = total_uncompressed
                    .checked_add(uncompressed_size)
                    .ok_or_else(|| limit_error("total uncompressed size overflows"))?;
                limits.check_total_size(total_uncompressed)?;
            }
            if !seen.insert(path.as_path().to_path_buf()) {
                return Err(policy_error("duplicate ZIP entry path"));
            }
            let modified = ZipTime::from_dos(dos_date, dos_time);
            entries.push(ZipEntry {
                name,
                name_bytes,
                path,
                kind: if is_directory {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                method,
                flags,
                crc32: crc,
                compressed_size,
                uncompressed_size,
                local_header_offset,
                data_offset: 0,
                modified,
                unix_mode,
                uses_zip64: needs_uncompressed || needs_compressed || needs_offset || needs_disk,
            });
        }
        if pos != cd_end {
            return Err(corrupt("central directory has unconsumed bytes"));
        }
        for entry in &mut entries {
            validate_local_header(&mut reader, archive_len, entry, cd_offset)?;
        }
        if entries.is_empty() {
            return Err(corrupt("central directory declares no entries"));
        }
        Ok(Self {
            reader,
            entries,
            zip64,
            comment_length,
        })
    }

    /// Returns the validated entries in central-directory order.
    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    /// Returns archive-level summary information.
    pub fn info(&self) -> ZipInfo {
        let mut uncompressed_size = 0_u64;
        let mut compressed_size = 0_u64;
        for entry in &self.entries {
            if entry.kind == EntryKind::File {
                uncompressed_size = uncompressed_size.saturating_add(entry.uncompressed_size);
                compressed_size = compressed_size.saturating_add(entry.compressed_size);
            }
        }
        ZipInfo {
            entries: self.entries.len() as u64,
            uncompressed_size,
            compressed_size,
            zip64: self.zip64,
            comment_length: self.comment_length,
        }
    }

    /// Verifies every regular file without writing extracted output.
    pub fn test(&mut self, cancel: &CancelToken) -> Result<TestSummary, RnError> {
        let Self {
            reader, entries, ..
        } = self;
        let mut files = 0_u64;
        let mut bytes = 0_u64;
        let mut sink = io::sink();
        for entry in entries.iter() {
            cancel.check()?;
            if entry.kind == EntryKind::File {
                copy_entry(reader, entry, &mut sink, cancel)?;
                files += 1;
                bytes = bytes
                    .checked_add(entry.uncompressed_size)
                    .ok_or_else(|| limit_error("verified byte count overflows"))?;
            }
        }
        Ok(TestSummary { files, bytes })
    }

    /// Extracts entries into a confined destination directory.
    pub fn extract(
        &mut self,
        target: &TargetDir,
        overwrite: bool,
        cancel: &CancelToken,
    ) -> Result<ExtractSummary, RnError> {
        let Self {
            reader, entries, ..
        } = self;
        let mut files = 0_u64;
        let mut bytes = 0_u64;
        for entry in entries.iter() {
            let result = (|| -> Result<(), RnError> {
                cancel.check()?;
                match entry.kind {
                    EntryKind::Directory => {
                        target.create_dir_all(&entry.path)?;
                    }
                    EntryKind::File => {
                        let mut pending = target.create_file(&entry.path, overwrite)?;
                        copy_entry(reader, entry, &mut pending, cancel)?;
                        apply_metadata(&pending, entry)?;
                        pending.commit()?;
                        files += 1;
                        bytes = bytes
                            .checked_add(entry.uncompressed_size)
                            .ok_or_else(|| limit_error("extracted byte count overflows"))?;
                    }
                }
                Ok(())
            })();
            if let Err(error) = result {
                if files == 0 {
                    return Err(error);
                }
                return Err(RnError::new(
                    error.code(),
                    format!(
                        "extraction incomplete after {files} committed files: {}",
                        error.message()
                    ),
                ));
            }
        }
        Ok(ExtractSummary { files, bytes })
    }
}

/// Creates a ZIP archive from validated sources into an uncommitted output.
pub fn create_zip(
    output: &mut PendingFile,
    sources: &[SourceEntry],
    options: &ZipCreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<CreateSummary, RnError> {
    if options.level > 9 {
        return Err(RnError::usage(
            "ZIP compression level must be between 0 and 9",
        ));
    }
    output.truncate(0)?;
    output.seek(SeekFrom::Start(0))?;

    let mut records: Vec<CentralRecord> = Vec::with_capacity(sources.len());
    let mut total_uncompressed = 0_u64;
    let mut total_compressed = 0_u64;
    for source in sources {
        cancel.check()?;
        let time = ZipTime::from_system_time(source.modified, options.reproducible);
        let (dos_date, dos_time) = time.to_dos();
        let local_offset = output.stream_position()?;
        match source.kind {
            EntryKind::Directory => {
                let name = format!("{}/", source.stored_path);
                let name_bytes = name.as_bytes();
                if name_bytes.len() > usize::from(u16::MAX) {
                    return Err(policy_error("ZIP entry name is too long"));
                }
                write_local_header(
                    output,
                    20,
                    METHOD_STORE,
                    dos_date,
                    dos_time,
                    name_bytes,
                    false,
                )?;
                records.push(CentralRecord {
                    name,
                    kind: EntryKind::Directory,
                    method: METHOD_STORE,
                    time,
                    crc32: 0,
                    compressed_size: 0,
                    uncompressed_size: 0,
                    local_header_offset: local_offset,
                    unix_mode: DEFAULT_DIRECTORY_MODE,
                    zip64: false,
                });
            }
            EntryKind::File => {
                let name = source.stored_path.clone();
                let name_bytes = name.as_bytes();
                if name_bytes.len() > usize::from(u16::MAX) {
                    return Err(policy_error("ZIP entry name is too long"));
                }
                let zip64 = source.size >= ZIP64_U32_LIMIT;
                let initial_method = if options.level == 0 || source.size == 0 {
                    METHOD_STORE
                } else {
                    METHOD_DEFLATE
                };
                write_local_header(
                    output,
                    if zip64 { 45 } else { 20 },
                    initial_method,
                    dos_date,
                    dos_time,
                    name_bytes,
                    zip64,
                )?;
                let data_start = output.stream_position()?;
                let (method, crc32, written, compressed_size) = if initial_method == METHOD_DEFLATE
                {
                    let (crc32, written, compressed) =
                        deflate_source(output, source, options.level, data_start, cancel)?;
                    if compressed >= written {
                        output.seek(SeekFrom::Start(data_start))?;
                        output.truncate(data_start)?;
                        output.seek(SeekFrom::Start(data_start))?;
                        let (crc32, written) = store_source(output, source, cancel)?;
                        (METHOD_STORE, crc32, written, written)
                    } else {
                        (METHOD_DEFLATE, crc32, written, compressed)
                    }
                } else {
                    let (crc32, written) = store_source(output, source, cancel)?;
                    (METHOD_STORE, crc32, written, written)
                };
                if written != source.size {
                    return Err(source_changed("source file size changed while archiving"));
                }
                patch_local_header(
                    output,
                    &LocalPatch {
                        header_offset: local_offset,
                        name_len: name_bytes.len(),
                        zip64,
                        method,
                        crc32,
                        compressed_size,
                        uncompressed_size: written,
                    },
                )?;
                output.seek(SeekFrom::End(0))?;
                total_uncompressed = total_uncompressed
                    .checked_add(written)
                    .ok_or_else(|| limit_error("total uncompressed size overflows"))?;
                total_compressed = total_compressed
                    .checked_add(compressed_size)
                    .ok_or_else(|| limit_error("total compressed size overflows"))?;
                limits.check_total_size(total_uncompressed)?;
                records.push(CentralRecord {
                    name,
                    kind: EntryKind::File,
                    method,
                    time,
                    crc32,
                    compressed_size,
                    uncompressed_size: written,
                    local_header_offset: local_offset,
                    unix_mode: if source.executable {
                        EXECUTABLE_FILE_MODE
                    } else {
                        DEFAULT_FILE_MODE
                    },
                    zip64,
                });
            }
        }
    }

    let cd_offset = output.stream_position()?;
    for record in &records {
        write_central_record(output, record)?;
    }
    let cd_end = output.stream_position()?;
    let cd_size = cd_end - cd_offset;
    let entries = records.len() as u64;
    let needs_zip64 = entries >= u64::from(u16::MAX)
        || cd_offset >= ZIP64_U32_LIMIT
        || cd_size >= ZIP64_U32_LIMIT
        || records.iter().any(|record| record.zip64);
    if needs_zip64 {
        let z64_offset = output.stream_position()?;
        let mut z64 = [0_u8; 56];
        put_u32(&mut z64, 0, ZIP64_EOCD_SIGNATURE);
        put_u64(&mut z64, 4, 44);
        put_u16(&mut z64, 12, VERSION_MADE_BY);
        put_u16(&mut z64, 14, 45);
        put_u32(&mut z64, 16, 0);
        put_u32(&mut z64, 20, 0);
        put_u64(&mut z64, 24, entries);
        put_u64(&mut z64, 32, entries);
        put_u64(&mut z64, 40, cd_size);
        put_u64(&mut z64, 48, cd_offset);
        output.write_all(&z64).map_err(write_failure)?;
        let mut locator = [0_u8; 20];
        put_u32(&mut locator, 0, ZIP64_LOCATOR_SIGNATURE);
        put_u32(&mut locator, 4, 0);
        put_u64(&mut locator, 8, z64_offset);
        put_u32(&mut locator, 16, 1);
        output.write_all(&locator).map_err(write_failure)?;
    }
    let mut eocd = [0_u8; 22];
    put_u32(&mut eocd, 0, EOCD_SIGNATURE);
    put_u16(&mut eocd, 4, 0);
    put_u16(&mut eocd, 6, 0);
    put_u16(
        &mut eocd,
        8,
        if needs_zip64 {
            u16::MAX
        } else {
            entries as u16
        },
    );
    put_u16(
        &mut eocd,
        10,
        if needs_zip64 {
            u16::MAX
        } else {
            entries as u16
        },
    );
    put_u32(
        &mut eocd,
        12,
        if needs_zip64 {
            u32::MAX
        } else {
            cd_size as u32
        },
    );
    put_u32(
        &mut eocd,
        16,
        if needs_zip64 {
            u32::MAX
        } else {
            cd_offset as u32
        },
    );
    put_u16(&mut eocd, 20, 0);
    output.write_all(&eocd).map_err(write_failure)?;
    Ok(CreateSummary {
        entries,
        uncompressed_size: total_uncompressed,
        compressed_size: total_compressed,
    })
}

/// Collects inputs, opens the confined output parent and atomically creates a
/// ZIP archive at `output_path`.
pub fn create_zip_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &ZipCreateOptions,
    limits: &Limits,
) -> Result<CreateSummary, RnError> {
    validate_output_path(output_path, inputs)?;
    let sources = collect_sources(inputs, limits)?;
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
    let summary = create_zip(&mut pending, &sources, options, &cancel, limits)?;
    pending.commit()?;
    Ok(summary)
}

/// Opens a ZIP archive and extracts it into an existing confined directory.
pub fn extract_zip_file(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    limits: &Limits,
) -> Result<ExtractSummary, RnError> {
    let file = File::open(archive_path).map_err(|error| {
        io_failure(
            &format!("failed to open archive '{}'", archive_path.display()),
            error,
        )
    })?;
    let mut archive = ZipArchive::open(file, limits)?;
    let target = TargetDir::open(destination)?;
    let cancel = CancelToken::new();
    archive.extract(&target, overwrite, &cancel)
}

#[derive(Debug)]
struct CentralRecord {
    name: String,
    kind: EntryKind,
    method: u16,
    time: ZipTime,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    unix_mode: u32,
    zip64: bool,
}

struct LocalPatch {
    header_offset: u64,
    name_len: usize,
    zip64: bool,
    method: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
}

fn deflate_source(
    output: &mut PendingFile,
    source: &SourceEntry,
    level: u8,
    data_start: u64,
    cancel: &CancelToken,
) -> Result<(u32, u64, u64), RnError> {
    let mut file = File::open(&source.fs_path).map_err(|error| {
        io_failure(
            &format!("failed to open source file '{}'", source.fs_path.display()),
            error,
        )
    })?;
    verify_source_snapshot(source, &file.metadata().map_err(read_failure)?)?;
    let mut crc = Crc32::new();
    let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
    let mut written = 0_u64;
    {
        let mut encoder = DeflateEncoder::new(&mut *output, Compression::new(u32::from(level)));
        loop {
            cancel.check()?;
            let count = file.read(&mut buffer).map_err(read_failure)?;
            if count == 0 {
                break;
            }
            encoder.write_all(&buffer[..count]).map_err(write_failure)?;
            crc.update(&buffer[..count]);
            written = written
                .checked_add(count as u64)
                .ok_or_else(|| limit_error("source size overflows"))?;
            if written > source.size {
                return Err(source_changed("source file grew while archiving"));
            }
        }
        encoder.finish().map_err(write_failure)?;
    }
    verify_source_after_read(source, &file.metadata().map_err(read_failure)?, written)?;
    let end = output.stream_position()?;
    Ok((crc.finalize(), written, end - data_start))
}

fn store_source(
    output: &mut PendingFile,
    source: &SourceEntry,
    cancel: &CancelToken,
) -> Result<(u32, u64), RnError> {
    let mut file = File::open(&source.fs_path).map_err(|error| {
        io_failure(
            &format!("failed to open source file '{}'", source.fs_path.display()),
            error,
        )
    })?;
    verify_source_snapshot(source, &file.metadata().map_err(read_failure)?)?;
    let mut crc = Crc32::new();
    let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
    let mut written = 0_u64;
    loop {
        cancel.check()?;
        let count = file.read(&mut buffer).map_err(read_failure)?;
        if count == 0 {
            break;
        }
        output.write_all(&buffer[..count]).map_err(write_failure)?;
        crc.update(&buffer[..count]);
        written = written
            .checked_add(count as u64)
            .ok_or_else(|| limit_error("source size overflows"))?;
        if written > source.size {
            return Err(source_changed("source file grew while archiving"));
        }
    }
    verify_source_after_read(source, &file.metadata().map_err(read_failure)?, written)?;
    Ok((crc.finalize(), written))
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
    written: u64,
) -> Result<(), RnError> {
    if written != source.size
        || !metadata.is_file()
        || metadata.len() != source.size
        || metadata.modified().ok() != source.modified
    {
        return Err(source_changed("source file changed while archiving"));
    }
    Ok(())
}

fn write_local_header(
    output: &mut PendingFile,
    version_needed: u16,
    method: u16,
    dos_date: u16,
    dos_time: u16,
    name: &[u8],
    zip64: bool,
) -> Result<(), RnError> {
    let mut header = [0_u8; 30];
    put_u32(&mut header, 0, LFH_SIGNATURE);
    put_u16(&mut header, 4, version_needed);
    put_u16(&mut header, 6, FLAG_UTF8);
    put_u16(&mut header, 8, method);
    put_u16(&mut header, 10, dos_time);
    put_u16(&mut header, 12, dos_date);
    put_u32(&mut header, 14, 0);
    put_u32(&mut header, 18, if zip64 { u32::MAX } else { 0 });
    put_u32(&mut header, 22, if zip64 { u32::MAX } else { 0 });
    put_u16(&mut header, 26, name.len() as u16);
    put_u16(&mut header, 28, if zip64 { 20 } else { 0 });
    output.write_all(&header).map_err(write_failure)?;
    output.write_all(name).map_err(write_failure)?;
    if zip64 {
        let mut extra = [0_u8; 20];
        put_u16(&mut extra, 0, ZIP64_EXTRA_ID);
        put_u16(&mut extra, 2, 16);
        put_u64(&mut extra, 4, 0);
        put_u64(&mut extra, 12, 0);
        output.write_all(&extra).map_err(write_failure)?;
    }
    Ok(())
}

fn patch_local_header(output: &mut PendingFile, patch: &LocalPatch) -> Result<(), RnError> {
    let header_offset = patch.header_offset;
    write_at(output, header_offset + 8, &patch.method.to_le_bytes())?;
    write_at(output, header_offset + 14, &patch.crc32.to_le_bytes())?;
    if patch.zip64 {
        let extra_payload = header_offset + 30 + patch.name_len as u64 + 4;
        write_at(
            output,
            extra_payload,
            &patch.uncompressed_size.to_le_bytes(),
        )?;
        write_at(
            output,
            extra_payload + 8,
            &patch.compressed_size.to_le_bytes(),
        )?;
    } else {
        write_at(
            output,
            header_offset + 18,
            &(patch.compressed_size as u32).to_le_bytes(),
        )?;
        write_at(
            output,
            header_offset + 22,
            &(patch.uncompressed_size as u32).to_le_bytes(),
        )?;
    }
    Ok(())
}

fn write_at(output: &mut PendingFile, offset: u64, bytes: &[u8]) -> Result<(), RnError> {
    output.seek(SeekFrom::Start(offset))?;
    output.write_all(bytes).map_err(write_failure)
}

fn write_central_record(output: &mut PendingFile, record: &CentralRecord) -> Result<(), RnError> {
    let name = record.name.as_bytes();
    if name.len() > usize::from(u16::MAX) {
        return Err(policy_error("ZIP entry name is too long"));
    }
    let (dos_date, dos_time) = record.time.to_dos();
    let need_u64_uncompressed = record.uncompressed_size >= ZIP64_U32_LIMIT;
    let need_u64_compressed = record.compressed_size >= ZIP64_U32_LIMIT;
    let need_u64_offset = record.local_header_offset >= ZIP64_U32_LIMIT;
    let mut extra = [0_u8; 28];
    let mut extra_len = 4_usize;
    if need_u64_uncompressed {
        extra[extra_len..extra_len + 8].copy_from_slice(&record.uncompressed_size.to_le_bytes());
        extra_len += 8;
    }
    if need_u64_compressed {
        extra[extra_len..extra_len + 8].copy_from_slice(&record.compressed_size.to_le_bytes());
        extra_len += 8;
    }
    if need_u64_offset {
        extra[extra_len..extra_len + 8].copy_from_slice(&record.local_header_offset.to_le_bytes());
        extra_len += 8;
    }
    let has_extra = extra_len > 4;
    if has_extra {
        put_u16(&mut extra, 0, ZIP64_EXTRA_ID);
        put_u16(&mut extra, 2, (extra_len - 4) as u16);
    } else {
        extra_len = 0;
    }
    let version_needed = if record.zip64 || has_extra { 45 } else { 20 };
    let mut header = [0_u8; 46];
    put_u32(&mut header, 0, CDH_SIGNATURE);
    put_u16(&mut header, 4, VERSION_MADE_BY);
    put_u16(&mut header, 6, version_needed);
    put_u16(&mut header, 8, FLAG_UTF8);
    put_u16(&mut header, 10, record.method);
    put_u16(&mut header, 12, dos_time);
    put_u16(&mut header, 14, dos_date);
    put_u32(&mut header, 16, record.crc32);
    put_u32(
        &mut header,
        20,
        if need_u64_compressed {
            u32::MAX
        } else {
            record.compressed_size as u32
        },
    );
    put_u32(
        &mut header,
        24,
        if need_u64_uncompressed {
            u32::MAX
        } else {
            record.uncompressed_size as u32
        },
    );
    put_u16(&mut header, 28, name.len() as u16);
    put_u16(&mut header, 30, extra_len as u16);
    put_u16(&mut header, 32, 0);
    put_u16(&mut header, 34, 0);
    put_u16(&mut header, 36, 0);
    let mut external_attributes = record.unix_mode << 16;
    if record.kind == EntryKind::Directory {
        external_attributes |= 0x10;
    }
    put_u32(&mut header, 38, external_attributes);
    put_u32(
        &mut header,
        42,
        if need_u64_offset {
            u32::MAX
        } else {
            record.local_header_offset as u32
        },
    );
    output.write_all(&header).map_err(write_failure)?;
    output.write_all(name).map_err(write_failure)?;
    if has_extra {
        output
            .write_all(&extra[..extra_len])
            .map_err(write_failure)?;
    }
    Ok(())
}

fn decode_name(bytes: &[u8], utf8: bool) -> Result<String, RnError> {
    if utf8 {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| corrupt("ZIP entry name is not valid UTF-8"))
    } else {
        Ok(cp437::decode(bytes))
    }
}

fn validate_entry_name(name: &str) -> Result<(), RnError> {
    if name.is_empty() || name.contains('\\') || name.contains('\0') {
        return Err(policy_error(
            "ZIP entry name contains a forbidden separator or NUL byte",
        ));
    }
    Ok(())
}

fn escape_display(name: &str) -> String {
    let mut result = String::with_capacity(name.len());
    for character in name.chars() {
        if character.is_control() {
            use std::fmt::Write as _;
            let _ = write!(result, "\\u{{{:04X}}}", character as u32);
        } else {
            result.push(character);
        }
    }
    result
}

fn classify_attributes(
    version_made_by: u16,
    external_attributes: u32,
    trailing_slash: bool,
) -> Result<(Option<u32>, bool), RnError> {
    let host = (version_made_by >> 8) as u8;
    let mut unix_mode = None;
    let mut unix_directory = false;
    if host == UNIX_HOST {
        let mode = (external_attributes >> 16) & 0xFFFF;
        if mode != 0 {
            let file_type = mode & FILE_TYPE_MASK;
            if file_type == FILE_TYPE_SYMLINK {
                return Err(policy_error("symbolic-link entries are not supported"));
            }
            if file_type != 0 && file_type != FILE_TYPE_REGULAR && file_type != FILE_TYPE_DIRECTORY
            {
                return Err(policy_error("special-file entries are not supported"));
            }
            unix_directory = file_type == FILE_TYPE_DIRECTORY;
            unix_mode = Some(mode);
        }
    }
    let is_directory = trailing_slash || unix_directory || (external_attributes & 0x10) != 0;
    Ok((unix_mode, is_directory))
}

#[derive(Debug, Default)]
struct Zip64Extra {
    uncompressed: Option<u64>,
    compressed: Option<u64>,
    local_offset: Option<u64>,
    disk_start: Option<u32>,
}

fn parse_extra(
    extra: &[u8],
    need_uncompressed: bool,
    need_compressed: bool,
    need_offset: bool,
    need_disk: bool,
    allow_unicode_path: bool,
) -> Result<Zip64Extra, RnError> {
    let mut result = Zip64Extra::default();
    let mut position = 0_usize;
    while position < extra.len() {
        if position + 4 > extra.len() {
            return Err(corrupt("truncated ZIP extra field"));
        }
        let id = le_u16(extra, position);
        let length = usize::from(le_u16(extra, position + 2));
        position += 4;
        let end = position
            .checked_add(length)
            .filter(|&end| end <= extra.len())
            .ok_or_else(|| corrupt("ZIP extra field extends past its boundary"))?;
        let data = &extra[position..end];
        position = end;
        match id {
            ZIP64_EXTRA_ID => {
                let mut cursor = 0_usize;
                if need_uncompressed {
                    result.uncompressed = Some(read_extra_u64(data, &mut cursor)?);
                }
                if need_compressed {
                    result.compressed = Some(read_extra_u64(data, &mut cursor)?);
                }
                if need_offset {
                    result.local_offset = Some(read_extra_u64(data, &mut cursor)?);
                }
                if need_disk {
                    if cursor + 4 > data.len() {
                        return Err(corrupt("ZIP64 disk-number field is missing"));
                    }
                    result.disk_start = Some(le_u32(data, cursor));
                }
            }
            AES_EXTRA_ID | STRONG_ENCRYPTION_EXTRA_ID => {
                return Err(unsupported_feature(
                    "encrypted ZIP entries are not supported",
                ));
            }
            UNICODE_PATH_EXTRA_ID if !allow_unicode_path => {
                return Err(unsupported_feature(
                    "ZIP Unicode Path extra field without the UTF-8 flag is not supported",
                ));
            }
            _ => {}
        }
    }
    Ok(result)
}

fn read_extra_u64(data: &[u8], cursor: &mut usize) -> Result<u64, RnError> {
    if *cursor + 8 > data.len() {
        return Err(corrupt("ZIP64 extra field is truncated"));
    }
    let value = le_u64(data, *cursor);
    *cursor += 8;
    Ok(value)
}

fn validate_local_header<R: Read + Seek>(
    reader: &mut R,
    archive_len: u64,
    entry: &mut ZipEntry,
    cd_offset: u64,
) -> Result<(), RnError> {
    let offset = entry.local_header_offset;
    if offset.checked_add(30).is_none_or(|end| end > cd_offset) {
        return Err(corrupt("local file header is outside local data area"));
    }
    let mut fixed = [0_u8; 30];
    read_exact_at(reader, offset, &mut fixed, archive_len)?;
    if le_u32(&fixed, 0) != LFH_SIGNATURE {
        return Err(corrupt("local file header signature is invalid"));
    }
    let flags = le_u16(&fixed, 6);
    let method = le_u16(&fixed, 8);
    let crc = le_u32(&fixed, 14);
    let compressed32 = le_u32(&fixed, 18);
    let uncompressed32 = le_u32(&fixed, 22);
    let name_len = u64::from(le_u16(&fixed, 26));
    let extra_len = u64::from(le_u16(&fixed, 28));
    if flags != entry.flags || method != entry.method {
        return Err(corrupt(
            "local file header flags or method conflict with the central directory",
        ));
    }
    let name_offset = offset + 30;
    let extra_offset = name_offset
        .checked_add(name_len)
        .ok_or_else(|| corrupt("local file header length overflows"))?;
    let data_offset = extra_offset
        .checked_add(extra_len)
        .filter(|&end| end <= cd_offset)
        .ok_or_else(|| corrupt("local file header extends past local data area"))?;
    let local_name = read_vec_at(reader, name_offset, name_len, archive_len)?;
    if local_name != entry.name_bytes {
        return Err(corrupt(
            "local file header name conflicts with the central directory",
        ));
    }
    let local_extra = read_vec_at(reader, extra_offset, extra_len, archive_len)?;
    let needs_uncompressed = uncompressed32 == u32::MAX;
    let needs_compressed = compressed32 == u32::MAX;
    let extra = parse_extra(
        &local_extra,
        needs_uncompressed,
        needs_compressed,
        false,
        false,
        flags & FLAG_UTF8 != 0,
    )?;
    let local_uncompressed = if needs_uncompressed {
        extra
            .uncompressed
            .ok_or_else(|| corrupt("local ZIP64 uncompressed size is missing"))?
    } else {
        u64::from(uncompressed32)
    };
    let local_compressed = if needs_compressed {
        extra
            .compressed
            .ok_or_else(|| corrupt("local ZIP64 compressed size is missing"))?
    } else {
        u64::from(compressed32)
    };
    if flags & FLAG_DATA_DESCRIPTOR != 0 {
        if (crc != 0 && crc != entry.crc32)
            || (local_uncompressed != 0 && local_uncompressed != entry.uncompressed_size)
            || (local_compressed != 0 && local_compressed != entry.compressed_size)
        {
            return Err(corrupt(
                "local file header conflicts with the central directory",
            ));
        }
    } else if crc != entry.crc32
        || local_uncompressed != entry.uncompressed_size
        || local_compressed != entry.compressed_size
    {
        return Err(corrupt(
            "local file header fields conflict with the central directory",
        ));
    }
    if entry.method == METHOD_STORE && entry.compressed_size != entry.uncompressed_size {
        return Err(corrupt(
            "stored entry has different compressed and uncompressed sizes",
        ));
    }
    let data_end = data_offset
        .checked_add(entry.compressed_size)
        .filter(|&end| end <= cd_offset)
        .ok_or_else(|| corrupt("entry compressed data extends past local data area"))?;
    let _ = data_end;
    entry.data_offset = data_offset;
    Ok(())
}

struct EntrySink<'a, W: Write> {
    inner: &'a mut W,
    expected: u64,
    written: u64,
    crc: Crc32,
}

impl<'a, W: Write> EntrySink<'a, W> {
    fn new(inner: &'a mut W, expected: u64) -> Self {
        Self {
            inner,
            expected,
            written: 0,
            crc: Crc32::new(),
        }
    }

    fn write_data(&mut self, data: &[u8]) -> Result<(), RnError> {
        let new_written = self
            .written
            .checked_add(data.len() as u64)
            .ok_or_else(|| corrupt("uncompressed size overflows"))?;
        if new_written > self.expected {
            return Err(corrupt(
                "entry output exceeds its declared uncompressed size",
            ));
        }
        self.inner.write_all(data).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to write extracted data: {error}"),
            )
        })?;
        self.crc.update(data);
        self.written = new_written;
        Ok(())
    }
}

fn copy_entry<R: Read + Seek, W: Write>(
    reader: &mut R,
    entry: &ZipEntry,
    output: &mut W,
    cancel: &CancelToken,
) -> Result<(), RnError> {
    cancel.check()?;
    reader
        .seek(SeekFrom::Start(entry.data_offset))
        .map_err(|error| io_failure("failed to seek to entry data", error))?;
    let mut sink = EntrySink::new(output, entry.uncompressed_size);
    let mut limited = reader.take(entry.compressed_size);
    match entry.method {
        METHOD_STORE => {
            if entry.compressed_size != entry.uncompressed_size {
                return Err(corrupt(
                    "stored entry has different compressed and uncompressed sizes",
                ));
            }
            let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
            let mut read_total = 0_u64;
            loop {
                cancel.check()?;
                let count = limited
                    .read(&mut buffer)
                    .map_err(|error| io_failure("failed to read stored entry", error))?;
                if count == 0 {
                    break;
                }
                sink.write_data(&buffer[..count])?;
                read_total += count as u64;
            }
            if read_total != entry.compressed_size {
                return Err(corrupt("stored entry data is truncated"));
            }
        }
        METHOD_DEFLATE => {
            let mut decoder = DeflateDecoder::new(&mut limited);
            let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
            loop {
                cancel.check()?;
                match decoder.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => sink.write_data(&buffer[..count])?,
                    Err(error) => {
                        return Err(RnError::new(
                            ErrorCode::CorruptData,
                            format!("failed to decode deflate data: {error}"),
                        ));
                    }
                }
            }
            if decoder.total_in() != entry.compressed_size {
                return Err(corrupt(
                    "deflate stream did not consume all compressed data",
                ));
            }
        }
        _ => {
            return Err(RnError::new(
                ErrorCode::UnsupportedMethod,
                format!("ZIP compression method {} is not supported", entry.method),
            ));
        }
    }
    if sink.written != entry.uncompressed_size {
        return Err(corrupt(
            "uncompressed size does not match the central directory",
        ));
    }
    let actual = sink.crc.finalize();
    if actual != entry.crc32 {
        return Err(RnError::new(
            ErrorCode::ChecksumMismatch,
            format!(
                "CRC-32 mismatch for '{}' (expected {:08x}, got {:08x})",
                entry.display_name(),
                entry.crc32,
                actual
            ),
        ));
    }
    Ok(())
}

fn apply_metadata(pending: &PendingFile, entry: &ZipEntry) -> Result<(), RnError> {
    #[cfg(unix)]
    if let Some(mode) = entry.unix_mode {
        use std::os::unix::fs::PermissionsExt;
        let safe_mode = 0o600 | (mode & 0o111);
        pending.set_permissions(std::fs::Permissions::from_mode(safe_mode))?;
    }
    if let Some(modified) = entry.modified.and_then(ZipTime::to_system_time) {
        pending.set_modified_time(modified)?;
    }
    Ok(())
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    (0..=tail.len() - 22).rev().find(|&start| {
        le_u32(tail, start) == EOCD_SIGNATURE
            && u64::from(le_u16(tail, start + 20)) == (tail.len() - start - 22) as u64
    })
}

fn read_exact_at<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    buffer: &mut [u8],
    archive_len: u64,
) -> Result<(), RnError> {
    if offset
        .checked_add(buffer.len() as u64)
        .is_none_or(|end| end > archive_len)
    {
        return Err(corrupt("ZIP structure is truncated"));
    }
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|error| io_failure("failed to seek in ZIP archive", error))?;
    reader
        .read_exact(buffer)
        .map_err(|error| io_failure("failed to read ZIP structure", error))
}

fn read_vec_at<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    length: u64,
    archive_len: u64,
) -> Result<Vec<u8>, RnError> {
    let length = usize::try_from(length)
        .map_err(|_| corrupt("ZIP structure field is too large for this platform"))?;
    let mut bytes = vec![0_u8; length];
    read_exact_at(reader, offset, &mut bytes, archive_len)?;
    Ok(bytes)
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn invalid_format(message: &str) -> RnError {
    RnError::new(ErrorCode::InvalidFormat, message)
}

fn corrupt(message: &str) -> RnError {
    RnError::new(ErrorCode::CorruptData, message)
}

fn unsupported_feature(message: &str) -> RnError {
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

fn io_failure(context: &str, error: std::io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

fn read_failure(error: std::io::Error) -> RnError {
    io_failure("failed to read input", error)
}

fn write_failure(error: std::io::Error) -> RnError {
    io_failure("failed to write ZIP output", error)
}

const fn days_in_month(year: u16, month: u8) -> u16 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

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

#[cfg(test)]
mod tests {
    use super::{
        ZipTime, civil_from_days, days_from_civil, days_in_month, escape_display, find_eocd,
    };
    use std::time::UNIX_EPOCH;

    #[test]
    fn civil_date_conversion_round_trips() {
        for days in [-10_000, -1, 0, 1, 10_957, 20_000, 46_000] {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
    }

    #[test]
    fn dos_round_trip_and_range_validation() {
        let minimum = ZipTime::from_system_time(Some(UNIX_EPOCH), false);
        assert_eq!(minimum, ZipTime::MIN);
        let timestamp = ZipTime::from_system_time(
            Some(UNIX_EPOCH + std::time::Duration::from_secs(1_787_000_000)),
            false,
        );
        let (date, time) = timestamp.to_dos();
        assert_eq!(ZipTime::from_dos(date, time), Some(timestamp));
        assert!(ZipTime::from_dos(0, 0).is_none());
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2025, 2), 28);
    }

    #[test]
    fn display_escapes_control_characters() {
        assert_eq!(escape_display("normal.txt"), "normal.txt");
        assert_eq!(
            escape_display("bad\nname\u{1b}"),
            r"bad\u{000A}name\u{001B}"
        );
    }

    #[test]
    fn eocd_finder_requires_matching_comment_length() {
        let mut bytes = vec![0_u8; 22];
        bytes[0..4].copy_from_slice(&super::EOCD_SIGNATURE.to_le_bytes());
        bytes[20..22].copy_from_slice(&0_u16.to_le_bytes());
        assert_eq!(find_eocd(&bytes), Some(0));
        bytes.push(b'x');
        assert_eq!(find_eocd(&bytes), None);
    }
}
