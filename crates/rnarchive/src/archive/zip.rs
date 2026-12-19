// SPDX-License-Identifier: GPL-3.0-or-later

//! ZIP container reader and writer for the v0.1.0 profile.
//!
//! Supported: Store, raw Deflate, ZIP64, UTF-8 names, CP437 name fallback,
//! explicit legacy-name encodings on read (ADR-0005), regular files,
//! directories, Unix symbolic links (read/extract), per-entry CRC-32
//! verification, and WinZip AES AE-1/AE-2 encryption (AES-128/192/256 read;
//! AES-256 AE-2 creation).
//! Unsupported: multi-disk archives, prefixed/SFX archives, Deflate64 and
//! other methods, special entries, ZIP symbolic-link creation, and
//! ZipCrypto/strong encryption.
//!
//! # Reader trust model
//!
//! A ZIP archive is parsed in three stages before any extraction write:
//!
//! 1. Locate the end-of-central-directory (EOCD) in the final
//!    `MAX_EOCD_SIZE` bytes and validate its comment length against EOF.
//!    ZIP64 locator/EOCD records are read only through the sentinel fields.
//! 2. Walk the complete central directory, decode names, resolve ZIP64 extra
//!    fields, classify file/directory attributes and enforce limits. All
//!    offsets and lengths are checked with `checked_add`/filters; the directory
//!    must lie entirely before the end records and must be consumed exactly.
//! 3. Seek to each local header and cross-check its flags, method, raw name,
//!    CRC/sizes (or the permitted placeholder form for data-descriptor
//!    entries) and data range. Only after this pass are entries exposed.
//!
//! Extraction then streams each entry's bounded compressed range through a
//! decoder and a counting/CRC sink. The sink enforces the declared
//! uncompressed size; output, size and CRC must all agree before metadata is
//! applied and `PendingFile::commit` publishes the file. `test` uses the same
//! path with an `io::sink()`. CRC-32 is an integrity check, not authenticity;
//! WinZip AES entries additionally verify a per-entry HMAC-SHA1 authentication
//! code (and AE-1 also checks its plaintext CRC).
//!
//! # Writer model
//!
//! The writer is seek-based: it reserves a local header, streams either Store
//! or raw Deflate, falls back to Store (rewind/truncate) when Deflate did not
//! shrink an unencrypted file, patches the local header, and finally writes all central
//! records plus the EOCD (with ZIP64 records only when needed). No data
//! descriptor is emitted. Output is always supplied as an uncommitted
//! `PendingFile`, so a writer error leaves only a temporary file that Drop
//! removes. Names are UTF-8 only in this profile. Encrypted entries wrap the
//! selected Store/Deflate payload in WinZip AES-256 AE-2 metadata and a fresh
//! salt; encryption removes the Deflate-shrink fallback for those entries.

use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use encoding_rs::{BIG5, EUC_KR, Encoding, GB18030, GBK, SHIFT_JIS, UTF_8, WINDOWS_1252};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use rnarchive_io::{PendingFile, SafePath, SymlinkKind, TargetDir};
use rnarchive_kernels::Crc32;

use crate::archive::cp437;
use crate::archive::source::{SourceEntry, collect_sources, validate_output_path};
use crate::archive::volumes::{MultiVolumeReader, open_volume_reader, split_pending_archive};
use crate::archive::zip_aes::{
    AES_EXTRA_ID, METHOD_AES, STRENGTH_256, ZipAesDecryptReader, ZipAesEncryptWriter, ZipAesInfo,
};
use crate::operation::{
    CreateControl, ExtractOptions, PasswordContext, PasswordPurpose, TestOptions,
};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

// Record signatures (little-endian four-byte values at the start of each record).
/// Local file header signature (`PK\x03\x04`).
const LFH_SIGNATURE: u32 = 0x0403_4b50;
/// Central directory file header signature (`PK\x01\x02`).
const CDH_SIGNATURE: u32 = 0x0201_4b50;
/// End-of-central-directory signature (`PK\x05\x06`).
const EOCD_SIGNATURE: u32 = 0x0605_4b50;
/// ZIP64 end-of-central-directory record signature.
const ZIP64_EOCD_SIGNATURE: u32 = 0x0606_4b50;
/// ZIP64 end-of-central-directory locator signature.
const ZIP64_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
/// Extra-field header ID carrying ZIP64 uncompressed/compressed sizes and offsets.
const ZIP64_EXTRA_ID: u16 = 0x0001;
/// PKWARE strong-encryption extra-field header ID; always rejected.
const STRONG_ENCRYPTION_EXTRA_ID: u16 = 0x0017;
/// Info-ZIP Unicode Path extra field; accepted only when bit 11 is also set.
const UNICODE_PATH_EXTRA_ID: u16 = 0x7075;
/// General-purpose flag bit 3: CRC-32 and sizes are in a data descriptor.
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
/// General-purpose flag bit 11: filename bytes are UTF-8.
const FLAG_UTF8: u16 = 0x0800;
/// General-purpose flag bit 0: the entry is encrypted (WinZip AES here).
const FLAG_ENCRYPTED: u16 = 0x0001;
/// Flags accepted by this profile: descriptor + UTF-8 + the two Deflate hint
/// bits, plus bit 0 only for entries that pass the AES method/extra checks.
/// Patched data, strong encryption and unknown bits are outside the whitelist.
const ALLOWED_FLAGS: u16 = FLAG_DATA_DESCRIPTOR | FLAG_UTF8 | FLAG_ENCRYPTED | 0x0006;
/// Compression method 0: stored (uncompressed) bytes.
const METHOD_STORE: u16 = 0;
/// Compression method 8: raw Deflate stream.
const METHOD_DEFLATE: u16 = 8;
/// 32-bit ZIP field sentinel where a ZIP64 value is required.
const ZIP64_U32_LIMIT: u64 = u32::MAX as u64;
/// Maximum bytes that can contain a valid EOCD: fixed record + maximum comment.
const MAX_EOCD_SIZE: usize = 22 + 65_535;
/// Streaming buffer size for copying/decompressing entry payloads.
const COPY_BUFFER_SIZE: usize = 64 * 1024;
/// ZIP host-system code for Unix (`version made by` high byte).
const UNIX_HOST: u8 = 3;
/// Version-made-by value written by this implementation: Unix host, spec 2.0.
const VERSION_MADE_BY: u16 = 0x0314;
/// Bit mask selecting the Unix file-type bits in external attributes.
const FILE_TYPE_MASK: u32 = 0o170000;
/// Unix `S_IFREG` file type (regular file).
const FILE_TYPE_REGULAR: u32 = 0o100000;
/// Unix `S_IFDIR` file type (directory).
const FILE_TYPE_DIRECTORY: u32 = 0o040000;
/// Unix `S_IFLNK` file type (symbolic link); rejected as an entry.
const FILE_TYPE_SYMLINK: u32 = 0o120000;
/// Mode written for directory entries (regular directory, 0755 permissions).
const DEFAULT_DIRECTORY_MODE: u32 = 0o040755;
/// Mode written for non-executable regular files.
const DEFAULT_FILE_MODE: u32 = 0o100644;
/// Mode written for executable regular files.
const EXECUTABLE_FILE_MODE: u32 = 0o100755;

/// Broken-down UTC DOS timestamp stored by a ZIP entry.
///
/// ZIP stores local-time-like DOS fields with two-second resolution: the date
/// packs year-1980/month/day and the time packs hour/minute/second-pair. This
/// implementation interprets and writes those fields as **UTC** for
/// deterministic listings and reproducible archives; it does not attempt to
/// recover a creator's local timezone. Values outside 1980-01-01 through
/// 2107-12-31 23:59:58 are clamped on creation (or become [`None`] when the
/// stored fields themselves are invalid on read).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ZipTime {
    /// Full year in the representable range 1980..=2107.
    year: u16,
    /// Month in 1..=12.
    month: u8,
    /// Day of month in 1..=31 for the represented month/year.
    day: u8,
    /// Hour in 0..=23.
    hour: u8,
    /// Minute in 0..=59.
    minute: u8,
    /// Even second in 0..=58 (DOS has two-second granularity).
    second: u8,
}

impl ZipTime {
    /// Minimum writable timestamp, used for missing/pre-1980 times, DOS zero
    /// dates, and `--reproducible` output.
    const MIN: Self = Self {
        year: 1980,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    };
    /// Maximum writable timestamp, used when a source time is after 2107.
    const MAX: Self = Self {
        year: 2107,
        month: 12,
        day: 31,
        hour: 23,
        minute: 59,
        second: 58,
    };

    /// Converts an optional host modification time into a writable DOS time.
    ///
    /// `reproducible` short-circuits to [`Self::MIN`]. Otherwise a missing time,
    /// a time before the Unix epoch, or a pre-1980 time maps to the minimum;
    /// years after 2107 map to the maximum. Seconds are truncated to even
    /// values because the DOS second field stores pairs. No timezone lookup is
    /// performed: the `SystemTime` is treated as UTC.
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

    /// Decodes and validates DOS date/time fields.
    ///
    /// Returns `None` for invalid month/day (including leap-day checks), hour,
    /// minute, or a second-pair value above 29. Invalid fields are treated as
    /// "no usable mtime" by the reader rather than rejecting a whole archive;
    /// creation always writes valid fields.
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

    /// Packs the validated breakdown into `(date, time)` little-endian fields.
    ///
    /// The caller only constructs values through the range-checked paths above,
    /// so year/mode bit widths are guaranteed to fit without masking surprises.
    fn to_dos(self) -> (u16, u16) {
        let date = ((self.year - 1980) << 9) | (u16::from(self.month) << 5) | u16::from(self.day);
        let time = (u16::from(self.hour) << 11)
            | (u16::from(self.minute) << 5)
            | u16::from(self.second / 2);
        (date, time)
    }

    /// Converts this timestamp to a UTC `SystemTime`.
    ///
    /// Returns `None` only on arithmetic/`SystemTime` overflow; all values
    /// constructed by this type are in the 1980..=2107 range and normally fit.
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
    /// Formats as `YYYY-MM-DD HH:MM:SS` in UTC (no fractional part exists).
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
    /// Method selection policy for regular files.
    pub strategy: ZipDeflateStrategy,
}

/// ZIP regular-file method selection policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZipDeflateStrategy {
    /// Try Deflate at levels 1..=9 and fall back to Store when it does not
    /// shrink; level 0 and empty files use Store.
    #[default]
    Auto,
    /// Always write Store entries, regardless of level (except directories).
    Store,
    /// Always attempt Deflate for regular files, even when the result is
    /// larger than the source. Level 0 still selects Deflate's stored blocks.
    Deflate,
}

impl Default for ZipCreateOptions {
    /// Profile defaults: Deflate level 6 and source timestamps preserved.
    fn default() -> Self {
        Self {
            level: 6,
            reproducible: false,
            strategy: ZipDeflateStrategy::Auto,
        }
    }
}

/// One operation in a ZIP modification request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipModifyOp {
    /// Add one file or directory (the collected path is its archive name).
    Add(PathBuf),
    /// Replace an existing regular-file entry with one regular file.
    Replace {
        /// Existing decoded archive entry name.
        name: String,
        /// Host path of the replacement content.
        path: PathBuf,
    },
    /// Remove one entry from the central directory.
    Delete(String),
}

/// Options controlling ZIP modification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZipModifyOptions {
    /// Compression/timestamp options for added and replaced entries.
    pub create: ZipCreateOptions,
    /// Name-decoding options for the source archive.
    pub read: ZipReadOptions,
}

/// Summary of a ZIP modification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipModifySummary {
    /// Final central-directory entry count.
    pub entries: u64,
    /// Number of entries appended by `add`.
    pub added: u64,
    /// Number of existing entries replaced.
    pub replaced: u64,
    /// Number of entries removed from the central directory.
    pub deleted: u64,
    /// Final declared uncompressed bytes of regular files.
    pub uncompressed_size: u64,
}

/// Explicit interpretation of ZIP entry names that lack the UTF-8 flag.
///
/// This is a read-only option (ADR-0005): names with general-purpose flag bit
/// 11 set are always strict UTF-8 and are not affected by this choice. For
/// unmarked names the default remains the fixed CP437 table; selecting another
/// encoding is an explicit opt-in for legacy archives. File content bytes are
/// never transcoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipNameEncoding {
    /// The default legacy fallback: IBM code page 437.
    Cp437,
    /// Strict UTF-8 for archives whose producer omitted the UTF-8 flag.
    Utf8,
    /// GB18030 (a superset of GBK/GB2312).
    Gb18030,
    /// WHATWG GBK/GB2312-compatible decoding.
    Gbk,
    /// Traditional Chinese Big5.
    Big5,
    /// Japanese Shift_JIS.
    ShiftJis,
    /// Korean EUC-KR.
    EucKr,
    /// Windows-1252 (Western European legacy encoding).
    Windows1252,
}

impl ZipNameEncoding {
    /// Returns the canonical lower-case name accepted by CLI/profile.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cp437 => "cp437",
            Self::Utf8 => "utf-8",
            Self::Gb18030 => "gb18030",
            Self::Gbk => "gbk",
            Self::Big5 => "big5",
            Self::ShiftJis => "shift_jis",
            Self::EucKr => "euc-kr",
            Self::Windows1252 => "windows-1252",
        }
    }

    /// Returns the encoding_rs decoder for this choice, or `None` for CP437
    /// (which uses the project's fixed table instead of WHATWG decoding).
    fn encoding_rs(self) -> Option<&'static Encoding> {
        match self {
            Self::Cp437 => None,
            Self::Utf8 => Some(UTF_8),
            Self::Gb18030 => Some(GB18030),
            Self::Gbk => Some(GBK),
            Self::Big5 => Some(BIG5),
            Self::ShiftJis => Some(SHIFT_JIS),
            Self::EucKr => Some(EUC_KR),
            Self::Windows1252 => Some(WINDOWS_1252),
        }
    }
}

impl fmt::Display for ZipNameEncoding {
    /// Displays the canonical lower-case encoding name.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ZipNameEncoding {
    type Err = String;

    /// Parses a canonical name or a WHATWG label alias for one of the
    /// whitelisted encodings. Unknown labels and non-whitelisted encodings are
    /// usage errors, not silent fallbacks.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let label = value.trim();
        if label.eq_ignore_ascii_case("cp437")
            || label.eq_ignore_ascii_case("cp-437")
            || label.eq_ignore_ascii_case("ibm437")
        {
            return Ok(Self::Cp437);
        }
        let encoding = Encoding::for_label_no_replacement(label.as_bytes()).ok_or_else(|| {
            format!(
                "unsupported ZIP name encoding '{value}'; expected one of: cp437, utf-8, \
                 gb18030, gbk, big5, shift_jis, euc-kr, windows-1252"
            )
        })?;
        if std::ptr::eq(encoding, UTF_8) {
            Ok(Self::Utf8)
        } else if std::ptr::eq(encoding, GB18030) {
            Ok(Self::Gb18030)
        } else if std::ptr::eq(encoding, GBK) {
            Ok(Self::Gbk)
        } else if std::ptr::eq(encoding, BIG5) {
            Ok(Self::Big5)
        } else if std::ptr::eq(encoding, SHIFT_JIS) {
            Ok(Self::ShiftJis)
        } else if std::ptr::eq(encoding, EUC_KR) {
            Ok(Self::EucKr)
        } else if std::ptr::eq(encoding, WINDOWS_1252) {
            Ok(Self::Windows1252)
        } else {
            Err(format!(
                "unsupported ZIP name encoding '{value}'; expected one of: cp437, utf-8, \
                 gb18030, gbk, big5, shift_jis, euc-kr, windows-1252"
            ))
        }
    }
}

/// Options controlling ZIP read/list/info/test/extract behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZipReadOptions {
    /// Explicit encoding for names without the UTF-8 flag; `None` keeps the
    /// profile default CP437. UTF-8-flagged names always stay UTF-8.
    pub name_encoding: Option<ZipNameEncoding>,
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
///
/// Instances are produced only by [`ZipArchive::open`] or
/// [`ZipArchive::open_with_options`] after both the central directory and the
/// corresponding local header have passed validation. The raw name bytes are
/// retained for local-header comparison; `name` is the decoded display name
/// (UTF-8, CP437, or the explicitly selected legacy encoding); `path` is the
/// host-validated destination.
#[derive(Debug, Clone)]
pub struct ZipEntry {
    /// Decoded archive name exactly as stored (including a directory's trailing `/`).
    name: String,
    /// Raw filename bytes; local headers must repeat these bytes exactly.
    name_bytes: Vec<u8>,
    /// Host-validated normalized path used for extraction.
    path: SafePath,
    /// File, directory or symbolic-link classification. Special types were
    /// rejected; a symbolic link's target is stored in the entry payload.
    kind: EntryKind,
    /// Whitelisted compression method (`STORE` or `DEFLATE`).
    method: u16,
    /// General-purpose flags accepted by the profile (kept for diagnostics and
    /// for data-descriptor handling).
    flags: u16,
    /// CRC-32 declared by the central directory and verified during copy/test.
    crc32: u32,
    /// Declared compressed payload length.
    compressed_size: u64,
    /// Declared uncompressed payload length.
    uncompressed_size: u64,
    /// Offset of the local file header from archive start.
    local_header_offset: u64,
    /// Computed after local-header validation: start of compressed payload.
    data_offset: u64,
    /// DOS timestamp when its fields are valid.
    modified: Option<ZipTime>,
    /// Unix permission/type bits when the archive host is Unix.
    unix_mode: Option<u32>,
    /// Whether any central-directory field required ZIP64 extras/sentinels.
    uses_zip64: bool,
    /// WinZip AES metadata when the entry uses method 99; `None` otherwise.
    aes: Option<ZipAesInfo>,
    /// Raw central-directory record bytes (fixed header + name + extra + comment).
    central_record: Vec<u8>,
}

impl ZipEntry {
    /// Returns the host-safe destination path derived from the archive name.
    ///
    /// This is the path used by `extract`; it has already passed `SafePath`
    /// (traversal, separators, NUL and Windows alias checks).
    pub fn safe_path(&self) -> &SafePath {
        &self.path
    }

    /// Returns whether this is a regular file, directory or symbolic link.
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Returns the actual compression method (0 Store or 8 Deflate).
    ///
    /// For AES-encrypted entries this is the value from the 0x9901 extra
    /// field; the ZIP header's method 99 is the encryption wrapper.
    pub const fn method(&self) -> u16 {
        self.method
    }

    /// Returns whether the entry is WinZip AES encrypted.
    pub const fn is_encrypted(&self) -> bool {
        self.aes.is_some()
    }

    /// Returns the declared uncompressed size.
    ///
    /// The value was checked against limits and is rechecked against actual
    /// decoded bytes; it is not trusted as an allocation bound by itself.
    pub const fn uncompressed_size(&self) -> u64 {
        self.uncompressed_size
    }

    /// Returns the compressed payload size from the central directory.
    pub const fn compressed_size(&self) -> u64 {
        self.compressed_size
    }

    /// Returns the expected CRC-32 from the central directory.
    pub const fn crc32(&self) -> u32 {
        self.crc32
    }

    /// Returns the decoded modification time when the DOS fields are valid.
    pub const fn modified(&self) -> Option<ZipTime> {
        self.modified
    }

    /// Returns the Unix mode bits stored by a Unix host, if any.
    ///
    /// Extraction uses only the executable bits from this value; setuid/setgid/
    /// sticky and group/world write bits are never restored.
    pub const fn unix_mode(&self) -> Option<u32> {
        self.unix_mode
    }

    /// Returns whether this entry used ZIP64 extra fields or sentinel values.
    pub const fn uses_zip64(&self) -> bool {
        self.uses_zip64
    }

    /// Returns the archive name with control characters escaped for display.
    ///
    /// Printable Unicode is retained; control characters become `\u{XXXX}` so a
    /// crafted filename cannot inject terminal escape sequences into `list`.
    pub fn display_name(&self) -> String {
        escape_display(&self.name)
    }

    /// Returns the decoded archive name exactly as stored, including a
    /// directory's trailing `/`.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// An opened ZIP archive with validated central and local headers.
///
/// The struct owns the reader for the lifetime of the parsed entry index. All
/// metadata is validated in `open`; payload bytes are still untrusted until
/// `copy_entry` verifies size and CRC. `entries` is kept in central-directory
/// order and has unique normalized paths.
pub struct ZipArchive<R> {
    /// Seekable archive input used for random access to headers/payloads.
    reader: R,
    /// Validated entry index in central-directory order.
    entries: Vec<ZipEntry>,
    /// True when the archive used ZIP64 end/locator records.
    zip64: bool,
    /// Archive comment length from the validated EOCD.
    comment_length: u16,
    /// Offset of the central directory in the archive.
    central_directory_offset: u64,
    /// Raw archive comment bytes from the validated EOCD.
    archive_comment: Vec<u8>,
    /// Password supplied when opening; empty when none was provided.
    ///
    /// Kept only so `test`/`extract` can decrypt entries. `Debug` is manual
    /// below and redacts this field so diagnostics never print the secret.
    password: String,
    /// Whether `password` was non-empty.
    password_present: bool,
    /// Resource limits captured at open time for lazy payload checks (notably
    /// symbolic-link targets, which are stored as payload bytes).
    limits: Limits,
}

impl<R> fmt::Debug for ZipArchive<R> {
    /// Redacts the password while retaining the previous diagnostic fields.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ZipArchive")
            .field("entries", &self.entries)
            .field("zip64", &self.zip64)
            .field("comment_length", &self.comment_length)
            .field("central_directory_offset", &self.central_directory_offset)
            .field("password_present", &self.password_present)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl<R: Read + Seek> ZipArchive<R> {
    /// Opens and validates a ZIP archive without writing any output.
    ///
    /// The method is deliberately strict and random-access based: the file
    /// length is measured, the EOCD is found from EOF backwards, central
    /// records are parsed and bounded, then every local header is checked
    /// before returning. It rejects prefixed/SFX archives (the first record
    /// must be a local header, or the archive must be the canonical empty
    /// EOCD-only form), multi-disk markers, encrypted/patching flags/methods,
    /// unsupported compression methods, unsafe or duplicate names, links and
    /// special Unix types, and local/central contradictions. Limits are applied
    /// to entry count, names/paths, per-entry size and declared total size.
    ///
    /// `list`/`info` can use the returned index without touching payload data;
    /// `test`/`extract` later stream and checksum each payload through the same
    /// reader. The function itself never writes filesystem output.
    pub fn open(reader: R, limits: &Limits) -> Result<Self, RnError> {
        Self::open_with_options(reader, &ZipReadOptions::default(), limits)
    }

    /// Opens and validates a ZIP archive with explicit read options.
    ///
    /// [`ZipReadOptions::name_encoding`] affects only names without the UTF-8
    /// flag; flagged names are always strict UTF-8. A selected legacy encoding
    /// is decoded strictly (malformed bytes are `corrupt-data`), and decoded
    /// names still pass `SafePath`, duplicate detection and all limits.
    /// `options` defaults to CP437 fallback when `name_encoding` is `None`.
    pub fn open_with_options(
        reader: R,
        options: &ZipReadOptions,
        limits: &Limits,
    ) -> Result<Self, RnError> {
        Self::open_with_options_and_password(reader, options, "", limits)
    }

    /// Opens a ZIP archive with an explicit UTF-8 password.
    ///
    /// Metadata (including names) remains readable without a password; the
    /// password is validated lazily when `test`/`extract` reaches an
    /// encrypted entry. This mirrors WinZip AES, where filenames are visible
    /// and only file payloads are encrypted.
    pub fn open_with_options_and_password(
        mut reader: R,
        options: &ZipReadOptions,
        password: &str,
        limits: &Limits,
    ) -> Result<Self, RnError> {
        let archive_len = reader
            .seek(SeekFrom::End(0))
            .map_err(|error| io_failure("failed to determine archive length", error))?;
        if archive_len < 22 {
            return Err(invalid_format("file is too small to be a ZIP archive"));
        }

        let tail_len = usize::try_from(archive_len.min(MAX_EOCD_SIZE as u64))
            .map_err(|_| invalid_format("archive is too large for this platform"))?;
        let tail_start = archive_len - tail_len as u64;
        // EOCD can be preceded by a comment of up to 65535 bytes; scan only
        // that suffix rather than loading an arbitrarily large archive.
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
        // `boundary` is the first byte after the central directory: EOCD, or
        // ZIP64 EOCD when those records are present. Every data/header range is
        // required to end at or before this boundary.
        let mut zip64 = false;
        let mut boundary = eocd_offset;

        if needs_zip64 {
            // ZIP64 records sit immediately before the fixed EOCD: locator
            // (20 bytes) then ZIP64 EOCD record. Validate ranges before reads.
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
            // Size covers bytes after the first 12 (signature + size field);
            // require at least the fixed 44-byte body and bound it by locator.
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

        // Reject archives with a non-ZIP prefix (SFX, embedded ZIP inside an
        // executable, etc.) before trusting any relative offsets. A canonical
        // empty archive starts directly with its EOCD, which is also allowed.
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
            let archive_comment = read_vec_at(
                &mut reader,
                eocd_offset + 22,
                u64::from(comment_length),
                archive_len,
            )?;
            return Ok(Self {
                reader,
                entries: Vec::new(),
                zip64,
                comment_length,
                central_directory_offset: 0,
                archive_comment,
                password: password.to_owned(),
                password_present: !password.is_empty(),
                limits: *limits,
            });
        }

        // Central directory must be wholly below the end records and the
        // declared count must be plausible for its byte size (minimum 46 bytes
        // per fixed header), preventing huge preallocation/loops on lying counts.
        let cd_end = cd_offset
            .checked_add(cd_size)
            .filter(|&end| end <= boundary)
            .ok_or_else(|| corrupt("central directory is outside ZIP data"))?;
        // The profile expects the central directory to be immediately followed
        // by the end records. Requiring equality rejects unreferenced gaps,
        // including a duplicated trailing volume that happens to contain
        // another central directory/EOCD pair. (An archive-extra-data record
        // between these structures is outside this profile.)
        if cd_end != boundary {
            return Err(corrupt(
                "central directory is not immediately followed by ZIP end records",
            ));
        }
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

        // Parse the complete central directory before touching local headers;
        // this lets us reject cross-entry issues (duplicates/limits) first and
        // keeps every later seek anchored to validated absolute offsets.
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

            // Variable name/extra/comment lengths are untrusted 16-bit values;
            // bound the complete record before reading it into vectors.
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
            let entry_comment = read_vec_at(
                &mut reader,
                pos + 46 + name_len + extra_len,
                entry_comment_len,
                archive_len,
            )?;
            let mut central_record =
                Vec::with_capacity(46 + name_bytes.len() + extra_bytes.len() + entry_comment.len());
            central_record.extend_from_slice(&fixed);
            central_record.extend_from_slice(&name_bytes);
            central_record.extend_from_slice(&extra_bytes);
            central_record.extend_from_slice(&entry_comment);
            pos = next;

            // Reject encryption/patching/unknown flags before interpreting
            // names or payload sizes. Method support is checked separately so
            // `unsupported-method` stays distinguishable from flag rejects.
            if flags & !ALLOWED_FLAGS != 0 {
                return Err(RnError::new(
                    ErrorCode::UnsupportedFeature,
                    format!(
                        "unsupported ZIP flags 0x{flags:04x} (patching, strong encryption or unknown bits are not supported)"
                    ),
                ));
            }
            if method != METHOD_STORE && method != METHOD_DEFLATE && method != METHOD_AES {
                return Err(RnError::new(
                    ErrorCode::UnsupportedMethod,
                    format!("ZIP compression method {method} is not supported"),
                ));
            }
            // A name with explicit UTF-8 bit must be valid UTF-8; otherwise the
            // deterministic CP437 fallback is used. Backslash is rejected for
            // cross-platform path consistency (ZIP names use `/`).
            let name = decode_name(&name_bytes, flags & FLAG_UTF8 != 0, options.name_encoding)?;
            validate_entry_name(&name)?;

            // ZIP64 fields are present only for the specific central fields
            // whose 32-bit slot is the sentinel; parse in specification order.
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
            let aes = extra.aes;
            let method = resolve_zip_method(flags, method, aes, crc)?;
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

            let (unix_mode, kind) =
                classify_attributes(version_made_by, external_attributes, name.ends_with('/'))?;
            // Directory names conventionally end in `/`. Strip only that
            // marker for path validation; preserve raw name for display.
            let trimmed_name = if name.ends_with('/') {
                &name[..name.len() - 1]
            } else {
                &name[..]
            };
            if trimmed_name.is_empty() {
                return Err(policy_error("ZIP entry name must not be empty"));
            }
            let path = SafePath::parse(Path::new(trimmed_name))?;
            // Limits are charged on encoded name bytes and normalized path
            // length/components. `path_len` is a conservative display-length
            // proxy for the already-validated path.
            let name_len_u64 = name_bytes.len() as u64;
            let path_len = path.as_path().to_string_lossy().len() as u64;
            limits.check_name_bytes(name_len_u64)?;
            limits.check_path(path_len, path.component_count())?;
            limits.check_entry_size(uncompressed_size)?;
            if kind == EntryKind::Symlink {
                if uncompressed_size == 0 {
                    return Err(corrupt("ZIP symbolic-link entry has an empty target"));
                }
                limits.check_path(uncompressed_size, 1)?;
            }
            if kind == EntryKind::File {
                total_uncompressed = total_uncompressed
                    .checked_add(uncompressed_size)
                    .ok_or_else(|| limit_error("total uncompressed size overflows"))?;
                limits.check_total_size(total_uncompressed)?;
            }
            if !seen.insert(path.as_path().to_path_buf()) {
                return Err(policy_error("duplicate ZIP entry path"));
            }
            // Invalid DOS fields are retained as an unknown time (None), not a
            // reason to reject an otherwise structurally valid entry.
            let modified = ZipTime::from_dos(dos_date, dos_time);
            entries.push(ZipEntry {
                name,
                name_bytes,
                path,
                kind,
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
                aes,
                central_record,
            });
        }
        // A count that finished before EOF leaves unparsed central bytes; a
        // count with extra records would have failed bounds above. Require the
        // directory to be consumed exactly.
        if pos != cd_end {
            return Err(corrupt("central directory has unconsumed bytes"));
        }
        // Only now seek to local headers and fill in `data_offset`, validating
        // that local names/flags/method/sizes agree with the central index.
        for entry in &mut entries {
            validate_local_header(&mut reader, archive_len, entry, cd_offset)?;
        }
        if entries.is_empty() {
            return Err(corrupt("central directory declares no entries"));
        }
        let archive_comment = read_vec_at(
            &mut reader,
            eocd_offset + 22,
            u64::from(comment_length),
            archive_len,
        )?;
        Ok(Self {
            reader,
            entries,
            zip64,
            comment_length,
            central_directory_offset: cd_offset,
            archive_comment,
            password: password.to_owned(),
            password_present: !password.is_empty(),
            limits: *limits,
        })
    }

    /// Returns the validated entries in central-directory order.
    ///
    /// This is read-only metadata; payload verification still happens in
    /// `test`/`extract`.
    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    /// Returns whether any entry carries WinZip AES encryption.
    ///
    /// ZIP AES encrypts payloads only; names stay visible, so metadata
    /// commands remain usable without a password while `test`/`extract` need
    /// one for these entries.
    pub fn requires_password_for_content(&self) -> bool {
        self.entries.iter().any(|entry| entry.aes.is_some())
    }

    /// Returns archive-level summary information.
    ///
    /// Totals sum declared sizes of regular files only (directories carry no
    /// payload). The saturating addition is for display/statistics; strict
    /// per-entry and cumulative limits were already enforced in `open`. The
    /// result does not verify payload CRCs.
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

    /// Verifies every selected regular file and symbolic-link target without
    /// writing extracted output.
    ///
    /// Each payload is fully decoded into `io::sink()` through the same
    /// size/CRC path used for extraction, checking cancellation between entries
    /// and between decompression chunks. Directories have no payload to verify.
    /// The archive reader is left at an unspecified position; `extract` seeks
    /// to each entry explicitly, so a test can be followed by extraction.
    pub fn test(&mut self, cancel: &CancelToken) -> Result<TestSummary, RnError> {
        let mut options = TestOptions::new();
        self.test_with_options(&mut options, cancel)
    }

    /// Verifies selected entries, optionally reporting progress.
    ///
    /// Unselected entries are skipped without decoding in this seek-based ZIP
    /// reader; selecting no entries verifies nothing. The destination is never
    /// touched and a password is only needed for selected encrypted entries.
    pub fn test_with_options(
        &mut self,
        options: &mut TestOptions<'_>,
        cancel: &CancelToken,
    ) -> Result<TestSummary, RnError> {
        let Self {
            reader,
            entries,
            password,
            limits,
            ..
        } = self;
        let mut files = 0_u64;
        let mut bytes = 0_u64;
        let mut processed = 0_u64;
        let selected: Vec<&ZipEntry> = entries
            .iter()
            .filter(|entry| options.selection.matches(entry.path.as_path()))
            .collect();
        let total_entries = u64::try_from(selected.len()).ok();
        let total_bytes = selected
            .iter()
            .filter(|entry| entry.kind == EntryKind::File)
            .try_fold(0_u64, |total, entry| {
                total.checked_add(entry.uncompressed_size)
            });
        options.emit_started(total_entries, total_bytes);
        let mut sink = io::sink();
        for entry in selected {
            cancel.check()?;
            let index = processed;
            options.emit_entry_started(index, entry.path.as_path(), entry.kind);
            if entry.kind == EntryKind::File {
                copy_entry(reader, entry, &mut sink, cancel, password)?;
                files += 1;
                bytes = bytes
                    .checked_add(entry.uncompressed_size)
                    .ok_or_else(|| limit_error("verified byte count overflows"))?;
            } else if entry.kind == EntryKind::Symlink {
                read_symlink_target(reader, entry, limits, cancel, password)?;
            }
            options.emit_entry_finished(
                index,
                entry.path.as_path(),
                entry.kind,
                if entry.kind == EntryKind::File {
                    entry.uncompressed_size
                } else {
                    0
                },
            );
            processed = processed
                .checked_add(1)
                .ok_or_else(|| limit_error("ZIP verified entry count overflows"))?;
        }
        options.emit_finished(processed);
        Ok(TestSummary { files, bytes })
    }

    /// Extracts entries into a confined destination directory.
    ///
    /// Entries are processed in central-directory order. Directories are
    /// created with no-follow confinement; regular files go through a fresh
    /// [`PendingFile`], bounded decode, CRC/size verification, safe metadata,
    /// and only then `commit`. With `overwrite == false`, an existing file is
    /// never replaced. A failure after one or more files committed returns an
    /// `RnError` with the original code but a message explicitly saying the
    /// extraction is incomplete after N committed files; already committed
    /// files are not rolled back (there is no whole-archive transaction).
    pub fn extract(
        &mut self,
        target: &TargetDir,
        overwrite: bool,
        cancel: &CancelToken,
    ) -> Result<ExtractSummary, RnError> {
        let mut options = ExtractOptions::from_overwrite(overwrite);
        self.extract_with_options(target, &mut options, cancel)
    }

    /// Extracts selected entries with progress and destination-conflict policy.
    ///
    /// Selection is checked before any payload decode or destination write;
    /// unselected ZIP entries remain untouched and are not CRC-validated by
    /// this operation (use `test` for whole-archive verification). For a
    /// selected file the conflict policy resolves only the destination path and
    /// overwrite choice; `PendingFile` still performs the final race-safe
    /// check and commit. A skipped destination emits finished progress with
    /// zero bytes and does not decode its payload.
    pub fn extract_with_options(
        &mut self,
        target: &TargetDir,
        options: &mut ExtractOptions<'_>,
        cancel: &CancelToken,
    ) -> Result<ExtractSummary, RnError> {
        let Self {
            reader,
            entries,
            password,
            limits,
            ..
        } = self;
        let mut files = 0_u64;
        let mut bytes = 0_u64;
        let selected: Vec<&ZipEntry> = entries
            .iter()
            .filter(|entry| options.selection.matches(entry.path.as_path()))
            .collect();
        let total_entries = u64::try_from(selected.len()).ok();
        let total_bytes = selected
            .iter()
            .filter(|entry| entry.kind == EntryKind::File)
            .try_fold(0_u64, |total, entry| {
                total.checked_add(entry.uncompressed_size)
            });
        options.emit_started(total_entries, total_bytes);
        let mut processed = 0_u64;
        // Symlinks are deferred until regular files exist: Windows needs the
        // target type to choose a file/directory reparse point. The reserved
        // progress index is emitted when the link is actually materialized.
        let mut pending_symlinks: Vec<(&ZipEntry, u64)> = Vec::new();
        for entry in selected {
            let result = (|| -> Result<(), RnError> {
                cancel.check()?;
                let index = processed;
                options.emit_entry_started(index, entry.path.as_path(), entry.kind);
                match entry.kind {
                    EntryKind::Directory => {
                        target.create_dir_all(&entry.path)?;
                        options.emit_entry_finished(index, entry.path.as_path(), entry.kind, 0);
                    }
                    EntryKind::File => {
                        let Some(destination) =
                            options.resolve_file_destination(target, &entry.path, entry.kind)?
                        else {
                            options.emit_entry_finished(index, entry.path.as_path(), entry.kind, 0);
                            return Ok(());
                        };
                        let mut pending =
                            target.create_file(&destination.path, destination.overwrite)?;
                        copy_entry(reader, entry, &mut pending, cancel, password)?;
                        apply_metadata(&pending, entry)?;
                        pending.commit()?;
                        files += 1;
                        bytes = bytes
                            .checked_add(entry.uncompressed_size)
                            .ok_or_else(|| limit_error("extracted byte count overflows"))?;
                        options.emit_entry_finished(
                            index,
                            entry.path.as_path(),
                            entry.kind,
                            entry.uncompressed_size,
                        );
                    }
                    EntryKind::Symlink => {
                        pending_symlinks.push((entry, index));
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
            processed = processed
                .checked_add(1)
                .ok_or_else(|| limit_error("ZIP processed entry count overflows"))?;
        }
        for (entry, index) in pending_symlinks {
            let result = (|| -> Result<(), RnError> {
                let Some(destination) =
                    options.resolve_file_destination(target, &entry.path, EntryKind::Symlink)?
                else {
                    options.emit_entry_started(index, entry.path.as_path(), EntryKind::Symlink);
                    options.emit_entry_finished(index, entry.path.as_path(), EntryKind::Symlink, 0);
                    return Ok(());
                };
                let link_target = read_symlink_target(reader, entry, limits, cancel, password)?;
                #[cfg(windows)]
                let kind = {
                    let parent = entry
                        .path
                        .as_path()
                        .parent()
                        .unwrap_or_else(|| Path::new(""));
                    let resolved = SafePath::parse(parent.join(link_target.as_path()))?;
                    match target.destination_status(&resolved)? {
                        rnarchive_io::DestinationStatus::File => SymlinkKind::File,
                        rnarchive_io::DestinationStatus::Directory => SymlinkKind::Directory,
                        _ => {
                            return Err(policy_error(
                                "Windows ZIP symbolic-link target type is unavailable or not a file/directory",
                            ));
                        }
                    }
                };
                #[cfg(not(windows))]
                let kind = SymlinkKind::File;
                target.symlink(
                    link_target.as_path(),
                    &destination.path,
                    destination.overwrite,
                    kind,
                )?;
                options.emit_entry_started(index, entry.path.as_path(), EntryKind::Symlink);
                options.emit_entry_finished(index, entry.path.as_path(), EntryKind::Symlink, 0);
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
        for entry in entries.iter() {
            if entry.kind != EntryKind::Directory
                || !options.selection.matches(entry.path.as_path())
            {
                continue;
            }
            let Some(modified) = entry.modified.and_then(ZipTime::to_system_time) else {
                continue;
            };
            if let Err(error) = target.set_dir_modified_time(&entry.path, modified) {
                let error: RnError = error.into();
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
        #[cfg(unix)]
        for entry in entries.iter() {
            if entry.kind != EntryKind::Directory
                || !options.selection.matches(entry.path.as_path())
            {
                continue;
            }
            let Some(mode) = entry.unix_mode else {
                continue;
            };
            let safe_mode = 0o700 | (mode & 0o111);
            if let Err(error) = target.set_dir_permissions(&entry.path, safe_mode) {
                let error: RnError = error.into();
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
        options.emit_finished(processed);
        Ok(ExtractSummary { files, bytes })
    }
}

/// Creates a ZIP archive from validated sources into an uncommitted output.
///
/// The output is rewound/truncated first and must be a seekable, exclusive
/// [`PendingFile`] supplied by `TargetDir::create_file`; this function never
/// publishes it. `level` 0 writes Store for every file; levels 1..=9 try raw
/// Deflate and fall back to Store when the compressed payload is not smaller.
/// Files are streamed once into Deflate and, only on fallback, a second time
/// into Store (with the same source-change verification). Directories are
/// zero-byte Store entries ending in `/`.
///
/// Local headers are reserved with zero CRC/sizes, payload is written, then
/// `patch_local_header` fills the real values and the central directory is
/// appended after all entries. A data descriptor is never emitted because the
/// output is seekable. ZIP64 local/central extras and end records are emitted
/// only when the relevant values cross 32-bit sentinels or the entry count
/// reaches 0xFFFF. Any error returns with the temporary file still uncommitted;
/// the caller's `PendingFile` drop removes it.
pub fn create_zip(
    output: &mut PendingFile,
    sources: &[SourceEntry],
    options: &ZipCreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<CreateSummary, RnError> {
    create_zip_with_password(output, sources, options, None, cancel, limits)
}

/// Creates a ZIP archive, optionally encrypting every regular file with
/// WinZip AES-256 AE-2.
///
/// Directories remain unencrypted (the WinZip recommendation), while
/// zero-length files are encrypted with the normal salt/verifier/auth-code
/// overhead. AE-2 stores zero in the ZIP CRC field; the HMAC-SHA1
/// authentication code is the integrity check. A password is never stored in
/// [`ZipCreateOptions`], which remains safe to debug/log. For encrypted files
/// the writer uses the selected Store/Deflate method without the unencrypted
/// "Deflate did not shrink" fallback, because the encrypted payload cannot be
/// compared meaningfully before committing to the method; salts are freshly
/// generated for every file.
pub fn create_zip_with_password(
    output: &mut PendingFile,
    sources: &[SourceEntry],
    options: &ZipCreateOptions,
    password: Option<&str>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<CreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_zip_with_password_and_control(
        output,
        sources,
        options,
        password,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a ZIP archive with optional progress reporting.
pub fn create_zip_with_password_and_control(
    output: &mut PendingFile,
    sources: &[SourceEntry],
    options: &ZipCreateOptions,
    password: Option<&str>,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<CreateSummary, RnError> {
    if options.level > 9 {
        return Err(RnError::usage(
            "ZIP compression level must be between 0 and 9",
        ));
    }
    let encryption_password = password.filter(|password| !password.is_empty());
    if options.reproducible && encryption_password.is_some() {
        return Err(RnError::usage(
            "--reproducible cannot be combined with ZIP encryption because each salt is random",
        ));
    }
    // The PendingFile is freshly created, but make the contract explicit:
    // reusing a scratch file cannot leave a stale prefix or unbounded old tail.
    output.truncate(0)?;
    output.seek(SeekFrom::Start(0))?;

    let mut records: Vec<CentralRecord> = Vec::with_capacity(sources.len());
    let mut total_uncompressed = 0_u64;
    let mut total_compressed = 0_u64;
    let total_entries = u64::try_from(sources.len()).ok();
    let total_bytes = sources
        .iter()
        .filter(|source| source.kind == EntryKind::File)
        .try_fold(0_u64, |total, source| total.checked_add(source.size));
    control.emit_started(total_entries, total_bytes);
    for (index, source) in sources.iter().enumerate() {
        cancel.check()?;
        let index = u64::try_from(index).map_err(|_| limit_error("ZIP entry index overflows"))?;
        control.emit_entry_started(index, Path::new(&source.stored_path), source.kind);
        let time = ZipTime::from_system_time(source.modified, options.reproducible);
        let (dos_date, dos_time) = time.to_dos();
        let local_offset = output.stream_position()?;
        match source.kind {
            EntryKind::Directory => {
                // Directory entries have no payload; names get a trailing `/`
                // both for convention and for consumers that classify by name.
                let name = format!("{}/", source.stored_path);
                let name_bytes = name.as_bytes();
                if name_bytes.len() > usize::from(u16::MAX) {
                    return Err(policy_error("ZIP entry name is too long"));
                }
                // Reserve a local header. For normal entries the size fields
                // stay zero until `patch_local_header` writes the final values.
                write_local_header(
                    output,
                    20,
                    METHOD_STORE,
                    dos_date,
                    dos_time,
                    name_bytes,
                    LocalHeaderExtras {
                        zip64: false,
                        aes: None,
                    },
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
                    aes: None,
                });
                control.emit_entry_finished(index, Path::new(&source.stored_path), source.kind, 0);
            }
            EntryKind::File => {
                let name = source.stored_path.clone();
                let name_bytes = name.as_bytes();
                if name_bytes.len() > usize::from(u16::MAX) {
                    return Err(policy_error("ZIP entry name is too long"));
                }
                // ZIP64 decision is based on the source snapshot. Encrypted
                // entries reserve a conservative bound for AES overhead plus
                // possible Deflate expansion because encrypted files do not
                // take the shrink-or-fallback path.
                let encrypted = encryption_password.is_some();
                let aes_overhead = ZipAesInfo::new_ae2(STRENGTH_256, METHOD_STORE).overhead();
                let zip64 = source.size >= ZIP64_U32_LIMIT
                    || (encrypted
                        && source
                            .size
                            .saturating_add(source.size / 16)
                            .saturating_add(aes_overhead)
                            >= ZIP64_U32_LIMIT);
                // Zero-length files never benefit from Deflate; level 0 is the
                // explicit Store request. Other files optimistically try Deflate.
                let initial_method = match options.strategy {
                    ZipDeflateStrategy::Store => METHOD_STORE,
                    ZipDeflateStrategy::Deflate => METHOD_DEFLATE,
                    ZipDeflateStrategy::Auto if options.level == 0 || source.size == 0 => {
                        METHOD_STORE
                    }
                    ZipDeflateStrategy::Auto => METHOD_DEFLATE,
                };
                write_local_header(
                    output,
                    if encrypted {
                        51
                    } else if zip64 {
                        45
                    } else {
                        20
                    },
                    if encrypted {
                        METHOD_AES
                    } else {
                        initial_method
                    },
                    dos_date,
                    dos_time,
                    name_bytes,
                    LocalHeaderExtras {
                        zip64,
                        aes: encrypted.then(|| ZipAesInfo::new_ae2(STRENGTH_256, initial_method)),
                    },
                )?;
                // The header is reserved before data so its offset is known for
                // central records; data_start is also the rewind point for the
                // Store fallback below.
                let data_start = output.stream_position()?;
                let aes = encrypted.then(|| ZipAesInfo::new_ae2(STRENGTH_256, initial_method));
                let (method, crc32, written, compressed_size) = if let Some(aes) = aes {
                    // `aes` is Copy; the same metadata was written to the
                    // local header above. The streaming writer emits
                    // salt/verifier/authentication around compressed bytes.
                    let password = encryption_password.expect("encrypted mode has a password");
                    let mut encryptor = ZipAesEncryptWriter::new(&mut *output, password, aes)?;
                    let (_source_crc32, written, _ciphertext_len) =
                        if initial_method == METHOD_DEFLATE {
                            deflate_source(&mut encryptor, source, options.level, cancel)?
                        } else {
                            let (crc32, written) = store_source(&mut encryptor, source, cancel)?;
                            (crc32, written, written)
                        };
                    let (_, ciphertext_len) = encryptor.finish()?;
                    let compressed_size = aes
                        .overhead()
                        .checked_add(ciphertext_len)
                        .ok_or_else(|| limit_error("encrypted ZIP entry size overflows"))?;
                    // AE-2 deliberately stores zero in the ZIP CRC field; the
                    // HMAC authentication code covers the ciphertext, and the
                    // CRC is not stored. Keep the computed CRC only in memory
                    // for source accounting here.
                    (initial_method, 0, written, compressed_size)
                } else if initial_method == METHOD_DEFLATE {
                    let (crc32, written, compressed) =
                        deflate_source(output, source, options.level, cancel)?;
                    // Deflate that did not shrink the payload is discarded: rewind
                    // to the reserved data area, truncate the encoded tail, and
                    // rewrite the original bytes as Store so the header's method
                    // can be patched to Store consistently.
                    if options.strategy == ZipDeflateStrategy::Auto && compressed >= written {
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
                // The store/deflate helpers already compared reopened metadata;
                // this final equality guards the value used for the header and
                // central record against any arithmetic/flow mismatch.
                if written != source.size {
                    return Err(source_changed("source file size changed while archiving"));
                }
                // Fill method/CRC/sizes into the placeholder local header in
                // place; leaving the stream at the end keeps the next local
                // header contiguous with the payload.
                patch_local_header(
                    output,
                    &LocalPatch {
                        header_offset: local_offset,
                        name_len: name_bytes.len(),
                        zip64,
                        method: if aes.is_some() { METHOD_AES } else { method },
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
                // The collector checked the snapshot total; this re-check covers
                // actual bytes written (which are required to equal the snapshot).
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
                    aes,
                });
                control.emit_entry_finished(
                    index,
                    Path::new(&source.stored_path),
                    source.kind,
                    source.size,
                );
            }
            EntryKind::Symlink => {
                return Err(policy_error("ZIP creation does not support symbolic links"));
            }
        }
    }
    control.emit_finished(sources.len() as u64);

    // Central directory starts after the last file payload. It is the first
    // byte that local-header data ranges must stay below.
    let cd_offset = output.stream_position()?;
    for record in &records {
        write_central_record(output, record)?;
    }
    let cd_end = output.stream_position()?;
    let cd_size = cd_end - cd_offset;
    let entries = records.len() as u64;
    // ZIP64 end records are needed when any count/offset/size does not fit in
    // its 32-bit/16-bit fixed field, or when an entry already used ZIP64.
    let needs_zip64 = entries >= u64::from(u16::MAX)
        || cd_offset >= ZIP64_U32_LIMIT
        || cd_size >= ZIP64_U32_LIMIT
        || records.iter().any(|record| record.zip64);
    write_zip_end_records(output, entries, cd_offset, cd_size, needs_zip64, &[])?;
    Ok(CreateSummary {
        entries,
        uncompressed_size: total_uncompressed,
        compressed_size: total_compressed,
    })
}

/// Collects inputs, opens the confined output parent and atomically creates a
/// ZIP archive at `output_path`.
///
/// This is the CLI-facing convenience composition: validate output/input
/// containment, collect a deterministic source snapshot, open the output
/// parent as a [`TargetDir`], reserve the archive name through `create_file`,
/// run [`create_zip`] on the uncommitted file, and commit only on success. It
/// creates no parent directories and does not replace an existing archive
/// unless `overwrite` is true.
pub fn create_zip_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &ZipCreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<CreateSummary, RnError> {
    create_zip_file_with_password(
        output_path,
        inputs,
        overwrite,
        options,
        None,
        cancel,
        limits,
    )
}

/// Creates a ZIP archive file with an optional WinZip AES password.
///
/// Composition is identical to [`create_zip_file`]; the password is passed
/// only to [`create_zip_with_password`] and is never placed in options.
pub fn create_zip_file_with_password(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &ZipCreateOptions,
    password: Option<&str>,
    cancel: &CancelToken,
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
    let summary =
        create_zip_with_password(&mut pending, &sources, options, password, cancel, limits)?;
    pending.commit()?;
    Ok(summary)
}

/// Creates a ZIP file with optional progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_zip_file_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &ZipCreateOptions,
    password: Option<&str>,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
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
    let encrypt = control.encrypt;
    let resolved_password = control.resolve_create_password(output_path, password, encrypt)?;
    let target = TargetDir::open(parent)?;
    let mut pending = target.create_file(&safe_name, overwrite)?;
    let summary = create_zip_with_password_and_control(
        &mut pending,
        &sources,
        options,
        resolved_password.as_deref(),
        control,
        cancel,
        limits,
    )?;
    pending.commit()?;
    Ok(summary)
}

/// Modifies one ZIP archive into `output_path` without touching the source.
///
/// The first slice is intentionally conservative: single-file, unencrypted,
/// Store/Deflate, ZIP64 single-volume archives; add/update/delete only.
/// Unchanged entries are copied as raw bytes with their original central
/// records. Delete/update are logical operations and leave old local data in
/// the copied prefix; the output does not shrink unless selected as a
/// synthetic empty archive.
pub fn modify_zip_file(
    archive_path: &Path,
    output_path: &Path,
    overwrite: bool,
    operations: &[ZipModifyOp],
    options: &ZipModifyOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ZipModifySummary, RnError> {
    if options.create.level > 9 {
        return Err(RnError::usage(
            "ZIP compression level must be between 0 and 9",
        ));
    }
    if operations.is_empty() {
        return Err(RnError::usage(
            "ZIP modification requires at least one add, replace or delete operation",
        ));
    }

    let mut add_inputs = Vec::new();
    let mut replace_inputs = Vec::new();
    for operation in operations {
        match operation {
            ZipModifyOp::Add(path) => add_inputs.push(path.clone()),
            ZipModifyOp::Replace { path, .. } => replace_inputs.push(path.clone()),
            ZipModifyOp::Delete(_) => {}
        }
    }
    let mut source_paths = add_inputs.clone();
    source_paths.extend(replace_inputs.iter().cloned());
    validate_output_path(output_path, &source_paths)?;
    if crate::archive::is_volume_path(archive_path) {
        return Err(unsupported_feature(
            "ZIP modification does not support multi-volume archives",
        ));
    }

    let file = File::open(archive_path).map_err(|error| {
        io_failure(
            &format!("failed to open source archive '{}'", archive_path.display()),
            error,
        )
    })?;
    let mut archive = ZipArchive::open_with_options_and_password(file, &options.read, "", limits)?;
    if archive
        .entries
        .iter()
        .any(|entry| entry.is_encrypted() || entry.flags & FLAG_ENCRYPTED != 0)
    {
        return Err(unsupported_feature(
            "ZIP modification does not support encrypted archives",
        ));
    }

    let old_entries = archive.entries.clone();
    let old_paths = old_entries
        .iter()
        .map(|entry| entry.path.as_path().to_path_buf())
        .collect::<HashSet<_>>();
    let mut deleted = HashSet::new();
    let mut replaced = HashSet::new();
    let mut replacement_sources = Vec::new();

    for operation in operations {
        match operation {
            ZipModifyOp::Delete(name) => {
                let index = find_zip_entry_index(&old_entries, name)
                    .ok_or_else(|| RnError::usage(format!("ZIP entry '{name}' does not exist")))?;
                if replaced.contains(&index) || !deleted.insert(index) {
                    return Err(RnError::usage(format!(
                        "ZIP entry '{name}' is modified more than once"
                    )));
                }
            }
            ZipModifyOp::Replace { name, path } => {
                let index = find_zip_entry_index(&old_entries, name)
                    .ok_or_else(|| RnError::usage(format!("ZIP entry '{name}' does not exist")))?;
                if old_entries[index].kind != EntryKind::File {
                    return Err(RnError::usage(format!(
                        "ZIP entry '{name}' is not a regular file"
                    )));
                }
                if deleted.contains(&index) || !replaced.insert(index) {
                    return Err(RnError::usage(format!(
                        "ZIP entry '{name}' is modified more than once"
                    )));
                }
                let mut sources = collect_sources(std::slice::from_ref(path), limits)?;
                if sources.len() != 1 || sources[0].kind != EntryKind::File {
                    return Err(RnError::usage(format!(
                        "ZIP replacement for '{name}' requires exactly one regular file"
                    )));
                }
                let mut source = sources.remove(0);
                source.stored_path = old_entries[index].name().to_owned();
                replacement_sources.push(source);
            }
            ZipModifyOp::Add(_) => {}
        }
    }

    let add_sources = collect_sources(&add_inputs, limits)?;
    let mut new_paths = HashSet::new();
    for source in &add_sources {
        let path = SafePath::parse(Path::new(&source.stored_path))?;
        let key = path.as_path().to_path_buf();
        if old_paths.contains(&key) || !new_paths.insert(key) {
            return Err(RnError::usage(format!(
                "ZIP entry '{}' already exists",
                source.stored_path
            )));
        }
    }

    let mut new_sources = replacement_sources;
    new_sources.extend(add_sources.iter().cloned());
    let retained = (0..old_entries.len())
        .filter(|index| !deleted.contains(index) && !replaced.contains(index))
        .collect::<Vec<_>>();
    let final_entries = (retained.len() + new_sources.len()) as u64;
    limits.check_entries(final_entries)?;
    let mut final_uncompressed = 0_u64;
    for index in &retained {
        if old_entries[*index].kind == EntryKind::File {
            final_uncompressed = final_uncompressed
                .checked_add(old_entries[*index].uncompressed_size)
                .ok_or_else(|| limit_error("total uncompressed size overflows"))?;
        }
    }
    for source in &new_sources {
        if source.kind == EntryKind::File {
            final_uncompressed = final_uncompressed
                .checked_add(source.size)
                .ok_or_else(|| limit_error("total uncompressed size overflows"))?;
        }
    }
    limits.check_total_size(final_uncompressed)?;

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
    pending.truncate(0)?;
    pending.seek(SeekFrom::Start(0))?;

    if final_entries == 0 {
        write_zip_end_records(&mut pending, 0, 0, 0, false, &archive.archive_comment)?;
    } else {
        let before = archive.reader.metadata().map_err(read_failure)?;
        archive
            .reader
            .seek(SeekFrom::Start(0))
            .map_err(read_failure)?;
        let mut remaining = archive.central_directory_offset;
        let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
        while remaining > 0 {
            cancel.check()?;
            let chunk = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| limit_error("ZIP copy length overflows"))?;
            let count = archive
                .reader
                .read(&mut buffer[..chunk])
                .map_err(read_failure)?;
            if count == 0 {
                return Err(corrupt("ZIP source ended before its data prefix"));
            }
            pending.write_all(&buffer[..count]).map_err(write_failure)?;
            remaining -= count as u64;
        }
        let after = archive.reader.metadata().map_err(read_failure)?;
        if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
            return Err(source_changed(
                "source ZIP changed while it was being copied",
            ));
        }

        let mut new_records = Vec::with_capacity(new_sources.len());
        for source in &new_sources {
            cancel.check()?;
            new_records.push(write_modified_zip_entry(
                &mut pending,
                source,
                &options.create,
                cancel,
            )?);
        }
        let cd_offset = pending.stream_position()?;
        for index in &retained {
            pending
                .write_all(&old_entries[*index].central_record)
                .map_err(write_failure)?;
        }
        for record in &new_records {
            write_central_record(&mut pending, record)?;
        }
        let cd_end = pending.stream_position()?;
        let cd_size = cd_end - cd_offset;
        let needs_zip64 = entries_need_zip64(final_entries, cd_offset, cd_size)
            || archive.zip64
            || retained.iter().any(|index| old_entries[*index].uses_zip64)
            || new_records.iter().any(|record| record.zip64);
        write_zip_end_records(
            &mut pending,
            final_entries,
            cd_offset,
            cd_size,
            needs_zip64,
            &archive.archive_comment,
        )?;
    }
    pending.commit()?;
    Ok(ZipModifySummary {
        entries: final_entries,
        added: add_sources.len() as u64,
        replaced: replacement_count(operations),
        deleted: deleted.len() as u64,
        uncompressed_size: final_uncompressed,
    })
}

/// Counts replacement operations for the public summary.
fn replacement_count(operations: &[ZipModifyOp]) -> u64 {
    operations
        .iter()
        .filter(|operation| matches!(operation, ZipModifyOp::Replace { .. }))
        .count() as u64
}

fn find_zip_entry_index(entries: &[ZipEntry], name: &str) -> Option<usize> {
    entries
        .iter()
        .position(|entry| entry.name == name)
        .or_else(|| {
            if name.ends_with('/') {
                None
            } else {
                let directory_name = format!("{name}/");
                entries
                    .iter()
                    .position(|entry| entry.name == directory_name)
            }
        })
}

fn write_modified_zip_entry(
    output: &mut PendingFile,
    source: &SourceEntry,
    options: &ZipCreateOptions,
    cancel: &CancelToken,
) -> Result<CentralRecord, RnError> {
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
                LocalHeaderExtras {
                    zip64: false,
                    aes: None,
                },
            )?;
            Ok(CentralRecord {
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
                aes: None,
            })
        }
        EntryKind::File => {
            let name = source.stored_path.clone();
            let name_bytes = name.as_bytes();
            if name_bytes.len() > usize::from(u16::MAX) {
                return Err(policy_error("ZIP entry name is too long"));
            }
            let zip64 = source.size >= ZIP64_U32_LIMIT;
            let initial_method = match options.strategy {
                ZipDeflateStrategy::Store => METHOD_STORE,
                ZipDeflateStrategy::Deflate => METHOD_DEFLATE,
                ZipDeflateStrategy::Auto if options.level == 0 || source.size == 0 => METHOD_STORE,
                ZipDeflateStrategy::Auto => METHOD_DEFLATE,
            };
            write_local_header(
                output,
                if zip64 { 45 } else { 20 },
                initial_method,
                dos_date,
                dos_time,
                name_bytes,
                LocalHeaderExtras { zip64, aes: None },
            )?;
            let data_start = output.stream_position()?;
            let (method, crc32, written, compressed_size) = if initial_method == METHOD_DEFLATE {
                let (crc32, written, compressed) =
                    deflate_source(output, source, options.level, cancel)?;
                if options.strategy == ZipDeflateStrategy::Auto && compressed >= written {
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
                return Err(source_changed(
                    "source file size changed while modifying ZIP",
                ));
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
            Ok(CentralRecord {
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
                aes: None,
            })
        }
        EntryKind::Symlink => Err(policy_error(
            "ZIP modification cannot create symbolic-link entries",
        )),
    }
}

/// Whether end-of-central-directory records need ZIP64 fields for the shape.
fn entries_need_zip64(entries: u64, cd_offset: u64, cd_size: u64) -> bool {
    entries >= u64::from(u16::MAX) || cd_offset >= ZIP64_U32_LIMIT || cd_size >= ZIP64_U32_LIMIT
}

/// Creates a raw 7-Zip-style multi-volume ZIP archive.
///
/// The complete archive (including WinZip AES metadata, salts and HMACs) is
/// written to a hidden scratch file first, then split into `<output>.001`,
/// `.002`, ... at `volume_size` bytes except the final volume. ZIP central
/// directory offsets remain offsets in the concatenated logical stream;
/// splitting is a pure byte-slice operation. `--overwrite` applies to each
/// volume destination through `TargetDir`.
#[allow(clippy::too_many_arguments)]
pub fn create_zip_volumes_with_password(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &ZipCreateOptions,
    password: Option<&str>,
    volume_size: u64,
    cancel: &CancelToken,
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
    let target = TargetDir::open(parent)?;
    let mut scratch = target.create_scratch_file()?;
    let summary =
        create_zip_with_password(&mut scratch, &sources, options, password, cancel, limits)?;
    split_pending_archive(
        &target,
        file_name,
        &mut scratch,
        volume_size,
        overwrite,
        cancel,
    )?;
    Ok(summary)
}

/// Creates a raw ZIP volume set with optional progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_zip_volumes_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &ZipCreateOptions,
    password: Option<&str>,
    volume_size: u64,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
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
    let encrypt = control.encrypt;
    let resolved_password = control.resolve_create_password(output_path, password, encrypt)?;
    let target = TargetDir::open(parent)?;
    let mut scratch = target.create_scratch_file()?;
    let summary = create_zip_with_password_and_control(
        &mut scratch,
        &sources,
        options,
        resolved_password.as_deref(),
        control,
        cancel,
        limits,
    )?;
    split_pending_archive(
        &target,
        file_name,
        &mut scratch,
        volume_size,
        overwrite,
        cancel,
    )?;
    Ok(summary)
}

/// Opens a ZIP archive and extracts it into an existing confined directory.
///
/// A library-side convenience wrapper using fresh default limits and a private
/// cancellation token. The destination directory must already exist; the
/// archive is fully validated before `TargetDir` is opened for writes so a
/// malformed archive cannot even cause destination probing. This wrapper uses
/// default [`ZipReadOptions`] (CP437 fallback for unmarked names).
pub fn extract_zip_file(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ExtractSummary, RnError> {
    extract_zip_file_with_options(
        archive_path,
        destination,
        overwrite,
        &ZipReadOptions::default(),
        cancel,
        limits,
    )
}

/// Opens a ZIP archive with explicit read options and extracts it into an
/// existing confined directory.
///
/// [`ZipReadOptions::name_encoding`] is applied when the archive is opened and
/// therefore controls decoded names/paths for this extraction. The destination
/// directory must already exist; the archive is fully validated before
/// `TargetDir` is opened for writes.
pub fn extract_zip_file_with_options(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    options: &ZipReadOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ExtractSummary, RnError> {
    extract_zip_file_with_options_and_password(
        archive_path,
        destination,
        overwrite,
        options,
        "",
        cancel,
        limits,
    )
}

/// Opens a ZIP archive with explicit read options and an AES password.
///
/// Empty passwords are valid for unencrypted archives. For encrypted entries
/// the password is verified per entry while streaming; wrong or missing
/// passwords fail before any entry is committed.
pub fn extract_zip_file_with_options_and_password(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    options: &ZipReadOptions,
    password: &str,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ExtractSummary, RnError> {
    let file = File::open(archive_path).map_err(|error| {
        io_failure(
            &format!("failed to open archive '{}'", archive_path.display()),
            error,
        )
    })?;
    let mut archive = ZipArchive::open_with_options_and_password(file, options, password, limits)?;
    let target = TargetDir::open(destination)?;
    archive.extract(&target, overwrite, cancel)
}

/// Opens a ZIP file and extracts with explicit read and extraction controls.
///
/// `read_options` controls ZIP-name decoding; `extract_options` carries
/// selection, conflict policy, conflict callback and progress. The archive is
/// fully validated before the confined destination root is opened, matching
/// the existing extraction order.
pub fn extract_zip_file_with_extract_options(
    archive_path: &Path,
    destination: &Path,
    read_options: &ZipReadOptions,
    password: &str,
    extract_options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ExtractSummary, RnError> {
    let mut effective_password = password.to_owned();
    let mut archive =
        open_zip_file_with_password(archive_path, read_options, &effective_password, limits)?;
    let mut password_provider = extract_options.password_provider.take();
    if effective_password.is_empty()
        && archive.requires_password_for_content()
        && let Some(provider) = password_provider.as_mut()
    {
        effective_password = provider.provide(&PasswordContext {
            path: archive_path,
            purpose: PasswordPurpose::Read,
        })?;
        archive =
            open_zip_file_with_password(archive_path, read_options, &effective_password, limits)?;
    }
    let target = TargetDir::open(destination)?;
    archive.extract_with_options(&target, extract_options, cancel)
}

/// Opens one ZIP file with an explicit UTF-8 password and contextual errors.
fn open_zip_file_with_password(
    archive_path: &Path,
    read_options: &ZipReadOptions,
    password: &str,
    limits: &Limits,
) -> Result<ZipArchive<File>, RnError> {
    let file = File::open(archive_path).map_err(|error| {
        io_failure(
            &format!("failed to open archive '{}'", archive_path.display()),
            error,
        )
    })?;
    ZipArchive::open_with_options_and_password(file, read_options, password, limits)
}

/// Opens a `.zip.001` multi-volume stream with optional name-encoding options.
fn open_zip_volume_archive(
    first: &Path,
    options: &ZipReadOptions,
    password: &str,
    limits: &Limits,
) -> Result<ZipArchive<MultiVolumeReader>, RnError> {
    let reader = open_volume_reader(first)?;
    ZipArchive::open_with_options_and_password(reader, options, password, limits)
}

/// Lists entries from a `.zip.001` multi-volume set.
pub fn list_zip_volumes_with_options_and_password(
    first: &Path,
    options: &ZipReadOptions,
    password: &str,
    limits: &Limits,
) -> Result<Vec<ZipEntry>, RnError> {
    let archive = open_zip_volume_archive(first, options, password, limits)?;
    Ok(archive.entries().to_vec())
}

/// Returns archive statistics from a `.zip.001` multi-volume set.
pub fn info_zip_volumes_with_options_and_password(
    first: &Path,
    options: &ZipReadOptions,
    password: &str,
    limits: &Limits,
) -> Result<ZipInfo, RnError> {
    let archive = open_zip_volume_archive(first, options, password, limits)?;
    Ok(archive.info())
}

/// Tests a `.zip.001` multi-volume set with an optional AES password.
pub fn test_zip_volumes_with_options_and_password(
    first: &Path,
    options: &ZipReadOptions,
    password: &str,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TestSummary, RnError> {
    let mut archive = open_zip_volume_archive(first, options, password, limits)?;
    archive.test(cancel)
}

/// Tests a ZIP file with selection/progress/password-provider options.
pub fn test_zip_file_with_test_options(
    archive_path: &Path,
    read_options: &ZipReadOptions,
    password: &str,
    test_options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TestSummary, RnError> {
    let mut effective_password = password.to_owned();
    let mut archive =
        open_zip_file_with_password(archive_path, read_options, &effective_password, limits)?;
    let mut password_provider = test_options.password_provider.take();
    if effective_password.is_empty()
        && archive.requires_password_for_content()
        && let Some(provider) = password_provider.as_mut()
    {
        effective_password = provider.provide(&PasswordContext {
            path: archive_path,
            purpose: PasswordPurpose::Read,
        })?;
        archive =
            open_zip_file_with_password(archive_path, read_options, &effective_password, limits)?;
    }
    archive.test_with_options(test_options, cancel)
}

/// Tests a `.zip.001` multi-volume set with test options.
pub fn test_zip_volumes_with_test_options(
    first: &Path,
    read_options: &ZipReadOptions,
    password: &str,
    test_options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TestSummary, RnError> {
    let mut effective_password = password.to_owned();
    let mut archive = open_zip_volume_archive(first, read_options, &effective_password, limits)?;
    let mut password_provider = test_options.password_provider.take();
    if effective_password.is_empty()
        && archive.requires_password_for_content()
        && let Some(provider) = password_provider.as_mut()
    {
        effective_password = provider.provide(&PasswordContext {
            path: first,
            purpose: PasswordPurpose::Read,
        })?;
        archive = open_zip_volume_archive(first, read_options, &effective_password, limits)?;
    }
    archive.test_with_options(test_options, cancel)
}

/// Extracts a `.zip.001` multi-volume set into an existing directory.
pub fn extract_zip_volumes_with_options_and_password(
    first: &Path,
    destination: &Path,
    overwrite: bool,
    options: &ZipReadOptions,
    password: &str,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ExtractSummary, RnError> {
    let mut archive = open_zip_volume_archive(first, options, password, limits)?;
    let target = TargetDir::open(destination)?;
    archive.extract(&target, overwrite, cancel)
}

/// Extracts a `.zip.001` multi-volume set with read and extraction controls.
pub fn extract_zip_volumes_with_extract_options(
    first: &Path,
    destination: &Path,
    read_options: &ZipReadOptions,
    password: &str,
    extract_options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<ExtractSummary, RnError> {
    let mut effective_password = password.to_owned();
    let mut archive = open_zip_volume_archive(first, read_options, &effective_password, limits)?;
    let mut password_provider = extract_options.password_provider.take();
    if effective_password.is_empty()
        && archive.requires_password_for_content()
        && let Some(provider) = password_provider.as_mut()
    {
        effective_password = provider.provide(&PasswordContext {
            path: first,
            purpose: PasswordPurpose::Read,
        })?;
        archive = open_zip_volume_archive(first, read_options, &effective_password, limits)?;
    }
    let target = TargetDir::open(destination)?;
    archive.extract_with_options(&target, extract_options, cancel)
}

/// Metadata retained while writing until the central directory is emitted.
///
/// `name` includes the trailing `/` for directories. Sizes are actual bytes
/// written, not just source claims; `zip64` records whether the local header
/// used ZIP64 fields so the central/end records stay consistent with it.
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
    /// WinZip AES metadata for encrypted entries; `None` for directories and
    /// unencrypted files. `method` remains the actual Store/Deflate method.
    aes: Option<ZipAesInfo>,
}

/// Values to write back into a reserved local header after payload creation.
///
/// `name_len` locates the ZIP64 extra payload after the fixed header and name;
/// `header_offset` is the local header position; sizes/method/CRC are final.
struct LocalPatch {
    header_offset: u64,
    name_len: usize,
    zip64: bool,
    method: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
}

/// Optional extra records/flags for a reserved local header.
///
/// Grouped to keep the header-writing call readable: ZIP64 and WinZip AES can
/// coexist, and both affect the extra length and version-needed value.
struct LocalHeaderExtras {
    zip64: bool,
    aes: Option<ZipAesInfo>,
}

/// Streams one source file through raw Deflate while computing CRC-32.
///
/// Returns `(crc32, uncompressed_bytes, compressed_bytes)` for any `Write`
/// destination (plain `PendingFile` or an AES-encrypting writer). The source is
/// reopened, its metadata is compared with the collection snapshot before and
/// after reading, bytes are counted with checked arithmetic, and a file that
/// grows beyond its snapshot is rejected immediately. Cancellation is polled
/// before every read/chunk.
fn deflate_source<W: Write>(
    output: &mut W,
    source: &SourceEntry,
    level: u8,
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
    let mut counter = CountingWriter::new(&mut *output);
    {
        // Borrow the PendingFile for the encoder lifetime so `finish()` can
        // flush the Deflate trailer; the payload offset/size is measured after
        // the scope ends and the output cursor is visible again.
        let mut encoder = DeflateEncoder::new(&mut counter, Compression::new(u32::from(level)));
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
    let output_bytes = counter.bytes;
    // The original open handle is re-inspected after the read; this catches
    // in-place truncation/extension or mtime changes between snapshot and EOF.
    verify_source_after_read(source, &file.metadata().map_err(read_failure)?, written)?;
    Ok((crc.finalize(), written, output_bytes))
}

/// Minimal counting adapter used to measure compressed payload bytes while
/// streaming into either a normal file or an AES-encrypting writer.
struct CountingWriter<'a, W: Write> {
    inner: &'a mut W,
    bytes: u64,
}

impl<'a, W: Write> CountingWriter<'a, W> {
    /// Wraps `inner` with a zeroed byte counter.
    fn new(inner: &'a mut W) -> Self {
        Self { inner, bytes: 0 }
    }
}

impl<W: Write> Write for CountingWriter<'_, W> {
    /// Writes through and counts the bytes accepted by the destination.
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(buffer)?;
        self.bytes = self
            .bytes
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::other("ZIP compressed size overflow"))?;
        Ok(count)
    }

    /// Flushes the wrapped destination.
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streams one source file as uncompressed bytes while computing CRC-32.
///
/// Returns `(crc32, bytes_written)` and leaves the output cursor at the end of
/// the payload. Like [`deflate_source`], it verifies the reopened file against
/// the collection snapshot before and after reading and checks cancellation per
/// chunk. It is used both for level 0 and for Deflate fallback.
fn store_source<W: Write>(
    output: &mut W,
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

/// Checks that a reopened source still matches the collection snapshot.
///
/// The comparison is intentionally conservative: the reopened path must still
/// resolve to a regular file with the same length and (when available) the same
/// modification time. This detects most replacement/truncation races; it is not
/// an inode-identity lock, which is why the after-read check repeats it.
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

/// Checks source invariants after the full payload was consumed.
///
/// Both the actual byte count and the reopened metadata must agree with the
/// snapshot. Any disagreement is an `io-error` ("source changed") and causes
/// the uncommitted archive to be abandoned by the caller.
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

/// Writes a local file header placeholder and UTF-8 name (plus optional ZIP64
/// and WinZip AES extras).
///
/// CRC-32 and sizes are written as zero (or 0xFFFFFFFF for ZIP64) and later
/// patched by [`patch_local_header`]. Bit 11 is always set (the writer accepts
/// only UTF-8 names), and the ZIP64 extra reserves both 64-bit size fields in
/// uncompressed-then-compressed order. AES entries also set flag bit 0 and
/// append the 0x9901 extra (vendor AE-2, strength, actual compression method);
/// the fixed method field remains 99. General-purpose flags never include a
/// data descriptor because the writer later seeks back to patch.
fn write_local_header(
    output: &mut PendingFile,
    version_needed: u16,
    method: u16,
    dos_date: u16,
    dos_time: u16,
    name: &[u8],
    extras: LocalHeaderExtras,
) -> Result<(), RnError> {
    let LocalHeaderExtras { zip64, aes } = extras;
    let mut header = [0_u8; 30];
    put_u32(&mut header, 0, LFH_SIGNATURE);
    put_u16(&mut header, 4, version_needed);
    put_u16(
        &mut header,
        6,
        FLAG_UTF8 | if aes.is_some() { FLAG_ENCRYPTED } else { 0 },
    );
    put_u16(&mut header, 8, method);
    put_u16(&mut header, 10, dos_time);
    put_u16(&mut header, 12, dos_date);
    put_u32(&mut header, 14, 0);
    put_u32(&mut header, 18, if zip64 { u32::MAX } else { 0 });
    put_u32(&mut header, 22, if zip64 { u32::MAX } else { 0 });
    put_u16(&mut header, 26, name.len() as u16);
    put_u16(
        &mut header,
        28,
        if zip64 { 20 } else { 0 } + if aes.is_some() { 11 } else { 0 },
    );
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
    if let Some(aes) = aes {
        let mut extra = [0_u8; 11];
        put_u16(&mut extra, 0, AES_EXTRA_ID);
        put_u16(&mut extra, 2, 7);
        extra[4..11].copy_from_slice(&aes.to_payload());
        output.write_all(&extra).map_err(write_failure)?;
    }
    Ok(())
}

/// Patches reserved local-header fields with final method, CRC-32, and sizes.
///
/// Fixed offsets: method at +8, CRC at +14, compressed size at +18, uncompressed
/// size at +22. In ZIP64 mode the fixed size fields remain 0xFFFFFFFF and the
/// two u64 values live in the extra payload after the header (30 bytes + name +
/// 4-byte extra header). After this call the stream cursor is at the last
/// patched field, so callers seek to end before writing the next header.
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

/// Seeks to an absolute offset in the uncommitted output and writes `bytes`.
///
/// Used only for local-header patching; it never extends beyond already-written
/// header storage because `offset` and lengths come from the reserved layout.
fn write_at(output: &mut PendingFile, offset: u64, bytes: &[u8]) -> Result<(), RnError> {
    output.seek(SeekFrom::Start(offset))?;
    output.write_all(bytes).map_err(write_failure)
}

/// Writes one central-directory header, its UTF-8 name and a conditional ZIP64 extra.
///
/// The central directory records the actual local-header offset and final
/// method/CRC/sizes. Each size/offset field that reaches the 32-bit sentinel is
/// replaced by 0xFFFFFFFF and its u64 appears in the extra field in the fixed
/// order: uncompressed, compressed, local-header offset. The external status
/// carries Unix mode in the high 16 bits plus the DOS directory attribute for
/// directories. Version-needed is 45 when ZIP64 was used, otherwise 20.
fn write_central_record(output: &mut PendingFile, record: &CentralRecord) -> Result<(), RnError> {
    let name = record.name.as_bytes();
    if name.len() > usize::from(u16::MAX) {
        return Err(policy_error("ZIP entry name is too long"));
    }
    let (dos_date, dos_time) = record.time.to_dos();
    let need_u64_uncompressed = record.uncompressed_size >= ZIP64_U32_LIMIT;
    let need_u64_compressed = record.compressed_size >= ZIP64_U32_LIMIT;
    let need_u64_offset = record.local_header_offset >= ZIP64_U32_LIMIT;
    let mut extra = [0_u8; 40];
    let mut extra_len = 0_usize;
    let needs_zip64_extra = need_u64_uncompressed || need_u64_compressed || need_u64_offset;
    if needs_zip64_extra {
        extra_len = 4;
        if need_u64_uncompressed {
            extra[extra_len..extra_len + 8]
                .copy_from_slice(&record.uncompressed_size.to_le_bytes());
            extra_len += 8;
        }
        if need_u64_compressed {
            extra[extra_len..extra_len + 8].copy_from_slice(&record.compressed_size.to_le_bytes());
            extra_len += 8;
        }
        if need_u64_offset {
            extra[extra_len..extra_len + 8]
                .copy_from_slice(&record.local_header_offset.to_le_bytes());
            extra_len += 8;
        }
        put_u16(&mut extra, 0, ZIP64_EXTRA_ID);
        put_u16(&mut extra, 2, (extra_len - 4) as u16);
    }
    let encrypted = record.aes.is_some();
    if let Some(aes) = record.aes {
        // AES extra follows ZIP64 in the same central extra block; both local
        // and central copies must be byte-identical semantically.
        put_u16(&mut extra, extra_len, AES_EXTRA_ID);
        put_u16(&mut extra, extra_len + 2, 7);
        extra[extra_len + 4..extra_len + 11].copy_from_slice(&aes.to_payload());
        extra_len += 11;
    }
    let has_extra = extra_len > 0;
    let version_needed = if encrypted {
        51
    } else if record.zip64 || needs_zip64_extra {
        45
    } else {
        20
    };
    let mut header = [0_u8; 46];
    put_u32(&mut header, 0, CDH_SIGNATURE);
    put_u16(&mut header, 4, VERSION_MADE_BY);
    put_u16(&mut header, 6, version_needed);
    put_u16(
        &mut header,
        8,
        FLAG_UTF8 | if encrypted { FLAG_ENCRYPTED } else { 0 },
    );
    put_u16(
        &mut header,
        10,
        if encrypted { METHOD_AES } else { record.method },
    );
    put_u16(&mut header, 12, dos_time);
    put_u16(&mut header, 14, dos_date);
    put_u32(&mut header, 16, if encrypted { 0 } else { record.crc32 });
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

/// Writes the ZIP64 end records (when needed), locator, EOCD and archive comment.
fn write_zip_end_records(
    output: &mut PendingFile,
    entries: u64,
    cd_offset: u64,
    cd_size: u64,
    zip64: bool,
    comment: &[u8],
) -> Result<(), RnError> {
    if comment.len() > usize::from(u16::MAX) {
        return Err(limit_error("ZIP archive comment is too long"));
    }
    if zip64 {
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
    put_u16(&mut eocd, 8, if zip64 { u16::MAX } else { entries as u16 });
    put_u16(&mut eocd, 10, if zip64 { u16::MAX } else { entries as u16 });
    put_u32(&mut eocd, 12, if zip64 { u32::MAX } else { cd_size as u32 });
    put_u32(
        &mut eocd,
        16,
        if zip64 { u32::MAX } else { cd_offset as u32 },
    );
    put_u16(&mut eocd, 20, comment.len() as u16);
    output.write_all(&eocd).map_err(write_failure)?;
    output.write_all(comment).map_err(write_failure)?;
    Ok(())
}

/// Decodes a ZIP entry name according to the explicit UTF-8 flag and optional
/// legacy-name encoding.
///
/// With bit 11 set, invalid UTF-8 is corrupt data (not a lossy replacement)
/// and the legacy option is ignored. Without it, `legacy` selects a strict
/// decoder from the profile whitelist; `None` keeps the deterministic CP437
/// table. Invalid bytes under the selected legacy encoding are `corrupt-data`.
/// The resulting string is still checked by [`validate_entry_name`] and
/// `SafePath` before use.
fn decode_name(
    bytes: &[u8],
    utf8: bool,
    legacy: Option<ZipNameEncoding>,
) -> Result<String, RnError> {
    if utf8 {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| corrupt("ZIP entry name is not valid UTF-8"))
    } else if let Some(encoding) = legacy {
        decode_legacy_name(bytes, encoding)
    } else {
        Ok(cp437::decode(bytes))
    }
}

/// Decodes an unmarked ZIP name with the selected legacy encoding.
///
/// CP437 uses the project's fixed table. All other choices use encoding_rs's
/// strict decoder: no BOM stripping and no replacement characters; malformed
/// byte sequences fail as `corrupt-data`. The caller still validates the
/// decoded string against host path rules and duplicate detection.
fn decode_legacy_name(bytes: &[u8], encoding: ZipNameEncoding) -> Result<String, RnError> {
    let Some(decoder) = encoding.encoding_rs() else {
        return Ok(cp437::decode(bytes));
    };
    decoder
        .decode_without_bom_handling_and_without_replacement(bytes)
        .map(|text| text.into_owned())
        .ok_or_else(|| {
            RnError::new(
                ErrorCode::CorruptData,
                format!("ZIP entry name is not valid {} bytes", encoding.as_str()),
            )
        })
}

/// Rejects names that cannot be unambiguous ZIP paths in this profile.
///
/// Empty names, backslashes (ZIP uses `/`; treating `\` as data would create
/// host-dependent path interpretation) and NUL bytes are policy errors. `.`/`..`,
/// absolute/prefix forms and platform rules are handled next by `SafePath`.
fn validate_entry_name(name: &str) -> Result<(), RnError> {
    if name.is_empty() || name.contains('\\') || name.contains('\0') {
        return Err(policy_error(
            "ZIP entry name contains a forbidden separator or NUL byte",
        ));
    }
    Ok(())
}

/// Escapes Unicode control characters for safe one-line terminal output.
///
/// Printable characters (including non-ASCII letters) are kept; each control
/// becomes `\u{XXXX}`. This is for `list`/diagnostics only, never for extracting
/// or reconstructing a path.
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

/// Classifies Unix attributes and directory hints from central-directory fields.
///
/// Only a Unix host's high-16-bit mode is interpreted as a file type:
/// symbolic links are classified as `EntryKind::Symlink` (the target is read
/// from payload), other non-regular/non-directory types are rejected, and a
/// zero type means "type not recorded". A directory is recognized by a
/// trailing slash, Unix `S_IFDIR`, or the DOS directory bit 0x10; a symlink
/// whose name/attributes also mark it as a directory is rejected. Returning
/// `unix_mode` lets extraction preserve only executable bits for regular
/// files; the stored mode itself is never blindly restored.
fn classify_attributes(
    version_made_by: u16,
    external_attributes: u32,
    trailing_slash: bool,
) -> Result<(Option<u32>, EntryKind), RnError> {
    let host = (version_made_by >> 8) as u8;
    let mut unix_mode = None;
    let mut unix_directory = false;
    let mut unix_symlink = false;
    if host == UNIX_HOST {
        let mode = (external_attributes >> 16) & 0xFFFF;
        if mode != 0 {
            let file_type = mode & FILE_TYPE_MASK;
            if file_type == FILE_TYPE_SYMLINK {
                unix_symlink = true;
            }
            if !unix_symlink
                && file_type != 0
                && file_type != FILE_TYPE_REGULAR
                && file_type != FILE_TYPE_DIRECTORY
            {
                return Err(policy_error("special-file entries are not supported"));
            }
            unix_directory = file_type == FILE_TYPE_DIRECTORY;
            unix_mode = Some(mode);
        }
    }
    let is_directory = trailing_slash || unix_directory || (external_attributes & 0x10) != 0;
    if unix_symlink {
        if is_directory {
            return Err(policy_error(
                "symbolic-link ZIP entry name or attributes mark it as a directory",
            ));
        }
        return Ok((unix_mode, EntryKind::Symlink));
    }
    Ok((
        unix_mode,
        if is_directory {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
    ))
}

/// ZIP64 values extracted from one extra-field block.
///
/// A value is `Some` only when the corresponding fixed field used the 32-bit
/// sentinel and the extra supplied it. `disk_start` is `u32` because the ZIP64
/// disk-number slot is 4 bytes (unlike the 16-bit base field).
#[derive(Debug, Default)]
struct Zip64Extra {
    uncompressed: Option<u64>,
    compressed: Option<u64>,
    local_offset: Option<u64>,
    disk_start: Option<u32>,
    /// Parsed WinZip AES metadata (0x9901), if present.
    aes: Option<ZipAesInfo>,
}

/// Parses ZIP extra-field records while enforcing the security whitelist.
///
/// Records are `(id:u16, len:u16, data[len])` with checked bounds. For ID 0x0001
/// (ZIP64), only fields required by the caller's sentinel flags are read, in
/// spec order (uncompressed, compressed, local offset, disk start). WinZip AES
/// (0x9901) is parsed into `aes` and later cross-checked with flags/method and
/// the local header; PKWARE strong encryption is rejected as unsupported. The
/// Info-ZIP Unicode Path record is accepted only when the name is already
/// flagged UTF-8 (so its contents cannot silently change path semantics in the
/// legacy fallback).
/// Unknown non-encryption extras are ignored, as permitted by the profile.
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
            // Encryption markers could otherwise be accepted by a reader that
            // treats the payload as ordinary compressed bytes.
            AES_EXTRA_ID => {
                if result.aes.is_some() {
                    return Err(corrupt("duplicate WinZip AES extra field"));
                }
                result.aes = Some(ZipAesInfo::parse(data)?);
            }
            STRONG_ENCRYPTION_EXTRA_ID => {
                return Err(unsupported_feature(
                    "PKWARE strong encryption is not supported",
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

/// Reads one little-endian `u64` from a ZIP64 extra payload with bounds check.
fn read_extra_u64(data: &[u8], cursor: &mut usize) -> Result<u64, RnError> {
    if *cursor + 8 > data.len() {
        return Err(corrupt("ZIP64 extra field is truncated"));
    }
    let value = le_u64(data, *cursor);
    *cursor += 8;
    Ok(value)
}

/// Validates the encryption flag/method/AES-extra combination.
///
/// For encrypted entries the header method must be 99, bit 0 must be set, the
/// 0x9901 extra must be present, and the actual method in that extra must be
/// Store or Deflate. Conversely, AES metadata without method 99/bit 0 is
/// rejected rather than interpreted as ordinary compressed data. AE-2 must
/// store zero in the CRC field; AE-1 stores the plaintext CRC and keeps it for
/// post-decompression verification.
fn resolve_zip_method(
    flags: u16,
    header_method: u16,
    aes: Option<ZipAesInfo>,
    crc: u32,
) -> Result<u16, RnError> {
    let encrypted = flags & FLAG_ENCRYPTED != 0;
    if encrypted {
        if header_method != METHOD_AES {
            return Err(unsupported_feature(
                "non-AES ZIP encryption (ZipCrypto/other) is not supported",
            ));
        }
        let info =
            aes.ok_or_else(|| corrupt("encrypted ZIP entry is missing its AES extra field"))?;
        if info.actual_method != METHOD_STORE && info.actual_method != METHOD_DEFLATE {
            return Err(RnError::new(
                ErrorCode::UnsupportedMethod,
                format!(
                    "ZIP AES actual compression method {} is not supported",
                    info.actual_method
                ),
            ));
        }
        if info.vendor_version == crate::archive::zip_aes::VENDOR_VERSION_AE2 && crc != 0 {
            return Err(corrupt("AE-2 entry has a non-zero ZIP CRC field"));
        }
        return Ok(info.actual_method);
    }
    if header_method == METHOD_AES {
        return Err(corrupt(
            "AES method 99 is present without the encryption flag",
        ));
    }
    if aes.is_some() {
        return Err(corrupt(
            "WinZip AES extra field is present without AES encryption",
        ));
    }
    if header_method != METHOD_STORE && header_method != METHOD_DEFLATE {
        return Err(RnError::new(
            ErrorCode::UnsupportedMethod,
            format!("ZIP compression method {header_method} is not supported"),
        ));
    }
    Ok(header_method)
}

/// Validates the local file header for one central-directory entry.
///
/// Steps: require the fixed 30-byte header and its variable fields to fit and
/// end before the central directory; verify the signature, exact flags/method
/// match and raw-name byte equality; resolve local ZIP64 extra values; compare
/// CRC/compressed/uncompressed sizes. For data-descriptor entries (bit 3), the
/// local CRC/sizes are allowed to be zero or to equal the central values; for
/// all other entries they must equal exactly. Finally, require the compressed
/// payload range to fit before the central directory and record `data_offset`.
/// The data descriptor itself is not read or trusted; central-directory values
/// are authoritative after this cross-check.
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
    // Flags and method are security-relevant semantics, not optional hints.
    let expected_method = if entry.aes.is_some() {
        METHOD_AES
    } else {
        entry.method
    };
    if flags != entry.flags || method != expected_method {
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
    // Compare raw bytes, not decoded text, so a CP437/UTF-8 confusion or a
    // NUL-suffix difference cannot make two different headers look equal.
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
    if extra.aes != entry.aes {
        return Err(corrupt(
            "local WinZip AES extra field conflicts with the central directory",
        ));
    }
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
    // Descriptor writers often leave the local fields zero until after the
    // payload; allow zero or exact central values, but never a third value.
    // Non-descriptor entries must agree exactly.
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
    if entry.method == METHOD_STORE
        && entry.aes.is_none()
        && entry.compressed_size != entry.uncompressed_size
    {
        return Err(corrupt(
            "stored entry has different compressed and uncompressed sizes",
        ));
    }
    // Bound the compressed payload using the central size; this also rejects
    // overlaps with the central directory and impossible u64 ranges.
    let data_end = data_offset
        .checked_add(entry.compressed_size)
        .filter(|&end| end <= cd_offset)
        .ok_or_else(|| corrupt("entry compressed data extends past local data area"))?;
    let _ = data_end;
    entry.data_offset = data_offset;
    Ok(())
}

/// Counting/checking writer used while decoding one entry payload.
///
/// It wraps either a [`PendingFile`] (extract) or `io::sink()` (test), limits
/// actual bytes to the declared uncompressed size, and updates an incremental
/// CRC-32 over each accepted slice. The declared size is therefore enforced
/// while streaming rather than after allocating the whole payload.
struct EntrySink<'a, W: Write> {
    /// Destination for verified decoded bytes (temporary file or sink).
    inner: &'a mut W,
    /// Maximum bytes allowed by the central-directory declaration.
    expected: u64,
    /// Bytes accepted so far; checked for overflow and against `expected`.
    written: u64,
    /// Incremental CRC-32 updated in lockstep with bytes written.
    crc: Crc32,
}

impl<'a, W: Write> EntrySink<'a, W> {
    /// Creates a zeroed sink with the declared uncompressed size as its cap.
    fn new(inner: &'a mut W, expected: u64) -> Self {
        Self {
            inner,
            expected,
            written: 0,
            crc: Crc32::new(),
        }
    }

    /// Accepts one decoded slice if it does not exceed the declared size.
    ///
    /// Overrun is reported as `corrupt-data` (the archive yielded more bytes
    /// than its metadata promised). A destination write failure is `io-error`;
    /// CRC bytes are counted only after the write succeeds so a failed partial
    /// write cannot silently advance verification state.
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

/// Streams one WinZip AES-encrypted payload through decryption/decompression
/// into `sink`.
///
/// The caller is positioned at the salt. The ciphertext boundary excludes the
/// salt, verifier and ten-byte authentication code; `ZipAesDecryptReader`
/// authenticates exactly that ciphertext. The outer [`EntrySink`] keeps the
/// uncompressed-size and CRC checks (AE-1 only; AE-2 has no plaintext CRC).
fn copy_encrypted_payload<R: Read + Seek, W: Write>(
    reader: &mut R,
    entry: &ZipEntry,
    aes: ZipAesInfo,
    password: &str,
    sink: &mut EntrySink<'_, W>,
    cancel: &CancelToken,
) -> Result<(), RnError> {
    let ciphertext_len = entry
        .compressed_size
        .checked_sub(aes.overhead())
        .ok_or_else(|| corrupt("encrypted entry is shorter than its AES overhead"))?;
    let mut aes_reader = ZipAesDecryptReader::new(reader, password, aes, ciphertext_len)?;
    let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
    match entry.method {
        METHOD_STORE => {
            if ciphertext_len != entry.uncompressed_size {
                return Err(corrupt(
                    "encrypted stored entry has an invalid ciphertext length",
                ));
            }
            let mut read_total = 0_u64;
            loop {
                cancel.check()?;
                let count = aes_reader
                    .read(&mut buffer)
                    .map_err(|error| io_failure("failed to read encrypted entry", error))?;
                if count == 0 {
                    break;
                }
                sink.write_data(&buffer[..count])?;
                read_total = read_total
                    .checked_add(count as u64)
                    .ok_or_else(|| corrupt("encrypted entry byte count overflows"))?;
            }
            if read_total != ciphertext_len {
                return Err(corrupt("encrypted stored entry data is truncated"));
            }
        }
        METHOD_DEFLATE => {
            let mut decoder = DeflateDecoder::new(&mut aes_reader);
            loop {
                cancel.check()?;
                match decoder.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => sink.write_data(&buffer[..count])?,
                    Err(error) => {
                        return Err(RnError::new(
                            ErrorCode::CorruptData,
                            format!("failed to decode encrypted deflate data: {error}"),
                        ));
                    }
                }
            }
            let consumed = decoder.total_in();
            drop(decoder);
            if consumed != ciphertext_len {
                return Err(corrupt(
                    "encrypted deflate stream did not consume all ciphertext",
                ));
            }
        }
        _ => {
            return Err(RnError::new(
                ErrorCode::UnsupportedMethod,
                format!("ZIP AES actual method {} is not supported", entry.method),
            ));
        }
    }
    // The authentication code is verified after the complete ciphertext has
    // been read and before the caller commits any output file. A wrong
    // password can therefore surface as bad-password slightly later than a
    // verifier mismatch, but never publishes a file.
    let _ = aes_reader.finish()?;
    Ok(())
}

/// Decodes and verifies one ZIP entry payload into `output`.
///
/// The reader is seeked to the validated `data_offset` and wrapped in a
/// `take(compressed_size)` boundary so a misbehaving decoder can never read
/// into the next structure. Store copies exactly the bounded range; Deflate
/// uses raw `DeflateDecoder` and requires the decoder to consume the whole
/// compressed range (trailing bytes inside the declared payload are rejected).
/// After decoding, actual uncompressed size must equal the declaration and the
/// incremental CRC-32 must equal the central value (AE-1 only for encrypted
/// entries). On failure the caller's [`PendingFile`] is dropped/aborted by its
/// owner; nothing is published.
///
/// For WinZip AES entries the salt/verifier/authentication-code wrapper is
/// authenticated before this function returns.
fn copy_entry<R: Read + Seek, W: Write>(
    reader: &mut R,
    entry: &ZipEntry,
    output: &mut W,
    cancel: &CancelToken,
    password: &str,
) -> Result<(), RnError> {
    cancel.check()?;
    reader
        .seek(SeekFrom::Start(entry.data_offset))
        .map_err(|error| io_failure("failed to seek to entry data", error))?;
    let mut sink = EntrySink::new(output, entry.uncompressed_size);
    if let Some(aes) = entry.aes {
        copy_encrypted_payload(reader, entry, aes, password, &mut sink, cancel)?;
    } else {
        // `Take` enforces the compressed range even if a future codec tries to
        // over-read; all reads below go through this bounded view.
        let mut limited = reader.take(entry.compressed_size);
        match entry.method {
            METHOD_STORE => {
                // Store is exactly the payload bytes; sizes must match before read.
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
                // Raw Deflate is used (ZIP wraps no zlib/gzip header). A decode error
                // is archive corruption; an output that ends early/short is caught
                // by the post-loop size check.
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
                // Ensure the entire declared compressed range participated in the
                // stream; otherwise trailing payload/appended bytes were ignored.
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
    }
    if sink.written != entry.uncompressed_size {
        return Err(corrupt(
            "uncompressed size does not match the central directory",
        ));
    }
    let actual = sink.crc.finalize();
    let check_crc = entry
        .aes
        .is_none_or(|aes| aes.vendor_version == crate::archive::zip_aes::VENDOR_VERSION_AE1);
    if check_crc && actual != entry.crc32 {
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

/// Decodes and validates a ZIP symbolic-link target.
///
/// Unix ZIPs store the target as the entry payload, not in a separate link
/// field. The payload is decoded with the same size/CRC/encryption path as a
/// regular file, then strictly validated as a relative path: UTF-8, no `..`,
/// no absolute root, and bounded by `limits.max_path_bytes`. The target is
/// never followed here; extraction passes it to `TargetDir::symlink`.
fn read_symlink_target<R: Read + Seek>(
    reader: &mut R,
    entry: &ZipEntry,
    limits: &Limits,
    cancel: &CancelToken,
    password: &str,
) -> Result<SafePath, RnError> {
    if entry.uncompressed_size == 0 {
        return Err(corrupt("ZIP symbolic-link entry has an empty target"));
    }
    limits.check_path(entry.uncompressed_size, 1)?;
    let size = usize::try_from(entry.uncompressed_size)
        .map_err(|_| limit_error("ZIP symbolic-link target is too large for this platform"))?;
    let mut bytes = Vec::with_capacity(size);
    copy_entry(reader, entry, &mut bytes, cancel, password)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| policy_error("ZIP symbolic-link target must be valid UTF-8"))?;
    if text.is_empty() {
        return Err(corrupt("ZIP symbolic-link entry has an empty target"));
    }
    let target = SafePath::parse(Path::new(text))?;
    if target.as_path().is_absolute() {
        return Err(policy_error("ZIP symbolic-link target must be relative"));
    }
    limits.check_path(text.len() as u64, target.component_count())?;
    Ok(target)
}

/// Applies the profile's safe metadata to the temporary file before commit.
///
/// On Unix the final mode is owner read/write plus only the entry's executable
/// bits (if a Unix host supplied a mode); setuid/setgid/sticky and group/world
/// read/write bits are never restored. On all platforms the valid DOS UTC time
/// (when present) becomes the temporary file's mtime. Failure aborts the
/// caller's pending file before publication.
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

/// Finds the last EOCD signature in the (at most 65,557-byte) tail whose
/// comment-length field exactly matches the bytes remaining to EOF.
///
/// Scanning backwards handles comments that themselves contain the signature;
/// requiring the length to equal EOF also rejects a forged EOCD inside an
/// arbitrary comment/trailer and forms the archive's trailing-data policy.
fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    (0..=tail.len() - 22).rev().find(|&start| {
        le_u32(tail, start) == EOCD_SIGNATURE
            && u64::from(le_u16(tail, start + 20)) == (tail.len() - start - 22) as u64
    })
}

/// Bounds-checks, seeks to, and reads exactly `buffer.len()` bytes at `offset`.
///
/// Out-of-range requests are `corrupt-data` before any I/O; short reads after a
/// bounds check indicate a concurrent truncation or reader failure and are
/// reported as `io-error`. All absolute-offset reads in the reader use this
/// helper so no structure read can escape the measured archive length.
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

/// Allocates a bounded buffer and reads `length` bytes at absolute `offset`.
///
/// Length came from a 16/32-bit field validated by callers; conversion to
/// `usize` is checked and an unrepresentable length is reported as corrupt data.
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

/// Reads a little-endian `u16` at `offset`; callers guarantee the slice bounds.
fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

/// Reads a little-endian `u32` at `offset`; callers guarantee the slice bounds.
fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Reads a little-endian `u64` at `offset`; callers guarantee the slice bounds.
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

/// Writes a little-endian `u16` at `offset` in a fixed-size header buffer.
fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

/// Writes a little-endian `u32` at `offset` in a fixed-size header buffer.
fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Writes a little-endian `u64` at `offset` in a fixed-size header buffer.
fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Constructs an `invalid-format` error for input that is not a recognizably
/// structured ZIP archive.
fn invalid_format(message: &str) -> RnError {
    RnError::new(ErrorCode::InvalidFormat, message)
}

/// Constructs a `corrupt-data` error for a ZIP structure that is inconsistent,
/// truncated, or fails an internal cross-check.
fn corrupt(message: &str) -> RnError {
    RnError::new(ErrorCode::CorruptData, message)
}

/// Constructs an `unsupported-feature` error for disallowed ZIP flags/features.
fn unsupported_feature(message: &str) -> RnError {
    RnError::new(ErrorCode::UnsupportedFeature, message)
}

/// Constructs a `policy-denied` error for names/attribute types outside the
/// extraction and naming policy.
fn policy_error(message: &str) -> RnError {
    RnError::new(ErrorCode::PolicyDenied, message)
}

/// Constructs a `limit-exceeded` error for an enforced resource bound.
fn limit_error(message: &str) -> RnError {
    RnError::new(ErrorCode::LimitExceeded, message)
}

/// Constructs an `io-error` for a source file that no longer matches its
/// collection snapshot; it is an environmental failure, not archive corruption.
fn source_changed(message: &str) -> RnError {
    RnError::new(ErrorCode::IoError, message)
}

/// Maps an underlying I/O failure to `io-error` with a diagnostic prefix.
fn io_failure(context: &str, error: std::io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

/// Maps a source-read I/O failure with the standard context.
fn read_failure(error: std::io::Error) -> RnError {
    io_failure("failed to read input", error)
}

/// Maps an output-write I/O failure with the standard context.
fn write_failure(error: std::io::Error) -> RnError {
    io_failure("failed to write ZIP output", error)
}

/// Returns the number of days in `month` for a proleptic Gregorian year.
///
/// The leap-year rule is the full Gregorian one (divisible by 4, except
/// centuries not divisible by 400); used by DOS date validation.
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

/// Converts a proleptic Gregorian civil date to days since 1970-01-01.
///
/// Howard Hinnant's era-based algorithm: shift March to the start of the year,
/// divide the year into 400-year eras, and compute day-of-era with the
/// Gregorian leap pattern. It avoids `chrono` and matches the inverse below for
/// all dates used by DOS times (including negative test days). No timezone
/// state is involved.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Converts days since 1970-01-01 back to a Gregorian `(year, month, day)`.
///
/// This is the inverse of [`days_from_civil`]. The March-based month arithmetic
/// lets leap-day handling be implicit in the era calculation; used by ZIP time
/// conversion and display, and verified by a round-trip unit test.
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
    /// Civil-date conversion and its inverse agree on representative days.
    fn civil_date_conversion_round_trips() {
        for days in [-10_000, -1, 0, 1, 10_957, 20_000, 46_000] {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
    }

    #[test]
    /// DOS encoding round-trips a valid timestamp and rejects zero/invalid dates.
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
    /// Control characters in names become visible escapes in display output.
    fn display_escapes_control_characters() {
        assert_eq!(escape_display("normal.txt"), "normal.txt");
        assert_eq!(
            escape_display("bad\nname\u{1b}"),
            r"bad\u{000A}name\u{001B}"
        );
    }

    #[test]
    /// EOCD search requires the comment length to match EOF, scanning backwards.
    fn eocd_finder_requires_matching_comment_length() {
        let mut bytes = vec![0_u8; 22];
        bytes[0..4].copy_from_slice(&super::EOCD_SIGNATURE.to_le_bytes());
        bytes[20..22].copy_from_slice(&0_u16.to_le_bytes());
        assert_eq!(find_eocd(&bytes), Some(0));
        bytes.push(b'x');
        assert_eq!(find_eocd(&bytes), None);
    }
}
