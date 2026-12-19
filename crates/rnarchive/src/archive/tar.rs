// SPDX-License-Identifier: GPL-3.0-or-later

//! Tar and compressed-tar adapters for the v0.1.0 profile.
//!
//! Read support covers ustar, the tested PAX metadata subset, GNU long names,
//! regular files, directories, standard hard links and symbolic links (typeflag
//! `2`, strict relative target). Write support uses a finite PAX profile and
//! falls back to ustar whenever every field fits; it writes hard links and
//! symbolic-link source entries (strict relative targets). Special entries, GNU sparse entries,
//! unknown metadata, non-zero trailing data and truncated streams are rejected.
//!
//! # Architecture
//!
//! Raw tar is a sequence of 512-byte blocks: a header, a size-padded payload,
//! optional metadata headers (`x`, `g`, GNU `L`) that apply to the next real
//! entry, and two zero blocks as the end marker. `TarReader` is a streaming
//! state machine over a `ByteSource`; it never seeks and never buffers a
//! whole entry. `GzipSource`, `Bzip2Source` and `XzSource` are byte-source
//! adapters over the three supported stream wrappers, so the tar parser and
//! extraction logic are identical for `tar`, `tar.gz`, `tar.bz2` and
//! `tar.xz`. Keeping errors typed at the byte-source boundary lets wrapper
//! corruption map to `corrupt-data`, wrapper feature limitations to
//! `unsupported-feature`, and memory-budget failures to `limit-exceeded`,
//! while raw filesystem failures remain `io-error`.
//!
//! # Trust model
//!
//! Every header field, PAX record and name is untrusted. Ownership is erased:
//! uid/gid are ignored on read and written as zero; only file/directory/symlink
//! type, size, executable bits, mtime and standard hard links survive. Sparse/special typeflags and
//! unknown PAX keywords are rejected before data is exposed. Entry names are
//! normalized through `SafePath` before use. The declared size is checked
//! against limits at header time and enforced again against actual bytes while
//! streaming; payload end/padding and the two-zero-block trailer are checked
//! exactly. Zero padding after the trailer is permitted up to a fixed cap;
//! non-zero trailing data is rejected. tar has no per-entry checksum, so
//! `test` checks structure/stream integrity only. Compressed wrappers add
//! their own integrity checks: gzip CRC32/ISIZE, bzip2 block CRCs, and the XZ
//! check type selected by the stream (none/CRC32/CRC64/SHA-256).
//!
//! # Writer model
//!
//! `write_tar_stream` writes ustar headers for all fields that fit. It adds a
//! PAX `x` record only for a path that cannot be split into ustar name/prefix,
//! a size beyond octal ustar range, or a negative/out-of-range/sub-second
//! mtime. It never writes GNU long-name records, special entries or sparse entries.
//! Every entry is padded to 512 bytes and the archive ends with two zero
//! blocks. `tar.gz`, `tar.bz2` and `tar.xz` wrap the same stream in their
//! respective encoders (fixed-header gzip, bzip2 block encoder, XZ with LZMA2
//! presets and CRC64); output is always an uncommitted `PendingFile` owned by
//! the caller.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bzip2::Compression as Bzip2Compression;
use bzip2::read::MultiBzDecoder;
use bzip2::write::BzEncoder;
use flate2::bufread::GzDecoder;
use flate2::{Compression, GzBuilder};
use lzma_rust2::{XzOptions, XzReader, XzWriter};
use rnarchive_io::{PendingFile, SafePath, SymlinkKind, TargetDir};

use crate::archive::source::{TarSourceEntry, collect_tar_sources, validate_output_path};
use crate::operation::{CreateControl, ExtractOptions, TestOptions};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

/// Tar records and payload padding are defined in 512-byte blocks.
const BLOCK_SIZE: usize = 512;
/// Streaming copy/decode buffer size.
const COPY_BUFFER_SIZE: usize = 64 * 1024;
/// Largest value representable in an 11-octal-digit ustar numeric field
/// (8 GiB - 1); larger sizes need a PAX `size` record and a zero header field.
const USTAR_OCTAL_MAX: u64 = 0o77777777777;
/// Bound for one PAX/GNU metadata payload; protects memory against forged
/// extension headers and is also checked against `Limits::max_memory_bytes`.
const MAX_META_BYTES: u64 = 1 << 20;
/// Bound on zero blocks after the two-block end marker. POSIX allows padding
/// to a record size (commonly 10 KiB); this generous cap prevents a gzip bomb
/// from streaming unlimited zeros while accepting normal producer padding.
const MAX_TRAILING_PADDING_BYTES: u64 = 64 * 1024 * 1024;
/// Extra wrapper/buffer allowance added to lzma-rust2's encoder memory
/// estimate when checking `Limits::max_memory_bytes`.
const XZ_WRAPPER_OVERHEAD_BYTES: u64 = 1 << 20;
/// POSIX ustar magic (six bytes) followed by version `00`.
const TAR_MAGIC: &[u8] = b"ustar\0";
/// POSIX ustar version bytes.
const TAR_VERSION: &[u8] = b"00";
/// GNU tar header magic: `ustar  \0` (eight bytes, space-padded before NUL).
const GNU_MAGIC: &[u8] = b"ustar  \0";
/// Typeflag: regular file (`0`/NUL; NUL is handled as the same case below).
const TYPE_REGULAR: u8 = b'0';
/// Typeflag `7`: contiguous file, treated as a regular file.
const TYPE_CONTIGUOUS: u8 = b'7';
/// Typeflag: directory.
const TYPE_DIRECTORY: u8 = b'5';
/// Typeflag: hard link (`1`), whose linkname names another archive member.
const TYPE_HARD_LINK: u8 = b'1';
/// POSIX symbolic-link typeflag; its linkname is relative to the link parent.
const TYPE_SYMBOLIC_LINK: u8 = b'2';
/// Typeflag: per-file PAX extended header (`x`), applying to the next entry.
const TYPE_PAX_EXTENDED: u8 = b'x';
/// Typeflag: global PAX header (`g`), limited to ignored comment/charset keys.
const TYPE_PAX_GLOBAL: u8 = b'g';
/// GNU typeflag `L`: long name payload applying to the next entry.
const TYPE_GNU_LONGNAME: u8 = b'L';
/// GNU typeflag `K`: long link-name payload applying to the next hard link.
const TYPE_GNU_LONGLINK: u8 = b'K';
/// GNU typeflag `S`: old GNU sparse format; rejected explicitly.
const TYPE_GNU_SPARSE: u8 = b'S';
/// Maximum bytes retained in an escaped listing name before truncation; avoids
/// unbounded display allocations on crafted long names.
const MAX_DISPLAY_BYTES: usize = 4096;

/// UTC timestamp with nanosecond precision.
///
/// The representation is a signed Unix seconds value plus a normalized
/// nanosecond fraction (`0..1_000_000_000`). For negative values the normal
/// mathematical sum is used (for example `seconds = -1, nanos = 500_000_000`
/// is 1969-12-31T23:59:59.5Z); this matches `SystemTime` and makes decimal PAX
/// conversion unambiguous. It supports pre-1970 and far-future times as long
/// as they fit the `i64` seconds range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TarTime {
    /// Whole seconds relative to the Unix epoch (negative before 1970).
    seconds: i64,
    /// Nanoseconds within the second, always less than one billion.
    nanos: u32,
}

impl TarTime {
    /// Creates a timestamp when `nanos` is a valid nanosecond count.
    pub fn new(seconds: i64, nanos: u32) -> Option<Self> {
        (nanos < 1_000_000_000).then_some(Self { seconds, nanos })
    }

    /// Converts an optional `SystemTime` into this normalized representation.
    ///
    /// Missing values become `None`, which lets a writer choose its own fixed
    /// fallback. `SystemTime` before the epoch is normalized with a borrow:
    /// a fractional negative duration `-N.ns` becomes
    /// `seconds = -(N+1), nanos = 1e9 - ns`; exact negative seconds use
    /// `seconds = -N, nanos = 0`. Conversions that do not fit `i64` seconds or
    /// that overflow while normalizing fail closed.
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
    ///
    /// Positive values use `UNIX_EPOCH + seconds + nanos`. Negative values
    /// subtract the absolute whole seconds and then add the normalized nanos;
    /// checked operations return `None` on platform/representational overflow.
    pub fn to_system_time(self) -> Option<SystemTime> {
        if self.seconds >= 0 {
            UNIX_EPOCH.checked_add(Duration::new(self.seconds as u64, self.nanos))
        } else {
            UNIX_EPOCH
                .checked_sub(Duration::from_secs(self.seconds.unsigned_abs()))
                .and_then(|time| time.checked_add(Duration::from_nanos(u64::from(self.nanos))))
        }
    }

    /// Formats the canonical PAX `mtime` value (decimal seconds with an optional
    /// trimmed fractional part).
    ///
    /// Whole seconds are printed without a decimal point. Sub-second values use
    /// up to nine digits with trailing zeros removed. For negative values the
    /// fractional digits describe the forward fraction relative to the next
    /// whole second (`seconds = -1, nanos = 500_000_000` prints `-0.5`), so
    /// re-parsing the decimal yields the same normalized fields.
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

    /// Parses a PAX `mtime` value as decimal seconds with up to nine fraction digits.
    ///
    /// Accepted syntax is optional `+`/`-`, at least one whole digit, and an
    /// optional `.` followed by one to nine digits. More fractional precision
    /// is rejected rather than rounded (lossless profile). Negative fractional
    /// values are normalized with the same borrow rule as `SystemTime`. Invalid
    /// text/range is `corrupt-data` because the PAX record itself is malformed.
    fn from_pax_value(value: &[u8]) -> Result<Self, RnError> {
        let text =
            std::str::from_utf8(value).map_err(|_| corrupt("PAX mtime is not valid ASCII"))?;
        // Accept an explicit plus sign as GNU tar can emit it; a bare leading
        // digit is the common case.
        let (negative, body) = match text.as_bytes().first() {
            Some(b'-') => (true, &text[1..]),
            Some(b'+') => (false, &text[1..]),
            _ => (false, text),
        };
        // Only one decimal point is allowed: `split_once` leaves any second
        // point in `fraction_text`, where the all-digit check rejects it.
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
            // PAX may omit trailing zeros; right-pad to nanoseconds for arithmetic.
            let mut padded = fraction.to_owned();
            while padded.len() < 9 {
                padded.push('0');
            }
            nanos = padded
                .parse::<u32>()
                .map_err(|_| corrupt("PAX mtime fraction is out of range"))?;
        }
        // Normalize a negative fractional value so nanos is always non-negative:
        // -0.5 => seconds=-1, nanos=500_000_000. The integer is parsed as i128
        // first so `i64::MIN` values do not overflow during negation/adjustment.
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
    /// Formats a UTC date-time, appending nine fractional digits only when
    /// nanoseconds are non-zero. Years outside 0..=9999 fall back to the raw
    /// Unix-seconds representation instead of allocating arbitrary year text.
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

/// Compression wrapper selected for tar creation.
///
/// `None` writes raw tar. Levels follow the profile mapping: gzip 0..=9 (0 is
/// a legal uncompressed Deflate stream), bzip2 0..=9 (0 maps to block level 1),
/// XZ preset 0..=9 (CRC64 check). Values above 9 are usage errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TarCompression {
    /// No compression wrapper.
    #[default]
    None,
    /// Gzip wrapper with a Deflate level in 0..=9.
    Gzip(u8),
    /// Bzip2 wrapper with a block level in 0..=9.
    Bzip2(u8),
    /// XZ wrapper with an LZMA2 preset in 0..=9 (CRC64).
    Xz(u8),
}

impl TarCompression {
    /// Returns the matching read-side stream format.
    pub const fn stream_format(self) -> TarStreamFormat {
        match self {
            Self::None => TarStreamFormat::Tar,
            Self::Gzip(_) => TarStreamFormat::Gzip,
            Self::Bzip2(_) => TarStreamFormat::Bzip2,
            Self::Xz(_) => TarStreamFormat::Xz,
        }
    }
}

/// Stream wrapper used by the file-level tar/tar.* read helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TarStreamFormat {
    /// Raw tar stream.
    #[default]
    Tar,
    /// Tar inside gzip member(s).
    Gzip,
    /// Tar inside bzip2 stream(s).
    Bzip2,
    /// Tar inside XZ stream(s).
    Xz,
}

/// Options controlling tar/tar.gz/tar.bz2/tar.xz creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TarCreateOptions {
    /// Fixes timestamps and optional header fields for reproducible output.
    pub reproducible: bool,
    /// Compression wrapper and level; defaults to raw tar.
    pub compression: TarCompression,
}

/// Summary of completed tar-family creation (tar/tar.gz/tar.bz2/tar.xz).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarCreateSummary {
    /// Number of file and directory entries written.
    pub entries: u64,
    /// Total regular-file bytes written.
    pub file_bytes: u64,
}

/// Summary of completed tar-family extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarExtractSummary {
    /// Number of regular files committed.
    pub files: u64,
    /// Total uncompressed bytes committed.
    pub bytes: u64,
}

/// Summary of completed tar-family structural testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TarTestSummary {
    /// Number of regular files visited.
    pub files: u64,
    /// Total regular-file bytes visited.
    pub bytes: u64,
}

/// A parsed tar entry.
///
/// `name` is the raw resolved archive name (header/prefix, GNU long name, or
/// PAX path) retained for exact display; `path` is the normalized, host-safe
/// path used for extraction. Ownership fields are deliberately not represented:
/// the reader ignores uid/gid/user/group names, and only mode executable bits
/// plus mtime are actionable metadata.
#[derive(Debug, Clone)]
pub struct TarEntry {
    /// Raw archive name bytes, possibly non-UTF-8 on Unix, including trailing
    /// slash when the producer supplied one.
    name: Vec<u8>,
    /// Normalized destination path validated against the current host policy.
    path: SafePath,
    /// Regular file, directory or symbolic link. A hard link is represented
    /// as a file whose `link_target` is set; a symbolic link carries its
    /// relative target in `link_target` and has no payload.
    kind: EntryKind,
    /// Low permission bits from the header (setuid/setgid/sticky are never
    /// restored by extraction, which uses only execute bits).
    mode: u32,
    /// Declared payload size in bytes (already limited; rechecked while reading).
    size: u64,
    /// Modification time from PAX `mtime` or the header, if representable.
    modified: Option<TarTime>,
    /// Normalized safe link target. For hard links this is a root-relative
    /// archive path; for symbolic links it is relative to the link's parent.
    /// Kept alongside `link_name` so extraction never re-parses raw bytes.
    link_target: Option<SafePath>,
    /// Raw linkname bytes for display; `None` for regular files and directories.
    link_name: Option<Vec<u8>>,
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

    /// Returns permission bits stored by the tar header (reduced to 0o7777 on read).
    ///
    /// Extraction must treat this as untrusted metadata and apply only the safe
    /// executable mask, never restore special/group/world bits verbatim.
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    /// Returns the declared uncompressed size.
    ///
    /// Directories have size zero; table-stakes validation happened at header
    /// time, and streaming extraction rechecks actual payload length.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns the decoded modification time.
    pub const fn modified(&self) -> Option<TarTime> {
        self.modified
    }

    /// Returns whether this is a tar hard-link entry.
    pub const fn is_hard_link(&self) -> bool {
        matches!(self.kind, EntryKind::File) && self.link_target.is_some()
    }

    /// Returns whether this is a tar symbolic-link entry.
    pub const fn is_symlink(&self) -> bool {
        matches!(self.kind, EntryKind::Symlink)
    }

    /// Returns the normalized target path of a hard-link entry.
    pub fn hard_link_target(&self) -> Option<&SafePath> {
        self.is_hard_link()
            .then_some(self.link_target.as_ref())
            .flatten()
    }

    /// Returns the normalized relative target of a symbolic-link entry.
    pub fn symlink_target(&self) -> Option<&SafePath> {
        self.is_symlink()
            .then_some(self.link_target.as_ref())
            .flatten()
    }

    /// Returns the archive name with unsafe bytes escaped for display.
    ///
    /// ASCII controls and non-UTF-8 bytes become `\xNN`; Unicode control
    /// characters become `\u{XXXX}`. A directory that lacked a trailing slash
    /// in storage gets one for readability; the stored `name` is unchanged.
    /// Display output is capped/folded with `...` by `escape_display`.
    pub fn display_name(&self) -> String {
        let mut display = escape_display(&self.name);
        if self.kind == EntryKind::Directory && !display.ends_with('/') {
            display.push('/');
        }
        if let Some(link) = &self.link_name {
            display.push_str(" -> ");
            display.push_str(&escape_display(link));
        }
        display
    }
}

/// Raw-tar byte source: ordinary filesystem reader errors stay `io-error`.
struct PlainSource<R: Read> {
    /// Underlying raw reader (file, cursor, or test stream).
    inner: R,
}

impl<R: Read> PlainSource<R> {
    /// Wraps a plain reader; no buffering or format logic is added here.
    fn new(inner: R) -> Self {
        Self { inner }
    }
}

/// Byte-level input abstraction shared by tar and tar.gz parsers.
///
/// Unlike `std::io::Read`, this returns an `RnError` so the source can choose
/// the correct public error class: raw I/O failures are `io-error`, while
/// gzip decoding/CRC/header failures are archive `corrupt-data`. Returning `Ok(0)`
/// means clean end of stream; callers treat it as EOF at a block boundary.
trait ByteSource {
    /// Reads up to `buffer.len()` bytes; `Ok(0)` means end of input.
    ///
    /// Implementations must not return `Ok(0)` for an empty buffer as a
    /// meaningful EOF (callers avoid passing empty slices); a non-empty read
    /// returning zero is only allowed at clean end-of-stream.
    fn read_bytes(&mut self, buffer: &mut [u8]) -> Result<usize, RnError>;
}

impl<R: Read> ByteSource for PlainSource<R> {
    /// Maps underlying read errors to `io-error` with tar context.
    fn read_bytes(&mut self, buffer: &mut [u8]) -> Result<usize, RnError> {
        self.inner
            .read(buffer)
            .map_err(|error| io_failure("failed to read tar archive", error))
    }
}

/// Gzip member source that streams tar bytes while validating every member.
///
/// The decoder is single-member (`GzDecoder`) and owns a `BufReader`; at a
/// member boundary we extract the buffered reader, inspect any remaining bytes,
/// accept EOF or zero padding after the final member, and create a new decoder
/// for a concatenated member. This state is needed because flate2's
/// `MultiGzDecoder` treats trailing zero padding as an invalid next header,
/// while the profile accepts RFC-style concatenated members and trailing zero
/// padding but rejects non-zero trailing data. The decoder is stored in an
/// `Option` so it can be moved out at EOF and reconstructed with the retained
/// buffered reader; no self-referential borrow is required.
struct GzipSource<R: Read> {
    /// Active member decoder, or `None` only transiently / after finish.
    ///
    /// The `BufReader` inside preserves read-ahead bytes across member
    /// boundaries, so `into_inner` gives back the exact remaining stream.
    decoder: Option<GzDecoder<BufReader<R>>>,
    /// Set once all members and trailing zero padding reached EOF.
    finished: bool,
}

impl<R: Read> GzipSource<R> {
    /// Creates a streaming source with the first gzip member.
    fn new(inner: R) -> Self {
        Self {
            decoder: Some(GzDecoder::new(BufReader::new(inner))),
            finished: false,
        }
    }
}

impl<R: Read> ByteSource for GzipSource<R> {
    /// Returns decompressed bytes and transparently advances across members.
    ///
    /// Loop outline: read from the current member; on non-zero bytes return
    /// them; on decoder EOF extract the buffered reader. If buffered bytes are
    /// empty we are done. Runs of zero bytes after a member are consumed as
    /// padding only if they lead to EOF; any non-zero byte after padding is
    /// `corrupt-data`. A non-zero byte without intervening padding starts the
    /// next member (malformed header/CRC is reported by the new decoder).
    /// `GzDecoder` validates each member's header flags, CRC32 and ISIZE as
    /// part of reaching EOF; truncated input becomes an error rather than a
    /// silent short archive.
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
            // A single-member decoder stops exactly after the 8-byte trailer
            // and returns the BufReader with any following bytes still buffered.
            let mut reader = decoder.into_inner();
            let mut saw_padding = false;
            loop {
                // Peek instead of consuming arbitrary bytes: zeros may be
                // trailing padding, but a non-zero after padding is garbage.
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

/// Maps flate2 gzip errors to archive corruption or raw I/O failure.
///
/// flate2 reports malformed headers, CRC/ISIZE mismatches and truncation as
/// `InvalidInput`/`InvalidData`/`UnexpectedEof`; those are archive
/// `corrupt-data`. Other I/O kinds (for example disk failure) remain `io-error`.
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

/// Bzip2 stream source using the pure-Rust `libbz2-rs-sys` backend.
///
/// `MultiBzDecoder` accepts concatenated bzip2 streams (the format's
/// multistream extension) and validates each stream's block/combined CRCs.
/// Bzip2 has no timestamp or filename header fields to ignore, and no standard
/// trailing padding, so any trailing bytes are treated as invalid stream data.
struct Bzip2Source<R: Read> {
    /// Decoder spans all members until the underlying reader reports EOF.
    inner: MultiBzDecoder<R>,
}

impl<R: Read> Bzip2Source<R> {
    /// Creates a multistream bzip2 decoder over `inner`.
    fn new(inner: R) -> Self {
        Self {
            inner: MultiBzDecoder::new(inner),
        }
    }
}

impl<R: Read> ByteSource for Bzip2Source<R> {
    /// Reads decompressed bytes, mapping stream corruption separately from I/O.
    fn read_bytes(&mut self, buffer: &mut [u8]) -> Result<usize, RnError> {
        self.inner.read(buffer).map_err(map_bzip2_error)
    }
}

/// Maps bzip2 decoder errors to archive corruption or a memory limit failure.
fn map_bzip2_error(error: io::Error) -> RnError {
    match error.kind() {
        io::ErrorKind::Unsupported => {
            unsupported_feature(format!("bzip2 feature is not supported: {error}"))
        }
        io::ErrorKind::OutOfMemory => limit_error("bzip2 memory limit exceeded"),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            RnError::new(
                ErrorCode::CorruptData,
                format!("bzip2 stream is invalid: {error}"),
            )
        }
        _ => io_failure("failed to read bzip2 stream", error),
    }
}

/// XZ stream source backed by `lzma-rust2` (pure Rust; per ADR-0006 the
/// `optimization` feature is enabled by the sevenz-rust2 dependency's unified
/// Cargo features, so this is no longer an unsafe-optimization-free build).
///
/// The reader allows concatenated XZ streams and XZ stream padding (zero bytes
/// in multiples of four) while rejecting non-zero trailing data or invalid
/// padding. Its per-block LZMA2 dictionary memory check is set from the shared
/// [`Limits::max_memory_bytes`] budget rather than the library's unlimited
/// default, so an oversized dictionary fails before allocation with
/// `limit-exceeded`.
struct XzSource<R: Read> {
    /// Decoder owns a buffered reader and the configured per-block memory cap.
    inner: XzReader<BufReader<R>>,
}

impl<R: Read> XzSource<R> {
    /// Creates an XZ multistream decoder with a memory cap derived from limits.
    fn new(inner: R, limits: &Limits) -> Self {
        // XzReader uses KiB; its u32::MAX sentinel disables limiting. Do not
        // accidentally disable the cap when the configured budget is huge.
        let mem_limit_kib = u32::try_from(limits.max_memory_bytes / 1024)
            .unwrap_or(u32::MAX - 1)
            .min(u32::MAX - 1);
        Self {
            inner: XzReader::new_mem_limit(BufReader::new(inner), true, mem_limit_kib),
        }
    }
}

impl<R: Read> ByteSource for XzSource<R> {
    /// Reads decompressed bytes and classifies XZ errors by stable public code.
    fn read_bytes(&mut self, buffer: &mut [u8]) -> Result<usize, RnError> {
        self.inner.read(buffer).map_err(map_xz_error)
    }
}

/// Maps XZ decoder errors to unsupported-feature, limit-exceeded, corruption
/// or I/O error as appropriate.
///
/// lzma-rust2 reports unsupported check/filter IDs as `ErrorKind::Unsupported`
/// and its current stream API limitation ("multiple non-LZMA2 filters not
/// supported yet") as `InvalidData`; both are feature/profile rejections.
/// Exceeding the configured per-block memory cap is `ErrorKind::OutOfMemory`
/// and maps to `limit-exceeded`. Other malformed header/footer/CRC/truncation
/// errors are `corrupt-data`; ordinary reader failures stay `io-error`.
fn map_xz_error(error: io::Error) -> RnError {
    let message = error.to_string();
    let lower = message.to_ascii_lowercase();
    match error.kind() {
        // lzma-rust2 currently labels reserved/invalid XZ stream flags as
        // `Unsupported` even though they are malformed stream structure; keep
        // the public classification as corruption.
        io::ErrorKind::Unsupported if message.contains("invalid XZ stream flags") => RnError::new(
            ErrorCode::CorruptData,
            format!("xz stream is invalid: {error}"),
        ),
        io::ErrorKind::Unsupported => {
            unsupported_feature(format!("xz feature is not supported: {error}"))
        }
        io::ErrorKind::OutOfMemory => limit_error(&format!("xz memory limit exceeded: {error}")),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            if lower.contains("not supported") || lower.contains("unsupported") {
                unsupported_feature(format!("xz feature is not supported: {error}"))
            } else {
                RnError::new(
                    ErrorCode::CorruptData,
                    format!("xz stream is invalid: {error}"),
                )
            }
        }
        _ => io_failure("failed to read xz stream", error),
    }
}

/// Result of trying to fill one complete 512-byte tar block.
///
/// `Partial` distinguishes a mid-block stream end from a clean block-boundary
/// `Eof`; that distinction drives `invalid-format` vs `corrupt-data`/truncation
/// errors.
enum ReadBlock {
    /// A complete block (`Box` keeps the enum small so reads do not copy 512
    /// bytes through the return slot).
    Full(Box<[u8; BLOCK_SIZE]>),
    /// Some bytes arrived, then end-of-stream before a full block.
    Partial,
    /// Clean end-of-stream at a block boundary.
    Eof,
}

/// Header dialect identified by the magic/version bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderMagic {
    /// POSIX ustar (`ustar\0` + `00`), with a real `prefix` field at offset 345.
    Ustar,
    /// GNU tar (`ustar  \0`); the old GNU prefix area is not a path prefix.
    Gnu,
}

/// Numeric/name fields decoded from one non-extension 512-byte header.
struct HeaderFields {
    name: Vec<u8>,
    prefix: Vec<u8>,
    linkname: Vec<u8>,
    mode: u32,
    size: u64,
    mtime: i64,
    typeflag: u8,
    magic: HeaderMagic,
}

/// Per-entry overrides accumulated from PAX `x` records (and GNU long name).
///
/// Only the fields implemented by the profile are stored. `None` means the
/// ustar header value remains authoritative. Duplicate keys across multiple
/// extension headers are rejected by `apply_overrides` rather than silently
/// picking a last value.
#[derive(Debug, Default)]
struct PaxOverrides {
    path: Option<Vec<u8>>,
    size: Option<u64>,
    mtime: Option<TarTime>,
    linkpath: Option<Vec<u8>>,
}

/// Streaming tar parser state for one archive/tar.gz stream.
///
/// The reader enforces that the previous entry's payload and padding are fully
/// consumed before reading another header. `remaining`/`padding_remaining`
/// describe the current payload; `blocks_read` tracks whether a failure is at
/// the very first block (used for `invalid-format`); entry/extension counts and
/// total size feed `Limits`; `seen` detects duplicate normalized paths;
/// `ended` makes subsequent `next_entry` calls return `None`.
struct TarReader<S: ByteSource> {
    /// Byte stream (plain or gzip-decoded) supplying the tar bytes.
    source: S,
    /// Snapshot of limits applied to every entry and metadata payload.
    limits: Limits,
    /// Declared bytes left in the current entry's payload.
    remaining: u64,
    /// Zero padding bytes left after the current payload (0..511).
    padding_remaining: u64,
    /// Number of complete 512-byte blocks consumed so far.
    blocks_read: u64,
    /// Number of real file/directory entries emitted (extension headers excluded).
    entry_count: u64,
    /// Number of PAX/GNU extension headers consumed, separately bounded.
    extension_count: u64,
    /// Cumulative declared bytes of regular files, checked against total limit.
    total_size: u64,
    /// Normalized paths already emitted, for duplicate rejection.
    seen: HashSet<PathBuf>,
    /// Whether the end-of-archive marker and trailing padding were consumed.
    ended: bool,
}

impl<S: ByteSource> TarReader<S> {
    /// Creates a reader at the first block with zeroed counters and consumed
    /// data state; `limits` is snapshotted for the whole parse.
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

    /// Reads until a complete 512-byte block is assembled or EOF is reached.
    ///
    /// Collects short reads from the byte source. End-of-stream with zero
    /// buffered bytes is `Eof`; with a partial block it is `Partial`. A full
    /// block is boxed to avoid copying 512 bytes through the enum return value.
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

    /// Fills `buffer` completely from the byte source or reports truncation.
    ///
    /// Used for metadata payloads and block padding; short reads are legal as
    /// long as more bytes eventually arrive, while a zero-length read before
    /// completion is `corrupt-data`.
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

    /// Consumes the `padding_for(size)` alignment bytes after a metadata payload.
    ///
    /// The exact length is enforced so the next header starts on a 512-byte
    /// boundary; a short padding read is truncation. This initial parser
    /// consumes padding as opaque structure and does not yet verify that every
    /// pad byte is NUL (entry-data padding follows the same policy in
    /// `skip_data`). Non-zero bytes beyond the declared padding are still
    /// rejected by the next-header/end-marker logic.
    fn consume_zero_padding(&mut self, size: u64) -> Result<(), RnError> {
        let padding = padding_for(size);
        if padding == 0 {
            return Ok(());
        }
        let mut buffer = [0_u8; BLOCK_SIZE];
        self.read_exact_source(&mut buffer[..padding as usize])?;
        Ok(())
    }

    /// Reads the complete payload of a PAX/GNU metadata header into memory.
    ///
    /// Size is untrusted but bounded by [`MAX_META_BYTES`] and the configured
    /// memory budget before allocation. The payload's block padding is
    /// consumed immediately so the next header starts on a block boundary. A
    /// short payload/padding is truncation.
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

    /// Charges one PAX/GNU extension header against the entry-count limit.
    ///
    /// Extension headers are counted separately from real entries so a file
    /// with one/few metadata headers still has room in `max_entries`, while a
    /// stream of extension headers cannot bypass resource accounting.
    fn count_extension_header(&mut self) -> Result<(), RnError> {
        self.extension_count = self
            .extension_count
            .checked_add(1)
            .ok_or_else(|| limit_error("tar extension header count overflows"))?;
        self.limits.check_entries(self.extension_count)
    }

    /// Advances to the next real file/directory entry, consuming metadata headers.
    ///
    /// Returns `Ok(None)` only after the two-block end marker and all allowed
    /// trailing zero padding have been consumed to EOF (important for gzip
    /// trailer/member validation). Conversely, it refuses to start a new
    /// header until the previous entry's payload and padding were fully read.
    ///
    /// The loop applies pending `x`/GNU `L` metadata to the next real header:
    /// PAX path/size/mtime override ustar fields, GNU long name overrides the
    /// name field, and conflicting PAX/GNU names are rejected. Typeflags are
    /// whitelisted into regular/directory; links, devices, sparse and unknown
    /// types fail before data is exposed. Names are normalized through
    /// `SafePath`; `.`-only root directory markers are skipped. Limits are
    /// charged for real entries, names/paths, sizes and cumulative regular-file
    /// bytes, duplicates are rejected, and payload state is then recorded for
    /// `read_data`/`skip_data`.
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
        // Metadata headers apply only to the immediately following real entry;
        // reset local state for each call (a skipped root marker also resets).
        let mut pending = PaxOverrides::default();
        let mut gnu_longname: Option<Vec<u8>> = None;
        let mut gnu_longlink: Option<Vec<u8>> = None;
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
            // A zero block is the end marker only when no extension header is
            // still waiting for its target. Two zero blocks are required before
            // optional trailing zero padding; non-zero bytes after padding or
            // a partial block are corruption, not silently ignored data.
            if block.iter().all(|&byte| byte == 0) {
                if pending.path.is_some()
                    || pending.size.is_some()
                    || pending.mtime.is_some()
                    || pending.linkpath.is_some()
                    || gnu_longname.is_some()
                    || gnu_longlink.is_some()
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

            // Parse/validate the fixed header before applying any extension
            // state. Extension headers are not real entries and do not touch
            // the duplicate set or size totals.
            let header = parse_header(block.as_ref(), first_block)?;
            match header.typeflag {
                TYPE_PAX_EXTENDED => {
                    // Per-file PAX: payload size is bounded metadata, and its
                    // path/size/mtime keys are merged into pending overrides.
                    self.count_extension_header()?;
                    let data = self.read_meta_payload(header.size)?;
                    let overrides = parse_pax_records(&data, false)?;
                    apply_overrides(&mut pending, overrides)?;
                    continue;
                }
                TYPE_PAX_GLOBAL => {
                    // Global PAX is accepted only for ignored comment/charset;
                    // parse_pax_records rejects anything that could affect layout.
                    self.count_extension_header()?;
                    let data = self.read_meta_payload(header.size)?;
                    let _ = parse_pax_records(&data, true)?;
                    continue;
                }
                TYPE_GNU_LONGNAME => {
                    // GNU L carries a NUL-terminated raw name for the next entry.
                    self.count_extension_header()?;
                    let data = self.read_meta_payload(header.size)?;
                    if gnu_longname.is_some() {
                        return Err(corrupt("multiple GNU long names for one entry"));
                    }
                    gnu_longname = Some(parse_gnu_longname(&data, &self.limits)?);
                    continue;
                }
                TYPE_GNU_LONGLINK => {
                    // K carries a NUL-terminated raw linkname for the next hard
                    // link entry, analogous to GNU L for names.
                    self.count_extension_header()?;
                    let data = self.read_meta_payload(header.size)?;
                    if gnu_longlink.is_some() {
                        return Err(corrupt("multiple GNU long link names for one entry"));
                    }
                    gnu_longlink = Some(parse_gnu_longname(&data, &self.limits)?);
                    continue;
                }
                TYPE_GNU_SPARSE => {
                    // Old GNU sparse encodes data fragments outside the normal
                    // payload model; reject instead of treating it as plain data.
                    return Err(unsupported_feature(
                        "GNU sparse tar entries are not supported",
                    ));
                }
                _ => {}
            }

            // Map typeflags to the profile's two entry kinds. Contiguous `7`
            // is equivalent to a regular file; old GNU `N`/volume records and
            // other unknown types are rejected as unsupported features.
            let hard_link = header.typeflag == TYPE_HARD_LINK;
            let symbolic_link = header.typeflag == TYPE_SYMBOLIC_LINK;
            let mut kind = match header.typeflag {
                TYPE_REGULAR | 0 | TYPE_CONTIGUOUS => EntryKind::File,
                TYPE_DIRECTORY => EntryKind::Directory,
                TYPE_HARD_LINK => EntryKind::File,
                TYPE_SYMBOLIC_LINK => EntryKind::Symlink,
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

            // GNU L and PAX path would be two competing names; refuse the
            // ambiguity rather than choosing one silently.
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
            // A hard link carries no payload; its link name comes from PAX
            // `linkpath`, GNU `K`, or the ustar linkname field in that order.
            // Link metadata on a non-link entry is contradictory and rejected.
            let link_name = if hard_link || symbolic_link {
                if pending.linkpath.is_some() && gnu_longlink.is_some() {
                    return Err(corrupt(
                        "conflicting PAX linkpath and GNU long-link metadata",
                    ));
                }
                if size != 0 {
                    return Err(corrupt("tar link entry has non-zero data size"));
                }
                let link = pending
                    .linkpath
                    .take()
                    .or_else(|| gnu_longlink.take())
                    .unwrap_or_else(|| header.linkname.clone());
                if link.is_empty() {
                    return Err(corrupt("tar link entry has an empty link name"));
                }
                Some(link)
            } else {
                if pending.linkpath.is_some() || gnu_longlink.is_some() {
                    return Err(corrupt("link metadata appears before a non-link tar entry"));
                }
                None
            };
            // Some producers encode directories as type 0 with a trailing `/`.
            // Accept that only with zero size; a non-zero "directory" payload
            // would make layout semantics ambiguous and is rejected.
            if !hard_link && kind == EntryKind::File && name.ends_with(b"/") {
                if size != 0 {
                    return Err(corrupt("tar directory-like entry has non-zero data size"));
                }
                kind = EntryKind::Directory;
            }
            if (hard_link || symbolic_link) && name.ends_with(b"/") {
                return Err(corrupt("tar link entry name ends with a slash"));
            }
            if kind == EntryKind::Directory && size != 0 {
                return Err(corrupt("tar directory entry has non-zero data size"));
            }
            // PAX mtime overrides the header; otherwise the ustar seconds value
            // becomes a whole-second TarTime. A malformed header mtime already
            // failed in parse_header.
            let modified = pending
                .mtime
                .take()
                .or_else(|| TarTime::new(header.mtime, 0));
            // `None` means a harmless `./`-style root directory marker: skip it
            // and reset all pending extension state for the next real header.
            let Some(path) = normalize_entry_name(&name, kind, &self.limits)? else {
                pending = PaxOverrides::default();
                continue;
            };
            let link_target = match link_name.as_deref() {
                Some(link) => {
                    let target = normalize_entry_name(link, EntryKind::File, &self.limits)?
                        .ok_or_else(|| corrupt("tar link entry has an empty target"))?;
                    self.limits.check_path(
                        target.as_path().to_string_lossy().len() as u64,
                        target.component_count(),
                    )?;
                    if hard_link && target == path {
                        return Err(corrupt("hard-link tar entry points to itself"));
                    }
                    Some(target)
                }
                None => None,
            };
            // Charge name/path limits before adding the entry to the duplicate
            // set. Directory payload bytes are not charged to total-size; only
            // regular files contribute to the cumulative archive byte budget.
            let name_len = name.len() as u64;
            self.limits.check_name_bytes(name_len)?;
            self.limits.check_path(name_len, path.component_count())?;
            if kind == EntryKind::File && link_target.is_none() {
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
            // Payload state for `read_data`/`skip_data`: caller must consume the
            // declared bytes and then the alignment padding before next_entry.
            self.remaining = size;
            self.padding_remaining = padding_for(size);
            return Ok(Some(TarEntry {
                name,
                path,
                kind,
                mode: header.mode,
                size,
                modified,
                link_target,
                link_name,
            }));
        }
    }

    /// Reads up to `buffer.len()` bytes from the current entry payload.
    ///
    /// Returns `Ok(0)` once the declared payload has been fully consumed (the
    /// caller must still call `skip_data` to consume padding). A zero-length
    /// source read before `remaining` reaches zero means truncation and is
    /// `corrupt-data`. The read is capped by `remaining`, so callers cannot
    /// consume bytes beyond the declared size through this method.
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

    /// Consumes any unread payload bytes and then the entry's alignment padding.
    ///
    /// Used by `list`/`info`/`test` and for directory entries. Reading (rather
    /// than seeking) keeps this compatible with gzip streams, validates actual
    /// stream length, and drives gzip CRC/member coverage to EOF by the time
    /// the end marker is reached.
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

/// Merges PAX overrides into the pending state, rejecting duplicate fields.
///
/// A second `x` header for the same entry may supply previously absent fields
/// but may not redefine a field already set (path/size/mtime); that would make
/// the effective value order-dependent beyond the simple "later x applies"
/// case this profile is prepared to support.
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
    if let Some(linkpath) = overrides.linkpath
        && pending.linkpath.replace(linkpath).is_some()
    {
        return Err(corrupt("duplicate PAX linkpath metadata"));
    }
    Ok(())
}

/// Parses and validates one non-extension tar header block.
///
/// Magic/version bytes select ustar or GNU dialect. A non-tar first block is
/// `invalid-format` (the caller had no evidence this was a tar archive); an
/// unrecognized magic in a later block is `unsupported-feature`. Checksum is
/// verified before any field is trusted. Name/prefix are trimmed at the first
/// NUL (raw bytes, not UTF-8); mode/size/mtime use the octal-or-base-256 parser
/// with signedness matching each field. Mode is reduced to low permission bits
/// (type comes from typeflag; setuid/etc are never restored). The GNU prefix
/// area is intentionally ignored because old GNU headers reuse it.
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
    // Checksum covers the whole block with its own eight-byte field read as
    // spaces; a mismatch means the header cannot be trusted at all.
    if !checksum_matches(block) {
        return Err(corrupt("tar header checksum mismatch"));
    }
    let name = trimmed_c_string(&block[0..100]);
    let linkname = trimmed_c_string(&block[157..257]);
    // Only POSIX ustar has a path prefix at offset 345. GNU's old header area
    // contains unrelated fields there, so treating it as a prefix corrupts names.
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
        linkname,
        mode: mode & 0o7777,
        size,
        mtime,
        typeflag: block[156],
        magic,
    })
}

/// Verifies the tar header checksum against both common interpretations.
///
/// Standard ustar sums unsigned bytes with the checksum field treated as eight
/// spaces. Old tar implementations/negative-byte hosts also wrote signed-byte
/// sums; if that signed sum is negative its two's-complement value may appear
/// in the checksum field as a base-256 value, so the parser compares the signed
/// sum only for a negative stored integer. A positive stored value must equal
/// the unsigned sum.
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

/// Parses a tar numeric field as octal ASCII or GNU base-256 binary.
///
/// Octal fields accept leading spaces/NULs, a single optional sign (minus only
/// when `allow_negative` is true), then octal digits ending at the first
/// NUL/space; every remaining byte must be NUL/space. An empty/blank numeric
/// field is zero. GNU base-256 has the high bit set on the first byte; the next
/// bit is the sign, the remaining 6 bits plus following bytes form a two's
/// complement big-endian integer. `i128` accumulation uses checked arithmetic
/// so oversized base-256 fields cannot wrap; callers then narrow to the target
/// field width. `None` means the field was malformed/overflowed.
fn parse_number(field: &[u8], allow_negative: bool) -> Option<i128> {
    if field.is_empty() {
        return None;
    }
    // GNU base-256 extension: 0x80 marks binary representation.
    if field[0] & 0x80 != 0 {
        let negative = field[0] & 0x40 != 0;
        if negative && !allow_negative {
            return None;
        }
        // Start with a sign-extended first data chunk: negative values start at
        // -64 + low six bits (so all-ones becomes -1 after shifting).
        let mut value = i128::from(field[0] & 0x3f);
        if negative {
            value -= 64;
        }
        for &byte in &field[1..] {
            value = value.checked_mul(256)?.checked_add(i128::from(byte))?;
        }
        return Some(value);
    }
    // Octal ASCII: skip leading padding, find the terminator, then require the
    // rest of the field to be padding as well (reject embedded junk like "12 34").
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

/// Returns the raw bytes before the first NUL in a fixed-width name field.
///
/// Tar name/prefix fields are NUL-terminated/padded, not Rust strings; preserving
/// raw bytes is what allows Unix non-UTF-8 names to survive.
fn trimmed_c_string(field: &[u8]) -> Vec<u8> {
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(field.len());
    field[..end].to_vec()
}

/// Parses PAX extended-header records and applies the profile's keyword whitelist.
///
/// A record is `<decimal length> <keyword>=<value>\n`, where `length` includes
/// its own digits, space and newline. Lengths are checked against the bounded
/// metadata buffer; keywords are printable ASCII without `=`/space; a record
/// must end in `\n`. Duplicate per-file `path`/`size`/`mtime` are rejected.
///
/// Per-file (`x`): `path`, `size`, `mtime` produce overrides; `uid`, `gid`,
/// `uname`, `gname`, `atime`, `ctime`, `comment`, `hdrcharset` are accepted and
/// ignored because ownership and those timestamps are intentionally not
/// restored. `linkpath` is retained for hard-link entries, `GNU.sparse.*` is
/// rejected explicitly, and every other keyword — including vendor/xattr and
/// unknown layout-affecting extensions — is `unsupported-feature`.
///
/// Global (`g`): only ignored `comment`, `charset`, and `hdrcharset` are allowed;
/// any other global keyword would affect semantics we do not implement and is
/// rejected. The returned overrides are empty for global headers.
fn parse_pax_records(data: &[u8], global: bool) -> Result<PaxOverrides, RnError> {
    let mut result = PaxOverrides::default();
    let mut position = 0_usize;
    while position < data.len() {
        // Locate the space between length and keyword within this record only;
        // reject non-decimal or oversized lengths before indexing.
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
        // A record must fit entirely in the bounded metadata buffer, end in a
        // newline, and contain an '=' separating a non-empty ASCII keyword.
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
            // Global state is deliberately limited to harmless display/encoding
            // annotations; even path/mtime-style keys are rejected here.
            match key {
                "comment" | "charset" | "hdrcharset" => {}
                _ => {
                    return Err(unsupported_feature(format!(
                        "PAX global keyword '{key}' is not supported"
                    )));
                }
            }
        } else {
            // Per-file known keys: take only the fields the writer/extractor
            // can represent; silently ignore metadata that the profile drops.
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
                    if value.is_empty() {
                        return Err(corrupt("PAX linkpath is empty"));
                    }
                    if result.linkpath.replace(value.to_vec()).is_some() {
                        return Err(corrupt("duplicate PAX linkpath keyword"));
                    }
                }
                "uid" | "gid" | "uname" | "gname" | "atime" | "ctime" | "comment"
                | "hdrcharset" => {}
                // Sparse maps are a layout-changing extension; never treat the
                // file as dense based only on the header size.
                key if key.starts_with("GNU.sparse.") => {
                    return Err(unsupported_feature(format!(
                        "PAX sparse keyword '{key}' is not supported"
                    )));
                }
                // Unknown keywords are rejected rather than guessed: they could
                // change names, data layout or integrity semantics.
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

/// Extracts the NUL-terminated raw name from a GNU `L` long-name payload.
///
/// GNU stores the long name followed by a NUL and (in the payload range) only
/// zero bytes; anything non-zero after the terminator is rejected as corrupt.
/// Empty names are invalid; the name-byte limit is charged before returning.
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

/// Validates a raw tar entry name and converts it into a host-safe path.
///
/// Returns `Ok(None)` only for a directory whose components are all empty or
/// `.` (the common `./` root marker); callers skip that marker. Rejections
/// before host conversion: empty/NUL, leading `/` (absolute), or any `..`
/// component. The raw name-byte limit is charged here; `next_entry` charges
/// path bytes/components too. On Unix raw bytes are passed directly to
/// `SafePath` (non-UTF-8 names preserved); on non-Unix valid UTF-8 is required
/// and backslashes are rejected to prevent Windows separator reinterpretation.
/// `SafePath` then applies the host's component rules and normalization.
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

/// Produces a bounded, terminal-safe display string for raw tar name bytes.
///
/// ASCII printable bytes (except DEL) pass through; ASCII controls become
/// `\xNN`. Valid UTF-8 runs keep printable Unicode and turn control scalars into
/// `\u{XXXX}`. Invalid UTF-8 bytes become `\xNN` one at a time; a final
/// incomplete sequence is escaped by the error-length fallback. Output stops
/// once `MAX_DISPLAY_BYTES` is exceeded and appends `...`, preventing crafted
/// long names from flooding listings. This function is display-only.
fn escape_display(bytes: &[u8]) -> String {
    let mut result = String::new();
    let mut position = 0_usize;
    while position < bytes.len() && result.len() < MAX_DISPLAY_BYTES {
        let byte = bytes[position];
        // Fast path for ASCII (including control escapes).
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
        // For high bytes, decode the longest valid prefix; only genuine valid
        // UTF-8 is rendered as characters, invalid bytes are visible hex.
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

/// Returns the number of NUL bytes needed to round a tar payload up to 512.
fn padding_for(size: u64) -> u64 {
    (BLOCK_SIZE as u64 - size % BLOCK_SIZE as u64) % BLOCK_SIZE as u64
}

/// Split result for ustar's 100-byte name plus 155-byte prefix fields.
struct UstarName {
    /// Final path component field (at most 100 bytes).
    name: Vec<u8>,
    /// Directory prefix field (empty or at most 155 bytes, no trailing slash).
    prefix: Vec<u8>,
}

/// Tries to fit a raw tar path into the ustar name/prefix fields.
///
/// Names up to 100 bytes go directly into the name field. Longer names are
/// split at a `/` with suffix ≤100 and prefix ≤155; the search prefers the
/// longest possible prefix (scanning downward), which leaves the shortest
/// suffix and is closest to standard tools' split. Returns `None` when no split
/// exists, in which case the writer must use PAX `path` (which requires UTF-8).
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
    // A valid split has at least one byte of suffix and prefix; the loop checks
    // suffix/prefix lengths explicitly, so this is just a safe upper bound.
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

/// Writes an octal numeric field with leading zeros and a terminating NUL.
///
/// The last byte of the fixed field is reserved for NUL; `width` is calculated
/// from the caller's 8-byte (7 digits) or 12-byte (11 digits) field. Values
/// beyond the field's capacity return `limit-exceeded`; callers select a PAX
/// override before calling when a value is too large.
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

/// Builds one 512-byte ustar header block for a file, directory or PAX record.
///
/// Layout follows POSIX ustar: name[100], mode/uid/gid/size/mtime octal fields,
/// checksum placeholder spaces, typeflag, magic `ustar\0` + version `00`,
/// devmajor/devminor zeros, prefix[155], and linkname[100] for hard links.
/// Ownership is erased (uid/gid 0, uname/gname left NUL); ordinary files and
/// directories pass an empty linkname.
/// The checksum is the unsigned byte sum with the checksum field as spaces and
/// is stored as six octal digits, NUL, and a space.
fn build_header(
    name_field: &[u8],
    prefix: &[u8],
    mode: u32,
    size: u64,
    mtime: u64,
    typeflag: u8,
    linkname: &[u8],
) -> Result<[u8; BLOCK_SIZE], RnError> {
    if name_field.len() > 100 || prefix.len() > 155 || linkname.len() > 100 {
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
    block[157..157 + linkname.len()].copy_from_slice(linkname);
    block[257..263].copy_from_slice(TAR_MAGIC);
    block[263..265].copy_from_slice(TAR_VERSION);
    write_octal(&mut block[329..337], 0, "devmajor")?;
    write_octal(&mut block[337..345], 0, "devminor")?;
    block[345..345 + prefix.len()].copy_from_slice(prefix);
    // Checksum field is currently eight spaces; sum every byte, then replace
    // those spaces with the standard "000000\0 " textual representation.
    let checksum: u64 = block.iter().map(|&byte| u64::from(byte)).sum();
    let checksum_text = format!("{checksum:06o}\0 ");
    block[148..156].copy_from_slice(checksum_text.as_bytes());
    Ok(block)
}

/// Encodes one PAX `key=value` record with its self-inclusive decimal length.
///
/// The length prefix includes the digits, the space, keyword, `=`, value, and
/// final newline; the loop iterates until the digit count is self-consistent
/// (for example crossing 9→10 or 99→100). The returned vector ends with `\n`.
/// Keys/values are not validated here; callers only pass fixed ASCII keys and
/// already-validated UTF-8/text values.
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

/// Builds the sorted PAX record payload for one entry, or `None` if no fields
/// need overriding.
///
/// Records are emitted in deterministic key order (`linkpath`, `mtime`, `path`,
/// `size`) so reproducible archives have identical metadata bytes. A long PAX
/// `path` or `linkpath` must be valid UTF-8; a raw non-UTF-8 value that did not
/// fit the corresponding ustar field returns a policy error. The resulting
/// payload is capped at `MAX_META_BYTES`, matching the reader's bound. This
/// function does not write the PAX header itself.
#[allow(clippy::too_many_arguments)]
fn make_pax_payload(
    name: &[u8],
    size: u64,
    time: TarTime,
    needs_path: bool,
    needs_size: bool,
    needs_mtime: bool,
    linkname: &[u8],
    needs_linkpath: bool,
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
    if needs_linkpath {
        let link_text = std::str::from_utf8(linkname)
            .map_err(|_| policy_error("long tar link targets must be valid UTF-8 for PAX"))?;
        records.push(("linkpath", link_text.as_bytes().to_vec()));
    }
    if records.is_empty() {
        return Ok(None);
    }
    // Sort by key for deterministic bytes; values for these keys have only one
    // record each, so the sort is stable enough for reproducibility.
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

/// Writes a complete tar stream for validated sources and returns entry totals.
///
/// For each source:
/// - its archive name gets `/` appended for directories;
/// - mtime is fixed to 1980-01-01 UTC in reproducible mode, otherwise the
///   source's mtime with nanoseconds (missing values use the Unix epoch);
/// - mode is 0755 for directories/executable files and 0644 otherwise (owner is
///   always 0 with empty names);
/// - ustar is attempted first. PAX records are built only for a path that does
///   not split into name/prefix, size beyond 11 octal digits, or negative/
///   out-of-range/sub-second mtime;
/// - a PAX `x` header is written before the real header; the real header then
///   uses a deterministic short placeholder name and zeroes the fields that PAX
///   overrides (the actual data is still written under that header);
/// - file data is streamed by `write_source_entry` and followed by NUL padding.
///
/// The stream ends with exactly two zero blocks and is flushed. `tar.gz`
/// wrapping happens in the caller, so this function is compressor-agnostic.
fn write_tar_stream<W: Write>(
    writer: &mut W,
    sources: &[TarSourceEntry],
    options: &TarCreateOptions,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
) -> Result<TarCreateSummary, RnError> {
    let mut entries = 0_u64;
    let mut file_bytes = 0_u64;
    let total_entries = u64::try_from(sources.len()).ok();
    let total_bytes = sources
        .iter()
        .filter(|source| source.kind == EntryKind::File && source.hard_link_target.is_none())
        .try_fold(0_u64, |total, source| total.checked_add(source.size));
    control.emit_started(total_entries, total_bytes);
    for source in sources {
        cancel.check()?;
        let index = entries;
        let progress_path =
            std::path::PathBuf::from(String::from_utf8_lossy(&source.stored_path).into_owned());
        control.emit_entry_started(index, &progress_path, source.kind);
        // Archive names use `/` separators; directories get the conventional
        // trailing slash in the header (the collector stores no trailing slash).
        let mut name = source.stored_path.clone();
        if source.kind == EntryKind::Directory {
            name.push(b'/');
        }
        let hard_link_target = source.hard_link_target.as_deref();
        let symbolic_link_target = source.symlink_target.as_deref();
        let hard_link = hard_link_target.is_some();
        let symbolic_link = symbolic_link_target.is_some();
        if hard_link && symbolic_link {
            return Err(policy_error(
                "tar source cannot be both a hard link and a symbolic link",
            ));
        }
        let link_target = hard_link_target.or(symbolic_link_target);
        // A hard-link entry carries only metadata; the primary entry already
        // contributes the payload bytes. Tar requires size zero for type `1`.
        let payload_size = if hard_link || symbolic_link {
            0
        } else {
            source.size
        };
        // Reproducible mode uses the fixed profile timestamp. Default mode keeps
        // the source time to nanoseconds; a missing/invalid SystemTime falls
        // back to the Unix epoch rather than failing an otherwise valid file.
        let time = if options.reproducible {
            TarTime::new(315_532_800, 0)
                .ok_or_else(|| internal_error("fixed tar time is invalid"))?
        } else {
            TarTime::from_system_time(source.modified)
                .or_else(|| TarTime::new(0, 0))
                .ok_or_else(|| internal_error("source modification time cannot be represented"))?
        };
        // Only the type/executable bit are retained; no original group/world
        // bits or special bits are copied into the archive.
        let mode = match source.kind {
            EntryKind::Directory => 0o755,
            EntryKind::File if source.executable => 0o755,
            EntryKind::File => 0o644,
            EntryKind::Symlink => 0o755,
        };
        // Decide which fields need PAX. Path PAX is the only option when the
        // raw name cannot fit ustar; make_pax_payload enforces UTF-8 for it.
        let ustar_name = split_ustar_name(&name);
        let needs_path = ustar_name.is_none();
        let needs_size = payload_size > USTAR_OCTAL_MAX;
        // ustar has no prefix field for linkname; only a <=100-byte raw target
        // fits the header. Longer targets use PAX `linkpath`.
        let ustar_link = link_target.filter(|link| link.len() <= 100);
        let needs_linkpath = link_target.is_some() && ustar_link.is_none();
        let linkname_field = ustar_link.unwrap_or(&[]);
        let needs_mtime = time.seconds < 0
            || u64::try_from(time.seconds).is_ok_and(|value| value > USTAR_OCTAL_MAX)
            || time.nanos != 0;
        // PAX payload records are sorted deterministically by make_pax_payload.
        // If present, the `x` header carries them as its payload before the real
        // header; its own header name is a deterministic index (entry counter
        // includes only real entries so far, unique within the archive).
        let pax_payload = make_pax_payload(
            &name,
            payload_size,
            time,
            needs_path,
            needs_size,
            needs_mtime,
            link_target.unwrap_or(&[]),
            needs_linkpath,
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
                b"",
            )?;
            writer
                .write_all(&pax_header)
                .map_err(|error| write_failure("failed to write PAX header", error))?;
            writer
                .write_all(payload)
                .map_err(|error| write_failure("failed to write PAX metadata", error))?;
            write_zero_padding(writer, payload.len() as u64)?;
        }
        // Two paths: a real ustar name/prefix (possibly with PAX mtime/size
        // overrides) or a short placeholder plus PAX path. The duplicated header
        // write below keeps the borrow of ustar_name straightforward; fields
        // overridden by PAX are written as zero so readers that ignore PAX would
        // still see a structurally valid (though placeholder-named) header.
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
                    if needs_size { 0 } else { payload_size },
                    if needs_mtime {
                        0
                    } else {
                        u64::try_from(time.seconds).unwrap_or(0)
                    },
                    if source.kind == EntryKind::Directory {
                        TYPE_DIRECTORY
                    } else if hard_link {
                        TYPE_HARD_LINK
                    } else if symbolic_link {
                        TYPE_SYMBOLIC_LINK
                    } else {
                        TYPE_REGULAR
                    },
                    linkname_field,
                )?;
                writer
                    .write_all(&header)
                    .map_err(|error| write_failure("failed to write tar header", error))?;
                if !hard_link && !symbolic_link {
                    write_source_entry(writer, source, cancel)?;
                }
                entries = entries
                    .checked_add(1)
                    .ok_or_else(|| limit_error("tar entry count overflows"))?;
                if source.kind == EntryKind::File && !hard_link && !symbolic_link {
                    file_bytes = file_bytes
                        .checked_add(source.size)
                        .ok_or_else(|| limit_error("tar file byte count overflows"))?;
                }
                control.emit_entry_finished(index, &progress_path, source.kind, payload_size);
                continue;
            }
        };
        let header = build_header(
            name_field,
            prefix,
            mode,
            if needs_size { 0 } else { payload_size },
            if needs_mtime {
                0
            } else {
                u64::try_from(time.seconds).unwrap_or(0)
            },
            if source.kind == EntryKind::Directory {
                TYPE_DIRECTORY
            } else if hard_link {
                TYPE_HARD_LINK
            } else if symbolic_link {
                TYPE_SYMBOLIC_LINK
            } else {
                TYPE_REGULAR
            },
            linkname_field,
        )?;
        writer
            .write_all(&header)
            .map_err(|error| write_failure("failed to write tar header", error))?;
        if !hard_link && !symbolic_link {
            write_source_entry(writer, source, cancel)?;
        }
        entries = entries
            .checked_add(1)
            .ok_or_else(|| limit_error("tar entry count overflows"))?;
        if source.kind == EntryKind::File && !hard_link && !symbolic_link {
            file_bytes = file_bytes
                .checked_add(source.size)
                .ok_or_else(|| limit_error("tar file byte count overflows"))?;
        }
        control.emit_entry_finished(index, &progress_path, source.kind, payload_size);
    }
    control.emit_finished(entries);
    // End-of-archive marker: exactly two zero blocks, then flush. Callers
    // that wrap in gzip finish the encoder afterward, producing its trailer.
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

/// Writes NUL bytes to round a payload up to the next 512-byte boundary.
fn write_zero_padding<W: Write>(writer: &mut W, size: u64) -> Result<(), RnError> {
    let padding = padding_for(size) as usize;
    if padding != 0 {
        writer
            .write_all(&[0_u8; BLOCK_SIZE][..padding])
            .map_err(|error| write_failure("failed to write tar padding", error))?;
    }
    Ok(())
}

/// Streams a regular file's payload and its tar padding into `writer`.
///
/// Directories produce no payload. For files: reopen, compare metadata with the
/// collection snapshot, stream chunks while polling cancellation, ensure the
/// file never exceeds its snapshot size, then re-inspect metadata and require
/// exact byte count/size/mtime equality before writing padding. Any mismatch is
/// an `io-error` ("source changed"), and the surrounding creator leaves the
/// archive uncommitted.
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
    // Re-inspect the original handle after reading; a concurrent rewrite that
    // kept the same length but changed mtime (or vice versa) is rejected here.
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

/// Verifies a reopened tar source against its collection snapshot.
///
/// Requires a regular file, identical length and identical modification time
/// (including its `Option` presence). This is the pre-read half of the
/// change-detection pair used by tar creation; the post-read half is in
/// `write_source_entry`.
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

/// Validates the compression level for the selected tar wrapper.
///
/// Raw tar accepts no level (`None`). All compressed wrappers accept 0..=9 at
/// this API boundary; the CLI additionally rejects an explicit `--level` for
/// raw tar as a usage error. Levels above 9 are usage errors here as well.
fn validate_tar_compression(options: &TarCreateOptions) -> Result<(), RnError> {
    let level = match options.compression {
        TarCompression::None => return Ok(()),
        TarCompression::Gzip(level) | TarCompression::Bzip2(level) | TarCompression::Xz(level) => {
            level
        }
    };
    if level > 9 {
        return Err(RnError::usage("compression level must be between 0 and 9"));
    }
    Ok(())
}

/// Builds XZ options for a validated preset and checks the encoder memory
/// estimate against the shared memory budget before any allocation.
///
/// lzma-rust2's estimate is in KiB and covers the LZMA2 encoder's dictionary
/// and match-finder structures; a fixed wrapper overhead is added
/// conservatively. Presets whose estimate exceeds `Limits::max_memory_bytes`
/// fail with `limit-exceeded` rather than silently reducing the dictionary or
/// level. With the default 256 MiB budget, presets 0..=7 fit and presets
/// 8/9 are rejected (see the M5 profile notes for measured values).
fn xz_options(level: u8, limits: &Limits) -> Result<XzOptions, RnError> {
    let options = XzOptions::with_preset(u32::from(level));
    let memory_bytes = u64::from(options.lzma_options.get_memory_usage())
        .checked_mul(1024)
        .and_then(|bytes| bytes.checked_add(XZ_WRAPPER_OVERHEAD_BYTES))
        .ok_or_else(|| limit_error("xz encoder memory estimate overflows"))?;
    limits.check_memory(memory_bytes)?;
    Ok(options)
}

/// Creates a tar/tar.gz/tar.bz2/tar.xz archive at `output_path` through the
/// confined output layer.
///
/// `options.compression` selects raw tar, gzip, bzip2 or XZ. Compressed
/// wrappers accept levels 0..=9 (bzip2 level 0 maps to 1; XZ presets use
/// CRC64). The function validates output containment, validates compression
/// options and XZ encoder memory budget, collects deterministic source
/// entries, opens the output parent as a [`TargetDir`], reserves a fresh
/// temporary file, and writes into it. Gzip uses fixed `MTIME=0`, OS=255 and
/// no optional fields; bzip2 uses the pure-Rust encoder; XZ uses LZMA2 with
/// CRC64 and fails before writing when the preset's memory estimate exceeds
/// `limits.max_memory_bytes`. Each encoder is finished to write its trailer
/// before the pending file is committed. Nothing is published on any error;
/// the temporary file is dropped and cleaned up. No parent directories are
/// created.
pub fn create_tar_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &TarCreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarCreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_tar_file_with_control(
        output_path,
        inputs,
        overwrite,
        options,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a tar-family archive with optional progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_tar_file_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &TarCreateOptions,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarCreateSummary, RnError> {
    if control.encrypt {
        return Err(RnError::usage(
            "tar-family creation does not support encryption",
        ));
    }
    validate_tar_compression(options)?;
    validate_output_path(output_path, inputs)?;
    let sources = collect_tar_sources(inputs, limits)?;
    // Validate/estimate XZ memory before opening the output, so an over-budget
    // preset fails without leaving even a temporary output file behind.
    let xz_options = match options.compression {
        TarCompression::Xz(level) => Some(xz_options(level, limits)?),
        _ => None,
    };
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
    let summary = match options.compression {
        TarCompression::None => write_tar_stream(&mut pending, &sources, options, control, cancel)?,
        TarCompression::Gzip(level) => {
            // Fixed gzip header fields for the profile: zero MTIME, OS=unknown.
            // `GzBuilder::write` emits no FNAME/FEXTRA/FCOMMENT/FHCRC; XFL is
            // derived from the compression level by flate2.
            let mut encoder = GzBuilder::new()
                .mtime(0)
                .operating_system(255)
                .write(&mut pending, Compression::new(u32::from(level)));
            let summary = write_tar_stream(&mut encoder, &sources, options, control, cancel)?;
            encoder
                .finish()
                .map_err(|error| write_failure("failed to finish gzip stream", error))?;
            summary
        }
        TarCompression::Bzip2(level) => {
            // libbz2's native block-size levels are 1..=9; the profile maps
            // user level 0 to the fastest legal level 1. Bzip2 has no header
            // timestamp/name to fix and no extra metadata to strip.
            let bzip_level = if level == 0 { 1 } else { u32::from(level) };
            let mut encoder = BzEncoder::new(&mut pending, Bzip2Compression::new(bzip_level));
            let summary = write_tar_stream(&mut encoder, &sources, options, control, cancel)?;
            encoder
                .finish()
                .map_err(|error| write_failure("failed to finish bzip2 stream", error))?;
            summary
        }
        TarCompression::Xz(_) => {
            // Options were validated and memory-checked above; they carry the
            // selected LZMA2 preset with CRC64 and no pre-filters.
            let writer_options =
                xz_options.ok_or_else(|| internal_error("xz options are missing"))?;
            let mut encoder = XzWriter::new(&mut pending, writer_options)
                .map_err(|error| write_failure("failed to create xz stream", error))?;
            let summary = write_tar_stream(&mut encoder, &sources, options, control, cancel)?;
            encoder
                .finish()
                .map_err(|error| write_failure("failed to finish xz stream", error))?;
            summary
        }
    };
    pending.commit()?;
    Ok(summary)
}

/// Lists all entries of a tar/tar.gz/tar.bz2/tar.xz file after validating the
/// whole stream.
///
/// Tar is streaming, so even a listing drains payload bytes (via `skip_data`)
/// and validates the selected wrapper (gzip members, bzip2 multistream,
/// XZ streams/check) through EOF. The returned entries retain raw display
/// names and normalized safe paths. `format` is selected by the caller from
/// content detection, not from a filename extension. XZ reading applies the
/// per-block dictionary cap derived from `limits.max_memory_bytes`.
pub fn list_tar_file(
    path: &Path,
    format: TarStreamFormat,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<TarEntry>, RnError> {
    let file = open_archive_file(path)?;
    match format {
        TarStreamFormat::Tar => read_entries_from_source(PlainSource::new(file), cancel, limits),
        TarStreamFormat::Gzip => read_entries_from_source(GzipSource::new(file), cancel, limits),
        TarStreamFormat::Bzip2 => read_entries_from_source(Bzip2Source::new(file), cancel, limits),
        TarStreamFormat::Xz => {
            read_entries_from_source(XzSource::new(file, limits), cancel, limits)
        }
    }
}

/// Tests structural integrity of a tar/tar.gz/tar.bz2/tar.xz file.
///
/// For raw tar this validates headers, names, sizes, padding boundaries, the
/// end marker and stream length only; tar has no per-entry checksum. Gzip adds
/// member CRC32/ISIZE validation, bzip2 validates each stream's CRCs, and XZ
/// validates checks per the stream's check type (none/CRC32/CRC64/SHA-256).
/// XZ dictionary allocation is bounded by `limits.max_memory_bytes`. No
/// filesystem output is written.
pub fn test_tar_file(
    path: &Path,
    format: TarStreamFormat,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarTestSummary, RnError> {
    let mut options = TestOptions::new();
    test_tar_file_with_options(path, format, &mut options, cancel, limits)
}

/// Tests a tar-family file with selection/progress options.
pub fn test_tar_file_with_options(
    path: &Path,
    format: TarStreamFormat,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarTestSummary, RnError> {
    let file = open_archive_file(path)?;
    match format {
        TarStreamFormat::Tar => test_from_source(PlainSource::new(file), options, cancel, limits),
        TarStreamFormat::Gzip => test_from_source(GzipSource::new(file), options, cancel, limits),
        TarStreamFormat::Bzip2 => test_from_source(Bzip2Source::new(file), options, cancel, limits),
        TarStreamFormat::Xz => {
            test_from_source(XzSource::new(file, limits), options, cancel, limits)
        }
    }
}

/// Extracts a tar/tar.gz/tar.bz2/tar.xz file into an existing confined directory.
///
/// Convenience wrapper: opens the archive, opens the destination as a
/// capability root, and uses a fresh default cancellation token. The archive is
/// read as a stream, so a later failure may occur after earlier files have
/// committed; the returned error then names the incomplete extraction. XZ
/// per-block memory is bounded by `limits.max_memory_bytes`.
pub fn extract_tar_file(
    archive_path: &Path,
    destination: &Path,
    format: TarStreamFormat,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_tar_file_with_options(
        archive_path,
        destination,
        format,
        &mut options,
        cancel,
        limits,
    )
}

/// Extracts a tar-family file with explicit entry/conflict/progress controls.
pub fn extract_tar_file_with_options(
    archive_path: &Path,
    destination: &Path,
    format: TarStreamFormat,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    let file = open_archive_file(archive_path)?;
    let target = TargetDir::open(destination)?;
    match format {
        TarStreamFormat::Tar => {
            extract_from_source(PlainSource::new(file), &target, options, cancel, limits)
        }
        TarStreamFormat::Gzip => {
            extract_from_source(GzipSource::new(file), &target, options, cancel, limits)
        }
        TarStreamFormat::Bzip2 => {
            extract_from_source(Bzip2Source::new(file), &target, options, cancel, limits)
        }
        TarStreamFormat::Xz => extract_from_source(
            XzSource::new(file, limits),
            &target,
            options,
            cancel,
            limits,
        ),
    }
}

/// Reads entries from a raw tar stream, draining the complete stream.
///
/// The caller keeps ownership of the reader; returning means the end marker
/// and all allowed trailing zero padding were consumed (or an error occurred).
pub fn read_tar_entries<R: Read>(reader: R, limits: &Limits) -> Result<Vec<TarEntry>, RnError> {
    read_entries_from_source(PlainSource::new(reader), &CancelToken::new(), limits)
}

/// Reads entries from a tar.gz stream, draining and validating all gzip members.
///
/// Uses the same tar parser as raw tar; only the byte source differs, so gzip
/// CRC/ISIZE checks and trailing-member rules apply in addition to tar checks.
pub fn read_tar_gz_entries<R: Read>(reader: R, limits: &Limits) -> Result<Vec<TarEntry>, RnError> {
    read_entries_from_source(GzipSource::new(reader), &CancelToken::new(), limits)
}

/// Reads entries from a tar.bz2 stream, draining and validating all bzip2
/// multistream members.
///
/// The same tar parser is used; bzip2 adds its stream/block CRC validation and
/// rejects trailing non-stream bytes. `limits.check_memory` and the shared
/// limits gate the parsed entries; bzip2 block memory is bounded by the
/// library's 1..=9 block-size levels.
pub fn read_tar_bz2_entries<R: Read>(reader: R, limits: &Limits) -> Result<Vec<TarEntry>, RnError> {
    read_entries_from_source(Bzip2Source::new(reader), &CancelToken::new(), limits)
}

/// Reads entries from a tar.xz stream using the pure-Rust XZ decoder.
///
/// Concatenated XZ streams and zero stream-padding multiples of four are
/// accepted by the decoder; non-zero trailing data is rejected. The per-block
/// LZMA2 dictionary memory cap is derived from `limits.max_memory_bytes`, and
/// check types supported by lzma-rust2 (none, CRC32, CRC64, SHA-256) are
/// validated by the decoder. Unsupported checks/filters become
/// `unsupported-feature`.
pub fn read_tar_xz_entries<R: Read>(reader: R, limits: &Limits) -> Result<Vec<TarEntry>, RnError> {
    read_entries_from_source(XzSource::new(reader, limits), &CancelToken::new(), limits)
}

/// Tests a raw tar stream without writing output.
///
/// `TarTestSummary::bytes` counts declared regular-file payload bytes that the
/// parser actually skipped/validated; it is not a content checksum.
pub fn test_tar<R: Read>(reader: R, limits: &Limits) -> Result<TarTestSummary, RnError> {
    let mut options = TestOptions::new();
    test_tar_with_options(reader, &mut options, &CancelToken::new(), limits)
}

/// Tests a raw tar stream with selection/progress options.
pub fn test_tar_with_options<R: Read>(
    reader: R,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarTestSummary, RnError> {
    test_from_source(PlainSource::new(reader), options, cancel, limits)
}

/// Tests a tar.gz stream without writing output.
///
/// In addition to the raw-tar structural checks, the gzip wrapper validates
/// each member's CRC32/ISIZE and rejects non-zero trailing data.
pub fn test_tar_gz<R: Read>(reader: R, limits: &Limits) -> Result<TarTestSummary, RnError> {
    let mut options = TestOptions::new();
    test_tar_gz_with_options(reader, &mut options, &CancelToken::new(), limits)
}

/// Tests a tar.gz stream with selection/progress options.
pub fn test_tar_gz_with_options<R: Read>(
    reader: R,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarTestSummary, RnError> {
    test_from_source(GzipSource::new(reader), options, cancel, limits)
}

/// Tests a tar.bz2 stream without writing output.
///
/// In addition to the tar structural checks, every bzip2 member and its CRCs
/// must validate through EOF; trailing non-stream data is rejected.
pub fn test_tar_bz2<R: Read>(reader: R, limits: &Limits) -> Result<TarTestSummary, RnError> {
    let mut options = TestOptions::new();
    test_tar_bz2_with_options(reader, &mut options, &CancelToken::new(), limits)
}

/// Tests a tar.bz2 stream with selection/progress options.
pub fn test_tar_bz2_with_options<R: Read>(
    reader: R,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarTestSummary, RnError> {
    test_from_source(Bzip2Source::new(reader), options, cancel, limits)
}

/// Tests a tar.xz stream without writing output.
///
/// In addition to the tar structural checks, XZ stream headers, indexes,
/// footers and the selected check type are validated. The decoder is created
/// with the memory cap derived from `limits.max_memory_bytes` before any
/// dictionary allocation.
pub fn test_tar_xz<R: Read>(reader: R, limits: &Limits) -> Result<TarTestSummary, RnError> {
    let mut options = TestOptions::new();
    test_tar_xz_with_options(reader, &mut options, &CancelToken::new(), limits)
}

/// Tests a tar.xz stream with selection/progress options.
pub fn test_tar_xz_with_options<R: Read>(
    reader: R,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarTestSummary, RnError> {
    test_from_source(XzSource::new(reader, limits), options, cancel, limits)
}

/// Extracts a raw tar stream into an existing confined directory.
///
/// `cancel` is polled between entries and between read/decode chunks; on
/// cancellation the current pending file is dropped, while previously committed
/// files remain and the error message notes the incomplete extraction.
pub fn extract_tar<R: Read>(
    reader: R,
    target: &TargetDir,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_tar_with_options(reader, target, &mut options, cancel, limits)
}

/// Extracts a raw tar stream with explicit entry/conflict/progress controls.
pub fn extract_tar_with_options<R: Read>(
    reader: R,
    target: &TargetDir,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    extract_from_source(PlainSource::new(reader), target, options, cancel, limits)
}

/// Extracts a tar.gz stream into an existing confined directory.
///
/// Same commit/incomplete/cancellation semantics as [`extract_tar`], with gzip
/// member validation performed as part of reading the tar stream.
pub fn extract_tar_gz<R: Read>(
    reader: R,
    target: &TargetDir,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_tar_gz_with_options(reader, target, &mut options, cancel, limits)
}

/// Extracts a tar.gz stream with explicit entry/conflict/progress controls.
pub fn extract_tar_gz_with_options<R: Read>(
    reader: R,
    target: &TargetDir,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    extract_from_source(GzipSource::new(reader), target, options, cancel, limits)
}

/// Extracts a tar.bz2 stream into an existing confined directory.
///
/// Same commit/incomplete/cancellation semantics as [`extract_tar`], with
/// bzip2 multistream CRC validation performed as part of reading the tar
/// stream.
pub fn extract_tar_bz2<R: Read>(
    reader: R,
    target: &TargetDir,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_tar_bz2_with_options(reader, target, &mut options, cancel, limits)
}

/// Extracts a tar.bz2 stream with explicit entry/conflict/progress controls.
pub fn extract_tar_bz2_with_options<R: Read>(
    reader: R,
    target: &TargetDir,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    extract_from_source(Bzip2Source::new(reader), target, options, cancel, limits)
}

/// Extracts a tar.xz stream into an existing confined directory.
///
/// Same commit/incomplete/cancellation semantics as [`extract_tar`], with XZ
/// multistream/check validation and the per-block dictionary memory cap
/// derived from `limits.max_memory_bytes`.
pub fn extract_tar_xz<R: Read>(
    reader: R,
    target: &TargetDir,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    let mut options = ExtractOptions::from_overwrite(overwrite);
    extract_tar_xz_with_options(reader, target, &mut options, cancel, limits)
}

/// Extracts a tar.xz stream with explicit entry/conflict/progress controls.
pub fn extract_tar_xz_with_options<R: Read>(
    reader: R,
    target: &TargetDir,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    extract_from_source(
        XzSource::new(reader, limits),
        target,
        options,
        cancel,
        limits,
    )
}

/// Shared listing implementation: parse all entries, skip payloads, drain EOF.
///
/// The loop intentionally skips data even though it only needs metadata; this
/// is what advances through padding and validates the stream/gzip trailer.
fn read_entries_from_source<S: ByteSource>(
    source: S,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<TarEntry>, RnError> {
    let mut reader = TarReader::new(source, limits);
    let mut entries = Vec::new();
    while let Some(entry) = reader.next_entry()? {
        cancel.check()?;
        entries.push(entry);
        reader.skip_data()?;
    }
    validate_hard_link_targets(&entries)?;
    Ok(entries)
}

/// Shared structural test: count regular files/bytes and drain every payload.
///
/// Counters use checked addition; actual stream length and padding are checked
/// by `skip_data`/`next_entry`. No bytes are written to disk.
fn test_from_source<S: ByteSource>(
    source: S,
    options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarTestSummary, RnError> {
    let mut reader = TarReader::new(source, limits);
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    let mut processed = 0_u64;
    options.emit_started(None, None);
    let mut entries = Vec::new();
    while let Some(entry) = reader.next_entry()? {
        cancel.check()?;
        let selected = options.selection.matches(entry.path.as_path());
        if selected {
            let index = processed;
            options.emit_entry_started(index, entry.path.as_path(), entry.kind);
            if entry.kind == EntryKind::File {
                files += 1;
                bytes = bytes
                    .checked_add(entry.size)
                    .ok_or_else(|| limit_error("tar byte count overflows"))?;
            }
            reader.skip_data()?;
            options.emit_entry_finished(
                index,
                entry.path.as_path(),
                entry.kind,
                if entry.kind == EntryKind::File {
                    entry.size
                } else {
                    0
                },
            );
            processed = processed
                .checked_add(1)
                .ok_or_else(|| limit_error("tar verified entry count overflows"))?;
        } else {
            reader.skip_data()?;
        }
        // Excluded entries are retained only for structural hard-link checks;
        // they are not counted or reported as verified.
        entries.push(entry);
    }
    validate_hard_link_targets(&entries)?;
    options.emit_finished(processed);
    Ok(TarTestSummary { files, bytes })
}

/// Validates that every hard-link target names a regular file entry in the
/// same archive (possibly through a chain of hard links).
///
/// The iterative set mirrors extraction's deferral: a target that appears
/// later in the archive is accepted, while missing targets, directory targets
/// and cycles fail as `policy-denied`. `test`/`list` use this structural check;
/// extraction additionally creates the links under the destination root.
fn validate_hard_link_targets(entries: &[TarEntry]) -> Result<(), RnError> {
    let mut regular: HashSet<SafePath> = entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::File && entry.link_target.is_none())
        .map(|entry| entry.path.clone())
        .collect();
    let mut pending: Vec<(SafePath, SafePath)> = entries
        .iter()
        .filter(|entry| entry.is_hard_link())
        .filter_map(|entry| {
            entry
                .link_target
                .clone()
                .map(|target| (entry.path.clone(), target))
        })
        .collect();
    while !pending.is_empty() {
        let mut deferred = Vec::new();
        let mut progress = false;
        for (path, target) in pending {
            if regular.contains(&target) {
                regular.insert(path);
                progress = true;
            } else {
                deferred.push((path, target));
            }
        }
        if deferred.is_empty() {
            return Ok(());
        }
        if !progress {
            return Err(policy_error(
                "tar hard-link target is missing or is not a regular file",
            ));
        }
        pending = deferred;
    }
    Ok(())
}

/// Shared streaming extraction for raw tar and tar.gz byte sources.
///
/// Entries are handled as encountered: directories are created through the
/// confined target; files get a temporary [`PendingFile`], receive decoded
/// chunks while cancellation/size/overflow are checked, then must match the
/// declared length before safe metadata and commit. There is no archive-wide
/// prevalidation of payload contents, so a later error can leave earlier files
/// committed; [`incomplete_extraction`] makes that explicit in the returned
/// error while preserving its code. The end marker is only reached after all
/// gzip members are drained/validated.
fn extract_from_source<S: ByteSource>(
    source: S,
    target: &TargetDir,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<TarExtractSummary, RnError> {
    let mut reader = TarReader::new(source, limits);
    let mut files = 0_u64;
    let mut bytes = 0_u64;
    let mut processed = 0_u64;
    let mut directory_times: Vec<(SafePath, TarTime)> = Vec::new();
    #[cfg(unix)]
    let mut directory_modes: Vec<(SafePath, u32)> = Vec::new();
    // Maps the archive path to the actual path chosen by conflict handling.
    // Hard links resolve through this map so a renamed regular target and
    // chains of hard links still point at the materialized file.
    let mut materialized: HashMap<SafePath, SafePath> = HashMap::new();
    let mut pending_links: Vec<(SafePath, SafePath)> = Vec::new();
    let mut pending_symlinks: Vec<(SafePath, SafePath)> = Vec::new();
    options.emit_started(None, None);
    loop {
        cancel.check()?;
        // Errors while reading the next header after files were committed carry
        // the incomplete notice too; before any commit the original error is
        // returned unchanged.
        let entry = match reader.next_entry() {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(error) => return Err(incomplete_extraction(error, files)),
        };
        if !options.selection.matches(entry.path.as_path()) {
            // Streaming tar must still consume unselected payload/padding so
            // the next header stays aligned; no destination is touched.
            reader.skip_data()?;
            continue;
        }
        let result = (|| -> Result<(), RnError> {
            let index = processed;
            match entry.kind {
                EntryKind::Directory => {
                    // Consume any (normally zero) declared payload/padding before
                    // creating the directory. Existing directories are accepted.
                    reader.skip_data()?;
                    options.emit_entry_started(index, entry.path.as_path(), entry.kind);
                    target.create_dir_all(&entry.path)?;
                    if let Some(modified) = entry.modified {
                        directory_times.push((entry.path.clone(), modified));
                    }
                    #[cfg(unix)]
                    directory_modes.push((entry.path.clone(), entry.mode));
                    options.emit_entry_finished(index, entry.path.as_path(), entry.kind, 0);
                }
                EntryKind::File => {
                    if let Some(link_target) = entry.link_target.clone() {
                        // Hard links carry no payload. Defer creation until all
                        // regular files are committed so forward targets work;
                        // a link whose target never resolves fails strictly.
                        reader.skip_data()?;
                        pending_links.push((entry.path.clone(), link_target));
                        return Ok(());
                    }
                    options.emit_entry_started(index, entry.path.as_path(), entry.kind);
                    let Some(destination) =
                        options.resolve_file_destination(target, &entry.path, entry.kind)?
                    else {
                        // Skipped conflict still must consume the stream, but
                        // no pending file or destination write is created.
                        reader.skip_data()?;
                        options.emit_entry_finished(index, entry.path.as_path(), entry.kind, 0);
                        return Ok(());
                    };
                    // Exclusive temp file; the target and commit re-check the
                    // resolved overwrite flag atomically. Dropped uncommitted
                    // on error.
                    let mut pending =
                        target.create_file(&destination.path, destination.overwrite)?;
                    let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
                    let mut written = 0_u64;
                    loop {
                        cancel.check()?;
                        // `read_data` is capped by declared remaining bytes, so
                        // this loop cannot read beyond `entry.size` by design;
                        // the explicit `written > size` check is defense in depth.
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
                    // After payload EOF, `skip_data` consumes the padding and
                    // leaves the stream aligned for the next header.
                    reader.skip_data()?;
                    if written != entry.size {
                        return Err(corrupt("tar entry data is shorter than its declared size"));
                    }
                    apply_tar_metadata(&pending, &entry)?;
                    pending.commit()?;
                    materialized.insert(entry.path.clone(), destination.path);
                    files += 1;
                    bytes = bytes
                        .checked_add(written)
                        .ok_or_else(|| limit_error("extracted byte count overflows"))?;
                    options.emit_entry_finished(index, entry.path.as_path(), entry.kind, written);
                }
                EntryKind::Symlink => {
                    let Some(link_target) = entry.link_target.clone() else {
                        return Err(corrupt("symbolic-link tar entry has no target"));
                    };
                    reader.skip_data()?;
                    pending_symlinks.push((entry.path.clone(), link_target));
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            return Err(incomplete_extraction(error, files));
        }
        processed = processed
            .checked_add(1)
            .ok_or_else(|| limit_error("tar processed entry count overflows"))?;
    }
    // Resolve hard links after all regular files exist. Iterating once per
    // dependency depth accepts forward references and chains; missing targets,
    // directory targets and cycles fail without creating an out-of-root link.
    while !pending_links.is_empty() {
        let mut deferred = Vec::new();
        let mut progress = false;
        for (link_path, link_target) in std::mem::take(&mut pending_links) {
            let Some(actual_target) = materialized.get(&link_target).cloned() else {
                deferred.push((link_path, link_target));
                continue;
            };
            let Some(destination) =
                options.resolve_file_destination(target, &link_path, EntryKind::File)?
            else {
                let index = processed;
                options.emit_entry_started(index, link_path.as_path(), EntryKind::File);
                options.emit_entry_finished(index, link_path.as_path(), EntryKind::File, 0);
                processed = processed.checked_add(1).ok_or_else(|| {
                    incomplete_extraction(limit_error("tar processed entry count overflows"), files)
                })?;
                progress = true;
                continue;
            };
            if let Err(error) =
                target.hard_link(&actual_target, &destination.path, destination.overwrite)
            {
                return Err(incomplete_extraction(error.into(), files));
            }
            materialized.insert(link_path.clone(), destination.path);
            files = files.checked_add(1).ok_or_else(|| {
                incomplete_extraction(limit_error("tar file count overflows"), files)
            })?;
            let index = processed;
            options.emit_entry_started(index, link_path.as_path(), EntryKind::File);
            options.emit_entry_finished(index, link_path.as_path(), EntryKind::File, 0);
            processed = processed.checked_add(1).ok_or_else(|| {
                incomplete_extraction(limit_error("tar processed entry count overflows"), files)
            })?;
            progress = true;
        }
        if deferred.is_empty() {
            break;
        }
        if !progress {
            return Err(incomplete_extraction(
                policy_error("tar hard-link target is missing or is not a regular file"),
                files,
            ));
        }
        pending_links = deferred;
    }
    // Symbolic links are deferred too: Windows needs the (already materialized)
    // target type to choose a file or directory reparse point. On Unix the
    // target may legitimately be created later; strict type policy is applied
    // only where the platform requires it.
    for (link_path, link_target) in pending_symlinks {
        let Some(destination) =
            options.resolve_file_destination(target, &link_path, EntryKind::Symlink)?
        else {
            let index = processed;
            options.emit_entry_started(index, link_path.as_path(), EntryKind::Symlink);
            options.emit_entry_finished(index, link_path.as_path(), EntryKind::Symlink, 0);
            processed = processed.checked_add(1).ok_or_else(|| {
                incomplete_extraction(limit_error("tar processed entry count overflows"), files)
            })?;
            continue;
        };
        #[cfg(windows)]
        let kind = {
            let parent = link_path
                .as_path()
                .parent()
                .unwrap_or_else(|| Path::new(""));
            let resolved = SafePath::parse(parent.join(link_target.as_path()))?;
            match target.destination_status(&resolved)? {
                rnarchive_io::DestinationStatus::File => SymlinkKind::File,
                rnarchive_io::DestinationStatus::Directory => SymlinkKind::Directory,
                _ => {
                    return Err(incomplete_extraction(
                        policy_error(
                            "Windows symbolic-link target type is unavailable or not a file/directory",
                        ),
                        files,
                    ));
                }
            }
        };
        #[cfg(not(windows))]
        let kind = SymlinkKind::File;
        if let Err(error) = target.symlink(
            link_target.as_path(),
            &destination.path,
            destination.overwrite,
            kind,
        ) {
            return Err(incomplete_extraction(error.into(), files));
        }
        let index = processed;
        options.emit_entry_started(index, link_path.as_path(), EntryKind::Symlink);
        options.emit_entry_finished(index, link_path.as_path(), EntryKind::Symlink, 0);
        processed = processed.checked_add(1).ok_or_else(|| {
            incomplete_extraction(limit_error("tar processed entry count overflows"), files)
        })?;
    }
    for (path, modified) in directory_times {
        let Some(modified) = modified.to_system_time() else {
            continue;
        };
        if let Err(error) = target.set_dir_modified_time(&path, modified) {
            return Err(incomplete_extraction(error.into(), files));
        }
    }
    #[cfg(unix)]
    for (path, mode) in directory_modes {
        let safe_mode = 0o700 | (mode & 0o111);
        if let Err(error) = target.set_dir_permissions(&path, safe_mode) {
            return Err(incomplete_extraction(error.into(), files));
        }
    }
    options.emit_finished(processed);
    Ok(TarExtractSummary { files, bytes })
}

/// Applies safe tar metadata to a temporary file before it is committed.
///
/// On Unix, mode becomes owner read/write plus the entry's executable bits
/// (other stored bits are dropped, so setuid/setgid/sticky never appear). On
/// all platforms, a representable mtime is applied (nanoseconds preserved only
/// as far as the filesystem supports). Directory mtimes are applied after all
/// entries have been committed, so child creation cannot overwrite them.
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

/// Wraps a later extraction failure with an explicit "incomplete" message once
/// at least one regular file was committed.
///
/// The original stable error code is preserved so scripts still see the cause,
/// while the message clarifies that earlier files remain and no whole-archive
/// rollback occurred. With zero committed files the error is returned unchanged.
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

/// Opens an archive path for reading, mapping OS failures to `io-error` with
/// the path in the context. Read commands perform their own content detection.
fn open_archive_file(path: &Path) -> Result<File, RnError> {
    File::open(path).map_err(|error| {
        io_failure(
            &format!("failed to open archive '{}'", path.display()),
            error,
        )
    })
}

#[cfg(test)]
/// Test-only inverse of `civil_from_days`, reproducing the era-based civil-date
/// conversion so the production display path can be round-trip checked.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Converts days since 1970-01-01 to a proleptic Gregorian date.
///
/// Inverse of the test helper `days_from_civil`; uses Hinnant's era algorithm
/// with a March-based month. Used by `TarTime` display and unit round-trips.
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

/// Constructs an `invalid-format` error for input not recognizable as tar.
fn invalid_format(message: &str) -> RnError {
    RnError::new(ErrorCode::InvalidFormat, message)
}

/// Constructs a `corrupt-data` error for malformed/truncated tar structure or
/// gzip stream failures.
fn corrupt(message: &str) -> RnError {
    RnError::new(ErrorCode::CorruptData, message)
}

/// Constructs an `unsupported-feature` error for disallowed tar/PAX/gzip
/// features; accepts an owned formatted message as well as a static string.
fn unsupported_feature(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::UnsupportedFeature, message)
}

/// Constructs a `policy-denied` error for names/entry types outside the profile.
fn policy_error(message: &str) -> RnError {
    RnError::new(ErrorCode::PolicyDenied, message)
}

/// Constructs a `limit-exceeded` error for an enforced resource bound.
fn limit_error(message: &str) -> RnError {
    RnError::new(ErrorCode::LimitExceeded, message)
}

/// Constructs an `io-error` for a source that changed after collection.
fn source_changed(message: &str) -> RnError {
    RnError::new(ErrorCode::IoError, message)
}

/// Constructs an `internal-error` for violated implementation invariants.
fn internal_error(message: &str) -> RnError {
    RnError::new(ErrorCode::InternalError, message)
}

/// Maps an I/O failure to `io-error` with a diagnostic prefix.
fn io_failure(context: &str, error: io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

/// Maps a source-read I/O failure with the supplied context.
fn read_failure(context: &str, error: io::Error) -> RnError {
    io_failure(context, error)
}

/// Maps an archive-output I/O failure with the supplied context.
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
    /// Civil-date inversion and PAX decimal timestamp round-trips (including
    /// negative fractional values) behave as documented.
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
    /// Known PAX fields parse while an unknown vendor keyword is unsupported.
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
    /// Header checksum, NUL padding arithmetic and positive base-256 parsing.
    fn header_checksum_and_padding_helpers() {
        let header = build_header(b"hello.txt", &[], 0o644, 5, 0, b'0', b"").expect("header");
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
    /// Display output escapes ASCII controls and invalid byte sequences.
    fn display_escapes_controls_and_invalid_bytes() {
        assert_eq!(escape_display(b"plain.txt"), "plain.txt");
        assert_eq!(escape_display(b"bad\nname"), r"bad\x0aname");
        assert!(escape_display(&[0xff, b'a']).contains("\\xff"));
    }
}
