// SPDX-License-Identifier: GPL-3.0-or-later

//! 7z archive adapter for the v0.1.0 M6 profile.
//!
//! The adapter delegates 7z container/codec mechanics to the pure-Rust
//! `sevenz-rust2` crate, while enforcing RNarchive's profile before metadata is
//! exposed or any payload is decoded. Supported read codecs are COPY, LZMA,
//! LZMA2, Delta, BCJ x86/PowerPC/IA64/ARM/ARMThumb/SPARC/ARM64/RISC-V and BCJ2;
//! creation supports COPY, LZMA or LZMA2, optional solid blocks and optional
//! BCJ/Delta filter chains. Encryption, header encryption, unsupported
//! codecs/filters, non-symbolic-link reparse points, special entries and
//! unsafe names are rejected before extraction. Unix-mode symbolic links and
//! Windows `IO_REPARSE_TAG_SYMLINK` payloads are accepted for read/test/extract;
//! symbolic-link creation remains unsupported.
//!
//! Like ZIP, 7z is seek-based: the full header is parsed and validated once,
//! then entries are decoded on demand. The adapter still uses the shared
//! `rnarchive-io` `TargetDir`/`PendingFile` layer and the same limits/commit
//! semantics as the other formats. 7z entry names are Unicode strings from the
//! container (not host bytes); they are still validated with `SafePath`.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use lzma_rust2::{DICT_SIZE_MAX, DICT_SIZE_MIN, LzmaOptions};
use rnarchive_io::{PendingFile, SafePath, SymlinkKind, TargetDir};
use sevenz_rust2::encoder_options::{
    AesEncoderOptions, Bzip2Options, DeflateOptions, DeltaOptions, Lzma2Options,
    LzmaOptions as SevenZLzmaOptions, PpmdOptions,
};
use sevenz_rust2::{
    Archive, ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod,
    Error as SevenZError, NtTime, SourceReader,
};

/// Password type accepted by the 7z adapter.
///
/// Re-exported so the CLI can build and pass passwords without depending
/// directly on `sevenz-rust2`; the adapter still owns the UTF-16 encoding and
/// backend decryption contract.
pub use sevenz_rust2::Password;

use crate::archive::source::{SourceEntry, collect_sources, validate_output_path};
use crate::archive::tar::TarTime;
use crate::archive::volumes::{MultiVolumeReader, open_volume_reader, split_pending_archive};
use crate::operation::{
    CreateControl, ExtractOptions, PasswordContext, PasswordProvider, PasswordPurpose, TestOptions,
};
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

/// Fixed dictionary size for 7z LZMA2 creation (profile default).
const SEVENZ_DICTIONARY_BYTES: u32 = 16 * 1024 * 1024;
/// Conservative wrapper/buffer allowance added to encoder memory estimates.
const SEVENZ_WRAPPER_OVERHEAD_BYTES: u64 = 1 << 20;
/// `--reproducible` timestamp: 1980-01-01T00:00:00Z in Unix seconds.
const REPRODUCIBLE_UNIX_SECONDS: u64 = 315_532_800;
/// Windows reparse-point attribute; such entries can alias another path.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
/// Windows reparse tag for a symbolic link (`IO_REPARSE_TAG_SYMLINK`).
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
/// `SYMLINK_FLAG_RELATIVE` in a Windows symbolic-link reparse buffer.
const SYMLINK_FLAG_RELATIVE: u32 = 0x1;

/// Method IDs accepted by the M6 7z read profile.
const ALLOWED_CODER_IDS: &[&[u8]] = &[
    EncoderMethod::ID_COPY,
    EncoderMethod::ID_LZMA,
    EncoderMethod::ID_LZMA2,
    EncoderMethod::ID_BZIP2,
    EncoderMethod::ID_DEFLATE,
    EncoderMethod::ID_PPMD,
    EncoderMethod::ID_AES256_SHA256,
    EncoderMethod::ID_DELTA,
    EncoderMethod::ID_BCJ_X86,
    EncoderMethod::ID_BCJ_PPC,
    EncoderMethod::ID_BCJ_IA64,
    EncoderMethod::ID_BCJ_ARM,
    EncoderMethod::ID_BCJ_ARM_THUMB,
    EncoderMethod::ID_BCJ_SPARC,
    EncoderMethod::ID_BCJ_ARM64,
    EncoderMethod::ID_BCJ_RISCV,
    EncoderMethod::ID_BCJ2,
];

/// Options controlling 7z creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SevenZCreateOptions {
    /// Compression level: for LZMA2, 0 is COPY and 1..=9 select LZMA2 presets;
    /// for explicit LZMA, 0..=9 select LZMA presets (LZMA never falls back to
    /// COPY). Both use the profile's default 16 MiB dictionary unless
    /// [`Self::lzma_dict_size`] overrides it.
    pub level: u8,
    /// Fixes timestamps to 1980-01-01T00:00:00Z for reproducible output.
    pub reproducible: bool,
    /// Compressor used for file payloads; filters still apply before it.
    ///
    /// `Lzma2` is the default. `Lzma2` with level 0 keeps the existing
    /// COPY fallback; other codecs interpret `level` using their backend
    /// presets (BZip2 maps 0 to its legal level 1; PPMd uses its safe level
    /// presets and is checked against the shared memory budget).
    pub codec: SevenZCodec,
    /// Packs file payloads into one solid block instead of per-file blocks.
    ///
    /// Solid blocks usually compress better but make random access and
    /// cancellation coarser: a cancel or error while writing a solid block
    /// abandons the whole block rather than just one file. The default stays
    /// non-solid so existing output and per-file behavior remain unchanged.
    pub solid: bool,
    /// Encrypts the 7z header (including entry names) when a password is set.
    ///
    /// The default stays false so a password protects payloads only and
    /// `list`/`info` can still read metadata. Header encryption requires a
    /// non-empty password; `create_sevenz_file_with_password` rejects this
    /// combination otherwise.
    pub encrypt_headers: bool,
    /// Optional BCJ/Delta filter chain applied before the compressor.
    ///
    /// Filters are listed in data-flow order: the first filter is applied to
    /// the input first. The encoder stores the compressor first and the filter
    /// chain in reverse because 7z coder 0 is innermost and the final coder is
    /// the folder's main output coder.
    pub filters: Vec<SevenZFilter>,
    /// Optional LZMA/LZMA2 dictionary size in bytes; `None` uses the profile's
    /// 16 MiB default.
    pub lzma_dict_size: Option<u32>,
    /// LZMA2 worker threads (1..=256); other codecs remain single-threaded.
    pub threads: u32,
    /// Optional PPMd model order (2..=64).
    pub ppmd_order: Option<u32>,
    /// Optional PPMd model memory size in bytes.
    pub ppmd_memory: Option<u32>,
}

impl Default for SevenZCreateOptions {
    /// Profile defaults: non-solid LZMA2 level 6 and source timestamps kept.
    fn default() -> Self {
        Self {
            level: 6,
            reproducible: false,
            codec: SevenZCodec::Lzma2,
            solid: false,
            encrypt_headers: false,
            filters: Vec::new(),
            lzma_dict_size: None,
            threads: 1,
            ppmd_order: None,
            ppmd_memory: None,
        }
    }
}

/// 7z creation compressor selected by `--7z-codec`.
///
/// `Lzma2` is the default and may still fall back to COPY at level 0 for
/// backward compatibility. `Lzma` is the explicit LZMA1 codec (level 0 is
/// LZMA preset 0, not COPY). BZip2, Deflate and PPMd are additional creation
/// codecs; all of them were already readable in the 7z whitelist and are now
/// accepted on the write side too. Ppmd order/memory are configurable through
/// [`SevenZCreateOptions::ppmd_order`] and
/// [`SevenZCreateOptions::ppmd_memory`] and bounded by `Limits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SevenZCodec {
    /// LZMA2 (or COPY at level 0), the v0.1.0 default.
    Lzma2,
    /// Explicit LZMA1; level 0..=9 maps to LZMA presets.
    Lzma,
    /// BZip2; level 0 maps to legal level 1.
    Bzip2,
    /// Deflate; level 0 is Deflate's stored/no-compression level.
    Deflate,
    /// PPMd; level selects the backend's safe order/memory preset.
    Ppmd,
}

/// BCJ/Delta filters supported by 7z creation (BCJ2 remains decode-only).
///
/// The values mirror the read-side whitelist in [`ALLOWED_CODER_IDS`]. The
/// filter is applied before the LZMA2/COPY compressor and is recorded in the
/// 7z folder coder chain. A filter chain is a data-flow list: for
/// `[BcjX86, Delta]` the encoder applies BCJ x86 first and Delta second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SevenZFilter {
    /// Delta filter with the backend's default distance.
    Delta,
    /// x86 BCJ filter.
    BcjX86,
    /// PowerPC BCJ filter.
    BcjPpc,
    /// IA64 BCJ filter.
    BcjIa64,
    /// ARM BCJ filter.
    BcjArm,
    /// ARM Thumb BCJ filter.
    BcjArmThumb,
    /// SPARC BCJ filter.
    BcjSparc,
    /// ARM64 BCJ filter.
    BcjArm64,
    /// RISC-V BCJ filter.
    BcjRiscv,
}

impl SevenZFilter {
    /// Converts one profile filter into the backend encoder configuration.
    ///
    /// BCJ filters have no options in this profile (start offset is fixed at
    /// zero by `sevenz-rust2`); Delta uses the backend's default distance. The
    /// method IDs and the read-side whitelist must stay in sync; if a new
    /// filter is added here it must also be accepted by `ALLOWED_CODER_IDS`.
    fn encoder_configuration(self) -> EncoderConfiguration {
        match self {
            Self::Delta => DeltaOptions::default().into(),
            Self::BcjX86 => EncoderConfiguration::new(EncoderMethod::BCJ_X86_FILTER),
            Self::BcjPpc => EncoderConfiguration::new(EncoderMethod::BCJ_PPC_FILTER),
            Self::BcjIa64 => EncoderConfiguration::new(EncoderMethod::BCJ_IA64_FILTER),
            Self::BcjArm => EncoderConfiguration::new(EncoderMethod::BCJ_ARM_FILTER),
            Self::BcjArmThumb => EncoderConfiguration::new(EncoderMethod::BCJ_ARM_THUMB_FILTER),
            Self::BcjSparc => EncoderConfiguration::new(EncoderMethod::BCJ_SPARC_FILTER),
            Self::BcjArm64 => EncoderConfiguration::new(EncoderMethod::BCJ_ARM64_FILTER),
            Self::BcjRiscv => EncoderConfiguration::new(EncoderMethod::BCJ_RISCV_FILTER),
        }
    }
}

/// Summary of completed 7z creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SevenZCreateSummary {
    /// Number of files and directories written.
    pub entries: u64,
    /// Total regular-file bytes written.
    pub file_bytes: u64,
}

/// Summary of completed 7z extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SevenZExtractSummary {
    /// Number of regular files committed.
    pub files: u64,
    /// Total uncompressed bytes committed.
    pub bytes: u64,
}

/// Summary of completed 7z integrity testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SevenZTestSummary {
    /// Number of regular files verified.
    pub files: u64,
    /// Total uncompressed bytes verified.
    pub bytes: u64,
}

/// Archive-level statistics derived from validated 7z metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SevenZInfo {
    /// Number of entries (files, directories and symbolic links).
    pub entries: u64,
    /// Number of regular files.
    pub files: u64,
    /// Number of directories.
    pub directories: u64,
    /// Number of symbolic links.
    pub symlinks: u64,
    /// Sum of declared regular-file sizes.
    pub file_bytes: u64,
}

/// A validated 7z entry.
///
/// Instances are produced only after the archive header has passed the method,
/// name, attribute, duplicate and limit checks. The path is already normalized
/// through `SafePath`; the display name is escaped separately for output.
#[derive(Debug, Clone)]
pub struct SevenZEntry {
    /// Decoded Unicode name as stored by the 7z container.
    name: String,
    /// Normalized destination path validated for the current host.
    path: SafePath,
    /// Regular file, directory or symbolic link; special entries never reach here.
    kind: EntryKind,
    /// Declared uncompressed payload size (zero for directories).
    size: u64,
    /// Last modification time when present and representable.
    modified: Option<TarTime>,
    /// Unix permission bits from the high 16 attribute bits, when present.
    unix_mode: Option<u32>,
    /// Whether the link is encoded as a Windows reparse-point payload rather
    /// than a Unix mode `0120000` entry with target bytes.
    reparse: bool,
}

impl SevenZEntry {
    /// Returns the raw decoded archive name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns a terminal-safe display form (control characters escaped).
    pub fn display_name(&self) -> String {
        escape_display(&self.name)
    }

    /// Returns the validated destination path.
    pub fn safe_path(&self) -> &SafePath {
        &self.path
    }

    /// Returns whether this is a regular file or directory.
    pub const fn kind(&self) -> EntryKind {
        self.kind
    }

    /// Returns the declared uncompressed size.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns the decoded modification time, when present and representable.
    pub const fn modified(&self) -> Option<TarTime> {
        self.modified
    }

    /// Returns Unix permission/type bits when stored by a Unix producer.
    pub const fn unix_mode(&self) -> Option<u32> {
        self.unix_mode
    }

    /// Returns whether a symbolic link uses Windows reparse-point payload bytes.
    pub fn is_reparse_symlink(&self) -> bool {
        self.kind == EntryKind::Symlink && self.reparse
    }
}

/// An opened 7z archive with validated, pre-indexed entries.
///
/// Header parsing validates methods, attributes, names and limits before the
/// reader is constructed. `test` decodes every entry and checks declared CRCs;
/// `extract` streams entries through the shared temporary-file/commit layer.
pub struct SevenZArchive<R: Read + Seek> {
    /// Decoder owning the source and the validated `Archive`.
    reader: ArchiveReader<R>,
    /// Validated entries in the archive's file order.
    entries: Vec<SevenZEntry>,
    /// Lookup by decoded name for callbacks that receive `ArchiveEntry` by value.
    by_name: HashMap<String, usize>,
    /// Whether any folder contains the AES-256/SHA-256 coder.
    ///
    /// Header encryption is handled while opening: an empty password fails
    /// before this value is observable. This flag is therefore specifically
    /// about payload decryption, which lets `list`/`info` succeed for
    /// content-only encryption while `test`/`extract` can ask for a password.
    encrypted_content: bool,
    /// Whether a non-empty password was supplied when opening.
    ///
    /// Used only to distinguish missing-password failures from a supplied
    /// password that failed to decode encrypted payloads. The password itself
    /// remains inside the backend reader and is not retained here.
    password_present: bool,
    /// Resource limits captured at open time for lazy symlink-target checks.
    limits: Limits,
}

impl<R: Read + Seek> SevenZArchive<R> {
    /// Opens and validates a 7z archive without writing any output.
    ///
    /// The header is parsed with the shared memory budget (`Limits::max_memory_bytes`)
    /// before entries are decoded. The coder whitelist, encryption rules, link
    /// and name rules, entry/size/path limits and duplicate checks are applied
    /// before returning. Decoding is configured single-threaded.
    pub fn open(reader: R, limits: &Limits) -> Result<Self, RnError> {
        Self::open_with_password(reader, &Password::empty(), limits)
    }

    /// Opens and validates a 7z archive with an explicit password.
    ///
    /// The password is only needed for encrypted headers or encrypted
    /// content; an empty password is valid for unencrypted archives. A
    /// password that cannot decrypt the header maps to `bad-password`, while a
    /// missing password for an encrypted header maps to `password-required`.
    /// Content-only encryption can be opened with an empty password so that
    /// metadata-only commands succeed; decoded payloads then require the real
    /// password.
    pub fn open_with_password(
        mut reader: R,
        password: &Password,
        limits: &Limits,
    ) -> Result<Self, RnError> {
        let memory_limit_kb = usize::try_from(limits.max_memory_bytes / 1024).unwrap_or(usize::MAX);
        let archive = Archive::read_with_memory_limit(&mut reader, password, memory_limit_kb)
            .map_err(map_sevenz_error)?;
        let (entries, encrypted_content) = validate_archive(&archive, limits)?;
        let mut by_name = HashMap::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            if by_name.insert(entry.name.clone(), index).is_some() {
                return Err(policy_error("duplicate 7z entry name"));
            }
        }
        let mut archive_reader = ArchiveReader::from_archive(archive, reader, password.clone());
        archive_reader.set_thread_count(1);
        Ok(Self {
            reader: archive_reader,
            entries,
            by_name,
            encrypted_content,
            password_present: !password.is_empty(),
            limits: *limits,
        })
    }

    /// Returns whether decoded payloads require the archive's password.
    ///
    /// This is false for unencrypted archives and for content-only archives
    /// whose names are visible; a header-encrypted archive cannot be opened
    /// without a password at all, so the flag describes payload coders only.
    pub const fn requires_password_for_content(&self) -> bool {
        self.encrypted_content
    }

    /// Returns the validated entries in archive order.
    pub fn entries(&self) -> &[SevenZEntry] {
        &self.entries
    }

    /// Returns archive-level statistics from validated entries.
    pub fn info(&self) -> SevenZInfo {
        let files = self
            .entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::File)
            .count() as u64;
        let directories = self
            .entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::Directory)
            .count() as u64;
        let symlinks = self
            .entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::Symlink)
            .count() as u64;
        let file_bytes = self
            .entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::File)
            .fold(0_u64, |total, entry| total.saturating_add(entry.size));
        SevenZInfo {
            entries: self.entries.len() as u64,
            files,
            directories,
            symlinks,
            file_bytes,
        }
    }

    /// Decodes every entry without writing files, checking CRCs and limits.
    pub fn test(&mut self, cancel: &CancelToken) -> Result<SevenZTestSummary, RnError> {
        let mut options = TestOptions::new();
        self.test_with_options(&mut options, cancel)
    }

    /// Decodes selected entries and checks their declared CRCs, with progress.
    ///
    /// 7z solid folders require draining unselected entries too; they are
    /// decoded to `io::sink()` and counted only when selected. A skipped
    /// entry is never exposed as verified bytes.
    pub fn test_with_options(
        &mut self,
        options: &mut TestOptions<'_>,
        cancel: &CancelToken,
    ) -> Result<SevenZTestSummary, RnError> {
        let Self {
            reader,
            entries,
            by_name,
            encrypted_content,
            password_present,
            limits,
            ..
        } = self;
        let mut files = 0_u64;
        let mut bytes = 0_u64;
        let mut processed = 0_u64;
        let mut failure: Option<RnError> = None;
        let selected: Vec<&SevenZEntry> = entries
            .iter()
            .filter(|entry| options.selection.matches(entry.path.as_path()))
            .collect();
        let total_entries = u64::try_from(selected.len()).ok();
        let total_bytes = selected
            .iter()
            .filter(|entry| entry.kind == EntryKind::File)
            .try_fold(0_u64, |total, entry| total.checked_add(entry.size));
        options.emit_started(total_entries, total_bytes);
        let result = reader.for_each_entries(|archive_entry, entry_reader| {
            let Some(&index) = by_name.get(&archive_entry.name) else {
                failure = Some(internal_error("7z entry is missing from validated index"));
                return Err(callback_abort());
            };
            let entry = &entries[index];
            if !options.selection.matches(entry.path.as_path()) {
                let mut sink = io::sink();
                if let Err(error) = drain_entry(entry_reader, entry.size, &mut sink, cancel)
                    .map_err(|error| {
                        map_encrypted_decode_error(error, *encrypted_content, *password_present)
                    })
                {
                    failure = Some(incomplete_extraction(error, files));
                    return Err(callback_abort());
                }
                return Ok(true);
            }
            let event_index = processed;
            options.emit_entry_started(event_index, entry.path.as_path(), entry.kind);
            if entry.kind == EntryKind::Directory {
                options.emit_entry_finished(event_index, entry.path.as_path(), entry.kind, 0);
                processed = processed.saturating_add(1);
                return Ok(true);
            }
            if entry.kind == EntryKind::Symlink {
                let mut payload = Vec::new();
                let result =
                    drain_entry(entry_reader, entry.size, &mut payload, cancel).map_err(|error| {
                        map_encrypted_decode_error(error, *encrypted_content, *password_present)
                    });
                match result.and_then(|_| read_7z_symlink_target(entry, &payload, limits)) {
                    Ok(_) => {
                        options.emit_entry_finished(
                            event_index,
                            entry.path.as_path(),
                            entry.kind,
                            0,
                        );
                        processed = processed.saturating_add(1);
                        Ok(true)
                    }
                    Err(error) => {
                        failure = Some(error);
                        Err(callback_abort())
                    }
                }
            } else {
                let mut sink = io::sink();
                match drain_entry(entry_reader, entry.size, &mut sink, cancel).map_err(|error| {
                    map_encrypted_decode_error(error, *encrypted_content, *password_present)
                }) {
                    Ok(written) => {
                        files = files.saturating_add(1);
                        bytes = bytes.saturating_add(written);
                        options.emit_entry_finished(
                            event_index,
                            entry.path.as_path(),
                            entry.kind,
                            written,
                        );
                        processed = processed.saturating_add(1);
                        Ok(true)
                    }
                    Err(error) => {
                        failure = Some(error);
                        Err(callback_abort())
                    }
                }
            }
        });
        if let Some(error) = failure {
            return Err(error);
        }
        result.map_err(map_sevenz_error).map_err(|error| {
            map_encrypted_decode_error(error, *encrypted_content, *password_present)
        })?;
        options.emit_finished(processed);
        Ok(SevenZTestSummary { files, bytes })
    }

    /// Extracts entries into an existing confined directory.
    ///
    /// Files use `PendingFile` and are committed only after full size/CRC
    /// validation. A failure after a file committed returns the original code
    /// with an explicit incomplete-extraction message; directories are created
    /// with the shared no-follow confinement.
    pub fn extract(
        &mut self,
        target: &TargetDir,
        overwrite: bool,
        cancel: &CancelToken,
    ) -> Result<SevenZExtractSummary, RnError> {
        let mut options = ExtractOptions::from_overwrite(overwrite);
        self.extract_with_options(target, &mut options, cancel)
    }

    /// Extracts selected entries with progress and destination-conflict policy.
    ///
    /// 7z's solid folders require every entry in the folder to be decoded even
    /// when it is not selected or is skipped by conflict handling. Unselected
    /// entries are drained to `io::sink()` without destination writes, which
    /// also preserves the backend's CRC validation. A selected entry that is
    /// skipped by conflict policy still consumes its decoded payload and emits
    /// a finished event with zero committed bytes.
    pub fn extract_with_options(
        &mut self,
        target: &TargetDir,
        options: &mut ExtractOptions<'_>,
        cancel: &CancelToken,
    ) -> Result<SevenZExtractSummary, RnError> {
        let Self {
            reader,
            entries,
            by_name,
            encrypted_content,
            password_present,
            limits,
            ..
        } = self;
        let mut files = 0_u64;
        let mut bytes = 0_u64;
        let mut processed = 0_u64;
        let mut failure: Option<RnError> = None;
        let mut pending_symlinks: Vec<(&SevenZEntry, SafePath, u64)> = Vec::new();
        let selected: Vec<&SevenZEntry> = entries
            .iter()
            .filter(|entry| options.selection.matches(entry.path.as_path()))
            .collect();
        let total_entries = u64::try_from(selected.len()).ok();
        let total_bytes = selected
            .iter()
            .filter(|entry| entry.kind == EntryKind::File)
            .try_fold(0_u64, |total, entry| total.checked_add(entry.size));
        options.emit_started(total_entries, total_bytes);
        let result = reader.for_each_entries(|archive_entry, entry_reader| {
            let Some(&index) = by_name.get(&archive_entry.name) else {
                failure = Some(internal_error("7z entry is missing from validated index"));
                return Err(callback_abort());
            };
            let entry = &entries[index];
            if !options.selection.matches(entry.path.as_path()) {
                let mut sink = io::sink();
                if let Err(error) = drain_entry(entry_reader, entry.size, &mut sink, cancel)
                    .map_err(|error| {
                        map_encrypted_decode_error(error, *encrypted_content, *password_present)
                    })
                {
                    failure = Some(incomplete_extraction(error, files));
                    return Err(callback_abort());
                }
                return Ok(true);
            }
            let result = (|| -> Result<(), RnError> {
                cancel.check()?;
                let event_index = processed;
                options.emit_entry_started(event_index, entry.path.as_path(), entry.kind);
                match entry.kind {
                    EntryKind::Directory => {
                        target.create_dir_all(&entry.path)?;
                        options.emit_entry_finished(
                            event_index,
                            entry.path.as_path(),
                            entry.kind,
                            0,
                        );
                    }
                    EntryKind::File => {
                        let Some(destination) =
                            options.resolve_file_destination(target, &entry.path, entry.kind)?
                        else {
                            let mut sink = io::sink();
                            let _ = drain_entry(entry_reader, entry.size, &mut sink, cancel)
                                .map_err(|error| {
                                    map_encrypted_decode_error(
                                        error,
                                        *encrypted_content,
                                        *password_present,
                                    )
                                })?;
                            options.emit_entry_finished(
                                event_index,
                                entry.path.as_path(),
                                entry.kind,
                                0,
                            );
                            return Ok(());
                        };
                        let mut pending =
                            target.create_file(&destination.path, destination.overwrite)?;
                        let written = drain_entry(entry_reader, entry.size, &mut pending, cancel)
                            .map_err(|error| {
                            map_encrypted_decode_error(error, *encrypted_content, *password_present)
                        })?;
                        apply_metadata(&pending, entry)?;
                        pending.commit()?;
                        files = files.saturating_add(1);
                        bytes = bytes.saturating_add(written);
                        options.emit_entry_finished(
                            event_index,
                            entry.path.as_path(),
                            entry.kind,
                            written,
                        );
                    }
                    EntryKind::Symlink => {
                        let mut payload = Vec::new();
                        let _ = drain_entry(entry_reader, entry.size, &mut payload, cancel)
                            .map_err(|error| {
                                map_encrypted_decode_error(
                                    error,
                                    *encrypted_content,
                                    *password_present,
                                )
                            })?;
                        let link_target = read_7z_symlink_target(entry, &payload, limits)?;
                        pending_symlinks.push((entry, link_target, event_index));
                    }
                }
                processed = processed.saturating_add(1);
                Ok(())
            })();
            match result {
                Ok(()) => Ok(true),
                Err(error) => {
                    failure = Some(incomplete_extraction(error, files));
                    Err(callback_abort())
                }
            }
        });
        if let Some(error) = failure {
            return Err(error);
        }
        if result.is_ok() {
            for (entry, link_target, event_index) in pending_symlinks {
                let pending_result = (|| -> Result<(), RnError> {
                    let Some(destination) = options.resolve_file_destination(
                        target,
                        &entry.path,
                        EntryKind::Symlink,
                    )?
                    else {
                        options.emit_entry_started(
                            event_index,
                            entry.path.as_path(),
                            EntryKind::Symlink,
                        );
                        options.emit_entry_finished(
                            event_index,
                            entry.path.as_path(),
                            EntryKind::Symlink,
                            0,
                        );
                        return Ok(());
                    };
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
                                    "Windows 7z symbolic-link target type is unavailable or not a file/directory",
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
                    options.emit_entry_started(
                        event_index,
                        entry.path.as_path(),
                        EntryKind::Symlink,
                    );
                    options.emit_entry_finished(
                        event_index,
                        entry.path.as_path(),
                        EntryKind::Symlink,
                        0,
                    );
                    Ok(())
                })();
                if let Err(error) = pending_result {
                    return Err(incomplete_extraction(error, files));
                }
            }
        }
        match result {
            Ok(()) => {
                for entry in entries.iter() {
                    if entry.kind != EntryKind::Directory
                        || !options.selection.matches(entry.path.as_path())
                    {
                        continue;
                    }
                    let Some(modified) = entry.modified.and_then(TarTime::to_system_time) else {
                        continue;
                    };
                    if let Err(error) = target.set_dir_modified_time(&entry.path, modified) {
                        return Err(incomplete_extraction(error.into(), files));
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
                        return Err(incomplete_extraction(error.into(), files));
                    }
                }
                options.emit_finished(processed);
                Ok(SevenZExtractSummary { files, bytes })
            }
            Err(error) => Err(incomplete_extraction(
                map_encrypted_decode_error(
                    map_sevenz_error(error),
                    *encrypted_content,
                    *password_present,
                ),
                files,
            )),
        }
    }
}

/// Validates all header metadata and converts entries into safe paths.
fn validate_archive(
    archive: &Archive,
    limits: &Limits,
) -> Result<(Vec<SevenZEntry>, bool), RnError> {
    let entries_count =
        u64::try_from(archive.files.len()).map_err(|_| limit_error("7z entry count overflows"))?;
    if entries_count > limits.max_entries {
        return Err(limit_error("7z entry count exceeds limit"));
    }
    let mut encrypted_content = false;
    for block in &archive.blocks {
        for coder in &block.coders {
            let id = coder.encoder_method_id();
            if id == EncoderMethod::ID_AES256_SHA256 {
                encrypted_content = true;
            }
            if !ALLOWED_CODER_IDS.contains(&id) {
                return Err(unsupported_method(format!(
                    "7z coder is not supported: {}",
                    method_id_hex(id)
                )));
            }
        }
    }
    let mut entries = Vec::with_capacity(archive.files.len());
    let mut seen_paths = HashSet::new();
    let mut total_size = 0_u64;
    for archive_entry in &archive.files {
        if archive_entry.is_anti_item {
            return Err(unsupported_feature("7z anti-items are not supported"));
        }
        let (path, kind, unix_mode, reparse) = validate_entry(archive_entry, limits)?;
        let size = archive_entry.size;
        limits.check_entry_size(size)?;
        if kind == EntryKind::Symlink {
            limits.check_path(size, 1)?;
        }
        if kind == EntryKind::File {
            total_size = total_size
                .checked_add(size)
                .ok_or_else(|| limit_error("total 7z uncompressed size overflows"))?;
            limits.check_total_size(total_size)?;
        }
        if !seen_paths.insert(path.as_path().to_path_buf()) {
            return Err(policy_error("duplicate 7z entry path"));
        }
        let modified = if archive_entry.has_last_modified_date {
            nt_time_to_tar_time(archive_entry.last_modified_date)
        } else {
            None
        };
        entries.push(SevenZEntry {
            name: archive_entry.name.clone(),
            path,
            kind,
            size,
            modified,
            unix_mode,
            reparse,
        });
    }
    Ok((entries, encrypted_content))
}

/// Validates one 7z entry name, file type and Unix/Windows attributes.
fn validate_entry(
    entry: &ArchiveEntry,
    limits: &Limits,
) -> Result<(SafePath, EntryKind, Option<u32>, bool), RnError> {
    let name = entry.name.as_str();
    if name.is_empty()
        || name.contains('\\')
        || name.contains('\0')
        || name.chars().any(char::is_control)
    {
        return Err(policy_error(
            "7z entry name contains a forbidden separator, control character or NUL",
        ));
    }
    let trimmed = if let Some(without_slash) = name.strip_suffix('/') {
        if !entry.is_directory {
            return Err(policy_error("7z file entry name ends with a slash"));
        }
        without_slash
    } else {
        name
    };
    if trimmed.is_empty() {
        return Err(policy_error("7z entry name must not be empty"));
    }

    let mut unix_mode = None;
    let mut reparse = false;
    let mut unix_symlink = false;
    if entry.has_windows_attributes {
        let attributes = entry.windows_attributes;
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            reparse = true;
        }
        if attributes & 0x8000 != 0 {
            let mode = (attributes >> 16) & 0xFFFF;
            if mode != 0 {
                let file_type = mode & 0o170000;
                if file_type == 0o120000 {
                    if reparse {
                        return Err(policy_error(
                            "7z entry has conflicting symbolic-link encodings",
                        ));
                    }
                    unix_symlink = true;
                } else if file_type != 0 && file_type != 0o100000 && file_type != 0o040000 {
                    return Err(policy_error("special-file 7z entries are not supported"));
                }
                let unix_directory = file_type == 0o040000;
                if (file_type == 0o120000 && entry.is_directory)
                    || (file_type == 0o100000 && entry.is_directory)
                    || (unix_directory && !entry.is_directory)
                {
                    return Err(policy_error("7z entry kind conflicts with its Unix mode"));
                }
                unix_mode = Some(mode);
            }
        }
        if attributes & 0x10 != 0 && !entry.is_directory {
            return Err(policy_error(
                "7z entry kind conflicts with its directory attribute",
            ));
        }
    }
    if unix_symlink && entry.is_directory {
        return Err(policy_error(
            "7z symbolic-link entry is marked as a directory",
        ));
    }

    let path = SafePath::parse(Path::new(trimmed))?;
    limits.check_name_bytes(name.len() as u64)?;
    limits.check_path(
        path.as_path().to_string_lossy().len() as u64,
        path.component_count(),
    )?;
    Ok((
        path,
        if reparse || unix_symlink {
            EntryKind::Symlink
        } else if entry.is_directory {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
        unix_mode,
        reparse,
    ))
}

/// Creates a 7z archive without encryption through the shared output layer.
///
/// This is the compatibility wrapper around
/// [`create_sevenz_file_with_password`] with no password. Per-file blocks are
/// the default; `--solid` and `--7z-filter` are opt-in through the options.
pub fn create_sevenz_file(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &SevenZCreateOptions,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZCreateSummary, RnError> {
    create_sevenz_file_with_password(
        output_path,
        inputs,
        overwrite,
        options,
        None,
        cancel,
        limits,
    )
}

/// Creates a 7z archive, optionally with AES-256 content encryption.
///
/// `password` is a secret handled separately from the serializable options:
/// it is never stored in [`SevenZCreateOptions`], which is safe to log or
/// compare. A non-empty password adds an AES-256/SHA-256 coder as the first
/// coder in the chain so payloads are compressed (and filtered) before being
/// encrypted. Header encryption is opt-in through
/// [`SevenZCreateOptions::encrypt_headers`] and requires the same password.
///
/// Each source file is reopened and checked against its collection snapshot
/// before and after the payload is consumed. Encoder memory is estimated before
/// opening the output; over-budget levels fail with `limit-exceeded`.
fn write_sevenz_archive(
    output: &mut PendingFile,
    sources: &[SourceEntry],
    options: &SevenZCreateOptions,
    password: Option<&Password>,
    content_methods: Vec<EncoderConfiguration>,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
) -> Result<SevenZCreateSummary, RnError> {
    output.truncate(0)?;
    output.seek(SeekFrom::Start(0))?;
    let mut entries = 0_u64;
    let mut file_bytes = 0_u64;
    let total_entries = u64::try_from(sources.len()).ok();
    let total_bytes = sources
        .iter()
        .filter(|source| source.kind == EntryKind::File)
        .try_fold(0_u64, |total, source| total.checked_add(source.size));
    control.emit_started(total_entries, total_bytes);
    {
        let mut writer = ArchiveWriter::new(&mut *output)
            .map_err(|error| sevenz_write_error("failed to create 7z archive", error))?;
        writer.set_encrypt_header(
            options.encrypt_headers && password.is_some_and(|password| !password.is_empty()),
        );
        writer.set_content_methods(content_methods);

        // Solid mode uses one 7z folder for all payloads. The backend API takes
        // a homogeneous reader type; `SolidSourceReader` supplies verified file
        // readers and empty readers for directory entries, which carry no
        // payload. A directory-only tree has no solid benefit and falls back
        // to the ordinary per-entry loop, avoiding an empty packed block.
        let use_solid =
            options.solid && sources.iter().any(|source| source.kind == EntryKind::File);
        if use_solid {
            let mut solid_entries = Vec::with_capacity(sources.len());
            let mut solid_readers = Vec::with_capacity(sources.len());
            for (index, source) in sources.iter().enumerate() {
                cancel.check()?;
                let index =
                    u64::try_from(index).map_err(|_| limit_error("7z entry index overflows"))?;
                control.emit_entry_started(index, Path::new(&source.stored_path), source.kind);
                let archive_entry = source_to_archive_entry(source, options.reproducible);
                match source.kind {
                    EntryKind::Directory => {
                        solid_entries.push(archive_entry);
                        solid_readers
                            .push(SourceReader::new(SolidSourceReader::Directory(io::empty())));
                    }
                    EntryKind::File => {
                        solid_entries.push(archive_entry);
                        solid_readers.push(SourceReader::new(SolidSourceReader::File(
                            VerifiedSourceReader::new(source, cancel)?,
                        )));
                        file_bytes = file_bytes
                            .checked_add(source.size)
                            .ok_or_else(|| limit_error("7z total file size overflows"))?;
                    }
                    EntryKind::Symlink => {
                        return Err(policy_error("7z creation does not support symbolic links"));
                    }
                }
                entries = entries
                    .checked_add(1)
                    .ok_or_else(|| limit_error("7z entry count overflows"))?;
                control.emit_entry_finished(
                    index,
                    Path::new(&source.stored_path),
                    source.kind,
                    if source.kind == EntryKind::File {
                        source.size
                    } else {
                        0
                    },
                );
            }
            writer
                .push_archive_entries(solid_entries, solid_readers)
                .map_err(|error| {
                    if cancel.is_cancelled() {
                        RnError::new(ErrorCode::Interrupted, "operation cancelled")
                    } else {
                        sevenz_write_error("failed to write solid 7z block", error)
                    }
                })?;
        } else {
            for (index, source) in sources.iter().enumerate() {
                cancel.check()?;
                let index =
                    u64::try_from(index).map_err(|_| limit_error("7z entry index overflows"))?;
                control.emit_entry_started(index, Path::new(&source.stored_path), source.kind);
                let archive_entry = source_to_archive_entry(source, options.reproducible);
                match source.kind {
                    EntryKind::Directory => {
                        writer
                            .push_archive_entry(archive_entry, None::<io::Empty>)
                            .map_err(|error| {
                                sevenz_write_error("failed to add 7z directory", error)
                            })?;
                    }
                    EntryKind::File => {
                        let reader = VerifiedSourceReader::new(source, cancel)?;
                        writer
                            .push_archive_entry(archive_entry, Some(reader))
                            .map_err(|error| {
                                if cancel.is_cancelled() {
                                    RnError::new(ErrorCode::Interrupted, "operation cancelled")
                                } else {
                                    sevenz_write_error("failed to add 7z file", error)
                                }
                            })?;
                        file_bytes = file_bytes
                            .checked_add(source.size)
                            .ok_or_else(|| limit_error("7z total file size overflows"))?;
                    }
                    EntryKind::Symlink => {
                        return Err(policy_error("7z creation does not support symbolic links"));
                    }
                }
                entries = entries
                    .checked_add(1)
                    .ok_or_else(|| limit_error("7z entry count overflows"))?;
                control.emit_entry_finished(
                    index,
                    Path::new(&source.stored_path),
                    source.kind,
                    if source.kind == EntryKind::File {
                        source.size
                    } else {
                        0
                    },
                );
            }
        }
        writer
            .finish()
            .map_err(|error| io_failure("failed to finish 7z archive", error))?;
    }
    control.emit_finished(entries);
    Ok(SevenZCreateSummary {
        entries,
        file_bytes,
    })
}

/// Validates 7z creation options and builds the compressor/filter chain.
///
/// This shared preflight runs before opening any output or scratch file, so
/// invalid levels, repeated filters, invalid encryption combinations and
/// memory-budget failures never allocate a destination. Both single-file and
/// multi-volume creation call it exactly once.
fn validate_sevenz_create(
    options: &SevenZCreateOptions,
    password: Option<&Password>,
    limits: &Limits,
) -> Result<Vec<EncoderConfiguration>, RnError> {
    if options.level > 9 {
        return Err(RnError::usage(
            "7z compression level must be between 0 and 9",
        ));
    }
    if options.encrypt_headers && password.is_none_or(Password::is_empty) {
        return Err(password_required(
            "7z header encryption requires a non-empty password",
        ));
    }
    if options.reproducible && password.is_some_and(|password| !password.is_empty()) {
        return Err(RnError::usage(
            "--reproducible cannot be combined with 7z encryption because AES salt/IV are random",
        ));
    }
    // A repeated filter would produce a redundant coder chain and makes the
    // intended order ambiguous; reject it as a usage error. The filter list is
    // small (bounded by the enum), so a linear duplicate check is sufficient.
    for (index, filter) in options.filters.iter().enumerate() {
        if options.filters[..index].contains(filter) {
            return Err(RnError::usage(
                "the same --7z-filter may only be specified once",
            ));
        }
    }
    if !(1..=256).contains(&options.threads) {
        return Err(RnError::usage(
            "7z worker threads must be between 1 and 256",
        ));
    }
    if options.threads > 1 && (options.codec != SevenZCodec::Lzma2 || options.level == 0) {
        return Err(RnError::usage(
            "--threads for 7z applies only to LZMA2 compression with level 1..=9",
        ));
    }
    if options.lzma_dict_size.is_some()
        && !matches!(options.codec, SevenZCodec::Lzma2 | SevenZCodec::Lzma)
    {
        return Err(RnError::usage(
            "--7z-dict-size only applies to the LZMA/LZMA2 codecs",
        ));
    }
    if (options.ppmd_order.is_some() || options.ppmd_memory.is_some())
        && options.codec != SevenZCodec::Ppmd
    {
        return Err(RnError::usage(
            "--7z-ppmd-order and --7z-ppmd-memory only apply to the PPMd codec",
        ));
    }
    if let Some(dict_size) = options.lzma_dict_size
        && !(DICT_SIZE_MIN..=DICT_SIZE_MAX).contains(&dict_size)
    {
        return Err(RnError::usage(
            "7z LZMA/LZMA2 dictionary size is outside the supported range",
        ));
    }
    if let Some(order) = options.ppmd_order
        && !(2..=64).contains(&order)
    {
        return Err(RnError::usage("7z PPMd order must be between 2 and 64"));
    }
    if let Some(memory) = options.ppmd_memory
        && memory < 2048
    {
        return Err(RnError::usage("7z PPMd memory must be at least 2048 bytes"));
    }
    let mut content_methods = sevenz_content_methods(options, limits)?;
    if let Some(password) = password.filter(|password| !password.is_empty()) {
        // The backend's own encrypted writer uses [AES, compressor]; adding
        // AES at the front keeps the destination-facing coder first. With
        // filters the effective data flow is filter -> compressor -> AES.
        content_methods.insert(0, AesEncoderOptions::new(password.clone()).into());
    }
    Ok(content_methods)
}

/// Creates a single-file 7z archive, optionally encrypted.
pub fn create_sevenz_file_with_password(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &SevenZCreateOptions,
    password: Option<&Password>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZCreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_sevenz_file_with_control(
        output_path,
        inputs,
        overwrite,
        options,
        password,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a 7z file with optional progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_sevenz_file_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &SevenZCreateOptions,
    password: Option<&Password>,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZCreateSummary, RnError> {
    let requested = control.encrypt || options.encrypt_headers;
    let resolved_password = match password {
        Some(password) if !password.is_empty() => Some(password.clone()),
        _ => control
            .request_provider_password(output_path, requested)?
            .map(|password| Password::from(password.as_str())),
    };
    let content_methods = validate_sevenz_create(options, resolved_password.as_ref(), limits)?;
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
    let summary = write_sevenz_archive(
        &mut pending,
        &sources,
        options,
        resolved_password.as_ref(),
        content_methods,
        control,
        cancel,
    )?;
    pending.commit()?;
    Ok(summary)
}

/// Creates a raw 7-Zip-style multi-volume 7z archive.
///
/// The complete archive is first written to a hidden scratch file (all
/// compression, solid/filter, encryption and header-encryption logic remains
/// identical), then split into `<output>.001`, `.002`, ... at exactly
/// `volume_size` bytes except the final volume. The scratch file is never
/// published. Volume files are created/committed through `TargetDir`; a late
/// commit failure is per-volume rather than a whole-set transaction.
#[allow(clippy::too_many_arguments)]
pub fn create_sevenz_volumes_with_password(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &SevenZCreateOptions,
    password: Option<&Password>,
    volume_size: u64,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZCreateSummary, RnError> {
    let mut control = CreateControl::new();
    create_sevenz_volumes_with_control(
        output_path,
        inputs,
        overwrite,
        options,
        password,
        volume_size,
        &mut control,
        cancel,
        limits,
    )
}

/// Creates a 7z volume set with optional progress reporting.
#[allow(clippy::too_many_arguments)]
pub fn create_sevenz_volumes_with_control(
    output_path: &Path,
    inputs: &[PathBuf],
    overwrite: bool,
    options: &SevenZCreateOptions,
    password: Option<&Password>,
    volume_size: u64,
    control: &mut CreateControl<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZCreateSummary, RnError> {
    let requested = control.encrypt || options.encrypt_headers;
    let resolved_password = match password {
        Some(password) if !password.is_empty() => Some(password.clone()),
        _ => control
            .request_provider_password(output_path, requested)?
            .map(|password| Password::from(password.as_str())),
    };
    let content_methods = validate_sevenz_create(options, resolved_password.as_ref(), limits)?;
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
    let summary = write_sevenz_archive(
        &mut scratch,
        &sources,
        options,
        resolved_password.as_ref(),
        content_methods,
        control,
        cancel,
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

/// Builds the compressor/filter chain and checks the encoder memory estimate.
///
/// `methods[0]` is the compressor (COPY or LZMA2 with the fixed 16 MiB
/// dictionary); the optional filters follow in reverse data-flow order. The
/// backend's `create_writer` wraps each latter method around the previous
/// output, so reversing the user-facing list makes the first listed filter run
/// first. The header convention is coder 0 = innermost compressor and the
/// final coder = main output coder, matching `sevenz-rust2`'s own encoder
/// layout and its decoder's bind-pair walk.
fn sevenz_content_methods(
    options: &SevenZCreateOptions,
    limits: &Limits,
) -> Result<Vec<EncoderConfiguration>, RnError> {
    let compressor = match options.codec {
        SevenZCodec::Lzma2 => {
            if options.level == 0 {
                EncoderConfiguration::new(EncoderMethod::COPY)
            } else {
                let dict_size = options.lzma_dict_size.unwrap_or(SEVENZ_DICTIONARY_BYTES);
                let threads = options.threads;
                let mut estimate = LzmaOptions::with_preset(u32::from(options.level));
                estimate.dict_size = dict_size;
                let memory_bytes = u64::from(estimate.get_memory_usage())
                    .checked_mul(u64::from(threads))
                    .and_then(|bytes| bytes.checked_mul(1024))
                    .and_then(|bytes| bytes.checked_add(SEVENZ_WRAPPER_OVERHEAD_BYTES))
                    .ok_or_else(|| limit_error("7z encoder memory estimate overflows"))?;
                limits.check_memory(memory_bytes)?;
                let mut lzma2 = if threads > 1 {
                    Lzma2Options::from_level_mt(
                        u32::from(options.level),
                        threads,
                        u64::from(dict_size),
                    )
                } else {
                    Lzma2Options::from_level(u32::from(options.level))
                };
                lzma2.set_dictionary_size(dict_size);
                lzma2.into()
            }
        }
        SevenZCodec::Lzma => {
            let dict_size = options.lzma_dict_size.unwrap_or(SEVENZ_DICTIONARY_BYTES);
            let mut estimate = LzmaOptions::with_preset(u32::from(options.level));
            estimate.dict_size = dict_size;
            let memory_bytes = u64::from(estimate.get_memory_usage())
                .checked_mul(1024)
                .and_then(|bytes| bytes.checked_add(SEVENZ_WRAPPER_OVERHEAD_BYTES))
                .ok_or_else(|| limit_error("7z LZMA encoder memory estimate overflows"))?;
            limits.check_memory(memory_bytes)?;
            let mut lzma = SevenZLzmaOptions::from_level(u32::from(options.level));
            lzma.set_dictionary_size(dict_size);
            lzma.into()
        }
        SevenZCodec::Bzip2 => {
            // BZip2 has legal block levels 1..=9; level 0 is mapped to 1 just
            // like the tar.bz2 profile rather than passing an invalid value.
            Bzip2Options::from_level(u32::from(options.level.max(1))).into()
        }
        SevenZCodec::Deflate => DeflateOptions::from_level(u32::from(options.level)).into(),
        SevenZCodec::Ppmd => {
            // PPMd's backend preset at level N uses order ORDERS[N] and
            // 1 << (N + 19) bytes of model memory. Explicit order/memory
            // override only that component; the shared budget is checked
            // before output is opened. Level 0 maps to level 1 like BZip2.
            const ORDERS: [u32; 10] = [3, 4, 4, 5, 5, 6, 8, 16, 24, 32];
            let ppm_level = u32::from(options.level.max(1));
            let ppm_memory = 1_u64
                .checked_shl(ppm_level + 19)
                .ok_or_else(|| limit_error("PPMd memory estimate overflows"))?;
            let order = options.ppmd_order.unwrap_or(ORDERS[ppm_level as usize]);
            let memory = options.ppmd_memory.map(u64::from).unwrap_or(ppm_memory);
            let memory_bytes = memory
                .checked_add(SEVENZ_WRAPPER_OVERHEAD_BYTES)
                .ok_or_else(|| limit_error("PPMd memory estimate overflows"))?;
            limits.check_memory(memory_bytes)?;
            PpmdOptions::from_order_memory_size(
                order,
                u32::try_from(memory)
                    .map_err(|_| RnError::usage("7z PPMd memory size is too large"))?,
            )
            .into()
        }
    };
    let mut methods = Vec::with_capacity(1 + options.filters.len());
    methods.push(compressor);
    // See the function comment: the backend treats the last method as the
    // folder's main coder, so reverse the data-flow list before appending.
    methods.extend(
        options
            .filters
            .iter()
            .rev()
            .map(|filter| filter.encoder_configuration()),
    );
    Ok(methods)
}

/// Converts one collected source into 7z metadata and a safe platform mode.
fn source_to_archive_entry(source: &SourceEntry, reproducible: bool) -> ArchiveEntry {
    let directory = source.kind == EntryKind::Directory;
    let mut entry = if directory {
        ArchiveEntry::new_directory(&source.stored_path)
    } else {
        ArchiveEntry::new_file(&source.stored_path)
    };
    let modified = if reproducible {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(REPRODUCIBLE_UNIX_SECONDS))
    } else {
        source.modified
    };
    if let Some(time) = modified.and_then(|time| NtTime::try_from(time).ok()) {
        entry.last_modified_date = time;
        entry.has_last_modified_date = true;
    }
    #[cfg(unix)]
    {
        let mut mode = if directory {
            0o040000 | 0o755
        } else {
            0o100000 | if source.executable { 0o755 } else { 0o644 }
        };
        mode &= 0xFFFF;
        entry.has_windows_attributes = true;
        entry.windows_attributes = (if directory { 0x10 } else { 0x20 }) | 0x8000 | (mode << 16);
    }
    #[cfg(not(unix))]
    {
        entry.has_windows_attributes = true;
        entry.windows_attributes = if directory { 0x10 } else { 0x20 };
    }
    entry
}

/// Reopens a collected source and verifies its snapshot before 7z encoding.
///
/// The reader rechecks size/mtime after it reaches EOF so replacement or
/// truncation between collection and writing is reported instead of silently
/// producing a partial archive.
struct VerifiedSourceReader {
    source: SourceEntry,
    file: File,
    read: u64,
    cancel: CancelToken,
}

impl VerifiedSourceReader {
    /// Opens the source and verifies that it still matches the snapshot.
    fn new(source: &SourceEntry, cancel: &CancelToken) -> Result<Self, RnError> {
        let file = File::open(&source.fs_path).map_err(read_failure)?;
        let metadata = file.metadata().map_err(read_failure)?;
        verify_source_snapshot(source, &metadata)?;
        Ok(Self {
            source: source.clone(),
            file,
            read: 0,
            cancel: cancel.clone(),
        })
    }
}

impl Read for VerifiedSourceReader {
    /// Streams source bytes and verifies the snapshot again at EOF.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(io::Error::other("7z creation cancelled"));
        }
        let count = self.file.read(buffer)?;
        if count != 0 {
            self.read = self
                .read
                .checked_add(count as u64)
                .ok_or_else(|| io::Error::other("source size counter overflows"))?;
            if self.read > self.source.size {
                return Err(io::Error::other("source file grew while archiving"));
            }
            return Ok(count);
        }
        let metadata = self.file.metadata()?;
        verify_source_after_read(&self.source, &metadata, self.read)
            .map_err(|error| io::Error::other(error.message().to_owned()))?;
        Ok(0)
    }
}

/// Homogeneous reader type for one solid 7z block.
///
/// `sevenz_rust2::ArchiveWriter::push_archive_entries` requires every entry in
/// a solid block to expose the same reader type. Regular files keep their
/// snapshot-checking/cancellation reader; directory entries carry no payload
/// and use `io::Empty`, which contributes zero bytes to the concatenated solid
/// stream. The `SourceReader` wrapper around this enum still computes the
/// per-substream CRCs needed by the 7z header.
enum SolidSourceReader {
    /// A regular file that revalidates its source snapshot at EOF.
    File(VerifiedSourceReader),
    /// A directory (or another entry with no payload).
    Directory(io::Empty),
}

impl Read for SolidSourceReader {
    /// Forwards to the selected reader; the directory variant is always EOF.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::File(reader) => reader.read(buffer),
            Self::Directory(reader) => reader.read(buffer),
        }
    }
}

/// Checks that a reopened source still matches the collection snapshot.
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

/// Checks source invariants after the complete payload has been consumed.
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

/// Lists all entries of a 7z file after validating its header.
///
/// Multi-volume input is supplied as the first `.7z.001` path; see
/// [`list_sevenz_volumes_with_password`].
pub fn list_sevenz_file(
    path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<SevenZEntry>, RnError> {
    list_sevenz_file_with_password(path, &Password::empty(), cancel, limits)
}

/// Opens a concatenated 7z volume stream after checking its declared length.
///
/// 7z's start header declares `32 + next_header_offset + next_header_size`
/// bytes for the complete archive. Comparing that with the sum of discovered
/// volume sizes rejects trailing extra volumes before the backend can ignore
/// them. Missing bytes/gaps are rejected by volume discovery first.
fn open_sevenz_volume_archive(
    first: &Path,
    password: &Password,
    limits: &Limits,
) -> Result<SevenZArchive<MultiVolumeReader>, RnError> {
    let mut reader = open_volume_reader(first)?;
    let total = reader.total_len();
    let mut start = [0_u8; 32];
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| io_failure("failed to seek to 7z volume start", error))?;
    reader
        .read_exact(&mut start)
        .map_err(|_| corrupt("7z volume start header is truncated"))?;
    let next_offset = u64::from_le_bytes([
        start[12], start[13], start[14], start[15], start[16], start[17], start[18], start[19],
    ]);
    let next_size = u64::from_le_bytes([
        start[20], start[21], start[22], start[23], start[24], start[25], start[26], start[27],
    ]);
    let declared = 32_u64
        .checked_add(next_offset)
        .and_then(|value| value.checked_add(next_size))
        .ok_or_else(|| corrupt("7z volume declared length overflows"))?;
    if declared != total {
        return Err(corrupt(
            "7z volume total length does not match the archive start header (missing or extra volumes?)",
        ));
    }
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| io_failure("failed to seek to 7z volume start", error))?;
    SevenZArchive::open_with_password(reader, password, limits)
}

/// Lists entries from a `.7z.001` multi-volume set.
pub fn list_sevenz_volumes_with_password(
    first: &Path,
    password: &Password,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<SevenZEntry>, RnError> {
    let archive = open_sevenz_volume_archive(first, password, limits)?;
    cancel.check()?;
    Ok(archive.entries().to_vec())
}

/// Returns archive statistics from a `.7z.001` multi-volume set.
pub fn info_sevenz_volumes_with_password(
    first: &Path,
    password: &Password,
    limits: &Limits,
) -> Result<SevenZInfo, RnError> {
    let archive = open_sevenz_volume_archive(first, password, limits)?;
    Ok(archive.info())
}

/// Tests a `.7z.001` multi-volume set with a password.
pub fn test_sevenz_volumes_with_password(
    first: &Path,
    password: &Password,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZTestSummary, RnError> {
    let mut archive = open_sevenz_volume_archive(first, password, limits)?;
    archive.test(cancel)
}

/// Extracts a `.7z.001` multi-volume set into an existing directory.
pub fn extract_sevenz_volumes_with_password(
    first: &Path,
    password: &Password,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZExtractSummary, RnError> {
    let mut archive = open_sevenz_volume_archive(first, password, limits)?;
    let target = TargetDir::open(destination)?;
    archive.extract(&target, overwrite, cancel)
}

/// Lists a 7z file using an explicit password.
///
/// This is the password-aware variant of [`list_sevenz_file`]. It is used
/// when a header-encrypted archive needs a password to reveal entry names;
/// content-only encryption still lists names without prompting the caller.
pub fn list_sevenz_file_with_password(
    path: &Path,
    password: &Password,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<SevenZEntry>, RnError> {
    let archive = SevenZArchive::open_with_password(open_archive_file(path)?, password, limits)?;
    cancel.check()?;
    Ok(archive.entries().to_vec())
}

/// Lists a 7z file, using the provider only when its header needs a password.
pub fn list_sevenz_file_with_provider(
    path: &Path,
    provider: &mut dyn PasswordProvider,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<SevenZEntry>, RnError> {
    let archive = open_sevenz_with_provider(path, &Password::empty(), Some(provider), limits)?;
    cancel.check()?;
    Ok(archive.entries().to_vec())
}

/// Returns metadata for a 7z file, using the provider only for encrypted headers.
pub fn info_sevenz_file_with_provider(
    path: &Path,
    provider: &mut dyn PasswordProvider,
    limits: &Limits,
) -> Result<SevenZInfo, RnError> {
    let archive = open_sevenz_with_provider(path, &Password::empty(), Some(provider), limits)?;
    Ok(archive.info())
}

/// Lists a `.7z.001` set, using the provider only when its header needs a password.
pub fn list_sevenz_volumes_with_provider(
    first: &Path,
    provider: &mut dyn PasswordProvider,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<Vec<SevenZEntry>, RnError> {
    let archive =
        open_sevenz_volume_with_provider(first, &Password::empty(), Some(provider), limits)?;
    cancel.check()?;
    Ok(archive.entries().to_vec())
}

/// Returns metadata for a `.7z.001` set, using the provider only for encrypted headers.
pub fn info_sevenz_volumes_with_provider(
    first: &Path,
    provider: &mut dyn PasswordProvider,
    limits: &Limits,
) -> Result<SevenZInfo, RnError> {
    let archive =
        open_sevenz_volume_with_provider(first, &Password::empty(), Some(provider), limits)?;
    Ok(archive.info())
}

/// Tests a 7z file by decoding every entry and checking declared CRCs.
pub fn test_sevenz_file(
    path: &Path,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZTestSummary, RnError> {
    test_sevenz_file_with_password(path, &Password::empty(), cancel, limits)
}

/// Tests a 7z file using an explicit password.
///
/// Content-only encrypted archives need the password here even though
/// [`list_sevenz_file`] may succeed with metadata only; wrong passwords map
/// to `bad-password`, and newly decoded bytes are never written to disk.
pub fn test_sevenz_file_with_password(
    path: &Path,
    password: &Password,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZTestSummary, RnError> {
    let mut archive =
        SevenZArchive::open_with_password(open_archive_file(path)?, password, limits)?;
    archive.test(cancel)
}

/// Tests a 7z file with selection/progress/password-provider options.
pub fn test_sevenz_file_with_test_options(
    path: &Path,
    password: &Password,
    test_options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZTestSummary, RnError> {
    let provider = test_options.password_provider.take();
    let mut archive = open_sevenz_with_provider(path, password, provider, limits)?;
    archive.test_with_options(test_options, cancel)
}

/// Tests a `.7z.001` multi-volume set with test options.
pub fn test_sevenz_volumes_with_test_options(
    first: &Path,
    password: &Password,
    test_options: &mut TestOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZTestSummary, RnError> {
    let provider = test_options.password_provider.take();
    let mut archive = open_sevenz_volume_with_provider(first, password, provider, limits)?;
    archive.test_with_options(test_options, cancel)
}

/// Extracts a 7z file into an existing confined directory.
pub fn extract_sevenz_file(
    archive_path: &Path,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZExtractSummary, RnError> {
    extract_sevenz_file_with_password(
        archive_path,
        &Password::empty(),
        destination,
        overwrite,
        cancel,
        limits,
    )
}

/// Extracts a 7z file using an explicit password.
///
/// The destination transaction and overwrite rules are identical to
/// [`extract_sevenz_file`]. A wrong password fails while decoding entries and
/// therefore never publishes a successful-looking extraction.
pub fn extract_sevenz_file_with_password(
    archive_path: &Path,
    password: &Password,
    destination: &Path,
    overwrite: bool,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZExtractSummary, RnError> {
    let mut archive =
        SevenZArchive::open_with_password(open_archive_file(archive_path)?, password, limits)?;
    let target = TargetDir::open(destination)?;
    archive.extract(&target, overwrite, cancel)
}

/// Extracts a 7z file with explicit entry/conflict/progress controls.
pub fn extract_sevenz_file_with_extract_options(
    archive_path: &Path,
    password: &Password,
    destination: &Path,
    extract_options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZExtractSummary, RnError> {
    let provider = extract_options.password_provider.take();
    let mut archive = open_sevenz_with_provider(archive_path, password, provider, limits)?;
    let target = TargetDir::open(destination)?;
    archive.extract_with_options(&target, extract_options, cancel)
}

/// Opens a 7z file, consulting the extraction options' password provider only
/// when the archive actually needs a password.
fn open_sevenz_with_provider(
    archive_path: &Path,
    password: &Password,
    mut provider: Option<&mut dyn PasswordProvider>,
    limits: &Limits,
) -> Result<SevenZArchive<File>, RnError> {
    let mut archive =
        match SevenZArchive::open_with_password(open_archive_file(archive_path)?, password, limits)
        {
            Ok(archive) => archive,
            Err(error)
                if password.is_empty()
                    && matches!(
                        error.code(),
                        ErrorCode::PasswordRequired | ErrorCode::BadPassword
                    ) =>
            {
                let Some(provider) = provider.as_deref_mut() else {
                    return Err(error);
                };
                let provided = provider.provide(&PasswordContext {
                    path: archive_path,
                    purpose: PasswordPurpose::Read,
                })?;
                let provided = Password::from(provided.as_str());
                return SevenZArchive::open_with_password(
                    open_archive_file(archive_path)?,
                    &provided,
                    limits,
                );
            }
            Err(error) => return Err(error),
        };
    if password.is_empty()
        && archive.requires_password_for_content()
        && let Some(provider) = provider.as_mut()
    {
        let provided = provider.provide(&PasswordContext {
            path: archive_path,
            purpose: PasswordPurpose::Read,
        })?;
        archive = SevenZArchive::open_with_password(
            open_archive_file(archive_path)?,
            &Password::from(provided.as_str()),
            limits,
        )?;
    }
    Ok(archive)
}

/// Extracts a `.7z.001` multi-volume set with explicit controls.
pub fn extract_sevenz_volumes_with_extract_options(
    first: &Path,
    password: &Password,
    destination: &Path,
    extract_options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
) -> Result<SevenZExtractSummary, RnError> {
    let provider = extract_options.password_provider.take();
    let mut archive = open_sevenz_volume_with_provider(first, password, provider, limits)?;
    let target = TargetDir::open(destination)?;
    archive.extract_with_options(&target, extract_options, cancel)
}

/// Opens a 7z volume set, consulting the extraction options' password provider
/// only when the archive actually needs a password.
fn open_sevenz_volume_with_provider(
    first: &Path,
    password: &Password,
    mut provider: Option<&mut dyn PasswordProvider>,
    limits: &Limits,
) -> Result<SevenZArchive<MultiVolumeReader>, RnError> {
    let mut archive = match open_sevenz_volume_archive(first, password, limits) {
        Ok(archive) => archive,
        Err(error)
            if password.is_empty()
                && matches!(
                    error.code(),
                    ErrorCode::PasswordRequired | ErrorCode::BadPassword
                ) =>
        {
            let Some(provider) = provider.as_deref_mut() else {
                return Err(error);
            };
            let provided = provider.provide(&PasswordContext {
                path: first,
                purpose: PasswordPurpose::Read,
            })?;
            let provided = Password::from(provided.as_str());
            return open_sevenz_volume_archive(first, &provided, limits);
        }
        Err(error) => return Err(error),
    };
    if password.is_empty()
        && archive.requires_password_for_content()
        && let Some(provider) = provider.as_mut()
    {
        let provided = provider.provide(&PasswordContext {
            path: first,
            purpose: PasswordPurpose::Read,
        })?;
        archive = open_sevenz_volume_archive(first, &Password::from(provided.as_str()), limits)?;
    }
    Ok(archive)
}

/// Opens an archive file with an `io-error` context on failure.
fn open_archive_file(path: &Path) -> Result<File, RnError> {
    File::open(path).map_err(|error| {
        io_failure(
            &format!("failed to open archive '{}'", path.display()),
            error,
        )
    })
}

/// Drains one entry reader into `sink`, enforcing exact declared size and
/// cooperative cancellation.
fn drain_entry(
    reader: &mut dyn Read,
    expected: u64,
    sink: &mut dyn Write,
    cancel: &CancelToken,
) -> Result<u64, RnError> {
    let mut buffer = [0_u8; 64 * 1024];
    let mut written = 0_u64;
    loop {
        cancel.check()?;
        let count = reader
            .read(&mut buffer)
            .map_err(|error| map_sevenz_io_error(error, "failed to read 7z entry"))?;
        if count == 0 {
            break;
        }
        written = written
            .checked_add(count as u64)
            .ok_or_else(|| limit_error("7z extracted byte count overflows"))?;
        if written > expected {
            return Err(corrupt("7z entry exceeded its declared size"));
        }
        sink.write_all(&buffer[..count])
            .map_err(|error| io_failure("failed to write extracted 7z entry", error))?;
    }
    if written != expected {
        return Err(corrupt("7z entry is shorter than its declared size"));
    }
    Ok(written)
}

/// Decodes and validates one 7z symbolic-link target.
///
/// 7z has two observed encodings: Unix producers store the target bytes in a
/// mode `0120000` entry, while Windows 7-Zip (for example `-snl`) stores a
/// Windows `REPARSE_DATA_BUFFER` for `IO_REPARSE_TAG_SYMLINK`. Both are
/// reduced to the same strict relative-path policy; a Windows reparse target
/// is converted from UTF-16 and backslash separators before `SafePath`
/// validation. Other reparse tags are rejected rather than guessed.
fn read_7z_symlink_target(
    entry: &SevenZEntry,
    payload: &[u8],
    limits: &Limits,
) -> Result<SafePath, RnError> {
    let text = if entry.reparse {
        parse_7z_reparse_symlink_target(payload)?
    } else {
        std::str::from_utf8(payload)
            .map_err(|_| policy_error("7z symbolic-link target must be valid UTF-8"))?
            .to_owned()
    };
    if text.is_empty() {
        return Err(corrupt("7z symbolic-link entry has an empty target"));
    }
    let normalized = if entry.reparse {
        text.replace('\\', "/")
    } else {
        text
    };
    let target = SafePath::parse(Path::new(&normalized))?;
    if target.as_path().is_absolute() {
        return Err(policy_error("7z symbolic-link target must be relative"));
    }
    limits.check_path(normalized.len() as u64, target.component_count())?;
    Ok(target)
}

/// Extracts the relative target from a Windows symbolic-link reparse payload.
fn parse_7z_reparse_symlink_target(payload: &[u8]) -> Result<String, RnError> {
    if payload.len() < 20 {
        return Err(corrupt("7z reparse payload is too short"));
    }
    let tag = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    if tag != IO_REPARSE_TAG_SYMLINK {
        return Err(unsupported_feature(
            "7z reparse entry is not a symbolic link",
        ));
    }
    let data_len = u16::from_le_bytes([payload[4], payload[5]]) as usize;
    if 8_usize.checked_add(data_len) != Some(payload.len()) {
        return Err(corrupt("7z reparse payload length is inconsistent"));
    }
    let substitute_offset = u16::from_le_bytes([payload[8], payload[9]]) as usize;
    let substitute_length = u16::from_le_bytes([payload[10], payload[11]]) as usize;
    let print_offset = u16::from_le_bytes([payload[12], payload[13]]) as usize;
    let print_length = u16::from_le_bytes([payload[14], payload[15]]) as usize;
    let flags = u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]);
    if flags & SYMLINK_FLAG_RELATIVE == 0 {
        return Err(policy_error(
            "7z reparse symbolic-link target must be relative",
        ));
    }
    let path_start = 20_usize;
    let path_length = payload.len() - path_start;
    let (offset, length) = if substitute_length != 0 {
        (substitute_offset, substitute_length)
    } else {
        (print_offset, print_length)
    };
    if length == 0
        || length % 2 != 0
        || offset
            .checked_add(length)
            .is_none_or(|end| end > path_length)
    {
        return Err(corrupt("7z reparse symbolic-link name is out of range"));
    }
    let name = &payload[path_start + offset..path_start + offset + length];
    let units: Vec<u16> = name
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    let text = String::from_utf16(&units)
        .map_err(|_| corrupt("7z reparse symbolic-link target is not valid UTF-16"))?;
    if text.is_empty() {
        return Err(corrupt("7z reparse symbolic-link target is empty"));
    }
    Ok(text)
}

/// Applies safe permissions and mtime to a pending extracted file.
fn apply_metadata(pending: &PendingFile, entry: &SevenZEntry) -> Result<(), RnError> {
    #[cfg(unix)]
    if let Some(mode) = entry.unix_mode {
        use std::os::unix::fs::PermissionsExt;
        let safe_mode = 0o600 | (mode & 0o111);
        pending.set_permissions(std::fs::Permissions::from_mode(safe_mode))?;
    }
    if let Some(modified) = entry.modified.and_then(TarTime::to_system_time) {
        pending.set_modified_time(modified)?;
    }
    Ok(())
}

/// Wraps a later extraction failure with an incomplete-extraction message.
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

/// Returns a callback-abort error carrying no user-facing detail; the real
/// error is recorded before returning it.
fn callback_abort() -> SevenZError {
    SevenZError::Other("RNarchive callback requested abort".into())
}

/// Maps a 7z library error to the stable public error code.
fn map_sevenz_error(error: SevenZError) -> RnError {
    match error {
        SevenZError::BadSignature(_) => invalid_format("7z signature is invalid"),
        SevenZError::UnsupportedVersion { .. } => {
            unsupported_feature("unsupported 7z archive version")
        }
        SevenZError::ChecksumVerificationFailed => corrupt("7z checksum verification failed"),
        SevenZError::NextHeaderCrcMismatch => corrupt("7z header checksum mismatch"),
        SevenZError::Io(error, _) => map_sevenz_io_error(error, "failed to read 7z archive"),
        SevenZError::FileOpen(error, _) => io_failure("failed to open 7z archive", error),
        SevenZError::FileNotFound => corrupt("7z archive entry is missing"),
        SevenZError::Other(message) => {
            let lower = message.to_ascii_lowercase();
            if lower.contains("password") || lower.contains("encrypted") || lower.contains("aes") {
                bad_password("7z password is missing or incorrect")
            } else if lower.contains("unsupported") || lower.contains("alternative method") {
                unsupported_feature(format!("7z feature is not supported: {message}"))
            } else {
                corrupt(format!("7z structure is invalid: {message}"))
            }
        }
        SevenZError::BadTerminatedStreamsInfo(_)
        | SevenZError::BadTerminatedUnpackInfo
        | SevenZError::BadTerminatedPackInfo(_)
        | SevenZError::BadTerminatedSubStreamsInfo
        | SevenZError::BadTerminatedHeader(_) => corrupt("7z header is truncated or malformed"),
        SevenZError::ExternalUnsupported => {
            unsupported_feature("external 7z header streams are not supported")
        }
        SevenZError::UnsupportedCompressionMethod(method) => {
            if method.to_ascii_lowercase().contains("aes") {
                bad_password("7z AES compression method could not be initialized")
            } else {
                unsupported_method(format!("7z compression method is not supported: {method}"))
            }
        }
        SevenZError::MaxMemLimited { .. } => limit_error("7z memory limit exceeded"),
        SevenZError::PasswordRequired => password_required("7z password is required"),
        SevenZError::MaybeBadPassword(_) => {
            bad_password("7z password is incorrect or the encrypted header is corrupt")
        }
        SevenZError::Unsupported(message) => {
            unsupported_feature(format!("7z feature is not supported: {message}"))
        }
        SevenZError::EntryLimitExceeded { .. } => limit_error("7z entry limit exceeded"),
        SevenZError::TotalSizeLimitExceeded { .. } => limit_error("7z total size limit exceeded"),
    }
}

/// Maps a lower-level 7z I/O error, preserving wrapped 7z error kinds.
fn map_sevenz_io_error(error: io::Error, context: &str) -> RnError {
    if let Some(inner) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<SevenZError>())
    {
        match inner {
            SevenZError::ChecksumVerificationFailed => {
                return corrupt("7z checksum verification failed");
            }
            SevenZError::MaxMemLimited { .. } => {
                return limit_error("7z memory limit exceeded");
            }
            SevenZError::Unsupported(message) => {
                return unsupported_feature(format!("7z feature is not supported: {message}"));
            }
            SevenZError::UnsupportedCompressionMethod(method) => {
                if method.to_ascii_lowercase().contains("aes") {
                    return bad_password("7z AES compression method could not be initialized");
                }
                return unsupported_method(format!(
                    "7z compression method is not supported: {method}"
                ));
            }
            SevenZError::PasswordRequired => {
                return password_required("7z password is required");
            }
            SevenZError::MaybeBadPassword(_) => {
                return bad_password("7z password is incorrect or the encrypted header is corrupt");
            }
            _ => {}
        }
    }
    match error.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput | io::ErrorKind::UnexpectedEof => {
            corrupt(format!("7z stream is invalid: {error}"))
        }
        _ => io_failure(context, error),
    }
}

/// Maps a 7z writer error to `io-error` with context.
fn sevenz_write_error(context: &str, error: SevenZError) -> RnError {
    match error {
        SevenZError::Io(error, _) => io_failure(context, error),
        other => io_failure(context, io::Error::other(other)),
    }
}

/// Formats a method ID as lowercase hex for diagnostics.
fn method_id_hex(id: &[u8]) -> String {
    let mut text = String::with_capacity(id.len() * 2);
    for byte in id {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Converts a 7z FILETIME to the adapter's normalized Unix time.
fn nt_time_to_tar_time(time: NtTime) -> Option<TarTime> {
    let raw = u64::from(time);
    const FILE_TIMES_PER_SECOND: u64 = 10_000_000;
    const WINDOWS_TO_UNIX_SECONDS: i64 = 11_644_473_600;
    let seconds = i64::try_from(raw / FILE_TIMES_PER_SECOND).ok()?;
    let seconds = seconds.checked_sub(WINDOWS_TO_UNIX_SECONDS)?;
    let nanos = u32::try_from((raw % FILE_TIMES_PER_SECOND) * 100).ok()?;
    TarTime::new(seconds, nanos)
}

/// Escapes Unicode control characters in a display name.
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

/// Constructs an `invalid-format` error.
fn invalid_format(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::InvalidFormat, message)
}

/// Constructs a `corrupt-data` error.
fn corrupt(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::CorruptData, message)
}

/// Constructs an `unsupported-feature` error.
fn unsupported_feature(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::UnsupportedFeature, message)
}

/// Constructs an `unsupported-method` error.
fn unsupported_method(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::UnsupportedMethod, message)
}

/// Constructs a `policy-denied` error.
fn policy_error(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::PolicyDenied, message)
}

/// Constructs a `limit-exceeded` error.
fn limit_error(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::LimitExceeded, message)
}

/// Constructs a missing-password error for encrypted 7z input.
fn password_required(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::PasswordRequired, message)
}

/// Constructs a wrong-password error (or an authenticated-header mismatch).
fn bad_password(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::BadPassword, message)
}

/// Reclassifies decode failures from encrypted payloads.
///
/// AES-256 content encryption has no separate password-authentication tag:
/// CBC decryption with a wrong password produces garbage that the LZMA2
/// stage or CRC usually reports as corrupt data. When the folder contains AES
/// and the payload was actually being decoded, that corruption is almost
/// always the password; without a supplied password it is a missing-password
/// error. Genuine corruption after a correct password is indistinguishable at
/// this layer, so the message mentions both possibilities while still using
/// the stable `bad-password` class requested for the CLI contract.
fn map_encrypted_decode_error(
    error: RnError,
    encrypted_content: bool,
    password_present: bool,
) -> RnError {
    if !encrypted_content {
        return error;
    }
    match error.code() {
        ErrorCode::CorruptData | ErrorCode::ChecksumMismatch => {
            if password_present {
                bad_password(format!(
                    "7z password is incorrect (or encrypted content is corrupt): {}",
                    error.message()
                ))
            } else {
                password_required(format!(
                    "7z password is required to decode encrypted content: {}",
                    error.message()
                ))
            }
        }
        _ => error,
    }
}

/// Constructs an environmental source-change error.
fn source_changed(message: impl Into<String>) -> RnError {
    RnError::new(ErrorCode::IoError, message)
}

/// Constructs an `io-error` with context.
fn io_failure(context: &str, error: io::Error) -> RnError {
    RnError::new(ErrorCode::IoError, format!("{context}: {error}"))
}

/// Maps a source read failure with context.
fn read_failure(error: io::Error) -> RnError {
    io_failure("failed to read 7z input", error)
}

/// Constructs an internal error for an unreachable validated-index mismatch.
fn internal_error(message: &str) -> RnError {
    RnError::new(ErrorCode::InternalError, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Level 0 maps to COPY; every quality level maps to LZMA2 with the fixed
    /// default profile dictionary and stays within the default memory budget.
    fn creation_levels_map_to_copy_or_fixed_dictionary_lzma2() {
        let limits = Limits::default();
        let copy_options = SevenZCreateOptions {
            level: 0,
            ..Default::default()
        };
        let copy = sevenz_content_methods(&copy_options, &limits).expect("COPY configuration");
        assert_eq!(copy.len(), 1);
        let copy = &copy[0];
        assert_eq!(copy.method, EncoderMethod::COPY);
        assert!(copy.options.is_none());
        for level in 1..=9 {
            let options = SevenZCreateOptions {
                level,
                ..Default::default()
            };
            let methods = sevenz_content_methods(&options, &limits).expect("LZMA2 configuration");
            assert_eq!(methods.len(), 1);
            let configuration = &methods[0];
            assert_eq!(configuration.method, EncoderMethod::LZMA2);
            let options = configuration.options.as_ref().expect("LZMA2 options");
            assert_eq!(options.get_lzma_dict_size(), SEVENZ_DICTIONARY_BYTES);
        }
    }

    #[test]
    /// Explicit LZMA never falls back to COPY; all levels select LZMA and use
    /// the fixed default dictionary unless overridden.
    fn lzma_creation_uses_lzma_presets_and_dictionary_override() {
        for level in 0..=9 {
            let options = SevenZCreateOptions {
                level,
                codec: SevenZCodec::Lzma,
                ..Default::default()
            };
            let methods =
                sevenz_content_methods(&options, &Limits::default()).expect("LZMA configuration");
            assert_eq!(methods.len(), 1);
            assert_eq!(methods[0].method, EncoderMethod::LZMA);
            let configuration = methods[0].options.as_ref().expect("LZMA options");
            assert_eq!(configuration.get_lzma_dict_size(), SEVENZ_DICTIONARY_BYTES);
        }

        let options = SevenZCreateOptions {
            level: 6,
            codec: SevenZCodec::Lzma,
            lzma_dict_size: Some(4096),
            ..Default::default()
        };
        let methods =
            sevenz_content_methods(&options, &Limits::default()).expect("LZMA dictionary");
        let configuration = methods[0].options.as_ref().expect("LZMA options");
        assert_eq!(configuration.get_lzma_dict_size(), 4096);
    }

    #[test]
    /// LZMA is single-threaded; threads and dictionary options are validated
    /// per codec at the same preflight as LZMA2.
    fn lzma_threads_are_rejected_and_dictionary_is_accepted() {
        let threaded = SevenZCreateOptions {
            codec: SevenZCodec::Lzma,
            threads: 2,
            ..Default::default()
        };
        assert!(validate_sevenz_create(&threaded, None, &Limits::default()).is_err());

        let dictionary = SevenZCreateOptions {
            codec: SevenZCodec::Lzma,
            lzma_dict_size: Some(4096),
            ..Default::default()
        };
        assert!(validate_sevenz_create(&dictionary, None, &Limits::default()).is_ok());
    }

    #[test]
    /// Filters are stored after the compressor in reverse data-flow order so
    /// the first user-listed filter is the first filter applied to input.
    fn filter_chain_is_reversed_after_the_compressor() {
        let options = SevenZCreateOptions {
            filters: vec![SevenZFilter::Delta, SevenZFilter::BcjX86],
            ..Default::default()
        };
        let methods = sevenz_content_methods(&options, &Limits::default()).expect("filter chain");
        assert_eq!(methods.len(), 3);
        assert_eq!(methods[0].method, EncoderMethod::LZMA2);
        assert_eq!(methods[1].method, EncoderMethod::BCJ_X86_FILTER);
        assert_eq!(methods[2].method, EncoderMethod::DELTA_FILTER);
    }

    #[test]
    /// The LZMA2 dictionary override reaches the backend encoder options.
    fn lzma_dictionary_override_is_reflected() {
        let options = SevenZCreateOptions {
            level: 1,
            lzma_dict_size: Some(4096),
            ..Default::default()
        };
        let methods =
            sevenz_content_methods(&options, &Limits::default()).expect("LZMA2 configuration");
        let configuration = methods[0].options.as_ref().expect("LZMA2 options");
        assert_eq!(configuration.get_lzma_dict_size(), 4096);
    }

    #[test]
    /// Worker threads and explicit PPMd order/memory pass the shared preflight.
    fn threading_and_ppmd_tuning_pass_preflight() {
        let lzma = SevenZCreateOptions {
            level: 1,
            lzma_dict_size: Some(4096),
            threads: 2,
            ..Default::default()
        };
        assert!(validate_sevenz_create(&lzma, None, &Limits::default()).is_ok());

        let ppmd = SevenZCreateOptions {
            codec: SevenZCodec::Ppmd,
            ppmd_order: Some(6),
            ppmd_memory: Some(1 << 20),
            ..Default::default()
        };
        assert!(validate_sevenz_create(&ppmd, None, &Limits::default()).is_ok());
    }

    #[test]
    /// Codec-specific tuning options are rejected on other codecs.
    fn codec_specific_tuning_is_rejected_on_other_codecs() {
        let bzip2 = SevenZCreateOptions {
            codec: SevenZCodec::Bzip2,
            threads: 2,
            ..Default::default()
        };
        assert!(validate_sevenz_create(&bzip2, None, &Limits::default()).is_err());

        let lzma = SevenZCreateOptions {
            codec: SevenZCodec::Bzip2,
            lzma_dict_size: Some(4096),
            ..Default::default()
        };
        let ppmd = SevenZCreateOptions {
            ppmd_order: Some(6),
            ..Default::default()
        };
        assert!(validate_sevenz_create(&lzma, None, &Limits::default()).is_err());
        assert!(validate_sevenz_create(&ppmd, None, &Limits::default()).is_err());
    }
}
