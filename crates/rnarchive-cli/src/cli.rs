// SPDX-License-Identifier: GPL-3.0-or-later

//! Command-line grammar for the rnarchive executable.
//!
//! This module only declares the clap surface. Defaults and constraints here
//! are part of the CLI contract (for example level range `0..=9` and the
//! required output/inputs); command execution, format inference and error
//! classification live in `commands.rs`. Keeping the grammar separate makes
//! `--help` text reviewable without pulling in archive execution logic.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rnarchive::archive::zip::{ZipDeflateStrategy, ZipNameEncoding};
use rnarchive::archive::{SevenZCodec, SevenZFilter};

/// RNarchive command-line interface.
#[derive(Debug, Parser)]
#[command(
    name = "rnarchive",
    version,
    about = "Archive tool core for x86-64 Windows and Linux",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Selected operation.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level operations in the v0.1.0 CLI contract.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create an archive from files or directories.
    Create(CreateArgs),
    /// Modify an existing ZIP archive into a new output archive.
    Modify(ModifyArgs),
    /// Extract an archive.
    Extract(ExtractArgs),
    /// List archive entries without writing extracted files.
    List(ReadArgs),
    /// Show archive-level information.
    Info(ReadArgs),
    /// Verify archive integrity without extracting.
    Test(ReadArgs),
}

/// One `--replace NAME=FILE` argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipReplaceArg {
    /// Existing decoded archive entry name.
    pub name: String,
    /// Host path of the replacement content.
    pub path: PathBuf,
}

/// Parses a `--replace NAME=FILE` argument.
fn parse_zip_replace(value: &str) -> Result<ZipReplaceArg, String> {
    let (name, path) = value
        .split_once('=')
        .ok_or_else(|| "--replace expects NAME=FILE".to_owned())?;
    if name.is_empty() || path.is_empty() {
        return Err("--replace expects a non-empty NAME and FILE".to_owned());
    }
    Ok(ZipReplaceArg {
        name: name.to_owned(),
        path: PathBuf::from(path),
    })
}

/// Arguments accepted by `rnarchive modify`.
///
/// The first slice modifies one ZIP archive into a new output path. The source
/// is never opened for writing; all changes go through a temporary file and
/// commit. Delete/update are logical central-directory operations; old local
/// data can remain in the copied prefix.
#[derive(Debug, Args)]
pub struct ModifyArgs {
    /// Source ZIP archive to read.
    #[arg(value_name = "ARCHIVE")]
    pub archive: PathBuf,
    /// Destination ZIP archive path.
    #[arg(short = 'o', long = "output", value_name = "ARCHIVE")]
    pub output: PathBuf,
    /// Add one file or directory (the collected path becomes its archive name).
    #[arg(long = "add", value_name = "INPUT", action = clap::ArgAction::Append)]
    pub add: Vec<PathBuf>,
    /// Replace one existing regular-file entry: NAME=FILE.
    #[arg(
        long = "replace",
        value_name = "NAME=FILE",
        value_parser = parse_zip_replace,
        action = clap::ArgAction::Append
    )]
    pub replace: Vec<ZipReplaceArg>,
    /// Delete one existing entry by decoded archive name.
    #[arg(long = "delete", value_name = "NAME", action = clap::ArgAction::Append)]
    pub delete: Vec<String>,
    /// Compression level 0..=9 for added/replaced entries.
    #[arg(
        short = 'l',
        long = "level",
        value_name = "LEVEL",
        value_parser = clap::value_parser!(u8).range(0..=9)
    )]
    pub level: Option<u8>,
    /// Method policy for added/replaced regular files.
    #[arg(long = "zip-strategy", value_name = "POLICY", value_enum)]
    pub zip_strategy: Option<ZipStrategyArg>,
    /// Fixed timestamps/normalised metadata for added/replaced entries.
    #[arg(long)]
    pub reproducible: bool,
    /// Replace an existing output archive.
    #[arg(long)]
    pub overwrite: bool,
    /// Emit one JSON result object on standard output instead of human text.
    #[arg(long)]
    pub json: bool,
    /// Explicit encoding for source ZIP names without the UTF-8 flag.
    #[arg(long = "zip-name-encoding", value_name = "ENCODING")]
    pub zip_name_encoding: Option<ZipNameEncoding>,
}

/// Arguments accepted by `rnarchive create`.
///
/// `format` is optional because the output extension may identify it; an
/// explicit `--format` always wins. `level` is validated here to the shared
/// 0..=9 range, but each format decides whether an explicit level is valid
/// (raw tar rejects any explicit level). `inputs` are relative paths; archive
/// path mapping and output containment are enforced by `rnarchive`.
#[derive(Debug, Args)]
pub struct CreateArgs {
    /// Output archive format; inferred from the output extension when omitted.
    #[arg(short = 't', long = "format", value_enum)]
    pub format: Option<Format>,
    /// Destination archive path.
    #[arg(short = 'o', long = "output", value_name = "ARCHIVE")]
    pub output: PathBuf,
    /// Compression level from 0 (fastest) to 9 (slowest, smallest).
    #[arg(
        short = 'l',
        long = "level",
        value_name = "LEVEL",
        value_parser = clap::value_parser!(u8).range(0..=9)
    )]
    pub level: Option<u8>,
    /// Compression worker threads for 7z LZMA2 or tar.xz (1..=256).
    ///
    /// The default is 1. 7z LZMA2 levels 1..=9 and tar.xz use the
    /// multi-threaded LZMA2 encoder; other codecs/wrappers remain
    /// single-threaded.
    #[arg(
        long = "threads",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..=256)
    )]
    pub threads: Option<u32>,
    /// Fixed timestamps and normalised metadata for reproducible output.
    #[arg(long)]
    pub reproducible: bool,
    /// Split 7z/ZIP output into fixed-size volumes (`<output>.001`, `.002`, ...).
    ///
    /// Accepts bytes or a binary suffix: K/KB/KiB, M/MB/MiB, G/GB/GiB,
    /// T/TB/TiB (1024-based). The value must be greater than zero. Only 7z and
    /// ZIP creation accept this option; tar-family formats do not support
    /// multi-volume output.
    #[arg(long = "volume-size", value_name = "SIZE", value_parser = parse_volume_size)]
    pub volume_size: Option<u64>,
    /// 7z LZMA/LZMA2 dictionary size in bytes or with a binary suffix (7z only).
    #[arg(
        long = "7z-dict-size",
        value_name = "SIZE",
        value_parser = parse_byte_size
    )]
    pub sevenz_dict_size: Option<u64>,
    /// 7z PPMd model order, 2..=64 (PPMd codec only).
    #[arg(
        long = "7z-ppmd-order",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(2..=64)
    )]
    pub sevenz_ppmd_order: Option<u32>,
    /// 7z PPMd model memory in bytes or with a binary suffix (PPMd only).
    #[arg(
        long = "7z-ppmd-memory",
        value_name = "SIZE",
        value_parser = parse_byte_size
    )]
    pub sevenz_ppmd_memory: Option<u64>,
    /// ZIP regular-file method policy: auto (try Deflate, fall back to Store),
    /// store, or deflate.
    #[arg(long = "zip-strategy", value_name = "POLICY", value_enum)]
    pub zip_strategy: Option<ZipStrategyArg>,
    /// Pack 7z file payloads into one solid block (7z format only).
    ///
    /// The default remains non-solid per-file blocks. Solid blocks can improve
    /// compression but make random access and cancellation coarser.
    #[arg(long)]
    pub solid: bool,
    /// Prompt for a 7z encryption password with hidden input, twice (7z only).
    ///
    /// The password is never accepted in argv. Confirmation must match; an
    /// empty or mismatched password fails before the output is opened.
    #[arg(long, alias = "add-password")]
    pub addpassword: bool,
    /// Read a 7z encryption password from a UTF-8 file (7z only).
    ///
    /// Exactly one trailing LF or CRLF is removed; internal newlines are
    /// preserved. The resulting password must be non-empty. Use this in
    /// scripts/non-interactive runs instead of `--addpassword`.
    #[arg(long = "password-file", value_name = "PATH")]
    pub password_file: Option<PathBuf>,
    /// Encrypt the 7z header, including entry names (7z only).
    ///
    /// Requires --addpassword or --password-file. The default is payload-only
    /// encryption so `list`/`info` can still read entry names.
    #[arg(long = "encrypt-headers")]
    pub encrypt_headers: bool,
    /// 7z compressor codec (7z format only; default LZMA2).
    ///
    /// LZMA2 keeps the existing level-0 COPY fallback. BZip2/Deflate/PPMd use
    /// their backend level presets; PPMd order/memory can be overridden by
    /// --7z-ppmd-order and --7z-ppmd-memory.
    #[arg(long = "7z-codec", value_name = "CODEC", value_enum)]
    pub sevenz_codec: Option<SevenZCodecArg>,
    /// 7z BCJ/Delta filter applied before compression; repeat to build a chain.
    ///
    /// Filters are applied in the order given. Only 7z creation accepts this
    /// option; BCJ2 remains decode-only. Values: delta, bcj-x86, bcj-ppc,
    /// bcj-ia64, bcj-arm, bcj-armthumb, bcj-sparc, bcj-arm64, bcj-riscv.
    #[arg(
        long = "7z-filter",
        value_name = "FILTER",
        value_enum,
        action = clap::ArgAction::Append
    )]
    pub sevenz_filters: Vec<SevenZFilterArg>,
    /// Replace an existing output archive.
    ///
    /// The replacement is performed through the same-directory temporary
    /// mechanism in `rnarchive-io`; without this flag a pre-existing output is
    /// an `already-exists` error.
    #[arg(long)]
    pub overwrite: bool,
    /// Emit one JSON result object on standard output instead of human text.
    #[arg(long)]
    pub json: bool,
    /// Report creation progress to standard error.
    #[arg(long)]
    pub progress: bool,
    /// Emit newline-delimited JSON progress events on standard error.
    #[arg(long = "json-progress", conflicts_with = "progress")]
    pub json_progress: bool,
    /// Files or directories to archive.
    ///
    /// At least one input is required. Paths are interpreted relative to the
    /// process current directory and may not contain `..` or be absolute; the
    /// output archive may not be inside an input directory or overwrite an
    /// input file.
    #[arg(value_name = "INPUTS", required = true, num_args = 1..)]
    pub inputs: Vec<PathBuf>,
}

/// Arguments accepted by `rnarchive extract`.
///
/// The destination directory defaults to the current directory and must
/// already exist. `--overwrite` applies only to regular files, never to
/// links/special destinations; archive format is detected by content.
#[derive(Debug, Args)]
pub struct ExtractArgs {
    /// Destination directory.
    #[arg(
        short = 'C',
        long = "directory",
        value_name = "DIR",
        default_value = "."
    )]
    pub directory: PathBuf,
    /// Replace existing destination files.
    #[arg(long)]
    pub overwrite: bool,
    /// Existing-destination policy: fail, overwrite, skip, rename or ask.
    ///
    /// Defaults to fail. `--overwrite` is kept as the compatibility spelling
    /// for `--conflict overwrite` and cannot be combined with `--conflict`.
    #[arg(long = "conflict", value_name = "POLICY", value_enum)]
    pub conflict: Option<ConflictArg>,
    /// Include entries matching a wildcard pattern; repeat for multiple patterns.
    ///
    /// Patterns match the full archive path with `/` separators. `*` matches
    /// any sequence (including `/`), `?` matches one character, and matching is
    /// case-sensitive. Excludes take precedence over includes.
    #[arg(long = "include", value_name = "GLOB", action = clap::ArgAction::Append)]
    pub include: Vec<String>,
    /// Exclude entries matching a wildcard pattern; repeat for multiple patterns.
    #[arg(long = "exclude", value_name = "GLOB", action = clap::ArgAction::Append)]
    pub exclude: Vec<String>,
    /// tar.xz decompression worker threads (1..=256); other formats reject it.
    #[arg(
        long = "threads",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..=256)
    )]
    pub threads: Option<u32>,
    /// Report extraction progress to standard error.
    #[arg(long)]
    pub progress: bool,
    /// Emit newline-delimited JSON progress events on standard error.
    #[arg(long = "json-progress", conflicts_with = "progress")]
    pub json_progress: bool,
    /// Emit one JSON result object on standard output instead of human text.
    #[arg(long)]
    pub json: bool,
    /// Explicit encoding for ZIP entry names that lack the UTF-8 flag.
    ///
    /// Read-only and valid only for ZIP input: unmarked names use this
    /// encoding instead of the default CP437 fallback. Names with the UTF-8
    /// flag remain strict UTF-8. Values: cp437, utf-8, gb18030, gbk, big5,
    /// shift_jis, euc-kr, windows-1252.
    #[arg(long = "zip-name-encoding", value_name = "ENCODING")]
    pub zip_name_encoding: Option<ZipNameEncoding>,
    /// Path to the external official UnRAR executable for RAR archives.
    ///
    /// The option is part of the accepted grammar now; the RAR backend is not
    /// implemented in v0.1.0 (RAR is deferred), so it currently has no effect
    /// for any supported format.
    #[arg(long, value_name = "PATH", hide = true)]
    pub unrar: Option<PathBuf>,
    /// Archive to extract.
    #[arg(value_name = "ARCHIVE")]
    pub archive: PathBuf,
    /// Read a 7z password from a UTF-8 file (7z only, for encrypted input).
    #[arg(long = "password-file", value_name = "PATH")]
    pub password_file: Option<PathBuf>,
}

/// Arguments accepted by read-only archive operations (`list`, `info`, `test`).
///
/// These commands never write extracted files. They still parse and validate
/// the whole stream (and, for compressed tar wrappers, all members/streams) so
/// structural errors and trailing garbage are reported.
#[derive(Debug, Args)]
pub struct ReadArgs {
    /// Path to the external official UnRAR executable for RAR archives.
    ///
    /// Reserved for the future RAR read-only candidate; currently ignored by
    /// the implemented formats.
    #[arg(long, value_name = "PATH", hide = true)]
    pub unrar: Option<PathBuf>,
    /// Explicit encoding for ZIP entry names that lack the UTF-8 flag.
    ///
    /// Read-only and valid only for ZIP input: unmarked names use this
    /// encoding instead of the default CP437 fallback. Names with the UTF-8
    /// flag remain strict UTF-8. Values: cp437, utf-8, gb18030, gbk, big5,
    /// shift_jis, euc-kr, windows-1252.
    #[arg(long = "zip-name-encoding", value_name = "ENCODING")]
    pub zip_name_encoding: Option<ZipNameEncoding>,
    /// Archive to inspect.
    #[arg(value_name = "ARCHIVE")]
    pub archive: PathBuf,
    /// Read a 7z password from a UTF-8 file (7z only, for encrypted input).
    ///
    /// If omitted, encrypted 7z headers or payloads prompt with hidden input;
    /// unencrypted archives and metadata-only reads never prompt.
    #[arg(long = "password-file", value_name = "PATH")]
    pub password_file: Option<PathBuf>,
    /// Include entries matching a wildcard pattern; repeat for multiple patterns.
    #[arg(long = "include", value_name = "GLOB", action = clap::ArgAction::Append)]
    pub include: Vec<String>,
    /// Exclude entries matching a wildcard pattern; repeat for multiple patterns.
    #[arg(long = "exclude", value_name = "GLOB", action = clap::ArgAction::Append)]
    pub exclude: Vec<String>,
    /// tar.xz decompression worker threads (1..=256); other formats reject it.
    #[arg(
        long = "threads",
        value_name = "N",
        value_parser = clap::value_parser!(u32).range(1..=256)
    )]
    pub threads: Option<u32>,
    /// Report test progress to standard error; valid for `test` only.
    #[arg(long)]
    pub progress: bool,
    /// Emit newline-delimited JSON progress events on standard error.
    #[arg(long = "json-progress", conflicts_with = "progress")]
    pub json_progress: bool,
    /// Emit one JSON object/array on standard output instead of human text.
    #[arg(long)]
    pub json: bool,
}

/// Archive format names accepted by `create --format`.
///
/// The full v0.1.0 vocabulary is accepted by the parser so usage errors and
/// `unsupported-feature` stay distinguishable; ZIP, 7z, tar, tar.gz, tar.bz2 and
/// tar.xz are wired to creators. Read commands do not use this enum: they
/// detect format from content instead of trusting an extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// ZIP container.
    Zip,
    /// 7z container.
    #[value(name = "7z")]
    SevenZ,
    /// Uncompressed tar archive.
    Tar,
    /// tar compressed with gzip.
    #[value(name = "tar.gz")]
    TarGz,
    /// tar compressed with bzip2.
    #[value(name = "tar.bz2")]
    TarBz2,
    /// tar compressed with xz.
    #[value(name = "tar.xz")]
    TarXz,
    /// Standalone single-file gzip.
    #[value(name = "gz", alias = "gzip")]
    Gzip,
    /// Standalone single-file bzip2.
    #[value(name = "bz2", alias = "bzip2")]
    Bzip2,
    /// Standalone single-file XZ.
    #[value(name = "xz")]
    Xz,
    /// Standalone single-file LZ4 Frame.
    #[value(name = "lz4")]
    Lz4,
    /// Standalone single-file Brotli.
    #[value(name = "br", alias = "brotli")]
    Brotli,
    /// Standalone single-file Zstandard.
    #[value(name = "zst", alias = "zstd")]
    Zstd,
}

/// Existing-destination policy accepted by `extract --conflict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConflictArg {
    /// Abort on the first existing destination (default).
    Fail,
    /// Replace existing regular files.
    Overwrite,
    /// Leave existing destinations untouched.
    Skip,
    /// Generate a unique sibling name for the extracted file.
    Rename,
    /// Prompt on standard input for each conflict.
    Ask,
}

/// Parses `--volume-size` with optional binary K/M/G/T suffixes.
///
/// The numeric prefix is an unsigned integer; suffixes are case-insensitive
/// and use 1024-based multipliers (`KB`/`K`/`KiB` are all 1024). Zero and
/// overflow are rejected by the clap value parser before command execution.
pub fn parse_volume_size(value: &str) -> Result<u64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("volume size must not be empty".to_owned());
    }
    let digits_end = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    if digits_end == 0 {
        return Err("volume size must start with a number".to_owned());
    }
    let number = value[..digits_end]
        .parse::<u64>()
        .map_err(|_| "volume size number is too large".to_owned())?;
    let suffix = value[digits_end..].to_ascii_lowercase();
    let multiplier = match suffix.as_str() {
        "" | "b" => 1_u64,
        "k" | "kb" | "kib" => 1_u64 << 10,
        "m" | "mb" | "mib" => 1_u64 << 20,
        "g" | "gb" | "gib" => 1_u64 << 30,
        "t" | "tb" | "tib" => 1_u64 << 40,
        _ => {
            return Err(format!(
                "unsupported volume-size suffix '{suffix}'; use B, K/KB/KiB, M/MB/MiB, G/GB/GiB or T/TB/TiB"
            ));
        }
    };
    let size = number
        .checked_mul(multiplier)
        .ok_or_else(|| "volume size is too large".to_owned())?;
    if size == 0 {
        return Err("volume size must be greater than zero".to_owned());
    }
    Ok(size)
}

/// Parses a byte size with optional binary K/M/G/T suffixes.
pub fn parse_byte_size(value: &str) -> Result<u64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("size must not be empty".to_owned());
    }
    let digits_end = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    if digits_end == 0 {
        return Err("size must start with a number".to_owned());
    }
    let number = value[..digits_end]
        .parse::<u64>()
        .map_err(|_| "size number is too large".to_owned())?;
    let suffix = value[digits_end..].to_ascii_lowercase();
    let multiplier = match suffix.as_str() {
        "" | "b" => 1_u64,
        "k" | "kb" | "kib" => 1_u64 << 10,
        "m" | "mb" | "mib" => 1_u64 << 20,
        "g" | "gb" | "gib" => 1_u64 << 30,
        "t" | "tb" | "tib" => 1_u64 << 40,
        _ => {
            return Err(format!(
                "unsupported size suffix '{suffix}'; use B, K/KB/KiB, M/MB/MiB, G/GB/GiB or T/TB/TiB"
            ));
        }
    };
    let size = number
        .checked_mul(multiplier)
        .ok_or_else(|| "size is too large".to_owned())?;
    if size == 0 {
        return Err("size must be greater than zero".to_owned());
    }
    Ok(size)
}

/// ZIP regular-file method policy accepted by `--zip-strategy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ZipStrategyArg {
    /// Try Deflate and fall back to Store when it does not shrink.
    Auto,
    /// Always Store.
    Store,
    /// Always Deflate.
    Deflate,
}

impl From<ZipStrategyArg> for ZipDeflateStrategy {
    fn from(value: ZipStrategyArg) -> Self {
        match value {
            ZipStrategyArg::Auto => Self::Auto,
            ZipStrategyArg::Store => Self::Store,
            ZipStrategyArg::Deflate => Self::Deflate,
        }
    }
}

/// 7z creation filters accepted by `--7z-filter`.
///
/// Kept as a CLI enum so clap can render the full value list and parse values
/// without a stringly typed hand-rolled parser. Conversion to the library
/// [`SevenZFilter`] is exhaustive; adding a variant here requires adding the
/// corresponding library mapping and read-side whitelist entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SevenZFilterArg {
    /// Delta filter with the backend's default distance.
    Delta,
    /// x86 BCJ filter.
    #[value(name = "bcj-x86")]
    BcjX86,
    /// PowerPC BCJ filter.
    #[value(name = "bcj-ppc")]
    BcjPpc,
    /// IA64 BCJ filter.
    #[value(name = "bcj-ia64")]
    BcjIa64,
    /// ARM BCJ filter.
    #[value(name = "bcj-arm")]
    BcjArm,
    /// ARM Thumb BCJ filter.
    #[value(name = "bcj-armthumb")]
    BcjArmThumb,
    /// SPARC BCJ filter.
    #[value(name = "bcj-sparc")]
    BcjSparc,
    /// ARM64 BCJ filter.
    #[value(name = "bcj-arm64")]
    BcjArm64,
    /// RISC-V BCJ filter.
    #[value(name = "bcj-riscv")]
    BcjRiscv,
}

/// 7z compressor codecs accepted by `--7z-codec`.
///
/// Kept separate from the library enum so clap can render the value list and
/// reject unknown names before command execution. Conversion is exhaustive;
/// adding a codec requires a library variant, whitelist and interoperability
/// tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SevenZCodecArg {
    /// LZMA2 (default; level 0 falls back to COPY).
    Lzma2,
    /// Explicit LZMA1; level 0..=9 maps to LZMA presets.
    Lzma,
    /// BZip2; level 0 maps to legal level 1.
    Bzip2,
    /// Deflate.
    Deflate,
    /// PPMd with safe fixed order/memory presets.
    Ppmd,
}

impl From<SevenZFilterArg> for SevenZFilter {
    /// Maps the clap-facing value to the library filter enum.
    fn from(value: SevenZFilterArg) -> Self {
        match value {
            SevenZFilterArg::Delta => Self::Delta,
            SevenZFilterArg::BcjX86 => Self::BcjX86,
            SevenZFilterArg::BcjPpc => Self::BcjPpc,
            SevenZFilterArg::BcjIa64 => Self::BcjIa64,
            SevenZFilterArg::BcjArm => Self::BcjArm,
            SevenZFilterArg::BcjArmThumb => Self::BcjArmThumb,
            SevenZFilterArg::BcjSparc => Self::BcjSparc,
            SevenZFilterArg::BcjArm64 => Self::BcjArm64,
            SevenZFilterArg::BcjRiscv => Self::BcjRiscv,
        }
    }
}

impl From<SevenZCodecArg> for SevenZCodec {
    /// Maps the clap-facing codec value to the library enum.
    fn from(value: SevenZCodecArg) -> Self {
        match value {
            SevenZCodecArg::Lzma2 => Self::Lzma2,
            SevenZCodecArg::Lzma => Self::Lzma,
            SevenZCodecArg::Bzip2 => Self::Bzip2,
            SevenZCodecArg::Deflate => Self::Deflate,
            SevenZCodecArg::Ppmd => Self::Ppmd,
        }
    }
}
