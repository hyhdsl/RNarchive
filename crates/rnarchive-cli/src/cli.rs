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
use rnarchive::archive::zip::ZipNameEncoding;

/// RNarchive command-line interface.
#[derive(Debug, Parser)]
#[command(
    name = "rnarchive",
    version,
    about = "Archive tool core for x86 Windows and Linux",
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
    /// Extract an archive.
    Extract(ExtractArgs),
    /// List archive entries without writing extracted files.
    List(ReadArgs),
    /// Show archive-level information.
    Info(ReadArgs),
    /// Verify archive integrity without extracting.
    Test(ReadArgs),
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
    /// Fixed timestamps and normalised metadata for reproducible output.
    #[arg(long)]
    pub reproducible: bool,
    /// Replace an existing output archive.
    ///
    /// The replacement is performed through the same-directory temporary
    /// mechanism in `rnarchive-io`; without this flag a pre-existing output is
    /// an `already-exists` error.
    #[arg(long)]
    pub overwrite: bool,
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
    #[arg(long, value_name = "PATH")]
    pub unrar: Option<PathBuf>,
    /// Archive to extract.
    #[arg(value_name = "ARCHIVE")]
    pub archive: PathBuf,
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
    #[arg(long, value_name = "PATH")]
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
}

/// Archive format names accepted by `create --format`.
///
/// The full v0.1.0 vocabulary is accepted by the parser so usage errors and
/// `unsupported-feature` stay distinguishable; ZIP, tar, tar.gz, tar.bz2 and
/// tar.xz are wired to creators so far (7z is still unsupported). Read
/// commands do not use this enum: they detect format from content instead of
/// trusting an extension.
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
}
