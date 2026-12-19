// SPDX-License-Identifier: GPL-3.0-or-later

//! Execution glue between parsed CLI arguments and the archive library.
//!
//! This module is intentionally thin: it chooses a format, calls one public
//! library entry point, and formats read-only output for humans. Containment,
//! limits, checksum verification and atomic publication live in `rnarchive`
//! and `rnarchive-io`, not here. Read commands detect the format from bytes so
//! an archive cannot be misinterpreted merely because of its filename.
//!
//! All successful mutating commands are silent; only `list`, `info` and `test`
//! print normal output. Error lines are emitted by `main.rs` from `RnError`.

use std::fs::File;
use std::io::{self, BufRead, Read};
use std::path::Path;

use rnarchive::archive::brotli::{
    BrotliCreateOptions, create_brotli_file_with_control, extract_brotli_file_with_options,
    info_brotli_file, list_brotli_file, test_brotli_file_with_options,
};
use rnarchive::archive::bzip2::{
    Bzip2CreateOptions, bzip2_contains_tar, create_bzip2_file_with_control,
    extract_bzip2_file_with_options, info_bzip2_file, list_bzip2_file,
    test_bzip2_file_with_options,
};
use rnarchive::archive::gzip::{
    GzipCreateOptions, create_gzip_file_with_control, extract_gzip_file_with_options,
    gzip_contains_tar, info_gzip_file, list_gzip_file, test_gzip_file_with_options,
};
use rnarchive::archive::is_volume_path;
use rnarchive::archive::lz4::{
    Lz4CreateOptions, create_lz4_file_with_control, extract_lz4_file_with_options, info_lz4_file,
    list_lz4_file, test_lz4_file_with_options,
};
use rnarchive::archive::sevenz::{
    Password, SevenZArchive, SevenZCodec, SevenZCreateOptions, SevenZFilter,
    create_sevenz_file_with_control, create_sevenz_volumes_with_control,
    extract_sevenz_file_with_extract_options, extract_sevenz_volumes_with_extract_options,
    info_sevenz_volumes_with_password, list_sevenz_volumes_with_password,
    test_sevenz_file_with_test_options, test_sevenz_volumes_with_test_options,
};
use rnarchive::archive::tar::{
    TarCompression, TarCreateOptions, TarStreamFormat, create_tar_file_with_control,
    extract_tar_file_with_options, list_tar_file_with_threads, test_tar_file_with_options,
};
use rnarchive::archive::xz::{
    XzCreateOptions, create_xz_file_with_control, extract_xz_file_with_options,
    info_xz_file_with_threads, list_xz_file_with_threads, test_xz_file_with_options,
    xz_contains_tar,
};
use rnarchive::archive::zip::{
    ZipArchive, ZipCreateOptions, ZipModifyOp, ZipModifyOptions, ZipNameEncoding, ZipReadOptions,
    create_zip_file_with_control, create_zip_volumes_with_control,
    extract_zip_file_with_extract_options, extract_zip_volumes_with_extract_options,
    info_zip_volumes_with_options_and_password, list_zip_volumes_with_options_and_password,
    modify_zip_file, test_zip_file_with_test_options, test_zip_volumes_with_test_options,
};
use rnarchive::archive::zstd::{
    ZstdCreateOptions, create_zstd_file_with_control, extract_zstd_file_with_options,
    info_zstd_file, list_zstd_file, test_zstd_file_with_options,
};
use rnarchive::{
    CancelToken, ConflictContext, ConflictDecision, ConflictPolicy, ConflictResolver,
    CreateControl, EntryKind, ErrorCode, ExtractOptions, Limits, ProgressEvent, ProgressSink,
    RnError, Selection, TestOptions,
};

use crate::cli::{Command, ConflictArg, CreateArgs, ExtractArgs, Format, ModifyArgs, ReadArgs};
use crate::password::{prompt_existing_password, resolve_create_password, resolve_read_password};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Archive families the content-based read dispatcher can currently handle.
///
/// ZIP, 7z and tar use different container parsers; tar.gz, tar.bz2 and tar.xz
/// are tar behind their respective stream wrappers. The enum carries only the
/// family, never a trusted filename extension.
enum ReadFormat {
    /// ZIP container (local/EOCD/ZIP64 structures).
    Zip,
    /// Raw, uncompressed tar stream.
    Tar,
    /// tar stream wrapped in one or more gzip members.
    TarGz,
    /// tar stream wrapped in one or more bzip2 streams.
    TarBz2,
    /// tar stream wrapped in one or more XZ streams.
    TarXz,
    /// Standalone single-file gzip.
    Gzip,
    /// Standalone single-file bzip2.
    Bzip2,
    /// Standalone single-file XZ.
    Xz,
    /// Standalone single-file LZ4 Frame.
    Lz4,
    /// Standalone single-file Brotli.
    Brotli,
    /// Standalone single-file Zstandard.
    Zstd,
    /// 7z whitelist container.
    SevenZ,
}

impl ReadFormat {
    /// Returns the tar-family stream format, or `None` for non-tar formats.
    fn tar_stream_format(self) -> Option<TarStreamFormat> {
        match self {
            Self::Zip
            | Self::SevenZ
            | Self::Gzip
            | Self::Bzip2
            | Self::Xz
            | Self::Lz4
            | Self::Brotli
            | Self::Zstd => None,
            Self::Tar => Some(TarStreamFormat::Tar),
            Self::TarGz => Some(TarStreamFormat::Gzip),
            Self::TarBz2 => Some(TarStreamFormat::Bzip2),
            Self::TarXz => Some(TarStreamFormat::Xz),
        }
    }

    /// Returns the user-facing format label used by `info`.
    fn label(self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarBz2 => "tar.bz2",
            Self::TarXz => "tar.xz",
            Self::Gzip => "gzip",
            Self::Bzip2 => "bzip2",
            Self::Xz => "xz",
            Self::Lz4 => "lz4",
            Self::Brotli => "brotli",
            Self::Zstd => "zstd",
            Self::SevenZ => "7z",
        }
    }
}

/// Executes one parsed CLI command and maps it to a library operation.
///
/// `Create` is the only command that uses an explicit or inferred format;
/// `Extract`, `List`, `Info` and `Test` call [`detect_read_format`] first. The
/// function returns `Ok(())` for successful no-output and printed-output
/// commands alike; process exit mapping is handled by `main.rs`.
pub fn execute(command: Command, cancel: &CancelToken) -> Result<(), RnError> {
    match command {
        Command::Create(args) => create(args, cancel),
        Command::Modify(args) => modify(args, cancel),
        Command::Extract(args) => extract(args, cancel),
        Command::List(args) => list(args, cancel),
        Command::Info(args) => info(args, cancel),
        Command::Test(args) => test(args, cancel),
    }
}

/// Dispatches `create` according to an explicit `-t` or the output extension.
///
/// Level semantics are format-owned:
/// - ZIP and tar.gz default to Deflate level 6 and accept `0..=9`;
/// - tar.bz2 defaults to block level 9 and accepts `0..=9` (0 maps to 1);
/// - tar.xz defaults to LZMA2 preset 6 with CRC64 and accepts preset `0..=9`;
/// - 7z defaults to non-solid LZMA2 level 6 with a 16 MiB dictionary; level 0
///   uses COPY and levels 1..=9 select LZMA2 quality presets; `--7z-codec lzma`
///   selects explicit LZMA presets instead;
/// - raw tar has no compressor, so any explicit `--level` is a usage error
///   rather than a silently ignored option;
/// - all creation format names in the v0.1.0 vocabulary are implemented.
///
/// Library creators collect/validate inputs and open the output through the
/// confined temporary-file layer, so this function never independently creates
/// an output file.
fn create(args: CreateArgs, cancel: &CancelToken) -> Result<(), RnError> {
    let format = match args.format {
        Some(format) => format,
        None => infer_format(&args.output)?,
    };
    if format != Format::SevenZ
        && (args.solid
            || args.sevenz_codec.is_some()
            || !args.sevenz_filters.is_empty()
            || args.encrypt_headers
            || args.sevenz_dict_size.is_some()
            || args.sevenz_ppmd_order.is_some()
            || args.sevenz_ppmd_memory.is_some())
    {
        return Err(RnError::usage(
            "--solid, --7z-codec, --7z-filter, --7z-dict-size, --7z-ppmd-order, \
             --7z-ppmd-memory and --encrypt-headers are only valid when creating 7z archives",
        ));
    }
    if args.threads.is_some() && !matches!(format, Format::SevenZ | Format::TarXz | Format::Xz) {
        return Err(RnError::usage(
            "--threads is supported only for 7z LZMA2, tar.xz and standalone XZ creation",
        ));
    }
    if format == Format::Lz4 && args.level.is_some() {
        return Err(RnError::usage(
            "compression level is not valid for standalone LZ4; omit --level",
        ));
    }
    if args.zip_strategy.is_some() && format != Format::Zip {
        return Err(RnError::usage(
            "--zip-strategy is supported only for ZIP creation",
        ));
    }
    if !matches!(format, Format::SevenZ | Format::Zip)
        && (args.addpassword || args.password_file.is_some())
    {
        return Err(RnError::usage(
            "--addpassword and --password-file are supported only for 7z or ZIP creation",
        ));
    }
    if args.volume_size.is_some() && !matches!(format, Format::SevenZ | Format::Zip) {
        return Err(RnError::usage(
            "--volume-size is supported only for 7z or ZIP creation",
        ));
    }
    let limits = Limits::default();
    let mut progress = CliProgress::new("create");
    let mut json_progress = JsonProgress::new("create");
    let mut control = CreateControl::new();
    if args.progress {
        control.progress = Some(&mut progress);
    } else if args.json_progress {
        control.progress = Some(&mut json_progress);
    }
    let report = match format {
        Format::Zip => {
            let password =
                resolve_create_password(args.addpassword, args.password_file.as_deref())?;
            let options = ZipCreateOptions {
                level: args.level.unwrap_or(6),
                reproducible: args.reproducible,
                strategy: args.zip_strategy.map(Into::into).unwrap_or_default(),
            };
            let summary = if let Some(volume_size) = args.volume_size {
                create_zip_volumes_with_control(
                    &args.output,
                    &args.inputs,
                    args.overwrite,
                    &options,
                    password.as_deref(),
                    volume_size,
                    &mut control,
                    cancel,
                    &limits,
                )?
            } else {
                create_zip_file_with_control(
                    &args.output,
                    &args.inputs,
                    args.overwrite,
                    &options,
                    password.as_deref(),
                    &mut control,
                    cancel,
                    &limits,
                )?
            };
            CreateReport {
                entries: summary.entries,
                bytes: summary.uncompressed_size,
            }
        }
        Format::Tar => {
            // Raw tar has no compression level. Reject any explicit value
            // (including 6) instead of pretending to honor it.
            if args.level.is_some() {
                return Err(RnError::usage(
                    "compression level is not valid for uncompressed tar; omit --level",
                ));
            }
            let options = TarCreateOptions {
                reproducible: args.reproducible,
                compression: TarCompression::None,
                threads: 1,
            };
            let summary = create_tar_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::TarGz => {
            // Per profile, gzip level 0 is a valid uncompressed Deflate stream
            // (not Store fallback) and the default is 6.
            let level = args.level.unwrap_or(6);
            let options = TarCreateOptions {
                reproducible: args.reproducible,
                compression: TarCompression::Gzip(level),
                threads: 1,
            };
            let summary = create_tar_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::TarBz2 => {
            // Bzip2's legal block levels are 1..=9; the profile maps 0 to the
            // fastest legal level 1 and defaults to 9.
            let level = args.level.unwrap_or(9);
            let options = TarCreateOptions {
                reproducible: args.reproducible,
                compression: TarCompression::Bzip2(level),
                threads: 1,
            };
            let summary = create_tar_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::TarXz => {
            // XZ presets 0..=9 map directly to lzma-rust2 presets with CRC64.
            // The library's encoder memory estimate is checked against the
            // shared memory budget in the tar creator before opening output.
            let level = args.level.unwrap_or(6);
            let options = TarCreateOptions {
                reproducible: args.reproducible,
                compression: TarCompression::Xz(level),
                threads: args.threads.unwrap_or(1),
            };
            let summary = create_tar_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::Gzip => {
            let level = args.level.unwrap_or(6);
            let options = GzipCreateOptions { level };
            let summary = create_gzip_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::Bzip2 => {
            let level = args.level.unwrap_or(9);
            let options = Bzip2CreateOptions { level };
            let summary = create_bzip2_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::Xz => {
            let level = args.level.unwrap_or(6);
            let options = XzCreateOptions {
                level,
                threads: args.threads.unwrap_or(1),
            };
            let summary = create_xz_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::Lz4 => {
            let summary = create_lz4_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &Lz4CreateOptions,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::Brotli => {
            let options = BrotliCreateOptions {
                quality: args.level.unwrap_or(6),
            };
            let summary = create_brotli_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::Zstd => {
            let options = ZstdCreateOptions {
                level: args.level.unwrap_or(6),
            };
            let summary = create_zstd_file_with_control(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &mut control,
                cancel,
                &limits,
            )?;
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
        Format::SevenZ => {
            let password =
                resolve_create_password(args.addpassword, args.password_file.as_deref())?;
            if args.encrypt_headers && password.is_none() {
                return Err(RnError::usage(
                    "--encrypt-headers requires --addpassword or --password-file",
                ));
            }
            let filters: Vec<SevenZFilter> = args
                .sevenz_filters
                .iter()
                .copied()
                .map(Into::into)
                .collect();
            let codec: SevenZCodec = args
                .sevenz_codec
                .map(Into::into)
                .unwrap_or(SevenZCodec::Lzma2);
            let lzma_dict_size = args
                .sevenz_dict_size
                .map(|value| {
                    u32::try_from(value).map_err(|_| RnError::usage("--7z-dict-size is too large"))
                })
                .transpose()?;
            let ppmd_memory = args
                .sevenz_ppmd_memory
                .map(|value| {
                    u32::try_from(value)
                        .map_err(|_| RnError::usage("--7z-ppmd-memory is too large"))
                })
                .transpose()?;
            let options = SevenZCreateOptions {
                level: args.level.unwrap_or(6),
                reproducible: args.reproducible,
                codec,
                solid: args.solid,
                encrypt_headers: args.encrypt_headers,
                filters,
                lzma_dict_size,
                threads: args.threads.unwrap_or(1),
                ppmd_order: args.sevenz_ppmd_order,
                ppmd_memory,
            };
            let sevenz_password = password.as_deref().map(Password::from);
            let summary = if let Some(volume_size) = args.volume_size {
                create_sevenz_volumes_with_control(
                    &args.output,
                    &args.inputs,
                    args.overwrite,
                    &options,
                    sevenz_password.as_ref(),
                    volume_size,
                    &mut control,
                    cancel,
                    &limits,
                )?
            } else {
                create_sevenz_file_with_control(
                    &args.output,
                    &args.inputs,
                    args.overwrite,
                    &options,
                    sevenz_password.as_ref(),
                    &mut control,
                    cancel,
                    &limits,
                )?
            };
            CreateReport {
                entries: summary.entries,
                bytes: summary.file_bytes,
            }
        }
    };
    if args.json {
        println!(
            "{{\"operation\":\"create\",\"format\":\"{}\",\"entries\":{},\"bytes\":{}}}",
            format_label(format),
            report.entries,
            report.bytes
        );
    }
    Ok(())
}

/// Dispatches `modify` to the ZIP modification API.
///
/// The first slice accepts ZIP only and always writes a separate pending
/// output that is committed after validation. Delete/update are logical
/// central-directory operations; old local data may remain in the copied
/// prefix and is not a secure-delete guarantee.
fn modify(args: ModifyArgs, cancel: &CancelToken) -> Result<(), RnError> {
    let mut operations = Vec::new();
    for name in &args.delete {
        operations.push(ZipModifyOp::Delete(name.clone()));
    }
    for replacement in &args.replace {
        operations.push(ZipModifyOp::Replace {
            name: replacement.name.clone(),
            path: replacement.path.clone(),
        });
    }
    for path in &args.add {
        operations.push(ZipModifyOp::Add(path.clone()));
    }
    let options = ZipModifyOptions {
        create: ZipCreateOptions {
            level: args.level.unwrap_or(6),
            reproducible: args.reproducible,
            strategy: args.zip_strategy.map(Into::into).unwrap_or_default(),
        },
        read: ZipReadOptions {
            name_encoding: args.zip_name_encoding,
        },
    };
    let summary = modify_zip_file(
        &args.archive,
        &args.output,
        args.overwrite,
        &operations,
        &options,
        cancel,
        &Limits::default(),
    )?;
    if args.json {
        println!(
            "{{\"operation\":\"modify\",\"format\":\"zip\",\"entries\":{},\"added\":{},\"replaced\":{},\"deleted\":{},\"uncompressed_size\":{}}}",
            summary.entries,
            summary.added,
            summary.replaced,
            summary.deleted,
            summary.uncompressed_size
        );
    } else {
        println!(
            "Modified ZIP: {} entries (+{} added, {} replaced, {} deleted)",
            summary.entries, summary.added, summary.replaced, summary.deleted
        );
    }
    Ok(())
}

/// Format-neutral creation summary used by `create --json`.
struct CreateReport {
    entries: u64,
    bytes: u64,
}

/// Returns the stable lowercase format label used by JSON output.
fn format_label(format: Format) -> &'static str {
    match format {
        Format::Zip => "zip",
        Format::SevenZ => "7z",
        Format::Tar => "tar",
        Format::TarGz => "tar.gz",
        Format::TarBz2 => "tar.bz2",
        Format::TarXz => "tar.xz",
        Format::Gzip => "gzip",
        Format::Bzip2 => "bzip2",
        Format::Xz => "xz",
        Format::Lz4 => "lz4",
        Format::Brotli => "brotli",
        Format::Zstd => "zstd",
    }
}

/// CLI conflict callback backing `extract --conflict ask`.
///
/// Prompt text is written to standard error so stdout remains reserved for
/// machine-readable or list output. EOF, an unrecognized answer or a read
/// failure resolves to `Fail`, which aborts without writing that entry.
struct AskConflictResolver;

impl ConflictResolver for AskConflictResolver {
    fn resolve(&mut self, context: &ConflictContext<'_>) -> ConflictDecision {
        loop {
            eprint!(
                "destination exists: {} [o]verwrite, [s]kip, [r]ename, [a]bort: ",
                context.path.display()
            );
            let mut answer = String::new();
            match io::stdin().lock().read_line(&mut answer) {
                Ok(0) | Err(_) => return ConflictDecision::Fail,
                Ok(_) => match answer.trim().to_ascii_lowercase().as_str() {
                    "o" | "overwrite" => return ConflictDecision::Overwrite,
                    "s" | "skip" => return ConflictDecision::Skip,
                    "r" | "rename" => return ConflictDecision::Rename,
                    "a" | "abort" | "fail" => return ConflictDecision::Fail,
                    _ => {}
                },
            }
        }
    }
}

/// Minimal progress sink for the first CLI progress surface.
///
/// It writes one line per selected entry to standard error. The sink is
/// deliberately human-readable only; the future structured/JSON surface will
/// use the library event types instead of parsing these lines.
struct CliProgress {
    /// Operation label printed before progress lines.
    prefix: &'static str,
}

impl CliProgress {
    /// Creates a progress sink for one operation label.
    fn new(prefix: &'static str) -> Self {
        Self { prefix }
    }
}

impl ProgressSink for CliProgress {
    fn report(&mut self, event: &ProgressEvent) {
        match event {
            ProgressEvent::Started {
                total_entries,
                total_bytes,
                ..
            } => eprintln!(
                "{}: started (entries={}, bytes={})",
                self.prefix,
                total_entries
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "?".to_owned()),
                total_bytes
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "?".to_owned())
            ),
            ProgressEvent::EntryStarted { index, path, kind } => {
                eprintln!(
                    "{}: [{index}] {} {}",
                    self.prefix,
                    entry_kind_label(*kind),
                    display_progress_path(path)
                );
            }
            ProgressEvent::EntryFinished {
                index, bytes, path, ..
            } => {
                eprintln!(
                    "{}: [{index}] finished {bytes} bytes ({})",
                    self.prefix,
                    display_progress_path(path)
                );
            }
            ProgressEvent::Finished { entries } => {
                eprintln!("{}: finished ({entries} entries)", self.prefix);
            }
        }
    }
}

/// Newline-delimited JSON progress sink used by `--json-progress`.
///
/// Events are written to stderr so stdout remains the final JSON result (or a
/// list array). The protocol is intentionally small: one object per line with
/// an `event` field. It is separate from the final `--json` result and does
/// not add a JSON error envelope to stdout.
struct JsonProgress {
    /// Operation label included in every event.
    prefix: &'static str,
}

impl JsonProgress {
    /// Creates a JSON progress sink for one operation label.
    fn new(prefix: &'static str) -> Self {
        Self { prefix }
    }
}

impl ProgressSink for JsonProgress {
    fn report(&mut self, event: &ProgressEvent) {
        match event {
            ProgressEvent::Started {
                total_entries,
                total_bytes,
                ..
            } => {
                let entries = total_entries
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "null".to_owned());
                let bytes = total_bytes
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "null".to_owned());
                eprintln!(
                    "{{\"event\":\"started\",\"operation\":\"{}\",\"total_entries\":{entries},\"total_bytes\":{bytes}}}",
                    self.prefix
                );
            }
            ProgressEvent::EntryStarted { index, path, kind } => {
                eprintln!(
                    "{{\"event\":\"entry_started\",\"operation\":\"{}\",\"index\":{index},\"kind\":\"{}\",\"path\":\"{}\"}}",
                    self.prefix,
                    entry_kind_label(*kind),
                    json_escape(&path.to_string_lossy())
                );
            }
            ProgressEvent::EntryFinished {
                index,
                path,
                kind,
                bytes,
            } => {
                eprintln!(
                    "{{\"event\":\"entry_finished\",\"operation\":\"{}\",\"index\":{index},\"kind\":\"{}\",\"bytes\":{bytes},\"path\":\"{}\"}}",
                    self.prefix,
                    entry_kind_label(*kind),
                    json_escape(&path.to_string_lossy())
                );
            }
            ProgressEvent::Finished { entries } => {
                eprintln!(
                    "{{\"event\":\"finished\",\"operation\":\"{}\",\"entries\":{entries}}}",
                    self.prefix
                );
            }
        }
    }
}

/// Returns the short human label used by progress output.
fn entry_kind_label(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Directory => "dir",
        EntryKind::Symlink => "link",
    }
}

/// Escapes control characters in a progress path for terminal safety.
fn display_progress_path(path: &std::path::Path) -> String {
    let text = path.to_string_lossy();
    let mut result = String::new();
    for character in text.chars() {
        if character.is_control() {
            result.push_str(&format!("\\u{{{:04X}}}", character as u32));
        } else {
            result.push(character);
        }
    }
    result
}

/// Escapes a string for inclusion in a JSON string literal.
pub(crate) fn json_escape(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            character if character.is_control() => {
                result.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => result.push(character),
        }
    }
    result
}

/// Dispatches `extract` to the matching content-detected archive adapter.
///
/// The destination directory must already exist; the library's `TargetDir`
/// opens it as a capability root. `--overwrite` is passed through so the
/// adapters can keep the default no-replace policy. `--unrar` is currently
/// unused because RAR is deferred out of v0.1.0 and has no backend.
/// `--zip-name-encoding` is passed to the ZIP reader and rejected for
/// non-ZIP inputs.
fn extract(args: ExtractArgs, cancel: &CancelToken) -> Result<(), RnError> {
    let limits = Limits::default();
    let format = detect_read_format(&args.archive)?;
    if args.threads.is_some() && !matches!(format, ReadFormat::TarXz | ReadFormat::Xz) {
        return Err(RnError::usage(
            "--threads for read/extract is supported only for tar.xz or standalone XZ",
        ));
    }
    validate_zip_name_encoding(format, args.zip_name_encoding)?;
    validate_archive_password_file(format, args.password_file.as_deref())?;
    validate_volume_format(format, &args.archive)?;
    let conflict = match (args.overwrite, args.conflict) {
        (true, Some(_)) => {
            return Err(RnError::usage(
                "--overwrite and --conflict cannot be used together",
            ));
        }
        (true, None) => ConflictPolicy::Overwrite,
        (false, Some(ConflictArg::Fail)) | (false, None) => ConflictPolicy::Fail,
        (false, Some(ConflictArg::Overwrite)) => ConflictPolicy::Overwrite,
        (false, Some(ConflictArg::Skip)) => ConflictPolicy::Skip,
        (false, Some(ConflictArg::Rename)) => ConflictPolicy::Rename,
        (false, Some(ConflictArg::Ask)) => ConflictPolicy::Ask,
    };
    let selection = Selection::from_patterns(&args.include, &args.exclude)?;
    let mut ask_resolver = AskConflictResolver;
    let mut progress = CliProgress::new("extract");
    let mut json_progress = JsonProgress::new("extract");
    let mut extract_options = ExtractOptions::new();
    extract_options.selection = selection;
    extract_options.conflict = conflict;
    extract_options.threads = args.threads.unwrap_or(1);
    if conflict == ConflictPolicy::Ask {
        extract_options.conflict_resolver = Some(&mut ask_resolver);
    }
    if args.progress {
        extract_options.progress = Some(&mut progress);
    } else if args.json_progress {
        extract_options.progress = Some(&mut json_progress);
    }
    let (files, bytes) = match format {
        ReadFormat::Zip => {
            let options = ZipReadOptions {
                name_encoding: args.zip_name_encoding,
            };
            let summary = if is_volume_path(&args.archive) {
                run_with_optional_password(args.password_file.as_deref(), |password| {
                    extract_zip_volumes_with_extract_options(
                        &args.archive,
                        &args.directory,
                        &options,
                        password,
                        &mut extract_options,
                        cancel,
                        &limits,
                    )
                })?
            } else {
                let password = resolve_zip_read_password(
                    &args.archive,
                    args.zip_name_encoding,
                    args.password_file.as_deref(),
                    true,
                )?;
                extract_zip_file_with_extract_options(
                    &args.archive,
                    &args.directory,
                    &options,
                    &password,
                    &mut extract_options,
                    cancel,
                    &limits,
                )?
            };
            // Normalize the adapter summary to the format-neutral pair.
            (summary.files, summary.bytes)
        }
        ReadFormat::SevenZ => {
            let summary = if is_volume_path(&args.archive) {
                run_with_optional_password(args.password_file.as_deref(), |password| {
                    let password = Password::from(password);
                    extract_sevenz_volumes_with_extract_options(
                        &args.archive,
                        &password,
                        &args.directory,
                        &mut extract_options,
                        cancel,
                        &limits,
                    )
                })?
            } else {
                let password = resolve_sevenz_read_password(
                    &args.archive,
                    args.password_file.as_deref(),
                    true,
                )?;
                let password = Password::from(password.as_str());
                extract_sevenz_file_with_extract_options(
                    &args.archive,
                    &password,
                    &args.directory,
                    &mut extract_options,
                    cancel,
                    &limits,
                )?
            };
            (summary.files, summary.bytes)
        }
        ReadFormat::Tar | ReadFormat::TarGz | ReadFormat::TarBz2 | ReadFormat::TarXz => {
            let summary = extract_tar_file_with_options(
                &args.archive,
                &args.directory,
                format.tar_stream_format().ok_or_else(|| {
                    RnError::new(ErrorCode::InternalError, "tar format is missing")
                })?,
                &mut extract_options,
                cancel,
                &limits,
            )?;
            (summary.files, summary.bytes)
        }
        ReadFormat::Gzip => {
            let summary = extract_gzip_file_with_options(
                &args.archive,
                &args.directory,
                &mut extract_options,
                cancel,
                &limits,
            )?;
            (summary.files, summary.bytes)
        }
        ReadFormat::Bzip2 => {
            let summary = extract_bzip2_file_with_options(
                &args.archive,
                &args.directory,
                &mut extract_options,
                cancel,
                &limits,
            )?;
            (summary.files, summary.bytes)
        }
        ReadFormat::Xz => {
            let summary = extract_xz_file_with_options(
                &args.archive,
                &args.directory,
                &mut extract_options,
                cancel,
                &limits,
            )?;
            (summary.files, summary.bytes)
        }
        ReadFormat::Lz4 => {
            let summary = extract_lz4_file_with_options(
                &args.archive,
                &args.directory,
                &mut extract_options,
                cancel,
                &limits,
            )?;
            (summary.files, summary.bytes)
        }
        ReadFormat::Brotli => {
            let summary = extract_brotli_file_with_options(
                &args.archive,
                &args.directory,
                &mut extract_options,
                cancel,
                &limits,
            )?;
            (summary.files, summary.bytes)
        }
        ReadFormat::Zstd => {
            let summary = extract_zstd_file_with_options(
                &args.archive,
                &args.directory,
                &mut extract_options,
                cancel,
                &limits,
            )?;
            (summary.files, summary.bytes)
        }
    };
    if args.json {
        println!(
            "{{\"operation\":\"extract\",\"files\":{},\"bytes\":{}}}",
            files, bytes
        );
    }
    Ok(())
}

/// Lists entries using a common human-readable table for ZIP, 7z and tar families.
///
/// ZIP entries come from validated central/local headers; 7z entries come from
/// the validated 7z header; tar entries require draining the stream (and its
/// wrapper), so this command may do full decompression even though it writes no
/// files. Control/non-UTF-8 name bytes are escaped by the adapters'
/// `display_name` before printing.
fn list(args: ReadArgs, cancel: &CancelToken) -> Result<(), RnError> {
    let limits = Limits::default();
    if args.progress || args.json_progress {
        return Err(RnError::usage(
            "--progress/--json-progress are supported by extract, test and create, not list",
        ));
    }
    let selection = Selection::from_patterns(&args.include, &args.exclude)?;
    let format = detect_read_format(&args.archive)?;
    if args.threads.is_some() && !matches!(format, ReadFormat::TarXz | ReadFormat::Xz) {
        return Err(RnError::usage(
            "--threads for read/extract is supported only for tar.xz or standalone XZ",
        ));
    }
    validate_zip_name_encoding(format, args.zip_name_encoding)?;
    validate_archive_password_file(format, args.password_file.as_deref())?;
    validate_volume_format(format, &args.archive)?;
    let rows: Vec<ListRow> = match format {
        ReadFormat::Zip => {
            let entries = if is_volume_path(&args.archive) {
                let options = ZipReadOptions {
                    name_encoding: args.zip_name_encoding,
                };
                run_with_optional_password(args.password_file.as_deref(), |password| {
                    list_zip_volumes_with_options_and_password(
                        &args.archive,
                        &options,
                        password,
                        &limits,
                    )
                })?
            } else {
                let password = resolve_zip_read_password(
                    &args.archive,
                    args.zip_name_encoding,
                    args.password_file.as_deref(),
                    false,
                )?;
                open_zip_with_password(&args.archive, args.zip_name_encoding, &password)?
                    .entries()
                    .to_vec()
            };
            entries
                .iter()
                .filter(|entry| selection.matches(entry.safe_path().as_path()))
                .map(|entry| ListRow {
                    size: entry.uncompressed_size(),
                    modified: entry.modified().map(|time| time.to_string()),
                    kind: entry.kind(),
                    name: entry.display_name(),
                })
                .collect()
        }
        ReadFormat::SevenZ => {
            let entries = if is_volume_path(&args.archive) {
                run_with_optional_password(args.password_file.as_deref(), |password| {
                    let password = Password::from(password);
                    list_sevenz_volumes_with_password(&args.archive, &password, cancel, &limits)
                })?
            } else {
                let password = resolve_sevenz_read_password(
                    &args.archive,
                    args.password_file.as_deref(),
                    false,
                )?;
                open_sevenz_with_password(&args.archive, &password)?
                    .entries()
                    .to_vec()
            };
            entries
                .iter()
                .filter(|entry| selection.matches(entry.safe_path().as_path()))
                .map(|entry| ListRow {
                    size: entry.size(),
                    modified: entry.modified().map(|time| time.to_string()),
                    kind: entry.kind(),
                    name: entry.display_name(),
                })
                .collect()
        }
        ReadFormat::Tar | ReadFormat::TarGz | ReadFormat::TarBz2 | ReadFormat::TarXz => {
            let stream_format = format
                .tar_stream_format()
                .ok_or_else(|| RnError::new(ErrorCode::InternalError, "tar format is missing"))?;
            let entries = list_tar_file_with_threads(
                &args.archive,
                stream_format,
                cancel,
                &limits,
                args.threads.unwrap_or(1),
            )?;
            entries
                .into_iter()
                .filter(|entry| selection.matches(entry.safe_path().as_path()))
                .map(|entry| ListRow {
                    size: entry.size(),
                    modified: entry.modified().map(|time| time.to_string()),
                    kind: entry.kind(),
                    name: entry.display_name(),
                })
                .collect()
        }
        ReadFormat::Gzip => list_gzip_file(&args.archive, cancel, &limits)?
            .into_iter()
            .filter(|entry| selection.matches(Path::new(entry.name())))
            .map(|entry| ListRow {
                size: entry.size(),
                modified: None,
                kind: EntryKind::File,
                name: entry.name().to_owned(),
            })
            .collect(),
        ReadFormat::Bzip2 => list_bzip2_file(&args.archive, cancel, &limits)?
            .into_iter()
            .filter(|entry| selection.matches(Path::new(entry.name())))
            .map(|entry| ListRow {
                size: entry.size(),
                modified: None,
                kind: EntryKind::File,
                name: entry.name().to_owned(),
            })
            .collect(),
        ReadFormat::Xz => {
            list_xz_file_with_threads(&args.archive, cancel, &limits, args.threads.unwrap_or(1))?
                .into_iter()
                .filter(|entry| selection.matches(Path::new(entry.name())))
                .map(|entry| ListRow {
                    size: entry.size(),
                    modified: None,
                    kind: EntryKind::File,
                    name: entry.name().to_owned(),
                })
                .collect()
        }
        ReadFormat::Lz4 => list_lz4_file(&args.archive, cancel, &limits)?
            .into_iter()
            .filter(|entry| selection.matches(Path::new(entry.name())))
            .map(|entry| ListRow {
                size: entry.size(),
                modified: None,
                kind: EntryKind::File,
                name: entry.name().to_owned(),
            })
            .collect(),
        ReadFormat::Brotli => list_brotli_file(&args.archive, cancel, &limits)?
            .into_iter()
            .filter(|entry| selection.matches(Path::new(entry.name())))
            .map(|entry| ListRow {
                size: entry.size(),
                modified: None,
                kind: EntryKind::File,
                name: entry.name().to_owned(),
            })
            .collect(),
        ReadFormat::Zstd => list_zstd_file(&args.archive, cancel, &limits)?
            .into_iter()
            .filter(|entry| selection.matches(Path::new(entry.name())))
            .map(|entry| ListRow {
                size: entry.size(),
                modified: None,
                kind: EntryKind::File,
                name: entry.name().to_owned(),
            })
            .collect(),
    };
    if args.json {
        print_list_json(&rows);
    } else {
        print_list_header();
        for row in &rows {
            let modified = row.modified.as_deref().unwrap_or("-------------------");
            print_list_row(row.size, modified, row.kind, &row.name);
        }
    }
    Ok(())
}

/// One format-neutral row collected before human or JSON list output.
struct ListRow {
    size: u64,
    modified: Option<String>,
    kind: EntryKind,
    name: String,
}

/// Prints the list result as a stable JSON array.
fn print_list_json(rows: &[ListRow]) {
    print!("[");
    for (index, row) in rows.iter().enumerate() {
        if index != 0 {
            print!(",");
        }
        let modified = match &row.modified {
            Some(value) => format!("\"{}\"", json_escape(value)),
            None => "null".to_owned(),
        };
        print!(
            "{{\"size\":{},\"modified\":{},\"kind\":\"{}\",\"name\":\"{}\"}}",
            row.size,
            modified,
            entry_kind_label(row.kind),
            json_escape(&row.name)
        );
    }
    println!("]");
}

/// Prints archive-level information for humans.
///
/// ZIP reports declared compression totals, ZIP64/comment metadata. 7z reports
/// entry counts and total file bytes. Tar reports counts and total file bytes
/// rather than a compressed size because its compressed size is not a sum of
/// per-entry containers (and raw tar is not compressed at all). Output layout is
/// stable enough for tests but is not a JSON/machine-readable API.
fn info(args: ReadArgs, cancel: &CancelToken) -> Result<(), RnError> {
    let limits = Limits::default();
    if args.progress || args.json_progress || !args.include.is_empty() || !args.exclude.is_empty() {
        return Err(RnError::usage(
            "--include/--exclude/--progress/--json-progress are not valid for info",
        ));
    }
    let format = detect_read_format(&args.archive)?;
    if args.threads.is_some() && !matches!(format, ReadFormat::TarXz | ReadFormat::Xz) {
        return Err(RnError::usage(
            "--threads for read/extract is supported only for tar.xz or standalone XZ",
        ));
    }
    validate_zip_name_encoding(format, args.zip_name_encoding)?;
    validate_archive_password_file(format, args.password_file.as_deref())?;
    validate_volume_format(format, &args.archive)?;
    match format {
        ReadFormat::Zip => {
            let info = if is_volume_path(&args.archive) {
                let options = ZipReadOptions {
                    name_encoding: args.zip_name_encoding,
                };
                run_with_optional_password(args.password_file.as_deref(), |password| {
                    info_zip_volumes_with_options_and_password(
                        &args.archive,
                        &options,
                        password,
                        &limits,
                    )
                })?
            } else {
                let password = resolve_zip_read_password(
                    &args.archive,
                    args.zip_name_encoding,
                    args.password_file.as_deref(),
                    false,
                )?;
                open_zip_with_password(&args.archive, args.zip_name_encoding, &password)?.info()
            };
            if args.json {
                println!(
                    "{{\"format\":\"ZIP\",\"entries\":{},\"uncompressed_size\":{},\"compressed_size\":{},\"zip64\":{},\"comment_length\":{}}}",
                    info.entries,
                    info.uncompressed_size,
                    info.compressed_size,
                    info.zip64,
                    info.comment_length
                );
            } else {
                println!("Format: ZIP");
                println!("Entries: {}", info.entries);
                println!("Uncompressed size: {}", info.uncompressed_size);
                println!("Compressed size: {}", info.compressed_size);
                println!("ZIP64: {}", if info.zip64 { "yes" } else { "no" });
                println!("Comment length: {}", info.comment_length);
            }
        }
        ReadFormat::SevenZ => {
            let info = if is_volume_path(&args.archive) {
                run_with_optional_password(args.password_file.as_deref(), |password| {
                    let password = Password::from(password);
                    info_sevenz_volumes_with_password(&args.archive, &password, &limits)
                })?
            } else {
                let password = resolve_sevenz_read_password(
                    &args.archive,
                    args.password_file.as_deref(),
                    false,
                )?;
                open_sevenz_with_password(&args.archive, &password)?.info()
            };
            if args.json {
                println!(
                    "{{\"format\":\"7z\",\"entries\":{},\"files\":{},\"directories\":{},\"symlinks\":{},\"file_bytes\":{}}}",
                    info.entries, info.files, info.directories, info.symlinks, info.file_bytes
                );
            } else {
                println!("Format: 7z");
                println!("Entries: {}", info.entries);
                println!("Regular files: {}", info.files);
                println!("Directories: {}", info.directories);
                println!("Symbolic links: {}", info.symlinks);
                println!("File bytes: {}", info.file_bytes);
            }
        }
        ReadFormat::Bzip2 => {
            let info = info_bzip2_file(&args.archive, cancel, &limits)?;
            if args.json {
                println!(
                    "{{\"format\":\"bzip2\",\"entries\":{},\"files\":{},\"file_bytes\":{}}}",
                    info.entries, info.files, info.file_bytes
                );
            } else {
                println!("Format: bzip2");
                println!("Entries: {}", info.entries);
                println!("Regular files: {}", info.files);
                println!("File bytes: {}", info.file_bytes);
            }
        }
        ReadFormat::Xz => {
            let info = info_xz_file_with_threads(
                &args.archive,
                cancel,
                &limits,
                args.threads.unwrap_or(1),
            )?;
            if args.json {
                println!(
                    "{{\"format\":\"xz\",\"entries\":{},\"files\":{},\"file_bytes\":{}}}",
                    info.entries, info.files, info.file_bytes
                );
            } else {
                println!("Format: xz");
                println!("Entries: {}", info.entries);
                println!("Regular files: {}", info.files);
                println!("File bytes: {}", info.file_bytes);
            }
        }
        ReadFormat::Lz4 => {
            let info = info_lz4_file(&args.archive, cancel, &limits)?;
            if args.json {
                println!(
                    "{{\"format\":\"lz4\",\"entries\":{},\"files\":{},\"file_bytes\":{}}}",
                    info.entries, info.files, info.file_bytes
                );
            } else {
                println!("Format: lz4");
                println!("Entries: {}", info.entries);
                println!("Regular files: {}", info.files);
                println!("File bytes: {}", info.file_bytes);
            }
        }
        ReadFormat::Brotli => {
            let info = info_brotli_file(&args.archive, cancel, &limits)?;
            if args.json {
                println!(
                    "{{\"format\":\"brotli\",\"entries\":{},\"files\":{},\"file_bytes\":{}}}",
                    info.entries, info.files, info.file_bytes
                );
            } else {
                println!("Format: brotli");
                println!("Entries: {}", info.entries);
                println!("Regular files: {}", info.files);
                println!("File bytes: {}", info.file_bytes);
            }
        }
        ReadFormat::Zstd => {
            let info = info_zstd_file(&args.archive, cancel, &limits)?;
            if args.json {
                println!(
                    "{{\"format\":\"zstd\",\"entries\":{},\"files\":{},\"file_bytes\":{}}}",
                    info.entries, info.files, info.file_bytes
                );
            } else {
                println!("Format: zstd");
                println!("Entries: {}", info.entries);
                println!("Regular files: {}", info.files);
                println!("File bytes: {}", info.file_bytes);
            }
        }
        ReadFormat::Tar | ReadFormat::TarGz | ReadFormat::TarBz2 | ReadFormat::TarXz => {
            let stream_format = format
                .tar_stream_format()
                .ok_or_else(|| RnError::new(ErrorCode::InternalError, "tar format is missing"))?;
            let entries = list_tar_file_with_threads(
                &args.archive,
                stream_format,
                cancel,
                &limits,
                args.threads.unwrap_or(1),
            )?;
            let files = entries
                .iter()
                .filter(|entry| entry.kind() == EntryKind::File)
                .count();
            let directories = entries
                .iter()
                .filter(|entry| entry.kind() == EntryKind::Directory)
                .count();
            let symlinks = entries
                .iter()
                .filter(|entry| entry.kind() == EntryKind::Symlink)
                .count();
            // Entry sizes were already bounded by Limits during parsing; the
            // saturating fold keeps this display-only sum panic-free even if a
            // future adapter exposes a different total policy.
            let file_bytes = entries
                .iter()
                .filter(|entry| entry.kind() == EntryKind::File)
                .fold(0_u64, |total, entry| total.saturating_add(entry.size()));
            if args.json {
                println!(
                    "{{\"format\":\"{}\",\"entries\":{},\"files\":{files},\"directories\":{directories},\"symlinks\":{symlinks},\"file_bytes\":{file_bytes}}}",
                    format.label(),
                    entries.len()
                );
            } else {
                println!("Format: {}", format.label());
                println!("Entries: {}", entries.len());
                println!("Regular files: {files}");
                println!("Directories: {directories}");
                println!("Symbolic links: {symlinks}");
                println!("File bytes: {file_bytes}");
            }
        }
        ReadFormat::Gzip => {
            let info = info_gzip_file(&args.archive, cancel, &limits)?;
            if args.json {
                println!(
                    "{{\"format\":\"gzip\",\"entries\":{},\"files\":{},\"file_bytes\":{}}}",
                    info.entries, info.files, info.file_bytes
                );
            } else {
                println!("Format: gzip");
                println!("Entries: {}", info.entries);
                println!("Regular files: {}", info.files);
                println!("File bytes: {}", info.file_bytes);
            }
        }
    }
    Ok(())
}

/// Verifies an archive without writing extracted files.
///
/// ZIP recomputes each entry's CRC-32 and size. 7z decodes each entry and
/// validates its declared CRC/size. Raw tar checks header/path/data structure
/// and stream length only (tar has no per-entry checksum). tar.gz and tar.bz2
/// validate their wrapper CRCs; tar.xz validates the stream/check selected by
/// the XZ header. The printed message deliberately names the wrapper guarantee
/// so tar's lack of a per-entry checksum is not hidden behind ZIP's "verified"
/// wording.
fn test(args: ReadArgs, cancel: &CancelToken) -> Result<(), RnError> {
    let limits = Limits::default();
    let format = detect_read_format(&args.archive)?;
    if args.threads.is_some() && !matches!(format, ReadFormat::TarXz | ReadFormat::Xz) {
        return Err(RnError::usage(
            "--threads for read/extract is supported only for tar.xz or standalone XZ",
        ));
    }
    validate_zip_name_encoding(format, args.zip_name_encoding)?;
    validate_archive_password_file(format, args.password_file.as_deref())?;
    validate_volume_format(format, &args.archive)?;
    let selection = Selection::from_patterns(&args.include, &args.exclude)?;
    let mut progress = CliProgress::new("test");
    let mut json_progress = JsonProgress::new("test");
    let mut test_options = TestOptions::new();
    test_options.selection = selection;
    test_options.threads = args.threads.unwrap_or(1);
    if args.progress {
        test_options.progress = Some(&mut progress);
    } else if args.json_progress {
        test_options.progress = Some(&mut json_progress);
    }
    let (files, bytes, note) = match format {
        ReadFormat::Zip => {
            let options = ZipReadOptions {
                name_encoding: args.zip_name_encoding,
            };
            let summary = if is_volume_path(&args.archive) {
                run_with_optional_password(args.password_file.as_deref(), |password| {
                    test_zip_volumes_with_test_options(
                        &args.archive,
                        &options,
                        password,
                        &mut test_options,
                        cancel,
                        &limits,
                    )
                })?
            } else {
                let password = resolve_zip_read_password(
                    &args.archive,
                    args.zip_name_encoding,
                    args.password_file.as_deref(),
                    true,
                )?;
                test_zip_file_with_test_options(
                    &args.archive,
                    &options,
                    &password,
                    &mut test_options,
                    cancel,
                    &limits,
                )?
            };
            (summary.files, summary.bytes, "zip crc/size verified")
        }
        ReadFormat::SevenZ => {
            let summary = if is_volume_path(&args.archive) {
                run_with_optional_password(args.password_file.as_deref(), |password| {
                    let password = Password::from(password);
                    test_sevenz_volumes_with_test_options(
                        &args.archive,
                        &password,
                        &mut test_options,
                        cancel,
                        &limits,
                    )
                })?
            } else {
                let password = resolve_sevenz_read_password(
                    &args.archive,
                    args.password_file.as_deref(),
                    true,
                )?;
                let password = Password::from(password.as_str());
                test_sevenz_file_with_test_options(
                    &args.archive,
                    &password,
                    &mut test_options,
                    cancel,
                    &limits,
                )?
            };
            (summary.files, summary.bytes, "7z crc/size verified")
        }
        ReadFormat::Tar | ReadFormat::TarGz | ReadFormat::TarBz2 | ReadFormat::TarXz => {
            let stream_format = format
                .tar_stream_format()
                .ok_or_else(|| RnError::new(ErrorCode::InternalError, "tar format is missing"))?;
            let summary = test_tar_file_with_options(
                &args.archive,
                stream_format,
                &mut test_options,
                cancel,
                &limits,
            )?;
            let note = match format {
                ReadFormat::Tar => "tar has no per-file checksum",
                ReadFormat::TarGz => "gzip CRC verified; tar has no per-file checksum",
                ReadFormat::TarBz2 => "bzip2 CRC verified; tar has no per-file checksum",
                ReadFormat::TarXz => "xz stream validated; tar has no per-file checksum",
                ReadFormat::Zip
                | ReadFormat::SevenZ
                | ReadFormat::Gzip
                | ReadFormat::Bzip2
                | ReadFormat::Xz
                | ReadFormat::Lz4
                | ReadFormat::Brotli
                | ReadFormat::Zstd => {
                    unreachable!("non-tar handled above")
                }
            };
            (summary.files, summary.bytes, note)
        }
        ReadFormat::Gzip => {
            let summary =
                test_gzip_file_with_options(&args.archive, &mut test_options, cancel, &limits)?;
            (summary.files, summary.bytes, "gzip CRC verified")
        }
        ReadFormat::Bzip2 => {
            let summary =
                test_bzip2_file_with_options(&args.archive, &mut test_options, cancel, &limits)?;
            (summary.files, summary.bytes, "bzip2 CRC verified")
        }
        ReadFormat::Xz => {
            let summary =
                test_xz_file_with_options(&args.archive, &mut test_options, cancel, &limits)?;
            (summary.files, summary.bytes, "xz stream validated")
        }
        ReadFormat::Lz4 => {
            let summary =
                test_lz4_file_with_options(&args.archive, &mut test_options, cancel, &limits)?;
            (summary.files, summary.bytes, "lz4 frame validated")
        }
        ReadFormat::Brotli => {
            let summary =
                test_brotli_file_with_options(&args.archive, &mut test_options, cancel, &limits)?;
            (summary.files, summary.bytes, "brotli stream validated")
        }
        ReadFormat::Zstd => {
            let summary =
                test_zstd_file_with_options(&args.archive, &mut test_options, cancel, &limits)?;
            (summary.files, summary.bytes, "zstd stream validated")
        }
    };
    if args.json {
        println!(
            "{{\"operation\":\"test\",\"files\":{files},\"bytes\":{bytes},\"note\":\"{}\"}}",
            json_escape(note)
        );
    } else if matches!(format, ReadFormat::Zip | ReadFormat::SevenZ) {
        println!("OK: {files} files, {bytes} bytes verified");
    } else {
        println!("OK: {files} files, {bytes} bytes checked ({note})");
    }
    Ok(())
}

/// Prints the column header shared by every `list` format.
fn print_list_header() {
    println!(
        "{:>10}  {:<29}  {:<4}  Name",
        "Size", "Modified (UTC)", "Type"
    );
}

/// Prints one table row with fixed-width numeric/time/type columns.
///
/// `name` is expected to already be display-escaped; this helper does not touch
/// terminal control bytes, so a caller must not pass raw archive names.
fn print_list_row(size: u64, modified: &str, kind: EntryKind, name: &str) {
    let kind = match kind {
        EntryKind::File => "file",
        EntryKind::Directory => "dir",
        EntryKind::Symlink => "link",
    };
    println!("{size:>10}  {modified:<29}  {kind:<4}  {name}");
}

/// Rejects `--zip-name-encoding` when the detected archive is not ZIP.
///
/// The option is ZIP-specific by ADR-0005; silently ignoring it for tar/7z
/// would make the user believe an encoding was applied when it was not.
fn validate_zip_name_encoding(
    format: ReadFormat,
    name_encoding: Option<ZipNameEncoding>,
) -> Result<(), RnError> {
    if name_encoding.is_some() && !matches!(format, ReadFormat::Zip) {
        return Err(RnError::usage(
            "--zip-name-encoding is only valid for ZIP archives",
        ));
    }
    Ok(())
}

/// Opens a file as a ZIP archive with the default v0.1.0 limits.
///
/// Called only after [`detect_read_format`] has selected ZIP. File-open
/// failures are reported as `io-error` with the path; malformed structures are
/// classified by `ZipArchive::open_with_options` itself. The optional name
/// encoding is passed through; `None` keeps CP437 fallback.
fn open_zip(
    path: &Path,
    name_encoding: Option<ZipNameEncoding>,
) -> Result<ZipArchive<File>, RnError> {
    open_zip_with_password(path, name_encoding, "")
}

/// Opens a ZIP archive with an explicit UTF-8 WinZip AES password.
///
/// Metadata validation does not require the password; the stored password is
/// consumed only when `test`/`extract` reaches an encrypted entry. The secret
/// is never logged here or included in the filename diagnostics.
fn open_zip_with_password(
    path: &Path,
    name_encoding: Option<ZipNameEncoding>,
    password: &str,
) -> Result<ZipArchive<File>, RnError> {
    let file = File::open(path).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to open archive '{}': {error}", path.display()),
        )
    })?;
    ZipArchive::open_with_options_and_password(
        file,
        &ZipReadOptions { name_encoding },
        password,
        &Limits::default(),
    )
}

/// Opens a file as a 7z archive with the default v0.1.0 limits.
///
/// Called only after [`detect_read_format`] has selected 7z. File-open failures
/// are reported as `io-error` with the path; malformed/unsupported structures
/// are classified by `SevenZArchive::open` itself.
fn open_sevenz(path: &Path) -> Result<SevenZArchive<File>, RnError> {
    open_sevenz_with_password(path, "")
}

/// Opens a 7z archive with an explicit password.
///
/// The password is passed only to the library adapter; this helper never logs
/// it and retains the same `io-error` classification for file-open failures.
fn open_sevenz_with_password(path: &Path, password: &str) -> Result<SevenZArchive<File>, RnError> {
    let file = File::open(path).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to open archive '{}': {error}", path.display()),
        )
    })?;
    let password = Password::from(password);
    SevenZArchive::open_with_password(file, &password, &Limits::default())
}

/// Rejects a password file for formats that do not implement encryption.
///
/// 7z and ZIP currently consume the same UTF-8 password-file format; tar
/// wrappers and raw tar reject the option rather than silently ignoring it.
fn validate_archive_password_file(
    format: ReadFormat,
    password_file: Option<&Path>,
) -> Result<(), RnError> {
    if password_file.is_some() && !matches!(format, ReadFormat::SevenZ | ReadFormat::Zip) {
        return Err(RnError::usage(
            "--password-file is supported only for 7z or ZIP archives",
        ));
    }
    Ok(())
}

/// Rejects multi-volume-looking inputs for formats without volume support.
///
/// Detection is lexical (`.001` suffix); content still decides 7z vs ZIP.
/// tar-family multi-volume sets are not part of the profile.
fn validate_volume_format(format: ReadFormat, path: &Path) -> Result<(), RnError> {
    if is_volume_path(path) && !matches!(format, ReadFormat::SevenZ | ReadFormat::Zip) {
        return Err(RnError::usage(
            "multi-volume input is supported only for 7z or ZIP archives",
        ));
    }
    Ok(())
}

/// Runs one encrypted-capable read operation, prompting only when needed.
///
/// Without `--password-file`, the operation is first attempted with an empty
/// password. `password-required`/`bad-password` from an encrypted header or
/// payload triggers one hidden prompt and one retry. An explicit password file
/// is never retried. Unencrypted archives and metadata-only reads on
/// content-encrypted archives succeed without a prompt.
fn run_with_optional_password<T>(
    password_file: Option<&Path>,
    mut operation: impl FnMut(&str) -> Result<T, RnError>,
) -> Result<T, RnError> {
    if let Some(password) = resolve_read_password(password_file)? {
        return operation(&password);
    }
    match operation("") {
        Ok(value) => Ok(value),
        Err(error)
            if matches!(
                error.code(),
                ErrorCode::PasswordRequired | ErrorCode::BadPassword
            ) =>
        {
            let password = prompt_existing_password()?;
            operation(&password)
        }
        Err(error) => Err(error),
    }
}

/// Resolves the password needed by a read-only or extracting 7z operation.
///
/// Header-encrypted archives fail to open with an empty password, so we prompt
/// after observing `password-required`/`bad-password` (empty input for an
/// encrypted header is reported as a bad password by the backend). Content-only
/// encryption opens with metadata visible; `require_content` then decides
/// whether a password is required for the actual decode. Unencrypted archives
/// never prompt. There is deliberately no silent retry after a supplied
/// password fails.
fn resolve_sevenz_read_password(
    path: &Path,
    password_file: Option<&Path>,
    require_content: bool,
) -> Result<String, RnError> {
    if let Some(password) = resolve_read_password(password_file)? {
        return Ok(password);
    }
    match open_sevenz(path) {
        Ok(archive) => {
            if require_content && archive.requires_password_for_content() {
                prompt_existing_password()
            } else {
                Ok(String::new())
            }
        }
        Err(error)
            if error.code() == ErrorCode::PasswordRequired
                || error.code() == ErrorCode::BadPassword =>
        {
            prompt_existing_password()
        }
        Err(error) => Err(error),
    }
}

/// Resolves the password for a ZIP read operation.
///
/// ZIP AES has no header encryption, so opening with metadata always works and
/// names stay visible. Only `test`/`extract` prompt when the archive contains
/// encrypted entries; list/info never prompt. An explicit `--password-file` is
/// parsed once and used for every entry; a wrong password fails lazily.
fn resolve_zip_read_password(
    path: &Path,
    name_encoding: Option<ZipNameEncoding>,
    password_file: Option<&Path>,
    require_content: bool,
) -> Result<String, RnError> {
    if let Some(password) = resolve_read_password(password_file)? {
        return Ok(password);
    }
    let archive = open_zip(path, name_encoding)?;
    if require_content && archive.requires_password_for_content() {
        prompt_existing_password()
    } else {
        Ok(String::new())
    }
}

/// Classifies an archive by its first eight bytes.
///
/// Content, not extension, decides the adapter:
/// - `1f 8b` selects tar.gz, `BZh` selects tar.bz2 and `fd 37 7a 58 5a 00`
///   selects tar.xz (compressed streams are only supported as tar wrappers;
///   the tar parser will reject a wrapped payload that is not a supported tar);
/// - an `MZ` prefix is rejected as a self-extracting/executable input before
///   ZIP or 7z parsing (SFX is outside the supported profile);
/// - ZIP local-header/EOCD signatures select ZIP;
/// - 7z magic selects the 7z whitelist adapter;
/// - RAR magic returns `unsupported-feature` (RAR is deferred out of v0.1.0 and
///   has no backend);
/// - every other file is routed to the tar parser, whose first-block checks
///   return `invalid-format` for non-tar text and `corrupt-data` for a damaged
///   tar stream.
///
/// Only classification happens here; each command reopens the file through its
/// library adapter. That avoids retaining an open handle in a dispatcher enum
/// while keeping error ownership with the adapter.
fn detect_read_format(path: &Path) -> Result<ReadFormat, RnError> {
    let mut file = File::open(path).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to open archive '{}': {error}", path.display()),
        )
    })?;
    let mut magic = [0_u8; 8];
    let count = file.read(&mut magic).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to read archive '{}': {error}", path.display()),
        )
    })?;
    let magic = &magic[..count];
    if magic.starts_with(&[0x1F, 0x8B]) {
        let probe = File::open(path).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to open archive '{}': {error}", path.display()),
            )
        })?;
        if gzip_contains_tar(probe)? || path_has_tar_gzip_suffix(path) {
            return Ok(ReadFormat::TarGz);
        }
        return Ok(ReadFormat::Gzip);
    }
    if magic.starts_with(b"BZh") {
        let probe = File::open(path).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to open archive '{}': {error}", path.display()),
            )
        })?;
        if bzip2_contains_tar(probe)? || path_has_suffix(path, ".tar.bz2", ".tbz2") {
            return Ok(ReadFormat::TarBz2);
        }
        return Ok(ReadFormat::Bzip2);
    }
    if magic.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        let probe = File::open(path).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to open archive '{}': {error}", path.display()),
            )
        })?;
        if xz_contains_tar(probe)? || path_has_suffix(path, ".tar.xz", ".txz") {
            return Ok(ReadFormat::TarXz);
        }
        return Ok(ReadFormat::Xz);
    }
    if magic.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Ok(ReadFormat::Zstd);
    }
    if magic.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
        return Ok(ReadFormat::Lz4);
    }
    if magic.starts_with(&[0x02, 0x21, 0x4C, 0x18])
        || (magic.len() >= 4
            && (0x50..=0x5F).contains(&magic[0])
            && magic[1..4] == [0x2A, 0x4D, 0x18])
    {
        return Err(RnError::new(
            ErrorCode::UnsupportedFeature,
            "only standard LZ4 frames are supported (legacy and skippable frames are rejected)",
        ));
    }
    if magic.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Ok(ReadFormat::SevenZ);
    }
    if magic.starts_with(b"MZ") {
        return Err(RnError::new(
            ErrorCode::UnsupportedFeature,
            "self-extracting and executable inputs are not supported",
        ));
    }
    /// ZIP local-file-header signature `PK\x03\x04`.
    const ZIP_LOCAL: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
    /// ZIP end-of-central-directory signature `PK\x05\x06`.
    const ZIP_EOCD: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
    if magic.starts_with(&ZIP_LOCAL) || magic.starts_with(&ZIP_EOCD) {
        return Ok(ReadFormat::Zip);
    }
    if recognized_unsupported_format(magic) {
        return Err(RnError::new(
            ErrorCode::UnsupportedFeature,
            "only ZIP, 7z, tar, tar.gz, tar.bz2, tar.xz and standalone gzip/bzip2/XZ/LZ4 archives are supported in this milestone",
        ));
    }
    // Raw Brotli has no magic number. ADR-0036 makes the `.br` suffix the
    // only detection signal, after every known content magic has failed.
    if path_has_brotli_suffix(path) {
        return Ok(ReadFormat::Brotli);
    }
    Ok(ReadFormat::Tar)
}

/// Returns whether `magic` identifies a known archive family not yet wired.
///
/// The only recognized unsupported magic is RAR. gzip, bzip2, XZ and 7z are
/// handled by their adapters before this check; RAR has no backend (ADR-0004).
fn recognized_unsupported_format(magic: &[u8]) -> bool {
    magic.starts_with(b"Rar!")
}

/// Returns whether a filename carries an unambiguous tar-gzip suffix.
fn path_has_tar_gzip_suffix(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

/// Returns whether a filename carries the ADR-0036 Brotli suffix.
fn path_has_brotli_suffix(path: &Path) -> bool {
    path.to_string_lossy().to_ascii_lowercase().ends_with(".br")
}

/// Returns whether a filename ends with one of the given suffixes.
fn path_has_suffix(path: &Path, suffix_a: &str, suffix_b: &str) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.ends_with(suffix_a) || lower.ends_with(suffix_b)
}

/// Infers a creation format only from an unambiguous output extension.
///
/// The documented suffix table is matched case-insensitively by lowercasing
/// the final extension (and checking the full lowercase name for compound
/// `.tar.gz`/`.tar.bz2`/`.tar.xz` forms). Short aliases `.tgz`, `.tbz2`, `.txz`
/// are accepted. Unknown or missing extensions return a usage error: the CLI
/// never guesses a format from a bare filename.
fn infer_format(output: &Path) -> Result<Format, RnError> {
    let extension = output
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("zip") => Ok(Format::Zip),
        Some("7z") => Ok(Format::SevenZ),
        Some("tar") => Ok(Format::Tar),
        Some("tgz") => Ok(Format::TarGz),
        Some("gz") => {
            if output
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar.gz")
            {
                Ok(Format::TarGz)
            } else {
                Ok(Format::Gzip)
            }
        }
        Some("gzip") => Ok(Format::Gzip),
        Some("tbz2") => Ok(Format::TarBz2),
        Some("bz2") => {
            if output
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar.bz2")
            {
                Ok(Format::TarBz2)
            } else {
                Ok(Format::Bzip2)
            }
        }
        Some("bzip2") => Ok(Format::Bzip2),
        Some("txz") => Ok(Format::TarXz),
        Some("xz") => {
            if output
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar.xz")
            {
                Ok(Format::TarXz)
            } else {
                Ok(Format::Xz)
            }
        }
        Some("lz4") => Ok(Format::Lz4),
        Some("br") => Ok(Format::Brotli),
        Some("zst") => Ok(Format::Zstd),
        _ => Err(RnError::usage(
            "cannot infer archive format from output path; use --format <format>",
        )),
    }
}
