// SPDX-License-Identifier: GPL-3.0-or-later

//! Execution glue between parsed CLI arguments and the archive library.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use rnarchive::archive::zip::{ZipArchive, ZipCreateOptions, create_zip_file, extract_zip_file};
use rnarchive::{CancelToken, ErrorCode, Limits, RnError};

use crate::cli::{Command, CreateArgs, ExtractArgs, Format, ReadArgs};

/// Executes a parsed command.
pub fn execute(command: Command) -> Result<(), RnError> {
    match command {
        Command::Create(args) => create(args),
        Command::Extract(args) => extract(args),
        Command::List(args) => list(args),
        Command::Info(args) => info(args),
        Command::Test(args) => test(args),
    }
}

fn create(args: CreateArgs) -> Result<(), RnError> {
    let format = match args.format {
        Some(format) => format,
        None => infer_format(&args.output)?,
    };
    if format != Format::Zip {
        return Err(unsupported_format());
    }
    let limits = Limits::default();
    let options = ZipCreateOptions {
        level: args.level.unwrap_or(6),
        reproducible: args.reproducible,
    };
    create_zip_file(
        &args.output,
        &args.inputs,
        args.overwrite,
        &options,
        &limits,
    )?;
    Ok(())
}

fn extract(args: ExtractArgs) -> Result<(), RnError> {
    let limits = Limits::default();
    extract_zip_file(&args.archive, &args.directory, args.overwrite, &limits)?;
    Ok(())
}

fn list(args: ReadArgs) -> Result<(), RnError> {
    let limits = Limits::default();
    let archive = open_zip(&args.archive, &limits)?;
    println!(
        "{:>10}  {:<19}  {:<4}  Name",
        "Size", "Modified (UTC)", "Type"
    );
    for entry in archive.entries() {
        let modified = entry
            .modified()
            .map(|time| time.to_string())
            .unwrap_or_else(|| "-------------------".to_owned());
        let kind = match entry.kind() {
            rnarchive::EntryKind::File => "file",
            rnarchive::EntryKind::Directory => "dir",
        };
        println!(
            "{:>10}  {:<19}  {:<4}  {}",
            entry.uncompressed_size(),
            modified,
            kind,
            entry.display_name()
        );
    }
    Ok(())
}

fn info(args: ReadArgs) -> Result<(), RnError> {
    let limits = Limits::default();
    let archive = open_zip(&args.archive, &limits)?;
    let info = archive.info();
    println!("Format: ZIP");
    println!("Entries: {}", info.entries);
    println!("Uncompressed size: {}", info.uncompressed_size);
    println!("Compressed size: {}", info.compressed_size);
    println!("ZIP64: {}", if info.zip64 { "yes" } else { "no" });
    println!("Comment length: {}", info.comment_length);
    Ok(())
}

fn test(args: ReadArgs) -> Result<(), RnError> {
    let limits = Limits::default();
    let mut archive = open_zip(&args.archive, &limits)?;
    let cancel = CancelToken::new();
    let summary = archive.test(&cancel)?;
    println!(
        "OK: {} files, {} bytes verified",
        summary.files, summary.bytes
    );
    Ok(())
}

fn open_zip(path: &Path, limits: &Limits) -> Result<ZipArchive<File>, RnError> {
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
    file.seek(SeekFrom::Start(0)).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to rewind archive '{}': {error}", path.display()),
        )
    })?;
    if count >= 4 && recognized_unsupported_format(&magic[..count]) {
        return Err(RnError::new(
            ErrorCode::UnsupportedFeature,
            "only ZIP archives are supported in this milestone",
        ));
    }
    ZipArchive::open(file, limits)
}

fn recognized_unsupported_format(magic: &[u8]) -> bool {
    magic.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || magic.starts_with(&[0x1F, 0x8B])
        || magic.starts_with(b"BZh")
        || magic.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])
        || magic.starts_with(b"Rar!")
}

fn infer_format(output: &Path) -> Result<Format, RnError> {
    let extension = output
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("zip") => Ok(Format::Zip),
        Some("7z") => Ok(Format::SevenZ),
        Some("tar") => Ok(Format::Tar),
        Some("gz")
            if output
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar.gz") =>
        {
            Ok(Format::TarGz)
        }
        Some("bz2")
            if output
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar.bz2") =>
        {
            Ok(Format::TarBz2)
        }
        Some("xz")
            if output
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar.xz") =>
        {
            Ok(Format::TarXz)
        }
        _ => Err(RnError::usage(
            "cannot infer archive format from output path; use --format <format>",
        )),
    }
}

fn unsupported_format() -> RnError {
    RnError::new(
        ErrorCode::UnsupportedFeature,
        "only ZIP creation is available in this milestone",
    )
}
