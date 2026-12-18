// SPDX-License-Identifier: GPL-3.0-or-later

//! Execution glue between parsed CLI arguments and the archive library.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use rnarchive::archive::tar::{
    TarCreateOptions, TarEntry, create_tar_file, extract_tar_file, list_tar_file, test_tar_file,
};
use rnarchive::archive::zip::{ZipArchive, ZipCreateOptions, create_zip_file, extract_zip_file};
use rnarchive::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

use crate::cli::{Command, CreateArgs, ExtractArgs, Format, ReadArgs};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadFormat {
    Zip,
    Tar,
    TarGz,
}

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
    let limits = Limits::default();
    match format {
        Format::Zip => {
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
        }
        Format::Tar => {
            if args.level.is_some() {
                return Err(RnError::usage(
                    "compression level is not valid for uncompressed tar; omit --level",
                ));
            }
            let options = TarCreateOptions {
                reproducible: args.reproducible,
                gzip_level: None,
            };
            create_tar_file(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &limits,
            )?;
        }
        Format::TarGz => {
            let level = args.level.unwrap_or(6);
            let options = TarCreateOptions {
                reproducible: args.reproducible,
                gzip_level: Some(level),
            };
            create_tar_file(
                &args.output,
                &args.inputs,
                args.overwrite,
                &options,
                &limits,
            )?;
        }
        _ => return Err(unsupported_format()),
    }
    Ok(())
}

fn extract(args: ExtractArgs) -> Result<(), RnError> {
    let limits = Limits::default();
    let format = detect_read_format(&args.archive)?;
    match format {
        ReadFormat::Zip => {
            extract_zip_file(&args.archive, &args.directory, args.overwrite, &limits)?;
        }
        ReadFormat::Tar | ReadFormat::TarGz => {
            extract_tar_file(
                &args.archive,
                &args.directory,
                format == ReadFormat::TarGz,
                args.overwrite,
                &limits,
            )?;
        }
    }
    Ok(())
}

fn list(args: ReadArgs) -> Result<(), RnError> {
    let limits = Limits::default();
    let format = detect_read_format(&args.archive)?;
    match format {
        ReadFormat::Zip => {
            let archive = open_zip(&args.archive)?;
            print_list_header();
            for entry in archive.entries() {
                let modified = entry
                    .modified()
                    .map(|time| time.to_string())
                    .unwrap_or_else(|| "-------------------".to_owned());
                print_list_row(
                    entry.uncompressed_size(),
                    &modified,
                    entry.kind(),
                    &entry.display_name(),
                );
            }
        }
        ReadFormat::Tar | ReadFormat::TarGz => {
            let entries = list_tar_file(&args.archive, format == ReadFormat::TarGz, &limits)?;
            print_list_header();
            for entry in entries {
                print_tar_list_row(&entry);
            }
        }
    }
    Ok(())
}

fn info(args: ReadArgs) -> Result<(), RnError> {
    let limits = Limits::default();
    let format = detect_read_format(&args.archive)?;
    match format {
        ReadFormat::Zip => {
            let archive = open_zip(&args.archive)?;
            let info = archive.info();
            println!("Format: ZIP");
            println!("Entries: {}", info.entries);
            println!("Uncompressed size: {}", info.uncompressed_size);
            println!("Compressed size: {}", info.compressed_size);
            println!("ZIP64: {}", if info.zip64 { "yes" } else { "no" });
            println!("Comment length: {}", info.comment_length);
        }
        ReadFormat::Tar | ReadFormat::TarGz => {
            let entries = list_tar_file(&args.archive, format == ReadFormat::TarGz, &limits)?;
            let files = entries
                .iter()
                .filter(|entry| entry.kind() == EntryKind::File)
                .count();
            let directories = entries.len() - files;
            let file_bytes = entries
                .iter()
                .filter(|entry| entry.kind() == EntryKind::File)
                .fold(0_u64, |total, entry| total.saturating_add(entry.size()));
            println!(
                "Format: {}",
                if format == ReadFormat::TarGz {
                    "tar.gz"
                } else {
                    "tar"
                }
            );
            println!("Entries: {}", entries.len());
            println!("Regular files: {files}");
            println!("Directories: {directories}");
            println!("File bytes: {file_bytes}");
        }
    }
    Ok(())
}

fn test(args: ReadArgs) -> Result<(), RnError> {
    let limits = Limits::default();
    let format = detect_read_format(&args.archive)?;
    match format {
        ReadFormat::Zip => {
            let mut archive = open_zip(&args.archive)?;
            let cancel = CancelToken::new();
            let summary = archive.test(&cancel)?;
            println!(
                "OK: {} files, {} bytes verified",
                summary.files, summary.bytes
            );
        }
        ReadFormat::Tar | ReadFormat::TarGz => {
            let gzip = format == ReadFormat::TarGz;
            let summary = test_tar_file(&args.archive, gzip, &limits)?;
            if gzip {
                println!(
                    "OK: {} files, {} bytes checked (gzip CRC verified; tar has no per-file checksum)",
                    summary.files, summary.bytes
                );
            } else {
                println!(
                    "OK: {} files, {} bytes checked (tar has no per-file checksum)",
                    summary.files, summary.bytes
                );
            }
        }
    }
    Ok(())
}

fn print_list_header() {
    println!(
        "{:>10}  {:<29}  {:<4}  Name",
        "Size", "Modified (UTC)", "Type"
    );
}

fn print_list_row(size: u64, modified: &str, kind: EntryKind, name: &str) {
    let kind = match kind {
        EntryKind::File => "file",
        EntryKind::Directory => "dir",
    };
    println!("{size:>10}  {modified:<29}  {kind:<4}  {name}");
}

fn print_tar_list_row(entry: &TarEntry) {
    let modified = entry
        .modified()
        .map(|time| time.to_string())
        .unwrap_or_else(|| "-------------------".to_owned());
    print_list_row(entry.size(), &modified, entry.kind(), &entry.display_name());
}

fn open_zip(path: &Path) -> Result<ZipArchive<File>, RnError> {
    let file = File::open(path).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!("failed to open archive '{}': {error}", path.display()),
        )
    })?;
    ZipArchive::open(file, &Limits::default())
}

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
        return Ok(ReadFormat::TarGz);
    }
    const ZIP_LOCAL: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
    const ZIP_EOCD: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
    if magic.starts_with(&ZIP_LOCAL) || magic.starts_with(&ZIP_EOCD) || magic.starts_with(b"MZ") {
        return Ok(ReadFormat::Zip);
    }
    if recognized_unsupported_format(magic) {
        return Err(RnError::new(
            ErrorCode::UnsupportedFeature,
            "only ZIP, tar and tar.gz archives are supported in this milestone",
        ));
    }
    Ok(ReadFormat::Tar)
}

fn recognized_unsupported_format(magic: &[u8]) -> bool {
    magic.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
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
        Some("tgz") => Ok(Format::TarGz),
        Some("gz")
            if output
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar.gz") =>
        {
            Ok(Format::TarGz)
        }
        Some("tbz2") => Ok(Format::TarBz2),
        Some("bz2")
            if output
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(".tar.bz2") =>
        {
            Ok(Format::TarBz2)
        }
        Some("txz") => Ok(Format::TarXz),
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
        "only ZIP, tar and tar.gz creation are available in this milestone",
    )
}
