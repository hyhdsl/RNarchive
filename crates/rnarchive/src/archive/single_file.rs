// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared helpers for standalone single-file compression adapters.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use rnarchive_io::{SafePath, TargetDir};

use crate::operation::ExtractOptions;
use crate::{CancelToken, EntryKind, ErrorCode, Limits, RnError};

/// Derives a synthetic output name from an archive basename and codec suffix.
pub(crate) fn output_name(
    archive_path: &Path,
    suffix: &str,
) -> Result<(String, SafePath), RnError> {
    let raw = archive_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| RnError::usage("standalone archive path must have a UTF-8 file name"))?;
    let lower = raw.to_ascii_lowercase();
    let name = if lower.ends_with(suffix) {
        raw[..raw.len() - suffix.len()].to_owned()
    } else {
        format!("{raw}.out")
    };
    if name.is_empty() {
        return Err(RnError::usage(
            "standalone archive name does not produce an output file name",
        ));
    }
    let safe = SafePath::parse(Path::new(&name))?;
    Ok((name, safe))
}

/// Opens an archive with a stable read error.
pub(crate) fn open_archive(archive_path: &Path, label: &str) -> Result<File, RnError> {
    File::open(archive_path).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!(
                "failed to open {label} archive '{}': {error}",
                archive_path.display()
            ),
        )
    })
}

/// Scans a single-file decoder to EOF with cancellation and shared limits.
pub(crate) fn scan_reader<R: Read>(
    mut reader: R,
    cancel: &CancelToken,
    limits: &Limits,
    map_error: fn(io::Error) -> RnError,
) -> Result<u64, RnError> {
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        cancel.check()?;
        let count = reader.read(&mut buffer).map_err(map_error)?;
        if count == 0 {
            break;
        }
        total = total.checked_add(count as u64).ok_or_else(|| {
            RnError::new(
                ErrorCode::LimitExceeded,
                "single-file output size overflows",
            )
        })?;
        limits.check_entry_size(total)?;
        limits.check_total_size(total)?;
    }
    Ok(total)
}

/// Extracts one decoded file through the shared conflict/commit layer.
pub(crate) fn extract_reader<R: Read>(
    mut reader: R,
    destination: &Path,
    safe_path: &SafePath,
    options: &mut ExtractOptions<'_>,
    cancel: &CancelToken,
    limits: &Limits,
    map_error: fn(io::Error) -> RnError,
) -> Result<(u64, u64), RnError> {
    if !options.selection.matches(safe_path.as_path()) {
        return Ok((0, 0));
    }
    let target = TargetDir::open(destination)?;
    options.emit_started(Some(1), None);
    options.emit_entry_started(0, safe_path.as_path(), EntryKind::File);
    let Some(destination) =
        options.resolve_file_destination(&target, safe_path, EntryKind::File)?
    else {
        options.emit_entry_finished(0, safe_path.as_path(), EntryKind::File, 0);
        return Ok((0, 0));
    };
    let mut pending = target.create_file(&destination.path, destination.overwrite)?;
    let mut buffer = [0_u8; 64 * 1024];
    let mut written = 0_u64;
    loop {
        cancel.check()?;
        let count = reader.read(&mut buffer).map_err(map_error)?;
        if count == 0 {
            break;
        }
        pending.write_all(&buffer[..count]).map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to write extracted file: {error}"),
            )
        })?;
        written = written.checked_add(count as u64).ok_or_else(|| {
            RnError::new(
                ErrorCode::LimitExceeded,
                "single-file output size overflows",
            )
        })?;
        limits.check_entry_size(written)?;
        limits.check_total_size(written)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        pending.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    pending.commit()?;
    options.emit_entry_finished(0, safe_path.as_path(), EntryKind::File, written);
    options.emit_finished(1);
    Ok((1, written))
}
