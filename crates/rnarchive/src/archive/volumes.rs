// SPDX-License-Identifier: GPL-3.0-or-later

//! Raw multi-volume helpers shared by 7z and ZIP.
//!
//! 7-Zip-style `.7z.001`/`.zip.001` volume sets are byte slices of one
//! ordinary archive stream, not a new container format. Creation therefore
//! first writes the complete archive into a hidden scratch file and then
//! copies fixed-size slices into final volume files. Reading concatenates the
//! consecutive volumes into one seekable stream. This keeps all format logic
//! (including encryption, ZIP offsets and 7z headers) unchanged.
//!
//! Volume names are zero-padded to at least three digits (`.001`, `.002`,
//! ..., `.999`, `.1000`). Discovery starts at `.001`, requires a contiguous
//! sequence, and reports gaps before any archive parser sees a short stream.
//! There is one archive-wide stream and no recovery/parity volumes.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rnarchive_io::{PendingFile, SafePath, TargetDir};

use crate::{CancelToken, ErrorCode, RnError};

/// Buffered copy size used while splitting/concatenating volume bytes.
const VOLUME_COPY_BUFFER: usize = 64 * 1024;

/// Returns whether `path` has the `.001` suffix used by a volume set.
///
/// A file named exactly `.001` has an empty base and is rejected later by
/// discovery; only a non-empty base is useful. This check is intentionally
/// lexical: content detection still decides whether the bytes are 7z or ZIP.
pub fn is_volume_path(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name.ends_with(".001") && name.len() > 4)
}

/// Returns the base name (without `.001`) for a first-volume path.
fn volume_base_name(path: &Path) -> Result<&str, RnError> {
    let name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| RnError::new(ErrorCode::IoError, "volume path is not valid UTF-8"))?;
    name.strip_suffix(".001")
        .filter(|base| !base.is_empty())
        .ok_or_else(|| {
            RnError::usage("a multi-volume input must name the first volume as <archive>.001")
        })
}

/// Builds `base.NNN` in the same parent directory.
fn volume_path(base: &Path, index: u64) -> PathBuf {
    let parent = base.parent().unwrap_or_else(|| Path::new("."));
    let name = base.file_name().and_then(OsStr::to_str).unwrap_or("");
    parent.join(format!("{name}.{index:03}"))
}

/// Discovery result for one first-volume path.
struct DiscoveredVolumes {
    paths: Vec<PathBuf>,
}

/// Finds the contiguous volume sequence beginning at the provided `.001` path.
///
/// Directory names matching `<base>.<digits>` are inspected. A numeric gap
/// (`001`, `002`, `004`) is reported immediately instead of letting a format
/// parser fail on a concatenated stream with missing bytes. Trailing volume
/// bytes after a complete archive are rejected by the format-specific openers
/// (7z checks its declared total length; ZIP's EOCD must end the stream).
fn discover_volumes(first: &Path) -> Result<DiscoveredVolumes, RnError> {
    let base_name = volume_base_name(first)?;
    let parent = first.parent().unwrap_or_else(|| Path::new("."));
    let prefix = format!("{base_name}.");
    let mut present = Vec::new();
    let entries = fs::read_dir(parent).map_err(|error| {
        RnError::new(
            ErrorCode::IoError,
            format!(
                "failed to list directory '{}' for volumes: {error}",
                parent.display()
            ),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            RnError::new(
                ErrorCode::IoError,
                format!("failed to inspect a volume directory entry: {error}"),
            )
        })?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(suffix) = name.strip_prefix(&prefix) else {
            continue;
        };
        if suffix.len() < 3 || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let index = suffix.parse::<u64>().map_err(|_| {
            RnError::new(
                ErrorCode::InvalidFormat,
                "volume suffix is not a valid number",
            )
        })?;
        if index == 0 {
            return Err(RnError::new(
                ErrorCode::InvalidFormat,
                "volume suffix must start at 001",
            ));
        }
        present.push(index);
    }
    present.sort_unstable();
    present.dedup();
    let maximum = present.last().copied().ok_or_else(|| {
        RnError::new(
            ErrorCode::InvalidFormat,
            "no volumes found for the requested base name",
        )
    })?;
    for index in 1..=maximum {
        if !present.contains(&index) {
            return Err(RnError::new(
                ErrorCode::InvalidFormat,
                format!(
                    "missing volume {}.{index:03}",
                    parent.join(base_name).display()
                ),
            ));
        }
    }
    let base_path = first.with_file_name(base_name);
    let paths = (1..=maximum)
        .map(|index| volume_path(&base_path, index))
        .collect();
    Ok(DiscoveredVolumes { paths })
}

/// Seekable concatenation of raw volume files.
///
/// `offsets[i]` is the absolute archive offset at which volume `i` begins.
/// Reads seek the selected file to the local offset and never read beyond that
/// volume's end; `Seek` accepts any position from 0 through the total length.
pub(crate) struct MultiVolumeReader {
    files: Vec<File>,
    offsets: Vec<u64>,
    total_len: u64,
    position: u64,
}

impl MultiVolumeReader {
    /// Opens every discovered volume and records cumulative offsets.
    fn open(first: &Path) -> Result<Self, RnError> {
        let discovered = discover_volumes(first)?;
        let mut files = Vec::with_capacity(discovered.paths.len());
        let mut offsets = Vec::with_capacity(discovered.paths.len());
        let mut total_len = 0_u64;
        for path in discovered.paths {
            let file = File::open(&path).map_err(|error| {
                RnError::new(
                    ErrorCode::IoError,
                    format!("failed to open volume '{}': {error}", path.display()),
                )
            })?;
            let len = file
                .metadata()
                .map_err(|error| {
                    RnError::new(
                        ErrorCode::IoError,
                        format!("failed to inspect volume '{}': {error}", path.display()),
                    )
                })?
                .len();
            offsets.push(total_len);
            total_len = total_len.checked_add(len).ok_or_else(|| {
                RnError::new(ErrorCode::LimitExceeded, "volume total size overflows")
            })?;
            files.push(file);
        }
        Ok(Self {
            files,
            offsets,
            total_len,
            position: 0,
        })
    }

    /// Returns the concatenated byte length of all volumes.
    pub(crate) const fn total_len(&self) -> u64 {
        self.total_len
    }
}

impl Read for MultiVolumeReader {
    /// Reads across volume boundaries until the buffer is full or the stream
    /// ends. A short read at EOF is the normal `Ok(0)` only when the position
    /// has reached the total length.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() || self.position >= self.total_len {
            return Ok(0);
        }
        let mut read_total = 0_usize;
        while read_total < buffer.len() && self.position < self.total_len {
            let index = self
                .offsets
                .partition_point(|&offset| offset <= self.position)
                .saturating_sub(1);
            let volume_end = self
                .offsets
                .get(index + 1)
                .copied()
                .unwrap_or(self.total_len);
            let available =
                (volume_end - self.position).min((buffer.len() - read_total) as u64) as usize;
            let local = self.position - self.offsets[index];
            self.files[index].seek(SeekFrom::Start(local))?;
            let count = self.files[index].read(&mut buffer[read_total..read_total + available])?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "volume file ended before its recorded length",
                ));
            }
            self.position += count as u64;
            read_total += count;
        }
        Ok(read_total)
    }
}

impl Seek for MultiVolumeReader {
    /// Seeks in the concatenated address space; positions beyond the total are
    /// rejected exactly like a normal file.
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        let base = match position {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::Current(delta) => {
                if delta >= 0 {
                    self.position.checked_add(delta as u64)
                } else {
                    self.position.checked_sub(delta.unsigned_abs())
                }
            }
            SeekFrom::End(delta) => {
                if delta >= 0 {
                    self.total_len.checked_add(delta as u64)
                } else {
                    self.total_len.checked_sub(delta.unsigned_abs())
                }
            }
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "volume seek overflow"))?;
        if base > self.total_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "volume seek beyond end",
            ));
        }
        self.position = base;
        Ok(base)
    }
}

/// Opens the discovered concatenated stream for a format adapter.
pub(crate) fn open_volume_reader(first: &Path) -> Result<MultiVolumeReader, RnError> {
    MultiVolumeReader::open(first)
}

/// Splits a completed scratch archive into final volume files.
///
/// The scratch file is never published; it is read from offset zero and each
/// fixed-size slice is written to a fresh `PendingFile`. All volume files are
/// created before copying begins (so conflicts fail before any payload work),
/// then committed only after every slice succeeds. Publication is per volume,
/// so a late commit failure can leave earlier volumes in place; the profile
/// documents this lack of a whole-volume-set transaction.
pub(crate) fn split_pending_archive(
    target: &TargetDir,
    output_name: &OsStr,
    archive: &mut PendingFile,
    volume_size: u64,
    overwrite: bool,
    cancel: &CancelToken,
) -> Result<usize, RnError> {
    if volume_size == 0 {
        return Err(RnError::usage("--volume-size must be greater than zero"));
    }
    let base_name = output_name
        .to_str()
        .ok_or_else(|| RnError::usage("multi-volume output file name must be valid UTF-8"))?;
    if base_name.ends_with(".001") {
        return Err(RnError::usage(
            "use the archive base name with --volume-size; volumes are named <base>.001, .002, ...",
        ));
    }
    let total = archive.seek(SeekFrom::End(0))?;
    let count = if total == 0 {
        1
    } else {
        total
            .checked_add(volume_size - 1)
            .ok_or_else(|| RnError::new(ErrorCode::LimitExceeded, "volume count overflows"))?
            / volume_size
    };
    let count_usize = usize::try_from(count).map_err(|_| {
        RnError::new(
            ErrorCode::LimitExceeded,
            "too many volumes for this platform",
        )
    })?;
    let parent = target;
    let mut volumes = Vec::with_capacity(count_usize);
    for index in 1..=count {
        let name = format!("{base_name}.{index:03}");
        let safe = SafePath::parse(Path::new(&name))?;
        volumes.push(parent.create_file(&safe, overwrite)?);
    }
    archive.seek(SeekFrom::Start(0))?;
    let mut remaining = total;
    let mut buffer = vec![0_u8; VOLUME_COPY_BUFFER];
    for volume in &mut volumes {
        let mut target_bytes = remaining.min(volume_size);
        while target_bytes > 0 {
            cancel.check()?;
            let wanted = usize::try_from(target_bytes.min(VOLUME_COPY_BUFFER as u64))
                .unwrap_or(VOLUME_COPY_BUFFER);
            let count = archive.read(&mut buffer[..wanted])?;
            if count == 0 {
                return Err(RnError::new(
                    ErrorCode::InternalError,
                    "scratch archive ended before its measured length",
                ));
            }
            volume.write_all(&buffer[..count])?;
            remaining -= count as u64;
            target_bytes -= count as u64;
        }
    }
    if remaining != 0 {
        return Err(RnError::new(
            ErrorCode::InternalError,
            "volume split did not copy the complete archive",
        ));
    }
    for volume in volumes {
        volume.commit()?;
    }
    Ok(count_usize)
}
