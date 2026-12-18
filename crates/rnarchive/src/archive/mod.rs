// SPDX-License-Identifier: GPL-3.0-or-later

//! Archive format adapters and creation input collection.

mod cp437;
pub mod source;
pub mod zip;

pub use source::{SourceEntry, collect_sources, validate_output_path};
pub use zip::{
    CreateSummary, ExtractSummary, TestSummary, ZipArchive, ZipCreateOptions, ZipEntry, ZipInfo,
    ZipTime, create_zip, create_zip_file, extract_zip_file,
};
