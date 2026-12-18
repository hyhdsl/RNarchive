// SPDX-License-Identifier: GPL-3.0-or-later

//! Archive format adapters and creation input collection.

mod cp437;
pub mod source;
pub mod tar;
pub mod zip;

pub use source::{
    SourceEntry, TarSourceEntry, collect_sources, collect_tar_sources, validate_output_path,
};
pub use tar::{
    TarCreateOptions, TarCreateSummary, TarEntry, TarExtractSummary, TarTestSummary, TarTime,
    create_tar_file, extract_tar_file, list_tar_file, test_tar_file,
};
pub use zip::{
    CreateSummary, ExtractSummary, TestSummary, ZipArchive, ZipCreateOptions, ZipEntry, ZipInfo,
    ZipTime, create_zip, create_zip_file, extract_zip_file,
};
