// SPDX-License-Identifier: GPL-3.0-or-later

//! Archive format adapters and creation input collection.
//!
//! Each adapter owns container parsing and format-specific validation. The
//! shared pieces here are deliberately small:
//!
//! - [`source`] converts relative user inputs into validated entries and
//!   enforces the output-location rules used by every creator;
//! - [`zip`] implements the ZIP reader/writer profile;
//! - [`tar`] implements raw tar and the gzip/bzip2/XZ-wrapped tar profiles.
//! - [`sevenz`] implements the 7z whitelist format profile.
//!
//! Format adapters must not bypass `rnarchive-io` for destination writes, and
//! must not trust sizes, names or checksums before validating them. New formats
//! are added as sibling modules with their own feature gate rather than by
//! expanding the CLI match arms alone.

/// Standalone single-file Brotli support.
pub mod brotli;
/// Standalone single-file bzip2 support.
pub mod bzip2;
/// Legacy code page 437 filename decoding used by ZIP.
mod cp437;
/// Standalone single-file gzip support.
pub mod gzip;
/// Standalone single-file LZ4 Frame support.
pub mod lz4;
/// 7z whitelist container and codec handling.
pub mod sevenz;
/// Shared standalone single-file helpers.
mod single_file;
/// Input collection and output-path containment checks shared by creators.
pub mod source;
/// Raw tar and gzip/bzip2/XZ-wrapped tar support.
pub mod tar;
/// Raw 7-Zip-style multi-volume discovery and splitting.
mod volumes;
/// Standalone single-file XZ support.
pub mod xz;
pub mod xz_container;
/// ZIP container, Store/Deflate support and ZIP64 handling.
pub mod zip;
/// WinZip AES AE-1/AE-2 cryptography used by the ZIP adapter.
mod zip_aes;
/// Standalone single-file Zstandard support.
pub mod zstd;

pub use volumes::is_volume_path;

pub use brotli::{
    BrotliCreateOptions, BrotliCreateSummary, BrotliEntry, BrotliExtractSummary, BrotliInfo,
    BrotliTestSummary, create_brotli_file, create_brotli_file_with_control, extract_brotli_file,
    extract_brotli_file_with_options, info_brotli_file, list_brotli_file, test_brotli_file,
    test_brotli_file_with_options,
};
pub use bzip2::{
    Bzip2CreateOptions, Bzip2CreateSummary, Bzip2Entry, Bzip2ExtractSummary, Bzip2Info,
    Bzip2TestSummary, bzip2_contains_tar, create_bzip2_file, create_bzip2_file_with_control,
    extract_bzip2_file, extract_bzip2_file_with_options, info_bzip2_file, list_bzip2_file,
    test_bzip2_file, test_bzip2_file_with_options,
};
pub use gzip::{
    GzipCreateOptions, GzipCreateSummary, GzipEntry, GzipExtractSummary, GzipInfo, GzipTestSummary,
    create_gzip_file, create_gzip_file_with_control, extract_gzip_file,
    extract_gzip_file_with_options, gzip_contains_tar, info_gzip_file, list_gzip_file,
    test_gzip_file, test_gzip_file_with_options,
};
pub use lz4::{
    Lz4CreateOptions, Lz4CreateSummary, Lz4Entry, Lz4ExtractSummary, Lz4Info, Lz4TestSummary,
    create_lz4_file, create_lz4_file_with_control, extract_lz4_file, extract_lz4_file_with_options,
    info_lz4_file, list_lz4_file, test_lz4_file, test_lz4_file_with_options,
};
pub use sevenz::{
    Password, SevenZArchive, SevenZCodec, SevenZCreateOptions, SevenZCreateSummary, SevenZEntry,
    SevenZExtractSummary, SevenZFilter, SevenZInfo, SevenZTestSummary, create_sevenz_file,
    create_sevenz_file_with_control, create_sevenz_file_with_password,
    create_sevenz_volumes_with_control, create_sevenz_volumes_with_password, extract_sevenz_file,
    extract_sevenz_file_with_extract_options, extract_sevenz_file_with_password,
    extract_sevenz_volumes_with_extract_options, extract_sevenz_volumes_with_password,
    info_sevenz_file_with_provider, info_sevenz_volumes_with_password,
    info_sevenz_volumes_with_provider, list_sevenz_file, list_sevenz_file_with_password,
    list_sevenz_file_with_provider, list_sevenz_volumes_with_password,
    list_sevenz_volumes_with_provider, test_sevenz_file, test_sevenz_file_with_password,
    test_sevenz_file_with_test_options, test_sevenz_volumes_with_password,
    test_sevenz_volumes_with_test_options,
};
pub use source::{
    SourceEntry, TarSourceEntry, collect_sources, collect_tar_sources, validate_output_path,
};
pub use tar::{
    TarCompression, TarCreateOptions, TarCreateSummary, TarEntry, TarExtractSummary,
    TarStreamFormat, TarTestSummary, TarTime, create_tar_file, create_tar_file_with_control,
    extract_tar, extract_tar_bz2, extract_tar_bz2_with_options, extract_tar_file,
    extract_tar_file_with_options, extract_tar_gz, extract_tar_gz_with_options,
    extract_tar_with_options, extract_tar_xz, extract_tar_xz_with_options, list_tar_file,
    list_tar_file_with_threads, test_tar_bz2_with_options, test_tar_file,
    test_tar_file_with_options, test_tar_gz_with_options, test_tar_with_options,
    test_tar_xz_with_options,
};
pub use xz::{
    XzCreateOptions, XzCreateSummary, XzEntry, XzExtractSummary, XzInfo, XzTestSummary,
    create_xz_file, create_xz_file_with_control, extract_xz_file, extract_xz_file_with_options,
    info_xz_file, info_xz_file_with_threads, list_xz_file, list_xz_file_with_threads, test_xz_file,
    test_xz_file_with_options, xz_contains_tar,
};
pub use zip::{
    CreateSummary, ExtractSummary, TestSummary, ZipArchive, ZipCreateOptions, ZipDeflateStrategy,
    ZipEntry, ZipInfo, ZipModifyOp, ZipModifyOptions, ZipModifySummary, ZipNameEncoding,
    ZipReadOptions, ZipTime, create_zip, create_zip_file, create_zip_file_with_control,
    create_zip_file_with_password, create_zip_volumes_with_control,
    create_zip_volumes_with_password, create_zip_with_password, extract_zip_file,
    extract_zip_file_with_extract_options, extract_zip_file_with_options,
    extract_zip_file_with_options_and_password, extract_zip_volumes_with_extract_options,
    extract_zip_volumes_with_options_and_password, info_zip_volumes_with_options_and_password,
    list_zip_volumes_with_options_and_password, modify_zip_file, test_zip_file_with_test_options,
    test_zip_volumes_with_options_and_password, test_zip_volumes_with_test_options,
};
pub use zstd::{
    ZstdCreateOptions, ZstdCreateSummary, ZstdEntry, ZstdExtractSummary, ZstdInfo, ZstdTestSummary,
    create_zstd_file, create_zstd_file_with_control, extract_zstd_file,
    extract_zstd_file_with_options, info_zstd_file, list_zstd_file, test_zstd_file,
    test_zstd_file_with_options,
};
