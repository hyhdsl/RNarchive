// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use rnarchive::Limits;
use rnarchive::archive::tar::{test_tar, test_tar_bz2, test_tar_gz, test_tar_xz};

fuzz_target!(|data: &[u8]| {
    let limits = Limits {
        max_entries: 1_024,
        max_name_bytes: 1_024,
        max_path_bytes: 4_096,
        max_path_components: 64,
        max_entry_size: 4 * 1024 * 1024,
        max_total_size: 8 * 1024 * 1024,
        max_memory_bytes: 16 * 1024 * 1024,
    };
    let _ = test_tar(Cursor::new(data), &limits);
    let _ = test_tar_gz(Cursor::new(data), &limits);
    let _ = test_tar_bz2(Cursor::new(data), &limits);
    let _ = test_tar_xz(Cursor::new(data), &limits);
});
