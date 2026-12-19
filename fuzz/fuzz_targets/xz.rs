// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use rnarchive::archive::xz_container::XzReader;
use rnarchive::{CancelToken, Limits};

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
    let mut reader = XzReader::new(
        Cursor::new(data),
        &limits,
        true,
        &CancelToken::new(),
    );
    let mut buffer = [0_u8; 4096];
    let mut total = 0_u64;
    while total < 4 * 1024 * 1024 {
        match reader.read_data(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => total += count as u64,
        }
    }
});
