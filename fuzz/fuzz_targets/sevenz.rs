// SPDX-License-Identifier: GPL-3.0-or-later

#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use rnarchive::archive::SevenZArchive;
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
    if let Ok(mut archive) = SevenZArchive::open(Cursor::new(data), &limits) {
        let _ = archive.test(&CancelToken::new());
    }
});
