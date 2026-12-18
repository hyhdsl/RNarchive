// SPDX-License-Identifier: GPL-3.0-or-later

//! Small deterministic throughput probe for the CRC-32 reference kernel.

use std::hint::black_box;
use std::time::{Duration, Instant};

use rnarchive_kernels::crc32;

fn main() {
    let mut data = vec![0_u8; 1024 * 1024];
    for (index, byte) in data.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(31).wrapping_add(17);
    }

    let rounds = 64_u32;
    let mut result = 0_u32;
    let start = Instant::now();
    for _ in 0..rounds {
        result = black_box(crc32(black_box(&data)));
    }
    let elapsed: Duration = start.elapsed();
    let bytes = u64::from(rounds) * data.len() as u64;
    let throughput = (bytes as f64) / elapsed.as_secs_f64() / (1024.0 * 1024.0);
    println!("crc32 reference: {throughput:.1} MiB/s over {rounds} MiB, checksum 0x{result:08x}");
}
