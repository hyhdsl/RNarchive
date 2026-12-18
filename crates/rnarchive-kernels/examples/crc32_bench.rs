// SPDX-License-Identifier: GPL-3.0-or-later

//! Small deterministic throughput probe for the CRC-32 reference kernel.
//!
//! This is intentionally a plain example rather than a Criterion benchmark:
//! it lets a developer compare a candidate optimized backend with the Rust
//! baseline on the same machine without adding a benchmark dependency. It
//! fills a 1 MiB deterministic buffer, hashes it 64 times and reports MiB/s.
//! `black_box` prevents the optimizer from folding repeated identical inputs
//! away. The result is a rough local probe, not a statistically rigorous or
//! cross-machine comparable measurement.

use std::hint::black_box;
use std::time::{Duration, Instant};

use rnarchive_kernels::crc32;

/// Runs the deterministic throughput probe and prints MiB/s plus checksum.
fn main() {
    // Deterministic pseudo-pattern rather than all zeros or a short repeated
    // block; the checksum below only proves the probe ran on the expected
    // buffer, not the kernel's correctness (unit tests own that contract).
    let mut data = vec![0_u8; 1024 * 1024];
    for (index, byte) in data.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(31).wrapping_add(17);
    }

    // Number of MiB hashed; small enough for quick iteration, large enough to
    // average over scheduling noise on a developer machine.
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
