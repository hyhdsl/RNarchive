// SPDX-License-Identifier: GPL-3.0-or-later

//! Small deterministic throughput probe for CRC-64/XZ kernels.
//!
//! Compare the active dispatched kernel (NASM slicing-by-8 on x86-64) with the
//! Rust byte-at-a-time reference on the same machine. This is a local probe,
//! not a CI performance gate; the differential tests own correctness.

use std::hint::black_box;
use std::time::{Duration, Instant};

use rnarchive_kernels::{crc64, crc64_reference};

/// Measures one kernel over the same deterministic buffer.
fn measure(data: &[u8], rounds: u32, kernel: impl Fn(&[u8]) -> u64) -> (f64, u64) {
    let mut result = 0_u64;
    let start = Instant::now();
    for _ in 0..rounds {
        result = black_box(kernel(black_box(data)));
    }
    let elapsed: Duration = start.elapsed();
    let bytes = u64::from(rounds) * data.len() as u64;
    let throughput = (bytes as f64) / elapsed.as_secs_f64() / (1024.0 * 1024.0);
    (throughput, result)
}

fn main() {
    let mut data = vec![0_u8; 1024 * 1024];
    for (index, byte) in data.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(31).wrapping_add(17);
    }

    let rounds = 64_u32;
    let (reference, reference_result) = measure(&data, rounds, crc64_reference);
    let (dispatched, dispatched_result) = measure(&data, rounds, crc64);
    assert_eq!(
        reference_result, dispatched_result,
        "reference and dispatched kernels must agree"
    );
    let speedup = dispatched / reference;
    println!(
        "crc64 reference: {reference:.1} MiB/s over {rounds} MiB, checksum 0x{reference_result:016x}"
    );
    println!(
        "crc64 dispatched: {dispatched:.1} MiB/s over {rounds} MiB, checksum 0x{dispatched_result:016x}, speedup {speedup:.2}x"
    );
}
