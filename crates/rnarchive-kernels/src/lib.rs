// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

//! Portable compute kernels for RNarchive.
//!
//! Rust reference implementations remain the correctness baseline for every
//! algorithm. They are safe, portable and deliberately simple enough to audit;
//! format adapters may use them directly. Future x86 NASM kernels may be added
//! behind the same internal interfaces only after a benchmark shows a stable
//! gain (starting threshold: 10 percent), with bit-for-bit differential tests
//! against the Rust path. A backend switch must never change format output or
//! error classification.
//!
//! The crate currently exports the incremental IEEE CRC-32 state and its
//! one-shot helper. The small example `crc32_bench` is a local throughput probe,
//! not a CI performance gate.

pub mod crc32;

pub use crc32::{Crc32, crc32};
