// SPDX-License-Identifier: GPL-3.0-or-later

#![deny(unsafe_code)]

//! Portable compute kernels for RNarchive with x86-64 NASM acceleration.
//!
//! Rust reference implementations remain the correctness baseline for every
//! algorithm. They are safe, portable and deliberately simple enough to audit;
//! format adapters may use them directly. The x86-64 NASM CRC-32 kernels live
//! behind the same internal interface only after a benchmark shows a stable
//! gain (starting threshold: 10 percent), with bit-for-bit differential tests
//! against the Rust path. A backend switch must never change format output or
//! error classification.
//!
//! The crate currently exports the incremental IEEE CRC-32 and reflected
//! CRC-64/XZ states, their one-shot
//! helper and an explicit Rust reference helper. On x86-64 the default path is
//! NASM PCLMULQDQ for large buffers with a NASM slicing-by-8 scalar fallback
//! (and Rust fallback on other architectures). The small example `crc32_bench`
//! is a local throughput probe, not a CI performance gate.
//!
//! `#![deny(unsafe_code)]` and the single audited `crc32_asm` module form the
//! boundary: only FFI declarations/calls live there, every pointer/length
//! invariant is documented, and the rest of the crate stays safe Rust.

pub mod crc32;
pub mod crc64;

#[cfg(all(target_arch = "x86_64", rnarchive_nasm))]
mod crc32_asm;
#[cfg(all(target_arch = "x86_64", rnarchive_nasm))]
mod crc64_asm;

pub use crc32::{Crc32, crc32, crc32_reference};
pub use crc64::{Crc64, crc64, crc64_reference};
