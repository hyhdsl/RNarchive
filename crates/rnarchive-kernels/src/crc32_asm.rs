// SPDX-License-Identifier: GPL-3.0-or-later

//! Safe Rust boundary around the x86-64 NASM CRC-32 kernels.
//!
//! This is the only module in `rnarchive-kernels` allowed to cross the FFI
//! boundary. The crate uses `#![deny(unsafe_code)]`; this module has an
//! explicit, reviewed `allow` and keeps every pointer/length invariant in one
//! place. The rest of the crate remains safe Rust.
//!
//! The assembly routines implement the incremental RFC 1952/ZIP CRC-32 state:
//! input and output are the internal pre-final state, not the exchanged CRC.
//! A Rust reference remains available in `crc32.rs` and is used for non-x86
//! targets and as the differential-test oracle.

#![allow(unsafe_code)]

/// Minimum input length for the PCLMULQDQ folding kernel. The assembly routine
/// requires at least one 64-byte block; shorter inputs are faster and simpler
/// with the scalar slicing-by-8 kernel.
const PCLMUL_MIN_LEN: usize = 64;

// Calls the assembly kernels. `data` must point to `len` readable bytes. The
// scalar routine only reads those bytes and never stores through the pointer;
// `len == 0` is handled by the Rust caller before the scalar kernel is called.
// The PCLMUL routine additionally requires len >= 64, len % 16 == 0, and CPU
// PCLMULQDQ support; the Rust wrapper enforces all three conditions.
unsafe extern "C" {
    /// `state` is the pre-final CRC state, `data` is a byte pointer and `len`
    /// is the number of bytes to consume. Returns the new pre-final state.
    fn rnarchive_crc32_scalar(state: u32, data: *const u8, len: usize) -> u32;

    /// PCLMULQDQ path. Callers must ensure the CPU feature is present and
    /// `len` is at least 64 and a multiple of 16; the Rust wrapper enforces
    /// both conditions before calling it.
    fn rnarchive_crc32_pclmul(state: u32, data: *const u8, len: usize) -> u32;
}

/// Updates an incremental CRC state using the best available x86-64 kernel.
///
/// Dispatch order:
/// 1. PCLMULQDQ if the CPU features are present and there is a full 64-byte
///    block. We process the largest multiple of 16 bytes that still leaves a
///    valid >=64-byte PCLMUL prefix.
/// 2. Leftover bytes (at most 15) use the NASM scalar slicing-by-8 kernel.
/// 3. If PCLMULQDQ is unavailable, the whole buffer uses the NASM scalar
///    kernel; the Rust reference is only the non-x86 fallback.
///
/// The branching is intentional: PCLMUL has setup overhead and is not useful
/// for tiny chunks, while the scalar kernel is still substantially faster than
/// the byte-at-a-time Rust reference.
pub(super) fn update(state: u32, data: &[u8]) -> u32 {
    if data.is_empty() {
        return state;
    }

    let mut remaining = data;
    let mut current = state;

    if remaining.len() >= PCLMUL_MIN_LEN && pclmul_available() {
        // The assembly routine consumes whole 16-byte blocks. Keep at least
        // one 64-byte block for its initial four-lane load; the tail (0..15
        // bytes) is consumed by the scalar kernel below.
        let pclmul_len = remaining.len() & !15;
        if pclmul_len >= PCLMUL_MIN_LEN {
            let prefix = &remaining[..pclmul_len];
            // SAFETY: `prefix.as_ptr()` is valid for `prefix.len()` bytes,
            // `pclmul_len` satisfies the assembly contract (>=64 and multiple
            // of 16), and the CPU feature was checked immediately above.
            current = unsafe { rnarchive_crc32_pclmul(current, prefix.as_ptr(), prefix.len()) };
            remaining = &remaining[pclmul_len..];
        }
    }

    if !remaining.is_empty() {
        // SAFETY: `remaining` is a live slice and its pointer/len pair is
        // exactly what the scalar kernel reads. The kernel has no output
        // pointer and does not retain the pointer after returning.
        current = unsafe { rnarchive_crc32_scalar(current, remaining.as_ptr(), remaining.len()) };
    }

    current
}

/// Runtime CPU feature check for PCLMULQDQ.
///
/// PCLMULQDQ is an optional x86-64 extension; it is not part of the baseline
/// ISA. `is_x86_feature_detected!` uses the standard library's cached CPUID
/// result, so repeated updates do not re-run CPUID. The scalar kernel remains
/// the safe fallback on older CPUs.
#[inline]
fn pclmul_available() -> bool {
    std::arch::is_x86_feature_detected!("pclmulqdq")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crc32::{Crc32, crc32_reference};

    /// Directly exercise the PCLMUL routine when the host supports it, not
    /// just through the dispatcher. This catches a wrong feature-dispatch
    /// condition or a scalar-only test passing while the vector path is
    /// broken.
    #[test]
    fn pclmul_matches_reference_when_available() {
        if !pclmul_available() {
            return;
        }
        let mut data = vec![0_u8; 4099];
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(37).wrapping_add(11);
        }
        for length in [64, 80, 128, 192, 1024, 4096] {
            let input = &data[..length];
            let expected = crc32_reference(input);
            // SAFETY: `input` is live for `length` bytes; length is a multiple
            // of 16 and >= 64; the feature was checked above.
            let state = unsafe { rnarchive_crc32_pclmul(u32::MAX, input.as_ptr(), input.len()) };
            let actual = !state;
            assert_eq!(actual, expected, "PCLMUL length {length}");
        }
    }

    /// Verify the scalar NASM kernel directly for lengths that exercise the
    /// slice loop and the byte tail independently of the vector path.
    #[test]
    fn scalar_kernel_matches_reference() {
        let data: Vec<u8> = (0..257).map(|n| (n * 13) as u8).collect();
        for length in 0..=data.len() {
            let input = &data[..length];
            let expected = crc32_reference(input);
            // SAFETY: `input` is live for `length` bytes; zero-length input is
            // handled explicitly by the wrapper, so this test only calls the
            // kernel for non-empty slices.
            if input.is_empty() {
                continue;
            }
            let state = unsafe { rnarchive_crc32_scalar(u32::MAX, input.as_ptr(), input.len()) };
            assert_eq!(!state, expected, "scalar length {length}");
        }
    }

    /// Ensure the dispatched implementation and the Rust reference agree for
    /// a spread of lengths and for split updates crossing PCLMUL boundaries.
    #[test]
    fn dispatched_matches_reference_across_lengths() {
        let data: Vec<u8> = (0..2048).map(|n| (n as u8).wrapping_mul(29)).collect();
        for length in 0..=512 {
            let input = &data[..length];
            assert_eq!(
                crate::crc32::crc32(input),
                crc32_reference(input),
                "one-shot length {length}"
            );
        }
        for split in [1, 7, 15, 16, 63, 64, 65, 79, 80, 81, 127, 128, 255, 511] {
            let mut state = Crc32::new();
            state.update(&data[..split]);
            state.update(&data[split..]);
            assert_eq!(state.finalize(), crc32_reference(&data), "split at {split}");
        }
    }
}
