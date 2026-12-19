// SPDX-License-Identifier: GPL-3.0-or-later

//! Safe Rust boundary around the x86-64 NASM CRC-64 scalar kernel.

#![allow(unsafe_code)]

unsafe extern "C" {
    /// Updates the pre-final CRC-64 state over `len` readable bytes.
    fn rnarchive_crc64_scalar(state: u64, data: *const u8, len: usize) -> u64;
}

/// Updates an incremental CRC-64 state with the NASM slicing-by-8 kernel.
pub(super) fn update(state: u64, data: &[u8]) -> u64 {
    if data.is_empty() {
        return state;
    }
    // SAFETY: `data` is a live slice for `data.len()` bytes; the assembly
    // routine only reads that range and does not retain the pointer.
    unsafe { rnarchive_crc64_scalar(state, data.as_ptr(), data.len()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crc64::crc64_reference;

    #[test]
    /// The direct scalar kernel matches the Rust reference at length boundaries.
    fn scalar_kernel_matches_reference() {
        let data: Vec<u8> = (0..257).map(|n| (n * 13) as u8).collect();
        for length in 0..=data.len() {
            let input = &data[..length];
            if input.is_empty() {
                continue;
            }
            let expected = crc64_reference(input);
            // SAFETY: `input` is live for its length; the kernel only reads it.
            let state = unsafe { rnarchive_crc64_scalar(u64::MAX, input.as_ptr(), input.len()) };
            assert_eq!(!state, expected, "scalar length {length}");
        }
    }
}
