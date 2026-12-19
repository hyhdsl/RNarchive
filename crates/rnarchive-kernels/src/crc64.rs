// SPDX-License-Identifier: GPL-3.0-or-later

//! CRC-64/XZ kernel with a portable reference and x86-64 NASM scalar path.
//!
//! This is the reflected CRC-64/ECMA-182 profile used by XZ (`CRC64` check):
//! reflected polynomial `0xC96C5795D7870F42`, initial register
//! `0xFFFFFFFFFFFFFFFF`, and a final bitwise complement. The safe Rust
//! implementation is the correctness reference; on x86-64 the NASM
//! slicing-by-8 kernel must reproduce the same pre-final state for every chunk
//! split. PCLMUL acceleration is deliberately deferred until a benchmark shows
//! a stable gain.

/// Reflected CRC-64/XZ polynomial.
const POLYNOMIAL: u64 = 0xC96C_5795_D787_0F42;

/// 256-entry reflected lookup table generated at compile time.
const TABLE: [u64; 256] = make_table();

/// Builds the reflected CRC-64 lookup table at compile time.
const fn make_table() -> [u64; 256] {
    let mut table = [0_u64; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u64;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ POLYNOMIAL
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

/// Incremental CRC-64/XZ state in pre-final-complement form.
#[derive(Debug, Clone)]
pub struct Crc64 {
    state: u64,
}

impl Default for Crc64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc64 {
    /// Creates a state with the standard all-ones initial value.
    pub const fn new() -> Self {
        Self { state: !0 }
    }

    /// Feeds bytes using the active kernel.
    pub fn update(&mut self, data: &[u8]) {
        #[cfg(all(target_arch = "x86_64", rnarchive_nasm))]
        {
            self.state = crate::crc64_asm::update(self.state, data);
        }
        #[cfg(not(all(target_arch = "x86_64", rnarchive_nasm)))]
        {
            self.update_reference(data);
        }
    }

    /// Feeds bytes using only the portable Rust byte-at-a-time implementation.
    pub fn update_reference(&mut self, data: &[u8]) {
        let mut state = self.state;
        for &byte in data {
            let index = ((state ^ u64::from(byte)) & 0xFF) as usize;
            state = (state >> 8) ^ TABLE[index];
        }
        self.state = state;
    }

    /// Finishes the CRC and applies the standard final complement.
    pub const fn finalize(self) -> u64 {
        !self.state
    }
}

/// Computes CRC-64/XZ over a byte slice using the active kernel.
pub fn crc64(data: &[u8]) -> u64 {
    let mut state = Crc64::new();
    state.update(data);
    state.finalize()
}

/// Computes CRC-64/XZ using only the portable Rust reference implementation.
pub fn crc64_reference(data: &[u8]) -> u64 {
    let mut state = Crc64::new();
    state.update_reference(data);
    state.finalize()
}

#[cfg(test)]
mod tests {
    use super::{Crc64, crc64, crc64_reference};

    #[test]
    /// The canonical CRC-64/XZ check vector.
    fn standard_check_vector() {
        assert_eq!(crc64(b"123456789"), 0x995D_C9BB_DF19_39FA);
    }

    #[test]
    /// Empty input complements to zero.
    fn empty_input_is_zero() {
        assert_eq!(crc64(b""), 0);
    }

    #[test]
    /// An independent text vector catches table/polynomial drift.
    fn known_text_vector() {
        assert_eq!(
            crc64(b"The quick brown fox jumps over the lazy dog"),
            0x5B5E_B8C2_E54A_A1C4
        );
    }

    #[test]
    /// Incremental updates agree with the one-shot result at every split.
    fn incremental_chunks_match_one_shot() {
        let data: Vec<u8> = (0..=255).cycle().take(10_000).collect();
        let expected = crc64(&data);
        for chunk_size in [1, 2, 3, 7, 31, 255, 1024] {
            let mut state = Crc64::new();
            for chunk in data.chunks(chunk_size) {
                state.update(chunk);
            }
            assert_eq!(state.finalize(), expected, "chunk size {chunk_size}");
        }
    }

    #[test]
    /// Dispatched and reference paths agree around NASM slice boundaries.
    fn dispatched_and_reference_agree_on_boundaries() {
        let data: Vec<u8> = (0..300).map(|n| (n as u8).wrapping_mul(19)).collect();
        for length in 0..=data.len() {
            assert_eq!(
                crc64(&data[..length]),
                crc64_reference(&data[..length]),
                "length {length}"
            );
        }
    }
}
