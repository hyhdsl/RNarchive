// SPDX-License-Identifier: GPL-3.0-or-later

//! Portable CRC-32 (IEEE 802.3) reference implementation.

const TABLE: [u32; 256] = make_table();
const POLYNOMIAL: u32 = 0xEDB8_8320;

const fn make_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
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

/// Incremental CRC-32 state.
///
/// This is the correctness reference implementation. Any future NASM or SIMD
/// acceleration must produce identical bytes for every input and chunk split.
#[derive(Debug, Clone)]
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// Creates a CRC-32 state with the standard initial value.
    pub const fn new() -> Self {
        Self { state: !0 }
    }

    /// Feeds bytes into the CRC state.
    pub fn update(&mut self, data: &[u8]) {
        let mut state = self.state;
        for &byte in data {
            let index = ((state ^ u32::from(byte)) & 0xFF) as usize;
            state = (state >> 8) ^ TABLE[index];
        }
        self.state = state;
    }

    /// Finishes the CRC and returns the standard bitwise complement.
    pub const fn finalize(self) -> u32 {
        !self.state
    }
}

/// Computes the CRC-32 of a byte slice in one pass.
pub fn crc32(data: &[u8]) -> u32 {
    let mut state = Crc32::new();
    state.update(data);
    state.finalize()
}

#[cfg(test)]
mod tests {
    use super::{Crc32, crc32};

    #[test]
    fn standard_check_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn empty_input_is_zero() {
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn incremental_chunks_match_one_shot() {
        let data: Vec<u8> = (0..=255).cycle().take(10_000).collect();
        let expected = crc32(&data);
        for chunk_size in [1, 2, 3, 7, 31, 255, 1024] {
            let mut state = Crc32::new();
            for chunk in data.chunks(chunk_size) {
                state.update(chunk);
            }
            assert_eq!(state.finalize(), expected, "chunk size {chunk_size}");
        }
    }

    #[test]
    fn known_text_vector() {
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }
}
