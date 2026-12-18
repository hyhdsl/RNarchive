// SPDX-License-Identifier: GPL-3.0-or-later

//! Portable CRC-32 (IEEE 802.3) reference implementation.
//!
//! This is the reflected CRC-32 normally called CRC-32/ISO-HDLC (used by ZIP,
//! gzip, PNG and many checksum fields): reflected polynomial
//! `0xEDB88320`, initial register `0xFFFFFFFF`, and a final bitwise
//! complement. The implementation is byte-at-a-time with a compile-time lookup
//! table, favoring portability and auditability over peak throughput.
//!
//! The incremental API must be equivalent for every chunk split: `update` is
//! associative in the sense that feeding `a` then `b` yields the same state as
//! feeding `a || b` at once. `finalize` consumes the state so it cannot be
//! continued accidentally. A future SIMD/NASM backend must reproduce this exact
//! matrix and the known check vectors.

/// Reflected IEEE polynomial with the high bit omitted (bitwise-reversed
/// representation of `0x04C11DB7`).
const TABLE: [u32; 256] = make_table();
/// Reflected polynomial used while generating each table entry.
const POLYNOMIAL: u32 = 0xEDB8_8320;

/// Builds the 256-entry reflected CRC-32 lookup table at compile time.
///
/// Entry `i` is the remainder obtained by shifting `i` through eight
/// reflected polynomial steps (right shift, XOR polynomial when the shifted
/// out bit is one). Doing this in a `const fn` avoids lazy initialization,
/// mutable global state and runtime startup cost.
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
/// The private `state` is kept in the pre-final-complement form (initialized to
/// all ones); only [`Crc32::finalize`] applies the final complement.
#[derive(Debug, Clone)]
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    /// Equivalent to [`Crc32::new`], so generic code can use `Default`.
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// Creates a CRC-32 state with the standard initial value.
    ///
    /// CRC-32/ISO-HDLC starts with all 32 bits set (not zero). The complement
    /// is applied only by [`Crc32::finalize`], after the last `update`.
    pub const fn new() -> Self {
        Self { state: !0 }
    }

    /// Feeds bytes into the CRC state.
    ///
    /// For each byte, the low byte of `state XOR byte` indexes the reflected
    /// table; the state is shifted right by eight and XORed with that entry.
    /// This processes the input least-significant bit first. Updating with an
    /// empty slice is a no-op, which preserves the chunk-split invariant.
    pub fn update(&mut self, data: &[u8]) {
        let mut state = self.state;
        for &byte in data {
            let index = ((state ^ u32::from(byte)) & 0xFF) as usize;
            state = (state >> 8) ^ TABLE[index];
        }
        self.state = state;
    }

    /// Finishes the CRC and returns the standard bitwise complement.
    ///
    /// Consumes the state so a finalized result cannot be extended by mistake.
    /// The returned value is the externally exchanged CRC (for example
    /// `0xCBF43926` for `123456789`).
    pub const fn finalize(self) -> u32 {
        !self.state
    }
}

/// Computes the CRC-32 of a byte slice in one pass.
///
/// Convenience wrapper around a fresh [`Crc32`]; streaming callers that read
/// chunks should keep their own `Crc32` state instead.
pub fn crc32(data: &[u8]) -> u32 {
    let mut state = Crc32::new();
    state.update(data);
    state.finalize()
}

#[cfg(test)]
mod tests {
    use super::{Crc32, crc32};

    #[test]
    /// The canonical CRC-32/ISO-HDLC check vector.
    fn standard_check_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    /// The complemented all-ones initial state means empty input maps to zero.
    fn empty_input_is_zero() {
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    /// Splitting the same stream at any of several boundaries must not change
    /// the result; this guards the incremental contract used by ZIP and gzip.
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
    /// A second independent known vector catches accidental table/polynomial
    /// changes that might still pass the short check vector.
    fn known_text_vector() {
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }
}
