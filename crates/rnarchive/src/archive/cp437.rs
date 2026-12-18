// SPDX-License-Identifier: GPL-3.0-or-later

//! ZIP legacy filename decoding using code page 437.
//!
//! The ZIP format historically stores names in the creator's OEM code page when
//! general-purpose bit 11 (UTF-8) is clear. The v0.1.0 profile accepts the
//! common CP437 interpretation: bytes `0x00..=0x7f` map one-to-one to ASCII,
//! while `0x80..=0xff` map through the table below. This is intentionally a
//! deterministic, total mapping; there is no lossy replacement character.
//! After decoding, the format adapter still applies its own path and NUL
//! validation before constructing a safe destination path.

/// Unicode scalar values for CP437 bytes `0x80..=0xff`, in byte order.
///
/// The high half is what distinguishes CP437 from ASCII. Keeping the table as
/// scalar values avoids a runtime encoding dependency and lets the decoder
/// preserve characters such as `é` and box-drawing glyphs for names and
/// listings.
const HIGH: [char; 128] = [
    '\u{00C7}', '\u{00FC}', '\u{00E9}', '\u{00E2}', '\u{00E4}', '\u{00E0}', '\u{00E5}', '\u{00E7}',
    '\u{00EA}', '\u{00EB}', '\u{00E8}', '\u{00EF}', '\u{00EE}', '\u{00EC}', '\u{00C4}', '\u{00C5}',
    '\u{00C9}', '\u{00E6}', '\u{00C6}', '\u{00F4}', '\u{00F6}', '\u{00F2}', '\u{00FB}', '\u{00F9}',
    '\u{00FF}', '\u{00D6}', '\u{00DC}', '\u{00A2}', '\u{00A3}', '\u{00A5}', '\u{20A7}', '\u{0192}',
    '\u{00E1}', '\u{00ED}', '\u{00F3}', '\u{00FA}', '\u{00F1}', '\u{00D1}', '\u{00AA}', '\u{00BA}',
    '\u{00BF}', '\u{2310}', '\u{00AC}', '\u{00BD}', '\u{00BC}', '\u{00A1}', '\u{00AB}', '\u{00BB}',
    '\u{2591}', '\u{2592}', '\u{2593}', '\u{2502}', '\u{2524}', '\u{2561}', '\u{2562}', '\u{2556}',
    '\u{2555}', '\u{2563}', '\u{2551}', '\u{2557}', '\u{255D}', '\u{255C}', '\u{255B}', '\u{2510}',
    '\u{2514}', '\u{2534}', '\u{252C}', '\u{251C}', '\u{2500}', '\u{253C}', '\u{255E}', '\u{255F}',
    '\u{255A}', '\u{2554}', '\u{2569}', '\u{2566}', '\u{2560}', '\u{2550}', '\u{256C}', '\u{2567}',
    '\u{2568}', '\u{2564}', '\u{2565}', '\u{2559}', '\u{2558}', '\u{2552}', '\u{2553}', '\u{256B}',
    '\u{256A}', '\u{2518}', '\u{250C}', '\u{2588}', '\u{2584}', '\u{258C}', '\u{2590}', '\u{2580}',
    '\u{03B1}', '\u{00DF}', '\u{0393}', '\u{03C0}', '\u{03A3}', '\u{03C3}', '\u{00B5}', '\u{03C4}',
    '\u{03A6}', '\u{0398}', '\u{03A9}', '\u{03B4}', '\u{221E}', '\u{03C6}', '\u{03B5}', '\u{2229}',
    '\u{2261}', '\u{00B1}', '\u{2265}', '\u{2264}', '\u{2320}', '\u{2321}', '\u{00F7}', '\u{2248}',
    '\u{00B0}', '\u{2219}', '\u{00B7}', '\u{221A}', '\u{207F}', '\u{00B2}', '\u{25A0}', '\u{00A0}',
];

/// Decodes legacy ZIP filename bytes with the common CP437 high half.
///
/// ASCII bytes are copied directly; high bytes are looked up in [`HIGH`]. The
/// function never fails because every byte maps to one Unicode scalar value.
/// Callers remain responsible for rejecting NUL/path-separator/unsafe names
/// after decoding.
pub fn decode(bytes: &[u8]) -> String {
    let mut decoded = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte < 0x80 {
            decoded.push(char::from(byte));
        } else {
            decoded.push(HIGH[usize::from(byte - 0x80)]);
        }
    }
    decoded
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    /// ASCII stays identical and high bytes use the CP437 scalar-value table.
    fn ascii_is_unchanged_and_high_bytes_map_to_cp437() {
        assert_eq!(decode(b"plain.txt"), "plain.txt");
        assert_eq!(decode(&[0x80, 0x82, 0xA0, 0xE1]), "Çéáß");
    }
}
