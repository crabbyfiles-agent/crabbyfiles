//! Hex fixture decoders for tests.
//!
//! The two variants preserve the distinct whitespace semantics of
//! their original copies: ASCII whitespace versus Unicode
//! `char::is_whitespace`.

/// Decode a hex fixture, ignoring ASCII whitespace.
pub fn fixture_hex_ascii(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

/// Decode a hex fixture, ignoring Unicode whitespace.
pub fn fixture_hex_char(hex: &str) -> Vec<u8> {
    let hex: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{fixture_hex_ascii, fixture_hex_char};

    #[test]
    fn fixture_hex_variants_decode() {
        assert_eq!(fixture_hex_ascii("00 ff\n10\t"), vec![0x00, 0xff, 0x10]);
        assert_eq!(fixture_hex_char("00 ff\n10\t"), vec![0x00, 0xff, 0x10]);
        assert_eq!(fixture_hex_char("00\u{00a0}ff"), vec![0x00, 0xff]);
    }
}
