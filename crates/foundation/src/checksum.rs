//! Shared checksums: one owner for the CRC-32 posture
//! per-crate copies shared, so the polynomial/init/xorout
//! cannot drift between them.

/// CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320,
/// init/xorout 0xFFFF_FFFF) as used by ZIP/PNG/gzip.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::crc32;

    #[test]
    fn known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b"The quick brown fox jumps over the lazy dog"), 0x414f_a339);
    }
}
