//! Lossy UTF-8 decoding helpers.

/// Decode `bytes` as UTF-8, replacing invalid sequences.
pub fn lossy_string(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::lossy_string;

    #[test]
    fn lossy_string_replaces_invalid_utf8() {
        assert_eq!(lossy_string(b"plain"), "plain");
        assert_eq!(lossy_string("é".as_bytes()), "é");
        assert_eq!(lossy_string(b"a\xffb"), "a\u{fffd}b");
        assert_eq!(lossy_string(b""), "");
    }
}
