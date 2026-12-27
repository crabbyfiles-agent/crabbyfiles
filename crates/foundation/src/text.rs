//! Shared line-field escaping for own-format stores.
//!
//! One owner for the tab-separated field escape pair the
//! Calendar and Notes persist stores share byte-for-byte, so
//! the on-disk vocabulary cannot drift between copies.

/// Escape a field for a tab-separated line format: backslash,
/// tab, newline, and carriage return become `\\`, `\t`,
/// `\n`, and `\r`; every other character passes through.
pub fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Inverse of [`escape_field`]. Unknown escapes are refused
/// with a `bad escape` error rather than silently kept, so a
/// corrupted or hand-edited store fails closed.
pub fn unescape_field(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                other => return Err(format!("bad escape \\{:?}", other)),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Escape a field for a pipe-separated line format: `%`,
/// `|`, newline, and carriage return become `%25`, `%7C`,
/// `%0A`, and `%0D`; every other character passes through.
/// Percent is escaped first so an existing `%7C` in the raw
/// field cannot be mistaken for an escaped pipe.
pub fn escape_pipe_field(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Escape a field for a pipe-and-comma-separated line format:
/// `%`, `|`, `,`, newline, and carriage return become `%25`,
/// `%7C`, `%2C`, `%0A`, and `%0D`; every other character
/// passes through. Percent is escaped first so an existing
/// `%7C` in the raw field cannot be mistaken for an escaped
/// pipe.
pub fn escape_pipe_comma_field(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Lowercase hex encoding, two digits per byte.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Strict boolean spelling: only `true` / `false`.
pub fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        escape_field, escape_pipe_comma_field, escape_pipe_field, hex_encode, parse_bool,
        unescape_field,
    };

    #[test]
    fn round_trips_structural_characters() {
        for raw in ["plain", "a\tb", "a\nb", "a\rb", "a\\b", "\\t\\n", ""] {
            assert_eq!(unescape_field(&escape_field(raw)).unwrap(), raw);
        }
        assert_eq!(escape_field("a\tb\nc"), "a\\tb\\nc");
    }

    #[test]
    fn escape_pipe_field_structural_characters() {
        assert_eq!(escape_pipe_field("plain"), "plain");
        assert_eq!(escape_pipe_field("a|b"), "a%7Cb");
        assert_eq!(escape_pipe_field("100%"), "100%25");
        assert_eq!(escape_pipe_field("a\nb\rc"), "a%0Ab%0Dc");
        // Percent first: a literal escape spelling stays literal.
        assert_eq!(escape_pipe_field("%7C"), "%257C");
        // Comma and tab are not structural in this format.
        assert_eq!(escape_pipe_field("a,b\tc"), "a,b\tc");
        assert_eq!(escape_pipe_field(""), "");
    }

    #[test]
    fn escape_pipe_comma_field_structural_characters() {
        assert_eq!(escape_pipe_comma_field("plain"), "plain");
        assert_eq!(escape_pipe_comma_field("a|b,c"), "a%7Cb%2Cc");
        assert_eq!(escape_pipe_comma_field("100%"), "100%25");
        assert_eq!(escape_pipe_comma_field("a\nb\rc"), "a%0Ab%0Dc");
        // Percent first: a literal escape spelling stays literal.
        assert_eq!(escape_pipe_comma_field("%2C"), "%252C");
        // Tab is not structural in this format.
        assert_eq!(escape_pipe_comma_field("a\tb"), "a\tb");
        assert_eq!(escape_pipe_comma_field(""), "");
    }

    #[test]
    fn hex_encode_lowercase() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn parse_bool_strict() {
        assert_eq!(parse_bool("true"), Some(true));
        assert_eq!(parse_bool("false"), Some(false));
        assert_eq!(parse_bool("True"), None);
        assert_eq!(parse_bool("1"), None);
        assert_eq!(parse_bool(""), None);
    }

    #[test]
    fn unknown_escape_is_refused() {
        assert!(unescape_field("bad \\q").is_err());
        assert!(unescape_field("trailing \\").is_err());
    }
}
