//! Length-prefixed field writers.

/// Append `value` to `out` as a length-prefixed field.
pub fn write_len_field(out: &mut String, value: &str) {
    out.push_str(&value.len().to_string());
    out.push('\n');
    out.push_str(value);
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::write_len_field;

    #[test]
    fn write_len_field_writes_length_prefixed_field() {
        let mut out = String::new();
        write_len_field(&mut out, "abc");
        assert_eq!(out, "3\nabc\n");
        write_len_field(&mut out, "");
        assert_eq!(out, "3\nabc\n0\n\n");
        let mut out = String::new();
        write_len_field(&mut out, "é");
        assert_eq!(out, "2\né\n");
    }
}
