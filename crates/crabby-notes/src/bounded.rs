//! Bounded echo for hostile-input strings.
//!
//! Titles, tags, notebook names, agent inputs, and fields
//! parsed from store/prefs/sync/ledger files are untrusted:
//! a planted or corrupted file (or an agent caller) can make
//! them arbitrarily large, and interpolating one verbatim
//! into an error, audit detail, warning, or status line
//! copies that size into every surface that shows the
//! message. [`bounded_echo`] is the single funnel for those
//! echoes: call sites keep their `{:?}` formatting (so
//! control characters stay escaped and short values stand
//! verbatim inside the Debug quotes) and pass the value
//! through here first.

/// Bound `s` to 128 characters for echoing in an error,
/// audit detail, warning, or status line, appending `…`
/// when anything was cut so truncation is visible, never
/// silent. Values at or under the cap stand verbatim.
pub fn bounded_echo(s: impl AsRef<str>) -> String {
    let s = s.as_ref();
    const MAX_ECHO_CHARS: usize = 128;
    // Decide from a bounded prefix only: examine at most
    // MAX_ECHO_CHARS + 1 chars, so the work is constant no
    // matter how large the hostile input is. A 129th char
    // means truncation; without one the input stands verbatim.
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i == MAX_ECHO_CHARS {
            out.push('…');
            return out;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_echo_caps_hostile_strings_with_marker() {
        assert_eq!(bounded_echo("short"), "short");
        assert_eq!(bounded_echo(""), "");
        let exact = "a".repeat(128);
        assert_eq!(bounded_echo(&exact), exact);
        let long = "b".repeat(100_000);
        let out = bounded_echo(&long);
        assert_eq!(out.chars().count(), 129);
        assert!(out.ends_with('…'));
        // Multibyte input truncates on a char boundary.
        let wide = "é".repeat(500);
        assert_eq!(bounded_echo(&wide).chars().count(), 129);
        // Debug formatting at call sites still escapes controls.
        let ctrl = format!("{:?}", bounded_echo("a\nb\u{1b}[31m"));
        assert!(!ctrl.contains('\u{1b}'));
        assert!(ctrl.contains("\\n"));
    }
}
