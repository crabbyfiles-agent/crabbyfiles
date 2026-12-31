//! Bounded echo for hostile-input strings.
//!
//! Titles, tags, notebook names, agent inputs, and fields
//! parsed from store/prefs/sync/ledger files are untrusted:
//! a planted or corrupted file (or an agent caller) can make
//! them arbitrarily large, and interpolating one verbatim
//! into an error, audit detail, warning, or status line
//! copies that size into every surface that shows the
//! message. [`bounded_echo`] is the funnel for echoes that
//! keep their `{:?}` formatting (so control characters stay
//! escaped and short values stand verbatim inside the Debug
//! quotes). Plain-surface status lines that interpolate the
//! value raw use [`bounded_echo_plain`] instead, which
//! bounds the length and escapes control characters while
//! leaving short benign values verbatim.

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

/// Bound `s` like [`bounded_echo`] for a plain-surface
/// status line that interpolates the value raw: control
/// characters (newline, ESC, other Cc/C1, and bidi/format
/// overrides) are escaped visibly so a hostile notebook
/// name or tag cannot forge status lines or terminal
/// sequences, while short benign values stand verbatim
/// (e.g. `Work notebook`, `Tag #fresh added.`).
pub fn bounded_echo_plain(s: impl AsRef<str>) -> String {
    let bounded = bounded_echo(s);
    let mut out = String::with_capacity(bounded.len());
    for c in bounded.chars() {
        if c.is_control()
            || matches!(
                c,
                '\u{200e}'
                    | '\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{feff}'
            )
        {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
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
        // Plain-surface variant escapes controls, keeps
        // benign values verbatim, and still bounds length.
        assert_eq!(bounded_echo_plain("Work notebook"), "Work notebook");
        assert_eq!(bounded_echo_plain("Tag #fresh"), "Tag #fresh");
        let hostile = bounded_echo_plain("a\nb\u{1b}[31m\u{202e}c");
        assert!(!hostile.contains('\n'), "{hostile:?}");
        assert!(!hostile.contains('\u{1b}'), "{hostile:?}");
        assert!(!hostile.contains('\u{202e}'), "{hostile:?}");
        assert!(hostile.contains("\\n"), "{hostile:?}");
        let flood = bounded_echo_plain(&"x".repeat(100_000));
        assert_eq!(flood.chars().count(), 129);
        assert!(flood.ends_with('…'));
        // Debug formatting at call sites still escapes controls.
        let ctrl = format!("{:?}", bounded_echo("a\nb\u{1b}[31m"));
        assert!(!ctrl.contains('\u{1b}'));
        assert!(ctrl.contains("\\n"));
    }
}
