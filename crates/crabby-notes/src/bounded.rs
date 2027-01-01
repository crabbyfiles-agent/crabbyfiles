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
/// status line that interpolates the value raw: every
/// character the Debug twin at the audit/error sinks would
/// escape (controls, line/paragraph separators, bidi marks,
/// and the rest of the format/invisible class) is escaped
/// visibly here too, so a hostile notebook name or tag
/// cannot forge status lines or terminal sequences and the
/// two sinks cannot diverge. The judgement is generative —
/// a character is escaped exactly when its `escape_debug`
/// form differs from the character itself — never a finite
/// list a same-class neighbour can slip past. The only
/// exemptions are the plain-surface punctuation Debug
/// escapes for quoting (apostrophe, double quote,
/// backslash), so short benign values stand verbatim
/// (e.g. `Work notebook`, `Tag #fresh added.`,
/// `Ada's notebook`). The 128-char cap applies to the
/// input; escaping can expand the output past it by a
/// bounded constant (at most one escape per capped char),
/// matching the Debug twins' expansion.
pub fn bounded_echo_plain(s: impl AsRef<str>) -> String {
    let bounded = bounded_echo(s);
    let mut out = String::with_capacity(bounded.len());
    for c in bounded.chars() {
        let mut escaped = c.escape_debug();
        let plain_punctuation = matches!(c, '\'' | '"' | '\\');
        if !plain_punctuation && escaped.next() != Some(c) {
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
        // Generative judgement: separator, bidi-mark and
        // invisible-format neighbours of the formerly listed
        // set escape too, agreeing with the Debug twin.
        for hostile_char in [
            '\u{2028}',
            '\u{2029}',
            '\u{61c}',
            '\u{200b}',
            '\u{2060}',
            '\u{206a}',
            '\u{ad}',
            '\u{180e}',
            '\u{34f}',
            '\u{17b4}',
            '\u{fe0f}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{fff9}',
            '\u{115f}',
            '\u{3164}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{85}',
            '\u{9b}',
            '\u{200e}',
            '\u{feff}',
        ] {
            let input = format!("Work{hostile_char}Forged");
            let plain = bounded_echo_plain(&input);
            assert!(
                !plain.contains(hostile_char),
                "U+{:04X} raw in {plain:?}",
                hostile_char as u32
            );
            assert!(plain.starts_with("Work"), "{plain:?}");
            assert!(plain.ends_with("Forged"), "{plain:?}");
        }
        // Benign values stand verbatim, including the
        // plain-surface punctuation Debug escapes for quoting
        // and ordinary non-ASCII text.
        assert_eq!(bounded_echo_plain("Ada's notebook"), "Ada's notebook");
        assert_eq!(bounded_echo_plain("say \"hi\" \\o/"), "say \"hi\" \\o/");
        assert_eq!(bounded_echo_plain("café — naïve"), "café — naïve");
        assert_eq!(bounded_echo_plain("שלום"), "שלום");
        assert_eq!(bounded_echo_plain("سلام"), "سلام");
    }
}
