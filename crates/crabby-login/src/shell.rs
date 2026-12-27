//! Shell-depth model for the greeter: an accessibility /
//! focus-order tree, display-text sanitisation for hostile
//! readout data, and validation diagnostics.
//!
//! The greeter renders names that come from files other people
//! can influence (`/etc/passwd` GECOS fields, session
//! `.desktop` `Name=` lines). Those strings must never carry
//! terminal escapes, bidi overrides or unbounded length into
//! the window, a screen reader, or the agent snapshot, so every
//! externally-sourced label passes through
//! [`sanitize_redacted`] (sanitise wide, redact secrets,
//! then cap) before it is announced.
//!
//! SECURITY: the tree is a read-only description only. The
//! credential node reports "empty" / "entered", never the exact
//! entry length, and no node offers a login, credential, user
//! switch or power action to an agent — the tree is a read-only
//! description of what the person at the keyboard sees.

use crate::model::{
    valid_identity, AccessibilitySettings, EntryFeedback, GreeterController, GreeterPhase,
    LocalePicker, PowerMenu, PowerPhase,
};

/// Longest label announced for any single greeter element.
pub const MAX_LABEL_CHARS: usize = 80;

/// Readout-size bounds matching discovery's caps
/// (`MAX_PASSWD_USERS` / `MAX_SESSIONS`): the tree and
/// diagnostics refuse to build unbounded node lists or run
/// quadratic duplicate scans over a hostile readout that
/// bypassed discovery.
const MAX_TREE_USERS: usize = 512;
const MAX_TREE_SESSIONS: usize = 128;

/// Hard caps for diagnostics scans: duplicate/label checks
/// cover the whole plausible readout (well past the tree
/// caps) but short-circuit beyond this, reporting
/// `diagnostics-truncated` instead of walking a hostile
/// unbounded readout.
const MAX_DIAGNOSE_USERS: usize = 8192;
const MAX_DIAGNOSE_SESSIONS: usize = 2048;

/// Hard cap on nodes `next_focus`/`initial_focus` scan.
const MAX_FOCUS_NODES: usize = 8192;

/// Hard bound on how much input the sanitiser will scan.
/// Labels are capped at `max_chars`, but without a scan bound
/// a hostile string of stripped/whitespace characters would
/// be walked in full looking for real text.
const MAX_SANITIZE_SCAN_CHARS: usize = 8192;

/// Strip control characters, bidi overrides/isolates and
/// zero-width characters, collapse whitespace runs to one
/// space, and cap the result at `max_chars` characters
/// (with an ellipsis when truncated). Pure and total: any
/// input, however hostile, yields a safe single-line label.
pub fn sanitize_display_text(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut chars = 0usize;
    let mut pending_space = false;
    let mut combining_run = 0usize;
    let mut iter = text.chars();
    for _ in 0..MAX_SANITIZE_SCAN_CHARS {
        let Some(c) = iter.next() else { break };
        let hostile = c.is_control()
            || crabby_auth::is_format_spoof(c)
            || matches!(
                c,
                // Bidi embedding/override/isolate controls and
                // directional marks: classic name-spoofing kit.
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}' | '\u{200F}' | '\u{061C}'
                    // Zero-width space/joiners and BOM.
                    | '\u{200B}'..='\u{200D}'
                    | '\u{FEFF}'
                    // Word joiner, soft hyphen, combining grapheme
                    // joiner, Mongolian vowel separator, variation
                    // selectors, tag characters, object replacement
                    // and Hangul fillers: all invisible spoofing kit.
                    | '\u{2060}' | '\u{00AD}' | '\u{034F}' | '\u{180B}'..='\u{180F}'
                    | '\u{1D17B}'..='\u{1D182}' | '\u{13430}'..='\u{1343F}'
                    | '\u{17B4}' | '\u{17B5}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{E0100}'..='\u{E01EF}'
                    | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}'
                    | '\u{FFF0}'..='\u{FFF8}'
                    | '\u{E0000}'..='\u{E0FFF}'
                    | '\u{FFFC}' | '\u{115F}' | '\u{1160}'
                    | '\u{3164}' | '\u{FFA0}'
                    // Invisible operators, deprecated format
                    // controls, braille blank, interlinear
                    // annotation anchors.
                    | '\u{2061}'..='\u{2065}' | '\u{206A}'..='\u{206F}'
                    | '\u{2800}' | '\u{FFF9}'..='\u{FFFB}'
                    // Remaining Unicode Cf format characters:
                    // Arabic number signs / end-of-ayah, Syriac
                    // abbreviation mark, Arabic pound/piastre
                    // marks, prepending format controls.
                    | '\u{0600}'..='\u{0605}' | '\u{06DD}' | '\u{070F}'
                    | '\u{0890}' | '\u{0891}' | '\u{08E2}'
                    | '\u{110BD}' | '\u{110CD}'
            );
        if c.is_whitespace() || matches!(c, '\u{2028}' | '\u{2029}') {
            // Line/paragraph separators separate words; they
            // must not glue two words into a different label.
            pending_space = !out.is_empty();
            combining_run = 0;
            continue;
        }
        if hostile {
            continue;
        }
        // Private-use codepoints render as missing/invisible
        // glyphs here: a label made of them is a spoof, not
        // a name.
        if matches!(
            c,
            '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}'
        ) {
            continue;
        }
        // Combining marks need a base and a sane stack: a
        // leading mark attaches to whatever precedes the
        // label in the UI, and a long stack (zalgo) paints
        // outside its row. Two stacked marks (e.g. Vietnamese
        // tone + vowel) stay.
        if matches!(
            c,
            '\u{0300}'..='\u{036F}'
                | '\u{1AB0}'..='\u{1AFF}'
                | '\u{1DC0}'..='\u{1DFF}'
                | '\u{20D0}'..='\u{20FF}'
                | '\u{FE20}'..='\u{FE2F}'
        ) {
            combining_run += 1;
            if out.is_empty() || pending_space || combining_run > 2 {
                continue;
            }
        } else {
            combining_run = 0;
        }
        if pending_space {
            if chars >= max_chars {
                // Truncation through a space is still
                // truncation (proof23): mark it.
                if max_chars > 0 {
                    out.pop();
                    out.push('\u{2026}');
                }
                return out;
            }
            out.push(' ');
            chars += 1;
            pending_space = false;
        }
        if chars >= max_chars {
            // Truncated: mark it, but stay within the cap.
            if max_chars > 0 {
                out.pop();
                out.push('…');
            }
            return out;
        }
        out.push(c);
        chars += 1;
    }
    // Scan-cap truncation: input remained unscanned, so the
    // label may be incomplete — mark it with an ellipsis
    // rather than presenting a prefix as the whole label.
    // An empty result stays empty (nothing was recovered).
    if iter.next().is_some() && !out.is_empty() && max_chars > 0 {
        if chars >= max_chars {
            out.pop();
        }
        out.push('…');
    }
    out
}

// ---------- secret redaction before cap ----------

/// Placeholder for a redacted secret/identity fragment.
/// Recognised by the redactor itself, so re-cleaning an
/// already-redacted string (tree -> agent facade, status ->
/// render) is idempotent and cannot grow `]]` tails.
const REDACTED: &str = "[redacted]";

fn fold_char(c: char) -> char {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{3000}' => ' ',
        '\u{201c}' | '\u{201d}' => '"',
        '\u{2018}' | '\u{2019}' => '\'',
        // Homoglyphs that spell ASCII key letters in a
        // hostile label: folded for matching only.
        '\u{430}'
        | '\u{410}'
        | '\u{3b1}'
        | '\u{391}'
        | '\u{e0}'..='\u{e5}'
        | '\u{c0}'..='\u{c5}' => 'a',
        '\u{435}'
        | '\u{415}'
        | '\u{3b5}'
        | '\u{395}'
        | '\u{e8}'..='\u{eb}'
        | '\u{c8}'..='\u{cb}' => 'e',
        '\u{456}'
        | '\u{406}'
        | '\u{3b9}'
        | '\u{399}'
        | '\u{ec}'..='\u{ef}'
        | '\u{cc}'..='\u{cf}' => 'i',
        '\u{43e}'
        | '\u{41e}'
        | '\u{3bf}'
        | '\u{39f}'
        | '\u{f2}'..='\u{f6}'
        | '\u{d2}'..='\u{d6}' => 'o',
        '\u{440}' | '\u{420}' | '\u{3c1}' | '\u{3a1}' => 'p',
        '\u{441}' | '\u{421}' | '\u{e7}' | '\u{c7}' => 'c',
        '\u{445}' | '\u{425}' | '\u{3c7}' | '\u{3a7}' => 'x',
        '\u{443}' | '\u{423}' | '\u{3c5}' | '\u{3a5}' | '\u{fd}' | '\u{ff}' | '\u{dd}' => 'y',
        '\u{455}' | '\u{405}' => 's',
        '\u{4bb}' | '\u{4ba}' => 'h',
        '\u{458}' | '\u{408}' => 'j',
        '\u{f9}'..='\u{fc}' | '\u{d9}'..='\u{dc}' => 'u',
        '\u{f1}' | '\u{d1}' => 'n',
        _ => c,
    }
}

/// Decode one escape spelling at `i`: percent (`%3D`,
/// double-encoded `%253D`), HTML entity (`&#61;`,
/// `&#x3d;`, `&equals;`, `&colon;`) or literal unicode
/// escape. Returns the decoded char and raw length.
fn decode_escape(chars: &[char], i: usize) -> Option<(char, usize)> {
    match chars.get(i).copied()? {
        '%' => {
            let d = decode_pct(chars, i)?;
            if d == '%' {
                if let Some(inner) = decode_pct(&['%', *chars.get(i + 3)?, *chars.get(i + 4)?], 0) {
                    return Some((inner, 5));
                }
            }
            Some((d, 3))
        }
        '&' => {
            let rest: String = chars[i..].iter().take(12).collect();
            for (name, d) in [
                ("&equals;", '='),
                ("&colon;", ':'),
                ("&commat;", '@'),
                ("&quot;", '"'),
                ("&apos;", '\''),
                ("&amp;", '&'),
            ] {
                if rest.starts_with(name) {
                    return Some((d, name.len()));
                }
            }
            if rest.starts_with("&#") {
                let end = rest.find(';')?;
                let body = &rest[2..end];
                let n = if let Some(hex) = body.strip_prefix('x').or_else(|| body.strip_prefix('X'))
                {
                    u32::from_str_radix(hex, 16).ok()?
                } else {
                    body.parse::<u32>().ok()?
                };
                return char::from_u32(n).map(|d| (d, end + 1));
            }
            None
        }
        '\\' => {
            if chars.get(i + 1) == Some(&'u') {
                let hex: String = chars.get(i + 2..i + 6)?.iter().collect();
                let n = u32::from_str_radix(&hex, 16).ok()?;
                return char::from_u32(n).map(|d| (d, 6));
            }
            None
        }
        _ => None,
    }
}

fn decode_pct(chars: &[char], i: usize) -> Option<char> {
    if chars.get(i) != Some(&'%') {
        return None;
    }
    let hi = chars.get(i + 1)?.to_digit(16)?;
    let lo = chars.get(i + 2)?.to_digit(16)?;
    char::from_u32(hi * 16 + lo)
}

fn quote_at(chars: &[char], i: usize) -> Option<(char, usize)> {
    match chars.get(i).copied() {
        Some('"') | Some('\u{201c}') => Some(('"', 1)),
        Some('\'') | Some('\u{2018}') => Some(('\'', 1)),
        _ => match decode_escape(chars, i) {
            Some(('"', len)) => Some(('"', len)),
            Some(('\'', len)) => Some(('\'', len)),
            _ => None,
        },
    }
}

fn quote_close_len(chars: &[char], i: usize, close: char) -> Option<usize> {
    match chars.get(i).copied() {
        Some(c) if fold_char(c) == close => Some(1),
        _ => match decode_escape(chars, i) {
            Some((d, len)) if d == close => Some(len),
            _ => None,
        },
    }
}

fn skip_sep_spaces(chars: &[char], mut i: usize) -> usize {
    while i < chars.len() {
        let c = chars[i];
        if matches!(fold_char(c), ' ' | '\t') {
            i += 1;
        } else if let Some((d, len)) = decode_escape(chars, i) {
            if !matches!(d, ' ' | '\t') {
                break;
            }
            i += len;
        } else {
            break;
        }
    }
    i
}

fn is_token_start(chars: &[char], i: usize) -> bool {
    match chars.get(i) {
        Some(&c) => {
            let f = fold_char(c);
            f.is_ascii_alphanumeric()
                || f == '_'
                || matches!(decode_escape(chars, i), Some((d, _)) if fold_char(d).is_ascii_alphanumeric() || fold_char(d) == '_')
        }
        None => false,
    }
}

/// Read a word-ish token, returning its end and a normalised
/// spelling for matching: fullwidth/homoglyph-folded,
/// escape-decoded (`pass%77ord`, `pass&#119;ord` are
/// `password`), combining marks dropped, case preserved
/// so camelCase keys (`myPassword`) can be segmented.
/// Sanitising already stripped zero-width spoof
/// characters before this runs.
fn read_token(chars: &[char], start: usize) -> (usize, String) {
    let mut i = start;
    let mut normalized = String::new();
    while i < chars.len() {
        let c = chars[i];
        let f = fold_char(c);
        if f.is_ascii_alphanumeric() || matches!(f, '_' | '-' | '.') {
            normalized.push(if c.is_uppercase() {
                f.to_ascii_uppercase()
            } else {
                f
            });
            i += 1;
        } else if matches!(
            c,
            '\u{300}'..='\u{36f}'
                | '\u{1ab0}'..='\u{1aff}'
                | '\u{1dc0}'..='\u{1dff}'
                | '\u{20d0}'..='\u{20ff}'
                | '\u{fe20}'..='\u{fe2f}'
        ) {
            i += 1;
        } else if let Some((d, len)) = decode_escape(chars, i) {
            let fd = fold_char(d);
            if fd.is_ascii_alphanumeric() || matches!(fd, '_' | '-' | '.') {
                normalized.push(fd);
                i += len;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    (i, normalized)
}

/// Secret-bearing key, including compound spellings
/// (`my_password`, `myPassword`, `x-api-key`,
/// `proxy-authorization`, `auth.token`, `session_id`,
/// `connect.sid`, `PHPSESSID`).
fn is_secret_key(normalized: &str) -> bool {
    // Segment on separators and camelCase humps.
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in normalized.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !cur.is_empty() {
                segments.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
        } else {
            if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                segments.push(std::mem::take(&mut cur));
            }
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
            cur.push(c.to_ascii_lowercase());
        }
    }
    if !cur.is_empty() {
        segments.push(cur);
    }
    let stripped: String = segments.concat();
    if matches!(
        stripped.as_str(),
        "password"
            | "passwd"
            | "passphrase"
            | "passcode"
            | "pwd"
            | "pin"
            | "otp"
            | "totp"
            | "secret"
            | "token"
            | "apikey"
            | "privatekey"
            | "credential"
            | "credentials"
            | "authorization"
            | "authenticate"
            | "auth"
            | "cookie"
            | "cookie2"
            | "sessionid"
            | "sessid"
            | "phpsessid"
            | "csrf"
            | "signature"
            | "username"
            | "nonce"
            | "cnonce"
            | "response"
    ) {
        return true;
    }
    segments.iter().any(|s| {
        matches!(
            s.as_str(),
            "password"
                | "passwd"
                | "passphrase"
                | "passcode"
                | "secret"
                | "token"
                | "credential"
                | "credentials"
                | "authorization"
                | "authenticate"
                | "cookie"
                | "username"
                | "nonce"
                | "cnonce"
                | "response"
                | "csrf"
                | "signature"
                | "sid"
                | "sessid"
        )
    }) || segments.windows(2).any(|w| {
        matches!(
            (w[0].as_str(), w[1].as_str()),
            ("api", "key")
                | ("private", "key")
                | ("session", "id")
                | ("session", "key")
                | ("access", "key")
                | ("access", "token")
                | ("refresh", "token")
                | ("client", "secret")
                | ("auth", "token")
        )
    })
}

fn is_secret_value_char(c: char) -> bool {
    !c.is_whitespace()
        && !c.is_control()
        && !matches!(
            fold_char(c),
            '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '<' | '>'
        )
}

/// Consume one secret value at `*i`, appending `[redacted]`
/// (preserving surrounding quotes). Quoted values may
/// contain spaces; an unterminated quote consumes to the
/// end rather than leaking its tail. An empty value
/// redacts nothing; an already-redacted value is kept
/// verbatim so re-cleaning is idempotent.
fn redact_value(chars: &[char], i: &mut usize, out: &mut String) -> bool {
    let value_at = skip_sep_spaces(chars, *i);
    out.extend(&chars[*i..value_at]);
    *i = value_at;
    if chars[*i..].starts_with(&['[', 'r', 'e', 'd', 'a', 'c', 't', 'e', 'd', ']']) {
        out.push_str(REDACTED);
        *i += REDACTED.len();
        return true;
    }
    if let Some((close, qlen)) = quote_at(chars, *i) {
        out.extend(&chars[*i..*i + qlen]);
        *i += qlen;
        let content_at = *i;
        while *i < chars.len() {
            if chars[*i] == '\\' && close == '"' && *i + 1 < chars.len() {
                *i += 2;
                continue;
            }
            if quote_close_len(chars, *i, close).is_some() {
                break;
            }
            *i += 1;
        }
        if *i > content_at {
            out.push_str(REDACTED);
        }
        if let Some(clen) = quote_close_len(chars, *i, close) {
            out.extend(&chars[*i..*i + clen]);
            *i += clen;
        }
    } else {
        let value_at = *i;
        while *i < chars.len() && is_secret_value_char(chars[*i]) {
            *i += 1;
        }
        // A trailing sentence period is not part of the
        // value: leave it in the stream so composites
        // (`password=hunter2. Enter...`) keep their
        // punctuation and re-clean idempotently.
        while *i > value_at && chars[*i - 1] == '.' {
            *i -= 1;
        }
        if *i > value_at {
            out.push_str(REDACTED);
        }
    }
    false
}

/// Redact a secret value and any bare-word continuation:
/// a passphrase value is multiword (`passphrase: correct
/// horse battery`), and after a re-clean an
/// already-redacted first word can have its continuation
/// pulled in behind it (`Bearer [redacted] hunter2`).
/// Continuation stops at punctuation-led text, so
/// re-cleaning a composite (`password=[redacted] (2)`,
/// `password=[redacted]. Enter your password.`) keeps
/// its suffix/instructions and stays idempotent.
fn redact_value_rest(chars: &[char], i: &mut usize, out: &mut String) {
    let _ = redact_value(chars, i, out);
    // A sentence period attached to the value ends it:
    // `password=hunter2. Enter your password.` keeps its
    // instructions on re-clean.
    let mut back = *i;
    while back > 0 && matches!(fold_char(chars[back - 1]), '"' | '\'') {
        back -= 1;
    }
    if back > 0 && chars[back - 1] == '.' {
        return;
    }
    loop {
        let word_at = skip_sep_spaces(chars, *i);
        if word_at == *i || word_at >= chars.len() || !is_token_start(chars, word_at) {
            break;
        }
        // Consume the bare word (value characters) without
        // emitting it or its leading space: word count of
        // the secret does not leak either.
        let mut end = word_at;
        while end < chars.len() && is_secret_value_char(chars[end]) {
            end += 1;
        }
        *i = end;
    }
}

/// Whether the token at `at` looks credential-shaped
/// (digit/symbol-bearing or long), for bare-key and
/// scheme shapes where ordinary prose must survive
/// (`Password entry`, `Token Ring`).
fn credential_shaped(chars: &[char], at: usize) -> bool {
    let at = skip_sep_spaces(chars, at);
    if at >= chars.len() {
        return false;
    }
    if quote_at(chars, at).is_some() {
        return true;
    }
    let mut end = at;
    while end < chars.len() && is_secret_value_char(chars[end]) {
        end += 1;
    }
    let token = &chars[at..end];
    token.len() >= 12
        || token.iter().any(|c| {
            c.is_ascii_digit()
                || matches!(c, '+' | '/' | '=' | '_' | '-' | '.' | '@' | '#' | '$' | '%')
        })
}

/// Parse an assignment separator after a key at `p`: `=`,
/// `:`, `:=`, `=>`, percent-encoded `%3D`/`%3A`, fullwidth
/// spellings, with spacing and a JSON closing quote allowed
/// before it (`"password" : "value"`, `password = value`).
/// Returns the index past the separator and whether it was
/// a colon.
fn parse_separator(chars: &[char], mut p: usize) -> Option<(usize, bool)> {
    loop {
        p = skip_sep_spaces(chars, p);
        if let Some((_, qlen)) = quote_at(chars, p) {
            p += qlen;
        } else {
            break;
        }
    }
    let f = fold_char(*chars.get(p)?);
    if f == '=' || f == ':' {
        let two = chars
            .get(p + 1)
            .map(|&c| fold_char(c))
            .is_some_and(|next| (f == ':' && next == '=') || (f == '=' && next == '>'));
        Some((p + if two { 2 } else { 1 }, f == ':'))
    } else {
        match decode_escape(chars, p) {
            Some((d @ ('=' | ':'), len)) => Some((p + len, d == ':')),
            _ => None,
        }
    }
}

/// Redact a Digest parameter list: every parameter value
/// goes, whatever the parameter name.
fn redact_digest_params(chars: &[char], i: &mut usize, out: &mut String) -> bool {
    let mut any = false;
    loop {
        let key_at = skip_sep_spaces(chars, *i);
        if !is_token_start(chars, key_at) {
            break;
        }
        let (key_end, _) = read_token(chars, key_at);
        let Some((sep_end, _)) = parse_separator(chars, key_end) else {
            break;
        };
        out.extend(&chars[*i..sep_end]);
        *i = sep_end;
        redact_value(chars, i, out);
        any = true;
        let comma_at = skip_sep_spaces(chars, *i);
        if chars.get(comma_at) == Some(&',') {
            out.extend(&chars[*i..=comma_at]);
            *i = comma_at + 1;
        } else {
            break;
        }
    }
    any
}

/// Bare opaque credential shapes with no key prefix: long
/// hex, JWT shape, known provider prefixes.
fn token_is_opaque_secret(normalized: &str) -> bool {
    let normalized = &normalized.to_ascii_lowercase();
    (normalized.len() >= 40 && normalized.bytes().all(|b| b.is_ascii_hexdigit()))
        || (normalized.starts_with("eyj")
            && normalized.matches('.').count() == 2
            && normalized.len() >= 30)
        || (normalized.len() > 12
            && [
                "sk-",
                "ghp_",
                "gho_",
                "ghu_",
                "ghs_",
                "ghr_",
                "github_pat_",
                "xoxb-",
                "xoxp-",
                "akia",
            ]
            .iter()
            .any(|p| normalized.starts_with(p)))
}

fn starts_with_at(chars: &[char], at: usize, pat: &str) -> bool {
    let mut rest = chars.get(at..).unwrap_or(&[]).iter();
    pat.chars().all(|p| rest.next() == Some(&p))
}

/// Like `starts_with_at`, but fullwidth/homoglyph-folded
/// and case-insensitive, so a fullwidth URL
/// (`https\u{ff1a}\u{ff0f}\u{ff0f}alice\u{ff1a}pass\u{ff20}host`)
/// is judged as the URL it spells.
fn starts_with_folded(chars: &[char], at: usize, pat: &str) -> bool {
    let mut rest = chars.get(at..).unwrap_or(&[]).iter();
    pat.chars().all(|p| {
        rest.next()
            .is_some_and(|c| fold_char(*c).eq_ignore_ascii_case(&p))
    })
}

/// Redact secret-shaped substrings from already-sanitised
/// single-line text. Conservative: it would rather
/// over-redact a label than leak a credential or account
/// identifier. Covers key=value / key: value (spaced,
/// quoted, percent-encoded, fullwidth, two-word and
/// `--flag` spellings), Bearer/Basic/Digest schemes
/// (standalone and after `Authorization:`), whole
/// Authorization/Cookie header values, URL userinfo
/// (`scheme://user:pass@host`, `//user:pass@host`, bare
/// `user:pass@host`, percent-encoded separators), XML
/// secret elements, PEM blocks and bare opaque tokens.
/// With `identity_shapes`, email addresses and
/// home-directory paths go too (tree/agent-facing text);
/// without it, a `user@domain` identity the greeter
/// deliberately shows the person at the keyboard stays.
/// Ordinary prose (`Password entry`, `Token Ring`) is
/// untouched: a separator or scheme shape is required.
fn redact_display_secrets(text: &str, identity_shapes: bool) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if starts_with_at(&chars, i, "-----BEGIN") {
            out.push_str(REDACTED);
            break;
        }
        // URL userinfo: scheme://user:pass@host (also the
        // scheme-less //user:pass@host). The authority ends
        // at the first /, ? or #; the LAST @ inside it is
        // the userinfo boundary, so a password containing
        // @ cannot leave its tail standing.
        let authority_at = if starts_with_folded(&chars, i, "://") {
            Some(i + 3)
        } else if starts_with_folded(&chars, i, "//") && (i == 0 || chars[i - 1].is_whitespace()) {
            Some(i + 2)
        } else {
            None
        };
        if let Some(seg_at) = authority_at {
            out.extend(&chars[i..seg_at]);
            let mut seg_end = seg_at;
            while seg_end < chars.len()
                && !chars[seg_end].is_whitespace()
                && quote_at(&chars, seg_end).is_none()
            {
                seg_end += 1;
            }
            let authority_end = (seg_at..seg_end)
                .find(|&j| matches!(fold_char(chars[j]), '/' | '?' | '#'))
                .unwrap_or(seg_end);
            let at = (seg_at..authority_end).rev().find(|&j| {
                fold_char(chars[j]) == '@' || matches!(decode_escape(&chars, j), Some(('@', _)))
            });
            if let Some(at) = at.filter(|&at| at > seg_at) {
                out.push_str(REDACTED);
                out.push('@');
                i = at
                    + match decode_escape(&chars, at) {
                        Some(('@', len)) => len,
                        _ => 1,
                    };
            } else {
                // No userinfo: rescan the segment so a query
                // secret (?token=...) is still judged.
                i = seg_at;
            }
            continue;
        }
        // Home-directory paths leak the username.
        if identity_shapes {
            let home_prefix = ["/home/", "/var/home/", "/Users/", "/users/"]
                .iter()
                .find(|p| starts_with_folded(&chars, i, p));
            if let Some(prefix) = home_prefix {
                out.push('~');
                i += prefix.len();
                while i < chars.len()
                    && !matches!(chars[i], '/' | '\\')
                    && !chars[i].is_whitespace()
                    && quote_at(&chars, i).is_none()
                {
                    i += 1;
                }
                continue;
            }
            if matches!(chars[i], 'C' | 'c')
                && chars.get(i..i + 9).is_some_and(|s| {
                    let t: String = s
                        .iter()
                        .map(|c| fold_char(*c).to_ascii_lowercase())
                        .collect();
                    t.ends_with(":\\users\\") || t.ends_with(":/users/")
                })
            {
                out.push_str("~\\");
                i += 9;
                while i < chars.len()
                    && !matches!(chars[i], '\\' | '/')
                    && !chars[i].is_whitespace()
                {
                    i += 1;
                }
                continue;
            }
            // `~alice/Documents` names the account too;
            // `~/Documents` and a bare `~` do not.
            if chars[i] == '~' && is_token_start(&chars, i + 1) {
                let (name_end, _) = read_token(&chars, i + 1);
                if matches!(chars.get(name_end), Some('/') | Some('\\')) {
                    out.push('~');
                    i = name_end;
                    continue;
                }
            }
        }
        if let Some((_, qlen)) = quote_at(&chars, i) {
            out.extend(&chars[i..i + qlen]);
            i += qlen;
            continue;
        }
        if !is_token_start(&chars, i) {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let start = i;
        let (end, normalized) = read_token(&chars, start);
        let lower = normalized.to_ascii_lowercase();
        i = end;
        // Email / account identifier: token@domain, with a
        // literal, fullwidth or escape-encoded @, an
        // optional +tag, or a userinfo-style separator
        // (`alice;pass@host`, `alice|pass@host`,
        // `alice=pass@host`) before the @. The separator
        // form is userinfo (secret) even where a bare
        // email identity is deliberately shown; its domain
        // is kept, a bare email goes whole.
        {
            let bare_at = if chars.get(i).is_some_and(|c| fold_char(*c) == '@') {
                Some((i, 1))
            } else if let Some(('@', len)) = decode_escape(&chars, i) {
                Some((i, len))
            } else {
                None
            };
            let userinfo_at = if bare_at.is_none()
                && (matches!(chars.get(i), Some('+' | ';' | '|' | '='))
                    || matches!(decode_escape(&chars, i), Some(('+' | ';' | '|' | '=', _))))
            {
                let mut j = i;
                let mut found = None;
                while j < chars.len()
                    && !matches!(fold_char(chars[j]), '/' | '"' | '\'')
                    && !chars[j].is_whitespace()
                {
                    if fold_char(chars[j]) == '@' {
                        found = Some((j, 1));
                        break;
                    }
                    if let Some(('@', len)) = decode_escape(&chars, j) {
                        found = Some((j, len));
                        break;
                    }
                    j += 1;
                }
                found.filter(|&(at, _)| at > i + 1)
            } else {
                None
            };
            if let Some((at, at_len)) = userinfo_at {
                if is_token_start(&chars, at + at_len) {
                    let (domain_end, _) = read_token(&chars, at + at_len);
                    out.push_str(REDACTED);
                    out.push('@');
                    out.extend(&chars[at + at_len..domain_end]);
                    i = domain_end;
                    continue;
                }
            } else if identity_shapes {
                if let Some((at, at_len)) = bare_at {
                    if is_token_start(&chars, at + at_len) {
                        let (domain_end, _) = read_token(&chars, at + at_len);
                        out.push_str(REDACTED);
                        i = domain_end;
                        continue;
                    }
                }
            }
        }
        // XML secret element: <password attr="v">text</...>
        if is_secret_key(&normalized) && start > 0 && fold_char(chars[start - 1]) == '<' {
            out.extend(&chars[start..end]);
            let mut self_closing = false;
            while i < chars.len() && fold_char(chars[i]) != '>' {
                if is_token_start(&chars, i) {
                    // Attribute name=value (quoted or not):
                    // the value goes whatever the name is.
                    let (attr_end, _) = read_token(&chars, i);
                    if let Some((sep_end, _)) = parse_separator(&chars, attr_end) {
                        out.extend(&chars[i..sep_end]);
                        i = sep_end;
                        let _ = redact_value(&chars, &mut i, &mut out);
                        continue;
                    }
                    out.extend(&chars[i..attr_end]);
                    i = attr_end;
                    continue;
                }
                if let Some((close, qlen)) = quote_at(&chars, i) {
                    out.extend(&chars[i..i + qlen]);
                    i += qlen;
                    let content_at = i;
                    while i < chars.len() && quote_close_len(&chars, i, close).is_none() {
                        i += 1;
                    }
                    if i > content_at {
                        out.push_str(REDACTED);
                    }
                    if let Some(clen) = quote_close_len(&chars, i, close) {
                        out.extend(&chars[i..i + clen]);
                        i += clen;
                    }
                } else {
                    if fold_char(chars[i]) == '/'
                        && chars.get(i + 1).is_some_and(|&c| fold_char(c) == '>')
                    {
                        self_closing = true;
                    }
                    out.push(chars[i]);
                    i += 1;
                }
            }
            if i < chars.len() {
                out.push(chars[i]);
                i += 1;
                if !self_closing {
                    let text_at = i;
                    while i < chars.len() && fold_char(chars[i]) != '<' {
                        i += 1;
                    }
                    if i > text_at {
                        out.push_str(REDACTED);
                    }
                }
            }
            continue;
        }
        // Two-word keys: `api key = value`, `client
        // secret: v`, `pass phrase: v`, `user name = v`.
        if matches!(
            lower.as_str(),
            "api"
                | "client"
                | "access"
                | "refresh"
                | "private"
                | "auth"
                | "session"
                | "pass"
                | "user"
        ) {
            let second_at = skip_sep_spaces(&chars, end);
            if second_at > end && is_token_start(&chars, second_at) {
                let (second_end, second) = read_token(&chars, second_at);
                let valid = matches!(
                    (lower.as_str(), second.to_ascii_lowercase().as_str()),
                    ("api", "key")
                        | ("client", "secret")
                        | ("access", "token")
                        | ("refresh", "token")
                        | ("private", "key")
                        | ("auth", "token")
                        | ("session", "id")
                        | ("session", "token")
                        | ("session", "key")
                        | ("pass", "phrase")
                        | ("user", "name")
                );
                if valid {
                    if let Some((sep_end, _)) = parse_separator(&chars, second_end) {
                        out.extend(&chars[start..sep_end]);
                        i = sep_end;
                        redact_value_rest(&chars, &mut i, &mut out);
                        continue;
                    }
                    if credential_shaped(&chars, second_end) {
                        out.extend(&chars[start..second_end]);
                        i = second_end;
                        redact_value_rest(&chars, &mut i, &mut out);
                        continue;
                    }
                }
            }
        }
        let separator = parse_separator(&chars, end);
        // `session=...` is a cookie secret; `Session: GNOME`
        // is the greeter's own label and stays.
        let session_equals = lower == "session" && matches!(separator, Some((_, false)));
        if is_secret_key(&normalized) || session_equals {
            if let Some((sep_end, _)) = separator {
                out.extend(&chars[start..sep_end]);
                i = sep_end;
                let scheme_at = skip_sep_spaces(&chars, i);
                let scheme = if is_token_start(&chars, scheme_at) {
                    read_token(&chars, scheme_at)
                } else {
                    (scheme_at, String::new())
                };
                let scheme_lower = scheme.1.to_ascii_lowercase();
                if matches!(
                    scheme_lower.as_str(),
                    "bearer" | "basic" | "token" | "negotiate" | "ntlm"
                ) {
                    out.extend(&chars[i..scheme.0]);
                    i = scheme.0;
                    if !redact_digest_params(&chars, &mut i, &mut out) {
                        redact_value_rest(&chars, &mut i, &mut out);
                    }
                } else if scheme_lower == "digest" {
                    out.extend(&chars[i..scheme.0]);
                    i = scheme.0;
                    if chars.get(i).is_some_and(|c| fold_char(*c) == ':') {
                        out.push(chars[i]);
                        i += 1;
                    }
                    if !redact_digest_params(&chars, &mut i, &mut out) {
                        redact_value_rest(&chars, &mut i, &mut out);
                    }
                } else if lower
                    .split(['-', '_', '.'])
                    .any(|s| matches!(s, "authorization" | "authenticate" | "cookie" | "cookie2"))
                {
                    // Whole header value: Digest params,
                    // `sessionid=...; theme=...` and Token
                    // schemes all leak under first-token
                    // redaction.
                    let value_at = skip_sep_spaces(&chars, i);
                    out.extend(&chars[i..value_at]);
                    i = value_at;
                    if i < chars.len() {
                        out.push_str(REDACTED);
                        i = chars.len();
                    }
                } else {
                    redact_value_rest(&chars, &mut i, &mut out);
                }
                continue;
            }
            // Flag shape: `--password value`.
            if start >= 2
                && fold_char(chars[start - 1]) == '-'
                && fold_char(chars[start - 2]) == '-'
                && end < chars.len()
                && matches!(fold_char(chars[end]), ' ' | '\t')
            {
                out.extend(&chars[start..end]);
                i = end;
                redact_value_rest(&chars, &mut i, &mut out);
                continue;
            }
            // Bare key with a credential-shaped value
            // (`Password hunter2`, `password is hunter2`);
            // ordinary prose (`Password entry`) survives
            // because its next word is not credential-shaped.
            {
                let next_at = skip_sep_spaces(&chars, end);
                let (next_end, next) = if next_at > end && is_token_start(&chars, next_at) {
                    read_token(&chars, next_at)
                } else {
                    (next_at, String::new())
                };
                let value_at = if next.to_ascii_lowercase() == "is" {
                    next_end
                } else {
                    end
                };
                if credential_shaped(&chars, value_at) {
                    out.extend(&chars[start..value_at]);
                    i = value_at;
                    redact_value_rest(&chars, &mut i, &mut out);
                    continue;
                }
            }
        }
        // Standalone auth schemes. Bearer/Basic take any
        // value shape; Token/Negotiate/NTLM are also
        // ordinary words (`Token Ring`), so their value
        // must be credential-shaped or parameter-shaped.
        if matches!(
            lower.as_str(),
            "bearer" | "basic" | "token" | "negotiate" | "ntlm"
        ) {
            let mut value_at = end;
            let mut colon = false;
            if chars.get(value_at).is_some_and(|&c| fold_char(c) == ':') {
                value_at += 1;
                colon = true;
            } else if let Some((sep_end, _)) = parse_separator(&chars, end) {
                // `Bearer=hunter2` / `Bearer: hunter2`.
                value_at = sep_end;
                colon = true;
            }
            let spaced = skip_sep_spaces(&chars, value_at);
            let params_shape = {
                let mut probe = spaced;
                let mut sink = String::new();
                redact_digest_params(&chars, &mut probe, &mut sink)
            };
            let has_value = (colon || spaced > end)
                && spaced < chars.len()
                && (matches!(lower.as_str(), "bearer" | "basic")
                    || params_shape
                    || credential_shaped(&chars, spaced));
            if has_value {
                out.extend(&chars[start..value_at]);
                i = value_at;
                if !redact_digest_params(&chars, &mut i, &mut out) {
                    redact_value_rest(&chars, &mut i, &mut out);
                }
                continue;
            }
        }
        if lower == "digest" {
            out.extend(&chars[start..end]);
            i = end;
            if chars.get(i).is_some_and(|c| fold_char(*c) == ':') {
                out.push(chars[i]);
                i += 1;
            }
            let _ = redact_digest_params(&chars, &mut i, &mut out);
            continue;
        }
        // SSH public-key blob: `ssh-rsa AAAAB3...`.
        if matches!(
            lower.as_str(),
            "ssh-rsa"
                | "ssh-ed25519"
                | "ssh-dss"
                | "ecdsa-sha2-nistp256"
                | "ecdsa-sha2-nistp384"
                | "ecdsa-sha2-nistp521"
                | "sk-ssh-ed25519@openssh.com"
        ) && credential_shaped(&chars, end)
        {
            out.extend(&chars[start..end]);
            i = end;
            redact_value_rest(&chars, &mut i, &mut out);
            continue;
        }
        // Bare userinfo: user:pass@host (no scheme), with a
        // literal, fullwidth or escape-encoded colon/@.
        // The whole userinfo goes: the user half is an
        // account identifier. A slash before the @ means
        // this was a path/port shape, not userinfo.
        if let Some((sep_end, true)) = separator {
            let mut j = sep_end;
            let mut at = None;
            while j < chars.len()
                && !matches!(fold_char(chars[j]), '/' | '"' | '\'')
                && !chars[j].is_whitespace()
            {
                if fold_char(chars[j]) == '@' {
                    at = Some((j, 1));
                    break;
                }
                if let Some(('@', len)) = decode_escape(&chars, j) {
                    at = Some((j, len));
                    break;
                }
                j += 1;
            }
            if let Some((at, at_len)) = at.filter(|&(at, _)| at > sep_end) {
                out.push_str(REDACTED);
                out.push('@');
                i = at + at_len;
                continue;
            }
        }
        if token_is_opaque_secret(&normalized) {
            out.push_str(REDACTED);
        } else {
            out.extend(&chars[start..end]);
        }
    }
    out
}

/// Tail guard for a truncated wide scan: the final token is
/// incomplete, so its disambiguating suffix (the `@` of
/// userinfo, the domain of an email, the rest of a quoted
/// or keyed value) may sit past the window. Cutting after
/// the earliest secret-introducing separator in that token
/// keeps an unproven fragment from standing — including
/// after an earlier long secret redacts to `[redacted]`
/// and shrinkage pulls this fragment inside the final cap
/// (the guard therefore fires wherever the fragment sits
/// relative to the cap). Innocent truncated tails with no
/// secret-introducing separator are preserved.
fn guard_truncated_tail(wide: &str) -> String {
    let Some(body) = wide.strip_suffix('\u{2026}') else {
        return wide.to_string();
    };
    if body.is_empty() || body.ends_with(' ') {
        return wide.to_string();
    }
    let token_start = body.rfind(' ').map(|p| p + 1).unwrap_or(0);
    let token = &body[token_start..];
    let cut = |end: usize| format!("{}{REDACTED}\u{2026}", &body[..end]);
    // Unproven URL authority: `https://alice...` truncated
    // before any / or @ may be userinfo whose @ is past
    // the window; a proven authority (slash seen) is safe.
    {
        let token_chars: Vec<char> = token.chars().collect();
        if let Some(scheme) =
            (0..token_chars.len()).find(|&j| starts_with_folded(&token_chars, j, "://"))
        {
            let authority: String = token_chars[scheme + 3..].iter().collect();
            if !authority.is_empty()
                && !authority
                    .chars()
                    .any(|c| matches!(fold_char(c), '/' | '?' | '#' | '@'))
            {
                let byte = token
                    .char_indices()
                    .nth(scheme + 3)
                    .map(|(b, _)| b)
                    .unwrap_or(token.len());
                return cut(token_start + byte);
            }
        }
    }
    // Earliest secret-introducing separator in the token.
    // A colon is userinfo/key:value shaped (scheme colon
    // excepted); `=`/percent separators count when their
    // key is secret-shaped; the remaining separators count
    // when the segment before them is a secret key, so an
    // innocent `uid=1000` or `/mnt/data` tail survives.
    let chars: Vec<char> = token.chars().collect();
    let mut segment_start = 0usize;
    let mut byte_at = 0usize;
    for (idx, &c) in chars.iter().enumerate() {
        let f = fold_char(c);
        if matches!(
            f,
            ':' | '=' | '%' | '/' | ',' | ';' | '?' | '&' | '#' | '@' | '\\' | '|' | '+'
        ) {
            let segment: String = chars[segment_start..idx].iter().collect();
            let (_, segment_key) = read_token(
                &segment.chars().collect::<Vec<_>>(),
                segment
                    .chars()
                    .position(|c| c.is_ascii_alphanumeric() || c == '_')
                    .unwrap_or(segment.len()),
            );
            let secret_segment = is_secret_key(&segment_key);
            let introduces = match f {
                ':' => !starts_with_folded(&chars, idx, "://"),
                '=' => secret_segment,
                '%' | '&' | '\\' => {
                    // Escape-encoded separator (percent,
                    // double-percent, HTML entity, unicode
                    // escape), or an incomplete escape at
                    // the very tail straddling the window.
                    if matches!(decode_escape(&chars, idx), Some(('@', _))) {
                        return cut(token_start);
                    }
                    secret_segment
                        || matches!(
                            decode_escape(&chars, idx),
                            Some((
                                ':' | '=' | ';' | '?' | '&' | '#' | '/' | ',' | '\\' | '|' | '+',
                                _
                            ))
                        )
                        || idx + 2 >= chars.len()
                }
                '@' => {
                    // Incomplete email/userinfo: what
                    // follows the @ is unproven, and the
                    // part before it is an identifier.
                    return cut(token_start);
                }
                _ => secret_segment,
            };
            if introduces {
                return cut(token_start + byte_at + c.len_utf8());
            }
            if matches!(
                f,
                '=' | '/' | ',' | ';' | '?' | '&' | '#' | '\\' | '|' | '+'
            ) {
                segment_start = idx + 1;
            }
        }
        byte_at += c.len_utf8();
    }
    // No separator: the token may still be the value or
    // continuation of a secret-bearing preceding token
    // (`password : SECRET...`, `Bearer SECRET...`, a bare
    // key whose value is truncated).
    let before = body[..token_start].trim_end();
    let prev_start = before.rfind(' ').map(|p| p + 1).unwrap_or(0);
    let prev = &before[prev_start..];
    let prev_chars: Vec<char> = prev.chars().collect();
    let prev_key_at = prev_chars
        .iter()
        .position(|c| c.is_ascii_alphanumeric() || *c == '_')
        .unwrap_or(prev_chars.len());
    let (_, prev_key) = read_token(&prev_chars, prev_key_at);
    let separator_only = !prev.is_empty()
        && prev
            .chars()
            .all(|c| matches!(c, ':' | '=' | '%' | ';' | '?' | '&' | '#' | '/' | ',' | '@'));
    let prev2 = before[..prev_start].trim_end();
    let prev2_start = prev2.rfind(' ').map(|p| p + 1).unwrap_or(0);
    let prev2_chars: Vec<char> = prev2[prev2_start..].chars().collect();
    let prev2_key_at = prev2_chars
        .iter()
        .position(|c| c.is_ascii_alphanumeric() || *c == '_')
        .unwrap_or(prev2_chars.len());
    let (_, prev2_key) = read_token(&prev2_chars, prev2_key_at);
    if is_secret_key(&prev_key)
        || matches!(prev_key.as_str(), "bearer" | "basic" | "digest")
        || prev.ends_with([':', '='])
        || (separator_only && is_secret_key(&prev2_key))
    {
        return cut(token_start);
    }
    wide.to_string()
}

fn sanitize_redacted_inner(text: &str, max_chars: usize, identity_shapes: bool) -> String {
    if max_chars == 0 {
        return String::new();
    }
    // Wide scan: 8x the display cap (bounded), so a secret
    // straddling the cap is recognised whole and text after
    // a long secret is judged before redaction shrinks it
    // into view. Capping first leaked the prefix of a
    // straddling secret (its key separator or userinfo @
    // sat past the cap).
    let wide_cap = max_chars
        .saturating_mul(8)
        .clamp(512, 2048)
        .max(max_chars.min(2048));
    let mut wide = sanitize_display_text(text, wide_cap);
    let truncated = wide.ends_with('\u{2026}');
    if truncated {
        let guarded = guard_truncated_tail(&wide);
        crate::model::wipe_string(&mut wide);
        wide = guarded;
    }
    let mut redacted = redact_display_secrets(&wide, identity_shapes);
    crate::model::wipe_string(&mut wide);
    // Keep truncation honest if redaction consumed the
    // ellipsis as part of a secret value.
    if truncated && !redacted.ends_with('\u{2026}') {
        redacted.push('\u{2026}');
    }
    let out = sanitize_display_text(&redacted, max_chars);
    crate::model::wipe_string(&mut redacted);
    out
}

/// Sanitise wide, redact secrets, *then* cap: the single
/// pipeline for tree labels, announcements, status/render
/// text and retained free text. The cap only ever cuts
/// already-redacted text, and renderer fit/wrap after this
/// can only narrow it further.
pub fn sanitize_redacted(text: &str, max_chars: usize) -> String {
    sanitize_redacted_inner(text, max_chars, true)
}

/// Like [`sanitize_redacted`], but a `user@domain` identity
/// or home path the greeter deliberately shows the person
/// at the keyboard is preserved; secret shapes (userinfo
/// passwords, key values, schemes) still redact. For the
/// username/session-id half of a locally rendered row only
/// — never for tree/agent/log text.
pub fn sanitize_identity_display(text: &str, max_chars: usize) -> String {
    sanitize_redacted_inner(text, max_chars, false)
}

/// True when `text` is already a safe single-line label of at
/// most `max_chars` characters (diagnostics use this to flag
/// readout data that had to be sanitised).
pub fn is_clean_label(text: &str, max_chars: usize) -> bool {
    // Bounded scan: counting an unbounded hostile label in
    // full would defeat the sanitiser's scan cap.
    text.chars().take(max_chars.saturating_add(1)).count() <= max_chars
        && sanitize_redacted(text, max_chars) == text
}

// ---------- accessibility / focus-order tree ----------

/// Role of a greeter element, mirroring the semantics a screen
/// reader would announce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessRole {
    Status,
    Radio,
    TextField,
    Button,
    Switch,
    Stepper,
}

impl AccessRole {
    pub fn label(self) -> &'static str {
        match self {
            AccessRole::Status => "status",
            AccessRole::Radio => "radio button",
            AccessRole::TextField => "password field",
            AccessRole::Button => "button",
            AccessRole::Switch => "switch",
            AccessRole::Stepper => "stepper",
        }
    }
}

/// One node of the greeter accessibility tree, in focus order.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessNode {
    /// Stable id ("user:0", "session:1", "credential", ...).
    /// Indexes, never usernames, so ids leak nothing.
    pub id: String,
    pub role: AccessRole,
    pub label: String,
    pub value: String,
    pub detail: String,
    pub enabled: bool,
    /// Status text is announced but does not take focus.
    pub focusable: bool,
}

/// Debug re-redacts every text field: fields are public,
/// so a hand-built node must not leak a secret or identity
/// into a log line through a derived Debug.
impl std::fmt::Debug for AccessNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessNode")
            .field("id", &sanitize_redacted(&self.id, MAX_LABEL_CHARS))
            .field("role", &self.role)
            .field("label", &sanitize_redacted(&self.label, MAX_LABEL_CHARS))
            .field("value", &sanitize_redacted(&self.value, MAX_LABEL_CHARS))
            .field(
                "detail",
                &sanitize_redacted(&self.detail, MAX_LABEL_CHARS * 2),
            )
            .field("enabled", &self.enabled)
            .field("focusable", &self.focusable)
            .finish()
    }
}

impl AccessNode {
    /// Full announcement a screen reader would speak.
    /// Fields are public, so each component is sanitised
    /// and secret-redacted (before its cap) here too: a
    /// hand-built node must not smuggle control/bidi
    /// characters or a credential into a screen reader.
    pub fn announcement(&self) -> String {
        let label = sanitize_redacted(&self.label, MAX_LABEL_CHARS);
        let value = sanitize_redacted(&self.value, MAX_LABEL_CHARS);
        let detail = sanitize_redacted(&self.detail, MAX_LABEL_CHARS * 2);
        let label = if label.is_empty() {
            "Unlabelled".to_string()
        } else {
            label
        };
        let mut out = if value.is_empty() {
            format!("{label}, {}", self.role.label())
        } else {
            format!("{label}, {}, {value}", self.role.label())
        };
        if !detail.is_empty() {
            out.push_str(". ");
            out.push_str(&detail);
        }
        if !self.enabled {
            out.push_str(". Unavailable");
        }
        out
    }
}

/// Build a node from borrowed text: labels are sanitised
/// wide, secret-redacted, and only then capped, directly
/// from `&str`, never cloned unbounded first. Redacting
/// here (not only in the agent facade, which receives the
/// already-capped node) is what keeps a secret straddling
/// the label/detail cap from leaking its prefix.
fn node(
    id: String,
    role: AccessRole,
    label: &str,
    value: &str,
    detail: &str,
    enabled: bool,
    focusable: bool,
) -> AccessNode {
    AccessNode {
        id,
        role,
        label: sanitize_redacted(label, MAX_LABEL_CHARS),
        value: sanitize_redacted(value, MAX_LABEL_CHARS),
        detail: sanitize_redacted(detail, MAX_LABEL_CHARS * 2),
        enabled,
        focusable,
    }
}

/// Duplicate label with index suffix that survives the
/// label cap (login5): sanitise the base to
/// `MAX_LABEL_CHARS - suffix_len` so node()'s re-sanitise
/// cannot truncate the distinguishing suffix away.
fn disambiguated_label(clean: &str, index: usize) -> String {
    let suffix = format!(" ({})", index.saturating_add(1));
    // `clean` is already redacted; narrowing it to make
    // room for the suffix only cuts redacted text.
    let base = sanitize_display_text(clean, MAX_LABEL_CHARS.saturating_sub(suffix.len()));
    format!("{base}{suffix}")
}

/// Disambiguated label that also avoids colliding with a
/// literal label already in the tree ("Alice", "Alice",
/// "Alice (1)" must not announce two "Alice (1)" radios).
fn unique_disambiguated_label(
    clean: &str,
    index: usize,
    taken: &std::collections::HashSet<String>,
) -> String {
    let mut candidate = disambiguated_label(clean, index);
    for _ in 0..16 {
        if !taken.contains(&candidate) {
            break;
        }
        candidate = disambiguated_label(&candidate, index);
    }
    candidate
}

/// Accessibility tree for the greeter in visual (and therefore
/// focus) order: status, user radios, session radios,
/// credential field, sign-in, language/keyboard steppers,
/// accessibility switches, then either the power buttons or,
/// while a power confirmation is pending, the confirmation
/// dialog nodes. The confirmation is modal: while it is live
/// (deadline-bearing, unexpired) every background node is
/// disabled and non-focusable, so focus cannot wander behind
/// the dialog. Disabled nodes otherwise stay focusable so
/// their reason can be discovered. Readout lists are capped;
/// a selected user/session beyond the cap is still included,
/// and a truncation node says how much was not shown.
/// Preview vs greetd labelling follows
/// `controller.secure_entry_enabled()`: secure entry means
/// the real greetd/PAM path, not the preview.
/// Replace exact identity tokens (username / session id)
/// in announcement text, bounded by non-identity
/// characters, before the node cap is applied: capping
/// first could leave a partial identity standing or cut
/// the redaction in half.
fn replace_identity_token(text: &str, identity: &str, replacement: &str) -> String {
    if identity.is_empty() {
        return text.to_string();
    }
    let identity_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@' | '$');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(identity) {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !identity_char(c));
        let after = &rest[pos + identity.len()..];
        // A sentence period ("Signing in as alice2. Enter")
        // is a boundary; a dot continuing an identity
        // ("alice2.example") is not.
        let mut after_chars = after.chars();
        let after_ok = match after_chars.next() {
            None => true,
            Some('.') => after_chars.next().is_none_or(|c| c.is_whitespace()),
            Some(c) => !identity_char(c),
        };
        if before_ok && after_ok {
            out.push_str(&rest[..pos]);
            out.push_str(replacement);
            rest = after;
        } else {
            let step = pos + identity.len();
            out.push_str(&rest[..step]);
            rest = &rest[step..];
        }
    }
    out.push_str(rest);
    out
}

/// Replace an identity that was itself truncated by the
/// wide scan: the announcement can only contain a prefix
/// of it, followed by more identity characters (or the
/// scan ellipsis). Exact-token replacement would refuse
/// that fragment (the following character continues the
/// identity) and leak the prefix inside the node cap, so
/// the prefix plus its whole identity-character run goes.
fn replace_identity_fragment(text: &str, identity_prefix: &str, replacement: &str) -> String {
    if identity_prefix.is_empty() {
        return text.to_string();
    }
    let identity_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@' | '$');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(identity_prefix) {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !identity_char(c));
        if before_ok {
            out.push_str(&rest[..pos]);
            out.push_str(replacement);
            let after = &rest[pos + identity_prefix.len()..];
            let run = after
                .char_indices()
                .find(|(_, c)| !identity_char(*c))
                .map(|(i, _)| i)
                .unwrap_or(after.len());
            rest = &after[run..];
        } else {
            let step = pos + identity_prefix.len();
            out.push_str(&rest[..step]);
            rest = &rest[step..];
        }
    }
    out.push_str(rest);
    out
}

/// Announcement text for the agent tree, with the current
/// username/session id redacted before any cap. The scan
/// is wide (2048) for both the text and the identities:
/// capping either at 64 first (the old order) left a
/// longer identity unmatched and standing in the tree,
/// whole or as a cap-straddling prefix.
fn redacted_announcement(text: &str, controller: &GreeterController) -> String {
    // "Signing in as Alice (alice2). ..." -> drop "(alice2)";
    // "Session: GNOME (Wayland, gnome)." -> drop the final
    // parenthetical (kind + session id). The identity
    // parenthetical is the LAST one (login7): a crafted
    // display name like "Alice (x). y" must not make the
    // redaction strip its own parenthetical and leave the
    // real username/session id standing.
    // Wide-sanitised first: a forged unbounded announcement
    // is never cloned whole, and identity matching below
    // sees well past the node detail cap.
    let wide = sanitize_display_text(text, 2048);
    let mut redacted = wide.clone();
    for prefix in ["Signing in as ", "Session: "] {
        if let Some(rest) = wide.strip_prefix(prefix) {
            if let Some(open) = rest.rfind(" (") {
                if let Some(close) = rest[open..].find(").") {
                    redacted = format!("{prefix}{}{}", &rest[..open], &rest[open + close + 1..]);
                    break;
                }
            }
        }
    }
    // Empty/oversized display-name fallback shapes name the
    // identity directly ("Signing in as alice2. ...",
    // "Session: gnome-secret (Wayland)."): the parenthetical
    // strip above leaves the identity standing, so replace
    // the exact current username/session id wherever it
    // appears as a token (including a PAM prompt naming the
    // user), all before node()'s cap.
    for (identity, replacement) in [
        (
            controller.current_user().map(|u| u.username.as_str()),
            "selected user",
        ),
        (
            controller.current_session().map(|s| s.id.as_str()),
            "selected session",
        ),
    ] {
        let Some(identity) = identity else { continue };
        let clean = sanitize_display_text(identity, 2048);
        redacted = match clean.strip_suffix('\u{2026}') {
            // Identity longer than the wide scan: only a
            // fragment can appear in the wide text.
            Some(prefix) => replace_identity_fragment(&redacted, prefix, replacement),
            None => replace_identity_token(&redacted, &clean, replacement),
        };
    }
    redacted
}

pub fn accessibility_tree(
    controller: &GreeterController,
    locale: &LocalePicker,
    a11y: &AccessibilitySettings,
    power: &PowerMenu,
    now_unix: i64,
) -> Vec<AccessNode> {
    let feedback = controller.feedback(now_unix);
    let blocked = controller.signin_blocked_reason(now_unix);
    let locked_out = matches!(feedback, EntryFeedback::LockedOut { .. });
    let signed_in = controller.phase == GreeterPhase::SignedInDemo;
    let secure = controller.secure_entry_enabled();
    // An expired or deadline-less confirmation is not a live
    // modal (proof20): confirm_at would refuse it, so the
    // tree shows the idle power buttons, matching
    // snapshot/diagnostics (proof17).
    let modal = power.confirmation_pending(now_unix);
    // The planned-power and signed-in dialogs are modal in
    // the binary too: background nodes must not stay
    // enabled/focusable behind them, and their own button
    // (OK / Back to greeter) must exist in the tree.
    let planned = matches!(power.phase, PowerPhase::PlannedNotExecuted(_));
    let bg = !modal && !planned && !signed_in;
    let mut nodes = vec![node(
        "status:greeter".into(),
        AccessRole::Status,
        "Sign in",
        if signed_in && !secure {
            "Preview only: does not log you in"
        } else if locked_out {
            "Too many attempts"
        } else if secure {
            "Waiting for a credential (greetd)"
        } else {
            "Waiting for a credential"
        },
        // Agent tree must not leak username via announcement
        // duplicate-label parenthetical (login6).
        &redacted_announcement(&controller.announcement, controller),
        bg,
        false,
    )];
    // Duplicate/empty sanitised labels get an index suffix
    // so radio nodes stay distinguishable (index, never
    // username, to keep agent privacy).
    let mut user_label_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for user in controller.users.iter().take(MAX_TREE_USERS) {
        *user_label_counts
            .entry(sanitize_redacted(&user.display_name, MAX_LABEL_CHARS))
            .or_default() += 1;
    }
    // Selected beyond-cap entry is shown too (login5): it
    // must join duplicate counts or it can collide with a
    // shown label unsuffixed.
    if controller.selected_user >= MAX_TREE_USERS {
        if let Some(user) = controller.users.get(controller.selected_user) {
            *user_label_counts
                .entry(sanitize_redacted(&user.display_name, MAX_LABEL_CHARS))
                .or_default() += 1;
        }
    }
    let user_labels_taken: std::collections::HashSet<String> =
        user_label_counts.keys().cloned().collect();
    let user_node = |i: usize, user: &crate::model::LoginUser| {
        let clean = sanitize_redacted(&user.display_name, MAX_LABEL_CHARS);
        let label = if clean.is_empty() {
            let fallback = format!("User {}", i + 1);
            if user_labels_taken.contains(&fallback) {
                unique_disambiguated_label(&fallback, i, &user_labels_taken)
            } else {
                fallback
            }
        } else if user_label_counts.get(&clean).copied().unwrap_or(0) > 1 {
            unique_disambiguated_label(&clean, i, &user_labels_taken)
        } else {
            clean
        };
        node(
            format!("user:{i}"),
            AccessRole::Radio,
            &label,
            if i == controller.selected_user {
                "selected"
            } else {
                "not selected"
            },
            if user.sample { "Sample user" } else { "" },
            bg,
            bg,
        )
    };
    let users_shown = controller.users.len().min(MAX_TREE_USERS);
    for (i, user) in controller.users.iter().take(users_shown).enumerate() {
        nodes.push(user_node(i, user));
    }
    if controller.selected_user >= users_shown {
        if let Some(user) = controller.users.get(controller.selected_user) {
            nodes.push(user_node(controller.selected_user, user));
        }
    }
    if controller.users.len() > users_shown {
        nodes.push(node(
            "users:truncated".into(),
            AccessRole::Status,
            "More users not shown",
            &format!(
                "showing {} of {} users{}",
                users_shown
                    + usize::from(
                        controller.selected_user >= users_shown
                            && controller.selected_user < controller.users.len()
                    ),
                controller.users.len(),
                if controller.selected_user >= users_shown
                    && controller.selected_user < controller.users.len()
                {
                    ", selected user included"
                } else {
                    ""
                }
            ),
            "",
            bg,
            false,
        ));
    }
    let mut session_label_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for session in controller.sessions.iter().take(MAX_TREE_SESSIONS) {
        *session_label_counts
            .entry(sanitize_redacted(&session.name, MAX_LABEL_CHARS))
            .or_default() += 1;
    }
    if controller.selected_session >= MAX_TREE_SESSIONS {
        if let Some(session) = controller.sessions.get(controller.selected_session) {
            *session_label_counts
                .entry(sanitize_redacted(&session.name, MAX_LABEL_CHARS))
                .or_default() += 1;
        }
    }
    let session_labels_taken: std::collections::HashSet<String> =
        session_label_counts.keys().cloned().collect();
    let session_node = |i: usize, session: &crate::model::DesktopSession| {
        let clean = sanitize_redacted(&session.name, MAX_LABEL_CHARS);
        let label = if clean.is_empty() {
            let fallback = format!("Session {}", i + 1);
            if session_labels_taken.contains(&fallback) {
                unique_disambiguated_label(&fallback, i, &session_labels_taken)
            } else {
                fallback
            }
        } else if session_label_counts.get(&clean).copied().unwrap_or(0) > 1 {
            unique_disambiguated_label(&clean, i, &session_labels_taken)
        } else {
            clean
        };
        node(
            format!("session:{i}"),
            AccessRole::Radio,
            &label,
            if i == controller.selected_session {
                "selected"
            } else {
                "not selected"
            },
            &format!(
                "{}{}",
                session.kind.label(),
                if session.is_sample() {
                    ", sample session"
                } else {
                    ""
                }
            ),
            bg,
            bg,
        )
    };
    let sessions_shown = controller.sessions.len().min(MAX_TREE_SESSIONS);
    for (i, session) in controller.sessions.iter().take(sessions_shown).enumerate() {
        nodes.push(session_node(i, session));
    }
    if controller.selected_session >= sessions_shown {
        if let Some(session) = controller.sessions.get(controller.selected_session) {
            nodes.push(session_node(controller.selected_session, session));
        }
    }
    if controller.sessions.len() > sessions_shown {
        nodes.push(node(
            "sessions:truncated".into(),
            AccessRole::Status,
            "More sessions not shown",
            &format!(
                "showing {} of {} sessions{}",
                sessions_shown
                    + usize::from(
                        controller.selected_session >= sessions_shown
                            && controller.selected_session < controller.sessions.len()
                    ),
                controller.sessions.len(),
                if controller.selected_session >= sessions_shown
                    && controller.selected_session < controller.sessions.len()
                {
                    ", selected session included"
                } else {
                    ""
                }
            ),
            "",
            bg,
            false,
        ));
    }
    // Never the exact entry length: "entered" is all an
    // announcement (or an agent reading the tree) may learn.
    let credential_detail = match feedback {
        EntryFeedback::Ready => String::new(),
        EntryFeedback::WrongEntry {
            attempts_before_lockout,
            ..
        } => format!(
            "Last entry was incorrect. {attempts_before_lockout} attempt(s) before throttling"
        ),
        EntryFeedback::LockedOut { remaining_secs } => {
            format!("Locked out. Try again in {remaining_secs} seconds")
        }
    };
    nodes.push(node(
        "credential".into(),
        AccessRole::TextField,
        &format!("{} entry", controller.entry.kind().label()),
        if controller.entry_present() {
            "entered"
        } else {
            "empty"
        },
        &credential_detail,
        bg && blocked.is_none(),
        bg,
    ));
    nodes.push(node(
        "sign-in".into(),
        AccessRole::Button,
        "Sign in",
        if signed_in && !secure {
            "already signed in (demo)"
        } else if signed_in {
            // Secure mode has no demo sign-in (login5).
            "sign-in unavailable in this state"
        } else if let Some(reason) = blocked {
            reason
        } else if secure || controller.entry.is_submittable() {
            // In greetd mode Sign in with an empty entry is
            // how the PAM prompt is requested; announcing it
            // disabled/"enter a credential first" is false.
            "ready"
        } else {
            "enter a credential first"
        },
        if secure {
            "greetd mode: PAM verifies the credential"
        } else {
            "Preview only: does not log you in"
        },
        bg && blocked.is_none() && (secure || controller.entry.is_submittable()),
        bg,
    ));
    nodes.push(node(
        "locale".into(),
        AccessRole::Stepper,
        "Language",
        locale.locale().name,
        locale.locale().code,
        bg,
        bg,
    ));
    nodes.push(node(
        "keyboard".into(),
        AccessRole::Stepper,
        "Keyboard",
        locale.keyboard().name,
        locale.keyboard().code,
        bg,
        bg,
    ));
    for (id, label, on) in [
        ("a11y:large-text", "Large text", a11y.large_text),
        ("a11y:high-contrast", "High contrast", a11y.high_contrast),
        ("a11y:reduce-motion", "Reduce motion", a11y.reduce_motion),
        ("a11y:announcements", "Announcements", a11y.announcements),
        ("a11y:screen-reader", "Screen reader", a11y.screen_reader),
        (
            "a11y:on-screen-keyboard",
            "On-screen keyboard",
            a11y.on_screen_keyboard,
        ),
        ("a11y:magnifier", "Magnifier", a11y.magnifier),
    ] {
        nodes.push(node(
            id.into(),
            AccessRole::Switch,
            label,
            if on { "on" } else { "off" },
            "",
            bg,
            bg,
        ));
    }
    let phase = if modal {
        power.phase
    } else {
        match power.phase {
            PowerPhase::Confirming(_) => PowerPhase::Idle,
            other => other,
        }
    };
    match phase {
        PowerPhase::Confirming(action) => {
            // Modal confirmation replaces the power buttons;
            // background nodes above are disabled/non-focusable.
            // Cancel precedes confirm in focus order (as it
            // does visually), so stepping from nowhere lands
            // on the safe choice, never on confirm.
            let detail = power.warning_at(now_unix).unwrap_or_else(|| {
                if secure {
                    format!(
                        "greetd mode: confirming asks logind to {}",
                        action.label().to_lowercase()
                    )
                } else {
                    "Preview only: confirming records a plan and executes nothing".into()
                }
            });
            nodes.push(node(
                "power:cancel".into(),
                AccessRole::Button,
                "Cancel",
                "",
                "",
                true,
                true,
            ));
            nodes.push(node(
                "power:confirm".into(),
                AccessRole::Button,
                action.confirm_label(),
                "confirmation required",
                &detail,
                true,
                true,
            ));
        }
        PowerPhase::PlannedNotExecuted(action) => {
            nodes.push(node(
                "status:power-plan".into(),
                AccessRole::Status,
                action.label(),
                "planned, not executed",
                if secure {
                    "greetd mode: execution is the binary's logind call, not the model"
                } else {
                    "Preview only: no power action was executed"
                },
                true,
                false,
            ));
            nodes.push(node(
                "power:ok".into(),
                AccessRole::Button,
                "OK",
                "",
                "Dismiss the planned-power dialog",
                true,
                true,
            ));
        }
        PowerPhase::Idle if signed_in => {
            nodes.push(node(
                "signout".into(),
                AccessRole::Button,
                "Back to greeter",
                "",
                "Preview only: does not log you in",
                true,
                true,
            ));
        }
        PowerPhase::Idle => {
            for (id, label) in [
                ("power:sleep", "Sleep"),
                ("power:restart", "Restart"),
                ("power:shut-down", "Shut down"),
            ] {
                nodes.push(node(
                    id.into(),
                    AccessRole::Button,
                    label,
                    "opens confirmation",
                    "",
                    bg,
                    bg,
                ));
            }
        }
    }
    nodes
}

/// Where keyboard focus should land when the greeter appears
/// or its state changes under the user: the power dialog's
/// cancel button while confirming (the safe choice), else the
/// credential field, else the first focusable node.
pub fn initial_focus(nodes: &[AccessNode]) -> Option<String> {
    let nodes = &nodes[..nodes.len().min(MAX_FOCUS_NODES)];
    // A live power confirmation whose cancel node fell past
    // the scan cap must never default focus to confirm (or
    // anywhere): refuse rather than guess.
    let has_confirm = nodes.iter().any(|n| n.id == "power:confirm" && n.focusable);
    if has_confirm {
        // Modal dialog up: only a usable cancel may take
        // initial focus (login7). A focusable-but-disabled
        // or wrong-role cancel must not let the fallback
        // scan land on power:confirm (Enter = shutdown).
        return match nodes.iter().find(|n| n.id == "power:cancel") {
            Some(first) if first.focusable && first.enabled && first.role == AccessRole::Button => {
                Some("power:cancel".to_string())
            }
            _ => None,
        };
    }
    // A planned-power / signed-in modal marker means the
    // background is not a valid initial target either.
    for wanted in ["power:ok", "signout"] {
        if let Some(first) = nodes.iter().find(|n| n.id == wanted) {
            return if first.focusable && first.enabled && first.role == AccessRole::Button {
                Some(wanted.to_string())
            } else {
                None
            };
        }
    }
    for wanted in ["power:cancel", "credential"] {
        // Bind to first occurrence, expected role and
        // enabled state (login5): a later duplicate or a
        // disabled cancel node must not claim initial focus.
        if let Some(first) = nodes.iter().find(|n| n.id == wanted) {
            let role_ok = match wanted {
                "power:cancel" => first.role == AccessRole::Button,
                _ => first.role == AccessRole::TextField,
            };
            if first.focusable && role_ok && (wanted != "power:cancel" || first.enabled) {
                return Some(wanted.to_string());
            }
        }
    }
    // Empty/duplicate ids are never a focus target, matching
    // next_focus.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    nodes
        .iter()
        .filter(|n| n.focusable && !n.id.is_empty() && n.id != "power:confirm")
        .find(|n| seen.insert(n.id.as_str()))
        .map(|n| n.id.clone())
}

/// Next focusable node id after `current`, wrapping at both
/// ends. An unknown or non-focusable `current` starts from the
/// first (or last, moving backwards) focusable node. `None`
/// when nothing is focusable. The scan is capped and
/// duplicate detection is a hash set, so a hostile node list
/// cannot make focus movement quadratic or unbounded.
pub fn next_focus(nodes: &[AccessNode], current: Option<&str>, forward: bool) -> Option<String> {
    // Duplicate ids collapse to their first occurrence and
    // empty ids are never a target (proof15, mirroring
    // crabby-lock): stepping from "a" must reach the next
    // distinct node, not land on the second "a" and trap
    // keyboard focus.
    let mut seen: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(nodes.len().min(MAX_FOCUS_NODES));
    let mut focusable: Vec<&AccessNode> = nodes
        .iter()
        .take(MAX_FOCUS_NODES)
        .filter(|n| n.focusable && !n.id.is_empty())
        .filter(|n| seen.insert(n.id.as_str()))
        .collect();
    // Modal containment: while a dialog marker is focusable,
    // focus cycles only within that dialog, even if a
    // forged/stale list also marks background nodes
    // focusable behind it.
    if focusable.iter().any(|n| n.id == "power:confirm") {
        focusable.retain(|n| matches!(n.id.as_str(), "power:cancel" | "power:confirm"));
    } else if focusable.iter().any(|n| n.id == "power:ok") {
        focusable.retain(|n| n.id == "power:ok");
    } else if focusable.iter().any(|n| n.id == "signout") {
        focusable.retain(|n| n.id == "signout");
    }
    if focusable.is_empty() {
        return None;
    }
    let pos = current.and_then(|id| focusable.iter().position(|n| n.id == id));
    // Stepping from nowhere must never land on power:confirm
    // (Enter = shutdown): prefer the modal's safe button.
    let safe_start = ["power:cancel", "power:ok", "signout"]
        .iter()
        .find_map(|wanted| focusable.iter().position(|n| n.id == *wanted))
        .or_else(|| focusable.iter().position(|n| n.id != "power:confirm"));
    let idx = match (pos, forward) {
        (Some(i), true) => (i + 1) % focusable.len(),
        (Some(0), false) => focusable.len() - 1,
        (Some(i), false) => i - 1,
        (None, true) => safe_start.unwrap_or(0),
        (None, false) => {
            if focusable.iter().any(|n| n.id == "power:confirm") {
                safe_start.unwrap_or(focusable.len() - 1)
            } else {
                focusable.len() - 1
            }
        }
    };
    Some(focusable[idx].id.clone())
}

// ---------- validation diagnostics ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

impl DiagnosticSeverity {
    pub fn label(self) -> &'static str {
        match self {
            DiagnosticSeverity::Error => "error",
            DiagnosticSeverity::Warning => "warning",
            DiagnosticSeverity::Info => "info",
        }
    }
}

/// One validation finding. `code` is stable for tests/agents;
/// `message` is human text and contains no usernames, uids,
/// shells or session exec lines.
#[derive(Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: &'static str,
    pub message: String,
}

/// Debug re-redacts the message (public field, hand-built
/// diagnostics included); severity/code are static shapes.
impl std::fmt::Debug for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Diagnostic")
            .field("severity", &self.severity)
            .field("code", &self.code)
            .field("message", &sanitize_redacted(&self.message, 256))
            .finish()
    }
}

fn diag(severity: DiagnosticSeverity, code: &'static str, message: String) -> Diagnostic {
    Diagnostic {
        severity,
        code,
        message,
    }
}

/// Validate greeter state the way a shell health check would:
/// selection bounds, duplicate readout entries, sample-data
/// use, unsanitised labels, lockout and pending power
/// confirmation. Read-only; never mutates the controller.
/// Scans cover the readout well past the tree caps but
/// short-circuit at a hard cap (`diagnostics-truncated`)
/// rather than walking a hostile unbounded readout.
pub fn diagnose(
    controller: &GreeterController,
    locale: &LocalePicker,
    power: &PowerMenu,
    now_unix: i64,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if controller.users.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-users",
            "No login users are available to select".into(),
        ));
    } else if controller.selected_user >= controller.users.len() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "selected-user-out-of-range",
            "Selected user index is out of range".into(),
        ));
    }
    if controller.sessions.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-sessions",
            "No desktop sessions are available to select".into(),
        ));
    } else if controller.selected_session >= controller.sessions.len() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "selected-session-out-of-range",
            "Selected session index is out of range".into(),
        ));
    }
    // Duplicate/label scans run over the whole plausible
    // readout (proof19/proof21: stopping at the tree cap
    // diagnosed faults past it as clean) but stop at the
    // hard diagnose caps.
    let users = &controller.users[..controller.users.len().min(MAX_DIAGNOSE_USERS)];
    let sessions = &controller.sessions[..controller.sessions.len().min(MAX_DIAGNOSE_SESSIONS)];
    if controller.users.len() > MAX_DIAGNOSE_USERS
        || controller.sessions.len() > MAX_DIAGNOSE_SESSIONS
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "diagnostics-truncated",
            "Readout exceeds the diagnostics scan cap; checks past the cap were skipped".into(),
        ));
    }
    let mut seen_users: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut seen_uids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for user in users {
        if user.username.len() <= 256 && !seen_users.insert(user.username.as_str()) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-username",
                "User readout contains a duplicate username".into(),
            ));
            break;
        }
    }
    for user in users {
        if !seen_uids.insert(user.uid) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-uid",
                "User readout contains two accounts with the same uid".into(),
            ));
            break;
        }
    }
    if users.iter().any(|u| !valid_identity(&u.username)) {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-username",
            "User readout contains an empty or control/format-character username".into(),
        ));
    }
    let mut seen_sessions: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for session in sessions {
        if session.id.len() <= 256 && !seen_sessions.insert(session.id.as_str()) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-session-id",
                "Session readout contains a duplicate session id".into(),
            ));
            break;
        }
    }
    if sessions.iter().any(|s| !valid_identity(&s.id)) {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-session-id",
            "Session readout contains an empty or control/format-character session id".into(),
        ));
    }
    if users.iter().any(|u| u.sample) {
        out.push(diag(
            DiagnosticSeverity::Info,
            "sample-users",
            "Sample users are in use, not a real account readout".into(),
        ));
    }
    if sessions.iter().any(|s| s.is_sample()) {
        out.push(diag(
            DiagnosticSeverity::Info,
            "sample-sessions",
            "Sample sessions are in use, not discovered desktop files".into(),
        ));
    }
    if controller.users.len() > MAX_TREE_USERS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "too-many-users",
            "User readout exceeds the greeter tree cap".into(),
        ));
    }
    if controller.sessions.len() > MAX_TREE_SESSIONS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "too-many-sessions",
            "Session readout exceeds the greeter tree cap".into(),
        ));
    }
    if users
        .iter()
        .any(|u| !is_clean_label(&u.display_name, MAX_LABEL_CHARS))
        || sessions
            .iter()
            .any(|s| !is_clean_label(&s.name, MAX_LABEL_CHARS))
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "unsanitised-label",
            "A user or session label needed sanitising before display".into(),
        ));
    }
    // Post-sanitisation label identity: two distinct raw
    // labels that sanitise to the same announced text (or to
    // nothing) are indistinguishable on the greeter and to a
    // screen reader, however clean each raw string looked.
    let mut seen_labels: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut empty_label = false;
    let mut duplicate_label = false;
    for user in users {
        let label = sanitize_redacted(&user.display_name, MAX_LABEL_CHARS);
        if label.is_empty() {
            empty_label = true;
        } else if !seen_labels.insert(label) {
            duplicate_label = true;
        }
        if empty_label && duplicate_label {
            break;
        }
    }
    if empty_label {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "empty-display-label",
            "A user display name is empty after sanitising".into(),
        ));
    }
    if duplicate_label {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "duplicate-display-label",
            "Two user display names are identical after sanitising".into(),
        ));
    }
    let mut seen_labels: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut empty_label = false;
    let mut duplicate_label = false;
    for session in sessions {
        let label = sanitize_redacted(&session.name, MAX_LABEL_CHARS);
        if label.is_empty() {
            empty_label = true;
        } else if !seen_labels.insert(label) {
            duplicate_label = true;
        }
        if empty_label && duplicate_label {
            break;
        }
    }
    if empty_label {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "empty-session-label",
            "A session name is empty after sanitising".into(),
        ));
    }
    if duplicate_label {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "duplicate-session-label",
            "Two session names are identical after sanitising".into(),
        ));
    }
    if locale.locale >= crate::model::LOCALES.len()
        || locale.keyboard >= crate::model::KEYBOARDS.len()
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "locale-index-out-of-range",
            // Matches LocalePicker: a forged index falls back
            // to the default (and cycles from there), it is
            // never clamped onto an unrelated real locale.
            "Locale/keyboard index is out of range and falls back to the default".into(),
        ));
    }
    // The selected target itself would refuse sign-in:
    // that is an error, not a warning, so is_healthy cannot
    // be true for a greeter that refuses every sign-in.
    // (Lockout/family are transient and reported below.)
    if let Some(reason) = controller.signin_blocked_reason(now_unix) {
        if !reason.starts_with("locked out")
            && !reason.starts_with("family limits")
            // Normal/transient states are not unhealthy
            // (login7): signed-in demo, and a stale/desynced
            // entry the user fixes by retyping.
            && reason != "already signed in (demo)"
            && !reason.starts_with("credential")
            && controller.current_user().is_some()
            && controller.current_session().is_some()
        {
            out.push(diag(
                DiagnosticSeverity::Error,
                "selected-target-blocked",
                format!("Selected user/session cannot sign in: {reason}"),
            ));
        }
    }
    match controller.feedback(now_unix) {
        EntryFeedback::LockedOut { remaining_secs } => out.push(diag(
            DiagnosticSeverity::Warning,
            "lockout-active",
            format!("Selected user is locked out for {remaining_secs} more seconds"),
        )),
        EntryFeedback::WrongEntry { failures, .. } => out.push(diag(
            DiagnosticSeverity::Info,
            "recent-failures",
            format!("Selected user has {failures} consecutive failed attempt(s)"),
        )),
        EntryFeedback::Ready => {}
    }
    // A credential sitting in the field behind a modal
    // dialog (or after demo sign-in) is residue the binary
    // wipes on those transitions; flag a state that has it.
    if controller.entry_present()
        && (controller.phase == GreeterPhase::SignedInDemo
            || matches!(
                power.phase,
                PowerPhase::Confirming(_) | PowerPhase::PlannedNotExecuted(_)
            ))
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "entry-present-while-modal",
            "A credential entry is present behind a modal dialog".into(),
        ));
    }
    if power.confirmation_pending(now_unix) {
        out.push(diag(
            DiagnosticSeverity::Info,
            "power-confirmation-pending",
            if controller.secure_entry_enabled() {
                "A power action is awaiting confirmation (greetd mode: confirming asks logind)"
                    .into()
            } else {
                "A power action is awaiting confirmation (plan only, never executed)".into()
            },
        ));
    }
    out
}

/// True when no error-severity diagnostic is present.
pub fn is_healthy(diagnostics: &[Diagnostic]) -> bool {
    !diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_spoof_blocks_not_clean_labels() {
        for c in ['\u{180b}', '\u{fff9}', '\u{1bca0}', '\u{1d173}', '\u{206a}'] {
            assert!(!is_clean_label(&format!("a{c}b"), 80), "{c:?}");
        }
    }
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    fn controller() -> GreeterController {
        GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into())
    }

    #[test]
    fn sanitize_strips_hostile_label_characters() {
        assert_eq!(
            sanitize_display_text("  Roshan\tKumar\n", 80),
            "Roshan Kumar"
        );
        assert_eq!(
            sanitize_display_text("a\u{202E}b\u{200B}c\u{1B}[31m", 80),
            "abc[31m"
        );
        assert_eq!(sanitize_display_text("\u{FEFF}\u{2066}x\u{2069}", 80), "x");
        let long = "x".repeat(200);
        let capped = sanitize_display_text(&long, 10);
        assert_eq!(capped.chars().count(), 10);
        assert!(capped.ends_with('…'));
        assert_eq!(sanitize_display_text("anything", 0), "");
        assert!(is_clean_label("Crabby Shell", 80));
        assert!(!is_clean_label("a\u{202E}b", 80));
        assert!(!is_clean_label("two  spaces", 80));
    }

    #[test]
    fn sanitize_scan_is_bounded_and_format_chars_stripped() {
        // Invisible format characters beyond the classic bidi
        // set must not survive into a label.
        assert_eq!(
            sanitize_display_text("a\u{2060}b\u{00ad}c\u{180e}d\u{fe0f}e\u{e0041}f", 80),
            "abcdef"
        );
        // Scanning stops at a fixed bound: a hostile prefix of
        // stripped characters cannot make the sanitiser walk
        // an unbounded string looking for real text.
        let hostile = format!("{}x", "\u{202e}".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "");
        let hostile = format!("{}x", " ".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "");
    }

    #[test]
    fn tree_and_diagnostics_bound_hostile_readout_size() {
        let users: Vec<crate::model::LoginUser> = (0..5000)
            .map(|i| {
                crate::model::LoginUser::new(
                    format!("user{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let sessions: Vec<crate::model::DesktopSession> = (0..5000)
            .map(|i| {
                crate::model::DesktopSession::sample(
                    &format!("s{i}"),
                    &format!("Session {i}"),
                    crate::model::SessionKind::Wayland,
                )
            })
            .collect();
        let c = GreeterController::new(users, sessions, "s".into(), "s".into());
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert!(tree.len() < 800, "tree bounded: {}", tree.len());
    }

    #[test]
    fn tree_order_focus_and_credential_privacy() {
        let mut c = controller();
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert_eq!(nodes[0].id, "status:greeter");
        assert!(!nodes[0].focusable);
        let credential = nodes.iter().find(|n| n.id == "credential").unwrap();
        assert_eq!(credential.value, "entered");
        // Exact entry length never appears in the tree.
        assert!(!format!("{nodes:?}").contains("6 characters"));
        assert_eq!(initial_focus(&nodes).as_deref(), Some("credential"));
        // Focus walks focusable nodes only and wraps.
        let first = next_focus(&nodes, None, true).unwrap();
        assert_eq!(first, "user:0");
        let last = next_focus(&nodes, Some(&first), false).unwrap();
        assert_eq!(last, "power:shut-down");
        assert_eq!(next_focus(&nodes, Some(&last), true).unwrap(), first);
        assert_eq!(next_focus(&[], None, true), None);
        // Sign-in enabled only with a submittable entry.
        let sign_in = nodes.iter().find(|n| n.id == "sign-in").unwrap();
        assert!(sign_in.enabled);
        c.entry.clear();
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert!(!nodes.iter().find(|n| n.id == "sign-in").unwrap().enabled);
    }

    #[test]
    fn power_confirmation_is_modal_in_tree() {
        let c = controller();
        let mut power = PowerMenu::default();
        power.other_sessions = 2;
        power.request_at(PowerAction::ShutDown, 1_000);
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &power,
            1_000,
        );
        assert!(nodes.iter().any(|n| n.id == "power:confirm"));
        assert!(!nodes.iter().any(|n| n.id == "power:sleep"));
        let confirm = nodes.iter().find(|n| n.id == "power:confirm").unwrap();
        assert!(confirm.detail.contains("2 other"));
        // Safe default focus is Cancel, not the destructive button.
        assert_eq!(initial_focus(&nodes).as_deref(), Some("power:cancel"));
        assert!(confirm.announcement().contains("Shut down now"));
    }

    #[test]
    fn diagnostics_flag_broken_and_sample_state() {
        let mut c = controller();
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 1_000);
        assert!(is_healthy(&diags));
        assert!(diags.iter().any(|d| d.code == "sample-users"));
        c.selected_user = 99;
        c.users.push(c.users[0].clone());
        let diags = diagnose(
            &c,
            &LocalePicker {
                locale: 99,
                keyboard: 0,
            },
            &PowerMenu::default(),
            1_000,
        );
        assert!(!is_healthy(&diags));
        for code in [
            "selected-user-out-of-range",
            "duplicate-username",
            "duplicate-uid",
            "locale-index-out-of-range",
        ] {
            assert!(diags.iter().any(|d| d.code == code), "missing {code}");
        }
        let empty = GreeterController::new(vec![], vec![], "s".into(), "s".into());
        let diags = diagnose(
            &empty,
            &LocalePicker::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert!(diags.iter().any(|d| d.code == "no-users"));
        assert!(diags.iter().any(|d| d.code == "no-sessions"));
        // Diagnostics never carry account identifiers.
        assert!(!format!("{diags:?}").contains("roshan"));
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_sanitize_invisible_operators() {
        assert_eq!(
            sanitize_display_text("a\u{2061}b\u{2064}c\u{2800}d\u{fff9}e\u{206a}f", 80),
            "abcdef"
        );
        assert!(!is_clean_label("a\u{2800}b", 80));
    }
    #[test]
    fn proof93_sanitize_extended_format_set() {
        assert_eq!(
            sanitize_display_text("a\u{180b}b\u{1bca0}c\u{1d173}d\u{e0000}e", 80),
            "abcde"
        );
        assert!(!is_clean_label("a\u{180c}b", 80));
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;
    #[test]
    fn proof6_invisible_operators_are_stripped() {
        assert_eq!(
            sanitize_display_text("Ros\u{2061}han\u{206a}\u{2064}", 64),
            "Roshan"
        );
        assert!(!is_clean_label("Ros\u{2061}han", 64));
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    fn node(id: &str) -> AccessNode {
        AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        }
    }
    #[test]
    fn proof15_next_focus_skips_duplicate_and_empty_ids() {
        // Duplicate ids are one focus target: forward from
        // "a" must reach "b", not land on "a" again and trap
        // keyboard focus. Empty ids are never a target.
        let dup = [node("a"), node("a"), node("b")];
        assert_eq!(next_focus(&dup, Some("a"), true).as_deref(), Some("b"));
        let empty_mid = [node("a"), node(""), node("b")];
        assert_eq!(
            next_focus(&empty_mid, Some("a"), true).as_deref(),
            Some("b")
        );
        let empty_first = [node(""), node("b")];
        assert_eq!(next_focus(&empty_first, None, true).as_deref(), Some("b"));
        let empty_back = [node("b"), node(""), node("a")];
        assert_eq!(
            next_focus(&empty_back, Some("a"), false).as_deref(),
            Some("b")
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};

    #[test]
    fn proof19_diagnose_duplicate_beyond_tree_cap_is_reported() {
        // Duplicate checks stopped at the tree cap, so a
        // duplicate username past it diagnosed clean.
        let mut users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        users.push(LoginUser::new(
            "user0",
            "User Zero Again",
            9999,
            "/bin/bash",
            "",
            false,
        ));
        let controller =
            GreeterController::new(users, sample_sessions(), "test".into(), "test".into());
        let diags = diagnose(
            &controller,
            &LocalePicker::default(),
            &PowerMenu::default(),
            0,
        );
        assert!(
            diags.iter().any(|d| d.code == "duplicate-username"),
            "duplicate past cap not reported: {diags:?}"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    use crate::model::{
        sample_sessions, sample_users, AccessibilitySettings, LocalePicker, PowerAction, PowerMenu,
    };
    #[test]
    fn proof20_expired_power_confirmation_not_modal_in_tree() {
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::ShutDown, 0);
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &power,
            1_000,
        );
        assert!(
            !nodes.iter().any(|n| n.id == "power:confirm"),
            "expired confirmation still modal"
        );
        assert!(nodes.iter().any(|n| n.id == "power:shut-down"));
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};
    #[test]
    fn proof21_diagnose_unsanitised_label_past_tree_cap_flagged() {
        let mut users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("u{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        users[599].display_name = "Evil\u{202e}Name".into();
        let c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 1_000);
        assert!(
            diags
                .iter()
                .any(|d| d.code == "unsanitised-label" || d.code == "too-many-users"),
            "hostile label past the 512 cap diagnosed clean: {diags:?}"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_tag_and_format_holes_are_not_clean_labels() {
        for c in ['\u{e0000}', '\u{2065}', '\u{fff0}', '\u{e0080}'] {
            let label = format!("a{c}b");
            assert!(!is_clean_label(&label, 80), "U+{:04X} clean", c as u32);
            assert_eq!(sanitize_display_text(&label, 80), "ab");
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_sanitise_truncation_through_space_is_marked() {
        assert_eq!(sanitize_display_text("ab c", 2), "a\u{2026}");
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, DesktopSession, LoginUser, PowerAction};

    fn controller() -> GreeterController {
        GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into())
    }

    #[test]
    fn sanitiser_strips_remaining_cf_and_marks_scan_truncation() {
        for c in [
            '\u{600}',
            '\u{605}',
            '\u{6dd}',
            '\u{70f}',
            '\u{890}',
            '\u{891}',
            '\u{8e2}',
            '\u{110bd}',
            '\u{110cd}',
            '\u{e0080}',
            '\u{e0fff}',
        ] {
            assert_eq!(
                sanitize_display_text(&format!("a{c}b"), 80),
                "ab",
                "U+{:04X} survived sanitising",
                c as u32
            );
            assert!(!is_clean_label(&format!("a{c}b"), 80));
        }
        // Scan-cap truncation of recovered text is marked.
        let long = format!("abc{}", " ".repeat(100_000));
        assert_eq!(sanitize_display_text(&long, 80), "abc\u{2026}");
        let long = format!("abc{}", "\u{202e}".repeat(100_000));
        assert_eq!(sanitize_display_text(&long, 80), "abc\u{2026}");
        // Nothing recovered: still empty, no bare ellipsis.
        assert_eq!(sanitize_display_text(&" ".repeat(100_000), 80), "");
        // is_clean_label is a bounded scan.
        assert!(!is_clean_label(&"x".repeat(1_000_000), 80));
        assert!(is_clean_label("Crabby Shell", 80));
    }

    #[test]
    fn modal_confirmation_disables_background_nodes() {
        let c = controller();
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::ShutDown, 1_000);
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &power,
            1_000,
        );
        for n in &nodes {
            if n.id.starts_with("power:") {
                assert!(n.enabled && n.focusable, "{} not live", n.id);
            } else {
                assert!(!n.enabled && !n.focusable, "background {} live", n.id);
            }
        }
        assert_eq!(initial_focus(&nodes).as_deref(), Some("power:cancel"));
        // Expired / deadline-less confirmations are not modal.
        for power in [
            {
                let mut p = PowerMenu::default();
                p.request_at(PowerAction::ShutDown, 0);
                p
            },
            {
                let mut p = PowerMenu::default();
                p.request(PowerAction::ShutDown);
                p
            },
        ] {
            let nodes = accessibility_tree(
                &c,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            );
            assert!(!nodes.iter().any(|n| n.id == "power:confirm"));
            assert!(
                nodes
                    .iter()
                    .find(|n| n.id == "credential")
                    .unwrap()
                    .focusable
            );
        }
    }

    #[test]
    fn selected_beyond_cap_included_with_truncation_node() {
        let users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let sessions: Vec<DesktopSession> = (0..200)
            .map(|i| {
                DesktopSession::sample(
                    &format!("s{i}"),
                    &format!("Session {i}"),
                    crate::model::SessionKind::Wayland,
                )
            })
            .collect();
        let mut c = GreeterController::new(users, sessions, "s".into(), "s".into());
        c.selected_user = 599;
        c.selected_session = 199;
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        let sel_user = nodes.iter().find(|n| n.id == "user:599").unwrap();
        assert_eq!(sel_user.value, "selected");
        assert_eq!(sel_user.label, "User 599");
        let sel_session = nodes.iter().find(|n| n.id == "session:199").unwrap();
        assert_eq!(sel_session.value, "selected");
        assert!(nodes.iter().any(|n| n.id == "users:truncated"));
        assert!(nodes.iter().any(|n| n.id == "sessions:truncated"));
        assert!(nodes.len() < 800, "tree bounded: {}", nodes.len());
    }

    #[test]
    fn diagnose_post_sanitisation_labels_and_hard_cap() {
        let users = vec![
            LoginUser::new("a", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("b", "Alice\u{202e}", 1001, "/bin/bash", "", false),
            LoginUser::new("c", "\u{200b} \u{202e}", 1002, "/bin/bash", "", false),
            LoginUser::new("d\u{200b}", "Dave", 1003, "/bin/bash", "", false),
        ];
        let sessions = vec![
            DesktopSession::sample("s1", "GNOME", crate::model::SessionKind::Wayland),
            DesktopSession::sample("s2", "GNOME\u{2060}", crate::model::SessionKind::Wayland),
            DesktopSession::sample("s3", "", crate::model::SessionKind::Wayland),
        ];
        let c = GreeterController::new(users, sessions, "s".into(), "s".into());
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 0);
        for code in [
            "duplicate-display-label",
            "empty-display-label",
            "duplicate-session-label",
            "empty-session-label",
            "invalid-username",
        ] {
            assert!(
                diags.iter().any(|d| d.code == code),
                "missing {code}: {diags:?}"
            );
        }
        // Past the hard cap the scan short-circuits and says so.
        let users: Vec<LoginUser> = (0..(MAX_DIAGNOSE_USERS + 100))
            .map(|i| {
                LoginUser::new(
                    format!("u{i}"),
                    format!("User {i}"),
                    i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 0);
        assert!(diags.iter().any(|d| d.code == "diagnostics-truncated"));
        assert!(diags.iter().any(|d| d.code == "too-many-users"));
    }

    #[test]
    fn announcement_sanitises_forged_node_and_preview_labelling() {
        let forged = AccessNode {
            id: "x".into(),
            role: AccessRole::Button,
            label: "Evil\u{202e}\u{1b}[31m".into(),
            value: "a\u{200b}b".into(),
            detail: "line1\nline2".into(),
            enabled: true,
            focusable: true,
        };
        let ann = forged.announcement();
        assert!(!ann.contains('\u{202e}') && !ann.contains('\u{1b}') && !ann.contains('\n'));
        // Preview vs greetd sign-in labelling.
        let mut c = controller();
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            0,
        );
        assert!(nodes
            .iter()
            .find(|n| n.id == "sign-in")
            .unwrap()
            .detail
            .contains("Preview only"));
        c.enable_secure_entry();
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            0,
        );
        let detail = &nodes.iter().find(|n| n.id == "sign-in").unwrap().detail;
        assert!(detail.contains("greetd"), "{detail}");
        assert!(!detail.contains("Preview only"));
    }

    #[test]
    fn locale_diagnose_wording_matches_fallback() {
        let c = controller();
        let diags = diagnose(
            &c,
            &LocalePicker {
                locale: 99,
                keyboard: 0,
            },
            &PowerMenu::default(),
            0,
        );
        let d = diags
            .iter()
            .find(|d| d.code == "locale-index-out-of-range")
            .unwrap();
        assert!(
            d.message.contains("falls back to the default"),
            "{}",
            d.message
        );
        assert!(!d.message.contains("clamped"));
    }

    #[test]
    fn login4_sanitiser_strips_format_spoof() {
        for c in ['\u{fdd0}', '\u{fffe}', '\u{13441}'] {
            let s = format!("a{c}b");
            assert_eq!(sanitize_display_text(&s, 32), "ab");
            assert!(!is_clean_label(&s, 32));
        }
    }
}

#[cfg(test)]
mod login5_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn login5_duplicate_long_labels_keep_suffix() {
        let name = "A".repeat(80);
        let users = vec![
            LoginUser::new("alice", name.clone(), 1000, "/bin/bash", "", false),
            LoginUser::new("bob", name, 1001, "/bin/bash", "", false),
        ];
        let controller = GreeterController::new(users, vec![], "s".into(), "s".into());
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            0,
        );
        let labels: Vec<&str> = nodes
            .iter()
            .filter(|n| n.id.starts_with("user:"))
            .map(|n| n.label.as_str())
            .collect();
        assert_eq!(labels.len(), 2);
        assert_ne!(labels[0], labels[1], "{labels:?}");
        assert!(labels[0].ends_with("(1)") && labels[1].ends_with("(2)"));
    }

    #[test]
    fn login5_selected_beyond_cap_duplicate_suffixed() {
        let mut users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}"),
                    if i == 0 || i == 599 {
                        "Same".into()
                    } else {
                        format!("User {i}")
                    },
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        users[599].display_name = "Same".into();
        let mut controller = GreeterController::new(
            users,
            vec![DesktopSession::sample("s", "S", SessionKind::Wayland)],
            "s".into(),
            "s".into(),
        );
        controller.selected_user = 599;
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            0,
        );
        let same: Vec<&str> = nodes
            .iter()
            .filter(|n| n.label.starts_with("Same"))
            .map(|n| n.label.as_str())
            .collect();
        assert_eq!(same.len(), 2, "{same:?}");
        assert_ne!(same[0], same[1]);
    }
}

#[cfg(test)]
mod login6_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};
    #[test]
    fn login6_tree_announcement_no_username() {
        let users = vec![
            LoginUser::new("alice2", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("alice3", "Alice", 1001, "/bin/bash", "", false),
        ];
        let mut c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        c.select_user(0);
        assert!(
            c.announcement.contains("alice2"),
            "local announcement disambiguates"
        );
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("alice2"),
            "agent tree leaked username"
        );
    }
}

#[cfg(test)]
mod login7_tests {
    use super::*;
    use crate::model::{sample_sessions, DesktopSession, LoginUser, SessionKind};
    #[test]
    fn login7_tree_announcement_crafted_names() {
        let users = vec![
            LoginUser::new("alice2", "Alice (x). y", 1000, "/bin/bash", "", false),
            LoginUser::new("alice3", "Alice (x). y", 1001, "/bin/bash", "", false),
        ];
        let sessions = vec![
            DesktopSession::sample("gnome-secret-id", "GNOME", SessionKind::Wayland),
            DesktopSession::sample("gnome-other-id", "GNOME", SessionKind::Wayland),
        ];
        let mut c = GreeterController::new(users, sessions, "s".into(), "s".into());
        c.select_user(0);
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("alice2"),
            "crafted display name leaked username"
        );
        c.select_session(0);
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("gnome-secret-id"),
            "session announcement leaked session id"
        );
    }
    #[test]
    fn login7_initial_focus_never_power_confirm() {
        let mk = |id: &str, enabled: bool| AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled,
            focusable: true,
        };
        assert_eq!(
            initial_focus(&[mk("power:confirm", true), mk("power:cancel", false)]),
            None
        );
        assert_eq!(
            initial_focus(&[mk("power:confirm", true), mk("power:cancel", true)]),
            Some("power:cancel".to_string())
        );
    }
    #[test]
    fn login7_signed_in_demo_is_healthy() {
        let mut c = GreeterController::new(
            crate::model::sample_users(),
            sample_sessions(),
            "s".into(),
            "s".into(),
        );
        c.phase = crate::model::GreeterPhase::SignedInDemo;
        let d = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 100);
        assert!(
            !d.iter().any(|x| x.code == "selected-target-blocked"),
            "{d:?}"
        );
    }
}

#[cfg(test)]
mod login8_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    fn controller() -> GreeterController {
        GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into())
    }
    fn tree(c: &GreeterController, power: &PowerMenu) -> Vec<AccessNode> {
        accessibility_tree(
            c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            power,
            1_000,
        )
    }

    #[test]
    fn login8_sanitiser_caps_and_spoof_kit() {
        assert_eq!(sanitize_display_text("abc", 0), "");
        assert_eq!(sanitize_display_text("\u{E000}\u{F8FF}ab", 80), "ab");
        assert!(!is_clean_label("\u{E000}ab", 80));
        // Leading combining mark has no base; stacked marks cap at two.
        assert_eq!(sanitize_display_text("\u{0301}ab", 80), "ab");
        assert_eq!(
            sanitize_display_text("a\u{0301}\u{0302}\u{0303}\u{0304}b", 80),
            "a\u{0301}\u{0302}b"
        );
        // Line separator separates, never glues.
        assert_eq!(sanitize_display_text("a\u{2028}b", 80), "a b");
    }

    #[test]
    fn login8_announcement_empty_parts() {
        let n = AccessNode {
            id: "x".into(),
            role: AccessRole::Button,
            label: String::new(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        };
        assert_eq!(n.announcement(), "Unlabelled, button");
    }

    #[test]
    fn login8_planned_and_signed_in_are_modal_in_tree() {
        let c = controller();
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::ShutDown, 1_000);
        assert!(power.confirm_at(1_000).is_some());
        let nodes = tree(&c, &power);
        assert!(nodes.iter().any(|n| n.id == "power:ok" && n.focusable));
        assert!(nodes
            .iter()
            .filter(|n| n.id.starts_with("user:"))
            .all(|n| !n.enabled && !n.focusable));
        assert_eq!(initial_focus(&nodes).as_deref(), Some("power:ok"));

        let mut c = controller();
        c.phase = GreeterPhase::SignedInDemo;
        let nodes = tree(&c, &PowerMenu::default());
        assert!(nodes.iter().any(|n| n.id == "signout" && n.focusable));
        assert!(!nodes.iter().any(|n| n.id == "power:sleep"));
        assert!(nodes
            .iter()
            .filter(|n| n.id.starts_with("session:"))
            .all(|n| !n.enabled && !n.focusable));
        assert_eq!(initial_focus(&nodes).as_deref(), Some("signout"));
    }

    #[test]
    fn login8_focus_from_nowhere_never_confirms_power() {
        let c = controller();
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::ShutDown, 1_000);
        let nodes = tree(&c, &power);
        let cancel = nodes.iter().position(|n| n.id == "power:cancel").unwrap();
        let confirm = nodes.iter().position(|n| n.id == "power:confirm").unwrap();
        assert!(cancel < confirm, "cancel must precede confirm");
        assert_eq!(
            next_focus(&nodes, None, true).as_deref(),
            Some("power:cancel")
        );
        assert_eq!(
            next_focus(&nodes, None, false).as_deref(),
            Some("power:cancel")
        );
        // Even a forged confirm-first list starts safe.
        let mk = |id: &str| AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        };
        let forged = [mk("power:confirm"), mk("power:cancel")];
        assert_eq!(
            next_focus(&forged, None, true).as_deref(),
            Some("power:cancel")
        );
        assert_eq!(
            next_focus(&forged, None, false).as_deref(),
            Some("power:cancel")
        );
    }

    #[test]
    fn login8_greetd_sign_in_ready_with_empty_entry() {
        // Real (non-sample) readout: Sign in with an empty
        // entry requests the PAM prompt, so the node is
        // ready/enabled, not "enter a credential first".
        let users = vec![crate::model::LoginUser::new(
            "alice",
            "Alice",
            1000,
            "/bin/bash",
            "",
            false,
        )];
        let sessions = vec![crate::model::DesktopSession {
            id: "gnome".into(),
            name: "GNOME".into(),
            kind: crate::model::SessionKind::Wayland,
            exec: "gnome-session".into(),
            source: "/usr/share/wayland-sessions/gnome.desktop".into(),
        }];
        let mut c = GreeterController::new(users, sessions, "s".into(), "s".into());
        c.enable_secure_entry();
        let nodes = tree(&c, &PowerMenu::default());
        let sign_in = nodes.iter().find(|n| n.id == "sign-in").unwrap();
        assert_eq!(sign_in.value, "ready");
        assert!(sign_in.enabled);
    }

    #[test]
    fn login8_diagnose_entry_behind_modal() {
        let mut c = controller();
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        c.phase = GreeterPhase::SignedInDemo;
        let d = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 1_000);
        assert!(
            d.iter().any(|x| x.code == "entry-present-while-modal"),
            "{d:?}"
        );
    }
}

#[cfg(test)]
mod login9_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn login9_tree_announcement_fallback_identity_redacted() {
        // Empty display name: the local announcement falls
        // back to the username; the agent tree must not.
        let users = vec![LoginUser::new("alice2", "", 1000, "/bin/bash", "", false)];
        let sessions = vec![DesktopSession::sample(
            "gnome-secret-id",
            "",
            SessionKind::Wayland,
        )];
        let mut c = GreeterController::new(users, sessions, "s".into(), "s".into());
        c.select_user(0);
        assert!(c.announcement.contains("alice2"), "{}", c.announcement);
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("alice2"),
            "fallback username leaked: {tree:?}"
        );
        // Empty session name: fallback is the session id.
        c.select_session(0);
        assert!(
            c.announcement.contains("gnome-secret-id"),
            "{}",
            c.announcement
        );
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("gnome-secret-id"),
            "fallback session id leaked: {tree:?}"
        );
        // A PAM-style prompt naming the user is redacted
        // before the node cap, token-exact.
        c.announcement = "Password for alice2:".into();
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(!format!("{tree:?}").contains("alice2"), "{tree:?}");
        assert_eq!(
            replace_identity_token("alice2x alice2", "alice2", "selected user"),
            "alice2x selected user"
        );
    }

    #[test]
    fn login9_disambiguated_labels_do_not_collide_with_literals() {
        let users = vec![
            LoginUser::new("a", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("b", "Alice", 1001, "/bin/bash", "", false),
            LoginUser::new("c", "Alice (1)", 1002, "/bin/bash", "", false),
            LoginUser::new("d", "", 1003, "/bin/bash", "", false),
            LoginUser::new("e", "User 4", 1004, "/bin/bash", "", false),
        ];
        let c = GreeterController::new(users, vec![], "s".into(), "s".into());
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        let labels: Vec<&str> = tree
            .iter()
            .filter(|n| n.id.starts_with("user:"))
            .map(|n| n.label.as_str())
            .collect();
        let unique: std::collections::HashSet<&str> = labels.iter().copied().collect();
        assert_eq!(labels.len(), unique.len(), "duplicate labels: {labels:?}");
    }

    #[test]
    fn login9_next_focus_modal_containment() {
        let mk = |id: &str| AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        };
        // Forged/stale list: background focusable behind a
        // live power confirmation. Focus cycles only within
        // the dialog.
        let nodes = [
            mk("user:0"),
            mk("power:cancel"),
            mk("power:confirm"),
            mk("sign-in"),
        ];
        assert_eq!(
            next_focus(&nodes, Some("power:confirm"), true).as_deref(),
            Some("power:cancel")
        );
        assert_eq!(
            next_focus(&nodes, Some("power:cancel"), false).as_deref(),
            Some("power:confirm")
        );
        assert_eq!(
            next_focus(&nodes, Some("user:0"), true).as_deref(),
            Some("power:cancel")
        );
        // Planned-power / signed-in modals contain focus too.
        let nodes = [mk("user:0"), mk("power:ok"), mk("sign-in")];
        assert_eq!(
            next_focus(&nodes, Some("power:ok"), true).as_deref(),
            Some("power:ok")
        );
        let nodes = [mk("user:0"), mk("signout"), mk("sign-in")];
        assert_eq!(
            next_focus(&nodes, Some("signout"), false).as_deref(),
            Some("signout")
        );
    }
}

#[cfg(test)]
mod login_residual_shell_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, PowerMenu, SessionKind};

    #[test]
    fn residual_grammar_userinfo_and_keys() {
        for (input, secret) in [
            ("myPassword=hunter2x", "hunter2x"),
            ("passwordHash=hunter2x", "hunter2x"),
            ("authToken=hunter2x", "hunter2x"),
            ("apiKey=hunter2x", "hunter2x"),
            ("clientSecret=hunter2x", "hunter2x"),
            ("sessionKey=hunter2x", "hunter2x"),
            ("accessKey=hunter2x", "hunter2x"),
            ("csrf=hunter2x", "hunter2x"),
            ("signature=hunter2x", "hunter2x"),
            ("session=abc123def456; theme=dark", "abc123def456"),
            ("PHPSESSID=abc123def456", "abc123def456"),
            ("connect.sid=abc123def456", "abc123def456"),
            ("password%253Dhunter2x", "hunter2x"),
            ("pass%2577ord=hunter2x", "hunter2x"),
            ("password&#61;hunter2x", "hunter2x"),
            ("pass&#119;ord=hunter2x", "hunter2x"),
            ("password&equals;hunter2x", "hunter2x"),
            ("pass\\u0077ord=hunter2x", "hunter2x"),
            ("password\\u003dhunter2x", "hunter2x"),
            ("p\u{430}ssword=hunter2x", "hunter2x"),
            ("p\u{e4}ssword=hunter2x", "hunter2x"),
            (
                "https\u{ff1a}\u{ff0f}\u{ff0f}alice\u{ff1a}hunter2x\u{ff20}example.com",
                "hunter2x",
            ),
            ("alice%3Ahunter2x%40example.com", "alice"),
            ("alice%40example.com", "alice"),
            ("alice\u{ff20}example.com", "alice"),
            ("alice+tag@example.com", "alice"),
            ("alice;hunter2x@example.com", "alice"),
            ("alice|hunter2x@example.com", "alice"),
            ("alice=hunter2x@example.com", "alice"),
            ("https://alice:hunter2x@x@example.com/path", "hunter2x"),
            ("//alice:hunter2x@example.com", "hunter2x"),
            ("Token abc123def456", "abc123def456"),
            ("Negotiate abc123def456", "abc123def456"),
            ("NTLM abc123def456", "abc123def456"),
            ("Bearer=hunter2x", "hunter2x"),
            (
                "Digest: username=\"alicex\", response=\"deadbeefx\"",
                "alicex",
            ),
            (
                "WWW-Authenticate: Basic realm=\"hunterrealmx\"",
                "hunterrealmx",
            ),
            ("ssh-rsa AAAAB3hunterblobx", "AAAAB3hunterblobx"),
            ("passphrase: correct horsebattery staple", "horsebattery"),
            ("password: hunter2x secondwordx", "secondwordx"),
            ("Bearer [redacted] hunter2x", "hunter2x"),
            ("Password hunter2x", "hunter2x"),
            ("password is hunter2x", "hunter2x"),
            ("pass phrase: correct horsebattery", "horsebattery"),
            ("user name = alicex", "alicex"),
            ("~alicex/Documents", "alicex"),
            ("/var/home/alicex/Documents", "alicex"),
            ("C:/Users/alicex/Documents", "alicex"),
            ("<password value=hunter2x/>", "hunter2x"),
            ("--password hunter2x", "hunter2x"),
            ("\"password\" : \"hunter2x\"", "hunter2x"),
            ("api key = hunter2x", "hunter2x"),
        ] {
            let out = sanitize_redacted(input, 80);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
        }
        for label in [
            "Token Ring",
            "Secret Garden",
            "Password entry",
            "Session: GNOME (Wayland)",
        ] {
            assert_eq!(sanitize_redacted(label, 80), label, "{label:?}");
        }
        // Identity display keeps user@domain, still redacts secrets.
        assert_eq!(
            sanitize_identity_display("alice@example.com", 80),
            "alice@example.com"
        );
        assert!(!sanitize_identity_display("alice:hunter2x@example.com", 80).contains("hunter2x"));
    }

    #[test]
    fn residual_redact_before_cap_straddle_and_shrinkage() {
        // Secret straddling the cap: no prefix survives.
        for pad in [60usize, 66, 70, 74] {
            let label = format!("{} alice:hunter2x@example.com", "A".repeat(pad));
            let out = sanitize_redacted(&label, 80);
            assert!(
                !out.contains("alice") && !out.contains("hunter"),
                "pad {pad}: {out:?}"
            );
        }
        // Long secret shrinks, pulling a userinfo whose @
        // sits past the wide scan window into the cap.
        for secret_len in [450usize, 480, 600, 1900] {
            let label = format!(
                "password={} alice:hunter2x@example.com",
                "x".repeat(secret_len)
            );
            let out = sanitize_redacted(&label, 80);
            assert!(
                !out.contains("alice") && !out.contains("hunter"),
                "len {secret_len}: {out:?}"
            );
        }
        // Re-cleaning is idempotent (tree -> facade,
        // status -> render, fit/wrap only narrow).
        let once = sanitize_redacted("password=hunter2x (2)", 80);
        assert_eq!(sanitize_redacted(&once, 80), once);
        assert!(once.contains("(2)"), "{once}");
        let once = sanitize_redacted("Alice\u{2026}", 80);
        assert_eq!(once, "Alice\u{2026}");
    }

    #[test]
    fn residual_tree_redacts_before_cap_and_debug() {
        let display = format!("{} alice:hunter2x@example.com", "A".repeat(66));
        let users = vec![LoginUser::new(
            "alicex",
            &display,
            1000,
            "/bin/bash",
            "",
            false,
        )];
        let sessions = vec![DesktopSession {
            id: "gnome".into(),
            name: format!("{} bobx@example.com", "B".repeat(72)),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome".into(),
            source: "/x".into(),
        }];
        let mut controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        controller.announcement = format!("{} alice:hunter2x@example.com", "C".repeat(150));
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        for node in &nodes {
            for field in [&node.id, &node.label, &node.value, &node.detail] {
                assert!(
                    !field.contains("alice")
                        && !field.contains("hunter")
                        && !field.contains("bobx"),
                    "tree leaked via {:?} field {field:?}",
                    node.id
                );
            }
            let dbg = format!("{node:?}");
            assert!(!dbg.contains("hunter") && !dbg.contains("alice"), "{dbg}");
            assert!(!node.announcement().contains("hunter"));
        }
        // Forged node Debug/announcement re-redact.
        let forged = AccessNode {
            id: "password=hunter2x".into(),
            role: AccessRole::Button,
            label: "alice:hunter2x@example.com".into(),
            value: "Bearer hunter2x".into(),
            detail: "token=hunter2x".into(),
            enabled: true,
            focusable: true,
        };
        assert!(!format!("{forged:?}").contains("hunter"));
        assert!(!forged.announcement().contains("hunter"));
        let diag = Diagnostic {
            severity: DiagnosticSeverity::Warning,
            code: "x",
            message: "password=hunter2x".into(),
        };
        assert!(!format!("{diag:?}").contains("hunter"));
        assert!(!is_clean_label("password=hunter2x", 80));
    }

    #[test]
    fn residual_tree_long_identity_announcement_redacted() {
        // Identity longer than the old 64 cap: exact-token
        // replacement used to miss it entirely.
        let username = "a".repeat(100);
        let users = vec![LoginUser::new(&username, "", 1000, "/bin/bash", "", false)];
        let mut controller = GreeterController::new(
            users,
            crate::model::sample_sessions(),
            "s".into(),
            "s".into(),
        );
        controller.announcement = format!("Password for {username}:");
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        let detail = &nodes[0].detail;
        assert!(!detail.contains(&"a".repeat(40)), "{detail}");
    }
}
