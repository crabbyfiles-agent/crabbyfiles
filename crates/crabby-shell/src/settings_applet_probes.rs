//! Applet backend probes, round 4: Remote host, Phone/Modem,
//! and Speech planning/parsing seams.
//!
//! Rounds 1–3 wired consumers for the applet modules that had
//! an honest offline consumer; Remote, Phone/Modem, and Speech
//! stayed state-only because their real backends (a listening
//! remote host, modem hardware, a speech synthesizer) cannot
//! be driven from here. This module is the next honest step
//! for those three: the pure decision logic a future backend
//! would consult, plus strict parsers for the fixture text a
//! backend would feed it. It performs no I/O of any kind:
//!
//! * **Remote host plan** validates a would-be host
//!   configuration and decides, for one described session
//!   request, whether the plan accepts or refuses it and why.
//!   No socket is opened, no listener exists, and an `Accept`
//!   decision is a statement about the plan, never a claim
//!   that a connection was made or authenticated.
//! * **Phone/Modem** parses ModemManager-style fixture text
//!   (exact accepted formats are documented on
//!   [`parse_modem_inventory`]) into a modem inventory and
//!   validates a dial plan against one entry. Nothing is
//!   probed and nothing dials; an inventory parsed here is
//!   only as real as the text the caller supplied.
//! * **Speech** parses espeak-style `--voices` fixture text
//!   (exact accepted format on [`parse_voice_inventory`]) and
//!   builds an ordered voice-calibration plan. No audio is
//!   produced and no synthesizer is invoked; the plan's steps
//!   are instructions for a backend that does not exist yet.
//!
//! All parsers are bounded and hostile-input-safe: input
//! size, line count, line length, field length, and entry
//! count are capped, control and invisible characters are
//! refused, and malformed lines are errors with line numbers
//! rather than silently skipped rows. Identity fields need
//! a visible alphanumeric and may not carry credential
//! material; every echo sink (error Display/Debug, entry and
//! plan Debug) is bounded and credential-redacted by one
//! shared judgement. There is no serializer, audit, or
//! executor surface in this module, and no probe result here
//! is a claim of real hardware success: fixture text is only
//! as real as the caller supplied, and plans describe what a
//! future backend would do. Owed verification is named in
//! [`TESTING_BACKLOG_OWED`]. Pure `std`, no crate-internal
//! dependencies, so the module compiles standalone.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Largest fixture text any parser here accepts, in bytes.
pub const MAX_PROBE_TEXT_BYTES: usize = 64 * 1024;
/// Largest number of lines any parser here accepts.
pub const MAX_PROBE_LINES: usize = 1024;
/// Largest single line any parser here accepts, in bytes.
pub const MAX_PROBE_LINE_BYTES: usize = 512;
/// Largest single field (name, manufacturer, model, …).
pub const MAX_PROBE_FIELD_LEN: usize = 128;

// ------------------------------------------------------------ shared judgement
//
// One judgement class shared by every surface in this file:
// identity fields, parser keys/values, error echoes, and
// Debug/Display renders. Invisible material is refused in an
// identity (never sanitized into a different valid identity)
// and stripped only when rendering an echo, where credential
// material is redacted by category. There is no serializer,
// audit, or executor surface in this module; the echo sinks
// are ProbeError Display/Debug and the plans'/entries' Debug.

/// Owed verification, named in every bundle report:
/// real-hardware applet-probes smoke on Windows/macOS/Linux
/// (remote host, phone/modem, speech calibration), owner
/// chief/hardware, not claimed done; full shell suite
/// uncontended owed.
pub const TESTING_BACKLOG_OWED: &str = "real-hardware applet-probes smoke on \
    Windows/macOS/Linux; owner chief/hardware; not claimed done; \
    full shell suite uncontended owed";

/// Unicode general category Cf (format) characters, by range.
/// Pinned to the Unicode version current when written; on a
/// Unicode bump, re-check the Cf/default-ignorable ranges.
/// Key folding below also drops every unmapped character, so
/// a newly assigned mark still cannot respell a restrictive
/// key past the fold.
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061c}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}'
        | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}'
    )
}

/// Whole invisible/default-ignorable class: Cf, variation
/// selectors, tags (whole U+E0000..=U+E0FFF block),
/// alphanumeric fillers (U+115F/U+1160/U+3164/U+FFA0),
/// Braille blank U+2800, Khmer inherent, grapheme joiner,
/// unassigned Specials, and Zl/Zp separators U+2028/U+2029.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2065}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}' | '\u{fffc}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Joiner material (invisible/format/control, tab/LF/CR
/// class included) in a judgement copy: a separator
/// between a key/marker and its value, but never an
/// authority terminator, so a joiner inside userinfo
/// cannot shield the secret after it. Literal, percent,
/// entity, and backslash-escape spellings judge alike;
/// the sentinel is mapped back to a space in any
/// redacted/rendered output and never emitted.
const JOINER_SENTINEL: char = '\u{f0009}';

fn is_joiner_char(c: char) -> bool {
    // Non-ASCII whitespace (NBSP, U+1680, U+2000..=U+200A,
    // U+202F, U+205F, U+3000) is joiner material, never an
    // authority terminator. Plain space stays the terminator.
    c.is_control() || is_invisible_char(c) || (c.is_whitespace() && c != ' ')
}

/// Material that may never appear inside an identity field:
/// controls, the whole invisible class, and any whitespace
/// other than a plain interior space (NBSP and friends render
/// as a space but are not one, so they would spoof spacing
/// and shield parser tokens).
fn has_forbidden_text_char(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_control() || is_invisible_char(c) || (c.is_whitespace() && c != ' '))
}

/// Identity judgement: at least one visible alphanumeric.
/// Invisible-only or punctuation-only identities are refused,
/// never sanitized into a different identity. Callers bound
/// the length before scanning.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
}

/// ASCII space/tab trim only. Unicode whitespace padding
/// (NBSP, U+2028, U+3000, ...) is not padding here: it stays
/// in the token and the token then fails its strict shape,
/// so invisible/unicode padding can never shield a
/// restrictive key or grant a state.
fn trim_ascii_ws(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// Fold one character to its ASCII identity letter for
/// judgement only (never an output rewrite): case, fullwidth,
/// circled/parenthesized/regional/squared letters,
/// mathematical alphanumeric styles, Cyrillic/Greek
/// confusables, and accented Latin to its base. Everything
/// else — control/invisible padding, combining marks,
/// separators, punctuation, unmapped scripts — drops, so
/// padding and marks can never shield a restrictive key or a
/// credential marker.
fn fold_char(c: char) -> Option<char> {
    if c.is_control() || is_invisible_char(c) {
        return None;
    }
    let n = c as u32;
    let block_letter = match n {
        0xff21..=0xff3a => Some(n - 0xff21),
        0xff41..=0xff5a => Some(n - 0xff41),
        0x24b6..=0x24cf => Some(n - 0x24b6),
        0x24d0..=0x24e9 => Some(n - 0x24d0),
        0x249c..=0x24b5 => Some(n - 0x249c),
        0x1f1e6..=0x1f1ff => Some(n - 0x1f1e6),
        0x1f130..=0x1f149 => Some(n - 0x1f130),
        0x1f150..=0x1f169 => Some(n - 0x1f150),
        0x1f170..=0x1f189 => Some(n - 0x1f170),
        0x1d400..=0x1d6a3 => {
            let offset = (n - 0x1d400) % 52;
            Some(if offset < 26 { offset } else { offset - 26 })
        }
        _ => None,
    };
    if let Some(offset) = block_letter {
        return char::from_u32(u32::from(b'a') + offset);
    }
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    // Fullwidth digits fold like their ASCII twins.
    if ('\u{ff10}'..='\u{ff19}').contains(&c) {
        return char::from_u32(u32::from(b'0') + (n - 0xff10));
    }
    let lower = c.to_lowercase().next().unwrap_or(c);
    let mapped = match lower {
        // Cyrillic lookalikes of Latin letters.
        '\u{0430}' => 'a',
        '\u{0435}' | '\u{0451}' | '\u{044d}' | '\u{0454}' => 'e',
        '\u{043e}' | '\u{0444}' | '\u{044e}' => 'o',
        '\u{0440}' => 'p',
        '\u{0441}' => 'c',
        '\u{0445}' | '\u{0436}' => 'x',
        '\u{0443}' | '\u{045e}' => 'y',
        '\u{0456}' | '\u{0458}' | '\u{0457}' => 'i',
        '\u{0455}' => 's',
        '\u{04bb}' | '\u{043d}' | '\u{045a}' => 'h',
        '\u{043a}' | '\u{045c}' => 'k',
        '\u{043c}' => 'm',
        '\u{0442}' => 't',
        '\u{0432}' | '\u{044a}' | '\u{044b}' | '\u{044c}' | '\u{0452}' => 'b',
        '\u{0433}' | '\u{044f}' | '\u{0491}' | '\u{0453}' => 'r',
        '\u{0434}' => 'd',
        '\u{0437}' => '3',
        '\u{043b}' | '\u{043f}' | '\u{0438}' | '\u{0439}' => 'n',
        '\u{0446}' | '\u{045f}' => 'u',
        '\u{0447}' => '4',
        '\u{0448}' | '\u{0449}' => 'w',
        '\u{0431}' => '6',
        // Greek lookalikes of Latin letters.
        '\u{03b1}' => 'a',
        '\u{03b2}' => 'b',
        '\u{03b3}' => 'r',
        '\u{03b4}' => 'd',
        '\u{03b5}' => 'e',
        '\u{03b6}' => 'z',
        '\u{03b7}' => 'n',
        '\u{03b8}' => 'o',
        '\u{03b9}' | '\u{03ca}' => 'i',
        '\u{03ba}' => 'k',
        '\u{03bb}' => 'l',
        '\u{03bc}' => 'm',
        '\u{03bd}' => 'v',
        '\u{03be}' => 'x',
        '\u{03bf}' => 'o',
        '\u{03c0}' => 'n',
        '\u{03c1}' => 'p',
        '\u{03c2}' | '\u{03c3}' | '\u{03f2}' => 'c',
        '\u{03c4}' => 't',
        '\u{03c5}' | '\u{03cb}' => 'u',
        '\u{03c6}' => 'o',
        '\u{03c7}' => 'x',
        '\u{03c8}' => 'y',
        '\u{03c9}' => 'w',
        // Accented Latin to its base: Latin-1 plus the
        // Latin Extended-A letter groups by range.
        '\u{00e0}'..='\u{00e6}' | '\u{0100}'..='\u{0105}' => 'a',
        '\u{00e7}' | '\u{0106}'..='\u{010d}' => 'c',
        '\u{00f0}' | '\u{010e}'..='\u{0111}' => 'd',
        '\u{00e8}'..='\u{00eb}' | '\u{0112}'..='\u{011b}' => 'e',
        '\u{011c}'..='\u{0123}' => 'g',
        '\u{0124}'..='\u{0127}' => 'h',
        '\u{00ec}'..='\u{00ef}' | '\u{0128}'..='\u{0131}' => 'i',
        '\u{0134}'..='\u{0135}' => 'j',
        '\u{0136}'..='\u{0138}' => 'k',
        '\u{0139}'..='\u{0142}' => 'l',
        '\u{00f1}' | '\u{0143}'..='\u{014b}' => 'n',
        '\u{00f2}'..='\u{00f6}' | '\u{00f8}' | '\u{014c}'..='\u{0153}' => 'o',
        '\u{0154}'..='\u{0159}' => 'r',
        '\u{00df}' | '\u{015a}'..='\u{0161}' | '\u{017f}' => 's',
        '\u{00fe}' | '\u{0162}'..='\u{0167}' => 't',
        '\u{00f9}'..='\u{00fc}' | '\u{0168}'..='\u{0173}' => 'u',
        '\u{0174}'..='\u{0175}' => 'w',
        '\u{00fd}' | '\u{00ff}' | '\u{0176}'..='\u{0178}' => 'y',
        '\u{0179}'..='\u{017e}' => 'z',
        _ => return None,
    };
    Some(mapped)
}

/// Folded judgement form of a token, capped: `None` once the
/// folded form exceeds `max` (it can then match no known key
/// or marker). Dropped padding does not count toward the cap.
fn fold_token(text: &str, max: usize) -> Option<String> {
    let mut folded = String::new();
    for c in text.chars() {
        if let Some(mapped) = fold_char(c) {
            folded.push(mapped);
            if folded.len() > max {
                return None;
            }
        }
    }
    Some(folded)
}

/// Clean head for an echo render: control/invisible joiner
/// material becomes the joiner sentinel (a key/value
/// separator, never an authority terminator), other
/// unicode whitespace becomes a plain space (so a
/// credential marker shielded by NBSP still judges as the
/// marker), at most `max_chars` clean chars from a bounded
/// scan window — a flood prefix is never scanned whole.
fn sanitize_head(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    // Joiner padding never counts toward the cap, so a
    // flood of invisible material cannot push a credential
    // shape past the judged window; total scan is bounded.
    for c in text
        .chars()
        .take(max_chars.saturating_mul(4).saturating_add(64 + 8192))
    {
        if count >= max_chars {
            break;
        }
        if !is_joiner_char(c) {
            count += 1;
        }
        if is_joiner_char(c) {
            out.push(JOINER_SENTINEL);
        } else if c.is_whitespace() && c != ' ' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out.trim().to_string()
}

/// Hash of the already-redacted head/tail windows only, so
/// the overflow hash never covers raw credential material
/// while distinct benign floods stay distinct.
fn redacted_windows_hash(redacted_head_window: &str, text: &str) -> u64 {
    // Tail window at a char boundary, sanitized and redacted
    // before hashing like the head window.
    let mut tail_start = text.len().saturating_sub(512);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let redacted_tail = redact_credentials(&sanitize_head(&text[tail_start..], 512));
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in redacted_head_window
        .bytes()
        .chain(std::iter::once(0xff))
        .chain(redacted_tail.bytes())
    {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Render at most `max_chars` clean chars for an echo sink;
/// overflow keeps the head, the true byte length, and a
/// hash of the redacted head/tail windows so distinct
/// floods stay distinct without unbounded output. Benign
/// in-cap text with no forbidden or credential-shaped
/// material is exact; credential values redact (see
/// `redact_credentials`). Overflow judgement runs over a
/// window wider than the rendered head, and an authority
/// still unterminated at that window's end (more input
/// follows, so its userinfo is not yet determined) fails
/// closed whole: a long userinfo straddling the cap can
/// never echo a partial secret. Judged by length before
/// any scan or clone; only bounded windows are scanned.
fn bounded_render(text: &str, max_chars: usize) -> String {
    if text.len() <= max_chars.saturating_mul(4).saturating_add(128)
        && text.chars().take(max_chars + 1).count() <= max_chars
        && !has_forbidden_text_char(text)
    {
        return redact_credentials(text);
    }
    let window_chars = max_chars.saturating_mul(4).saturating_add(256);
    let truncated = text.chars().take(window_chars + 1).count() > window_chars;
    let window = sanitize_head(text, window_chars);
    let redacted_window = redact_credentials_window(&window, truncated);
    let head: String = redacted_window
        .chars()
        .filter(|c| *c != JOINER_SENTINEL)
        .take(max_chars)
        .collect();
    format!(
        "{}...({} bytes, {:016x})",
        head.trim_end(),
        text.len(),
        redacted_windows_hash(&redacted_window, text)
    )
}

/// Bound a hostile string before echoing it in a
/// message/Debug: at most 32 clean chars, credential values
/// redacted, overflow marked with length and hash.
pub fn bounded_echo(text: &str) -> String {
    bounded_render(text, 32)
}

/// Judge before clone: benign bounded text clones exactly;
/// hostile/flood text is stored in an error only as its
/// bounded render.
fn bounded_owned(text: &str) -> String {
    bounded_render(text, 64)
}

/// Bounded Debug list: at most 8 items rendered, the rest
/// counted. A forged vec is never scanned past the window
/// and never claims all-ok over budget.
fn bounded_debug_list<T>(items: &[T], render: impl Fn(&T) -> String) -> String {
    let mut parts: Vec<String> = items.iter().take(8).map(|item| render(item)).collect();
    if items.len() > 8 {
        parts.push(format!("...({} total)", items.len()));
    }
    format!("[{}]", parts.join(", "))
}

// ------------------------------------------------------------ credential redaction
//
// Category judgement, not a finite shape list: a key is
// credential material by segment identity over the stems
// pin/pass/pwd/auth/session/cookie/key/basic/bearer and the
// long needles below, in compounds, plurals, digit-suffixed,
// leet, encoded, fullwidth/circled/confusable/accented, and
// invisible-padded spellings. Benign bearers that merely
// start with a stem (keyboard, author, tokenizer, secretary,
// passage, pinpoint, authentic) and topic prose (session
// timeout, cookie banner, password policy, require-password
// true) stay exact. Callers pass only bounded text, so the
// scan is linear in a bounded input.

const CRED_NEEDLES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "passkey",
    "pincode",
    "otpcode",
    "authcode",
    "recoverycode",
    "secretkey",
    "accesskey",
    "privatekey",
    "apikey",
    "authkey",
    "credential",
    "credentials",
    "authorization",
    "cookie",
    "session",
    "token",
    "secret",
    "mnemonic",
    "bearer",
    "pass",
    "pin",
    "pwd",
    "auth",
    "otp",
    "mfa",
    "2fa",
    "key",
];
const CRED_WEAK: &[&str] = &[
    "pass", "cookie", "session", "otp", "pin", "pwd", "auth", "key",
];
const CRED_TOPIC: &[&str] = &[
    "policy", "policies", "rules", "count", "menu", "status", "settings", "recipe", "recipes",
    "guide", "help", "info", "page", "expiry", "timeout", "limit", "banner", "through", "feature",
    "features", "drop", "layout", "name", "type", "mode",
];
const CRED_MATERIAL: &[&str] = &[
    "hash", "value", "key", "code", "token", "secret", "id", "data", "field", "header", "digest",
    "salt", "cookie", "session", "entry", "material", "store", "pair", "ring", "file",
];
const CRED_BOOLEAN: &[&str] = &[
    "true", "false", "yes", "no", "on", "off", "enabled", "disabled", "required", "optional",
    "never", "always",
];

/// Plural/digit-suffixed spelling judges like its base
/// (passwords, cookies, tokens, pwd2); judgement form only.
fn cred_base_form(k: &str) -> &str {
    let no_digits = k.trim_end_matches(|c: char| c.is_ascii_digit());
    let base = if no_digits.len() < k.len() && !no_digits.is_empty() {
        no_digits
    } else {
        k
    };
    if base.ends_with('s') && !base.ends_with("ss") && base.len() > 1 {
        &base[..base.len() - 1]
    } else {
        base
    }
}

fn cred_folded(k: &str) -> bool {
    fn core(k: &str) -> bool {
        CRED_NEEDLES.iter().any(|needle| {
            k == *needle
                // Glued compound ending in a long needle
                // (userpassword, authtoken, mycookie); short
                // pin/pass only by exact segment so
                // hairpin/compass stand.
                || (needle.len() >= 5 && k.len() > needle.len() && k.ends_with(needle))
                // Glued needle plus material suffix
                // (sessionid, tokenhash, cookievalue,
                // keystore); a topic/ordinary suffix stands
                // (sessioncount, secretary, tokenizer,
                // keyboard, passage, author).
                || k.strip_prefix(needle)
                    .is_some_and(|rest| {
                        CRED_MATERIAL.contains(&rest) || CRED_NEEDLES.contains(&rest)
                    })
        })
            // Short compound endings with no common benign
            // bearer: userpwd, myotp, oauth, usermfa.
            || ["pwd", "otp", "auth", "mfa", "2fa"]
                .iter()
                .any(|ending| k.len() > ending.len() && k.ends_with(ending))
            // Compound key/code/phrase endings over a stem
            // judge as one class (sshkey, masterkey,
            // verificationcode, seedphrase); ordinary
            // bearers stand (monkey, hockey, barcode,
            // zipcode, catchphrase).
            || k.strip_suffix("key").is_some_and(|stem| {
                stem.len() >= 2
                    && !matches!(stem, "mon" | "hoc" | "don" | "tur" | "whis" | "turn" | "low")
            })
            || k.strip_suffix("code").is_some_and(|stem| {
                stem.len() >= 3
                    && !matches!(
                        stem,
                        "bar" | "zip" | "post" | "area" | "country" | "source" | "dress"
                            | "html" | "uni" | "morse"
                    )
            })
            || k.strip_suffix("phrase")
                .is_some_and(|stem| stem.len() >= 3 && !matches!(stem, "catch" | "para"))
    }
    core(k) || {
        let base = cred_base_form(k);
        base != k && core(base)
    }
}

/// Judgement forms of one segment: the folded spelling and
/// its leet spelling (p@ssw0rd, s3cret, t0ken, c00kie, p1n,
/// k3y, 4uth, b4sic), so either may judge as the stem.
fn cred_segment_forms(segment: &str) -> Vec<String> {
    let folded = fold_token(segment, 48).unwrap_or_default();
    let leet: String = segment
        .chars()
        .filter_map(|c| match c {
            '0' => Some('o'),
            '1' | '!' => Some('i'),
            '3' => Some('e'),
            '4' | '@' => Some('a'),
            '5' | '$' => Some('s'),
            '7' => Some('t'),
            _ => fold_char(c),
        })
        .take(49)
        .collect();
    if leet == folded {
        vec![folded]
    } else {
        vec![folded, leet]
    }
}

fn cred_segment_is_key(segment: &str) -> bool {
    cred_segment_forms(segment)
        .iter()
        .any(|form| cred_folded(form))
}

fn cred_segment_is_weak(segment: &str) -> bool {
    cred_segment_forms(segment)
        .iter()
        .any(|form| CRED_WEAK.contains(&form.as_str()) || CRED_WEAK.contains(&cred_base_form(form)))
}

/// Segment identity: split on non-alphanumerics and camel
/// humps; any exact segment, or the joined segments, may be
/// the needle (api_key, apiKey, pass-word). In a
/// multi-segment label a weak segment judges only as the
/// last segment or before a material segment
/// (cookie-value, session-id, not cookie-banner,
/// session-timeout, pass-through); a strong segment judges
/// unless a topic segment follows (password-hash, not
/// password-policy). A single ordinary segment that merely
/// starts with a stem is benign.
fn credential_key(token: &str) -> bool {
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in token.chars() {
        if c.is_alphanumeric() || matches!(c, '@' | '$' | '!') {
            if c.is_uppercase() && prev_lower && !cur.is_empty() {
                segments.push(std::mem::take(&mut cur));
            }
            prev_lower = c.is_lowercase() || c.is_ascii_digit();
            cur.push(c);
        } else if is_invisible_char(c) || c.is_control() {
            // Padding inside a marker drops; it neither splits
            // the segment nor shields it.
            continue;
        } else {
            if !cur.is_empty() {
                segments.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        segments.push(cur);
    }
    if segments.is_empty() {
        return false;
    }
    let joined: String = segments
        .iter()
        .flat_map(|seg| cred_segment_forms(seg).into_iter().next())
        .collect();
    let joined_leet: String = segments
        .iter()
        .map(|seg| {
            let forms = cred_segment_forms(seg);
            forms.last().cloned().unwrap_or_default()
        })
        .collect();
    if cred_folded(&joined) || cred_folded(&joined_leet) {
        // A joined form that is only a weak stem plus a topic
        // segment (sessiontimeout) already failed cred_folded
        // above; a true joined needle judges.
        if segments.len() <= 1 {
            return true;
        }
        let last = &segments[segments.len() - 1];
        let last_folded = fold_token(last, 48).unwrap_or_default();
        if !CRED_TOPIC.contains(&last_folded.as_str()) {
            return true;
        }
    }
    if segments.len() <= 1 {
        return cred_segment_is_key(&segments[0]);
    }
    segments.iter().enumerate().any(|(i, seg)| {
        if !cred_segment_is_key(seg) {
            return false;
        }
        match segments.get(i + 1) {
            None => true,
            Some(next) => {
                let next_folded = fold_token(next, 48).unwrap_or_default();
                if CRED_TOPIC.contains(&next_folded.as_str()) {
                    false
                } else if cred_segment_is_weak(seg) {
                    CRED_MATERIAL.contains(&next_folded.as_str()) || cred_segment_is_key(next)
                } else {
                    true
                }
            }
        }
    })
}

fn cred_marker(token: &str) -> bool {
    cred_segment_forms(token)
        .iter()
        .any(|form| matches!(form.as_str(), "bearer" | "basic"))
}

/// Decode percent/entity/backslash joiners and fullwidth
/// separators before credential judgement, bounded: at most
/// three passes over already-bounded text, each pass no
/// longer than its input, so encoded and double-encoded
/// shapes (password%3Dhunter2, pass%77ord, password&#61;x)
/// judge like their literal twins and floods stay linear.
fn decode_encoded_joiners(text: &str) -> String {
    fn printable(code: u32) -> Option<char> {
        char::from_u32(code)
            .map(|c| {
                if is_joiner_char(c) {
                    JOINER_SENTINEL
                } else {
                    c
                }
            })
            .filter(|c| matches!(*c, ' '..='~' | JOINER_SENTINEL))
    }
    fn hex_val(bytes: &[u8]) -> Option<u32> {
        let mut value: u32 = 0;
        for b in bytes {
            value = value * 16 + char::from(*b).to_digit(16)?;
        }
        Some(value)
    }
    // An encoded separator in credential position fails
    // closed whatever character it decodes to: decoding a
    // named/numeric entity (or percent/backslash/fullwidth
    // spelling) to a punctuation mark outside the glued
    // set (`password&sol;hunter`, `password&#42;hunter`)
    // must not launder it into a shield, so it judges as
    // a glued separator between the key/marker and its
    // value. Topic/flag twins (`password&ast;policy`,
    // `require-password&ast;true`) keep their prose
    // judgement, and benign bearers stay exact.
    fn credential_position(out: &str) -> bool {
        // Folded key/marker immediately before the encoded
        // separator, however spelled: joiner/Unicode-space
        // split (`pass<ZWSP>word`, `bea<NBSP>rer`), leet
        // (`pa$$word`, `p@ssword`), accented, or already
        // followed by a separator run from a chained encoded
        // separator (`password&ast;&ast;`, `password&lpar;&rpar;`)
        // all judge as the key/marker they spell, so a
        // chained encoding cannot launder the value.
        let tail: Vec<char> = out.chars().rev().take(192).collect();
        let mut start = 0;
        while start < tail.len()
            && (tail[start] == JOINER_SENTINEL
                || is_joiner_char(tail[start])
                || matches!(
                    tail[start],
                    '~' | '*'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | ';'
                        | ':'
                        | '='
                        | '+'
                        | '#'
                        | '|'
                        | '\\'
                        | '&'
                        | '%'
                        | '\''
                        | '"'
                        | '<'
                        | '>'
                        | '?'
                        | '/'
                        | '^'
                        | '`'
                ))
        {
            start += 1;
        }
        let mut token: Vec<char> = Vec::new();
        for c in &tail[start..] {
            if c.is_alphanumeric()
                || matches!(c, '-' | '_' | '.' | '@' | '$' | '!')
                || *c == JOINER_SENTINEL
                || is_joiner_char(*c)
            {
                token.push(*c);
            } else {
                break;
            }
        }
        token.reverse();
        let before: String = token
            .into_iter()
            .filter(|c| *c != JOINER_SENTINEL && !is_joiner_char(*c))
            .collect();
        !before.is_empty() && (credential_key(&before) || cred_marker(&before))
    }
    fn judged_char(out: &str, c: char) -> char {
        if c.is_alphanumeric()
            || c == JOINER_SENTINEL
            || matches!(
                c,
                ' ' | '=' | ':' | '+' | '@' | '#' | '|' | '~' | '\\' | '$' | '!' | '&' | '%'
            )
            || !credential_position(out)
        {
            c
        } else {
            '~'
        }
    }
    fn pass(text: &str) -> (String, bool) {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut changed = false;
        let mut i = 0;
        while i < bytes.len() {
            let rest = &text[i..];
            let c = rest.chars().next().unwrap_or('\0');
            // Fullwidth compatibility separators fold to
            // their ASCII twins before judgement.
            // The whole fullwidth ASCII block folds to its
            // ASCII twin (separators $ ! @ # included), and
            // ideographic space is joiner material.
            let folded_sep = match c {
                '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0),
                '\u{3000}' => Some(JOINER_SENTINEL),
                _ => None,
            };
            if let Some(folded) = folded_sep {
                out.push(judged_char(&out, folded));
                i += c.len_utf8();
                changed = true;
                continue;
            }
            if rest.starts_with('%') && i + 3 <= bytes.len() {
                if let Some(decoded) = hex_val(&bytes[i + 1..i + 3]).and_then(printable) {
                    out.push(judged_char(&out, decoded));
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            if rest.starts_with("&#") {
                let body = &rest[2..];
                let (digits, radix) = if let Some(hex) = body.strip_prefix(['x', 'X']) {
                    (
                        hex.chars()
                            .take(7)
                            .take_while(|ch| ch.is_ascii_hexdigit())
                            .collect::<String>(),
                        16,
                    )
                } else {
                    (
                        body.chars()
                            .take(7)
                            .take_while(|ch| ch.is_ascii_digit())
                            .collect::<String>(),
                        10,
                    )
                };
                if !digits.is_empty() && digits.len() <= 6 {
                    if let Some(decoded) =
                        u32::from_str_radix(&digits, radix).ok().and_then(printable)
                    {
                        let mut consumed = 2 + digits.len() + usize::from(radix == 16);
                        if rest[consumed..].starts_with(';') {
                            consumed += 1;
                        }
                        out.push(judged_char(&out, decoded));
                        i += consumed;
                        changed = true;
                        continue;
                    }
                }
            }
            if rest.starts_with('&') {
                let name: String = rest[1..]
                    .chars()
                    .take(17)
                    .take_while(|ch| ch.is_ascii_alphanumeric())
                    .collect();
                let named = match name.to_ascii_lowercase().as_str() {
                    "equals" => Some('='),
                    "colon" => Some(':'),
                    "tab" | "nbsp" | "newline" => Some(JOINER_SENTINEL),
                    "sol" => Some('/'),
                    "commat" => Some('@'),
                    "hyphen" | "dash" => Some('-'),
                    "lowbar" => Some('_'),
                    "plus" => Some('+'),
                    "percnt" => Some('%'),
                    "amp" => Some('&'),
                    "num" => Some('#'),
                    "bsol" => Some('\\'),
                    "vert" | "verbar" => Some('|'),
                    "dollar" => Some('$'),
                    "excl" => Some('!'),
                    "tilde" => Some('~'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    _ => None,
                };
                if !name.is_empty() && rest[1 + name.len()..].starts_with(';') {
                    if let Some(decoded) = named {
                        out.push(judged_char(&out, decoded));
                        i += 1 + name.len() + 1;
                        changed = true;
                        continue;
                    }
                    // Unknown entity in credential position
                    // fails closed as an assignment separator.
                    if credential_position(&out) {
                        out.push('~');
                        i += 1 + name.len() + 1;
                        changed = true;
                        continue;
                    }
                }
            }
            if rest.starts_with("\\u") || rest.starts_with("\\x") {
                let width = if rest.starts_with("\\u") { 4 } else { 2 };
                if i + 2 + width <= bytes.len() {
                    if let Some(decoded) = hex_val(&bytes[i + 2..i + 2 + width]).and_then(printable)
                    {
                        out.push(judged_char(&out, decoded));
                        i += 2 + width;
                        changed = true;
                        continue;
                    }
                }
            }
            out.push(c);
            i += c.len_utf8();
        }
        (out, changed)
    }
    let mut current = text.to_string();
    // Chained encodings decode level by level; bounded
    // passes over bounded input stay linear.
    for _ in 0..16 {
        let (next, changed) = pass(&current);
        current = next;
        if !changed {
            break;
        }
    }
    current
}

/// Byte offset where an authority begins in `rest`, if the
/// cursor sits on one: a scheme-relative pair of separators
/// (`//`, `\\`, `/\`, `\/`) or a scheme, a colon, and one
/// or two separators (`https://`, `https:\`, `https:/`).
/// Backslash is a separator like slash, so a backslash
/// authority cannot launder userinfo. Invisible padding
/// inside the scheme or between separators drops for
/// judgement. A bare email and a host path (`host/@user`)
/// have no authority introducer and stay exact.
fn authority_start(rest: &str) -> Option<usize> {
    let mut chars = rest.char_indices().peekable();
    // Skip invisible padding before the first real char.
    while matches!(chars.peek(), Some((_, c)) if is_joiner_char(*c) || *c == JOINER_SENTINEL) {
        chars.next();
    }
    let separator_run = |chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>| {
        let mut count = 0usize;
        let mut end = 0usize;
        while count < 2 {
            match chars.peek() {
                Some((idx, c)) if matches!(c, '/' | '\\') => {
                    end = idx + c.len_utf8();
                    chars.next();
                    count += 1;
                    while matches!(chars.peek(), Some((_, c)) if is_joiner_char(*c) || *c == JOINER_SENTINEL)
                    {
                        chars.next();
                    }
                }
                _ => break,
            }
        }
        (count, end)
    };
    if matches!(chars.peek(), Some((_, '/' | '\\'))) {
        let (count, end) = separator_run(&mut chars);
        return (count == 2).then_some(end);
    }
    // Scheme: a letter, then letters/digits/+/-/. (invisible
    // padding drops), then ':' and one or two separators.
    let mut scheme_chars = 0usize;
    loop {
        match chars.peek() {
            Some((_, c)) if is_joiner_char(*c) || *c == JOINER_SENTINEL => {
                chars.next();
            }
            Some((_, c)) if c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.') => {
                if scheme_chars == 0 && !c.is_ascii_alphabetic() {
                    return None;
                }
                scheme_chars += 1;
                chars.next();
            }
            _ => break,
        }
    }
    if scheme_chars == 0 || !matches!(chars.peek(), Some((_, ':'))) {
        return None;
    }
    chars.next();
    while matches!(chars.peek(), Some((_, c)) if is_joiner_char(*c) || *c == JOINER_SENTINEL) {
        chars.next();
    }
    let (count, end) = separator_run(&mut chars);
    (count >= 1).then_some(end)
}

/// Redact credential material in an echo: credential-key
/// assignments (glued, spaced, split across words, or
/// whitespace-joined), bearer/basic marker values, and URL
/// userinfo. Judged on bounded, sanitized, joiner-decoded
/// text; text with no credential material returns in its
/// original spelling, so benign encoded/fullwidth forms
/// stay exact. Any non-empty userinfo is credential
/// material, token-only included; an empty userinfo
/// (`//@host`) is benign. Glued separators (`@`, `#`, `|`,
/// `~`, `\`, and the malformed-escape `%`/`&`/`+`) after a
/// credential key or marker judge like an assignment, so
/// `password#value` redacts while a benign prefix
/// (`keyboard#layout`, `passage@west`) stays exact and a
/// leet key (`p@ssword=value`) still judges as the key. An
/// assignment value runs to a real delimiter or the next
/// assignment field, whatever its word shapes, so a
/// multi-word passphrase cannot leak its tail; the plain
/// tail after an assignment is eaten whole, pinned as the
/// accepted fail-closed boundary. Boolean/policy values
/// (require-password true) and topic prose stay exact.
/// Generative credential-position shield, one judgement in
/// every sink: a credential key/marker however spelled —
/// separator-split (`pass~word`, `bea*rer`, `pass/word`),
/// joiner/combining-split with dropped material of any
/// length, leet (`pa$$word`, `b3arer`), accented/confusable
/// folded — followed by a separator run of any length or
/// encoding depth (glued/assignment/whitespace separators,
/// entity/percent/backslash spellings, a literal redacted
/// marker used as a shield) and a value, rewrites to the
/// canonical `key=value` spelling the redactor already
/// judges, so display, contains, capped, history, export,
/// and argv sinks cannot diverge over spelling. Benign
/// topic/flag/copula/weak-prose values keep their prose
/// judgement and stay byte-exact, as do benign bearers
/// (keyboard, author, tokenizer, secretary, passage).
/// Linear: each candidate folds at most a bounded key
/// prefix, dropped runs are skipped whole, and a failed
/// candidate advances one character.
fn generative_credential_shield(text: &str) -> String {
    // Three linear passes over the same judgement: leet
    // symbols as letters (`pa$$word`, `p@ssword`), leet
    // symbols as split separators (`pass$word`,
    // `bea!rer`), then leet symbols as the vowel they
    // stand for (`b@arer`). Either spelling of the key or
    // marker judges; benign text canonicalizes to prose in
    // both and the caller returns the original byte-exact.
    let first = generative_credential_shield_pass(text, 0);
    let second = generative_credential_shield_pass(&first, 1);
    let third = generative_credential_shield_pass(&second, 2);
    // Mode 3: digits as split separators, so a circled or
    // plain digit splitting the key (`pass1word` from a
    // circled-digit spelling) folds whole; leet-digit
    // keys (`p455word`) already judged in earlier modes.
    generative_credential_shield_pass(&third, 3)
}

fn generative_credential_shield_pass(text: &str, leet_mode: u8) -> String {
    const TOPIC: &[&str] = &[
        "policy",
        "policies",
        "rules",
        "count",
        "menu",
        "status",
        "settings",
        "recipe",
        "recipes",
        "guide",
        "help",
        "info",
        "page",
        "expiry",
        "timeout",
        "limit",
        "banner",
        "through",
        "feature",
        "drop",
        "location",
        "ring",
        "changed",
        "updated",
        "expired",
        "required",
        "layout",
        "method",
        "methods",
        "type",
        "kind",
        "mode",
        "length",
        "complexity",
        "enabled",
        "disabled",
        "name",
        "features",
    ];
    const FLAG: &[&str] = &[
        "true", "false", "yes", "no", "on", "off", "enabled", "disabled", "required", "optional",
        "none", "null", "unset", "never", "always",
    ];
    const EXACT: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "passkey",
        "pincode",
        "otpcode",
        "authcode",
        "recoverycode",
        "secretkey",
        "accesskey",
        "privatekey",
        "apikey",
        "authkey",
        "credential",
        "credentials",
        "authorization",
        "cookie",
        "session",
        "token",
        "secret",
        "pass",
        "pin",
        "pwd",
        "auth",
        "otp",
        "mnemonic",
        "mfa",
        "2fa",
        "basic",
        "key",
        "bearer",
    ];
    const MATERIAL: &[&str] = &[
        "hash", "value", "key", "code", "token", "secret", "id", "data", "field", "header",
        "digest", "salt", "cookie", "session", "entry", "material", "store", "pair", "ring",
        "file", "phrase",
    ];
    fn combining(c: char) -> bool {
        matches!(c,
            '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
            | '\u{0591}'..='\u{05bd}' | '\u{05bf}'
            | '\u{05c1}'..='\u{05c2}' | '\u{05c4}'..='\u{05c7}'
            | '\u{0610}'..='\u{061a}' | '\u{064b}'..='\u{065f}'
            | '\u{0670}' | '\u{06d6}'..='\u{06dc}'
            | '\u{06df}'..='\u{06e4}' | '\u{06e7}'..='\u{06e8}'
            | '\u{06ea}'..='\u{06ed}' | '\u{0711}'
            | '\u{0730}'..='\u{074a}' | '\u{07a6}'..='\u{07b0}'
            | '\u{07eb}'..='\u{07f3}' | '\u{0816}'..='\u{082d}'
            | '\u{0859}'..='\u{085b}' | '\u{08d3}'..='\u{0902}'
            | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}'
            | '\u{0e47}'..='\u{0e4e}' | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
            | '\u{2cef}'..='\u{2cf1}' | '\u{2de0}'..='\u{2dff}'
            | '\u{302a}'..='\u{302f}' | '\u{3099}'..='\u{309a}'
            | '\u{a66f}'..='\u{a672}' | '\u{a674}'..='\u{a67d}'
            | '\u{a69e}'..='\u{a69f}' | '\u{a6f0}'..='\u{a6f1}'
            | '\u{a8e0}'..='\u{a8f1}' | '\u{a926}'..='\u{a92d}'
            | '\u{a947}'..='\u{a951}' | '\u{fb1e}'
            | '\u{fe20}'..='\u{fe2f}' | '\u{101fd}'
            | '\u{102e0}' | '\u{10376}'..='\u{1037a}'
            | '\u{10a01}'..='\u{10a0f}' | '\u{1d165}'..='\u{1d169}'
            | '\u{1d16d}'..='\u{1d172}' | '\u{1d17b}'..='\u{1d182}'
            | '\u{1d185}'..='\u{1d18b}' | '\u{1d1aa}'..='\u{1d1ad}'
            | '\u{1d242}'..='\u{1d244}' | '\u{1da00}'..='\u{1daaf}'
            | '\u{1e000}'..='\u{1e02a}' | '\u{1e130}'..='\u{1e136}'
            | '\u{e0100}'..='\u{e01ef}')
    }
    fn dropped(c: char) -> bool {
        c == JOINER_SENTINEL || is_joiner_char(c) || combining(c)
    }
    fn folded_letter(c: char, leet_mode: u8) -> Option<char> {
        // Mode 2 folds leet symbols to `e` (`b@arer` is
        // bearer with the symbol standing for the vowel);
        // modes 0/1 keep the a/s/i spellings (`p@ssword`,
        // `pa$$word`) and separator split respectively.
        if leet_mode == 2 && matches!(c, '@' | '$' | '!') {
            return Some('e');
        }
        if leet_mode == 3 && c.is_ascii_digit() {
            return None;
        }
        match c {
            '@' => Some('a'),
            '$' => Some('s'),
            '!' => Some('i'),
            '3' => Some('e'),
            '4' => Some('a'),
            '0' => Some('o'),
            '5' => Some('s'),
            '7' => Some('t'),
            '8' => Some('b'),
            _ => fold_char(c),
        }
    }
    // Length of an encoded separator spelling at `at`
    // (entity, percent, or backslash escape), whatever it
    // decodes to and however deep the encoding chain runs:
    // a chained spelling is consumed whole in one scan.
    fn encoded_sep_len(chars: &[char], at: usize) -> Option<usize> {
        // Chain state: what the last decoded level spelled.
        // An encoded ampersand/percent/backslash introduces
        // the next level's body directly (`&amp;ast;`,
        // `&#38;#42;`, `%26amp;ast;`, `&percnt;2A`), so any
        // encoding depth consumes whole in one linear scan
        // and no leftover entity body can pose as the value.
        #[derive(Clone, Copy, PartialEq)]
        enum Level {
            Introducer,
            Amp,
            Percent,
            Backslash,
            Done,
        }
        fn level_of(c: char) -> Level {
            match c {
                '&' => Level::Amp,
                '%' => Level::Percent,
                '\\' => Level::Backslash,
                _ => Level::Done,
            }
        }
        fn entity_body(chars: &[char], at: usize) -> Option<(usize, Level)> {
            let mut j = at;
            let level = if chars.get(j) == Some(&'#') {
                j += 1;
                let radix = if matches!(chars.get(j), Some('x' | 'X')) {
                    j += 1;
                    16
                } else {
                    10
                };
                let start = j;
                while j < chars.len() && j - start < 8 && chars[j].is_digit(radix) {
                    j += 1;
                }
                if j == start {
                    return None;
                }
                let code: String = chars[start..j].iter().collect();
                u32::from_str_radix(&code, radix)
                    .ok()
                    .and_then(char::from_u32)
                    .map(level_of)
                    .unwrap_or(Level::Done)
            } else {
                let start = j;
                while j < chars.len() && j - start < 16 && chars[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                if j == start {
                    return None;
                }
                let name: String = chars[start..j]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase();
                match name.as_str() {
                    "amp" => Level::Amp,
                    "percnt" => Level::Percent,
                    "bsol" => Level::Backslash,
                    _ => Level::Done,
                }
            };
            if chars.get(j) != Some(&';') {
                return None;
            }
            Some((j + 1, level))
        }
        fn percent_body(chars: &[char], at: usize) -> Option<(usize, Level)> {
            let hex = chars.get(at..at + 2)?;
            if !hex.iter().all(|h| h.is_ascii_hexdigit()) {
                return None;
            }
            let code: String = hex.iter().collect();
            let byte = u8::from_str_radix(&code, 16).ok()?;
            Some((at + 2, level_of(byte as char)))
        }
        fn escape_body(chars: &[char], at: usize) -> Option<(usize, Level)> {
            let width = match chars.get(at) {
                Some('u') => 4,
                Some('x') => 2,
                _ => return None,
            };
            let hex = chars.get(at + 1..at + 1 + width)?;
            if !hex.iter().all(|h| h.is_ascii_hexdigit()) {
                return None;
            }
            let code: String = hex.iter().collect();
            let level = u32::from_str_radix(&code, 16)
                .ok()
                .and_then(char::from_u32)
                .map(level_of)
                .unwrap_or(Level::Done);
            Some((at + 1 + width, level))
        }
        let mut i = at;
        let mut level = Level::Introducer;
        let mut consumed_any = false;
        loop {
            let next = match level {
                Level::Introducer => match chars.get(i) {
                    Some('&' | '\u{f0026}') => entity_body(chars, i + 1),
                    Some('%') => percent_body(chars, i + 1),
                    Some('\\') => escape_body(chars, i + 1),
                    _ => None,
                },
                Level::Amp => entity_body(chars, i),
                Level::Percent => percent_body(chars, i),
                Level::Backslash => escape_body(chars, i),
                Level::Done => None,
            };
            match next {
                Some((end, next_level)) => {
                    i = end;
                    level = next_level;
                    consumed_any = true;
                }
                None => break,
            }
        }
        consumed_any.then_some(i - at)
    }
    // A planted redacted-marker variant, however spelled,
    // bracketed, split, or padded with junk inside its
    // brackets (`[redactedx]`, `[xredacted]`, `[redact]`,
    // `[redact ed]`, `[r-e-d-a-c-t-e-d]`, bare
    // `redacted`/`redact` split by joiners): shield
    // material, never the value, so the real value after
    // it still judges. Returns the length consumed.
    fn marker_variant_len(
        chars: &[char],
        at: usize,
        cache: &mut Vec<Option<Option<(usize, bool)>>>,
    ) -> Option<(usize, bool)> {
        fn folded_ascii(c: char) -> Option<char> {
            // Leet/accented marker spellings fold like the
            // plain marker (`[r3dacted]`, `[rédacted]`
            // behind a junk word judge through the closing
            // bracket, never shield the value after it).
            match c {
                '@' => Some('a'),
                '$' => Some('s'),
                '!' => Some('i'),
                '3' => Some('e'),
                '4' => Some('a'),
                '0' => Some('o'),
                '5' => Some('s'),
                '7' => Some('t'),
                '8' => Some('b'),
                _ => fold_char(c).filter(|letter| letter.is_ascii_alphabetic()),
            }
        }
        if at > chars.len() {
            return None;
        }
        if let Some(cached) = cache[at] {
            return cached;
        }
        // No scan bound may leak: bracket content, bare
        // marker segments, and junk before a marker are
        // scanned however long they run, and every position
        // a failed scan proves clean is cached, so total
        // work stays linear in the text (a bracket, bearer,
        // or prose flood never rescans its own tail).
        let mut opening_positions: Vec<usize> = Vec::new();
        let mut i = at;
        let mut bracketed = false;
        while matches!(chars.get(i), Some('[' | '<' | '(' | '{')) {
            bracketed = true;
            opening_positions.push(i);
            i += 1;
            while matches!(chars.get(i), Some(' ')) || chars.get(i).is_some_and(|c| dropped(*c)) {
                i += 1;
            }
        }
        if bracketed {
            // Bracketed content: any junk/split spelling
            // whose letters contain the marker consumes
            // through the closing bracket, however much
            // junk pads it on either side. Only the last
            // eight letters are kept, so the scan is linear
            // with bounded memory.
            let mut tail = String::new();
            let mut found = false;
            let mut inner_positions: Vec<usize> = Vec::new();
            let mut j = i;
            while j < chars.len() {
                let c = chars[j];
                if matches!(c, ']' | '>' | ')' | '}') {
                    let result = found.then_some((j + 1 - at, false));
                    if result.is_none() {
                        // Inner brackets see a subset of the
                        // same letters before the same closing
                        // bracket, so they are clean too.
                        for pos in inner_positions.into_iter().chain(opening_positions) {
                            cache[pos] = Some(None);
                        }
                    }
                    cache[at] = Some(result);
                    return result;
                }
                if matches!(c, '[' | '<' | '(' | '{') {
                    inner_positions.push(j);
                }
                if let Some(letter) = folded_ascii(c) {
                    tail.push(letter);
                    if tail.len() > 8 {
                        tail.remove(0);
                    }
                    if tail.contains("redact") {
                        found = true;
                    }
                }
                j += 1;
            }
            // No closing bracket: fall through to the bare
            // scan, which leaves a glued suffix as value.
        }
        // Bare marker: one alphanumeric run containing the
        // marker, or the marker split across segments by
        // any separator (`re dacted`, `r-e-d-a-c-t-e-d`),
        // with junk of any length glued before it. Only
        // the last seven collected letters carry across a
        // segment, so a long junk segment is searched once
        // and never rescanned as the collected run grows.
        let mut pos = i;
        let mut prev_tail = String::new();
        let mut segment_starts: Vec<usize> = Vec::new();
        loop {
            segment_starts.push(pos);
            let seg_start = pos;
            let mut segment = String::new();
            while pos < chars.len() {
                let c = chars[pos];
                if dropped(c) {
                    pos += 1;
                    continue;
                }
                if c.is_alphanumeric() {
                    segment.push(folded_ascii(c).unwrap_or('x'));
                    pos += 1;
                } else {
                    break;
                }
            }
            if pos == seg_start {
                for start in segment_starts.into_iter().chain(opening_positions) {
                    cache[start] = Some(None);
                }
                cache[at] = Some(None);
                return None;
            }
            let combined = format!("{prev_tail}{segment}");
            for marker in ["redacted", "redact"] {
                if let Some(found) = combined.find(marker) {
                    if found + marker.len() <= prev_tail.len() {
                        // The marker completed in an earlier
                        // segment and this segment is the
                        // following value (`redact policy`
                        // judged after deferring for a possible
                        // `redacted` completion): shield ends
                        // where this segment starts.
                        // A lone continuation fragment
                        // (`redact e hunter`) is shield junk
                        // when a real value follows it, never
                        // the judged value with the secret
                        // tailing behind it.
                        let fragment = segment == "e" || segment.starts_with("ed");
                        let mut after = pos;
                        while after < chars.len() && !chars[after].is_alphanumeric() {
                            after += 1;
                        }
                        let result = if fragment && after < chars.len() {
                            Some((pos - at, true))
                        } else {
                            Some((seg_start - at, false))
                        };
                        cache[at] = Some(result);
                        return result;
                    }
                    if marker == "redact" && found + marker.len() == combined.len() {
                        // A split marker may still complete
                        // to `redacted` in the next segment
                        // (`r-e-d-a-c-t-e-d hunter`): defer
                        // to the continuation below instead
                        // of stopping at `redact` and leaving
                        // the final fragment as the judged
                        // value with the secret tailing. With
                        // no next segment the continuation
                        // returns clean and the caller falls
                        // back to the shorter marker through
                        // the value judgement.
                        let mut peek = pos;
                        while peek < chars.len() && !chars[peek].is_alphanumeric() {
                            peek += 1;
                        }
                        let mut next_segment = String::new();
                        while peek < chars.len() && chars[peek].is_alphanumeric() {
                            next_segment.push(folded_ascii(chars[peek]).unwrap_or('x'));
                            peek += 1;
                        }
                        if next_segment.starts_with("ed") {
                            break;
                        }
                        if next_segment == "e" {
                            // The completion may itself be
                            // split (`r-e-d-a-c-t-e-d hunter`):
                            // consume through the segment
                            // completing `ed`, or the lone
                            // fragment as shield junk when a
                            // real value follows it.
                            let first_end = peek;
                            let mut second_start = peek;
                            while second_start < chars.len()
                                && !chars[second_start].is_alphanumeric()
                            {
                                second_start += 1;
                            }
                            let mut second_end = second_start;
                            let mut second_segment = String::new();
                            while second_end < chars.len() && chars[second_end].is_alphanumeric() {
                                second_segment.push(folded_ascii(chars[second_end]).unwrap_or('x'));
                                second_end += 1;
                            }
                            if second_segment == "d" {
                                let result = Some((second_end - at, false));
                                cache[at] = Some(result);
                                return result;
                            }
                            if second_segment.starts_with('d') {
                                let mut after = second_end;
                                while after < chars.len() && !chars[after].is_alphanumeric() {
                                    after += 1;
                                }
                                let result = if after < chars.len() {
                                    Some((second_end - at, true))
                                } else {
                                    Some((second_start + 1 - at, false))
                                };
                                cache[at] = Some(result);
                                return result;
                            }
                            let mut after = first_end;
                            while after < chars.len() && !chars[after].is_alphanumeric() {
                                after += 1;
                            }
                            if after < chars.len() {
                                let result = Some((first_end - at, true));
                                cache[at] = Some(result);
                                return result;
                            }
                        }
                    }
                    // Marker complete. The marker cannot end
                    // inside the carried tail (it would have
                    // completed in the previous segment), so
                    // its end letter is in this segment. A
                    // glued suffix in the same segment is
                    // shield junk only when a real value
                    // follows the segment (`redactedx hunter`
                    // judges hunter, never the suffix alone
                    // with hunter tailing in clear); with no
                    // following value the suffix stays the
                    // value and judges as itself. Suffix junk
                    // is never benign prose, so a benign word
                    // after it cannot launder the suffix.
                    let end_letter = found + marker.len() - 1 - prev_tail.len();
                    let mut seen = 0usize;
                    let mut end = pos;
                    for (offset, c) in chars[seg_start..pos].iter().enumerate() {
                        if c.is_alphanumeric() {
                            if seen == end_letter {
                                end = seg_start + offset + 1;
                                break;
                            }
                            seen += 1;
                        }
                    }
                    let mut suffix_junk = false;
                    if end < pos {
                        let mut after = pos;
                        while after < chars.len() && !chars[after].is_alphanumeric() {
                            after += 1;
                        }
                        if after < chars.len() {
                            end = pos;
                            suffix_junk = true;
                        }
                    }
                    let result = Some((end - at, suffix_junk));
                    cache[at] = Some(result);
                    return result;
                }
            }
            // Continue only while a suffix of what was
            // collected can still complete the marker
            // across a split; otherwise this is prose.
            // There is no collected-length bound: junk
            // before the completing letters fails closed
            // however long it runs.
            let completable = (1..="redacted".len()).any(|keep| {
                combined.len() >= keep
                    && keep < "redacted".len()
                    && "redacted".starts_with(&combined[combined.len() - keep..])
            });
            if !completable {
                // A marker starting at any later segment
                // would be a substring of the collected run
                // and would have completed here, so every
                // visited segment start is clean.
                for start in segment_starts.into_iter().chain(opening_positions) {
                    cache[start] = Some(None);
                }
                cache[at] = Some(None);
                return None;
            }
            prev_tail = combined[combined.len().saturating_sub(7)..].to_string();
            // Skip one split run (never a clause/assignment
            // boundary) and take the next segment.
            let split_start = pos;
            while pos < chars.len() {
                let c = chars[pos];
                if dropped(c) || c == ' ' || matches!(c, '.' | '-' | '_') {
                    pos += 1;
                } else if let Some(len) = encoded_sep_len(chars, pos) {
                    pos += len;
                } else {
                    break;
                }
            }
            if pos == split_start || pos >= chars.len() {
                for start in segment_starts.into_iter().chain(opening_positions) {
                    cache[start] = Some(None);
                }
                cache[at] = Some(None);
                return None;
            }
        }
    }
    // Separator run after a key/marker: whitespace, dropped
    // material, glued/assignment punctuation, encoded
    // spellings of any depth, planted-marker variants, and
    // junk glued before a marker, in any mixture or
    // repetition. Returns (end, saw assignment separator,
    // saw any separator, saw glued separator, consumed
    // alphanumeric junk before a marker).
    fn separator_run(
        chars: &[char],
        at: usize,
        marker_cache: &mut Vec<Option<Option<(usize, bool)>>>,
        junk_cache: &mut Vec<Option<Option<usize>>>,
        bracket_cache: &mut Vec<Option<Option<usize>>>,
    ) -> (usize, bool, bool, bool, bool) {
        // Junk segments before a marker (`bearerx.y[redacted]`,
        // `bearerx [redacted]`, a long junk run glued to the
        // marker) are shield material only when a real value
        // follows the marker; otherwise the junk is the
        // value and judges as itself. Segment count is
        // unbounded in effect: the scan runs until the
        // marker or a genuine prose boundary however many
        // segments that takes, and every visited segment
        // start caches the same verdict, so a prose or
        // bearer flood is scanned once in total, never
        // rescanned per candidate.
        fn junk_marker_len(
            chars: &[char],
            at: usize,
            marker_cache: &mut Vec<Option<Option<(usize, bool)>>>,
            junk_cache: &mut Vec<Option<Option<usize>>>,
        ) -> Option<usize> {
            if at > chars.len() {
                return None;
            }
            if let Some(cached) = junk_cache[at] {
                return cached;
            }
            let mut pos = at;
            let mut starts: Vec<usize> = Vec::new();
            let result = loop {
                starts.push(pos);
                while pos < chars.len() && chars[pos].is_alphanumeric() {
                    pos += 1;
                }
                // Separator material before the marker,
                // stopping at an opening bracket so a
                // bracketed marker judges through its
                // closing bracket however spelled inside
                // (`qq [r-e-d-a-c-t-e-d] hunter`,
                // `qq [redactedx] hunter`): consuming the
                // bracket as a plain separator and judging
                // the marker bare would leave the split or
                // suffixed tail as the judged value with
                // the real secret visible behind it.
                let sep_start = pos;
                while pos < chars.len() {
                    let c = chars[pos];
                    if dropped(c) || matches!(c, ' ' | '.' | '-' | '_') {
                        pos += 1;
                    } else if let Some(len) = encoded_sep_len(chars, pos) {
                        pos += len;
                    } else {
                        break;
                    }
                }
                if let Some((len, _)) = marker_variant_len(chars, pos, marker_cache) {
                    let mut after = pos + len;
                    while after < chars.len() {
                        let c = chars[after];
                        if dropped(c) || !c.is_alphanumeric() {
                            after += 1;
                        } else {
                            break;
                        }
                    }
                    break (after < chars.len()).then_some(pos + len - at);
                }
                if pos == sep_start || !chars.get(pos).is_some_and(|c| c.is_alphanumeric()) {
                    break None;
                }
            };
            for start in starts {
                junk_cache[start] = Some(result.map(|len| len - (start - at)));
            }
            junk_cache[at] = Some(result);
            result
        }
        // A bracketed junk segment (`bearer [junk] hunter`,
        // `(junk)`, `{junk}`, long filler) is shield
        // material only when a real value follows its
        // closing bracket; otherwise the junk is the value
        // and judges as itself. Junk never shields: the
        // segment is skipped whole and the next value
        // judges. A scan that finds no closing bracket at
        // all caches every opening it visited, so a
        // repeated `bearer [` flood is scanned once.
        fn bracket_junk_len(
            chars: &[char],
            at: usize,
            bracket_cache: &mut Vec<Option<Option<usize>>>,
        ) -> Option<usize> {
            if let Some(cached) = bracket_cache[at] {
                return cached;
            }
            let mut depth = 0usize;
            let mut openings: Vec<usize> = Vec::new();
            let mut saw_closing = false;
            let mut j = at;
            while j < chars.len() {
                let c = chars[j];
                if matches!(c, '[' | '<' | '(' | '{') {
                    depth += 1;
                    openings.push(j);
                } else if matches!(c, ']' | '>' | ')' | '}') {
                    saw_closing = true;
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let mut after = j + 1;
                        while after < chars.len() && !chars[after].is_alphanumeric() {
                            after += 1;
                        }
                        let result = (after < chars.len()).then_some(j + 1 - at);
                        bracket_cache[at] = Some(result);
                        return result;
                    }
                }
                j += 1;
            }
            if !saw_closing {
                for pos in openings {
                    bracket_cache[pos] = Some(None);
                }
            }
            bracket_cache[at] = Some(None);
            None
        }
        let mut i = at;
        let mut assignment = false;
        let mut any = false;
        let mut glued = false;
        let mut junk = false;
        let mut last_marker = false;
        loop {
            let Some(&c) = chars.get(i) else { break };
            if dropped(c) || c == ' ' {
                i += 1;
                any = true;
            } else if let Some((len, suffix_junk)) = marker_variant_len(chars, i, marker_cache) {
                i += len;
                any = true;
                glued = true;
                junk |= suffix_junk;
                last_marker = true;
            } else if ('\u{f0000}'..='\u{f007f}').contains(&c) {
                // An encoded punctuation sentinel is a
                // separator step; an encoded ampersand
                // consumes its entity chain whole.
                if let Some(len) = encoded_sep_len(chars, i) {
                    i += len;
                } else {
                    i += 1;
                }
                any = true;
                glued = true;
                // Separator spelling never closes marker
                // judgement: the marker state survives
                // every separator step, so the segment
                // after a judged marker is skipped as
                // junk whenever a value follows it,
                // however the separator is spelled.
            } else if matches!(c, '[' | '<' | '(' | '{')
                && bracket_junk_len(chars, i, bracket_cache).is_some()
                && !(i == at
                    && matches!(chars.get(i + 1..i + 3), Some(['s', ']' | '>' | ')' | '}']))
                    || i == at
                        && matches!(
                            chars.get(i + 1..i + 4),
                            Some(['e', 's', ']' | '>' | ')' | '}'])
                        ))
            {
                // A glued plural bracket (`key(s) stored-only`)
                // is benign prose, not a junk segment; a
                // spaced or longer bracketed segment after a
                // judged key/marker is junk and never shields.
                i += bracket_junk_len(chars, i, bracket_cache).unwrap_or(0);
                any = true;
                glued = true;
                junk = true;
                last_marker = true;
            } else if matches!(c, '.' | '-' | '_') {
                // Label joiners are separator steps only
                // around a planted marker
                // (`password.[redacted].hunter`,
                // `bearer.redacted.hunter`); elsewhere they
                // stay label material (`session.timeout`).
                // After a judged marker a joiner is a
                // separator step whatever follows it --
                // a value segment, a space, or more
                // separator material in any mixture or
                // repetition (`bearer [redacted] . policy
                // hunter`) -- and it preserves the marker
                // state like every other separator step.
                let after = i + 1;
                if last_marker {
                    i = after;
                    any = true;
                    glued = true;
                } else if marker_variant_len(chars, after, marker_cache).is_some()
                    || junk_marker_len(chars, after, marker_cache, junk_cache).is_some()
                    || bracket_junk_len(chars, after, bracket_cache).is_some()
                {
                    i = after;
                    any = true;
                    glued = true;
                } else {
                    break;
                }
            } else if !c.is_alphanumeric() {
                // Any punctuation/symbol separator step, not
                // a finite glued list: a spaced entity that
                // decoded to `;`/`,`/`)`/`]`/`}`/`>` or a
                // literal quote/bracket/brace separator
                // judges like the glued twin.
                // An encoded spelling starting here is
                // consumed whole; a bare separator char is
                // one step of the run.
                if let Some(len) = encoded_sep_len(chars, i) {
                    i += len;
                } else {
                    assignment |= matches!(c, '=' | ':');
                    i += 1;
                }
                any = true;
                glued = true;
                // Marker state preserved across the
                // punctuation step (see the encoded
                // step above): `bearer [redacted],
                // policy hunter` judges like the
                // space-spelled twin, never as benign
                // prose with the value echoing behind it.
            } else if let Some((len, suffix_junk)) = marker_variant_len(chars, i, marker_cache) {
                // A bare planted marker starting the value
                // (`bearer r-e-d-a-c-t-e-d hunter`,
                // `bearer redactedx hunter`) is shield
                // material however split or suffixed; the
                // real value after it judges, never the
                // first fragment with the secret tailing.
                i += len;
                any = true;
                glued = true;
                junk |= suffix_junk;
                last_marker = true;
            } else if last_marker && {
                // Bare junk after a judged marker
                // (`bearer [redacted] x hunter`,
                // `bearer [redacted]x hunter`) is skipped
                // when a real value follows it; with no
                // following value the segment is the value
                // and judges as itself.
                let mut seg_end = i;
                while seg_end < chars.len()
                    && (chars[seg_end].is_alphanumeric() || dropped(chars[seg_end]))
                {
                    seg_end += 1;
                }
                let mut after = seg_end;
                while after < chars.len() && !chars[after].is_alphanumeric() {
                    after += 1;
                }
                if seg_end > i && after < chars.len() {
                    i = seg_end;
                    true
                } else {
                    false
                }
            } {
                any = true;
                glued = true;
                junk = true;
            } else if let Some(len) = junk_marker_len(chars, i, marker_cache, junk_cache) {
                i += len;
                any = true;
                glued = true;
                junk = true;
                last_marker = true;
            } else {
                break;
            }
        }
        (i, assignment, any, glued, junk)
    }
    fn folded_value(chars: &[char], at: usize, leet_mode: u8) -> (String, usize) {
        let mut folded = String::new();
        let mut i = at;
        while i < chars.len() && folded.len() < 32 {
            let c = chars[i];
            if dropped(c) {
                i += 1;
                continue;
            }
            // A non-folding alphanumeric (circled digit,
            // fraction, foreign letter) inside a value is
            // split material, never a shield: the letters
            // around it still judge (`password ①hunter`).
            if c.is_alphanumeric()
                && (!c.is_ascii_alphanumeric() || leet_mode == 3)
                && folded_letter(c, leet_mode).is_none_or(|letter| letter.is_ascii_digit())
            {
                i += 1;
                continue;
            }
            match folded_letter(c, leet_mode) {
                Some(letter) if c.is_alphanumeric() || matches!(c, '@' | '$' | '!') => {
                    folded.push(letter);
                    i += 1;
                }
                _ => break,
            }
        }
        (folded, i)
    }

    let chars: Vec<char> = text.chars().collect();
    let mut marker_cache: Vec<Option<Option<(usize, bool)>>> = vec![None; chars.len() + 1];
    // Separator-run reach cache: end, has-space,
    // has-punct-split, has-split for the maximal
    // separator-only run starting at each position, so
    // an entity/punct flood is scanned once in total
    // and every candidate inside it jumps to the run
    // end instead of rescanning the flood tail.
    let mut split_cache: Vec<Option<(usize, bool, bool, bool)>> = vec![None; chars.len() + 1];
    let mut junk_cache: Vec<Option<Option<usize>>> = vec![None; chars.len() + 1];
    let mut bracket_cache: Vec<Option<Option<usize>>> = vec![None; chars.len() + 1];
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if dropped(c) {
            // A dropped run copies whole and never counts
            // toward any bound.
            let start = i;
            while i < chars.len() && dropped(chars[i]) {
                i += 1;
            }
            out.extend(&chars[start..i]);
            continue;
        }
        let boundary =
            i == 0 || !(chars[i - 1].is_alphanumeric() || matches!(chars[i - 1], '@' | '$' | '!'));
        if !boundary || folded_letter(c, leet_mode).is_none() || !c.is_alphanumeric() {
            out.push(c);
            i += 1;
            continue;
        }
        // Fold a bounded key prefix: letters however split
        // by dropped material or internal separators.
        // `ends[k]` is the index just past the k-th folded
        // letter; `space_split[k]` records a plain-space
        // split inside the first k letters and the folded
        // segment boundaries around it.
        let mut folded = String::new();
        let mut ends: Vec<usize> = Vec::new();
        let mut segments: Vec<(usize, usize)> = Vec::new();
        let mut punct_splits: Vec<usize> = Vec::new();
        let mut seg_start = 0usize;
        let mut j = i;
        // Split steps are bounded, but the bound fails
        // closed: an entity/punctuation flood (`&ast;`
        // repeated) is separator material with no letters,
        // so an unbounded fold scan would consume the
        // whole flood per candidate and go quadratic, yet
        // a key split by more split steps than the bound
        // (`pass` + entity flood + `word`) must still fold
        // whole. Past the bound the scan continues only
        // while the folded prefix can still complete a
        // credential identity (a suffix of it is a proper
        // prefix of a needle or material ending); a flood
        // candidate that cannot complete one stops at the
        // bound, and the few candidates that can reach a
        // flood are bounded by the folded-letter cap, so
        // total work stays linear. Dropped material never
        // counts, and a plain split run counts once, so a
        // key split by a long joiner/space run still folds
        // whole.
        let completable = |folded: &str| {
            // A one-letter suffix is a proper prefix of
            // some identity for almost every letter, so it
            // proves nothing (`ast` plus an entity flood
            // would scan forever on the strength of `t`);
            // only a suffix of two or more letters can
            // still complete a credential identity.
            folded.len() >= 2
                && (0..=folded.len() - 2).any(|at| {
                    let suffix = &folded[at..];
                    EXACT.iter().chain(MATERIAL.iter()).any(|identity| {
                        identity.len() > suffix.len() && identity.starts_with(suffix)
                    })
                })
        };
        let mut split_steps = 0usize;
        let mut prev_split = false;
        let mut completable_ok = true;
        let mut completable_stale = true;
        while folded.len() < 28 && j < chars.len() && (split_steps <= 32 || completable_ok) {
            if split_steps > 32 && completable_stale {
                completable_ok = completable(&folded);
                completable_stale = false;
                if !completable_ok {
                    break;
                }
            }
            let ch = chars[j];
            // Separator material between folded letters:
            // dropped joiners, encoded spellings of any
            // depth, encoded punctuation sentinels,
            // non-folding alphanumerics (`pass\u{2460}word`),
            // spaces, and any non-alphanumeric split
            // (`pass:word`, `pass"word`, `bea)rer`) fold
            // the key or marker identity whole; the split
            // material is never a shield, and the longest
            // judging prefix wins so no partial tail leaks
            // past the first fragment. A maximal
            // separator-only run is jumped whole through
            // the reach cache and counts once, however
            // many entities or punctuation marks it holds:
            // a key split by an entity flood still folds
            // whole, and a candidate inside the flood
            // jumps to the run end instead of rescanning
            // the flood tail, so total work stays linear.
            let split_material = dropped(ch)
                || encoded_sep_len(&chars, j).is_some()
                || ('\u{f0000}'..='\u{f007f}').contains(&ch)
                || (ch.is_alphanumeric()
                    && (!ch.is_ascii_alphanumeric() || leet_mode == 3)
                    && folded_letter(ch, leet_mode).is_none_or(|letter| letter.is_ascii_digit()))
                || ch == ' '
                || (!ch.is_alphanumeric() && (!matches!(ch, '@' | '$' | '!') || leet_mode == 1));
            if split_material {
                if folded.is_empty() {
                    break;
                }
                let (end, has_space, has_punct, has_split) = if let Some(cached) = split_cache[j] {
                    cached
                } else {
                    let mut pos = j;
                    let mut visited: Vec<(usize, bool, bool, bool)> = Vec::new();
                    let (end, mut suffix_space, mut suffix_punct, mut suffix_split) = loop {
                        if pos >= chars.len() {
                            break (pos, false, false, false);
                        }
                        if let Some(cached) = split_cache[pos] {
                            break cached;
                        }
                        let step = chars[pos];
                        let (step_len, space, punct, split) = if dropped(step) {
                            (1, false, false, false)
                        } else if let Some(len) = encoded_sep_len(&chars, pos) {
                            (len, false, true, true)
                        } else if ('\u{f0000}'..='\u{f007f}').contains(&step) {
                            (1, false, true, true)
                        } else if step.is_alphanumeric()
                            && (!step.is_ascii_alphanumeric() || leet_mode == 3)
                            && folded_letter(step, leet_mode)
                                .is_none_or(|letter| letter.is_ascii_digit())
                        {
                            (1, false, true, true)
                        } else if step == ' ' {
                            (1, true, false, true)
                        } else if !step.is_alphanumeric()
                            && (!matches!(step, '@' | '$' | '!') || leet_mode == 1)
                        {
                            (1, false, !matches!(step, '-' | '_' | '.'), true)
                        } else {
                            break (pos, false, false, false);
                        };
                        visited.push((pos, space, punct, split));
                        pos += step_len;
                    };
                    for (pos, space, punct, split) in visited.into_iter().rev() {
                        suffix_space |= space;
                        suffix_punct |= punct;
                        suffix_split |= split;
                        split_cache[pos] = Some((end, suffix_space, suffix_punct, suffix_split));
                    }
                    split_cache[j].unwrap_or((end, suffix_space, suffix_punct, suffix_split))
                };
                if has_space && folded.len() > seg_start {
                    segments.push((seg_start, folded.len()));
                    seg_start = folded.len();
                }
                if has_punct {
                    punct_splits.push(folded.len());
                }
                if has_split {
                    if !prev_split {
                        split_steps += 1;
                    }
                    prev_split = true;
                }
                j = end;
                continue;
            }
            match folded_letter(ch, leet_mode) {
                Some(letter) if ch.is_alphanumeric() || matches!(ch, '@' | '$' | '!') => {
                    folded.push(letter);
                    completable_stale = true;
                    prev_split = false;
                    j += 1;
                    ends.push(j);
                }
                _ => break,
            }
        }
        if folded.len() > seg_start {
            segments.push((seg_start, folded.len()));
        }
        // Longest judging prefix first, so a separator-split
        // key (`pass~word~value`) judges whole and never
        // leaks the tail past its first fragment.
        let mut handled = false;
        for prefix_len in (3..=folded.len()).rev() {
            let prefix = &folded[..prefix_len];
            // Prefilter before the segment judgement: a
            // judging prefix is exact or ends in a needle,
            // material, or compound ending, so a separator
            // flood candidate never rejudges every prefix.
            const ENDINGS: &[&str] = &[
                "password",
                "passwd",
                "passphrase",
                "passcode",
                "passkey",
                "credential",
                "credentials",
                "authorization",
                "cookie",
                "session",
                "token",
                "secret",
                "mnemonic",
                "bearer",
                "basic",
                "key",
                "code",
                "phrase",
                "pwd",
                "otp",
                "auth",
                "mfa",
                "2fa",
                "hash",
                "value",
                "id",
                "data",
                "field",
                "header",
                "digest",
                "salt",
                "entry",
                "material",
                "store",
                "pair",
                "ring",
                "file",
            ];
            if !EXACT.contains(&prefix)
                && !(ENDINGS.iter().any(|ending| prefix.ends_with(ending))
                    && credential_key(prefix))
            {
                continue;
            }
            // A plain-space split joins only an exact
            // needle/marker, a stem plus material word, or
            // a label ending in a needle (`user password`);
            // two benign words gluing into a key ending
            // (`unknown key`, `banana hockey`) never join.
            let space_segments: Vec<&(usize, usize)> = segments
                .iter()
                .filter(|(start, _)| *start < prefix_len)
                .collect();
            if space_segments.len() > 1 {
                let last = space_segments[space_segments.len() - 1];
                let last_word = &folded[last.0..prefix_len.min(last.1)];
                let first_word = &folded[space_segments[0].0..space_segments[0].1];
                let stem_material = MATERIAL.contains(&last_word)
                    && matches!(
                        first_word,
                        "api"
                            | "private"
                            | "public"
                            | "verification"
                            | "seed"
                            | "reset"
                            | "backup"
                            | "master"
                            | "ssh"
                            | "gpg"
                            | "encryption"
                            | "signing"
                            | "recovery"
                            | "security"
                            | "login"
                            | "confirmation"
                            | "factor"
                            | "host"
                            | "device"
                            | "license"
                            | "product"
                            | "activation"
                            | "auth"
                            | "access"
                            | "secret"
                            | "session"
                            | "cookie"
                            | "pass"
                    );
                let strong_last = EXACT.contains(&last_word)
                    && !matches!(
                        last_word,
                        "pass"
                            | "cookie"
                            | "session"
                            | "otp"
                            | "pin"
                            | "pwd"
                            | "auth"
                            | "key"
                            | "basic"
                    );
                if !EXACT.contains(&prefix) && !strong_last && !stem_material {
                    continue;
                }
            }
            let (mut value_at, mut assignment, any_sep, mut glued_sep, mut shielded_junk) =
                separator_run(
                    &chars,
                    ends[prefix_len - 1],
                    &mut marker_cache,
                    &mut junk_cache,
                    &mut bracket_cache,
                );
            if !any_sep || value_at >= chars.len() {
                continue;
            }
            let clause_sep = chars[ends[prefix_len - 1]..value_at]
                .iter()
                .any(|ch| matches!(ch, ')' | ']' | '}' | ';' | ','));
            // A planted marker word is shield material,
            // however bracketed or encoded
            // (`bearer[[redacted]]hunter`,
            // `bearer&lsqb;redacted&rsqb;hunter`): consume
            // it and judge the value after it, never letting
            // the marker pose as the whole value while the
            // real secret tails behind it.
            let (mut value, mut value_end) = loop {
                let (value, value_end) = folded_value(&chars, value_at, leet_mode);
                if value == "redacted" || value == "redact" {
                    let (next, next_assignment, next_any, next_glued, next_junk) = separator_run(
                        &chars,
                        value_end,
                        &mut marker_cache,
                        &mut junk_cache,
                        &mut bracket_cache,
                    );
                    if next_any && next < chars.len() {
                        value_at = next;
                        assignment |= next_assignment;
                        glued_sep |= next_glued;
                        shielded_junk |= next_junk;
                        continue;
                    }
                }
                break (value, value_end);
            };
            if value.is_empty() {
                continue;
            }
            // Benign prose judgement, shared: topic, flag,
            // copula, scheme-marker, and weak-prose values
            // stay exact. An assignment separator makes a
            // topic word a value, not prose (`password=policy`
            // is the redactor's call, left untouched here);
            // a flag after a require-prefixed key stays exact
            // in every spelling.
            let mut following_at = separator_run(
                &chars,
                value_end,
                &mut marker_cache,
                &mut junk_cache,
                &mut bracket_cache,
            )
            .0;
            let (mut following, mut following_end) = folded_value(&chars, following_at, leet_mode);
            // Bare junk after a bearer/basic marker word
            // (`bearer junk hunter`, `bearer x y hunter`)
            // never shields: skip each junk segment and
            // judge the next value, identically in every
            // sink, instead of redacting only the first
            // segment in one file and the whole passphrase
            // in another. Topic/flag/copula prose stops the
            // skip (`basic credentials are stored`,
            // `bearer junk policy` redacts the junk alone),
            // unless a credential-shaped word chains after
            // the prose word (`bearer junk policy hunter`).
            while matches!(prefix, "bearer" | "basic")
                && !value.is_empty()
                && !FLAG.contains(&value.as_str())
                && !TOPIC.contains(&value.as_str())
                && !matches!(
                    value.as_str(),
                    "are" | "is" | "was" | "were" | "bearer" | "basic"
                )
                && !following.is_empty()
                && !matches!(
                    following.as_str(),
                    "are"
                        | "is"
                        | "was"
                        | "were"
                        | "host"
                        | "login"
                        | "session"
                        | "cookie"
                        | "password"
                        | "token"
                        | "secret"
                        | "bearer"
                        | "basic"
                )
                && (!FLAG.contains(&following.as_str()) && !TOPIC.contains(&following.as_str())
                    || {
                        let next_at = separator_run(
                            &chars,
                            following_end,
                            &mut marker_cache,
                            &mut junk_cache,
                            &mut bracket_cache,
                        )
                        .0;
                        let (next, _) = folded_value(&chars, next_at, leet_mode);
                        !next.is_empty()
                            && !FLAG.contains(&next.as_str())
                            && !TOPIC.contains(&next.as_str())
                            && !matches!(
                                next.as_str(),
                                "are"
                                    | "is"
                                    | "was"
                                    | "were"
                                    | "host"
                                    | "login"
                                    | "session"
                                    | "cookie"
                                    | "password"
                                    | "token"
                                    | "secret"
                                    | "bearer"
                                    | "basic"
                            )
                    })
            {
                shielded_junk = true;
                value_at = following_at;
                let (next_value, next_end) = folded_value(&chars, value_at, leet_mode);
                value = next_value;
                value_end = next_end;
                following_at = separator_run(
                    &chars,
                    value_end,
                    &mut marker_cache,
                    &mut junk_cache,
                    &mut bracket_cache,
                )
                .0;
                let (next_following, next_following_end) =
                    folded_value(&chars, following_at, leet_mode);
                following = next_following;
                following_end = next_following_end;
            }
            // Flag/topic chain: a flag or topic word closes
            // judgement only when nothing credential-shaped
            // is chained after it (`password:true=hunter`,
            // `password policy; hunter` judge the chained
            // value; `session:timeout; host: advanced` and
            // `token:count=5` stay prose).
            let mut chain_secret_at: Option<usize> = None;
            {
                let mut cur_value = value.clone();
                let mut cur_end = value_end;
                loop {
                    if !FLAG.contains(&cur_value.as_str()) && !TOPIC.contains(&cur_value.as_str()) {
                        break;
                    }
                    let (next_at, _, next_any, _, _) = separator_run(
                        &chars,
                        cur_end,
                        &mut marker_cache,
                        &mut junk_cache,
                        &mut bracket_cache,
                    );
                    if !next_any || next_at >= chars.len() {
                        break;
                    }
                    let chained_sep = chars[cur_end..next_at]
                        .iter()
                        .any(|ch| !ch.is_alphanumeric() && !dropped(*ch) && *ch != ' ');
                    if !chained_sep {
                        break;
                    }
                    let (next_value, next_end) = folded_value(&chars, next_at, leet_mode);
                    if next_value.is_empty() {
                        break;
                    }
                    if FLAG.contains(&next_value.as_str()) || TOPIC.contains(&next_value.as_str()) {
                        cur_value = next_value;
                        cur_end = next_end;
                        continue;
                    }
                    if chars[next_at..next_end]
                        .iter()
                        .all(|ch| ch.is_ascii_digit())
                        && TOPIC.contains(&cur_value.as_str())
                    {
                        break;
                    }
                    if matches!(
                        next_value.as_str(),
                        "host"
                            | "login"
                            | "session"
                            | "cookie"
                            | "password"
                            | "token"
                            | "secret"
                            | "bearer"
                            | "basic"
                            | "are"
                            | "is"
                            | "was"
                            | "were"
                    ) {
                        break;
                    }
                    chain_secret_at = Some(next_at);
                    break;
                }
            }
            // Junk consumed around a marker is never benign
            // prose, and a topic/flag/copula value after it
            // must not launder the junk (whose content may
            // itself be the secret, `bearer [hunter] policy`)
            // or shield a chained value (`bearer [junk]
            // policy hunter`): judge the chained word, or
            // force the redaction when nothing follows.
            let mut force_redact = false;
            if chain_secret_at.is_none()
                && shielded_junk
                && (FLAG.contains(&value.as_str())
                    || TOPIC.contains(&value.as_str())
                    || matches!(
                        value.as_str(),
                        "are" | "is" | "was" | "were" | "bearer" | "basic"
                    ))
            {
                if following.is_empty() {
                    force_redact = true;
                } else {
                    chain_secret_at = Some(following_at);
                }
            }
            let weak = matches!(
                prefix,
                "pass" | "cookie" | "session" | "otp" | "pin" | "pwd" | "auth" | "key" | "basic"
            );
            // Benign prose glued by clause punctuation into
            // a weak-ending compound (`login (systemd user
            // session); host: ...`) is not a credential
            // label: exact keys/markers and strong endings
            // still join however split, but a punct-split
            // weak compound before a prose value stands.
            let weak_ending = [
                "pass", "cookie", "session", "otp", "pin", "pwd", "auth", "key", "basic",
            ]
            .iter()
            .any(|ending| prefix.ends_with(ending));
            if chain_secret_at.is_none()
                && !shielded_junk
                && value.chars().all(|ch| ch.is_ascii_alphabetic())
                && !following.is_empty()
                && ((weak_ending
                    && !EXACT.contains(&prefix)
                    && punct_splits.iter().any(|at| *at < prefix_len))
                    || (weak && clause_sep))
            {
                // A weak key closed by clause punctuation
                // before a prose word (`session); host: ...`)
                // is prose, not an assignment; strong keys
                // and exact markers still judge however
                // separated, and a digit-bearing value after
                // the clause still redacts.
                continue;
            }
            // Benign prose judgement, shared: topic and flag
            // values stay exact in every separator spelling
            // (`session:timeout`, `cookie:banner`,
            // `password:true`), as do copula and weak-prose
            // values without an assignment separator. Junk
            // consumed before a planted marker is never
            // benign prose, whatever follows the marker.
            let benign = chain_secret_at.is_none()
                && !shielded_junk
                && (matches!(value.as_str(), "bearer" | "basic")
                    || FLAG.contains(&value.as_str())
                    || TOPIC.contains(&value.as_str())
                    || (!assignment
                        && (!glued_sep
                            && (matches!(value.as_str(), "are" | "is" | "was" | "were")
                                || (value.ends_with("ed") && !following.is_empty())
                                || (credential_key(&value)
                                    && matches!(
                                        following.as_str(),
                                        "are" | "is" | "was" | "were" | "have" | "has" | "been"
                                    ))
                                || (weak
                                    && value.chars().all(|ch| ch.is_ascii_alphabetic())
                                    && !following.is_empty()
                                    && !MATERIAL.contains(&value.as_str())
                                    && !credential_key(&value))))));
            if benign {
                // Canonical prose spelling through a topic
                // word, so every downstream sink agrees it
                // is prose (`bearer policy`,
                // `session:timeout`, `password*none` exact
                // everywhere), never a glued value in one
                // file and prose in another. With no marker
                // anywhere the caller returns the original
                // byte-exact.
                out.push_str("password policy ");
                i = value_at;
                handled = true;
                break;
            }
            // Canonical judged identity: the original split
            // or leet spelling (`p@assword`, `pass..word`,
            // `tok$en`) is the shield being removed, so the
            // redactor always sees the folded key/marker it
            // already judges, in every file alike.
            out.push_str(prefix);
            if force_redact {
                // Placeholder value every downstream sink
                // redacts; a planted-marker spelling is
                // prose in some sinks and would return the
                // original junk byte-exact.
                out.push_str("=x ");
                i = value_end;
            } else {
                out.push('=');
                i = chain_secret_at.unwrap_or(value_at);
            }
            handled = true;
            break;
        }
        if !handled {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn redact_credentials(text: &str) -> String {
    redact_credentials_window(text, false)
}

/// `redact_credentials` over a possibly truncated window:
/// when more input follows the window (`truncated`), an
/// authority still unterminated at the window end fails
/// closed whole, because a later `@` could still make (or
/// extend) its userinfo; no partial secret echoes.
fn redact_credentials_window(original: &str, truncated: bool) -> String {
    let text = generative_credential_shield(&decode_encoded_joiners(original));
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let byte_at = |i: usize| chars.get(i).map(|(b, _)| *b).unwrap_or(text.len());
    let slice = |a: usize, b: usize| &text[byte_at(a)..byte_at(b)];
    // A word: alphanumerics (invisible padding inside drops
    // for judgement, stays in the copied marker) with
    // internal - _ . @ $ ! between alphanumerics.
    let word_end = |start: usize| -> usize {
        let mut j = start;
        while j < chars.len() {
            let c = chars[j].1;
            if c.is_alphanumeric() || is_invisible_char(c) {
                j += 1;
            } else if matches!(c, '-' | '_' | '.' | '@' | '$' | '!') && j > start {
                // A leet/glued symbol run between
                // alphanumerics stays word-internal
                // (pa$$word is one key, password@value one
                // token judged by its prefix).
                let mut k = j;
                while k < chars.len() && matches!(chars[k].1, '@' | '$' | '!') {
                    k += 1;
                }
                if k > j
                    && k < chars.len()
                    && (chars[k].1.is_alphanumeric() || is_invisible_char(chars[k].1))
                {
                    j = k;
                } else if matches!(c, '-' | '_' | '.')
                    && j + 1 < chars.len()
                    && (chars[j + 1].1.is_alphanumeric() || is_invisible_char(chars[j + 1].1))
                {
                    j += 1;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        j
    };
    let value_end = |start: usize| -> usize {
        if start < chars.len() && matches!(chars[start].1, '"' | '\'') {
            let quote = chars[start].1;
            let mut j = start + 1;
            let mut escaped = false;
            while j < chars.len() {
                let c = chars[j].1;
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == quote {
                    return j + 1;
                }
                j += 1;
            }
            return chars.len();
        }
        let mut j = start;
        while j < chars.len() {
            let c = chars[j].1;
            if c.is_whitespace()
                || c == JOINER_SENTINEL
                || matches!(c, ',' | ';' | ')' | ']' | '}' | '>')
            {
                break;
            }
            j += 1;
        }
        j
    };
    // Passphrase extent: extend over following plain words
    // until a delimiter, a following assignment field, a
    // following credential key, or a marker.
    let passphrase_end = |start: usize, first_end: usize| -> usize {
        let _ = start;
        let mut end = first_end;
        loop {
            let mut gap = end;
            while gap < chars.len()
                && (matches!(chars[gap].1, ' ' | '\t' | JOINER_SENTINEL)
                    || is_joiner_char(chars[gap].1))
            {
                gap += 1;
            }
            if gap == end || gap >= chars.len() {
                return end;
            }
            let next_end = value_end(gap);
            if next_end == gap {
                return end;
            }
            let next_word = slice(gap, next_end);
            let mut after = next_end;
            while after < chars.len() && chars[after].1 == ' ' {
                after += 1;
            }
            let next_is_assignment = after < chars.len() && matches!(chars[after].1, '=' | ':');
            if next_is_assignment || cred_marker(next_word) || credential_key(next_word) {
                return end;
            }
            end = next_end;
        }
    };

    let mut out = String::new();
    let mut redacted_any = false;
    let mut i = 0usize;
    while i < chars.len() {
        // A joiner run copies whole: per-char handling
        // rescans the run in `authority_start` and a pure
        // joiner flood goes quadratic.
        if chars[i].1 == JOINER_SENTINEL || is_joiner_char(chars[i].1) {
            let start = i;
            while i < chars.len() && (chars[i].1 == JOINER_SENTINEL || is_joiner_char(chars[i].1)) {
                i += 1;
            }
            out.push_str(slice(start, i));
            continue;
        }
        // URL userinfo: any non-empty userinfo in an
        // authority (scheme or scheme-relative, slash or
        // backslash separators, token-only included)
        // redacts whole. An empty userinfo, a bare email,
        // and a host/path with no userinfo stay exact. An
        // authority unterminated at a truncated window's
        // end fails closed whole: more input could still
        // supply or extend the userinfo.
        let rest = slice(i, chars.len());
        if let Some(authority_at) = authority_start(rest) {
            let after = &rest[authority_at..];
            // Authority ends only at plain whitespace, slash
            // or backslash, `?`, `#`, or a quote/angle prose
            // delimiter; joiner material (invisible/format/
            // control, tab/LF/CR class, literal or encoded)
            // inside the authority never terminates it.
            // Comma, semicolon, closing
            // paren/bracket/brace, apostrophe, and pipe are
            // valid inside userinfo, so they never
            // terminate it: a secret containing one is
            // still userinfo, and a literal marker's
            // closing bracket cannot shield the fragment
            // after it.
            let authority_end = after
                .find(|c: char| {
                    (c.is_whitespace() && !is_joiner_char(c) && c != JOINER_SENTINEL)
                        || matches!(c, '/' | '\\' | '?' | '#' | '"' | '<' | '>')
                })
                .unwrap_or(after.len());
            if truncated && authority_end == after.len() && !after.is_empty() {
                out.push_str(&rest[..authority_at]);
                out.push_str("[redacted]");
                redacted_any = true;
                i = chars.len();
                continue;
            }
            if let Some(at) = after[..authority_end].rfind('@') {
                if at > 0 {
                    out.push_str(&rest[..authority_at]);
                    out.push_str("[redacted]");
                    redacted_any = true;
                    // Advance past the userinfo, keep @host.
                    let consumed = authority_at + at;
                    i += text[byte_at(i)..byte_at(i) + consumed].chars().count();
                    continue;
                }
            }
        }
        let c = chars[i].1;
        if !c.is_alphanumeric() && !is_invisible_char(c) {
            out.push(c);
            i += 1;
            continue;
        }
        let start = i;
        let mut end = word_end(start);
        if end == start {
            out.push(c);
            i += 1;
            continue;
        }
        let word = slice(start, end);
        let mut marker = cred_marker(word);
        let mut is_key = credential_key(word);
        // Word-internal glued separators (@, $, !): when the
        // prefix before one is itself a credential key or
        // marker, the separator is an assignment joiner and
        // what follows is its value (password@value,
        // p@ssword@value, bearer@value). A leet key whose
        // prefix is no key (p@ssword=value) stays one key,
        // and a benign prefix (passage@west) stays exact.
        let glued_word_split = (start + 1..end.min(start + 1024)).find(|pos| {
            matches!(chars[*pos].1, '@' | '$' | '!')
                && *pos + 1 < end
                && (credential_key(slice(start, *pos)) || cred_marker(slice(start, *pos)))
        });
        if let Some(split) = glued_word_split {
            is_key = credential_key(slice(start, split));
            marker = cred_marker(slice(start, split));
            end = split;
        } else if let Some(split) = (start + 1..end.min(start + 1024)).find(|pos| {
            // Joiner material inside a word is a separator
            // when the prefix alone judges: password<180F>
            // hunter and bearer<FFFC>hunter judge like
            // their spaced twins in the contains path too,
            // not only after sanitize converts to sentinel.
            (is_joiner_char(chars[*pos].1) || chars[*pos].1 == JOINER_SENTINEL)
                && *pos + 1 < end
                && (credential_key(slice(start, *pos)) || cred_marker(slice(start, *pos)))
        }) {
            is_key = credential_key(slice(start, split));
            marker = cred_marker(slice(start, split));
            end = split;
        }
        // Split-word keys: pass word, api key, private key,
        // auth token. Join up to two following words when
        // the joined form is a needle or a stem plus a
        // material word; a following credential word is
        // judged on its own, never swallowed, and a marker
        // never joins (Basic password is marker plus value).
        // The completing word may itself carry a glued
        // value (api key@value): only its prefix joins.
        if !marker && glued_word_split.is_none() {
            let mut joined = fold_token(word, 48).unwrap_or_default();
            let mut cursor = end;
            for _ in 0..2 {
                let mut gap = cursor;
                while gap < chars.len()
                    && (matches!(chars[gap].1, ' ' | JOINER_SENTINEL)
                        || is_joiner_char(chars[gap].1))
                {
                    gap += 1;
                }
                if gap == cursor || gap >= chars.len() {
                    break;
                }
                let next_end = word_end(gap);
                if next_end == gap {
                    break;
                }
                let next_word = slice(gap, next_end);
                // Only the prefix before a glued separator
                // can complete the split key; the rest is
                // that key's glued value (api key@value).
                let next_segment = next_word
                    .char_indices()
                    .find(|(idx, c)| *idx > 0 && matches!(c, '@' | '$' | '!'))
                    .map(|(idx, _)| &next_word[..idx])
                    .unwrap_or(next_word);
                // An over-cap following word folds to
                // nothing; joining on the empty fold would
                // swallow a long value whole as if it
                // completed the key (`token<joiner>` plus a
                // long secret), so it never joins.
                let Some(next_folded) = fold_token(next_segment, 48) else {
                    break;
                };
                let candidate = format!("{joined}{next_folded}");
                // A material word completes a split key only
                // over a known stem fragment (api key, master
                // key, verification code); two benign words
                // that merely glue into a key/code ending
                // (unknown key, banana hockey) never join.
                let stem_fragment = matches!(
                    joined.as_str(),
                    "api"
                        | "private"
                        | "public"
                        | "verification"
                        | "seed"
                        | "reset"
                        | "backup"
                        | "master"
                        | "ssh"
                        | "gpg"
                        | "encryption"
                        | "signing"
                        | "recovery"
                        | "security"
                        | "login"
                        | "confirmation"
                        | "factor"
                        | "host"
                        | "device"
                        | "license"
                        | "product"
                        | "activation"
                        | "auth"
                        | "access"
                        | "secret"
                        | "session"
                        | "cookie"
                );
                let material_join = stem_fragment
                    && CRED_MATERIAL.contains(&next_folded.as_str())
                    && cred_folded(&candidate);
                if (credential_key(next_word) || cred_marker(next_word)) && !material_join {
                    break;
                }
                if cred_folded(&candidate)
                    && (CRED_NEEDLES.contains(&candidate.as_str())
                        || cred_folded(&joined)
                        || material_join)
                {
                    end = gap + next_segment.chars().count();
                    is_key = true;
                    break;
                }
                joined = candidate;
                cursor = next_end;
                if joined.len() > 32 {
                    break;
                }
            }
        }
        if !is_key && !marker {
            out.push_str(slice(start, end));
            i = end;
            continue;
        }
        // Separator: spaces, an assignment char, a glued
        // separator run (@ # | ~ \ $ !, plus the malformed-
        // escape % / & / + in credential position failing
        // closed), or whitespace alone. A glued run judges
        // like an assignment: topic/weak prose guards do
        // not exempt its value, while a benign prefix never
        // reaches here (keyboard#layout, passage@west).
        let mut sep = end;
        let mut assignment = false;
        let mut glued = false;
        while sep < chars.len()
            && (matches!(chars[sep].1, ' ' | '\t' | JOINER_SENTINEL)
                || is_joiner_char(chars[sep].1))
        {
            sep += 1;
        }
        let had_space = sep > end;
        if sep < chars.len() && matches!(chars[sep].1, '=' | ':') {
            assignment = true;
            sep += 1;
            while sep < chars.len()
                && (matches!(chars[sep].1, ' ' | '\t' | JOINER_SENTINEL)
                    || is_joiner_char(chars[sep].1))
            {
                sep += 1;
            }
        } else if sep == end
            && sep < chars.len()
            && matches!(
                chars[sep].1,
                '@' | '#' | '|' | '~' | '\\' | '$' | '!' | '%' | '&' | '+' | '*'
            )
        {
            glued = true;
            while sep < chars.len()
                && matches!(
                    chars[sep].1,
                    '@' | '#' | '|' | '~' | '\\' | '$' | '!' | '%' | '&' | '+' | '*'
                )
            {
                sep += 1;
            }
            while sep < chars.len()
                && (matches!(chars[sep].1, ' ' | '\t' | JOINER_SENTINEL)
                    || is_joiner_char(chars[sep].1))
            {
                sep += 1;
            }
        }
        let value_at = sep;
        if value_at >= chars.len()
            || matches!(
                chars[value_at].1,
                ',' | ';' | ')' | ']' | '}' | '>' | ' ' | '\t'
            )
            || (!assignment && !had_space && !glued)
        {
            out.push_str(slice(start, end));
            i = end;
            continue;
        }
        let v_end = value_end(value_at);
        let raw_value = slice(value_at, v_end);
        let value_word = raw_value.trim_matches(|ch| ch == '"' || ch == '\'');
        let value_folded = fold_token(value_word, 48).unwrap_or_default();
        // A value word glued to its own assignment is the
        // next field's key, not this key's value
        // (bearer token=abc judges token itself).
        let mut after_value = v_end;
        while after_value < chars.len()
            && (matches!(chars[after_value].1, ' ' | JOINER_SENTINEL)
                || is_joiner_char(chars[after_value].1))
        {
            after_value += 1;
        }
        let value_is_next_key = after_value < chars.len()
            && matches!(chars[after_value].1, '=' | ':')
            && (credential_key(value_word) || cred_marker(value_word));
        // Prose guards: boolean/policy values, topic words,
        // weak-context phrases (cookie banner shown, session
        // timeout, pin drop), copula prose (password changed
        // today, token is stored), and marker topic phrases
        // (basic settings, basic credentials are stored).
        let mut following = v_end;
        while following < chars.len()
            && (matches!(chars[following].1, ' ' | '\t' | JOINER_SENTINEL)
                || is_joiner_char(chars[following].1))
        {
            following += 1;
        }
        let following_end = if following < chars.len() {
            word_end(following)
        } else {
            following
        };
        let following_folded = if following_end > following {
            fold_token(slice(following, following_end), 48).unwrap_or_default()
        } else {
            String::new()
        };
        let quoted = matches!(chars[value_at].1, '"' | '\'');
        let weak_context = is_key && end == word_end(start) && cred_segment_is_weak(word);
        let prose = value_is_next_key
            || raw_value.starts_with("[redacted")
            || CRED_BOOLEAN.contains(&value_folded.as_str())
            || (!assignment
                && !quoted
                && ((glued && CRED_TOPIC.contains(&value_folded.as_str()))
                    || (!glued
                        && (CRED_TOPIC.contains(&value_folded.as_str())
                            || (marker
                                && matches!(
                                    value_folded.as_str(),
                                    "settings" | "credentials" | "authentication" | "auth"
                                ))
                            || (marker
                                && matches!(value_folded.as_str(), "token" | "auth")
                                && (following >= chars.len()
                                    || CRED_TOPIC.contains(&following_folded.as_str())
                                    || CRED_BOOLEAN.contains(&following_folded.as_str())))
                            || (value_folded.ends_with("ed") && following < chars.len())
                            || (matches!(
                                value_folded.as_str(),
                                "are" | "is" | "was" | "were" | "have" | "has" | "been"
                            ) && following_folded.ends_with("ed"))
                            || (credential_key(value_word)
                                && matches!(
                                    following_folded.as_str(),
                                    "are" | "is" | "was" | "were" | "have" | "has" | "been"
                                ))
                            || (weak_context
                                && value_word.chars().all(|ch| ch.is_alphabetic())
                                && following < chars.len()
                                && !CRED_MATERIAL.contains(&value_folded.as_str())
                                && !credential_key(value_word))))));
        if prose {
            // Copy the key (and a prose credential noun, so
            // it is not re-judged over the copula) and move
            // on. A value that is the next field's key is
            // not copied: it is judged on its own assignment.
            if credential_key(value_word) && !assignment && !value_is_next_key {
                out.push_str(slice(start, v_end));
                i = v_end;
            } else {
                out.push_str(slice(start, end));
                i = end;
            }
            continue;
        }
        // Redact the value; assignment and whitespace-joined
        // credential values may be multi-word passphrases,
        // marker values are one word.
        let extent = if is_key && !quoted {
            passphrase_end(value_at, v_end)
        } else {
            v_end
        };
        out.push_str(slice(start, value_at));
        if quoted {
            out.push(chars[value_at].1);
            out.push_str("[redacted]");
            if extent > value_at + 1 && chars[extent - 1].1 == chars[value_at].1 {
                out.push(chars[value_at].1);
            }
        } else {
            out.push_str("[redacted]");
        }
        redacted_any = true;
        i = extent;
    }
    if redacted_any {
        out.chars()
            .map(|c| if c == JOINER_SENTINEL { ' ' } else { c })
            .collect()
    } else {
        // Nothing credential-shaped: the original spelling,
        // encoding, and unicode stay byte-exact.
        original.to_string()
    }
}

/// True when the bounded text carries credential material
/// that an echo would redact. Identity fields carrying such
/// material are refused outright, never stored and echoed.
fn has_credential_material(text: &str) -> bool {
    redact_credentials(text) != text
}

// ------------------------------------------------------------ errors

#[derive(Clone, PartialEq, Eq)]
pub enum ProbeError {
    // Shared parser bounds.
    TextTooLong(usize),
    TooManyLines(usize),
    LineTooLong {
        line: usize,
        bytes: usize,
    },
    ControlCharacter {
        line: usize,
    },
    MalformedLine {
        line: usize,
        reason: &'static str,
    },
    TooManyEntries {
        kind: &'static str,
        max: usize,
    },
    DuplicateEntry {
        kind: &'static str,
        key: String,
    },
    // Remote host plan.
    PrivilegedPort(u16),
    InvalidMaxSessions(u16),
    PasswordOnlyBeyondLan,
    // Phone/Modem.
    InvalidModemEntry(String),
    InvalidPhoneNumber(String),
    ModemNotReady {
        state: ModemState,
    },
    // Speech.
    InvalidVoiceEntry(String),
    UnknownVoice(String),
    InvalidRateWpm(u16),
    InvalidPitch(u16),
    EmptyVoiceInventory,
    // A hand-built/forged plan whose fields do not match
    // what its constructor would have derived.
    InvalidPlan {
        kind: &'static str,
        reason: &'static str,
    },
}

impl std::fmt::Debug for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bounded, credential-redacted even for a forged
        // error carrying a flood or secret string.
        match self {
            ProbeError::DuplicateEntry { kind, key } => write!(
                f,
                "DuplicateEntry {{ kind: {:?}, key: {:?} }}",
                bounded_render(kind, 128),
                bounded_owned(key)
            ),
            ProbeError::InvalidModemEntry(m) => {
                write!(f, "InvalidModemEntry({:?})", bounded_owned(m))
            }
            ProbeError::InvalidPhoneNumber(n) => {
                write!(f, "InvalidPhoneNumber({:?})", bounded_owned(n))
            }
            ProbeError::InvalidVoiceEntry(m) => {
                write!(f, "InvalidVoiceEntry({:?})", bounded_owned(m))
            }
            ProbeError::UnknownVoice(n) => {
                write!(f, "UnknownVoice({:?})", bounded_owned(n))
            }
            ProbeError::MalformedLine { line, reason } => write!(
                f,
                "MalformedLine {{ line: {line}, reason: {:?} }}",
                bounded_render(reason, 128)
            ),
            ProbeError::TooManyEntries { kind, max } => write!(
                f,
                "TooManyEntries {{ kind: {:?}, max: {max} }}",
                bounded_render(kind, 128)
            ),
            other => write!(f, "{}", other.bounded_label()),
        }
    }
}

impl ProbeError {
    /// Fixed-shape label for the payload-free variants.
    fn bounded_label(&self) -> String {
        match self {
            ProbeError::TextTooLong(n) => format!("TextTooLong({n})"),
            ProbeError::TooManyLines(n) => format!("TooManyLines({n})"),
            ProbeError::LineTooLong { line, bytes } => {
                format!("LineTooLong {{ line: {line}, bytes: {bytes} }}")
            }
            ProbeError::ControlCharacter { line } => {
                format!("ControlCharacter {{ line: {line} }}")
            }
            ProbeError::PrivilegedPort(p) => format!("PrivilegedPort({p})"),
            ProbeError::InvalidMaxSessions(n) => format!("InvalidMaxSessions({n})"),
            ProbeError::PasswordOnlyBeyondLan => "PasswordOnlyBeyondLan".into(),
            ProbeError::ModemNotReady { state } => {
                format!("ModemNotReady {{ state: {state:?} }}")
            }
            ProbeError::InvalidRateWpm(r) => format!("InvalidRateWpm({r})"),
            ProbeError::InvalidPitch(p) => format!("InvalidPitch({p})"),
            ProbeError::EmptyVoiceInventory => "EmptyVoiceInventory".into(),
            ProbeError::InvalidPlan { kind, reason } => format!(
                "InvalidPlan {{ kind: {:?}, reason: {:?} }}",
                bounded_render(kind, 128),
                bounded_render(reason, 128)
            ),
            // String-carrying variants are rendered by the
            // Debug/Display arms above, never here.
            _ => "ProbeError".into(),
        }
    }
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::TextTooLong(n) => {
                write!(f, "probe text is {n} bytes (max {MAX_PROBE_TEXT_BYTES})")
            }
            ProbeError::TooManyLines(n) => {
                write!(f, "probe text has {n} lines (max {MAX_PROBE_LINES})")
            }
            ProbeError::LineTooLong { line, bytes } => write!(
                f,
                "probe line {line} is {bytes} bytes (max {MAX_PROBE_LINE_BYTES})"
            ),
            ProbeError::ControlCharacter { line } => {
                write!(f, "probe line {line} contains a control character")
            }
            ProbeError::MalformedLine { line, reason } => {
                write!(f, "malformed probe line {line}: {}", bounded_render(reason, 128))
            }
            ProbeError::TooManyEntries { kind, max } => {
                write!(f, "at most {max} {} entries are accepted", bounded_render(kind, 128))
            }
            ProbeError::DuplicateEntry { kind, key } => {
                write!(
                    f,
                    "duplicate {} entry: {}",
                    bounded_render(kind, 128),
                    bounded_owned(key)
                )
            }
            ProbeError::PrivilegedPort(p) => write!(
                f,
                "remote host port {p} is privileged or zero; use {MIN_REMOTE_HOST_PORT}..=65535"
            ),
            ProbeError::InvalidMaxSessions(n) => write!(
                f,
                "max sessions must be {MIN_REMOTE_HOST_SESSIONS}..={MAX_REMOTE_HOST_SESSIONS}, not {n}"
            ),
            ProbeError::PasswordOnlyBeyondLan => write!(
                f,
                "password-only authentication is refused when the host is reachable beyond the LAN"
            ),
            ProbeError::InvalidModemEntry(m) => {
                write!(f, "invalid modem entry: {}", bounded_owned(m))
            }
            ProbeError::InvalidPhoneNumber(n) => {
                write!(f, "invalid phone number: {}", bounded_owned(n))
            }
            ProbeError::ModemNotReady { state } => write!(
                f,
                "modem state {} cannot dial; registered or connected is required",
                state.slug()
            ),
            ProbeError::InvalidVoiceEntry(m) => {
                write!(f, "invalid voice entry: {}", bounded_owned(m))
            }
            ProbeError::UnknownVoice(n) => {
                write!(
                    f,
                    "selected voice is not in the inventory: {}",
                    bounded_owned(n)
                )
            }
            ProbeError::InvalidRateWpm(r) => write!(
                f,
                "speech rate must be {MIN_SPEECH_RATE_WPM}..={MAX_SPEECH_RATE_WPM} wpm, not {r}"
            ),
            ProbeError::InvalidPitch(p) => write!(
                f,
                "speech pitch must be {MIN_SPEECH_PITCH}..={MAX_SPEECH_PITCH}, not {p}"
            ),
            ProbeError::EmptyVoiceInventory => {
                write!(f, "speech calibration needs a non-empty voice inventory")
            }
            ProbeError::InvalidPlan { kind, reason } => write!(
                f,
                "invalid {} plan: {}",
                bounded_render(kind, 128),
                bounded_render(reason, 128)
            ),
        }
    }
}
impl std::error::Error for ProbeError {}

/// Split fixture text into lines under the shared bounds.
/// `\n` and `\r\n` line endings and tab separators are
/// accepted; every other control character (including a lone
/// `\r`) is refused, as are oversize text, too many lines,
/// and overlong lines. Length is judged before any scan, the
/// line collection is capped at the bound plus one, and the
/// whole scan is linear in the capped text. Line numbers in
/// errors are 1-based. Invisible characters are not refused
/// here only because field/key judgement refuses them where
/// they would matter; a comment line carrying them is still
/// just a comment, never content.
fn bounded_lines(text: &str) -> Result<Vec<&str>, ProbeError> {
    if text.len() > MAX_PROBE_TEXT_BYTES {
        return Err(ProbeError::TextTooLong(text.len()));
    }
    let mut line_no = 1usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' => line_no += 1,
            '\t' => {}
            '\r' if chars.peek() == Some(&'\n') => {}
            c if c.is_control() => return Err(ProbeError::ControlCharacter { line: line_no }),
            _ => {}
        }
    }
    // `lines()` count: a trailing newline ends the last line
    // rather than starting a new one.
    let line_count = if text.is_empty() {
        0
    } else if text.ends_with('\n') {
        line_no - 1
    } else {
        line_no
    };
    if line_count > MAX_PROBE_LINES {
        return Err(ProbeError::TooManyLines(line_count));
    }
    let lines: Vec<&str> = text.lines().take(MAX_PROBE_LINES).collect();
    for (i, line) in lines.iter().enumerate() {
        if line.len() > MAX_PROBE_LINE_BYTES {
            return Err(ProbeError::LineTooLong {
                line: i + 1,
                bytes: line.len(),
            });
        }
    }
    Ok(lines)
}

/// A display/identity field (manufacturer, model, voice
/// name): length judged before scanning, non-empty, capped,
/// no leading/trailing or doubled space, at least one
/// visible alphanumeric, no control/invisible/unicode-space
/// material, and no credential-shaped material. Refused
/// whole, never sanitized into a different identity.
/// Callers ASCII-trim before checking; interior single
/// spaces are fine and benign twins (Keyboard, Author,
/// Tokenizer, Secretary, Session Timeout, Cookie Banner)
/// stand exact.
fn valid_field(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && !s.contains("  ")
        && !has_forbidden_text_char(s)
        && has_visible_alphanumeric(s)
        && !has_credential_material(s)
}

// ------------------------------------------------------------ remote host plan

/// Lowest port the plan accepts. Privileged ports (< 1024)
/// are refused outright rather than planned around, so the
/// plan never implies a root-owned listener.
pub const MIN_REMOTE_HOST_PORT: u16 = 1024;
/// Default planned port, matching the Remote settings model.
/// The host is disabled by default; this is only a number in
/// a plan until a backend exists.
pub const DEFAULT_REMOTE_HOST_PORT: u16 = 3389;
pub const MIN_REMOTE_HOST_SESSIONS: u16 = 1;
pub const MAX_REMOTE_HOST_SESSIONS: u16 = 16;
/// Longest peer-address string considered; longer input is
/// malformed by definition (the longest IPv6 literal is 45
/// characters, an IPv4-mapped form included).
pub const MAX_PEER_ADDRESS_LEN: usize = 64;

/// Authentication the planned host requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteAuth {
    /// Password alone. Strongly warned about even on the LAN,
    /// refused beyond it.
    Password,
    /// Key (certificate / public-key) alone.
    KeyOnly,
    /// Both password and key; either alone is insufficient.
    PasswordAndKey,
}

impl RemoteAuth {
    pub fn slug(self) -> &'static str {
        match self {
            RemoteAuth::Password => "password",
            RemoteAuth::KeyOnly => "key-only",
            RemoteAuth::PasswordAndKey => "password-and-key",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RemoteAuth::Password => "Password only",
            RemoteAuth::KeyOnly => "Key only",
            RemoteAuth::PasswordAndKey => "Password and key",
        }
    }
    pub fn from_slug(s: &str) -> Option<RemoteAuth> {
        // Exact spelling only: a folded, confusable, or
        // invisible-padded slug is refused, never matched.
        // Length judged before any comparison scan.
        if s.len() > 32 {
            return None;
        }
        match s {
            "password" => Some(RemoteAuth::Password),
            "key-only" => Some(RemoteAuth::KeyOnly),
            "password-and-key" => Some(RemoteAuth::PasswordAndKey),
            _ => None,
        }
    }
}

/// Authentication a connecting peer offers. Mirrors
/// [`RemoteAuth`] so "both" is representable; a peer offering
/// more than the plan requires is accepted, offering less or
/// the wrong kind is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferedAuth {
    Password,
    Key,
    PasswordAndKey,
}

impl OfferedAuth {
    pub fn slug(self) -> &'static str {
        match self {
            OfferedAuth::Password => "password",
            OfferedAuth::Key => "key",
            OfferedAuth::PasswordAndKey => "password-and-key",
        }
    }
    fn satisfies(self, required: RemoteAuth) -> bool {
        match required {
            RemoteAuth::Password => {
                matches!(self, OfferedAuth::Password | OfferedAuth::PasswordAndKey)
            }
            RemoteAuth::KeyOnly => {
                matches!(self, OfferedAuth::Key | OfferedAuth::PasswordAndKey)
            }
            RemoteAuth::PasswordAndKey => self == OfferedAuth::PasswordAndKey,
        }
    }
}

/// Non-fatal concerns a valid plan still carries. Surfaced
/// next to the settings rows; never silently dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteHostWarning {
    /// Password-only authentication on a LAN-only host: valid,
    /// but anyone on the LAN can guess at the password, so the
    /// UI must say so in strong terms.
    PasswordOnlyAuth,
}

impl RemoteHostWarning {
    pub fn message(self) -> &'static str {
        match self {
            RemoteHostWarning::PasswordOnlyAuth => {
                "Password-only authentication: anyone on the local network can \
                 attempt to guess the password. Key authentication is strongly \
                 recommended."
            }
        }
    }
}

/// Input configuration for the planned remote host, as an
/// editor page would collect it. Defaults are the safe ones:
/// disabled, key-only, LAN-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteHostConfig {
    pub enabled: bool,
    pub port: u16,
    pub auth: RemoteAuth,
    /// When true, only loopback / RFC 1918 / link-local IPv4
    /// and loopback / ULA / link-local IPv6 peers are accepted
    /// (see [`PeerClass`]). When false, any unicast peer may
    /// be accepted — and password-only auth is then refused.
    pub allow_lan_only: bool,
    /// Concurrent-session cap, 1..=16.
    pub max_sessions: u16,
}

impl Default for RemoteHostConfig {
    fn default() -> Self {
        RemoteHostConfig {
            enabled: false,
            port: DEFAULT_REMOTE_HOST_PORT,
            auth: RemoteAuth::KeyOnly,
            allow_lan_only: true,
            max_sessions: 4,
        }
    }
}

impl RemoteHostConfig {
    /// Validate the configuration, returning warnings for a
    /// configuration that is usable but unwise. Port and
    /// session-cap rules apply even while disabled, so a
    /// stored configuration can never be one toggle away from
    /// a privileged listener; the password-only rules apply
    /// only while enabled, because a disabled host exposes
    /// nothing.
    pub fn validate(&self) -> Result<Vec<RemoteHostWarning>, ProbeError> {
        if self.port < MIN_REMOTE_HOST_PORT {
            return Err(ProbeError::PrivilegedPort(self.port));
        }
        if !(MIN_REMOTE_HOST_SESSIONS..=MAX_REMOTE_HOST_SESSIONS).contains(&self.max_sessions) {
            return Err(ProbeError::InvalidMaxSessions(self.max_sessions));
        }
        let mut warnings = Vec::new();
        if self.enabled && self.auth == RemoteAuth::Password {
            if !self.allow_lan_only {
                return Err(ProbeError::PasswordOnlyBeyondLan);
            }
            warnings.push(RemoteHostWarning::PasswordOnlyAuth);
        }
        Ok(warnings)
    }
}

/// A validated remote-host plan: the configuration plus the
/// warnings it carries. Planning only — constructing one
/// opens no socket and starts no service.
#[derive(Clone, PartialEq, Eq)]
pub struct RemoteHostPlan {
    pub config: RemoteHostConfig,
    pub warnings: Vec<RemoteHostWarning>,
}

impl std::fmt::Debug for RemoteHostPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RemoteHostPlan {{ config: {:?}, warnings: {} }}",
            self.config,
            bounded_debug_list(&self.warnings, |w| format!("{w:?}"))
        )
    }
}

impl RemoteHostPlan {
    /// Re-validate a possibly forged plan: the configuration
    /// must validate and the warnings must be exactly the
    /// ones validation derives. The warnings vec is judged
    /// by length before it is scanned, so a forged flood
    /// never claims all-ok over budget.
    pub fn validate(&self) -> Result<(), ProbeError> {
        let expected = self.config.validate()?;
        if self.warnings.len() > expected.len() || self.warnings != expected {
            return Err(ProbeError::InvalidPlan {
                kind: "remote host",
                reason: "warnings do not match its configuration",
            });
        }
        Ok(())
    }

    pub fn from_config(config: RemoteHostConfig) -> Result<RemoteHostPlan, ProbeError> {
        let warnings = config.validate()?;
        Ok(RemoteHostPlan { config, warnings })
    }

    /// Decide one described session request against the plan.
    /// `active_sessions` is the caller's count of sessions
    /// already running under this plan; the plan itself tracks
    /// none. All applicable refusal reasons are collected, so
    /// the UI can show every problem at once. `Accept` means
    /// the plan permits the session — authentication itself
    /// has not happened and no connection exists.
    pub fn decide_session(
        &self,
        peer_ip: &str,
        offered: OfferedAuth,
        active_sessions: u16,
    ) -> SessionDecision {
        let mut reasons = Vec::new();
        // The plan's fields are pub, so a caller can forge a plan
        // `from_config` would refuse (e.g. password-only auth
        // beyond the LAN, a privileged port). Re-validate here:
        // an invalid configuration refuses every session.
        if self.config.validate().is_err() {
            reasons.push(SessionRefusal::InvalidHostConfig);
        }
        if !self.config.enabled {
            reasons.push(SessionRefusal::HostDisabled);
        }
        let peer_class = match classify_peer(peer_ip) {
            Ok(class) => {
                if self.config.allow_lan_only && !class.is_local() {
                    reasons.push(SessionRefusal::NonLanPeer { class });
                }
                Some(class)
            }
            Err(reason) => {
                reasons.push(reason);
                None
            }
        };
        if !offered.satisfies(self.config.auth) {
            reasons.push(SessionRefusal::InsufficientAuth {
                required: self.config.auth,
                offered,
            });
        }
        if active_sessions >= self.config.max_sessions {
            reasons.push(SessionRefusal::SessionLimitReached {
                max_sessions: self.config.max_sessions,
                active_sessions,
            });
        }
        if reasons.is_empty() {
            // peer_class is Some whenever no refusal was pushed
            // for the address; fall back to Public rather than
            // panicking if that invariant ever breaks.
            SessionDecision::Accept {
                peer_class: match peer_class {
                    Some(class) => class,
                    None => PeerClass::Public,
                },
            }
        } else {
            SessionDecision::Refuse { reasons }
        }
    }
}

/// Where a peer address sits relative to the LAN boundary
/// this plan draws. "Local" means loopback, private
/// (RFC 1918 IPv4 / ULA IPv6), or link-local — exactly the
/// ranges a LAN-only host accepts. CGNAT space
/// (100.64.0.0/10) is deliberately *not* local: it is the
/// ISP's network, not the user's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerClass {
    Loopback,
    PrivateLan,
    LinkLocal,
    Public,
}

impl PeerClass {
    pub fn slug(self) -> &'static str {
        match self {
            PeerClass::Loopback => "loopback",
            PeerClass::PrivateLan => "private-lan",
            PeerClass::LinkLocal => "link-local",
            PeerClass::Public => "public",
        }
    }
    pub fn is_local(self) -> bool {
        !matches!(self, PeerClass::Public)
    }
}

/// Why a session request was refused. A decision may carry
/// several of these at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionRefusal {
    HostDisabled,
    /// The peer string is not a strict IP literal (hostname,
    /// shorthand IPv4, leading zeros, zone id, whitespace,
    /// control characters, oversize, …). Hostnames are never
    /// resolved here.
    MalformedPeerAddress,
    /// `0.0.0.0` / `::`: not a peer that can connect.
    UnspecifiedPeer,
    /// Multicast or broadcast address: not a single peer.
    NonUnicastPeer,
    NonLanPeer {
        class: PeerClass,
    },
    InsufficientAuth {
        required: RemoteAuth,
        offered: OfferedAuth,
    },
    SessionLimitReached {
        max_sessions: u16,
        active_sessions: u16,
    },
    /// The plan's configuration itself is invalid (forged past
    /// `RemoteHostPlan::from_config` validation, e.g.
    /// password-only auth beyond the LAN or a privileged port).
    InvalidHostConfig,
}

impl SessionRefusal {
    pub fn message(self) -> String {
        match self {
            SessionRefusal::HostDisabled => "the remote host is disabled".into(),
            SessionRefusal::MalformedPeerAddress => {
                "the peer address is not a valid IP literal".into()
            }
            SessionRefusal::UnspecifiedPeer => "the peer address is the unspecified address".into(),
            SessionRefusal::NonUnicastPeer => {
                "the peer address is multicast or broadcast, not a single peer".into()
            }
            SessionRefusal::NonLanPeer { class } => format!(
                "peer is {} and this host accepts local-network peers only",
                class.slug()
            ),
            SessionRefusal::InsufficientAuth { required, offered } => format!(
                "host requires {} authentication; peer offered {}",
                required.slug(),
                offered.slug()
            ),
            SessionRefusal::SessionLimitReached {
                max_sessions,
                active_sessions,
            } => format!("session limit reached ({active_sessions} of {max_sessions} in use)"),
            SessionRefusal::InvalidHostConfig => "the remote host configuration is invalid".into(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum SessionDecision {
    Accept { peer_class: PeerClass },
    Refuse { reasons: Vec<SessionRefusal> },
}

impl std::fmt::Debug for SessionDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionDecision::Accept { peer_class } => {
                write!(f, "Accept {{ peer_class: {peer_class:?} }}")
            }
            SessionDecision::Refuse { reasons } => write!(
                f,
                "Refuse {{ reasons: {} }}",
                bounded_debug_list(reasons, |r| format!("{r:?}"))
            ),
        }
    }
}

impl SessionDecision {
    pub fn is_accepted(&self) -> bool {
        matches!(self, SessionDecision::Accept { .. })
    }
}

/// Strictly parse and classify a peer IP literal. Surrounding
/// whitespace, hostnames, IPv4 shorthand (`127.1`), leading
/// zeros, and IPv6 zone ids (`fe80::1%eth0`) are all refused
/// as malformed rather than normalized — a security decision
/// should not guess what an address meant. IPv4-mapped and
/// IPv4-compatible IPv6 forms are classified by their
/// embedded IPv4 address, so `::ffff:8.8.8.8` cannot slip
/// past a LAN-only plan dressed as IPv6.
pub fn classify_peer(peer_ip: &str) -> Result<PeerClass, SessionRefusal> {
    if peer_ip.is_empty()
        || peer_ip.len() > MAX_PEER_ADDRESS_LEN
        || peer_ip
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible_char(c))
    {
        return Err(SessionRefusal::MalformedPeerAddress);
    }
    match peer_ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(addr)) => classify_ipv4(addr),
        Ok(IpAddr::V6(addr)) => classify_ipv6(addr),
        Err(_) => Err(SessionRefusal::MalformedPeerAddress),
    }
}

fn classify_ipv4(addr: Ipv4Addr) -> Result<PeerClass, SessionRefusal> {
    let [a, b, _, _] = addr.octets();
    if addr.is_unspecified() {
        return Err(SessionRefusal::UnspecifiedPeer);
    }
    if addr.is_multicast() || addr.is_broadcast() {
        return Err(SessionRefusal::NonUnicastPeer);
    }
    Ok(if a == 127 {
        PeerClass::Loopback
    } else if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        PeerClass::PrivateLan
    } else if a == 169 && b == 254 {
        PeerClass::LinkLocal
    } else {
        PeerClass::Public
    })
}

fn classify_ipv6(addr: Ipv6Addr) -> Result<PeerClass, SessionRefusal> {
    if addr.is_unspecified() {
        return Err(SessionRefusal::UnspecifiedPeer);
    }
    if addr.is_loopback() {
        return Ok(PeerClass::Loopback);
    }
    if addr.is_multicast() {
        return Err(SessionRefusal::NonUnicastPeer);
    }
    // ::ffff:a.b.c.d and the deprecated ::a.b.c.d classify by
    // the embedded IPv4 address. Loopback/unspecified were
    // handled above, so to_ipv4 cannot misread ::1 here.
    if let Some(v4) = addr.to_ipv4() {
        return classify_ipv4(v4);
    }
    let first = addr.segments()[0];
    Ok(if first & 0xfe00 == 0xfc00 {
        // fc00::/7 unique local.
        PeerClass::PrivateLan
    } else if first & 0xffc0 == 0xfe80 {
        // fe80::/10 link local.
        PeerClass::LinkLocal
    } else {
        PeerClass::Public
    })
}

// ------------------------------------------------------------ phone / modem

/// Largest modem inventory accepted, matching the Phone and
/// Modem settings model's cap.
pub const MAX_MODEM_ENTRIES: usize = 16;
/// Largest modem index accepted (the `N` in `…/Modem/N`).
pub const MAX_MODEM_INDEX: u32 = 9999;
pub const MAX_MODEM_FIELD_LEN: usize = 64;
/// The only D-Bus path prefix accepted for a modem entry.
pub const MODEM_PATH_PREFIX: &str = "/org/freedesktop/ModemManager1/Modem/";
/// Longest raw phone-number string considered, separators
/// included. Anything longer is refused before parsing.
pub const MAX_PHONE_NUMBER_LEN: usize = 32;
pub const MIN_PHONE_DIGITS: usize = 3;
pub const MAX_PHONE_DIGITS: usize = 15;

/// Modem state as ModemManager names it. Only `Registered`
/// and `Connected` are dial-ready (see [`ModemState::can_dial`]);
/// every other state refuses a dial plan, including states
/// that might become ready later (`Searching`, `Enabling`) —
/// the plan describes the modem as reported, not as hoped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModemState {
    Unknown,
    Initializing,
    Locked,
    Disabled,
    Disabling,
    Enabling,
    Enabled,
    Searching,
    Registered,
    Disconnecting,
    Connecting,
    Connected,
    Failed,
}

impl ModemState {
    pub fn slug(self) -> &'static str {
        match self {
            ModemState::Unknown => "unknown",
            ModemState::Initializing => "initializing",
            ModemState::Locked => "locked",
            ModemState::Disabled => "disabled",
            ModemState::Disabling => "disabling",
            ModemState::Enabling => "enabling",
            ModemState::Enabled => "enabled",
            ModemState::Searching => "searching",
            ModemState::Registered => "registered",
            ModemState::Disconnecting => "disconnecting",
            ModemState::Connecting => "connecting",
            ModemState::Connected => "connected",
            ModemState::Failed => "failed",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ModemState::Unknown => "Unknown",
            ModemState::Initializing => "Initializing",
            ModemState::Locked => "Locked",
            ModemState::Disabled => "Disabled",
            ModemState::Disabling => "Disabling",
            ModemState::Enabling => "Enabling",
            ModemState::Enabled => "Enabled",
            ModemState::Searching => "Searching",
            ModemState::Registered => "Registered",
            ModemState::Disconnecting => "Disconnecting",
            ModemState::Connecting => "Connecting",
            ModemState::Connected => "Connected",
            ModemState::Failed => "Failed",
        }
    }
    pub fn from_slug(s: &str) -> Option<ModemState> {
        // Exact spelling only, length judged first: folded,
        // confusable, or invisible-padded slugs never match
        // a dial-ready state.
        if s.len() > 32 {
            return None;
        }
        match s {
            "unknown" => Some(ModemState::Unknown),
            "initializing" => Some(ModemState::Initializing),
            "locked" => Some(ModemState::Locked),
            "disabled" => Some(ModemState::Disabled),
            "disabling" => Some(ModemState::Disabling),
            "enabling" => Some(ModemState::Enabling),
            "enabled" => Some(ModemState::Enabled),
            "searching" => Some(ModemState::Searching),
            "registered" => Some(ModemState::Registered),
            "disconnecting" => Some(ModemState::Disconnecting),
            "connecting" => Some(ModemState::Connecting),
            "connected" => Some(ModemState::Connected),
            "failed" => Some(ModemState::Failed),
            _ => None,
        }
    }
    /// Dial-ready states: registered on a network, or already
    /// connected. Nothing else may dial.
    pub fn can_dial(self) -> bool {
        matches!(self, ModemState::Registered | ModemState::Connected)
    }
}

/// One modem as reported in fixture text. The parser is the
/// intended source; hand-built entries are re-validated by
/// [`plan_dial`] before use.
#[derive(Clone, PartialEq, Eq)]
pub struct ModemEntry {
    pub index: u32,
    /// D-Bus object path, always `MODEM_PATH_PREFIX` + index.
    pub path: String,
    pub manufacturer: String,
    pub model: String,
    pub state: ModemState,
}

impl std::fmt::Debug for ModemEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ModemEntry {{ index: {}, path: {:?}, manufacturer: {:?}, model: {:?}, state: {:?} }}",
            self.index,
            bounded_owned(&self.path),
            bounded_owned(&self.manufacturer),
            bounded_owned(&self.model),
            self.state
        )
    }
}

impl ModemEntry {
    /// Re-validate a possibly hand-built entry. Every field
    /// is judged by length before scanning, and error echoes
    /// are bounded/redacted, so a forged flood or credential
    /// string is neither cloned nor leaked.
    pub fn validate(&self) -> Result<(), ProbeError> {
        if self.index > MAX_MODEM_INDEX {
            return Err(ProbeError::InvalidModemEntry(format!(
                "index {} exceeds {MAX_MODEM_INDEX}",
                self.index
            )));
        }
        if self.path.len() > MODEM_PATH_PREFIX.len() + 5
            || self.path != format!("{MODEM_PATH_PREFIX}{}", self.index)
        {
            return Err(ProbeError::InvalidModemEntry(format!(
                "path {} does not match index {}",
                bounded_echo(&self.path),
                self.index
            )));
        }
        if !valid_field(&self.manufacturer, MAX_MODEM_FIELD_LEN)
            || self.manufacturer.contains(['[', ']'])
        {
            return Err(ProbeError::InvalidModemEntry(format!(
                "bad manufacturer {}",
                bounded_echo(&self.manufacturer)
            )));
        }
        if !valid_field(&self.model, MAX_MODEM_FIELD_LEN) {
            return Err(ProbeError::InvalidModemEntry(format!(
                "bad model {}",
                bounded_echo(&self.model)
            )));
        }
        Ok(())
    }
}

/// Parse a modem inventory from fixture text.
///
/// This accepts exactly two documented forms (they may be
/// mixed in one text). It is a fixture format *inspired by*
/// `mmcli -L`, not a claim of compatibility with real
/// ModemManager output, whose wording varies by version.
///
/// **List form** — one modem per line, as `mmcli -L` prints:
///
/// ```text
/// /org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25
/// /org/freedesktop/ModemManager1/Modem/1 [Sierra Wireless] EM7455 state=registered
/// ```
///
/// The manufacturer is the bracketed text (no `[`/`]` inside),
/// the model is the rest of the line (interior spaces kept).
/// An optional trailing ` state=<slug>` token sets the state;
/// without it the state is `unknown`, because the list form
/// itself reports none. A model literally ending in
/// ` state=<slug>` is therefore read as carrying a state —
/// documented ambiguity, accepted for fixture text. Leading
/// whitespace is allowed. The exact line
/// `No modems were found` yields an empty inventory and must
/// be the only content line if present.
///
/// **Key=value block form** — for fixtures that know more:
///
/// ```text
/// [modem 0]
/// path=/org/freedesktop/ModemManager1/Modem/0
/// manufacturer=Quectel
/// model=EC25
/// state=registered
/// ```
///
/// The header is `[modem <index>]`. Keys are exactly `path`,
/// `manufacturer`, `model`, `state`; each at most once per
/// block. `path`, `manufacturer`, and `model` are required,
/// `state` defaults to `unknown`. Values are trimmed; the
/// path's index must equal the header index. A block ends at
/// the next header, the next list-form line, or end of text;
/// an incomplete block is an error.
///
/// Blank lines and `#` comment lines are ignored everywhere.
/// Padding is ASCII space/tab only. Anything else — unknown
/// or folded keys (case/separator/fullwidth/confusable/
/// invisible respellings of `state` never grant a state),
/// duplicate keys or indexes in either order, wrong-typed
/// or bad states, paths outside [`MODEM_PATH_PREFIX`],
/// credential-shaped or invisible field material, oversize
/// or control-character input — is an error naming the line
/// and tombstones the whole parse: no partial inventory is
/// ever returned. At most [`MAX_MODEM_ENTRIES`] modems are
/// accepted.
pub fn parse_modem_inventory(text: &str) -> Result<Vec<ModemEntry>, ProbeError> {
    let lines = bounded_lines(text)?;
    let mut entries: Vec<ModemEntry> = Vec::new();
    let mut block: Option<ModemBlock> = None;
    let mut saw_no_modems = false;
    let mut saw_content = false;

    // Finish any open key=value block, validating it whole.
    macro_rules! flush_block {
        () => {
            if let Some(done) = block.take() {
                push_modem(&mut entries, done.finish()?)?;
            }
        };
    }

    for (i, raw) in lines.iter().enumerate() {
        let line_no = i + 1;
        let line = trim_ascii_ws(raw);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "No modems were found" {
            if saw_content {
                return Err(ProbeError::MalformedLine {
                    line: line_no,
                    reason: "\"No modems were found\" must be the only content line",
                });
            }
            saw_no_modems = true;
            saw_content = true;
            continue;
        }
        if saw_no_modems {
            return Err(ProbeError::MalformedLine {
                line: line_no,
                reason: "content after \"No modems were found\"",
            });
        }
        saw_content = true;
        if let Some(rest) = line.strip_prefix("[modem ") {
            flush_block!();
            let index = rest.strip_suffix(']').and_then(parse_modem_index).ok_or(
                ProbeError::MalformedLine {
                    line: line_no,
                    reason: "expected [modem <index>] header",
                },
            )?;
            block = Some(ModemBlock::new(index, line_no));
        } else if line.starts_with(MODEM_PATH_PREFIX) {
            flush_block!();
            let entry = parse_modem_list_line(line, line_no)?;
            push_modem(&mut entries, entry)?;
        } else if block.is_some() {
            // Key=value line inside a block. The block borrow
            // is scoped so the error path stays simple.
            let (key, value) = line.split_once('=').ok_or(ProbeError::MalformedLine {
                line: line_no,
                reason: "expected key=value inside modem block",
            })?;
            match &mut block {
                Some(open) => open.set(trim_ascii_ws(key), trim_ascii_ws(value), line_no)?,
                None => {
                    return Err(ProbeError::MalformedLine {
                        line: line_no,
                        reason: "key=value outside modem block",
                    })
                }
            }
        } else {
            return Err(ProbeError::MalformedLine {
                line: line_no,
                reason: "expected modem path, [modem <index>] header, or comment",
            });
        }
    }
    flush_block!();
    Ok(entries)
}

fn push_modem(entries: &mut Vec<ModemEntry>, entry: ModemEntry) -> Result<(), ProbeError> {
    entry.validate()?;
    // Cap judged before the duplicate scan.
    if entries.len() >= MAX_MODEM_ENTRIES {
        return Err(ProbeError::TooManyEntries {
            kind: "modem",
            max: MAX_MODEM_ENTRIES,
        });
    }
    if entries.iter().any(|e| e.index == entry.index) {
        return Err(ProbeError::DuplicateEntry {
            kind: "modem",
            key: bounded_owned(&entry.path),
        });
    }
    entries.push(entry);
    Ok(())
}

/// Decimal index with no sign, no leading zeros (except `0`
/// itself), within [`MAX_MODEM_INDEX`].
fn parse_modem_index(s: &str) -> Option<u32> {
    if s.is_empty()
        || s.len() > 5
        || !s.chars().all(|c| c.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<u32>().ok().filter(|n| *n <= MAX_MODEM_INDEX)
}

/// True when a token folds to a `state=...` assignment
/// under case/separator/fullwidth/circled/confusable/
/// accented/invisible respelling. Judgement only: the exact
/// trailing token is handled by the caller, every folded
/// twin is refused.
fn folded_state_token(token: &str) -> bool {
    // Split on the first assignment-shaped separator,
    // ASCII or fullwidth; the key side must fold to `state`.
    let mut split_at = None;
    for (i, c) in token.char_indices() {
        if matches!(c, '=' | ':' | '\u{ff1d}' | '\u{ff1a}') {
            split_at = Some(i);
            break;
        }
    }
    match split_at {
        Some(at) => fold_token(&token[..at], 16).as_deref() == Some("state"),
        None => false,
    }
}

fn parse_modem_list_line(line: &str, line_no: usize) -> Result<ModemEntry, ProbeError> {
    let malformed = |reason: &'static str| ProbeError::MalformedLine {
        line: line_no,
        reason,
    };
    let rest = line
        .strip_prefix(MODEM_PATH_PREFIX)
        .ok_or_else(|| malformed("modem path outside the ModemManager prefix"))?;
    let (index_text, after_index) = match rest.find(|c: char| c == ' ' || c == '\t') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => return Err(malformed("expected '<path> [<manufacturer>] <model>'")),
    };
    let index =
        parse_modem_index(index_text).ok_or_else(|| malformed("bad modem index in path"))?;
    let after_index = after_index.trim_start_matches(|c| c == ' ' || c == '\t');
    let bracketed = after_index
        .strip_prefix('[')
        .ok_or_else(|| malformed("expected [<manufacturer>] after modem path"))?;
    let (manufacturer, after_manufacturer) = bracketed
        .split_once(']')
        .ok_or_else(|| malformed("unterminated [<manufacturer>]"))?;
    let mut model = trim_ascii_ws(after_manufacturer);
    if model.is_empty() || model.starts_with("state=") {
        return Err(malformed("missing modem model"));
    }
    // Optional trailing ` state=<slug>` token (documented
    // ambiguity: a model ending that way reads as a state).
    // A folded respelling of that token (State=, state with
    // a fullwidth equals, confusable/invisible letters) is
    // malformed, never a granted state and never silently
    // absorbed into the model; the same judgement applies
    // to a state-shaped token anywhere in the model.
    let mut state = ModemState::Unknown;
    if let Some((head, tail)) = model.rsplit_once(' ') {
        if let Some(slug) = tail.strip_prefix("state=") {
            state =
                ModemState::from_slug(slug).ok_or_else(|| malformed("unknown modem state slug"))?;
            model = head.trim_end_matches(|c| c == ' ' || c == '\t');
            if model.is_empty() {
                return Err(malformed("missing modem model"));
            }
        }
    }
    if model
        .split(|c| c == ' ' || c == '\t')
        .any(|token| folded_state_token(token))
    {
        return Err(malformed("folded state token in modem model"));
    }
    let entry = ModemEntry {
        index,
        path: format!("{MODEM_PATH_PREFIX}{index}"),
        manufacturer: trim_ascii_ws(manufacturer).to_string(),
        model: model.to_string(),
        state,
    };
    entry
        .validate()
        .map_err(|_| malformed("modem manufacturer or model is empty, overlong, or invalid"))?;
    Ok(entry)
}

/// Accumulator for one key=value modem block.
struct ModemBlock {
    index: u32,
    header_line: usize,
    path: Option<String>,
    manufacturer: Option<String>,
    model: Option<String>,
    state: Option<ModemState>,
}

impl ModemBlock {
    fn new(index: u32, header_line: usize) -> ModemBlock {
        ModemBlock {
            index,
            header_line,
            path: None,
            manufacturer: None,
            model: None,
            state: None,
        }
    }

    fn set(&mut self, key: &str, value: &str, line_no: usize) -> Result<(), ProbeError> {
        let malformed = |reason: &'static str| ProbeError::MalformedLine {
            line: line_no,
            reason,
        };
        if value.len() > MAX_PROBE_FIELD_LEN {
            return Err(malformed("modem field value is overlong"));
        }
        match key {
            "path" | "manufacturer" | "model" => {
                let slot = match key {
                    "path" => &mut self.path,
                    "manufacturer" => &mut self.manufacturer,
                    _ => &mut self.model,
                };
                if slot.is_some() {
                    return Err(malformed("duplicate key in modem block"));
                }
                *slot = Some(value.to_string());
            }
            "state" => {
                if self.state.is_some() {
                    return Err(malformed("duplicate key in modem block"));
                }
                self.state = Some(
                    ModemState::from_slug(value)
                        .ok_or_else(|| malformed("unknown modem state slug"))?,
                );
            }
            _ => return Err(malformed("unknown key in modem block")),
        }
        Ok(())
    }

    fn finish(self) -> Result<ModemEntry, ProbeError> {
        let incomplete = ProbeError::MalformedLine {
            line: self.header_line,
            reason: "modem block is missing path, manufacturer, or model",
        };
        let entry = ModemEntry {
            index: self.index,
            path: self.path.ok_or(incomplete.clone())?,
            manufacturer: self.manufacturer.ok_or(incomplete.clone())?,
            model: self.model.ok_or(incomplete)?,
            state: match self.state {
                Some(state) => state,
                None => ModemState::Unknown,
            },
        };
        entry.validate().map_err(|_| ProbeError::MalformedLine {
            line: self.header_line,
            reason: "modem block fields are invalid or path index mismatches header",
        })?;
        Ok(entry)
    }
}

/// A validated dial plan: which modem, and the normalized
/// number a backend would dial. Planning only — nothing here
/// opens the modem or places a call.
#[derive(Clone, PartialEq, Eq)]
pub struct DialPlan {
    pub modem_index: u32,
    pub modem_path: String,
    /// `+` (if given) followed by digits only, separators
    /// stripped. E.164-shaped when `+` is present.
    pub normalized_number: String,
    pub modem_state: ModemState,
}

impl std::fmt::Debug for DialPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DialPlan {{ modem_index: {}, modem_path: {:?}, normalized_number: {:?}, modem_state: {:?} }}",
            self.modem_index,
            bounded_owned(&self.modem_path),
            bounded_owned(&self.normalized_number),
            self.modem_state
        )
    }
}

impl DialPlan {
    /// Re-validate a possibly forged plan: the path must
    /// match the index, the number must already be in
    /// normalized form, and the state must be dial-ready.
    /// Fields are judged by length before scanning.
    pub fn validate(&self) -> Result<(), ProbeError> {
        if self.modem_index > MAX_MODEM_INDEX
            || self.modem_path.len() > MODEM_PATH_PREFIX.len() + 5
            || self.modem_path != format!("{MODEM_PATH_PREFIX}{}", self.modem_index)
        {
            return Err(ProbeError::InvalidPlan {
                kind: "dial",
                reason: "modem path does not match modem index",
            });
        }
        if self.normalized_number.len() > MAX_PHONE_DIGITS + 1
            || normalize_phone_number(&self.normalized_number).as_deref()
                != Ok(self.normalized_number.as_str())
        {
            return Err(ProbeError::InvalidPlan {
                kind: "dial",
                reason: "number is not in normalized form",
            });
        }
        if !self.modem_state.can_dial() {
            return Err(ProbeError::ModemNotReady {
                state: self.modem_state,
            });
        }
        Ok(())
    }
}

/// Validate a phone number and a modem's readiness to dial it.
///
/// Number rules (strict, E.164-ish): at most
/// [`MAX_PHONE_NUMBER_LEN`] raw characters; an optional
/// leading `+` (only as the first character, immediately
/// followed by a digit or `(`); digits plus the separators
/// space, `-`, `(`, `)`; letters, `*`, `#`, control
/// characters, and everything else are refused — service
/// codes are deliberately not dialable through this plan.
/// Parentheses must be a single balanced pair with digits
/// inside. Separators may not lead, trail, or repeat (except
/// the `) ` / ` (` shapes of `(415) 555`). After stripping
/// separators there must be [`MIN_PHONE_DIGITS`]..=
/// [`MAX_PHONE_DIGITS`] digits, and an international (`+`)
/// number may not start with `0`.
///
/// The modem entry is re-validated, and dialing is refused
/// unless its state is registered or connected. The number
/// is checked before the state, so malformed input is
/// reported even for a modem that could not dial anyway.
pub fn plan_dial(modem: &ModemEntry, number: &str) -> Result<DialPlan, ProbeError> {
    let normalized_number = normalize_phone_number(number)?;
    modem.validate()?;
    if !modem.state.can_dial() {
        return Err(ProbeError::ModemNotReady { state: modem.state });
    }
    Ok(DialPlan {
        modem_index: modem.index,
        modem_path: modem.path.clone(),
        normalized_number,
        modem_state: modem.state,
    })
}

fn normalize_phone_number(number: &str) -> Result<String, ProbeError> {
    // Judge before clone: a flood or credential-shaped
    // number is stored in the error only as its bounded,
    // redacted render.
    let invalid = || ProbeError::InvalidPhoneNumber(bounded_owned(number));
    if number.is_empty() || number.len() > MAX_PHONE_NUMBER_LEN {
        return Err(invalid());
    }
    let mut chars = number.chars().peekable();
    let international = chars.peek() == Some(&'+');
    if international {
        chars.next();
        match chars.peek() {
            Some(c) if c.is_ascii_digit() || *c == '(' => {}
            _ => return Err(invalid()),
        }
    }
    let mut digits = String::new();
    let mut prev_was_separator = false;
    let mut prev_char: Option<char> = None;
    let mut open_paren_at: Option<usize> = None; // digit count when '(' seen
    let mut closed_paren = false;
    let mut last_was_digit = false;
    for c in chars {
        match c {
            '0'..='9' => {
                digits.push(c);
                prev_was_separator = false;
                last_was_digit = true;
            }
            ' ' | '-' => {
                if digits.is_empty() && open_paren_at.is_none() {
                    return Err(invalid()); // leading separator
                }
                if prev_char == Some('(') {
                    return Err(invalid()); // separator right after '('
                }
                if prev_was_separator && prev_char != Some(')') {
                    return Err(invalid()); // repeated separator
                }
                prev_was_separator = true;
                last_was_digit = false;
            }
            '(' => {
                if open_paren_at.is_some() || closed_paren {
                    return Err(invalid()); // at most one pair
                }
                // '(' may start the number, follow '+', a digit,
                // or a single space — not '-'.
                if prev_char == Some('-') {
                    return Err(invalid());
                }
                open_paren_at = Some(digits.len());
                prev_was_separator = true;
                last_was_digit = false;
            }
            ')' => {
                match open_paren_at {
                    Some(at) if !closed_paren && digits.len() > at && last_was_digit => {
                        closed_paren = true;
                    }
                    _ => return Err(invalid()),
                }
                prev_was_separator = true;
                last_was_digit = false;
            }
            _ => return Err(invalid()),
        }
        prev_char = Some(c);
    }
    if open_paren_at.is_some() && !closed_paren {
        return Err(invalid());
    }
    if !last_was_digit {
        return Err(invalid()); // trailing separator or no digits
    }
    if !(MIN_PHONE_DIGITS..=MAX_PHONE_DIGITS).contains(&digits.len()) {
        return Err(invalid());
    }
    if international && digits.starts_with('0') {
        return Err(invalid());
    }
    Ok(if international {
        format!("+{digits}")
    } else {
        digits
    })
}

// ------------------------------------------------------------ speech

/// Largest voice inventory accepted. Real espeak ships a few
/// hundred voices; the cap keeps fixture text bounded.
pub const MAX_VOICE_ENTRIES: usize = 512;
pub const MAX_VOICE_NAME_LEN: usize = 64;
pub const MAX_VOICE_LANGUAGE_LEN: usize = 16;
pub const MAX_VOICE_VARIANT_LEN: usize = 16;
pub const MIN_SPEECH_RATE_WPM: u16 = 80;
pub const MAX_SPEECH_RATE_WPM: u16 = 450;
pub const MIN_SPEECH_PITCH: u16 = 0;
pub const MAX_SPEECH_PITCH: u16 = 99;

/// One voice from the inventory. `language` is the base tag
/// (`en`, `en-US`, `pt-BR`, `es-419`); `variant` is the
/// espeak voice variant (`f3`, `m1`, …) when the fixture
/// named one, split out of the language or file column.
#[derive(Clone, PartialEq, Eq)]
pub struct VoiceEntry {
    pub language: String,
    pub name: String,
    pub variant: Option<String>,
}

impl std::fmt::Debug for VoiceEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VoiceEntry {{ language: {:?}, name: {:?}, variant: {:?} }}",
            bounded_owned(&self.language),
            bounded_owned(&self.name),
            self.variant.as_deref().map(bounded_owned)
        )
    }
}

impl VoiceEntry {
    /// Re-validate a possibly hand-built entry: strict
    /// language/variant shapes and the shared field
    /// judgement for the name, length judged before
    /// scanning and error echoes bounded/redacted.
    pub fn validate(&self) -> Result<(), ProbeError> {
        if !valid_voice_language(&self.language) {
            return Err(ProbeError::InvalidVoiceEntry(format!(
                "bad language {}",
                bounded_echo(&self.language)
            )));
        }
        if !valid_field(&self.name, MAX_VOICE_NAME_LEN) {
            return Err(ProbeError::InvalidVoiceEntry(format!(
                "bad voice name {}",
                bounded_echo(&self.name)
            )));
        }
        if let Some(variant) = &self.variant {
            if !valid_voice_variant(variant) {
                return Err(ProbeError::InvalidVoiceEntry(format!(
                    "bad voice variant {}",
                    bounded_echo(variant)
                )));
            }
        }
        Ok(())
    }

    /// Stable identifier for selection UIs:
    /// `en-US`, or `en+f3` with a variant. A forged entry
    /// whose language/variant break their strict shapes
    /// renders only a bounded, hashed form, never a flood
    /// clone and never a truncated id that could collide
    /// with a real voice.
    pub fn voice_id(&self) -> String {
        let variant_ok = match &self.variant {
            Some(variant) => valid_voice_variant(variant),
            None => true,
        };
        if valid_voice_language(&self.language) && variant_ok {
            match &self.variant {
                Some(variant) => format!("{}+{}", self.language, variant),
                None => self.language.clone(),
            }
        } else {
            match &self.variant {
                Some(variant) => {
                    format!("{}+{}", bounded_echo(&self.language), bounded_echo(variant))
                }
                None => bounded_echo(&self.language),
            }
        }
    }
}

/// Language tag shape accepted from fixtures: 2–3 lowercase
/// letters, optionally `-` plus a two-letter uppercase region
/// or a three-digit region (`en`, `yue`, `en-US`, `es-419`).
/// Richer BCP 47 tags are refused rather than guessed at;
/// a backend normalizes before supplying fixture text.
fn valid_voice_language(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > MAX_VOICE_LANGUAGE_LEN {
        return false;
    }
    let (language, region) = match tag.split_once('-') {
        Some((language, region)) => (language, Some(region)),
        None => (tag, None),
    };
    if !(2..=3).contains(&language.len()) || !language.chars().all(|c| c.is_ascii_lowercase()) {
        return false;
    }
    match region {
        None => true,
        Some(region) => {
            (region.len() == 2 && region.chars().all(|c| c.is_ascii_uppercase()))
                || (region.len() == 3 && region.chars().all(|c| c.is_ascii_digit()))
        }
    }
}

/// Variant shape: 1–16 lowercase letters/digits (`f3`, `m1`,
/// `whisper`).
fn valid_voice_variant(variant: &str) -> bool {
    !variant.is_empty()
        && variant.len() <= MAX_VOICE_VARIANT_LEN
        && variant
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// Parse a voice inventory from espeak-style `--voices`
/// fixture text.
///
/// Exact accepted format — one voice per line, columns
/// separated by runs of spaces or tabs, as `espeak --voices`
/// prints:
///
/// ```text
/// Pty Language       Age/Gender VoiceName       File                 Other Languages
///  5  en              --/M      English         gmw/en
///  5  en-US           --/M      English (America) gmw/en-US
///  5  en+f3           --/F      English         gmw/en+f3
///  5  af              --/M      Afrikaans       gmw/af               (nl 5)(de 7)
/// ```
///
/// Rules: the header line (starting `Pty Language`) is
/// skipped and may appear at most once, before any voice.
/// Each voice row is `<pty> <language> <age/gender> <voice
/// name…> <file> [other languages…]` where `pty` is a decimal
/// priority 0..=99, `language` matches the tag shape on
/// [`VoiceEntry`] optionally suffixed `+<variant>`,
/// `age/gender` is `--/M`, `--/F`, `--/-`, or a two-digit age
/// in place of `--`, the voice name is every token up to the
/// file column joined with single spaces, and `file` is the
/// first token containing `/` (a relative path of
/// `[A-Za-z0-9/_+.-]`, no `..` component, not absolute).
/// Tokens after the file column (espeak's "Other Languages")
/// are ignored after the shared bounds checks. A variant may
/// be named in the language column, the file basename, or
/// both; if both name one they must agree. The file column
/// is validated and then dropped — entries carry language,
/// name, and variant only, because that is what selection
/// and calibration need.
///
/// Blank lines and `#` comment lines are ignored; padding
/// and column separators are ASCII space/tab only, so
/// unicode/invisible padding cannot shield a token. The
/// header, when present, is exactly the documented column
/// names. Anything else — missing columns, bad or folded
/// tags, duplicate voice_id (language+variant) rows in
/// either order, credential-shaped or invisible name
/// material, malformed other-languages tokens, oversize or
/// control-character input — is an error naming the line
/// and tombstones the whole parse. At most
/// [`MAX_VOICE_ENTRIES`] voices are accepted. This is a
/// fixture format in espeak's shape, not a claim that every
/// espeak version's output parses unchanged, and a parsed
/// inventory is never a claim that a synthesizer or voice
/// exists on this machine.
pub fn parse_voice_inventory(text: &str) -> Result<Vec<VoiceEntry>, ProbeError> {
    let lines = bounded_lines(text)?;
    let mut entries: Vec<VoiceEntry> = Vec::new();
    let mut saw_header = false;
    for (i, raw) in lines.iter().enumerate() {
        let line_no = i + 1;
        let line = trim_ascii_ws(raw);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("Pty Language") {
            if saw_header || !entries.is_empty() {
                return Err(ProbeError::MalformedLine {
                    line: line_no,
                    reason: "voice header must appear once, before any voice",
                });
            }
            // Exactly the documented columns; a header-shaped
            // line carrying extra material is malformed, not
            // silently skipped.
            let columns: Vec<&str> = line
                .split(|c| c == ' ' || c == '\t')
                .filter(|t| !t.is_empty())
                .collect();
            let known = columns == ["Pty", "Language", "Age/Gender", "VoiceName", "File"]
                || columns
                    == [
                        "Pty",
                        "Language",
                        "Age/Gender",
                        "VoiceName",
                        "File",
                        "Other",
                        "Languages",
                    ];
            if !known {
                return Err(ProbeError::MalformedLine {
                    line: line_no,
                    reason: "voice header columns are not the documented set",
                });
            }
            saw_header = true;
            continue;
        }
        let entry = parse_voice_line(line, line_no)?;
        // Cap judged before the duplicate scan.
        if entries.len() >= MAX_VOICE_ENTRIES {
            return Err(ProbeError::TooManyEntries {
                kind: "voice",
                max: MAX_VOICE_ENTRIES,
            });
        }
        // The voice_id is the selection identity: two rows
        // with the same language+variant are ambiguous even
        // if their names differ. Compared by field, with no
        // per-row id allocation.
        if entries
            .iter()
            .any(|e| e.language == entry.language && e.variant == entry.variant)
        {
            return Err(ProbeError::DuplicateEntry {
                kind: "voice",
                key: bounded_owned(&format!("{} {}", entry.voice_id(), entry.name)),
            });
        }
        entries.push(entry);
    }
    Ok(entries)
}

fn parse_voice_line(line: &str, line_no: usize) -> Result<VoiceEntry, ProbeError> {
    let malformed = |reason: &'static str| ProbeError::MalformedLine {
        line: line_no,
        reason,
    };
    // ASCII separators only: unicode whitespace stays inside
    // a token and fails its strict shape instead of splitting
    // a name or shielding a column.
    let tokens: Vec<&str> = line
        .split(|c| c == ' ' || c == '\t')
        .filter(|t| !t.is_empty())
        .collect();
    // pty, language, age/gender, at least one name token, file.
    if tokens.len() < 5 {
        return Err(malformed(
            "expected '<pty> <language> <age/gender> <name> <file>'",
        ));
    }
    let pty = tokens[0];
    if pty.is_empty() || pty.len() > 2 || !pty.chars().all(|c| c.is_ascii_digit()) {
        return Err(malformed("bad voice priority column"));
    }
    let (language, language_variant) = split_variant(tokens[1]);
    if !valid_voice_language(language) {
        return Err(malformed("bad voice language column"));
    }
    if let Some(variant) = language_variant {
        if !valid_voice_variant(variant) {
            return Err(malformed("bad voice variant in language column"));
        }
    }
    if !valid_age_gender(tokens[2]) {
        return Err(malformed("bad age/gender column"));
    }
    // The file column is the first token from index 4 on that
    // contains '/'; everything between age/gender and it is
    // the voice name.
    let file_at = tokens[4..]
        .iter()
        .position(|t| t.contains('/'))
        .map(|offset| offset + 4)
        .ok_or_else(|| malformed("missing voice file column"))?;
    let file = tokens[file_at];
    if !valid_voice_file(file) {
        return Err(malformed("bad voice file column"));
    }
    // Other-languages tokens are validated, not ignored: a
    // trailing token that is not `(lang priority)` groups
    // (credential-shaped material included) is malformed.
    if !valid_other_languages(&tokens[file_at + 1..]) {
        return Err(malformed("bad other-languages column"));
    }
    let name = tokens[3..file_at].join(" ");
    let basename = match file.rsplit('/').next() {
        Some(base) => base,
        None => file,
    };
    let (_, file_variant) = split_variant(basename);
    if let Some(variant) = file_variant {
        if !valid_voice_variant(variant) {
            return Err(malformed("bad voice variant in file column"));
        }
    }
    let variant = match (language_variant, file_variant) {
        (Some(a), Some(b)) if a != b => {
            return Err(malformed("language and file variants disagree"))
        }
        (Some(a), _) => Some(a.to_string()),
        (None, Some(b)) => Some(b.to_string()),
        (None, None) => None,
    };
    let entry = VoiceEntry {
        language: language.to_string(),
        name,
        variant,
    };
    entry
        .validate()
        .map_err(|_| malformed("voice name is empty, overlong, or invalid"))?;
    Ok(entry)
}

/// Espeak other-languages shape: one or more
/// `(<language> <priority>)` groups, glued or spaced
/// (`(nl 5)(de 7)`, `(nl 5) (de 7)`). Anything else,
/// including credential-shaped tokens, is refused.
fn valid_other_languages(tokens: &[&str]) -> bool {
    if tokens.is_empty() {
        return true;
    }
    let joined = tokens.join(" ");
    let bytes = joined.as_bytes();
    let mut i = 0usize;
    let mut groups = 0usize;
    while i < bytes.len() {
        if bytes[i] == b' ' {
            i += 1;
            continue;
        }
        if bytes[i] != b'(' {
            return false;
        }
        i += 1;
        let lang_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
            i += 1;
        }
        if !valid_voice_language(&joined[lang_start..i]) {
            return false;
        }
        if i >= bytes.len() || bytes[i] != b' ' {
            return false;
        }
        i += 1;
        let prio_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == prio_start || i - prio_start > 2 {
            return false;
        }
        if i >= bytes.len() || bytes[i] != b')' {
            return false;
        }
        i += 1;
        groups += 1;
    }
    groups > 0
}

/// Split `en+f3` into (`en`, Some(`f3`)); no `+`, no variant.
fn split_variant(s: &str) -> (&str, Option<&str>) {
    match s.split_once('+') {
        Some((head, variant)) => (head, Some(variant)),
        None => (s, None),
    }
}

fn valid_age_gender(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 4
        && ((bytes[0] == b'-' && bytes[1] == b'-')
            || (bytes[0].is_ascii_digit() && bytes[1].is_ascii_digit()))
        && bytes[2] == b'/'
        && matches!(bytes[3], b'M' | b'F' | b'-')
}

fn valid_voice_file(file: &str) -> bool {
    !file.is_empty()
        && file.len() <= MAX_PROBE_FIELD_LEN
        && !file.starts_with('/')
        && !file.ends_with('/')
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '.' | '-'))
        && file.split('/').all(|part| !part.is_empty() && part != "..")
}

/// One step of a calibration plan, in execution order. These
/// are instructions for a future speech backend; building
/// the plan speaks nothing and measures nothing.
#[derive(Clone, PartialEq, Eq)]
pub enum CalibrationStep {
    SelectVoice {
        voice: VoiceEntry,
    },
    SetRateWpm(u16),
    SetPitch(u16),
    SpeakTestPhrase {
        /// Language the phrase is written in.
        phrase_language: &'static str,
        /// Language of the selected voice.
        voice_language: String,
        phrase: &'static str,
        /// True when no phrase is known for the voice's
        /// language and the English phrase is substituted —
        /// the backend/UI must not present it as native.
        is_fallback: bool,
    },
    /// Ask the user whether the phrase was intelligible at
    /// these settings. The answer is the user's; the plan
    /// does not presume it.
    ConfirmIntelligibility,
}

/// A validated calibration plan: the selected voice, the
/// rate/pitch to try, and the ordered steps. No audio.
#[derive(Clone, PartialEq, Eq)]
pub struct SpeechCalibrationPlan {
    pub voice: VoiceEntry,
    pub rate_wpm: u16,
    pub pitch: u16,
    pub steps: Vec<CalibrationStep>,
}

impl std::fmt::Debug for CalibrationStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CalibrationStep::SelectVoice { voice } => {
                write!(f, "SelectVoice {{ voice: {voice:?} }}")
            }
            CalibrationStep::SetRateWpm(rate) => write!(f, "SetRateWpm({rate})"),
            CalibrationStep::SetPitch(pitch) => write!(f, "SetPitch({pitch})"),
            CalibrationStep::SpeakTestPhrase {
                phrase_language,
                voice_language,
                phrase,
                is_fallback,
            } => write!(
                f,
                "SpeakTestPhrase {{ phrase_language: {:?}, voice_language: {:?}, phrase: {:?}, is_fallback: {is_fallback} }}",
                bounded_echo(phrase_language),
                bounded_owned(voice_language),
                bounded_owned(phrase)
            ),
            CalibrationStep::ConfirmIntelligibility => {
                write!(f, "ConfirmIntelligibility")
            }
        }
    }
}

impl std::fmt::Debug for SpeechCalibrationPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SpeechCalibrationPlan {{ voice: {:?}, rate_wpm: {}, pitch: {}, steps: {} }}",
            self.voice,
            self.rate_wpm,
            self.pitch,
            bounded_debug_list(&self.steps, |step| format!("{step:?}"))
        )
    }
}

impl SpeechCalibrationPlan {
    /// Re-validate a possibly forged plan: the voice must
    /// validate, rate/pitch must be in range, and the steps
    /// must be exactly the five [`plan_speech_calibration`]
    /// derives, in order. The steps vec is judged by length
    /// before it is scanned, so a forged flood never claims
    /// all-ok over budget. A valid plan still speaks
    /// nothing; it is instructions for a future backend.
    pub fn validate(&self) -> Result<(), ProbeError> {
        self.voice.validate()?;
        if !(MIN_SPEECH_RATE_WPM..=MAX_SPEECH_RATE_WPM).contains(&self.rate_wpm) {
            return Err(ProbeError::InvalidRateWpm(self.rate_wpm));
        }
        if !(MIN_SPEECH_PITCH..=MAX_SPEECH_PITCH).contains(&self.pitch) {
            return Err(ProbeError::InvalidPitch(self.pitch));
        }
        let invalid_steps = || ProbeError::InvalidPlan {
            kind: "speech calibration",
            reason: "steps do not match the selected voice, rate, and pitch",
        };
        if self.steps.len() != 5 {
            return Err(invalid_steps());
        }
        let base_language = match self.voice.language.split('-').next() {
            Some(base) => base,
            None => &self.voice.language,
        };
        let (phrase_language, phrase, is_fallback) = match test_phrase(base_language) {
            Some((language, phrase)) => (language, phrase, false),
            None => ("en", "The quick brown fox jumps over the lazy dog.", true),
        };
        let expected = [
            CalibrationStep::SelectVoice {
                voice: self.voice.clone(),
            },
            CalibrationStep::SetRateWpm(self.rate_wpm),
            CalibrationStep::SetPitch(self.pitch),
            CalibrationStep::SpeakTestPhrase {
                phrase_language,
                voice_language: self.voice.language.clone(),
                phrase,
                is_fallback,
            },
            CalibrationStep::ConfirmIntelligibility,
        ];
        if self.steps != expected {
            return Err(invalid_steps());
        }
        Ok(())
    }
}

/// Test phrases by base language. Short, neutral, and
/// pronounceable by a synthesizer voice for that language.
/// Languages not listed fall back to English, flagged as a
/// fallback in the plan.
fn test_phrase(base_language: &str) -> Option<(&'static str, &'static str)> {
    match base_language {
        "en" => Some(("en", "The quick brown fox jumps over the lazy dog.")),
        "es" => Some((
            "es",
            "El zorro marrón rápido salta sobre el perro perezoso.",
        )),
        "fr" => Some((
            "fr",
            "Le renard brun rapide saute par-dessus le chien paresseux.",
        )),
        "de" => Some((
            "de",
            "Der schnelle braune Fuchs springt über den faulen Hund.",
        )),
        "it" => Some(("it", "La volpe marrone veloce salta sopra il cane pigro.")),
        "pt" => Some((
            "pt",
            "A raposa marrom rápida salta sobre o cachorro preguiçoso.",
        )),
        "nl" => Some(("nl", "De snelle bruine vos springt over de luie hond.")),
        "ja" => Some(("ja", "素早い茶色のキツネが怠け者の犬を飛び越えます。")),
        "zh" => Some(("zh", "敏捷的棕色狐狸跳过了懒狗。")),
        _ => None,
    }
}

/// Build a calibration plan for one selected voice.
///
/// The inventory must be non-empty, within
/// [`MAX_VOICE_ENTRIES`], and free of invalid or duplicate
/// entries (hand-built inventories are checked, not trusted);
/// the selected voice must exist in it exactly — same
/// language, name, and variant. Rate must be
/// [`MIN_SPEECH_RATE_WPM`]..=[`MAX_SPEECH_RATE_WPM`] words
/// per minute and pitch [`MIN_SPEECH_PITCH`]..=
/// [`MAX_SPEECH_PITCH`] (espeak's `-p` scale). The test
/// phrase is chosen by the voice's base language (`en-US`
/// uses the English phrase, not a fallback); unknown
/// languages get the English phrase flagged `is_fallback`.
pub fn plan_speech_calibration(
    inventory: &[VoiceEntry],
    selected: &VoiceEntry,
    rate_wpm: u16,
    pitch: u16,
) -> Result<SpeechCalibrationPlan, ProbeError> {
    if inventory.is_empty() {
        return Err(ProbeError::EmptyVoiceInventory);
    }
    if inventory.len() > MAX_VOICE_ENTRIES {
        return Err(ProbeError::TooManyEntries {
            kind: "voice",
            max: MAX_VOICE_ENTRIES,
        });
    }
    // Inventory length was judged above, before this scan;
    // duplicates compare by identity field with no per-row
    // id allocation, and the scan is bounded by the cap.
    for (i, voice) in inventory.iter().enumerate() {
        voice.validate()?;
        if inventory[..i]
            .iter()
            .any(|v| v.language == voice.language && v.variant == voice.variant)
        {
            return Err(ProbeError::DuplicateEntry {
                kind: "voice",
                key: bounded_owned(&format!("{} {}", voice.voice_id(), voice.name)),
            });
        }
    }
    selected.validate()?;
    // Exact lookup only: a confusable or invisible spelling
    // of an inventoried voice never matches it.
    if !inventory.contains(selected) {
        return Err(ProbeError::UnknownVoice(bounded_owned(&format!(
            "{} {}",
            selected.voice_id(),
            selected.name
        ))));
    }
    if !(MIN_SPEECH_RATE_WPM..=MAX_SPEECH_RATE_WPM).contains(&rate_wpm) {
        return Err(ProbeError::InvalidRateWpm(rate_wpm));
    }
    if !(MIN_SPEECH_PITCH..=MAX_SPEECH_PITCH).contains(&pitch) {
        return Err(ProbeError::InvalidPitch(pitch));
    }
    let base_language = match selected.language.split('-').next() {
        Some(base) => base,
        None => &selected.language,
    };
    let (phrase_language, phrase, is_fallback) = match test_phrase(base_language) {
        Some((language, phrase)) => (language, phrase, false),
        None => match test_phrase("en") {
            Some((language, phrase)) => (language, phrase, true),
            // test_phrase("en") is Some by construction; this
            // arm exists so the plan never panics.
            None => ("en", "The quick brown fox jumps over the lazy dog.", true),
        },
    };
    let steps = vec![
        CalibrationStep::SelectVoice {
            voice: selected.clone(),
        },
        CalibrationStep::SetRateWpm(rate_wpm),
        CalibrationStep::SetPitch(pitch),
        CalibrationStep::SpeakTestPhrase {
            phrase_language,
            voice_language: selected.language.clone(),
            phrase,
            is_fallback,
        },
        CalibrationStep::ConfirmIntelligibility,
    ];
    Ok(SpeechCalibrationPlan {
        voice: selected.clone(),
        rate_wpm,
        pitch,
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(
        enabled: bool,
        auth: RemoteAuth,
        allow_lan_only: bool,
    ) -> Result<RemoteHostPlan, ProbeError> {
        RemoteHostPlan::from_config(RemoteHostConfig {
            enabled,
            auth,
            allow_lan_only,
            ..RemoteHostConfig::default()
        })
    }

    // ------------------------------------------------ remote plan

    #[test]
    fn remote_defaults_are_safe() {
        let plan = RemoteHostPlan::from_config(RemoteHostConfig::default()).unwrap();
        assert!(!plan.config.enabled);
        assert_eq!(plan.config.auth, RemoteAuth::KeyOnly);
        assert!(plan.config.allow_lan_only);
        assert!(plan.warnings.is_empty());
        assert_eq!(
            RemoteAuth::from_slug(RemoteAuth::PasswordAndKey.slug()),
            Some(RemoteAuth::PasswordAndKey)
        );
        assert_eq!(RemoteAuth::from_slug("none"), None);
    }

    #[test]
    fn remote_port_and_session_bounds() {
        for port in [0, 22, 443, MIN_REMOTE_HOST_PORT - 1] {
            let config = RemoteHostConfig {
                port,
                ..RemoteHostConfig::default()
            };
            assert_eq!(
                RemoteHostPlan::from_config(config),
                Err(ProbeError::PrivilegedPort(port)),
                "port {port}"
            );
        }
        for port in [MIN_REMOTE_HOST_PORT, 65535] {
            let config = RemoteHostConfig {
                port,
                ..RemoteHostConfig::default()
            };
            assert!(RemoteHostPlan::from_config(config).is_ok(), "port {port}");
        }
        for max_sessions in [0, MAX_REMOTE_HOST_SESSIONS + 1, u16::MAX] {
            let config = RemoteHostConfig {
                max_sessions,
                ..RemoteHostConfig::default()
            };
            assert_eq!(
                RemoteHostPlan::from_config(config),
                Err(ProbeError::InvalidMaxSessions(max_sessions))
            );
        }
        // Bounds apply while disabled too.
        let config = RemoteHostConfig {
            enabled: false,
            port: 80,
            ..RemoteHostConfig::default()
        };
        assert!(RemoteHostPlan::from_config(config).is_err());
    }

    #[test]
    fn remote_password_only_warning_and_refusal() {
        // LAN-only + password-only: valid, strong warning.
        let plan = host(true, RemoteAuth::Password, true).unwrap();
        assert_eq!(plan.warnings, vec![RemoteHostWarning::PasswordOnlyAuth]);
        assert!(plan.warnings[0].message().contains("strongly"));
        // Beyond LAN + password-only: refused.
        assert_eq!(
            host(true, RemoteAuth::Password, false),
            Err(ProbeError::PasswordOnlyBeyondLan)
        );
        // Disabled exposes nothing: no warning, no refusal.
        let plan = host(false, RemoteAuth::Password, false).unwrap();
        assert!(plan.warnings.is_empty());
        // Key-bearing auth beyond LAN is fine, unwarned.
        for auth in [RemoteAuth::KeyOnly, RemoteAuth::PasswordAndKey] {
            assert!(host(true, auth, false).unwrap().warnings.is_empty());
        }
    }

    #[test]
    fn peer_classification_ipv4() {
        for (ip, class) in [
            ("127.0.0.1", PeerClass::Loopback),
            ("127.53.0.9", PeerClass::Loopback),
            ("10.0.0.5", PeerClass::PrivateLan),
            ("172.16.0.1", PeerClass::PrivateLan),
            ("172.31.255.1", PeerClass::PrivateLan),
            ("192.168.1.20", PeerClass::PrivateLan),
            ("169.254.7.7", PeerClass::LinkLocal),
            ("172.32.0.1", PeerClass::Public),
            ("192.169.0.1", PeerClass::Public),
            ("100.64.0.1", PeerClass::Public), // CGNAT is not the LAN
            ("8.8.8.8", PeerClass::Public),
        ] {
            assert_eq!(classify_peer(ip), Ok(class), "{ip}");
            assert_eq!(class.is_local(), class != PeerClass::Public);
        }
        assert_eq!(
            classify_peer("0.0.0.0"),
            Err(SessionRefusal::UnspecifiedPeer)
        );
        assert_eq!(
            classify_peer("224.0.0.1"),
            Err(SessionRefusal::NonUnicastPeer)
        );
        assert_eq!(
            classify_peer("255.255.255.255"),
            Err(SessionRefusal::NonUnicastPeer)
        );
    }

    #[test]
    fn peer_classification_ipv6_and_mapped() {
        for (ip, class) in [
            ("::1", PeerClass::Loopback),
            ("fd00::1", PeerClass::PrivateLan),
            ("fc12:3456::1", PeerClass::PrivateLan),
            ("fe80::1", PeerClass::LinkLocal),
            ("febf::1", PeerClass::LinkLocal),
            ("2001:4860:4860::8888", PeerClass::Public),
            ("fec0::1", PeerClass::Public), // deprecated site-local: not local
            ("::ffff:192.168.1.5", PeerClass::PrivateLan),
            ("::ffff:8.8.8.8", PeerClass::Public),
            ("::ffff:127.0.0.1", PeerClass::Loopback),
            ("::10.0.0.9", PeerClass::PrivateLan),
        ] {
            assert_eq!(classify_peer(ip), Ok(class), "{ip}");
        }
        assert_eq!(classify_peer("::"), Err(SessionRefusal::UnspecifiedPeer));
        assert_eq!(
            classify_peer("ff02::1"),
            Err(SessionRefusal::NonUnicastPeer)
        );
    }

    #[test]
    fn peer_malformed_inputs_refused() {
        for ip in [
            "",
            "localhost",
            "example.com",
            "127.1",
            "0177.0.0.1",
            "192.168.1",
            "192.168.1.256",
            " 192.168.1.1",
            "192.168.1.1 ",
            "192.168.1.1\n",
            "fe80::1%eth0",
            "::ffff:999.1.1.1",
            "1:2:3:4:5:6:7:8:9",
            "gggg::1",
            "192.168.1.1:3389",
            "[::1]",
        ] {
            assert_eq!(
                classify_peer(ip),
                Err(SessionRefusal::MalformedPeerAddress),
                "{ip:?}"
            );
        }
        let oversize = "1".repeat(MAX_PEER_ADDRESS_LEN + 1);
        assert_eq!(
            classify_peer(&oversize),
            Err(SessionRefusal::MalformedPeerAddress)
        );
        assert_eq!(
            classify_peer("192.168.1.1\u{7}"),
            Err(SessionRefusal::MalformedPeerAddress)
        );
    }

    #[test]
    fn session_decisions_collect_reasons() {
        let plan = host(true, RemoteAuth::KeyOnly, true).unwrap();
        assert_eq!(
            plan.decide_session("192.168.1.9", OfferedAuth::Key, 0),
            SessionDecision::Accept {
                peer_class: PeerClass::PrivateLan
            }
        );
        // Public peer on a LAN-only plan.
        let decision = plan.decide_session("8.8.8.8", OfferedAuth::Key, 0);
        assert_eq!(
            decision,
            SessionDecision::Refuse {
                reasons: vec![SessionRefusal::NonLanPeer {
                    class: PeerClass::Public
                }]
            }
        );
        // Wrong auth.
        assert!(matches!(
            plan.decide_session("10.0.0.2", OfferedAuth::Password, 0),
            SessionDecision::Refuse { reasons } if reasons.len() == 1
                && matches!(reasons[0], SessionRefusal::InsufficientAuth { .. })
        ));
        // Offering both satisfies any requirement.
        assert!(plan
            .decide_session("10.0.0.2", OfferedAuth::PasswordAndKey, 0)
            .is_accepted());
        // Session limit.
        assert!(matches!(
            plan.decide_session("10.0.0.2", OfferedAuth::Key, plan.config.max_sessions),
            SessionDecision::Refuse { reasons }
                if matches!(reasons[0], SessionRefusal::SessionLimitReached { .. })
        ));
        // Everything wrong at once: disabled + malformed + auth + limit.
        let disabled = host(false, RemoteAuth::PasswordAndKey, true).unwrap();
        match disabled.decide_session("nope", OfferedAuth::Password, 99) {
            SessionDecision::Refuse { reasons } => assert_eq!(reasons.len(), 4),
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    #[test]
    fn session_auth_matrix() {
        // (required, offered, accepted) for a LAN peer, host on.
        let cases = [
            (RemoteAuth::Password, OfferedAuth::Password, true),
            (RemoteAuth::Password, OfferedAuth::Key, false),
            (RemoteAuth::Password, OfferedAuth::PasswordAndKey, true),
            (RemoteAuth::KeyOnly, OfferedAuth::Password, false),
            (RemoteAuth::KeyOnly, OfferedAuth::Key, true),
            (RemoteAuth::KeyOnly, OfferedAuth::PasswordAndKey, true),
            (RemoteAuth::PasswordAndKey, OfferedAuth::Password, false),
            (RemoteAuth::PasswordAndKey, OfferedAuth::Key, false),
            (
                RemoteAuth::PasswordAndKey,
                OfferedAuth::PasswordAndKey,
                true,
            ),
        ];
        for (required, offered, accepted) in cases {
            let plan = host(true, required, true).unwrap();
            assert_eq!(
                plan.decide_session("127.0.0.1", offered, 0).is_accepted(),
                accepted,
                "{required:?} vs {offered:?}"
            );
        }
        // Non-LAN plan accepts a public peer with key auth.
        let open = host(true, RemoteAuth::KeyOnly, false).unwrap();
        assert!(open
            .decide_session("203.0.113.7", OfferedAuth::Key, 0)
            .is_accepted());
    }

    // ------------------------------------------------ modem parser

    const MODEM_LIST: &str = "\
    /org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25
    /org/freedesktop/ModemManager1/Modem/1 [Sierra Wireless Inc.] EM7455 state=registered
";

    #[test]
    fn modem_list_form_parses() {
        let entries = parse_modem_inventory(MODEM_LIST).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].index, 0);
        assert_eq!(entries[0].manufacturer, "Quectel");
        assert_eq!(entries[0].model, "EC25");
        assert_eq!(entries[0].state, ModemState::Unknown);
        assert_eq!(entries[1].model, "EM7455");
        assert_eq!(entries[1].state, ModemState::Registered);
        assert_eq!(
            parse_modem_inventory("No modems were found\n").unwrap(),
            Vec::new()
        );
        assert_eq!(parse_modem_inventory("# none\n\n").unwrap(), Vec::new());
        assert_eq!(parse_modem_inventory("").unwrap(), Vec::new());
    }

    #[test]
    fn modem_block_form_parses_and_mixes() {
        let text = "\
# fixture
[modem 2]
path=/org/freedesktop/ModemManager1/Modem/2
manufacturer = Fibocom
model=L850-GL
state=connected
/org/freedesktop/ModemManager1/Modem/3 [Telit] LN940 state=searching
[modem 4]
path=/org/freedesktop/ModemManager1/Modem/4
manufacturer=Quectel
model=RM500Q
";
        let entries = parse_modem_inventory(text).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].state, ModemState::Connected);
        assert_eq!(entries[0].manufacturer, "Fibocom");
        assert_eq!(entries[1].state, ModemState::Searching);
        assert_eq!(entries[2].state, ModemState::Unknown);
        for state in [ModemState::Registered, ModemState::Connected] {
            assert!(state.can_dial());
            assert_eq!(ModemState::from_slug(state.slug()), Some(state));
        }
        assert!(!ModemState::Searching.can_dial());
        assert_eq!(ModemState::from_slug("ready"), None);
    }

    #[test]
    fn modem_parser_refusals() {
        let cases: &[&str] = &[
            // Unknown content.
            "hello\n",
            "Found 1 modems:\n",
            // Bad paths / indexes.
            "/org/freedesktop/ModemManager1/Modem/01 [Quectel] EC25\n",
            "/org/freedesktop/ModemManager1/Modem/10000 [Quectel] EC25\n",
            "/org/freedesktop/ModemManager1/Modem/x [Quectel] EC25\n",
            "/org/other/Modem/0 [Quectel] EC25\n",
            // Missing pieces.
            "/org/freedesktop/ModemManager1/Modem/0 Quectel EC25\n",
            "/org/freedesktop/ModemManager1/Modem/0 [] EC25\n",
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel]\n",
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] state=registered\n",
            // Bad state slug.
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25 state=ready\n",
            // Duplicate index across forms.
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25\n\
             [modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
             manufacturer=Quectel\nmodel=EC25\n",
            // Block problems: incomplete, unknown key, dup key,
            // header/path index mismatch, bad header.
            "[modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\nmanufacturer=Quectel\n",
            "[modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
             manufacturer=Quectel\nmodel=EC25\nsignal=99\n",
            "[modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
             manufacturer=Quectel\nmodel=EC25\nmodel=EC21\n",
            "[modem 1]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
             manufacturer=Quectel\nmodel=EC25\n",
            "[modem]\npath=/org/freedesktop/ModemManager1/Modem/0\n",
            "state=registered\n",
            // No-modems line combined with content.
            "No modems were found\n/org/freedesktop/ModemManager1/Modem/0 [Q] M\n",
        ];
        for text in cases {
            assert!(
                parse_modem_inventory(text).is_err(),
                "must refuse: {text:?}"
            );
        }
        // Errors name the line.
        assert!(matches!(
            parse_modem_inventory("# ok\n\nbogus\n"),
            Err(ProbeError::MalformedLine { line: 3, .. })
        ));
    }

    #[test]
    fn modem_parser_bounds_and_hostile_input() {
        assert!(matches!(
            parse_modem_inventory(&"x".repeat(MAX_PROBE_TEXT_BYTES + 1)),
            Err(ProbeError::TextTooLong(_))
        ));
        let many_lines = "#\n".repeat(MAX_PROBE_LINES + 1);
        assert!(matches!(
            parse_modem_inventory(&many_lines),
            Err(ProbeError::TooManyLines(_))
        ));
        let long_line = format!("#{}\n", "x".repeat(MAX_PROBE_LINE_BYTES));
        assert!(matches!(
            parse_modem_inventory(&long_line),
            Err(ProbeError::LineTooLong { line: 1, .. })
        ));
        for hostile in [
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25\u{7}\n",
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25\rX\n",
            "[modem 0]\nmanufacturer=Que\u{1b}ctel\n",
        ] {
            assert!(
                matches!(
                    parse_modem_inventory(hostile),
                    Err(ProbeError::ControlCharacter { .. })
                ),
                "{hostile:?}"
            );
        }
        // CRLF and tabs are fine.
        let crlf = "/org/freedesktop/ModemManager1/Modem/0\t[Quectel]\tEC25\r\n";
        assert_eq!(parse_modem_inventory(crlf).unwrap().len(), 1);
        // Overlong manufacturer / model refused.
        let long_field = "M".repeat(MAX_MODEM_FIELD_LEN + 1);
        let text = format!("/org/freedesktop/ModemManager1/Modem/0 [{long_field}] EC25\n");
        assert!(parse_modem_inventory(&text).is_err());
        let text = format!("/org/freedesktop/ModemManager1/Modem/0 [Quectel] {long_field}\n");
        assert!(parse_modem_inventory(&text).is_err());
        // Entry cap.
        let mut text = String::new();
        for i in 0..=MAX_MODEM_ENTRIES {
            text.push_str(&format!(
                "/org/freedesktop/ModemManager1/Modem/{i} [Quectel] EC25\n"
            ));
        }
        assert!(matches!(
            parse_modem_inventory(&text),
            Err(ProbeError::TooManyEntries { .. })
        ));
    }

    // ------------------------------------------------ dial plan

    fn registered_modem() -> ModemEntry {
        ModemEntry {
            index: 0,
            path: format!("{MODEM_PATH_PREFIX}0"),
            manufacturer: "Quectel".into(),
            model: "EC25".into(),
            state: ModemState::Registered,
        }
    }

    #[test]
    fn dial_plan_normalizes_numbers() {
        let modem = registered_modem();
        for (raw, normalized) in [
            ("+1 (415) 555-0132", "+14155550132"),
            ("415-555-0132", "4155550132"),
            ("+44 20 7946 0958", "+442079460958"),
            ("(415) 555 0132", "4155550132"),
            ("112", "112"),
            ("+81-3-0000-0000", "+81300000000"),
            ("020 7946 0958", "02079460958"),
        ] {
            let plan = plan_dial(&modem, raw).unwrap();
            assert_eq!(plan.normalized_number, normalized, "{raw}");
            assert_eq!(plan.modem_index, 0);
            assert_eq!(plan.modem_state, ModemState::Registered);
        }
        let mut connected = registered_modem();
        connected.state = ModemState::Connected;
        assert!(plan_dial(&connected, "112").is_ok());
    }

    #[test]
    fn dial_plan_refuses_bad_numbers() {
        let modem = registered_modem();
        for raw in [
            "",
            "+",
            "12",
            "+1234567890123456", // 16 digits
            "+0123456789",       // international leading zero
            "415-CALL-NOW",
            "*#06#",
            "+1+4155550132",
            "415 555 0132 x9",
            " 4155550132",
            "4155550132 ",
            "-4155550132",
            "4155550132-",
            "415--5550132",
            "415 - 5550132",
            "(415 555-0132",
            "415) 555-0132",
            "() 5550132",
            "(415) (555) 0132",
            "+ 4155550132",
            "415.555.0132",
            "415/5550132",
            "4155550132\n",
            "4155550132\u{7}",
            "４１５５５５０１３２", // full-width digits are not digits here
        ] {
            assert!(
                matches!(
                    plan_dial(&modem, raw),
                    Err(ProbeError::InvalidPhoneNumber(_))
                ),
                "must refuse {raw:?}"
            );
        }
        let oversize = "1".repeat(MAX_PHONE_NUMBER_LEN + 1);
        assert!(plan_dial(&modem, &oversize).is_err());
    }

    #[test]
    fn dial_plan_refuses_unready_or_invalid_modem() {
        for state in [
            ModemState::Unknown,
            ModemState::Initializing,
            ModemState::Locked,
            ModemState::Disabled,
            ModemState::Enabling,
            ModemState::Enabled,
            ModemState::Searching,
            ModemState::Connecting,
            ModemState::Disconnecting,
            ModemState::Failed,
        ] {
            let mut modem = registered_modem();
            modem.state = state;
            assert_eq!(
                plan_dial(&modem, "112"),
                Err(ProbeError::ModemNotReady { state }),
                "{state:?}"
            );
        }
        // Hand-built inconsistent entry is re-validated.
        let mut modem = registered_modem();
        modem.path = format!("{MODEM_PATH_PREFIX}7");
        assert!(matches!(
            plan_dial(&modem, "112"),
            Err(ProbeError::InvalidModemEntry(_))
        ));
        // Number errors win over state errors (documented order).
        let mut modem = registered_modem();
        modem.state = ModemState::Disabled;
        assert!(matches!(
            plan_dial(&modem, "call me"),
            Err(ProbeError::InvalidPhoneNumber(_))
        ));
    }

    // ------------------------------------------------ voice parser

    const VOICES: &str = "\
Pty Language       Age/Gender VoiceName       File                 Other Languages
 5  en              --/M      English         gmw/en
 5  en-US           --/M      English (America) gmw/en-US
 5  en+f3           --/F      English         gmw/en+f3
 5  af              --/M      Afrikaans       gmw/af               (nl 5)(de 7)
 9  es-419          12/F      Spanish (Latin America) roa/es-419
";

    #[test]
    fn voice_inventory_parses() {
        let voices = parse_voice_inventory(VOICES).unwrap();
        assert_eq!(voices.len(), 5);
        assert_eq!(voices[0].language, "en");
        assert_eq!(voices[0].name, "English");
        assert_eq!(voices[0].variant, None);
        assert_eq!(voices[1].language, "en-US");
        assert_eq!(voices[1].name, "English (America)");
        assert_eq!(voices[2].variant.as_deref(), Some("f3"));
        assert_eq!(voices[2].voice_id(), "en+f3");
        assert_eq!(voices[4].language, "es-419");
        assert_eq!(voices[4].name, "Spanish (Latin America)");
        // Header optional; comments and blanks ignored.
        assert_eq!(
            parse_voice_inventory("# fixture\n\n 5 en --/M English gmw/en\n")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(parse_voice_inventory("").unwrap(), Vec::new());
        // Variant named only in the file column is picked up.
        let voices = parse_voice_inventory("5 en --/F English gmw/en+m2\n").unwrap();
        assert_eq!(voices[0].variant.as_deref(), Some("m2"));
    }

    #[test]
    fn voice_parser_refusals() {
        let cases: &[&str] = &[
            "5 en --/M English\n",                                  // no file column
            "5 en --/M gmw/en\n",                                   // no name token
            "x en --/M English gmw/en\n",                           // bad pty
            "100 en --/M English gmw/en\n",                         // pty overlong
            "5 EN --/M English gmw/en\n",                           // language case
            "5 e --/M English gmw/en\n",                            // language too short
            "5 en-us --/M English gmw/en\n",                        // region case
            "5 en_US --/M English gmw/en\n",                        // underscore tag
            "5 en --/X English gmw/en\n",                           // bad gender
            "5 en 1/M English gmw/en\n",                            // bad age shape
            "5 en --/M English /gmw/en\n",                          // absolute file
            "5 en --/M English gmw/../en\n",                        // dotdot file
            "5 en --/M English gmw//en\n",                          // empty component
            "5 en+F3 --/F English gmw/en+F3\n",                     // variant case
            "5 en+f3 --/F English gmw/en+m1\n",                     // variant disagreement
            "5 en --/M English gmw/en\n5 en --/M English gmw/en\n", // duplicate
            "Pty Language Age/Gender VoiceName File\n\
             Pty Language Age/Gender VoiceName File\n", // double header
            "5 en --/M English gmw/en\nPty Language Age/Gender VoiceName File\n",
            "garbage line here\n",
        ];
        for text in cases {
            assert!(
                parse_voice_inventory(text).is_err(),
                "must refuse: {text:?}"
            );
        }
        assert!(matches!(
            parse_voice_inventory("5 en --/M English gmw/en\nbogus\n"),
            Err(ProbeError::MalformedLine { line: 2, .. })
        ));
    }

    #[test]
    fn voice_parser_bounds_and_hostile_input() {
        assert!(matches!(
            parse_voice_inventory(&"x".repeat(MAX_PROBE_TEXT_BYTES + 1)),
            Err(ProbeError::TextTooLong(_))
        ));
        assert!(matches!(
            parse_voice_inventory(&"#\n".repeat(MAX_PROBE_LINES + 1)),
            Err(ProbeError::TooManyLines(_))
        ));
        let long_line = format!("5 en --/M {} gmw/en\n", "N".repeat(MAX_PROBE_LINE_BYTES));
        assert!(matches!(
            parse_voice_inventory(&long_line),
            Err(ProbeError::LineTooLong { line: 1, .. })
        ));
        assert!(matches!(
            parse_voice_inventory("5 en --/M English\u{1b}[31m gmw/en\n"),
            Err(ProbeError::ControlCharacter { line: 1 })
        ));
        // Overlong voice name refused even within line bounds.
        let long_name = format!("5 en --/M {} gmw/en\n", "N".repeat(MAX_VOICE_NAME_LEN + 1));
        assert!(parse_voice_inventory(&long_name).is_err());
        // Entry cap: distinct variants keep voice_ids unique.
        let mut text = String::new();
        for i in 0..=MAX_VOICE_ENTRIES {
            text.push_str(&format!("5 en+v{i} --/M Voice{i} gmw/en+v{i}\n"));
        }
        assert!(matches!(
            parse_voice_inventory(&text),
            Err(ProbeError::TooManyEntries { .. })
        ));
        // Tabs as column separators are fine.
        assert_eq!(
            parse_voice_inventory("5\ten\t--/M\tEnglish\tgmw/en\n")
                .unwrap()
                .len(),
            1
        );
    }

    // ------------------------------------------------ calibration

    #[test]
    fn calibration_plan_steps_and_phrases() {
        let voices = parse_voice_inventory(VOICES).unwrap();
        let plan = plan_speech_calibration(&voices, &voices[1], 175, 50).unwrap();
        assert_eq!(plan.rate_wpm, 175);
        assert_eq!(plan.pitch, 50);
        assert_eq!(plan.steps.len(), 5);
        assert!(matches!(
            &plan.steps[0],
            CalibrationStep::SelectVoice { voice } if voice.language == "en-US"
        ));
        assert_eq!(plan.steps[1], CalibrationStep::SetRateWpm(175));
        assert_eq!(plan.steps[2], CalibrationStep::SetPitch(50));
        match &plan.steps[3] {
            CalibrationStep::SpeakTestPhrase {
                phrase_language,
                voice_language,
                phrase,
                is_fallback,
            } => {
                assert_eq!(*phrase_language, "en");
                assert_eq!(voice_language, "en-US");
                assert!(phrase.contains("quick brown fox"));
                assert!(!is_fallback);
            }
            other => panic!("expected test phrase step, got {other:?}"),
        }
        assert_eq!(plan.steps[4], CalibrationStep::ConfirmIntelligibility);

        // Known non-English language gets its own phrase.
        let spanish = &voices[4];
        let plan = plan_speech_calibration(&voices, spanish, 160, 40).unwrap();
        match &plan.steps[3] {
            CalibrationStep::SpeakTestPhrase {
                phrase_language,
                is_fallback,
                ..
            } => {
                assert_eq!(*phrase_language, "es");
                assert!(!is_fallback);
            }
            other => panic!("expected test phrase step, got {other:?}"),
        }

        // Unknown language: English phrase, flagged fallback.
        let afrikaans = &voices[3];
        let plan = plan_speech_calibration(&voices, afrikaans, 160, 40).unwrap();
        match &plan.steps[3] {
            CalibrationStep::SpeakTestPhrase {
                phrase_language,
                voice_language,
                is_fallback,
                ..
            } => {
                assert_eq!(*phrase_language, "en");
                assert_eq!(voice_language, "af");
                assert!(*is_fallback);
            }
            other => panic!("expected test phrase step, got {other:?}"),
        }
    }

    #[test]
    fn calibration_refusals() {
        let voices = parse_voice_inventory(VOICES).unwrap();
        let selected = voices[0].clone();
        assert_eq!(
            plan_speech_calibration(&[], &selected, 175, 50),
            Err(ProbeError::EmptyVoiceInventory)
        );
        let stranger = VoiceEntry {
            language: "en".into(),
            name: "Not Installed".into(),
            variant: None,
        };
        assert!(matches!(
            plan_speech_calibration(&voices, &stranger, 175, 50),
            Err(ProbeError::UnknownVoice(_))
        ));
        // Same language/name, different variant: still unknown.
        let mut wrong_variant = selected.clone();
        wrong_variant.variant = Some("f9".into());
        assert!(matches!(
            plan_speech_calibration(&voices, &wrong_variant, 175, 50),
            Err(ProbeError::UnknownVoice(_))
        ));
        for rate in [0, MIN_SPEECH_RATE_WPM - 1, MAX_SPEECH_RATE_WPM + 1] {
            assert_eq!(
                plan_speech_calibration(&voices, &selected, rate, 50),
                Err(ProbeError::InvalidRateWpm(rate))
            );
        }
        for pitch in [MAX_SPEECH_PITCH + 1, u16::MAX] {
            assert_eq!(
                plan_speech_calibration(&voices, &selected, 175, pitch),
                Err(ProbeError::InvalidPitch(pitch))
            );
        }
        // Range edges accepted.
        assert!(
            plan_speech_calibration(&voices, &selected, MIN_SPEECH_RATE_WPM, MIN_SPEECH_PITCH)
                .is_ok()
        );
        assert!(
            plan_speech_calibration(&voices, &selected, MAX_SPEECH_RATE_WPM, MAX_SPEECH_PITCH)
                .is_ok()
        );
        // Hand-built invalid/duplicate inventories are checked.
        let bad = vec![VoiceEntry {
            language: "EN".into(),
            name: "English".into(),
            variant: None,
        }];
        assert!(matches!(
            plan_speech_calibration(&bad, &bad[0], 175, 50),
            Err(ProbeError::InvalidVoiceEntry(_))
        ));
        let dup = vec![selected.clone(), selected.clone()];
        assert!(matches!(
            plan_speech_calibration(&dup, &selected, 175, 50),
            Err(ProbeError::DuplicateEntry { .. })
        ));
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    #[test]
    fn proof15_forged_remote_host_plan_password_beyond_lan_refused() {
        // RemoteHostPlan's fields are pub, so a caller can forge a
        // plan from_config would refuse (password-only auth with
        // allow_lan_only=false). decide_session must re-check that
        // invariant itself and refuse a public peer.
        let forged = RemoteHostPlan {
            config: RemoteHostConfig {
                enabled: true,
                port: DEFAULT_REMOTE_HOST_PORT,
                auth: RemoteAuth::Password,
                allow_lan_only: false,
                max_sessions: 4,
            },
            warnings: Vec::new(),
        };
        let decision = forged.decide_session("8.8.8.8", OfferedAuth::Password, 0);
        assert!(
            matches!(decision, SessionDecision::Refuse { .. }),
            "forged password-only beyond-LAN plan accepted public peer: {decision:?}"
        );
    }

    #[test]
    fn proof15_voice_inventory_duplicate_id_and_bidi_name_refused() {
        // Two rows with the same voice_id ("en") but different
        // names are an ambiguous inventory, not two voices.
        let dup = " 5 en --/M English gmw/en\n 5 en --/M English Evil gmw/en\n";
        assert!(
            parse_voice_inventory(dup).is_err(),
            "duplicate voice_id with different names accepted: {:?}",
            parse_voice_inventory(dup)
        );
        // A bidi override in a voice name is a display spoof and
        // must be refused like other invisible format characters.
        let bidi = " 5 en --/M Eng\u{202e}lish gmw/en\n";
        assert!(
            parse_voice_inventory(bidi).is_err(),
            "bidi-spoof voice name accepted: {:?}",
            parse_voice_inventory(bidi)
        );
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    const SECRET: &str = "hunter2zz";

    fn modem(manufacturer: &str, model: &str) -> ModemEntry {
        ModemEntry {
            index: 0,
            path: format!("{MODEM_PATH_PREFIX}0"),
            manufacturer: manufacturer.into(),
            model: model.into(),
            state: ModemState::Registered,
        }
    }

    fn voice(name: &str) -> VoiceEntry {
        VoiceEntry {
            language: "en".into(),
            name: name.into(),
            variant: None,
        }
    }

    #[test]
    fn invisible_class_refused_on_every_identity_surface() {
        // Complete Cf/default-ignorable class, incl. the
        // alphanumeric fillers, Braille blank, the whole Tags
        // block, and Zl/Zp separators.
        for ch in [
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e0fff}',
            '\u{2028}',
            '\u{2029}',
            '\u{00ad}',
            '\u{180e}',
            '\u{fe0f}',
            '\u{034f}',
            '\u{061c}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{17b4}',
            '\u{fff9}',
            '\u{a0}',
            '\u{3000}',
        ] {
            assert!(
                is_invisible_char(ch) || ch.is_whitespace(),
                "class gap {ch:?}"
            );
            assert!(
                voice(&format!("Eng{ch}lish")).validate().is_err(),
                "voice {ch:?}"
            );
            assert!(
                modem(&format!("Quec{ch}tel"), "EC25").validate().is_err(),
                "manufacturer {ch:?}"
            );
            assert!(
                modem("Quectel", &format!("EC{ch}25")).validate().is_err(),
                "model {ch:?}"
            );
            let text = format!("5 en --/M Eng{ch}lish gmw/en\n");
            assert!(parse_voice_inventory(&text).is_err(), "voice parse {ch:?}");
            let text = format!("/org/freedesktop/ModemManager1/Modem/0 [Quec{ch}tel] EC25\n");
            assert!(parse_modem_inventory(&text).is_err(), "modem parse {ch:?}");
            assert_eq!(
                ModemState::from_slug(&format!("regist{ch}ered")),
                None,
                "slug {ch:?}"
            );
            assert_eq!(
                classify_peer(&format!("192.168.1.1{ch}")),
                Err(SessionRefusal::MalformedPeerAddress),
                "peer {ch:?}"
            );
        }
        // Punctuation-only / invisible-only identities are
        // refused, never sanitized into a valid identity.
        for name in ["!!!", "---", "\u{200b}\u{200b}", " "] {
            assert!(voice(name).validate().is_err(), "{name:?}");
            assert!(modem(name, "EC25").validate().is_err(), "{name:?}");
        }
    }

    #[test]
    fn benign_twins_stand_exact() {
        for name in [
            "Keyboard",
            "Author",
            "Tokenizer",
            "Secretary",
            "Session Timeout",
            "Cookie Banner",
            "Require Password True",
            "English (America)",
            "Sierra Wireless",
            // Benign glued/email/empty-userinfo twins: the
            // prefix is no credential key, or there is no
            // userinfo at all.
            "passage@west",
            "keyboard#layout",
            "alice@host.example",
            "//@host.example",
            "https://@host.example",
        ] {
            assert!(voice(name).validate().is_ok(), "voice {name:?}");
            assert!(modem(name, "EC25").validate().is_ok(), "modem {name:?}");
            assert_eq!(bounded_echo(name), name);
        }
        for text in [
            "author=alice",
            "tokenizer=fast",
            "secretary=bob",
            "passage=west",
            "require-password true",
            "require-password=true",
            "session timeout = 30",
            "cookie banner shown",
            "password policy updated",
            "basic settings",
            "basic credentials are stored",
            "token count = 3",
            "pin drop location",
            "key feature list",
            "monkey=banana",
            "barcode=123",
            "unknown key in modem block",
            // Glued separators over a benign prefix, a bare
            // email, a host path, an empty userinfo, and a
            // benign URL (plain or encoded) stay exact.
            "keyboard#layout",
            "keyboard|layout",
            "keyboard~layout",
            "keyboard\\layout",
            "passage@west",
            "passage#west",
            "author@host.example",
            "tokenizer#fast",
            "secretary|bob",
            "alice@host.example",
            "host.example/@alice",
            "https://host.example/@alice",
            "https://host.example/path",
            "https:\\host.example\\path",
            "//@host.example",
            "https://@host.example",
            "https%3A%2F%2Fhost.example",
            "p@ssword policy",
            "require-password#true",
        ] {
            assert_eq!(bounded_echo(text), text, "benign echo {text:?}");
        }
        // A model literally named like a benign assignment
        // parses exact and grants no state.
        let entries = parse_modem_inventory(
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] passage=west\n",
        )
        .unwrap();
        assert_eq!(entries[0].model, "passage=west");
        assert_eq!(entries[0].state, ModemState::Unknown);
    }

    #[test]
    fn credential_material_refused_and_redacted_on_every_sink() {
        let shapes = [
            format!("password={SECRET}"),
            format!("p@ssw0rd={SECRET}"),
            format!("passw0rd={SECRET}"),
            format!("s3cret={SECRET}"),
            format!("t0ken={SECRET}"),
            format!("c00kie={SECRET}"),
            format!("session={SECRET}"),
            format!("cookie={SECRET}"),
            format!("api-key={SECRET}"),
            format!("api key {SECRET}"),
            format!("private key: {SECRET}"),
            format!("pass word {SECRET}"),
            format!("user_password={SECRET}"),
            format!("passwords={SECRET}"),
            format!("pwd2={SECRET}"),
            format!("pin={SECRET}"),
            format!("key={SECRET}"),
            format!("Basic {SECRET}"),
            format!("b4sic {SECRET}"),
            format!("Bearer {SECRET}"),
            format!("https://user:{SECRET}@example.com/x"),
            // Token-only userinfo is credential material,
            // scheme-relative, encoded, and backslash
            // authorities included.
            format!("https://{SECRET}@host.example"),
            format!("//{SECRET}@host.example"),
            format!("https%3A%2F%2F{SECRET}@host.example"),
            format!("https:\\{SECRET}@host.example"),
            format!("https:/{SECRET}@host.example"),
            format!("\\\\{SECRET}@host.example"),
            // Glued separators after a credential key or
            // marker, word-internal @ included; a leet key
            // prefix still judges as the key.
            format!("password@{SECRET}"),
            format!("p@ssword@{SECRET}"),
            format!("password#{SECRET}"),
            format!("password|{SECRET}"),
            format!("password~{SECRET}"),
            format!("password\\{SECRET}"),
            format!("token@{SECRET}"),
            format!("session#{SECRET}"),
            format!("bearer#{SECRET}"),
            format!("api key@{SECRET}"),
            format!("password%23{SECRET}"),
            format!("password%40{SECRET}"),
            format!("password\u{ff03}{SECRET}"),
            format!("password&#35;{SECRET}"),
            format!("https\u{ff1a}\u{ff0f}\u{ff0f}{SECRET}@host.example"),
            format!("password%3D{SECRET}"),
            format!("pass%77ord={SECRET}"),
            format!("password%253D{SECRET}"),
            format!("password&#61;{SECRET}"),
            format!("pass\u{200b}word={SECRET}"),
            format!("master key {SECRET}"),
            format!("verification code {SECRET}"),
            format!("password = {SECRET} correct horse"),
        ];
        for shape in &shapes {
            // Identity fields refuse it whole.
            assert!(voice(shape).validate().is_err(), "voice {shape:?}");
            assert!(modem(shape, "EC25").validate().is_err(), "modem {shape:?}");
            // Every echo sink redacts it, forged or not.
            let echo = bounded_echo(shape);
            assert!(!echo.contains(SECRET), "echo leak {shape:?} -> {echo:?}");
            assert!(!echo.contains("correct horse"), "tail leak {shape:?}");
            let forged_modem = modem(shape, "EC25");
            assert!(
                !format!("{forged_modem:?}").contains(SECRET),
                "modem Debug {shape:?}"
            );
            let forged_voice = voice(shape);
            assert!(
                !format!("{forged_voice:?}").contains(SECRET),
                "voice Debug {shape:?}"
            );
            let err = ProbeError::InvalidPhoneNumber(shape.clone());
            assert!(!err.to_string().contains(SECRET), "error Display {shape:?}");
            assert!(
                !format!("{err:?}").contains(SECRET),
                "error Debug {shape:?}"
            );
            let dial = DialPlan {
                modem_index: 0,
                modem_path: format!("{MODEM_PATH_PREFIX}0"),
                normalized_number: shape.clone(),
                modem_state: ModemState::Registered,
            };
            assert!(
                !format!("{dial:?}").contains(SECRET),
                "dial Debug {shape:?}"
            );
        }
        // Parser surfaces refuse credential-shaped fields.
        let text = format!("/org/freedesktop/ModemManager1/Modem/0 [password={SECRET}] EC25\n");
        assert!(parse_modem_inventory(&text).is_err());
        let text = format!("5 en --/M Bearer {SECRET} gmw/en\n");
        assert!(parse_voice_inventory(&text).is_err());
        let text = format!("5 en --/M English gmw/en password={SECRET}\n");
        assert!(parse_voice_inventory(&text).is_err());
        // A credential-shaped phone number is refused and
        // its error echo redacts.
        let err = plan_dial(&modem("Quectel", "EC25"), &format!("password={SECRET}")).unwrap_err();
        assert!(!err.to_string().contains(SECRET));
        assert!(!format!("{err:?}").contains(SECRET));
    }

    #[test]
    fn userinfo_glued_cap_straddle_and_hash_residuals() {
        // Long userinfo straddling the 32-char echo cap: no
        // partial secret echoes, on any sink.
        let secret30 = "hunter2zzhunter2zzhunter2zz123";
        assert_eq!(secret30.len(), 30);
        let shape = format!("https://user:{secret30}@host.example");
        let echo = bounded_echo(&shape);
        assert!(
            echo.starts_with("https://[redacted]@host.example...("),
            "{echo:?}"
        );
        assert!(!echo.contains(&secret30[..8]), "{echo:?}");
        assert!(voice(&shape).validate().is_err());
        assert!(!format!("{:?}", modem(&shape, "EC25")).contains("hunter"));
        assert!(!format!("{:?}", voice(&shape)).contains("hunter"));
        let err = ProbeError::InvalidPhoneNumber(shape.clone());
        assert!(!err.to_string().contains("hunter"), "{err}");
        assert!(!format!("{err:?}").contains("hunter"));
        // Userinfo longer than the whole judgement window:
        // the unterminated authority fails closed whole,
        // token-only, encoded, and backslash forms included.
        let long_secret = SECRET.repeat(60);
        for shape in [
            format!("https://user:{long_secret}@host.example"),
            format!("https://{long_secret}@host.example"),
            format!("https%3A%2F%2F{long_secret}@host.example"),
            format!("https:\\{long_secret}@host.example"),
            format!("password#{long_secret}"),
            format!("password@{long_secret}"),
            format!("password|{long_secret}"),
            format!("password~{long_secret}"),
            format!("password\\{long_secret}"),
        ] {
            let echo = bounded_echo(&shape);
            assert!(
                !echo.contains("hunter"),
                "cap leak {shape:.40?} -> {echo:?}"
            );
            assert!(!format!("{:?}", voice(&shape)).contains("hunter"));
            let err = ProbeError::InvalidPhoneNumber(shape);
            assert!(!err.to_string().contains("hunter"), "{err}");
            assert!(!format!("{err:?}").contains("hunter"));
        }
        // The overflow hash covers only redacted windows:
        // texts differing only in a credential value hash
        // alike, while benign flood tails stay distinct.
        let filler = "x".repeat(600);
        let a = bounded_echo(&format!("password={} {filler}", "a".repeat(40)));
        let b = bounded_echo(&format!("password={} {filler}", "b".repeat(40)));
        assert_eq!(a, b);
        let a = bounded_echo(&format!("https://{}@host.example {filler}", "a".repeat(40)));
        let b = bounded_echo(&format!("https://{}@host.example {filler}", "b".repeat(40)));
        assert_eq!(a, b);
        let a = bounded_echo(&format!("{filler} password={}", "a".repeat(40)));
        let b = bounded_echo(&format!("{filler} password={}", "b".repeat(40)));
        assert_eq!(a, b);
        assert_ne!(
            bounded_echo(&format!("{filler}a")),
            bounded_echo(&format!("{filler}b"))
        );
        // Both orders: the shape refuses/redacts before or
        // after benign material, and the benign twin stands.
        for shape in [
            format!("https://{SECRET}@host.example"),
            format!("password#{SECRET}"),
            format!("password@{SECRET}"),
            format!("https:\\{SECRET}@host.example"),
        ] {
            for text in [format!("keyboard, {shape}"), format!("{shape}, keyboard")] {
                let echo = bounded_echo(&text);
                assert!(!echo.contains(SECRET), "{text:?} -> {echo:?}");
                let wide = bounded_render(&text, 64);
                assert!(!wide.contains(SECRET), "{text:?} -> {wide:?}");
                assert!(wide.contains("keyboard"), "{text:?} -> {wide:?}");
            }
            assert!(voice(&format!("English {shape}")).validate().is_err());
            assert!(voice(&format!("{shape} English")).validate().is_err());
            assert!(modem(&format!("English {shape}"), "EC25")
                .validate()
                .is_err());
            assert!(modem(&format!("{shape} English"), "EC25")
                .validate()
                .is_err());
        }
        // Authority terminators are one category: comma,
        // semicolon, closing paren/bracket/brace,
        // apostrophe, and pipe are valid inside userinfo
        // and never end the authority, short or straddling
        // the window, and a literal marker inside the
        // authority shields nothing after it.
        for sep in [',', ';', ')', ']', '}', '\'', '|'] {
            for shape in [
                format!("https://user:hunter{sep}2zz@host.example/"),
                format!("https://u@hunter{sep}2zz@host.example/"),
                format!("https://u@hunter{sep}2zz{}@host.example/", "x".repeat(2000)),
            ] {
                for shown in [bounded_echo(&shape), bounded_render(&shape, 64)] {
                    assert!(!shown.contains("hunter"), "{shape:.60} -> {shown}");
                    assert!(!shown.contains("xxxxxxxx"), "{shape:.60} -> {shown}");
                }
                assert!(has_credential_material(&shape), "{shape:.60}");
                assert!(
                    !format!("{:?}", voice(&shape)).contains("hunter"),
                    "{shape:.60}"
                );
                let err = ProbeError::InvalidPhoneNumber(shape.clone());
                assert!(!err.to_string().contains("hunter"), "{err}");
                assert!(!format!("{err:?}").contains("hunter"));
            }
        }
        for shape in [
            "https://u@[redacted]hunter2zz@host.example/",
            "https://[redacted][redacted]hunter2zz@host.example/",
            "https://[redacted]hunter2zz@host.example/",
        ] {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape}");
            assert!(has_credential_material(shape), "{shape}");
            assert!(!format!("{:?}", voice(shape)).contains("hunter"), "{shape}");
        }
        assert!(
            bounded_echo("https://user:hunter,2zz@host.example/path")
                .starts_with("https://[redacted]@host.example/"),
            "terminated authority keeps its host"
        );
        // Benign prose around a bare host and an IPv6
        // literal stay byte-exact.
        for benign in [
            "(https://host.example)",
            "https://host.example, keyboard",
            "https://[::1]/path",
            "https://[::1]",
            "https://host.example/path",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign}");
            assert!(!has_credential_material(benign), "{benign}");
        }
        // A leet key is still a key, and a value that is the
        // next field's key judges on its own assignment.
        assert_eq!(
            bounded_echo(&format!("p@ssword={SECRET}")),
            "password=[redacted]"
        );
        assert!(!bounded_echo(&format!("password#token={SECRET}")).contains(SECRET));
        assert!(!bounded_echo(&format!("bearer token={SECRET}")).contains(SECRET));
    }

    #[test]
    fn joiner_userinfo_and_glued_separators_share_one_judgement() {
        for joiner in [
            "\u{200b}", "\u{200c}", "\u{200d}", "\u{2060}", "\u{feff}", "\u{00ad}", "\u{202a}",
            "\u{0001}", "\u{007f}", "\u{034f}", "\u{fe0f}", "\t", "\n", "\r", "\u{000b}",
            "\u{000c}", "\u{0085}", "\u{2028}", "\u{2029}", "\u{00a0}", "\u{1680}", "\u{2000}",
            "\u{2007}", "\u{200a}", "\u{202f}", "\u{205f}", "\u{3000}", "\u{180f}", "\u{fffc}",
        ] {
            for shape in [
                format!("https://user:hunter{joiner}2zz@host.example/"),
                format!(
                    "https://u@hunter{joiner}2zz{}@host.example/",
                    "x".repeat(2000)
                ),
            ] {
                for shown in [bounded_echo(&shape), bounded_render(&shape, 64)] {
                    assert!(!shown.contains("hunter"), "{shape:.60} -> {shown}");
                    assert!(!shown.contains("xxxxxxxx"), "{shape:.60} -> {shown}");
                }
                assert!(has_credential_material(&shape), "{shape:.60}");
                assert!(!format!("{:?}", voice(&shape)).contains("hunter"));
                let err = ProbeError::InvalidPhoneNumber(shape.clone());
                assert!(!err.to_string().contains("hunter"), "{err}");
                assert!(!format!("{err:?}").contains("hunter"));
            }
        }
        for shape in [
            "https://user:hunter%092zz@host.example/",
            "https://user:hunter%0a2zz@host.example/",
            "https://user:hunter&#9;2zz@host.example/",
            "https://user:hunter&#x200b;2zz@host.example/",
            "https://user:hunter&Tab;2zz@host.example/",
            "https://user:hunter\\u200b2zz@host.example/",
            "https://user:hunter\\u00092zz@host.example/",
            "https:\u{200b}\\hunter2zz@host.example/",
            "https:\\u{200b}hunter2zz@host.example/",
            "https:\t\\hunter2zz@host.example/",
        ] {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape}");
            assert!(has_credential_material(shape), "{shape}");
        }
        for sep in ['@', '#', '|', '~', '\\', '$', '!', '&', '%', '+'] {
            let shape = format!("password{sep}hunter2zz");
            assert!(!bounded_echo(&shape).contains("hunter"), "{shape}");
            assert!(has_credential_material(&shape), "{shape}");
            let long = format!("password{sep}hunter2zz{}", "x".repeat(2000));
            assert!(!bounded_echo(&long).contains("hunter"), "{shape} long");
        }
        for benign in [
            "keyboard#layout",
            "passage@west",
            "session@timeout",
            "cookie@banner",
            "password~policy",
            "require-password@true",
            "https://host.example/path",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!has_credential_material(benign), "{benign:?}");
        }
        assert!(!bounded_echo("bearer\thunter2zz").contains("hunter"));
        assert!(!bounded_echo("password\u{200b}hunter2zz").contains("hunter"));
        for shape in [
            "password&excl;hunter2zz",
            "password&dollar;hunter2zz",
            "password&ast;hunter2zz",
            "password&quest;hunter2zz",
            "password&Hat;hunter2zz",
            "password&grave;hunter2zz",
            "password&tilde;hunter2zz",
            "password&verbar;hunter2zz",
            "password&unknown;hunter2zz",
            "bearer&unknown;hunter2zz",
            "password\u{180f}hunter2zz",
            "bearer\u{fffc}hunter2zz",
            "pass\u{180f}word=hunter2zz",
            "pa$$word=hunter2zz",
            "pa$$word hunter2zz",
            "password\u{ff04}hunter2zz",
            "password\u{ff01}hunter2zz",
            "bearer\u{ff04}hunter2zz",
            "password\u{00a0}hunter2zz",
        ] {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape}");
            assert!(has_credential_material(shape), "{shape}");
            assert!(!format!("{:?}", voice(shape)).contains("hunter"), "{shape}");
        }
        assert_eq!(bounded_echo("passage&excl;west"), "passage&excl;west");
        assert!(!has_credential_material("passage&excl;west"));
        // An entity in credential position fails closed
        // whatever character it decodes to: decoding must
        // not launder a separator outside the glued set
        // into a shield. Short and cap-straddling, named,
        // numeric, and percent spellings, key and marker.
        for entity in [
            "&ast;", "&quest;", "&Hat;", "&grave;", "&semi;", "&lpar;", "&rpar;", "&lsqb;",
            "&rsqb;", "&lcub;", "&rcub;", "&period;", "&comma;", "&sol;", "&apos;", "&quot;",
            "&lt;", "&gt;", "&hyphen;", "&lowbar;", "&#42;", "&#47;", "&#39;", "%2A", "%2F", "%5E",
        ] {
            for shape in [
                format!("password{entity}hunter2zz"),
                format!("bearer{entity}hunter2zz"),
                format!("token{entity}hunter2zz{}", "x".repeat(2000)),
            ] {
                assert!(
                    !bounded_echo(&shape).contains("hunter"),
                    "{shape:.60} -> {}",
                    bounded_echo(&shape)
                );
                assert!(has_credential_material(&shape), "{shape:.60}");
                assert!(
                    !format!("{:?}", voice(&shape)).contains("hunter"),
                    "{shape:.60}"
                );
            }
        }
        let long_joiner = format!("token\u{200b}hunter2zz{}", "x".repeat(2000));
        assert!(!bounded_echo(&long_joiner).contains("hunter"));
        assert!(has_credential_material(&long_joiner));
        for benign in [
            "passage&ast;west",
            "keyboard&sol;layout",
            "password&ast;policy",
            "require-password&ast;true",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!has_credential_material(benign), "{benign:?}");
        }
        for benign in ["keyboard\u{00a0}author", "password\u{00a0}policy"] {
            assert!(!has_credential_material(benign), "{benign:?}");
        }
        // Folded credential position: double/chained encoded
        // separators, two encoded separators, joiner-split,
        // leet, and accented keys/markers fail closed however
        // encoded, short and cap-straddling.
        for shape in [
            "password&amp;ast;hunter2zz".to_string(),
            "password&#38;#42;hunter2zz".to_string(),
            "password&amp;#42;hunter2zz".to_string(),
            "bearer&amp;ast;hunter2zz".to_string(),
            "password&ast;&ast;hunter2zz".to_string(),
            "bearer&ast;&ast;hunter2zz".to_string(),
            "password&lpar;&rpar;hunter2zz".to_string(),
            "pass\u{200b}word&ast;hunter2zz".to_string(),
            "pass\u{00a0}word&ast;hunter2zz".to_string(),
            "bea\u{200b}rer&ast;hunter2zz".to_string(),
            "pa$$word&ast;hunter2zz".to_string(),
            "p@ssword&ast;hunter2zz".to_string(),
            "p\u{00e4}ssword*hunter2zz".to_string(),
            "passw\u{00f6}rd*hunter2zz".to_string(),
            "p\u{00e4}ssword&ast;hunter2zz".to_string(),
            format!("token&amp;sol;hunter2zz{}", "x".repeat(2000)),
            format!("token&lpar;&rpar;hunter2zz{}", "x".repeat(2000)),
            format!("bea{}rer&ast;hunter2zz{}", '\u{200b}', "x".repeat(2000)),
        ] {
            assert!(!bounded_echo(&shape).contains("hunter"), "{shape:.60}");
            assert!(has_credential_material(&shape), "{shape:.60}");
            assert!(
                !format!("{:?}", voice(&shape)).contains("hunter"),
                "{shape:.60}"
            );
        }
        for benign in [
            "passage&amp;ast;west",
            "password&ast;&ast;policy",
            "require-password&ast;&ast;true",
            "passage*west",
            "keyboard*layout",
            "password*policy",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!has_credential_material(benign), "{benign:?}");
        }
        // Generative depth / dropped bounds / separator-split
        // key-marker / spaced entity / marker shield / leet
        // marker: one judgement however encoded or split,
        // short and cap-straddling, benign twins exact.
        for shape in [
            format!("password&{}ast;hunter2zz", "amp;".repeat(16)),
            format!("password&{}ast;hunter2zz", "amp;".repeat(17)),
            format!("bearer&{}ast;hunter2zz", "amp;".repeat(17)),
            format!(
                "token&{}sol;hunter2zz{}",
                "amp;".repeat(20),
                "x".repeat(2000)
            ),
            format!("pass{}word&ast;hunter2zz", "\u{200b}".repeat(200)),
            format!("pass{}word&ast;hunter2zz", "\u{00a0}".repeat(200)),
            format!("password{}&ast;hunter2zz", "\u{200b}".repeat(200)),
            format!(
                "pass{}word&ast;hunter2zz{}",
                "\u{200b}".repeat(200),
                "x".repeat(2000)
            ),
            "pass&ast;word&ast;hunter2zz".to_string(),
            "pass&sol;word&ast;hunter2zz".to_string(),
            "pass\\word&ast;hunter2zz".to_string(),
            "pass|word&ast;hunter2zz".to_string(),
            "pass#word&ast;hunter2zz".to_string(),
            "pass~word&ast;hunter2zz".to_string(),
            "bea&ast;rer&ast;hunter2zz".to_string(),
            "bea&ast;rer hunter2zz".to_string(),
            "pass/word=hunter2zz".to_string(),
            "pass\u{0301}word&ast;hunter2zz".to_string(),
            "pass\u{0301}word=hunter2zz".to_string(),
            "password &ast;hunter2zz".to_string(),
            "password &ast; hunter2zz".to_string(),
            "bearer &ast; hunter2zz".to_string(),
            "pa$$word &ast; hunter2zz".to_string(),
            "bearer<redacted>hunter2zz".to_string(),
            "bearer <redacted>hunter2zz".to_string(),
            "bearer&ast;<redacted> hunter2zz".to_string(),
            format!("bearer<redacted>hunter2zz{}", "x".repeat(2000)),
            "b3arer&ast;hunter2zz".to_string(),
            "b34rer&ast;hunter2zz".to_string(),
            "b3arer hunter2zz".to_string(),
            "b3arer=hunter2zz".to_string(),
            format!("password&{}ast;hunter2zz", "amp;".repeat(40)),
            "password&#38;#38;#42;hunter2zz".to_string(),
            "password%25252Ahunter2zz".to_string(),
            "bearer[redacted]hunter2zz".to_string(),
            "bea|rer|hunter2zz".to_string(),
            "pass word&ast;hunter2zz".to_string(),
            "api key&ast;hunter2zz".to_string(),
        ] {
            assert!(!bounded_echo(&shape).contains("hunter"), "{shape:.60}");
            assert!(has_credential_material(&shape), "{shape:.60}");
            assert!(
                !format!("{:?}", voice(&shape)).contains("hunter"),
                "{shape:.60}"
            );
        }
        // Any-split identity / partial tail / planted marker
        // variants / spaced entity / prose divergence: any
        // non-alphanumeric split folds key/marker whole, no
        // partial redaction exposes the tail, planted
        // markers never shield, flag prose exact everywhere.
        let mut any_split_shapes: Vec<String> = [
            "pass:word&ast;hunter2zz",
            "pass=word&ast;hunter2zz",
            "pass&colon;word&ast;hunter2zz",
            "pass&equals;word&ast;hunter2zz",
            "pass$word&ast;hunter2zz",
            "pass&dollar;word&ast;hunter2zz",
            "pass@word&ast;hunter2zz",
            "bea&semi;rer&ast;hunter2zz",
            "bea&comma;rer&ast;hunter2zz",
            "bea&excl;rer&ast;hunter2zz",
            "bea&rpar;rer&ast;hunter2zz",
            "bea&rsqb;rer&ast;hunter2zz",
            "bea&rcub;rer&ast;hunter2zz",
            "bea&lt;rer&ast;hunter2zz",
            "bea&gt;rer&ast;hunter2zz",
            "bea&quot;rer&ast;hunter2zz",
            "bea&apos;rer&ast;hunter2zz",
            "password &semi; hunter2zz",
            "password &comma; hunter2zz",
            "password &rpar; hunter2zz",
            "password &rsqb; hunter2zz",
            "password &rcub; hunter2zz",
            "password &gt; hunter2zz",
            "bearer[[redacted]]hunter2zz",
            "bearerx[redacted]hunter2zz",
            "bearer&#91;redacted&#93;hunter2zz",
            "bearer&lsqb;redacted&rsqb;hunter2zz",
            "b@arer&ast;hunter2zz",
            "b@arer hunter2zz",
            "b@arer=hunter2zz",
            "bea!rer&ast;hunter2zz",
            "bea$rer&ast;hunter2zz",
            "bea@rer&ast;hunter2zz",
            "bea!rer hunter2zz",
            "bea$rer hunter2zz",
            "bea@rer hunter2zz",
        ]
        .iter()
        .map(|shape| shape.to_string())
        .collect();
        for split in [
            '"', '\'', '(', ')', '<', '>', '?', '[', '{', '^', '`', ',', ';', ']', '}',
        ] {
            any_split_shapes.push(format!("pass{split}word&ast;hunter2zz"));
            any_split_shapes.push(format!("pass{split}word=hunter2zz"));
            any_split_shapes.push(format!("bea{split}rer&ast;hunter2zz"));
            any_split_shapes.push(format!("bea{split}rer hunter2zz"));
        }
        any_split_shapes.push(format!("pass:word&ast;hunter2zz{}", "x".repeat(2000)));
        any_split_shapes.push(format!("bearer[[redacted]]hunter2zz{}", "x".repeat(2000)));
        any_split_shapes.push(format!("bea)rer&ast;hunter2zz{}", "x".repeat(2000)));
        for shape in &any_split_shapes {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape:.60}");
            assert!(has_credential_material(shape), "{shape:.60}");
            assert!(
                !format!("{:?}", voice(shape)).contains("hunter"),
                "{shape:.60}"
            );
        }

        // Canonical identity / marker variants / flag chain /
        // split-prose divergence: leet-split keys at any
        // position, planted-marker variants and junk of any
        // length, flag/topic chains, and repeated label
        // splits judge one way in every sink, short and
        // cap-straddling, benign twins exact.
        let mut canonical_shapes: Vec<String> = [
            "bearer[redactedx]hunter2zz",
            "bearer[xredacted]hunter2zz",
            "bearer[redact]hunter2zz",
            "bearer[redact ed]hunter2zz",
            "bearer[re dacted]hunter2zz",
            "bearer[r-e-d-a-c-t-e-d]hunter2zz",
            "bearer[r_e_d_a_c_t_e_d]hunter2zz",
            "bearer[r.e.d.a.c.t.e.d]hunter2zz",
            "bearer.redacted.hunter2zz",
            "bearer-redacted-hunter2zz",
            "bearer_redacted_hunter2zz",
            "bearerx.y[redacted]hunter2zz",
            "bearerx [redacted]hunter2zz",
            "password.[redacted].hunter2zz",
            "bearer[redacted].xhunter2zz",
            "bearer[redacted]-xhunter2zz",
            "bearer[redacted]_xhunter2zz",
            "bearer[redacted].hunter2zz",
            "password:true=hunter2zz",
            "password:true:hunter2zz",
            "password*none=hunter2zz",
            "password:required=hunter2zz",
            "token:true=hunter2zz",
            "secret:none=hunter2zz",
            "password policy; hunter2zz",
            "session:timeout; hunter2zz",
            "pass..word=hunter2zz",
            "pass...word=hunter2zz",
            "pass--word=hunter2zz",
            "pass__word=hunter2zz",
            "pass\u{2460}word=hunter2zz",
            "bea\u{2460}rer hunter2zz",
            "bearer qq [r-e-d-a-c-t-e-d] hunter2zz",
            "bearer qq [redact ed] hunter2zz",
            "bearer qq [redactedx] hunter2zz",
            "bearer qq [ redactedx] hunter2zz",
            "bearer qq [[redactedx]] hunter2zz",
            "bearer qq [xredactedx] hunter2zz",
            "bearer qq (redact ed) hunter2zz",
            "bearer qq {redact ed} hunter2zz",
            "bearer qq <redactedx> hunter2zz",
            "password=qq [redactedx] hunter2zz",
            "bearer r-e-d-a-c-t-e-d hunter2zz",
            "bearer redactedx hunter2zz",
            "bearer qq redactedx hunter2zz",
            "bearer qq r-e-d-a-c-t-e-d hunter2zz",
        ]
        .iter()
        .map(|shape| shape.to_string())
        .collect();
        canonical_shapes.push(format!("bearer{}[redacted]hunter2zz", "x".repeat(33)));
        canonical_shapes.push(format!("password={}[redacted]hunter2zz", "x".repeat(33)));
        canonical_shapes.push("bearer a.b.c.d.e.f.g.h.i [redacted] hunter2zz".to_string());
        canonical_shapes.push(format!(
            "bearer {} [redacted] hunter2zz",
            "a.".repeat(63) + "a"
        ));
        canonical_shapes.push(format!("bearer {}[redacted] hunter2zz", "x ".repeat(20)));
        canonical_shapes.push(format!("bearer[{}redacted]hunter2zz", "x".repeat(513)));
        canonical_shapes.push(format!("bearer[redacted{}]hunter2zz", "x".repeat(600)));
        canonical_shapes.push(format!("bearer {}re-dacted hunter2zz", "x".repeat(63)));
        canonical_shapes.push(format!("bearer {}redacted hunter2zz", "x".repeat(200)));
        canonical_shapes.push(format!("pass{}word=hunter2zz", "&ast;".repeat(33)));
        canonical_shapes.push(format!("pass{}word=hunter2zz", "&ast;".repeat(100)));
        canonical_shapes.push(format!("bea{}rer hunter2zz", "*".repeat(40)));
        canonical_shapes.push(format!(
            "bearer a.b.c.d.e.f.g.h.i [redacted] hunter2zz{}",
            "x".repeat(2000)
        ));
        canonical_shapes.push(format!("bearer[redactedx]hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!("password:true=hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!(
            "bearer qq [redactedx] hunter2zz{}",
            "x".repeat(2000)
        ));
        canonical_shapes.push(format!(
            "bearer r-e-d-a-c-t-e-d hunter2zz{}",
            "x".repeat(2000)
        ));

        // Junk both directions never shields: a bracketed
        // junk segment, a leet/accented bracketed marker
        // behind a junk word, and bare junk after a marker
        // (or after a bearer/basic marker word) are skipped
        // and the next value judges, short and
        // cap-straddling.
        for shape in [
            "bearer [junk] hunter2zz",
            "bearer (junk) hunter2zz",
            "bearer {junk} hunter2zz",
            "bearer <junk> hunter2zz",
            "bearer [x] hunter2zz",
            "bearer [junk]hunter2zz",
            "bearer [[junk]] hunter2zz",
            "password=[junk] hunter2zz",
            "password: [junk] hunter2zz",
            "token [junk] hunter2zz",
            "bearer x [r3dacted] hunter2zz",
            "bearer x [r\u{e9}dacted] hunter2zz",
            "password=x [r3dacted] hunter2zz",
            "bearer [redacted]x hunter2zz",
            "bearer [redacted] x hunter2zz",
            "bearer [redacted].x hunter2zz",
            "bearer [redacted]-x hunter2zz",
            "bearer [redacted]_x hunter2zz",
            "bearer [redactedx]junk hunter2zz",
            "bearer junk hunter2zz",
            "bearer x y hunter2zz",
            "basic junk hunter2zz",
            "bearer [junk] policy hunter2zz",
            "bearer [hunter2zz] policy",
            "bearer [junk] policy hunter2zz",
            "bearer [hunter2zz] policy",
            "bearer &lsqb;junk&rsqb; hunter2zz",
            "bearer [junk][junk] hunter2zz",
            "bearer [junk] x [junk] hunter2zz",
            "bearer x [junk] hunter2zz",
            "password [junk] hunter2zz",
            "bearer [junk] [redacted] hunter2zz",
            "bearer [redacted] [junk] hunter2zz",
            "bearer x r3dacted hunter2zz",
            "bearer x [r3d-act3d] hunter2zz",
            "bearer [redacted].junk.hunter2zz",
            "bearer [redacted] junk policy hunter2zz",
            "bearer junk policy hunter2zz",
            "bearer [redacted], policy hunter2zz",
            "bearer [redacted]; true hunter2zz",
            "bearer [redacted].policy hunter2zz",
            "bearer [redacted]-policy hunter2zz",
            "bearer [redacted]_policy hunter2zz",
            "bearer [redacted] . policy hunter2zz",
            "bearer [redacted] - policy hunter2zz",
            "bearer [redacted] _ policy hunter2zz",
            "bearer redacted, policy hunter2zz",
            "bearer <redacted>, policy hunter2zz",
            "password [redacted], policy hunter2zz",
            "bearer [redacted]&comma; policy hunter2zz",
            "bearer [redacted]&semi; true hunter2zz",
            "bearer [redacted]\u{200b} policy hunter2zz",
            "bearer [redacted]\u{200b}, policy hunter2zz",
            "bearer [redacted],\u{200b} policy hunter2zz",
            "bearer [redacted] , policy hunter2zz",
            "bearer [redacted]...policy hunter2zz",
            "bearer [redacted],, policy hunter2zz",
            "bearer [junk], policy hunter2zz",
            "bearer [redactedx], policy hunter2zz",
            "bearer [redacted], [junk] policy hunter2zz",
            "bearer [redacted], [junk], policy hunter2zz",
            "bearer [redacted] , , . - _ policy hunter2zz",
            "bearer [redacted]&comma;policy hunter2zz",
            "bearer [redacted]&#44; policy hunter2zz",
            "bearer [redacted]%2C policy hunter2zz",
            "bearer [redacted], policy, hunter2zz",
            "basic [redacted], policy hunter2zz",
            "token [redacted]; true hunter2zz",
        ] {
            canonical_shapes.push(shape.to_string());
        }
        canonical_shapes.push(format!("bearer [{}] hunter2zz", "x".repeat(1000)));
        canonical_shapes.push(format!("bearer [junk] hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!("bearer x [r3dacted] hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!("bearer [redacted] x hunter2zz{}", "x".repeat(2000)));
        canonical_shapes.push(format!("bearer junk hunter2zz{}", "x".repeat(2000)));
        // Separator spelling after a clean judged marker
        // never closes marker judgement: punctuation,
        // encoded, and label-joiner steps (including
        // joiner-then-space) preserve the marker state in
        // any mixture or repetition, so the topic/flag
        // segment after the marker is skipped as junk
        // whenever a value follows it, short and
        // cap-straddling. The benign twins with nothing
        // after the topic/flag word stay exact below.
        for shape in [
            "bearer [redacted] policy hunter2zz",
            "bearer [redacted], policy hunter2zz",
            "bearer [redacted]; true hunter2zz",
            "bearer [redacted].policy hunter2zz",
            "bearer [redacted]-policy hunter2zz",
            "bearer [redacted]_policy hunter2zz",
            "bearer [redacted] . policy hunter2zz",
            "bearer [redacted] - policy hunter2zz",
            "bearer [redacted] _ policy hunter2zz",
            "bearer <redacted>, policy hunter2zz",
            "password [redacted], policy hunter2zz",
            "bearer [redacted],; policy hunter2zz",
            "bearer [redacted]., policy hunter2zz",
            "bearer [redacted] ., policy hunter2zz",
            "bearer [redacted].- policy hunter2zz",
            "bearer [redacted] - . policy hunter2zz",
            "bearer [redacted]&comma; policy hunter2zz",
            "bearer [redacted]&semi; true hunter2zz",
            "bearer [redacted]%2c policy hunter2zz",
            "bearer [redacted]\tpolicy hunter2zz",
            "bearer [redacted]/policy hunter2zz",
            "bearer [redacted]: policy hunter2zz",
            "bearer [redacted]=policy hunter2zz",
            "bearer [redacted]) policy hunter2zz",
            "bearer [redacted]\" policy hunter2zz",
            "bearer redacted, policy hunter2zz",
            "bearer (redacted); policy hunter2zz",
            "bearer {redacted}. policy hunter2zz",
            "token [redacted], count hunter2zz",
            "bearer [redacted], policy [junk] hunter2zz",
            "bearer [redacted], pol-icy hunter2zz",
        ] {
            canonical_shapes.push(shape.to_string());
        }
        for shape in [
            "bearer [redacted], policy hunter2zz",
            "bearer [redacted]; true hunter2zz",
            "bearer [redacted].policy hunter2zz",
            "bearer [redacted] . policy hunter2zz",
            "bearer <redacted>, policy hunter2zz",
            "password [redacted], policy hunter2zz",
        ] {
            canonical_shapes.push(format!("{shape}{}", "x".repeat(2000)));
        }
        for key in ["password", "token", "secret"] {
            for split in ['@', '$', '!'] {
                for at in 1..key.len() {
                    canonical_shapes.push(format!("{}{split}{}=hunter2zz", &key[..at], &key[at..]));
                    canonical_shapes.push(format!(
                        "{}{split}{}&ast;hunter2zz",
                        &key[..at],
                        &key[at..]
                    ));
                }
            }
        }
        for key in [
            "apikey",
            "clientsecret",
            "authorization",
            "credential",
            "session",
            "cookie",
            "passphrase",
        ] {
            for split in ['@', '$', '!'] {
                canonical_shapes.push(format!("{}{split}{}=hunter2zz", &key[..3], &key[3..]));
                canonical_shapes.push(format!("{}{split}{} hunter2zz", &key[..3], &key[3..]));
            }
        }
        for shape in &canonical_shapes {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape:.60}");
            assert!(!bounded_render(shape, 64).contains("hunter"), "{shape:.60}");
            assert!(has_credential_material(shape), "{shape:.60}");
            assert!(
                !format!("{:?}", voice(shape)).contains("hunter"),
                "{shape:.60}"
            );
        }
        for benign in [
            "session:timeout",
            "cookie:banner",
            "b@arer policy",
            "bea!rer policy",
            "token:count=5",
            "bearer [redacted] policy",
            "bearer [redacted], policy",
            "bearer [redacted]; true",
            "bearer [redacted].policy",
            "bearer [redacted] . policy",
            "bearer redacted, policy",
            "password [redacted], policy",
            "the redacted report",
            "bearer [redacted]. policy",
            "bearer r-e-d-a-c-t-e-d policy",
            "password policy updated",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!has_credential_material(benign), "{benign:?}");
        }
        // Entity flood contains judgement is linear at
        // caller-max size.
        let entity_flood = "&ast;".repeat(4000);
        assert!(!has_credential_material(&entity_flood));
        assert!(bounded_echo(&entity_flood).len() < 128);
        // Bound floods stay linear: bearer, bracket, and
        // junk-prose floods are scanned once in total, and
        // long benign prose after a marker stands exact.
        assert!(bounded_echo(&"bearer ".repeat(5000)).len() < 128);
        assert!(bounded_echo(&"bearer [junk] ".repeat(5000)).len() < 128);
        assert!(bounded_echo(&"bearer [redacted], policy ".repeat(5000)).len() < 128);
        assert!(bounded_echo(&"bearer [".repeat(5000)).len() < 128);
        assert!(bounded_echo(&format!("bearer {}", "[".repeat(50_000))).len() < 128);
        assert!(bounded_echo(&format!("bearer {}", "word ".repeat(20_000))).len() < 128);
        for benign in ["keyboard [layout] west"] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!has_credential_material(benign), "{benign:?}");
        }
        for benign in [
            "password:true",
            "password:false",
            "password:yes",
            "password:no",
            "password:on",
            "password:off",
            "password:required",
            "password:enabled",
            "password:disabled",
            "password*none",
            "password*null",
            "password none",
            "password null",
            "password/none",
            "password/null",
            "pass, word policy",
            "password, policy",
            "session); host: advanced",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!has_credential_material(benign), "{benign:?}");
        }
        for benign in [
            "password &ast; policy",
            "password*true",
            "password&ast;true",
            "password&ast;policy",
            "passage&ast;west",
            "secretary&ast;west",
            "keyboard&ast;west",
            "require-password&ast;true",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!has_credential_material(benign), "{benign:?}");
        }
        // Separator-pair flood contains judgement is linear.
        for pair in ["a@", "a$", "a!"] {
            let flood = pair.repeat(50_000);
            assert!(!has_credential_material(&flood), "{pair}");
            assert!(bounded_echo(&flood).len() < 128, "{pair}");
        }
        for flood in ["\u{200b}".repeat(9000), "\t".repeat(9000)] {
            assert!(bounded_echo(&flood).len() < 128);
            assert!(!has_credential_material(&flood));
        }
    }

    #[test]
    fn bounded_debug_display_and_flood_errors() {
        let flood = "x".repeat(1_000_000);
        let forged = modem(&flood, &flood);
        let debug = format!("{forged:?}");
        assert!(debug.len() < 512, "modem Debug flood: {}", debug.len());
        assert!(debug.contains("1000000 bytes"));
        let err = forged.validate().unwrap_err();
        assert!(err.to_string().len() < 256);
        assert!(format!("{err:?}").len() < 256);
        // Distinct flood tails stay distinct via the hash.
        let a = bounded_echo(&format!("{}a", "x".repeat(10_000)));
        let b = bounded_echo(&format!("{}b", "x".repeat(10_000)));
        assert_ne!(a, b);
        // Forged vecs render a bounded window plus a count.
        let plan = RemoteHostPlan {
            config: RemoteHostConfig::default(),
            warnings: vec![RemoteHostWarning::PasswordOnlyAuth; 100_000],
        };
        let debug = format!("{plan:?}");
        assert!(
            debug.len() < 512 && debug.contains("100000 total"),
            "{debug}"
        );
        let decision = SessionDecision::Refuse {
            reasons: vec![SessionRefusal::HostDisabled; 100_000],
        };
        assert!(format!("{decision:?}").len() < 512);
        let speech = SpeechCalibrationPlan {
            voice: voice(&flood),
            rate_wpm: 175,
            pitch: 50,
            steps: vec![CalibrationStep::ConfirmIntelligibility; 100_000],
        };
        assert!(format!("{speech:?}").len() < 1024);
        // Judge before clone: a flood phone number errors
        // bounded, and a flood inventory is capped by length
        // before any entry scan.
        let err = plan_dial(&modem("Quectel", "EC25"), &flood).unwrap_err();
        assert!(err.to_string().len() < 256);
        let inventory = vec![voice("English"); 100_000];
        assert!(matches!(
            plan_speech_calibration(&inventory, &voice("English"), 175, 50),
            Err(ProbeError::TooManyEntries { .. })
        ));
        // Forged voice_id is bounded and hashed, never a
        // truncated id that could collide with a real voice.
        let forged_id = VoiceEntry {
            language: flood.clone(),
            name: "English".into(),
            variant: Some(flood),
        }
        .voice_id();
        assert!(forged_id.len() < 160 && forged_id.contains("bytes"));
    }

    #[test]
    fn folded_config_keys_restrict_never_grant_both_orders() {
        let block = |extra: &str| {
            format!(
                "[modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
                 manufacturer=Quectel\nmodel=EC25\n{extra}"
            )
        };
        // Folded keys/values never grant a dial-ready state.
        for extra in [
            "State=registered\n",
            "STATE=registered\n",
            "st\u{200b}ate=registered\n",
            "\u{ff53}\u{ff54}\u{ff41}\u{ff54}\u{ff45}=registered\n",
            "st\u{0430}te=registered\n",
            "state=Registered\n",
            "state=regist\u{200b}ered\n",
            "state=\u{ff52}egistered\n",
            "\u{a0}state=registered\n",
            "state\u{a0}=registered\n",
            "state=\u{a0}registered\n",
            "state=123\n",
            "state=true\n",
            "state=\n",
        ] {
            assert!(parse_modem_inventory(&block(extra)).is_err(), "{extra:?}");
        }
        // Duplicates are most-restrictive (whole parse
        // refused) in both orders, exact or folded.
        for extra in [
            "state=registered\nstate=disabled\n",
            "state=disabled\nstate=registered\n",
            "state=registered\nState=disabled\n",
            "State=disabled\nstate=registered\n",
            "model=EC25\nmodel=EC21\n",
        ] {
            assert!(parse_modem_inventory(&block(extra)).is_err(), "{extra:?}");
        }
        // Malformed lines tombstone the whole parse in both
        // orders: no partial inventory.
        let good = "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25\n";
        assert!(parse_modem_inventory(&format!("{good}bogus\n")).is_err());
        assert!(parse_modem_inventory(&format!("bogus\n{good}")).is_err());
        let good_voice = "5 en --/M English gmw/en\n";
        assert!(parse_voice_inventory(&format!("{good_voice}bogus\n")).is_err());
        assert!(parse_voice_inventory(&format!("bogus\n{good_voice}")).is_err());
        // Folded list-form state tokens are malformed, never
        // a granted state absorbed into the model.
        for line in [
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25 State=registered\n",
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25 state\u{ff1d}registered\n",
            "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25 st\u{0430}te=registered\n",
            "\u{a0}/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25 state=registered\n",
        ] {
            assert!(parse_modem_inventory(line).is_err(), "{line:?}");
        }
        // Folded voice header / columns never parse as a
        // skipped header or a voice.
        assert!(parse_voice_inventory(
            "pty language age/gender voicename file\n5 en --/M English gmw/en\n"
        )
        .is_err());
        assert!(parse_voice_inventory(
            "Pty Language Age/Gender VoiceName File Extra\n5 en --/M English gmw/en\n"
        )
        .is_err());
        // ASCII padding remains benign and exact.
        let entries = parse_modem_inventory(&block("  state = registered  \n")).unwrap();
        assert_eq!(entries[0].state, ModemState::Registered);
    }

    #[test]
    fn duplicate_identity_both_orders_and_confusable_lookup() {
        // Duplicate modem index across forms, both orders.
        let list = "/org/freedesktop/ModemManager1/Modem/0 [Quectel] EC25\n";
        let block = "[modem 0]\npath=/org/freedesktop/ModemManager1/Modem/0\n\
                     manufacturer=Quectel\nmodel=EC25\n";
        assert!(parse_modem_inventory(&format!("{list}{block}")).is_err());
        assert!(parse_modem_inventory(&format!("{block}{list}")).is_err());
        // Duplicate voice_id with different names, both orders.
        let a = "5 en --/M English gmw/en\n";
        let b = "5 en --/M English Evil gmw/en\n";
        assert!(parse_voice_inventory(&format!("{a}{b}")).is_err());
        assert!(parse_voice_inventory(&format!("{b}{a}")).is_err());
        // Lookup is exact: a confusable spelling of an
        // inventoried voice never matches it, and folded
        // slugs never match.
        let inventory = parse_voice_inventory(a).unwrap();
        let confusable = VoiceEntry {
            language: "en".into(),
            name: "\u{0415}nglish".into(),
            variant: None,
        };
        assert!(matches!(
            plan_speech_calibration(&inventory, &confusable, 175, 50),
            Err(ProbeError::UnknownVoice(_))
        ));
        assert_eq!(RemoteAuth::from_slug("\u{ff4b}ey-only"), None);
        assert_eq!(RemoteAuth::from_slug("KEY-ONLY"), None);
        assert_eq!(ModemState::from_slug("REGISTERED"), None);
    }

    #[test]
    fn forged_plans_revalidate_and_valid_plans_stand() {
        // Remote: forged warnings mismatch, flood warnings.
        let mut plan = RemoteHostPlan::from_config(RemoteHostConfig::default()).unwrap();
        assert!(plan.validate().is_ok());
        plan.warnings = vec![RemoteHostWarning::PasswordOnlyAuth; 100_000];
        assert!(matches!(
            plan.validate(),
            Err(ProbeError::InvalidPlan { .. })
        ));
        // Dial: forged number/state/path.
        let dial = plan_dial(&modem("Quectel", "EC25"), "+1 (415) 555-0132").unwrap();
        assert!(dial.validate().is_ok());
        let mut forged = dial.clone();
        forged.normalized_number = "+1 (415) 555-0132".into();
        assert!(forged.validate().is_err());
        let mut forged = dial.clone();
        forged.modem_state = ModemState::Disabled;
        assert!(matches!(
            forged.validate(),
            Err(ProbeError::ModemNotReady { .. })
        ));
        // Speech: valid plan stands, forged steps refuse.
        let inventory = parse_voice_inventory("5 en --/M English gmw/en\n").unwrap();
        let speech = plan_speech_calibration(&inventory, &inventory[0], 175, 50).unwrap();
        assert!(speech.validate().is_ok());
        let mut forged = speech.clone();
        forged.steps = vec![CalibrationStep::ConfirmIntelligibility; 100_000];
        assert!(matches!(
            forged.validate(),
            Err(ProbeError::InvalidPlan { .. })
        ));
        let mut forged = speech;
        forged.rate_wpm = 999;
        assert!(forged.validate().is_err());
    }

    #[test]
    fn honest_stub_backlog_named_not_claimed() {
        assert!(TESTING_BACKLOG_OWED.contains("real-hardware applet-probes smoke"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("not claimed done"));
        assert!(TESTING_BACKLOG_OWED.contains("full shell suite uncontended owed"));
        // An empty inventory is empty, never invented voices;
        // a plan decision is about the plan, and the modem
        // list form without a state token stays unknown.
        assert!(parse_voice_inventory("").unwrap().is_empty());
        assert!(parse_modem_inventory("No modems were found\n")
            .unwrap()
            .is_empty());
    }
}
