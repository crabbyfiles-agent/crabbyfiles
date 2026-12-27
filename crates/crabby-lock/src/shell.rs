//! Shell-depth model for the lock screen: an accessibility /
//! focus-order tree, display-text sanitisation for hostile
//! model data, and validation diagnostics.
//!
//! Notification titles, media metadata and Wi-Fi SSIDs are
//! exactly the strings a lock screen must be careful with:
//! they are shown to whoever is physically present, but they
//! must not flow into announcements or the agent API beyond
//! the privacy policy. The tree therefore takes a notification
//! *count* and a privacy level — never notification content —
//! reports media as playing/paused with no track metadata, and
//! reports the network kind with no SSID.
//!
//! SECURITY: the tree is a read-only description only. The
//! credential node reports "empty" / "entered", never the exact
//! entry length, and no node offers an unlock, credential,
//! user-switch or policy action to an agent.

use crate::model::{
    AccessibilitySettings, AutoLockPolicy, BatteryState, BatteryStatus, EntryFeedback,
    LockController, LockPhase, MediaSession, NetworkKind, NetworkStatus, NotificationPrivacy,
    PlaybackState,
};

/// Longest label announced for any single lock-screen element.
pub const MAX_LABEL_CHARS: usize = 80;

/// Account-list bound for the tree/diagnostics: refuse to
/// build unbounded node lists or run quadratic duplicate
/// scans over a hostile account list.
const MAX_TREE_USERS: usize = 512;

/// Hard bound on how much input the sanitiser will scan.
/// Labels are capped at `max_chars`, but without a scan bound
/// a hostile string of stripped/whitespace characters would
/// be walked in full looking for real text.
const MAX_SANITIZE_SCAN_CHARS: usize = 8192;

/// Bound on nodes considered by focus navigation, so a
/// forged/restored node list cannot make stepping quadratic
/// or unbounded.
const MAX_FOCUS_NODES: usize = 4096;

/// Strip control characters, bidi overrides/isolates and
/// zero-width characters, collapse whitespace runs to one
/// space, and cap the result at `max_chars` characters
/// (with an ellipsis when truncated). Pure and total.
pub fn sanitize_display_text(text: &str, max_chars: usize) -> String {
    sanitize_display_text_flagged(text, max_chars).0
}

/// As `sanitize_display_text`, plus whether the result was
/// truncated (cap or scan bound) — the redaction pipeline
/// needs this for its wide-boundary guard.
fn sanitize_display_text_flagged(text: &str, max_chars: usize) -> (String, bool) {
    let mut out = String::new();
    let mut truncated = false;
    let mut chars = 0usize;
    let mut pending_space = false;
    for c in text.chars().take(MAX_SANITIZE_SCAN_CHARS) {
        let hostile = c.is_control()
            || matches!(
                c,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}' | '\u{200F}' | '\u{061C}'
                    | '\u{200B}'..='\u{200D}'
                    | '\u{FEFF}'
                    // Word joiner, soft hyphen, combining grapheme
                    // joiner, Mongolian vowel separator, variation
                    // selectors, tag characters, object replacement
                    // and Hangul fillers: all invisible spoofing kit.
                    | '\u{2060}' | '\u{00AD}' | '\u{034F}' | '\u{180B}'..='\u{180F}'
                    | '\u{1D17B}'..='\u{1D182}' | '\u{13430}'..='\u{13442}'
                    | '\u{17B4}' | '\u{17B5}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{E0100}'..='\u{E01EF}'
                    | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}'
                    | '\u{FFF0}'..='\u{FFF8}'
                    | '\u{E0000}'..='\u{E00FF}'
                    | '\u{FFFC}' | '\u{115F}' | '\u{1160}'
                    | '\u{3164}' | '\u{FFA0}'
                    // Invisible operators, deprecated format
                    // controls, braille blank, interlinear
                    // annotation anchors.
                    | '\u{2061}'..='\u{2065}' | '\u{206A}'..='\u{206F}'
                    | '\u{2800}' | '\u{FFF9}'..='\u{FFFB}'
                    // Arabic/Syriac format marks, noncharacters:
                    // invisible or unassigned code points with
                    // no legitimate place in a lock-screen label.
                    | '\u{0600}'..='\u{0605}' | '\u{06DD}' | '\u{070F}'
                    | '\u{0890}'..='\u{0891}' | '\u{08E2}'
                    | '\u{110BD}' | '\u{110CD}'
                    | '\u{FDD0}'..='\u{FDEF}' | '\u{FFFE}' | '\u{FFFF}'
                    // Private-use planes (lock6): render as
                    // blank/tofu, so they only spoof labels.
                    | '\u{E000}'..='\u{F8FF}'
                    | '\u{F0000}'..='\u{FFFFD}'
                    | '\u{100000}'..='\u{10FFFD}'
            )
            // Supplementary-plane noncharacters xFFFE/xFFFF
            // in every plane (lock4).
            || (c as u32) & 0xFFFE == 0xFFFE && (c as u32) > 0xFFFF;
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if hostile {
            continue;
        }
        if pending_space {
            if chars >= max_chars {
                // Truncation through a space is still
                // truncation (proof23): mark it.
                if max_chars > 0 {
                    out.pop();
                    out.push('\u{2026}');
                }
                truncated = true;
                break;
            }
            out.push(' ');
            chars += 1;
            pending_space = false;
        }
        if chars >= max_chars {
            if max_chars > 0 {
                out.pop();
                out.push('…');
            }
            return (out, true);
        }
        out.push(c);
        chars += 1;
    }
    // Scan-cap truncation is truncation (lock4): input past
    // the scan bound was never examined, so mark it rather
    // than presenting a prefix as the whole label.
    if text.chars().nth(MAX_SANITIZE_SCAN_CHARS).is_some() && max_chars > 0 {
        if chars >= max_chars {
            out.pop();
        }
        out.push('\u{2026}');
        truncated = true;
    }
    (out, truncated)
}

// ---------- secret-shape redaction (redact before cap) ----------
//
// One canonical redactor for every lock-screen sink: the
// shell accessibility tree, the physical display (main),
// retained error/reason text, and the agent facade. A weaker
// exact-key copy here previously leaked shapes the agent
// copy caught (`db_password=…`, `x-api-key: …`,
// `Cookie: session=…`, `passphrase = …`, bare
// `password hunter2`, protocol-relative/bare userinfo), so
// the strong engine lives here and `crate::agent` delegates.
//
// Matching runs on a normalised view (fullwidth/math/
// circled/homoglyph letters folded, percent-escapes decoded
// — repeatedly, so `%253D` is `=` — case folded) while
// replacement spans map back to the original bytes, so
// untouched text is preserved exactly. Keys may be spaced
// (`p a s s w o r d`, `api key`, `pass word`), quoted/JSON
// (`"password": "…"`), or compound (`db_password`,
// `x-api-key`); values may be quoted, and password/header/
// digest values are consumed to their delimiter so a spaced
// passphrase does not leak its tail. Work is bounded: the
// wide window is at most 2048 chars and every match attempt
// has bounded lookahead, so hostile text cannot make this
// quadratic.

pub(crate) const REDACTED: &str = "<redacted>";

/// One normalised character plus its byte span in the
/// original text.
#[derive(Clone, Copy)]
struct Norm {
    ch: char,
    start: usize,
    end: usize,
}

/// Fold a character for secret-shape matching: fullwidth,
/// mathematical and circled alphanumerics and the common
/// Cyrillic/Greek homoglyphs become their ASCII twins, and
/// case is folded. Output text is never taken from this
/// view, only match decisions.
pub(crate) fn fold_char(c: char) -> char {
    let c = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{3000}' => ' ',
        '\u{1d400}'..='\u{1d6a5}' => {
            let i = (c as u32 - 0x1d400) % 52;
            if i < 26 {
                char::from_u32('A' as u32 + i).unwrap_or(c)
            } else {
                char::from_u32('a' as u32 + i - 26).unwrap_or(c)
            }
        }
        '\u{1d7ce}'..='\u{1d7ff}' => {
            char::from_u32('0' as u32 + (c as u32 - 0x1d7ce) % 10).unwrap_or(c)
        }
        '\u{24b6}'..='\u{24cf}' => char::from_u32('A' as u32 + (c as u32 - 0x24b6)).unwrap_or(c),
        '\u{24d0}'..='\u{24e9}' => char::from_u32('a' as u32 + (c as u32 - 0x24d0)).unwrap_or(c),
        'а' | 'А' | 'α' | 'Α' => 'a',
        'е' | 'Е' | 'ε' | 'Ε' => 'e',
        'о' | 'О' | 'ο' | 'Ο' => 'o',
        'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
        'с' | 'С' => 'c',
        'у' | 'У' => 'y',
        'х' | 'Х' | 'χ' | 'Χ' => 'x',
        'і' | 'І' | 'ι' | 'Ι' => 'i',
        'ѕ' | 'Ѕ' | 'ς' | 'σ' => 's',
        'к' | 'К' | 'κ' | 'Κ' => 'k',
        'м' | 'М' => 'm',
        'н' | 'Н' => 'h',
        'т' | 'Т' | 'τ' | 'Τ' => 't',
        'в' | 'В' => 'b',
        'ν' | 'Ν' => 'v',
        'υ' | 'Υ' => 'u',
        'ω' | 'Ω' => 'w',
        _ => c,
    };
    c.to_lowercase().next().unwrap_or(c)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Build the normalised view. Percent-escapes decode to the
/// character they encode (`password%3D…`, `%70assword=…`,
/// `Bearer%20…`); a decoded `%` followed by a hex pair
/// decodes again, so double/triple encoding cannot hide a
/// separator. Decoded controls become spaces (separators),
/// decoded non-ASCII becomes a replacement char (it can
/// only be value bytes, never key letters).
fn norm_stream(text: &str) -> Vec<Norm> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len().min(4_096));
    let mut i = 0usize;
    while i < text.len() {
        if bytes[i] == b'%' && i + 2 < text.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let mut decoded = hi * 16 + lo;
                let mut consumed = 3usize;
                while decoded == b'%' {
                    let j = i + consumed;
                    if j + 1 >= text.len() {
                        break;
                    }
                    match (hex_val(bytes[j]), hex_val(bytes[j + 1])) {
                        (Some(hi), Some(lo)) => {
                            decoded = hi * 16 + lo;
                            consumed += 2;
                        }
                        _ => break,
                    }
                }
                let ch = if decoded.is_ascii_graphic() || decoded == b' ' {
                    decoded as char
                } else if decoded < 0x20 {
                    ' '
                } else {
                    '\u{fffd}'
                };
                out.push(Norm {
                    ch: fold_char(ch),
                    start: i,
                    end: i + consumed,
                });
                i += consumed;
                continue;
            }
        }
        let c = text[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(Norm {
            ch: fold_char(c),
            start: i,
            end: i + c.len_utf8(),
        });
        i += c.len_utf8();
    }
    out
}

fn starts_with_norm(norm: &[Norm], at: usize, pat: &str) -> bool {
    pat.chars()
        .enumerate()
        .all(|(k, p)| norm.get(at + k).map(|n| n.ch) == Some(p))
}

/// Redact secret shapes in already-sanitised single-line
/// text. Pure, total and bounded by the input length.
pub(crate) fn redact_secrets(text: &str) -> String {
    let norm = norm_stream(text);
    let mut out = String::with_capacity(text.len().min(4_096));
    let mut copied = 0usize;
    let mut i = 0usize;
    while i < norm.len() {
        match match_secret(text, &norm, i) {
            Some((replace_start, replace_end, next)) if replace_end > replace_start => {
                out.push_str(&text[copied..norm[replace_start].start]);
                out.push_str(REDACTED);
                copied = norm[replace_end - 1].end;
                i = next.max(i + 1);
            }
            _ => i += 1,
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// Try to match a secret shape at normalised index `i`.
/// Returns `(replace_start, replace_end, next)` in
/// normalised indices; the replaced span becomes
/// `<redacted>` and scanning resumes at `next`.
fn match_secret(text: &str, norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    // Shapes only start at a boundary: inside a word, the
    // token starting earlier is the unit that gets judged.
    if i > 0 && norm[i - 1].ch.is_alphanumeric() {
        return None;
    }
    // PEM private-key blocks: everything after the header
    // is key material.
    if starts_with_norm(norm, i, "-----begin")
        || (starts_with_norm(norm, i, "begin ")
            && (0..32).any(|k| starts_with_norm(norm, i + k, "private key")))
    {
        return Some((i, norm.len(), norm.len()));
    }
    if let Some(m) = match_url_userinfo(norm, i) {
        return Some(m);
    }
    if let Some(m) = match_bare_userinfo(norm, i) {
        return Some(m);
    }
    if let Some(m) = match_home_path(norm, i) {
        return Some(m);
    }
    if let Some(m) = match_key_value(norm, i) {
        return Some(m);
    }
    match_token_shape(text, norm, i)
}

/// `scheme://user:pass@host` — redact the userinfo, keep
/// scanning the host/path/query (sensitive query params are
/// caught as key=value). An authority with a non-port colon
/// and no `@` is a truncated userinfo (`scheme://user:pass`
/// cut at a cap) and is redacted whole; `host:8080` is not.
fn match_url_userinfo(norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    if !norm[i].ch.is_ascii_alphabetic() {
        return None;
    }
    let mut j = i + 1;
    while j < norm.len()
        && j - i <= 16
        && (norm[j].ch.is_ascii_alphanumeric() || matches!(norm[j].ch, '+' | '-' | '.'))
    {
        j += 1;
    }
    if !starts_with_norm(norm, j, "://") {
        return None;
    }
    let authority_start = j + 3;
    let mut end = authority_start;
    while end < norm.len()
        && !matches!(
            norm[end].ch,
            '/' | '?' | '#' | ' ' | '"' | '\'' | '<' | '>' | '|' | ')' | ']' | '}'
        )
    {
        end += 1;
    }
    if end == authority_start {
        return None;
    }
    if let Some(at) = (authority_start..end).rev().find(|&k| norm[k].ch == '@') {
        if at > authority_start {
            return Some((authority_start, at, at + 1));
        }
        return None;
    }
    if let Some(colon) = (authority_start..end).find(|&k| norm[k].ch == ':') {
        let suffix = &norm[colon + 1..end];
        let is_port =
            !suffix.is_empty() && suffix.len() <= 5 && suffix.iter().all(|n| n.ch.is_ascii_digit());
        if !is_port {
            return Some((authority_start, end, end));
        }
    }
    None
}

/// Protocol-relative and bare userinfo (residuals): the
/// scheme form above missed `//alice:hunter2@host`,
/// `alice:hunter2@host`, any-separator variants
/// (`alice;hunter2@host`, `alice|hunter2@host`,
/// `alice=hunter2@host`) and userinfo behind a path
/// (`/mnt/alice:hunter2@host`). Redact the userinfo segment
/// only, keeping `@host` for context like the scheme form.
/// A bare `alice@host` (no separator) is the email shape,
/// judged by `match_token_shape`.
fn match_bare_userinfo(norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    // Protocol-relative authority: `//user[:pass]@host`, or
    // a truncated `//user:pass` with no `@` yet.
    if starts_with_norm(norm, i, "//") {
        let authority_start = i + 2;
        let mut end = authority_start;
        while end < norm.len()
            && end - authority_start < 256
            && !matches!(
                norm[end].ch,
                '/' | '?' | '#' | ' ' | '"' | '\'' | '<' | '>' | '|' | ')' | ']' | '}'
            )
        {
            end += 1;
        }
        if end == authority_start {
            return None;
        }
        if let Some(at) = (authority_start..end).rev().find(|&k| norm[k].ch == '@') {
            if at > authority_start {
                return Some((authority_start, at, at + 1));
            }
            return None;
        }
        if let Some(colon) = (authority_start..end).find(|&k| norm[k].ch == ':') {
            let suffix = &norm[colon + 1..end];
            let is_port = !suffix.is_empty()
                && suffix.len() <= 5
                && suffix.iter().all(|n| n.ch.is_ascii_digit());
            if !is_port {
                return Some((authority_start, end, end));
            }
        }
        return None;
    }
    if !norm[i].ch.is_alphanumeric() && norm[i].ch != '/' {
        return None;
    }
    // Scan the token (bounded) for its last `@`.
    let mut end = i;
    while end < norm.len()
        && end - i < 256
        && !matches!(
            norm[end].ch,
            ' ' | ',' | '"' | '\'' | '<' | '>' | ')' | ']' | '}'
        )
    {
        end += 1;
    }
    let at = (i..end).rev().find(|&k| norm[k].ch == '@')?;
    // Host after `@`: plausible host chars up to a path /
    // query / fragment, or a truncated empty host.
    let mut host_end = at + 1;
    while host_end < end && !matches!(norm[host_end].ch, '/' | '?' | '#') {
        host_end += 1;
    }
    let host = &norm[at + 1..host_end];
    let host_ok = host.is_empty()
        || (host.iter().any(|n| n.ch.is_alphanumeric())
            && host
                .iter()
                .all(|n| n.ch.is_alphanumeric() || matches!(n.ch, '.' | '-' | ':')));
    if !host_ok {
        return None;
    }
    // Userinfo segment: after the last `/` before `@`.
    let segment_start = (i..at)
        .rev()
        .find(|&k| norm[k].ch == '/')
        .map(|k| k + 1)
        .unwrap_or(i);
    let segment = &norm[segment_start..at];
    let sep = segment
        .iter()
        .position(|n| matches!(n.ch, ':' | ';' | '|' | '=' | '+' | '#' | '?' | '&' | '\\'))?;
    let (user, secret) = (&segment[..sep], &segment[sep + 1..]);
    let user_ok = !user.is_empty()
        && user
            .iter()
            .all(|n| n.ch.is_alphanumeric() || matches!(n.ch, '.' | '_' | '%' | '-'));
    if !user_ok || secret.is_empty() {
        return None;
    }
    Some((segment_start, at, at + 1))
}

/// Home-directory and UNC paths name the account and often
/// the secret file: redact the whole path token.
fn match_home_path(norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    let prefixed = [
        "/home/",
        "/users/",
        "/root/",
        "~/",
        "c:/users/",
        "c:\\users\\",
        "\\\\",
    ]
    .iter()
    .any(|p| starts_with_norm(norm, i, p));
    let tilde_user =
        norm[i].ch == '~' && norm.get(i + 1).map(|n| n.ch.is_alphanumeric()) == Some(true) && {
            let mut j = i + 1;
            while j < norm.len()
                && (norm[j].ch.is_alphanumeric() || matches!(norm[j].ch, '.' | '_' | '-'))
            {
                j += 1;
            }
            norm.get(j).map(|n| n.ch) == Some('/')
        };
    if !prefixed && !tilde_user {
        return None;
    }
    // Require a segment after the prefix (`/home/` alone is
    // not an account path).
    let mut end = i;
    while end < norm.len()
        && !matches!(
            norm[end].ch,
            ' ' | '"' | '\'' | '<' | '>' | '|' | ')' | ']' | '}' | ','
        )
    {
        end += 1;
    }
    if end - i <= 6 {
        return None;
    }
    Some((i, end, end))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    /// Bearer/Basic/Negotiate/NTLM: single-token value.
    Scheme,
    /// Digest: parameter list value, consumed whole.
    Digest,
    /// Authorization/Cookie headers: value consumed whole.
    Header,
    /// Password/passphrase: spaced value consumed to a
    /// delimiter so the passphrase tail cannot leak.
    Password,
    /// PIN/OTP/code: implicit value must contain a digit.
    Code,
    /// Token/secret/api-key/etc: single-token value.
    Single,
}

struct KeyClass {
    kind: KeyKind,
    /// Compound key (`db_password`, `mary token`): implicit
    /// (separator-free) values are only trusted when every
    /// key word is a qualifier, so a name ending in a
    /// sensitive word does not eat the next name word.
    compound: bool,
    qualifier_ok: bool,
}

fn classify_key(normalized: &str, norm: &[Norm], words: &[(usize, usize)]) -> Option<KeyClass> {
    let exact = match normalized {
        "bearer" | "basic" | "negotiate" | "ntlm" => Some(KeyKind::Scheme),
        "digest" => Some(KeyKind::Digest),
        "authorization" | "proxyauthorization" | "cookie" | "setcookie" => Some(KeyKind::Header),
        "password" | "passwd" | "passphrase" | "pwd" => Some(KeyKind::Password),
        "pin" | "otp" | "code" | "authcode" | "verificationcode" | "onetimecode" => {
            Some(KeyKind::Code)
        }
        "secret" | "token" | "apikey" | "accesstoken" | "refreshtoken" | "idtoken"
        | "authtoken" | "sessiontoken" | "clientsecret" | "privatekey" | "secretkey"
        | "accesskey" | "xapikey" | "awssecretaccesskey" | "credential" | "credentials"
        | "session" | "sessionid" | "auth" | "signature" | "sig" | "response" | "key" => {
            Some(KeyKind::Single)
        }
        _ => None,
    };
    if let Some(kind) = exact {
        return Some(KeyClass {
            kind,
            compound: false,
            qualifier_ok: true,
        });
    }
    const SUFFIXES: &[(&str, KeyKind)] = &[
        ("authorization", KeyKind::Header),
        ("cookie", KeyKind::Header),
        ("passphrase", KeyKind::Password),
        ("password", KeyKind::Password),
        ("passwd", KeyKind::Password),
        ("privatekey", KeyKind::Single),
        ("apikey", KeyKind::Single),
        ("credentials", KeyKind::Single),
        ("credential", KeyKind::Single),
        ("secret", KeyKind::Single),
        ("token", KeyKind::Single),
    ];
    for (suffix, kind) in SUFFIXES {
        if normalized.len() > suffix.len()
            && normalized.len() <= suffix.len() + 16
            && normalized.ends_with(suffix)
        {
            const QUALIFIERS: &[&str] = &[
                "api",
                "access",
                "refresh",
                "id",
                "auth",
                "client",
                "private",
                "secret",
                "session",
                "one",
                "time",
                "verification",
                "x",
                "proxy",
                "set",
                "aws",
                "db",
                "database",
                "user",
                "admin",
                "account",
                "login",
                "password",
                "passwd",
                "passphrase",
                "token",
                "cookie",
                "authorization",
                "credential",
                "credentials",
                "key",
            ];
            let qualifier_ok = words.len() == 1
                || words.iter().all(|&(start, end)| {
                    end - start == 1
                        || QUALIFIERS
                            .iter()
                            .any(|q| q.len() == end - start && starts_with_norm(norm, start, q))
                });
            return Some(KeyClass {
                kind: *kind,
                compound: true,
                qualifier_ok,
            });
        }
    }
    None
}

/// Words that make an implicit (separator-free) value a
/// status/UI phrase rather than a secret: `password entry`,
/// `PIN entry is not available`, `credential entry is
/// present`. Explicit `password=entry` still redacts.
fn is_stopword(word: &str) -> bool {
    matches!(
        word,
        "a" | "an"
            | "the"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "for"
            | "to"
            | "of"
            | "and"
            | "or"
            | "not"
            | "no"
            | "yes"
            | "entry"
            | "field"
            | "required"
            | "available"
            | "unavailable"
            | "authentication"
            | "policy"
            | "settings"
            | "setting"
            | "mode"
            | "type"
            | "kind"
            | "method"
            | "methods"
            | "shown"
            | "hidden"
            | "visible"
            | "empty"
            | "entered"
            | "ready"
            | "please"
            | "enter"
            | "your"
            | "only"
            | "never"
            | "always"
            | "token"
            | "credential"
            | "credentials"
            | "pin"
            | "password"
            | "secret"
            | "key"
            | "code"
            | "attempt"
            | "attempts"
            | "before"
            | "after"
            | "unknown"
            | "missing"
            | "present"
            | "absent"
            | "none"
            | "null"
            | "true"
            | "false"
            | "enabled"
            | "disabled"
            | "protected"
            | "protection"
            | "security"
            | "login"
            | "sign"
            | "reset"
            | "change"
            | "changed"
            | "expired"
            | "in"
            | "on"
            | "off"
            | "with"
            | "without"
            | "will"
            | "you"
            // Internal status prose (residuals): implicit
            // pairs only — explicit `auth=backend` still
            // redacts.
            | "backend"
            | "requested"
            | "locked"
            | "bus"
    )
}

/// The alphanumeric word at `pos`, as `(start, end, word)`.
fn peek_word(norm: &[Norm], pos: usize) -> Option<(usize, usize, String)> {
    let mut end = pos;
    while end < norm.len() && norm[end].ch.is_alphanumeric() {
        end += 1;
    }
    if end == pos {
        return None;
    }
    Some((
        pos,
        end,
        norm[pos..end.min(pos + 32)].iter().map(|n| n.ch).collect(),
    ))
}

/// Does the token at `pos` look like a secret value (for
/// implicit key/value pairs, where a following name word
/// must not be eaten on suspicion alone)?
fn secret_ish_value(norm: &[Norm], pos: usize, kind: KeyKind) -> bool {
    let mut end = pos;
    while end < norm.len()
        && end - pos < 128
        && !matches!(
            norm[end].ch,
            ' ' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '"' | '\'' | '`'
        )
    {
        end += 1;
    }
    if end == pos {
        return false;
    }
    let token = &norm[pos..end];
    let len = token.len();
    let has_digit = token.iter().any(|n| n.ch.is_ascii_digit());
    let has_symbol = token.iter().any(|n| !n.ch.is_alphanumeric());
    match kind {
        KeyKind::Scheme | KeyKind::Digest => len >= 4 && (has_digit || has_symbol || len >= 8),
        KeyKind::Code => len >= 3 && has_digit,
        KeyKind::Password | KeyKind::Header => len >= 4 || has_digit || has_symbol,
        KeyKind::Single => len >= 6 || (len >= 4 && (has_digit || has_symbol)),
    }
}

fn skip_spaces(norm: &[Norm], mut pos: usize) -> usize {
    while pos < norm.len() && norm[pos].ch == ' ' {
        pos += 1;
    }
    pos
}

/// Parse the value after a key phrase ending at
/// `phrase_end`. Returns the span to replace.
fn parse_key_value(
    norm: &[Norm],
    phrase_end: usize,
    class: &KeyClass,
    quoted_key: bool,
) -> Option<(usize, usize, usize)> {
    let mut pos = skip_spaces(norm, phrase_end);
    // Closing quote of a quoted/JSON key, or a stray quote
    // directly before an explicit separator (`password": …`).
    if pos < norm.len() && matches!(norm[pos].ch, '"' | '\'' | '`') {
        let after = skip_spaces(norm, pos + 1);
        if quoted_key
            || matches!(
                norm.get(after).map(|n| n.ch),
                Some('=') | Some(':') | Some('|')
            )
        {
            pos = after;
        }
    }
    let explicit = if starts_with_norm(norm, pos, "=>") || starts_with_norm(norm, pos, "->") {
        pos += 2;
        true
    } else if pos < norm.len() && matches!(norm[pos].ch, '=' | ':' | '|' | '+') {
        let sep = norm[pos].ch;
        pos += 1;
        if sep == '=' && norm.get(pos).map(|n| n.ch) == Some('=') {
            pos += 1;
        }
        true
    } else {
        false
    };
    if explicit {
        pos = skip_spaces(norm, pos);
    } else {
        // Implicit pair: a separator must actually separate
        // key and value (`password hunter`, `password_hunter`,
        // `password.hunter`, `password "hunter"`). A key at
        // the end of the text, or followed by sentence
        // punctuation, has no value here.
        if class.compound && !class.qualifier_ok {
            return None;
        }
        let mut p = phrase_end;
        let mut saw_separator = false;
        while p < norm.len() && matches!(norm[p].ch, ' ' | '_' | '-' | '+') {
            saw_separator = true;
            p += 1;
        }
        if p < norm.len()
            && norm[p].ch == '.'
            && norm.get(p + 1).map(|n| n.ch.is_alphanumeric()) == Some(true)
        {
            saw_separator = true;
            p += 1;
        }
        if !saw_separator
            && !matches!(
                norm.get(p).map(|n| n.ch),
                Some('"') | Some('\'') | Some('`')
            )
        {
            return None;
        }
        pos = p;
    }
    // Copula: `password is hunter2` (but `password is
    // required` stays a status phrase via the stopword gate).
    if let Some((_, word_end, word)) = peek_word(norm, pos) {
        if matches!(word.as_str(), "is" | "was" | "equals") {
            let after = skip_spaces(norm, word_end);
            if after < norm.len() {
                pos = after;
            }
        }
    }
    if pos >= norm.len() {
        return None;
    }
    // Placeholder values are not trusted (residuals): a
    // planted `<redacted>`/`[hidden]`/`[redacted]`/`***`
    // must not shield the real secret behind it
    // (`password=<redacted> hunter2`, `Bearer [hidden]
    // abcdef…`, glued `<redacted>hunter2`). Consume a
    // following value span exactly as a real value would
    // be consumed; a following status/stopword keeps the
    // placeholder idempotent (`password=<redacted> entry`).
    let placeholder_len = [REDACTED, "[hidden]", "[redacted]", "***"]
        .iter()
        .find(|marker| starts_with_norm(norm, pos, marker))
        .map(|marker| marker.len());
    if let Some(marker_len) = placeholder_len {
        let after = pos + marker_len;
        let glued = after < norm.len() && norm[after].ch.is_alphanumeric();
        let next = skip_spaces(norm, after);
        let consume = glued
            || (next < norm.len()
                && !matches!(
                    norm[next].ch,
                    ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '.' | '!' | '?'
                )
                && peek_word(norm, next)
                    .map(|(_, _, word)| !is_stopword(&word))
                    .unwrap_or(true)
                && (matches!(
                    class.kind,
                    KeyKind::Header | KeyKind::Digest | KeyKind::Password
                ) || secret_ish_value(norm, next, class.kind)));
        if !consume {
            return Some((pos, after, after));
        }
        let mut end = if glued { after } else { next };
        while end < norm.len() {
            let ch = norm[end].ch;
            let stop = match class.kind {
                KeyKind::Header | KeyKind::Digest => {
                    matches!(ch, '}' | ']' | ')' | '>' | '|')
                }
                KeyKind::Password => matches!(
                    ch,
                    ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '"' | '\'' | '`'
                ),
                KeyKind::Scheme | KeyKind::Code | KeyKind::Single => matches!(
                    ch,
                    ' ' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '"' | '\'' | '`'
                ),
            };
            if stop {
                break;
            }
            end += 1;
        }
        while end > pos && matches!(norm[end - 1].ch, '.' | '!' | '?' | ':' | '\u{2026}') {
            end -= 1;
        }
        return Some((pos, end.max(after), end.max(after)));
    }
    // Quoted value: replace the contents, keep the quotes.
    if matches!(norm[pos].ch, '"' | '\'' | '`') {
        let quote = norm[pos].ch;
        let content_start = pos + 1;
        let mut end = content_start;
        while end < norm.len() && norm[end].ch != quote {
            if norm[end].ch == '\\' && end + 1 < norm.len() {
                end += 1;
            }
            end += 1;
        }
        if end == content_start {
            return None;
        }
        if !explicit {
            if let Some((_, _, word)) = peek_word(norm, content_start) {
                if is_stopword(&word) {
                    return None;
                }
            }
            if !secret_ish_value(norm, content_start, class.kind) {
                return None;
            }
        }
        let next = if end < norm.len() { end + 1 } else { end };
        return Some((content_start, end, next));
    }
    // Unquoted value must start with value characters, not
    // sentence punctuation.
    if matches!(
        norm[pos].ch,
        ' ' | ',' | ';' | '}' | ']' | ')' | '>' | '|' | '.' | '!' | '?' | ':' | '=' | '&'
    ) {
        return None;
    }
    if !explicit {
        if let Some((_, _, word)) = peek_word(norm, pos) {
            if is_stopword(&word) {
                return None;
            }
        }
        if !secret_ish_value(norm, pos, class.kind) {
            return None;
        }
    }
    let mut end = pos;
    while end < norm.len() {
        let ch = norm[end].ch;
        let stop = match class.kind {
            // Headers/digest parameter lists run to the end
            // (or a closing bracket): `Cookie: a=1; b=2`.
            KeyKind::Header | KeyKind::Digest => {
                matches!(ch, '}' | ']' | ')' | '>' | '|')
            }
            // Passphrases contain spaces; stop at structural
            // delimiters so JSON/query neighbours survive.
            KeyKind::Password => matches!(
                ch,
                ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '"' | '\'' | '`'
            ),
            KeyKind::Scheme | KeyKind::Code | KeyKind::Single => matches!(
                ch,
                ' ' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '"' | '\'' | '`'
            ),
        };
        if stop {
            break;
        }
        end += 1;
    }
    // Sentence punctuation after the value is not part of it.
    while end > pos && matches!(norm[end - 1].ch, '.' | '!' | '?' | ':' | '\u{2026}') {
        end -= 1;
    }
    if end <= pos {
        return None;
    }
    Some((pos, end, end))
}

/// Match a (possibly spaced/quoted/compound) key followed
/// by a value at `i`. Key phrases are tried longest-first
/// so `api key = …` and `p a s s w o r d = …` classify as
/// the whole key, while `password hunter` still matches on
/// the one-word prefix.
fn match_key_value(norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    let mut pos = i;
    let mut quoted_key = false;
    if norm[pos].ch == '\\'
        && matches!(
            norm.get(pos + 1).map(|n| n.ch),
            Some('"') | Some('\'') | Some('`')
        )
    {
        quoted_key = true;
        pos += 2;
    } else if matches!(norm[pos].ch, '"' | '\'' | '`') {
        quoted_key = true;
        pos += 1;
    }
    // Collect up to 16 words separated by space/_/-/. runs
    // (spaced keys, `api_key`, `x-api-key`, `pass.word`).
    // Words are spans, not strings: this runs at every word
    // boundary and must not allocate per word.
    let mut words: Vec<(usize, usize)> = Vec::new();
    while words.len() < 16 {
        let start = pos;
        while pos < norm.len() && norm[pos].ch.is_alphanumeric() {
            pos += 1;
        }
        if pos == start {
            break;
        }
        let long_word = pos - start > 64;
        words.push((start, pos));
        if long_word {
            break;
        }
        let sep_start = pos;
        while pos < norm.len()
            && pos - sep_start < 64
            && matches!(norm[pos].ch, ' ' | '_' | '-' | '.')
        {
            pos += 1;
        }
        if pos >= norm.len() || !norm[pos].ch.is_alphanumeric() {
            break;
        }
    }
    if words.is_empty() {
        return None;
    }
    // Normalised key text built once; each word-prefix is a
    // slice of it (cumulative word lengths).
    let mut normalized = String::new();
    let mut cumulative: Vec<usize> = Vec::with_capacity(words.len());
    for &(start, end) in &words {
        normalized.extend(norm[start..end.min(start + 64)].iter().map(|n| n.ch));
        cumulative.push(normalized.len());
    }
    for k in (1..=words.len()).rev() {
        let prefix = &normalized[..cumulative[k - 1]];
        if prefix.len() > 64 {
            continue;
        }
        let Some(class) = classify_key(prefix, norm, &words[..k]) else {
            continue;
        };
        if let Some(m) = parse_key_value(norm, words[k - 1].1, &class, quoted_key) {
            return Some(m);
        }
    }
    None
}

/// Standalone secret-shaped tokens: emails, JWTs, known
/// API-key prefixes, UUIDs, long hex/base64 tokens,
/// `user:pass` pairs and secret-file paths.
fn match_token_shape(text: &str, norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    if !norm[i].ch.is_alphanumeric() && norm[i].ch != '_' {
        return None;
    }
    let mut end = i;
    while end < norm.len()
        && !matches!(
            norm[end].ch,
            ' ' | ','
                | ';'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | '|'
                | '"'
                | '\''
                | '`'
        )
    {
        end += 1;
    }
    let mut core_end = end;
    while core_end > i && matches!(norm[core_end - 1].ch, '.' | '!' | '?' | ':' | '\u{2026}') {
        core_end -= 1;
    }
    if core_end <= i {
        return None;
    }
    // Examine at most 512 chars: a longer token is judged on
    // its prefix shapes (and the long-token rule) and, if
    // secret-shaped, replaced whole. Re-collecting a
    // slash-joined token at every boundary would otherwise
    // be quadratic in the wide window.
    let examined_end = core_end.min(i + 512);
    let core: String = norm[i..examined_end].iter().map(|n| n.ch).collect();
    let original = &text[norm[i].start..norm[examined_end - 1].end];
    if token_is_secret(&core, original) {
        return Some((i, core_end, core_end));
    }
    None
}

fn token_is_secret(core: &str, original: &str) -> bool {
    // Email (including a cap-truncated host): the whole
    // token names an account.
    if let Some(at) = core.rfind('@') {
        let (local, host) = (&core[..at], &core[at + 1..]);
        let local_ok = !local.is_empty()
            && !local.starts_with('.')
            && !local.ends_with('.')
            && local
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'));
        let host_ok = host.len() >= 2
            && host.chars().any(|c| c.is_alphanumeric())
            && !host.starts_with(|c| matches!(c, '.' | '-'))
            && !host.ends_with(|c| matches!(c, '.' | '-'))
            && host
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-'));
        if local_ok && host_ok {
            return true;
        }
    }
    // Secret-file paths anywhere inside the token.
    if core.contains("/.ssh/")
        || core.contains("/.aws/")
        || core.contains("/.gnupg/")
        || core.contains("/home/")
        || core.contains("/users/")
        || core.ends_with("/id_rsa")
        || core.ends_with("/id_ed25519")
        || core.ends_with("/id_ecdsa")
    {
        return true;
    }
    // JWT: `eyJ…` header segment, possibly cap-truncated to
    // two segments or one long segment.
    let base64url = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    };
    if original.starts_with("eyJ")
        && core.len() >= 20
        && core.split('.').all(|seg| seg.is_empty() || base64url(seg))
        && (core.contains('.') || core.len() >= 32)
    {
        return true;
    }
    // Generic three-segment token (JWT-shaped without the
    // recognisable header).
    let segments: Vec<&str> = core.split('.').collect();
    if segments.len() == 3
        && core.len() >= 40
        && segments.iter().all(|s| s.len() >= 8 && base64url(s))
    {
        return true;
    }
    // Known API-key prefixes.
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "rk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "aiza",
    ];
    if PREFIXES
        .iter()
        .any(|p| core.starts_with(p) && core.len() >= p.len() + 8)
    {
        return true;
    }
    // AWS access-key id (case-sensitive shape).
    if original.len() == 20
        && (original.starts_with("AKIA") || original.starts_with("ASIA"))
        && original.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return true;
    }
    // UUID (session/object ids are not display names).
    let uuid_parts: Vec<&str> = core.split('-').collect();
    if uuid_parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&uuid_parts)
            .all(|(want, part)| part.len() == *want && part.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return true;
    }
    // `user:pass` pair (decoded Basic credentials): not a
    // time, not host:port, not a scheme.
    if let Some(colon) = core.find(':') {
        let (user, pass) = (&core[..colon], &core[colon + 1..]);
        let scheme_like = matches!(
            user,
            "http" | "https" | "ftp" | "file" | "mailto" | "tel" | "ssh" | "git"
        );
        if !scheme_like
            && !user.is_empty()
            && !pass.is_empty()
            && !core.contains('/')
            && !pass.chars().all(|c| c.is_ascii_digit())
            && (pass.chars().any(|c| c.is_ascii_digit())
                || pass.chars().any(|c| !c.is_alphanumeric())
                || pass.len() >= 8)
        {
            return true;
        }
    }
    // Long opaque token: hex, base64 or underscore-joined
    // key material. A long letters-only word is a name and
    // survives; digits plus structure is the tell.
    let has_digit = core.chars().any(|c| c.is_ascii_digit());
    let has_letter = core.chars().any(|c| c.is_ascii_alphabetic());
    if has_digit && has_letter {
        let token_chars = core
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '/' | '=' | '-'));
        let mixed_case = original.chars().any(|c| c.is_ascii_lowercase())
            && original.chars().any(|c| c.is_ascii_uppercase());
        let all_hex = core.chars().all(|c| c.is_ascii_hexdigit());
        if token_chars
            && (core.len() >= 64
                || (core.len() >= 32
                    && (mixed_case
                        || all_hex
                        || core.contains(|c| matches!(c, '_' | '+' | '/' | '='))))
                || (core.len() >= 24 && core.contains('_')))
        {
            return true;
        }
    }
    false
}

/// Redact secret-shaped values from already-sanitised text:
/// `password=…`, `db_password=…`, `x-api-key: …`,
/// `Cookie: …`, `passphrase = …`, `Bearer …`, URL/bare
/// userinfo, emails, home paths and opaque tokens become
/// `<redacted>`. Runs on the wide sanitised form *before*
/// the display cap (see `sanitize_redacted`), so a secret
/// straddling the cap is never shown in part, and an
/// invisible-character split (`pass\u{200b}word=…`) is
/// joined by sanitising first and only then matched. Bare
/// status words (`Password entry only`, `Secret Track`)
/// are not values and pass through.
pub fn redact_display_secrets(text: &str) -> String {
    redact_secrets(text)
}

/// Hostile display text pipeline: sanitise wide, redact
/// secrets, then cap. Capping first could show the first
/// half of a secret that straddled the cap; redacting first
/// on a wide sanitised form means the cap only ever cuts
/// already-redacted text. The wide window is at least 512
/// chars (so even a tiny display cap judges the secret
/// shape whole) and at most 2048 (bounded work/allocation
/// for a forged huge cap).
pub fn sanitize_redacted(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let wide_chars = max_chars.saturating_mul(8).clamp(512, 2_048);
    let (wide, truncated) = sanitize_display_text_flagged(text, wide_chars);
    let mut redacted = redact_secrets(&wide);
    if truncated {
        // Wide-boundary guard (residuals): redaction
        // shrinkage can pull a shape that straddled the
        // wide cap into the display cap as an unmatched
        // fragment (`password=` + 622 x's + `, alice@…`
        // at cap 80: the email host was cut at the wide
        // boundary, so it never matched, yet shrinkage
        // exposed `alice@…`). When the truncation point
        // would be exposed within the cap, drop the
        // trailing partial token and re-redact. A trailing
        // token containing `@` is replaced even beyond the
        // cap (long email local part). A lone long token
        // with no space is kept: its fragment past the cap
        // is never shown, and dropping it would blank a
        // legitimate long name/title.
        let ellipsis_pos = redacted
            .chars()
            .position(|c| c == '\u{2026}')
            .unwrap_or(usize::MAX);
        let exposed = redacted.chars().count() <= max_chars || ellipsis_pos < max_chars;
        let wide_body = wide.strip_suffix('\u{2026}').unwrap_or(&wide);
        let last_token = wide_body.rsplit(' ').next().unwrap_or("");
        if last_token.contains('@') && redact_secrets(last_token) == last_token {
            let keep = wide_body.len() - last_token.len();
            redacted = redact_secrets(&format!("{}{REDACTED}", &wide_body[..keep]));
        } else if exposed {
            if let Some(cut) = wide_body.rfind(' ') {
                if cut > 0 {
                    redacted = format!("{}\u{2026}", redact_secrets(&wide_body[..cut]));
                }
            }
        }
    }
    sanitize_display_text(&redacted, max_chars)
}

/// True when `text` is already a safe single-line label.
/// The length check counts at most `max_chars + 1`
/// characters, so a hostile megabyte label is rejected
/// without being walked in full.
pub fn is_clean_label(text: &str, max_chars: usize) -> bool {
    text.chars().take(max_chars.saturating_add(1)).count() <= max_chars
        && sanitize_display_text(text, max_chars) == text
        && redact_display_secrets(text) == text
}

/// Disambiguated label for `users[idx]` (lock6): sanitised
/// display name, positional fallback for empty names, and
/// a positional suffix whenever the result would collide
/// with any other account's base label — including a
/// literal name that equals the generated fallback/suffix
/// ("User 2", "Alice (User 1)"). Suffix repeats until
/// unique; length stays within `max_chars` by truncating
/// the base, never the suffix.
fn base_user_label(users: &[crate::model::UserAccount], idx: usize, max_chars: usize) -> String {
    let label = sanitize_redacted(&users[idx].display_name, max_chars);
    if label.trim().is_empty() {
        // The positional fallback obeys the same cap as a
        // real name (lock8): a tiny cap or a huge index must
        // not produce an overlong label.
        sanitize_display_text(&format!("User {}", idx.saturating_add(1)), max_chars)
    } else {
        label
    }
}

/// Disambiguate `base` against the skeletons of the other
/// shown labels. Collision is by confusable skeleton, not
/// exact string (lock8): "Alice", "alice" and a Cyrillic
/// homoglyph twin are the same label to the person reading
/// the lock screen, so they must not announce identically.
fn disambiguated_label(
    base: &str,
    idx: usize,
    other_skeletons: &std::collections::HashSet<String>,
    max_chars: usize,
) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if !other_skeletons.contains(&label_skeleton(base)) {
        return base.to_string();
    }
    for n in 1..=other_skeletons.len() + 1 {
        let suffix = if n == 1 {
            format!(" (User {})", idx.saturating_add(1))
        } else {
            format!(" (User {}-{n})", idx.saturating_add(1))
        };
        let candidate = if suffix.chars().count() <= max_chars {
            let keep = max_chars - suffix.chars().count();
            format!("{}{suffix}", base.chars().take(keep).collect::<String>())
        } else {
            // Cap smaller than the suffix itself (lock8):
            // keep the distinguishing index, drop the words,
            // and never exceed the cap.
            let compact = if n == 1 {
                format!("U{}", idx.saturating_add(1))
            } else {
                format!("U{}-{n}", idx.saturating_add(1))
            };
            compact.chars().take(max_chars).collect()
        };
        if !other_skeletons.contains(&label_skeleton(&candidate)) {
            return candidate;
        }
    }
    base.chars().take(max_chars).collect()
}

pub(crate) fn unique_user_label(
    users: &[crate::model::UserAccount],
    idx: usize,
    max_chars: usize,
) -> String {
    // Bounded work (lock7): only the shown set (first
    // MAX_TREE_USERS+1) plus the selected row can collide
    // visibly; scanning/re-sanitising a forged 100k-row
    // list per label froze tree construction.
    if users.get(idx).is_none() {
        return sanitize_display_text(&format!("User {}", idx.saturating_add(1)), max_chars);
    }
    let shown = users.len().min(MAX_TREE_USERS + 1);
    let mut other_skeletons = std::collections::HashSet::new();
    for i in (0..shown).chain(std::iter::once(idx)) {
        if i != idx {
            other_skeletons.insert(label_skeleton(&base_user_label(users, i, max_chars)));
        }
    }
    disambiguated_label(
        &base_user_label(users, idx, max_chars),
        idx,
        &other_skeletons,
        max_chars,
    )
}

/// Batch form for tree construction (lock8): base labels
/// and skeletons are computed once for the shown set
/// instead of re-sanitising up to MAX_TREE_USERS names per
/// row (quadratic over hostile-length display names).
fn unique_user_labels(
    users: &[crate::model::UserAccount],
    indices: &[usize],
    max_chars: usize,
) -> Vec<String> {
    let bases: Vec<String> = indices
        .iter()
        .map(|&i| base_user_label(users, i, max_chars))
        .collect();
    let skeletons: Vec<String> = bases.iter().map(|b| label_skeleton(b)).collect();
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for skel in &skeletons {
        *counts.entry(skel.as_str()).or_default() += 1;
    }
    let all: std::collections::HashSet<String> = skeletons.iter().cloned().collect();
    indices
        .iter()
        .enumerate()
        .map(|(pos, &idx)| {
            // Others = every shown skeleton except this
            // row's own occurrence: a skeleton shared with
            // another row still counts as a collision.
            let mut others = all.clone();
            if counts[skeletons[pos].as_str()] <= 1 {
                others.remove(&skeletons[pos]);
            }
            disambiguated_label(&bases[pos], idx, &others, max_chars)
        })
        .collect()
}

/// Confusable skeleton for duplicate-label diagnosis
/// (lock6): lowercase, strip combining marks, fold the
/// common Cyrillic/Greek homoglyphs. Two labels with the
/// same skeleton are visually indistinguishable even when
/// their exact strings differ.
fn label_skeleton(label: &str) -> String {
    label
        .chars()
        .filter(|c| {
            !matches!(c, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
        })
        .map(|c| match c {
            // Fullwidth + math alphanumeric (lock7):
            // \u{ff21}lice / \u{1d400}lice are Alice visually.
            '\u{ff21}'..='\u{ff3a}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{ff41}'..='\u{ff5a}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{1d400}'..='\u{1d6a5}' => {
                let i = (c as u32 - 0x1d400) % 52;
                if i < 26 {
                    char::from_u32('A' as u32 + i).unwrap_or(c)
                } else {
                    char::from_u32('a' as u32 + i - 26).unwrap_or(c)
                }
            }
            // Fullwidth/math digits and circled letters
            // (lock8): "User ２" and "Ⓐlice" read as their
            // ASCII twins on the lock screen.
            '\u{ff10}'..='\u{ff19}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{1d7ce}'..='\u{1d7ff}' => {
                char::from_u32('0' as u32 + (c as u32 - 0x1d7ce) % 10).unwrap_or(c)
            }
            '\u{24b6}'..='\u{24cf}' => {
                char::from_u32('A' as u32 + (c as u32 - 0x24b6)).unwrap_or(c)
            }
            '\u{24d0}'..='\u{24e9}' => {
                char::from_u32('a' as u32 + (c as u32 - 0x24d0)).unwrap_or(c)
            }
            'а' | 'А' | 'α' | 'Α' => 'a',
            'е' | 'Е' | 'ε' | 'Ε' => 'e',
            'о' | 'О' | 'ο' | 'Ο' => 'o',
            'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
            'с' | 'С' => 'c',
            'у' | 'У' => 'y',
            'х' | 'Х' | 'χ' | 'Χ' => 'x',
            'і' | 'І' | 'ι' | 'Ι' => 'i',
            'ѕ' | 'Ѕ' | 'ς' | 'σ' => 's',
            'к' | 'К' | 'κ' | 'Κ' => 'k',
            'м' | 'М' => 'm',
            'н' | 'Н' => 'h',
            'т' | 'Т' | 'τ' | 'Τ' => 't',
            'в' | 'В' => 'b',
            'ν' | 'Ν' => 'v',
            'υ' | 'Υ' => 'u',
            'ω' | 'Ω' => 'w',
            _ => c,
        })
        .collect::<String>()
        .to_lowercase()
}

/// True when `id` is a usable focus-node id: non-empty,
/// within the label cap, and already clean (no control,
/// bidi or invisible characters). Forged/restored node
/// lists may carry ids that must never be handed back as
/// a focus target.
/// Internal node-id grammar (residuals): allowlisted
/// lowercase colon-segmented ids (`status:lock`, `user:3`,
/// `a11y:large-text`, `pin:back`) are well-formed by
/// construction and exempt from the secret-shape check,
/// which would otherwise reject `pin:back` as an explicit
/// code value. The allowlist matters: a forged
/// `password:hunter2` id is *not* grammar and must pass
/// redaction unchanged (it does not). Shared with the
/// agent tree validation so both layers agree.
pub(crate) fn is_grammar_node_id(id: &str) -> bool {
    let mut segments = id.split(':');
    let Some(first) = segments.next() else {
        return false;
    };
    if !matches!(
        first,
        "status" | "user" | "a11y" | "pin" | "credential" | "unlock" | "node"
    ) {
        return false;
    }
    let mut rest = 0usize;
    for seg in segments {
        rest += 1;
        if seg.is_empty()
            || !seg
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        {
            return false;
        }
        // `pin:1234` is a code, not a navigation id.
        if first == "pin" && seg.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    rest >= 1
}

fn is_valid_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_LABEL_CHARS
        && sanitize_display_text(id, MAX_LABEL_CHARS) == id
        && (is_grammar_node_id(id) || is_clean_label(id, MAX_LABEL_CHARS))
}

// ---------- accessibility / focus-order tree ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessRole {
    Status,
    Radio,
    TextField,
    Button,
    Switch,
}

impl AccessRole {
    pub fn label(self) -> &'static str {
        match self {
            AccessRole::Status => "status",
            AccessRole::Radio => "radio button",
            AccessRole::TextField => "credential field",
            AccessRole::Button => "button",
            AccessRole::Switch => "switch",
        }
    }
}

/// One node of the lock-screen accessibility tree, in focus
/// order. Ids are indexes/kinds, never account ids or SSIDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessNode {
    pub id: String,
    pub role: AccessRole,
    pub label: String,
    pub value: String,
    pub detail: String,
    pub enabled: bool,
    pub focusable: bool,
}

impl AccessNode {
    pub fn announcement(&self) -> String {
        // Fields are public, so a forged/restored node may
        // carry unsanitised text: sanitise at announcement
        // time too, not only at tree construction.
        let label = sanitize_redacted(&self.label, MAX_LABEL_CHARS);
        let value = sanitize_redacted(&self.value, MAX_LABEL_CHARS);
        let detail = sanitize_redacted(&self.detail, MAX_LABEL_CHARS * 2);
        // Forged nodes may sanitise to empty fields: never
        // announce dangling separators (", button, ").
        let mut parts: Vec<String> = Vec::new();
        if !label.is_empty() {
            parts.push(label);
        }
        parts.push(self.role.label().to_string());
        if !value.is_empty() {
            parts.push(value);
        }
        let mut out = parts.join(", ");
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

fn node(
    id: String,
    role: AccessRole,
    label: String,
    value: String,
    detail: String,
    enabled: bool,
    focusable: bool,
) -> AccessNode {
    AccessNode {
        id,
        role,
        label: sanitize_redacted(&label, MAX_LABEL_CHARS),
        value: sanitize_redacted(&value, MAX_LABEL_CHARS),
        detail: sanitize_redacted(&detail, MAX_LABEL_CHARS * 2),
        enabled,
        focusable,
    }
}

fn privacy_label(privacy: NotificationPrivacy) -> &'static str {
    match privacy {
        NotificationPrivacy::HideAll => "hidden",
        NotificationPrivacy::HideBody => "message text hidden",
        NotificationPrivacy::ShowAll => "content shown",
    }
}

fn network_kind_label(kind: NetworkKind) -> &'static str {
    match kind {
        NetworkKind::Wifi => "Wi-Fi",
        NetworkKind::Ethernet => "Ethernet",
        NetworkKind::Tunnel => "Tunnel",
        NetworkKind::Offline => "Offline",
        NetworkKind::AirplaneMode => "Airplane mode",
    }
}

/// Accessibility tree for the lock screen in focus order:
/// status, user radios (disabled with a reason when switching
/// is off), credential field, unlock button, notification
/// summary (count only), media state (no metadata), battery
/// and network status (no SSID), auto-lock policy summary and
/// accessibility switches.
#[allow(clippy::too_many_arguments)]
pub fn accessibility_tree(
    controller: &LockController,
    notification_count: usize,
    media: Option<&MediaSession>,
    battery: &BatteryStatus,
    network: &NetworkStatus,
    policy: &AutoLockPolicy,
    a11y: &AccessibilitySettings,
    now_unix: i64,
) -> Vec<AccessNode> {
    let feedback = controller.feedback(now_unix);
    let locked_out = matches!(feedback, EntryFeedback::LockedOut { .. });
    // Submit refusals the tree must not overstate (lock5):
    // family block, unconfigured kind, sample user under
    // secure entry.
    let family_blocked = controller.family_blocked_reason(now_unix).is_some();
    let method_refused = controller.method_refusal().is_some();
    let sample_secure =
        controller.secure_entry_enabled() && controller.current_user().is_some_and(|u| u.sample);
    let entry_refused = family_blocked || method_refused || sample_secure;
    let unlocked = controller.phase != LockPhase::Locked;
    let mut nodes = vec![node(
        "status:lock".into(),
        AccessRole::Status,
        "Lock screen".into(),
        if controller.phase == LockPhase::UnlockedVerified {
            "unlocked (verified)".into()
        } else if unlocked {
            "unlocked (demo)".into()
        } else if locked_out {
            "locked, too many attempts".into()
        } else {
            "locked".into()
        },
        // Sanitise by reference: the announcement may be
        // hostile-length, so never clone it in full first.
        sanitize_redacted(&controller.announcement, MAX_LABEL_CHARS * 2),
        true,
        false,
    )];
    // First MAX_TREE_USERS accounts, plus the selected
    // account when it sits beyond the cap: the person
    // unlocking must always be able to find themselves.
    let mut user_indices: Vec<usize> = (0..controller.users.len().min(MAX_TREE_USERS)).collect();
    if controller.selected >= MAX_TREE_USERS && controller.selected < controller.users.len() {
        user_indices.push(controller.selected);
    }
    let shown_users = user_indices.len();
    let user_labels = unique_user_labels(&controller.users, &user_indices, MAX_LABEL_CHARS);
    for (pos, i) in user_indices.into_iter().enumerate() {
        let user = &controller.users[i];
        let selected = i == controller.selected;
        nodes.push(node(
            format!("user:{i}"),
            AccessRole::Radio,
            user_labels[pos].clone(),
            if selected {
                "selected".into()
            } else {
                "not selected".into()
            },
            if user.sample {
                "Sample user (demo data)".into()
            } else if !policy.allow_user_switching && !selected {
                "User switching is turned off".into()
            } else if user.signed_in {
                "Signed in".into()
            } else {
                "Not signed in".into()
            },
            !unlocked && (policy.allow_user_switching || selected),
            true,
        ));
    }
    if shown_users < controller.users.len() {
        nodes.push(node(
            "status:users-truncated".into(),
            AccessRole::Status,
            "Users".into(),
            format!("showing {shown_users} of {}", controller.users.len()),
            "User list truncated".into(),
            true,
            false,
        ));
    }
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
        format!("{} entry", controller.entry.kind().label()),
        if controller.entry.is_empty() {
            "empty".into()
        } else {
            "entered".into()
        },
        credential_detail,
        !locked_out && !unlocked && !entry_refused && controller.current_user().is_some(),
        true,
    ));
    nodes.push(node(
        "unlock".into(),
        AccessRole::Button,
        "Unlock".into(),
        if controller.phase == LockPhase::UnlockedVerified {
            "already unlocked (verified)".into()
        } else if unlocked {
            "already unlocked (demo)".into()
        } else if locked_out {
            "locked out".into()
        } else if family_blocked {
            "blocked by family limits".into()
        } else if method_refused {
            "credential kind not configured".into()
        } else if sample_secure {
            "sample user".into()
        } else if controller.current_user().is_none() {
            "no user selected".into()
        } else if controller.entry.is_submittable() {
            "ready".into()
        } else {
            "enter a credential first".into()
        },
        "Preview only: this does not lock your session".into(),
        !locked_out
            && !unlocked
            && !entry_refused
            && controller.current_user().is_some()
            && controller.entry.is_submittable(),
        true,
    ));
    nodes.push(node(
        "status:notifications".into(),
        AccessRole::Status,
        "Notifications".into(),
        format!("{notification_count} waiting"),
        format!("Privacy: {}", privacy_label(policy.privacy)),
        true,
        false,
    ));
    if policy.show_media_controls {
        if let Some(media) = media {
            nodes.push(node(
                "status:media".into(),
                AccessRole::Status,
                "Media".into(),
                match media.state {
                    PlaybackState::Playing => "playing".into(),
                    PlaybackState::Paused => "paused".into(),
                    PlaybackState::Stopped => "stopped".into(),
                },
                // No title/artist/album: metadata stays on the
                // physical screen, out of announcements/agents.
                String::new(),
                true,
                false,
            ));
        }
    }
    nodes.push(node(
        "status:battery".into(),
        AccessRole::Status,
        "Battery".into(),
        match (battery.state, battery.percent) {
            (BatteryState::NoBattery, _) => "No battery, AC power".into(),
            // Forged >100% is unknown, not clamped (proof17).
            (_, Some(p)) if p <= 100 => format!("{p} percent"),
            (_, _) => "Battery unknown".into(),
        },
        if battery.is_low() {
            "Battery is low".into()
        } else {
            String::new()
        },
        true,
        false,
    ));
    nodes.push(node(
        "status:network".into(),
        AccessRole::Status,
        "Network".into(),
        network_kind_label(network.kind).into(),
        if network.vpn_active
            && matches!(
                network.kind,
                crate::model::NetworkKind::Wifi
                    | crate::model::NetworkKind::Ethernet
                    | crate::model::NetworkKind::Tunnel
            )
        {
            "VPN on".into()
        } else {
            String::new()
        },
        true,
        false,
    ));
    nodes.push(node(
        "status:auto-lock".into(),
        AccessRole::Status,
        "Auto-lock".into(),
        policy.idle_label(),
        format!(
            "Lock on suspend: {}. Grace: {}",
            if policy.lock_on_suspend { "on" } else { "off" },
            policy.grace_label()
        ),
        true,
        false,
    ));
    for (id, label, on) in [
        ("a11y:large-text", "Large text", a11y.large_text),
        ("a11y:high-contrast", "High contrast", a11y.high_contrast),
        ("a11y:reduce-motion", "Reduce motion", a11y.reduce_motion),
        ("a11y:announcements", "Announcements", a11y.announcements),
        (
            "a11y:focus-credential-first",
            "Focus credential first",
            a11y.focus_credential_first,
        ),
    ] {
        nodes.push(node(
            id.into(),
            AccessRole::Switch,
            label.into(),
            if on { "on".into() } else { "off".into() },
            String::new(),
            true,
            true,
        ));
    }
    nodes
}

/// Where focus lands when the lock screen appears: the
/// credential field (when `focus_credential_first` is on, the
/// default), else the first focusable node.
pub fn initial_focus(nodes: &[AccessNode], a11y: &AccessibilitySettings) -> Option<String> {
    if a11y.focus_credential_first
        && nodes
            .iter()
            .take(MAX_FOCUS_NODES)
            .any(|n| n.id == "credential" && n.focusable && n.enabled)
    {
        return Some("credential".to_string());
    }
    nodes
        .iter()
        .take(MAX_FOCUS_NODES)
        .find(|n| n.focusable && n.enabled && is_valid_node_id(&n.id))
        .map(|n| n.id.clone())
}

/// Next focusable node id after `current`, wrapping at both
/// ends. Unknown/non-focusable `current` starts from the first
/// (or last, backwards) focusable node.
pub fn next_focus(nodes: &[AccessNode], current: Option<&str>, forward: bool) -> Option<String> {
    // Duplicate ids (forged/restored node lists) collapse to
    // their first occurrence: stepping from "a" must reach the
    // next distinct node, not land on the second "a" and stick.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let focusable: Vec<&AccessNode> = nodes
        .iter()
        .take(MAX_FOCUS_NODES)
        .filter(|n| n.focusable && n.enabled && is_valid_node_id(&n.id))
        .filter(|n| seen.insert(n.id.as_str()))
        .collect();
    if focusable.is_empty() {
        return None;
    }
    let pos = current.and_then(|id| focusable.iter().position(|n| n.id == id));
    let idx = match (pos, forward) {
        (Some(i), true) => (i + 1) % focusable.len(),
        (Some(0), false) => focusable.len() - 1,
        (Some(i), false) => i - 1,
        (None, true) => 0,
        (None, false) => focusable.len() - 1,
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

/// One validation finding. `code` is stable; `message` carries
/// no account ids, SSIDs or notification/media content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: &'static str,
    pub message: String,
}

fn diag(severity: DiagnosticSeverity, code: &'static str, message: String) -> Diagnostic {
    Diagnostic {
        severity,
        code,
        message,
    }
}

/// Validate lock state and policy: selection bounds, duplicate
/// accounts, policy values that would weaken or break
/// auto-lock, out-of-range status model data, lockout state.
/// Read-only.
#[allow(clippy::too_many_arguments)]
pub fn diagnose(
    controller: &LockController,
    media: Option<&MediaSession>,
    battery: &BatteryStatus,
    network: &NetworkStatus,
    policy: &AutoLockPolicy,
    now_unix: i64,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if controller.users.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-users",
            "No user accounts are available to unlock".into(),
        ));
    } else if controller.selected >= controller.users.len() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "selected-user-out-of-range",
            "Selected user index is out of range".into(),
        ));
    }
    // Duplicate/label checks scan past the tree cap
    // (proof21) but not without bound (lock4): a forged
    // million-user controller must not make diagnose
    // allocate unbounded sets. Past the scan cap the
    // check is honestly truncated, never clean-by-default.
    const MAX_DIAGNOSE_USERS: usize = 8192;
    if controller.users.len() > MAX_DIAGNOSE_USERS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "duplicate-check-truncated",
            "Account list exceeds the duplicate-check cap; duplicates past it were not checked"
                .into(),
        ));
    }
    if controller.users.len() > MAX_TREE_USERS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "too-many-users",
            "Account list exceeds the lock-screen tree cap".into(),
        ));
    }
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for user in controller.users.iter().take(MAX_DIAGNOSE_USERS) {
        if !seen.insert(user.id.as_str()) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-user-id",
                "Account list contains a duplicate user id".into(),
            ));
            break;
        }
    }
    // Duplicate display labels make accounts
    // indistinguishable on the lock screen (and to a screen
    // reader). Compare the sanitised label actually shown,
    // with the tree's positional fallback for empty names;
    // each label is bounded by the sanitize cap.
    let mut seen_labels: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (i, user) in controller.users.iter().take(MAX_DIAGNOSE_USERS).enumerate() {
        let label = sanitize_redacted(&user.display_name, MAX_LABEL_CHARS);
        let label = if label.trim().is_empty() {
            format!("User {}", i + 1)
        } else {
            label
        };
        if !seen_labels.insert(label_skeleton(&label)) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-display-label",
                "Account list contains duplicate display labels".into(),
            ));
            break;
        }
    }
    if controller
        .users
        .iter()
        .take(MAX_DIAGNOSE_USERS)
        .any(|u| !is_clean_label(&u.display_name, MAX_LABEL_CHARS))
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "unsanitised-label",
            "A user label needed sanitising before display".into(),
        ));
    }
    match policy.idle_minutes {
        None => out.push(diag(
            DiagnosticSeverity::Info,
            "auto-lock-never",
            "Idle auto-lock is turned off".into(),
        )),
        Some(0) => out.push(diag(
            DiagnosticSeverity::Error,
            "auto-lock-zero",
            "Idle auto-lock timeout is zero minutes".into(),
        )),
        Some(m) if m > 480 => out.push(diag(
            DiagnosticSeverity::Warning,
            "auto-lock-very-long",
            format!("Idle auto-lock timeout is {m} minutes"),
        )),
        _ => {}
    }
    if policy.grace_secs < 0 || policy.grace_secs > 300 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "grace-out-of-range",
            "Grace period is outside 0..=300 seconds and will be clamped".into(),
        ));
    }
    if let Some(mins) = policy.idle_minutes {
        if policy.grace_secs > i64::from(mins) * 60 {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "grace-exceeds-idle",
                "Grace period is longer than the idle timeout".into(),
            ));
        }
    }
    if !policy.lock_on_suspend {
        out.push(diag(
            DiagnosticSeverity::Info,
            "lock-on-suspend-off",
            "Session will not lock on suspend".into(),
        ));
    }
    if policy.privacy == NotificationPrivacy::ShowAll {
        out.push(diag(
            DiagnosticSeverity::Info,
            "notification-content-shown",
            "Notification content is shown on the lock screen".into(),
        ));
    }
    if battery.percent.map(|p| p > 100).unwrap_or(false) {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "battery-percent-out-of-range",
            "Battery percent is above 100 and is treated as unknown".into(),
        ));
    }
    if let Some(mins) = battery.minutes_remaining {
        if mins < 0 {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "battery-minutes-negative",
                "Battery time remaining is negative and will be clamped".into(),
            ));
        }
    }
    if network.signal_bars > 4 {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "signal-bars-out-of-range",
            "Wi-Fi signal bars are above 4 and will be clamped".into(),
        ));
    }
    if network.kind != NetworkKind::Wifi && network.ssid.is_some() {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "ssid-without-wifi",
            "An SSID is set while the network kind is not Wi-Fi".into(),
        ));
    }
    if let Some(media) = media {
        if media.duration_secs < 0
            || media.position_secs < 0
            || media.position_secs > media.duration_secs.max(0)
            || media.volume.map(|v| v > 100).unwrap_or(false)
        {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "media-out-of-range",
                "Media position/duration/volume is out of range".into(),
            ));
        }
    }
    // Honest refusal state (lock8): a tree/diagnostic that
    // only reports lockout hides why entry is refused.
    // Messages stay generic: no gate reason text, no names.
    if controller.method_refusal().is_some() {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "method-not-configured",
            "The current credential kind is not configured for sign-in".into(),
        ));
    }
    if controller.family_blocked_reason(now_unix).is_some() {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "family-blocked",
            "Family limits currently block sign-in".into(),
        ));
    }
    // Parked secret residue (lock8): an entry that survives
    // unlock, identity loss, a refusal gate or lockout is
    // exactly what clear-on-transition exists to prevent;
    // name it instead of reporting the state healthy. The
    // message carries no entry length or content.
    let parked = !controller.entry.is_empty()
        && (controller.phase != LockPhase::Locked
            || controller.current_user().is_none()
            || controller.method_refusal().is_some()
            || controller.family_blocked_reason(now_unix).is_some()
            || matches!(
                controller.feedback(now_unix),
                EntryFeedback::LockedOut { .. }
            ));
    if parked {
        out.push(diag(
            DiagnosticSeverity::Error,
            "entry-parked",
            "A credential entry is present in a state that must not retain one".into(),
        ));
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
    out
}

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
    use crate::model::{CredentialKind, UserAccount};

    fn controller() -> LockController {
        LockController::new(
            vec![
                UserAccount::new("roshan", "Roshan Kumar Singh", "Signed in", true),
                UserAccount::new("guest", "Guest", "Not signed in", false),
            ],
            CredentialKind::Pin,
        )
    }

    fn media() -> MediaSession {
        MediaSession {
            title: "Secret Track".into(),
            artist: "Someone".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: 10,
            duration_secs: 200,
            volume: Some(50),
            can_next: true,
            can_previous: true,
            can_play_pause: true,
            can_control: true,
        }
    }

    fn tree(c: &LockController, policy: &AutoLockPolicy) -> Vec<AccessNode> {
        accessibility_tree(
            c,
            3,
            Some(&media()),
            &BatteryStatus::new(82, BatteryState::Discharging, Some(215)),
            &NetworkStatus {
                kind: NetworkKind::Wifi,
                ssid: Some("HomeNet".into()),
                signal_bars: 3,
                vpn_active: true,
            },
            policy,
            &AccessibilitySettings::default(),
            1_000,
        )
    }

    #[test]
    fn sanitize_strips_hostile_label_characters() {
        assert_eq!(sanitize_display_text("  Guest\tUser\n", 80), "Guest User");
        assert_eq!(
            sanitize_display_text("a\u{202E}b\u{200B}c\u{1B}[31m", 80),
            "abc[31m"
        );
        let capped = sanitize_display_text(&"x".repeat(200), 10);
        assert_eq!(capped.chars().count(), 10);
        assert!(capped.ends_with('…'));
        assert!(is_clean_label("Guest", 80));
        assert!(!is_clean_label("a\u{2066}b", 80));
    }

    #[test]
    fn sanitize_scan_is_bounded_and_format_chars_stripped() {
        assert_eq!(
            sanitize_display_text("a\u{2060}b\u{00ad}c\u{180e}d\u{fe0f}e\u{e0041}f", 80),
            "abcdef"
        );
        let hostile = format!("{}x", "\u{202e}".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "\u{2026}");
        let hostile = format!("{}x", " ".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "\u{2026}");
    }

    #[test]
    fn tree_bounds_hostile_account_list_size() {
        let users: Vec<UserAccount> = (0..5000)
            .map(|i| UserAccount::new(format!("u{i}"), format!("User {i}"), "", true))
            .collect();
        let c = LockController::new(users, crate::model::CredentialKind::Pin);
        let tree = accessibility_tree(
            &c,
            0,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            &AccessibilitySettings::default(),
            1_000,
        );
        assert!(tree.len() < 600, "tree bounded: {}", tree.len());
    }

    #[test]
    fn tree_is_privacy_filtered_and_focusable() {
        let mut c = controller();
        for d in "1234".chars() {
            c.entry.push(d);
        }
        let nodes = tree(&c, &AutoLockPolicy::default());
        assert_eq!(nodes[0].id, "status:lock");
        let credential = nodes.iter().find(|n| n.id == "credential").unwrap();
        assert_eq!(credential.value, "entered");
        let dbg = format!("{nodes:?}");
        for secret in ["HomeNet", "Secret Track", "Someone", "roshan"] {
            assert!(!dbg.contains(secret), "tree leaked {secret}");
        }
        let notifications = nodes
            .iter()
            .find(|n| n.id == "status:notifications")
            .unwrap();
        assert_eq!(notifications.value, "3 waiting");
        assert_eq!(
            initial_focus(&nodes, &AccessibilitySettings::default()).as_deref(),
            Some("credential")
        );
        let first = next_focus(&nodes, None, true).unwrap();
        assert_eq!(first, "user:0");
        let last = next_focus(&nodes, Some(&first), false).unwrap();
        assert_eq!(next_focus(&nodes, Some(&last), true).unwrap(), first);
        // Switching off: other user stays discoverable, disabled.
        let policy = AutoLockPolicy {
            allow_user_switching: false,
            ..AutoLockPolicy::default()
        };
        let nodes = tree(&c, &policy);
        let guest = nodes.iter().find(|n| n.id == "user:1").unwrap();
        assert!(!guest.enabled && guest.focusable);
        assert!(guest.announcement().contains("switching is turned off"));
    }

    #[test]
    fn diagnostics_flag_policy_and_model_problems() {
        let c = controller();
        let battery = BatteryStatus::new(82, BatteryState::Discharging, Some(215));
        let network = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNet".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        let diags = diagnose(
            &c,
            Some(&media()),
            &battery,
            &network,
            &AutoLockPolicy::default(),
            1_000,
        );
        assert!(is_healthy(&diags));
        let bad_policy = AutoLockPolicy {
            idle_minutes: Some(0),
            grace_secs: 9999,
            lock_on_suspend: false,
            privacy: NotificationPrivacy::ShowAll,
            ..AutoLockPolicy::default()
        };
        let bad_battery = BatteryStatus {
            percent: Some(150),
            state: BatteryState::Discharging,
            minutes_remaining: Some(-5),
        };
        let bad_network = NetworkStatus {
            kind: NetworkKind::Offline,
            ssid: Some("HomeNet".into()),
            signal_bars: 9,
            vpn_active: false,
        };
        let mut bad_media = media();
        bad_media.position_secs = 999;
        let diags = diagnose(
            &c,
            Some(&bad_media),
            &bad_battery,
            &bad_network,
            &bad_policy,
            1_000,
        );
        assert!(!is_healthy(&diags));
        for code in [
            "auto-lock-zero",
            "grace-out-of-range",
            "lock-on-suspend-off",
            "notification-content-shown",
            "battery-percent-out-of-range",
            "battery-minutes-negative",
            "signal-bars-out-of-range",
            "ssid-without-wifi",
            "media-out-of-range",
        ] {
            assert!(diags.iter().any(|d| d.code == code), "missing {code}");
        }
        assert!(!format!("{diags:?}").contains("HomeNet"));
        let empty = LockController::new(vec![], CredentialKind::Pin);
        let diags = diagnose(
            &empty,
            None,
            &battery,
            &network,
            &AutoLockPolicy::default(),
            1_000,
        );
        assert!(diags.iter().any(|d| d.code == "no-users"));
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
mod proof9_tests {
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
    fn proof9_next_focus_duplicate_ids_do_not_stick() {
        let nodes = vec![node("a"), node("a"), node("b")];
        assert_eq!(next_focus(&nodes, Some("a"), true).as_deref(), Some("b"));
        assert_eq!(next_focus(&nodes, Some("b"), true).as_deref(), Some("a"));
        assert_eq!(next_focus(&nodes, Some("a"), false).as_deref(), Some("b"));
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_braille_blank_not_clean_label() {
        assert_eq!(sanitize_display_text("a\u{2800}b", 80), "ab");
        assert!(!is_clean_label("a\u{2800}b", 80));
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};
    #[test]
    fn proof21_diagnose_duplicate_user_past_tree_cap_flagged() {
        let mut users: Vec<UserAccount> = (0..600)
            .map(|i| UserAccount::new(format!("u{i}"), format!("User {i}"), "", false))
            .collect();
        users[599].id = users[0].id.clone();
        let mut c = LockController::new(vec![], CredentialKind::Pin);
        c.users = users;
        let diags = diagnose(
            &c,
            None,
            &BatteryStatus::new(82, BatteryState::Discharging, Some(215)),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            1_000,
        );
        assert!(
            diags
                .iter()
                .any(|d| d.code == "duplicate-user-id" || d.code == "too-many-users"),
            "duplicate past the 512 cap diagnosed healthy: {diags:?}"
        );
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
mod hardening_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    fn node(id: &str) -> AccessNode {
        AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: "Node".into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        }
    }

    fn tree(controller: &LockController) -> Vec<AccessNode> {
        accessibility_tree(
            controller,
            0,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            &AccessibilitySettings::default(),
            1_000,
        )
    }

    fn diags(controller: &LockController) -> Vec<Diagnostic> {
        diagnose(
            controller,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            1_000,
        )
    }

    #[test]
    fn sanitize_strips_format_marks_and_noncharacters() {
        for c in [
            '\u{0600}', '\u{0605}', '\u{06dd}', '\u{070f}', '\u{0890}', '\u{0891}', '\u{08e2}',
            '\u{fdd0}', '\u{fdef}', '\u{fffe}', '\u{ffff}',
        ] {
            assert_eq!(sanitize_display_text(&format!("a{c}b"), 80), "ab", "{c:?}");
            assert!(!is_clean_label(&format!("a{c}b"), 80), "{c:?}");
        }
    }

    #[test]
    fn is_clean_label_length_check_is_bounded() {
        assert!(is_clean_label(
            &"x".repeat(MAX_LABEL_CHARS),
            MAX_LABEL_CHARS
        ));
        assert!(!is_clean_label(
            &"x".repeat(MAX_LABEL_CHARS + 1),
            MAX_LABEL_CHARS
        ));
        assert!(!is_clean_label(&"x".repeat(100_000), MAX_LABEL_CHARS));
    }

    #[test]
    fn focus_skips_invalid_ids_and_caps_nodes_considered() {
        let nodes = vec![
            node("a\u{202e}b"),
            node(""),
            node(&"x".repeat(MAX_LABEL_CHARS + 1)),
            node("a"),
            node("b"),
        ];
        let a11y = AccessibilitySettings {
            focus_credential_first: false,
            ..AccessibilitySettings::default()
        };
        assert_eq!(initial_focus(&nodes, &a11y).as_deref(), Some("a"));
        assert_eq!(next_focus(&nodes, None, true).as_deref(), Some("a"));
        assert_eq!(next_focus(&nodes, Some("a"), true).as_deref(), Some("b"));

        let mut many: Vec<AccessNode> = (0..MAX_FOCUS_NODES)
            .map(|i| node(&format!("n{i}")))
            .collect();
        many.push(node("beyond-cap"));
        let last = format!("n{}", MAX_FOCUS_NODES - 1);
        assert_eq!(
            next_focus(&many, Some(&last), true).as_deref(),
            Some("n0"),
            "nodes past the focus cap must not be considered"
        );
    }

    #[test]
    fn unlock_node_disabled_with_no_user_selected() {
        let mut controller = LockController::new(vec![], CredentialKind::Pin);
        for d in "1234".chars() {
            controller.entry.push(d);
        }
        let nodes = tree(&controller);
        let unlock = nodes.iter().find(|n| n.id == "unlock").unwrap();
        assert!(!unlock.enabled);
        assert_eq!(unlock.value, "no user selected");
    }

    #[test]
    fn selected_user_beyond_cap_is_included_with_truncation_status() {
        let users: Vec<UserAccount> = (0..600)
            .map(|i| UserAccount::new(format!("u{i}"), format!("Name {i}"), "", true))
            .collect();
        let mut controller = LockController::new(vec![], CredentialKind::Pin);
        controller.users = users;
        controller.selected = 599;
        let nodes = tree(&controller);
        let selected = nodes.iter().find(|n| n.id == "user:599").unwrap();
        assert_eq!(selected.value, "selected");
        let truncated = nodes
            .iter()
            .find(|n| n.id == "status:users-truncated")
            .unwrap();
        assert_eq!(truncated.value, "showing 513 of 600");

        controller.selected = 0;
        let nodes = tree(&controller);
        assert!(nodes.iter().all(|n| n.id != "user:599"));
        let truncated = nodes
            .iter()
            .find(|n| n.id == "status:users-truncated")
            .unwrap();
        assert_eq!(truncated.value, "showing 512 of 600");
    }

    #[test]
    fn diagnostics_warn_on_duplicate_sanitised_display_labels() {
        let controller = LockController::new(
            vec![
                UserAccount::new("a", "Guest", "", false),
                UserAccount::new("b", "Guest\u{202e}", "", false),
            ],
            CredentialKind::Pin,
        );
        assert!(diags(&controller)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));

        // Distinct labels, and distinct positional fallbacks
        // for empty names, do not warn.
        let controller = LockController::new(
            vec![
                UserAccount::new("a", "Alice", "", true),
                UserAccount::new("b", "\u{202e}", "", false),
                UserAccount::new("c", "  ", "", false),
            ],
            CredentialKind::Pin,
        );
        assert!(!diags(&controller)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));

        // An empty name whose fallback collides with a real
        // label is a duplicate as displayed.
        let controller = LockController::new(
            vec![
                UserAccount::new("a", "User 2", "", true),
                UserAccount::new("b", "\u{202e}", "", false),
            ],
            CredentialKind::Pin,
        );
        assert!(diags(&controller)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));
    }
}

#[cfg(test)]
mod lock4_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    #[test]
    fn sanitiser_cf_noncharacters_and_scan_cap() {
        assert_eq!(sanitize_display_text("Alice\u{1fffe}", 80), "Alice");
        assert_eq!(sanitize_display_text("a\u{110bd}b", 80), "ab");
        assert!(!is_clean_label("Alice\u{10ffff}", 80));
        let long = "x".repeat(9000);
        assert!(sanitize_display_text(&long, 10000).ends_with('\u{2026}'));
    }

    #[test]
    fn diagnose_cap_and_tree_truncation_honest() {
        let users: Vec<UserAccount> = (0..9000)
            .map(|i| UserAccount::new(format!("u{i}"), format!("User {i}"), "", true))
            .collect();
        let mut c = LockController::new(vec![], CredentialKind::Pin);
        c.users = users;
        let diags = diagnose(
            &c,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            0,
        );
        assert!(diags.iter().any(|d| d.code == "duplicate-check-truncated"));
    }
}

#[cfg(test)]
mod lock6_tests {
    use super::*;
    use crate::model::{CredentialKind, LockController, UserAccount};

    fn user(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }

    #[test]
    fn unique_labels_never_collide_with_literals() {
        let users = vec![user("a", "User 2"), user("b", "\u{202e} ")];
        assert_ne!(
            unique_user_label(&users, 0, 80),
            unique_user_label(&users, 1, 80)
        );
        let users = vec![
            user("a", "Alice"),
            user("b", "Alice"),
            user("c", "Alice (User 1)"),
        ];
        let labels: Vec<_> = (0..3).map(|i| unique_user_label(&users, i, 80)).collect();
        assert_ne!(labels[0], labels[1]);
        assert_ne!(labels[0], labels[2]);
        assert_ne!(labels[1], labels[2]);
    }

    #[test]
    fn private_use_stripped_and_homoglyph_duplicates_flagged() {
        assert_eq!(sanitize_display_text("Al\u{e000}ice", 80), "Alice");
        let c = LockController::new(
            vec![user("a", "Alice"), user("b", "Аlice")],
            CredentialKind::Password,
        );
        let diags = diagnose(
            &c,
            None,
            &crate::model::BatteryStatus::new(50, crate::model::BatteryState::Discharging, None),
            &crate::model::NetworkStatus {
                kind: crate::model::NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &crate::model::AutoLockPolicy::default(),
            0,
        );
        assert!(
            diags.iter().any(|d| d.code == "duplicate-display-label"),
            "{diags:?}"
        );
    }
}

#[cfg(test)]
mod lock8_tests {
    use super::*;
    use crate::model::{CredentialKind, LockController, LockPhase, UserAccount};

    fn user(id: &str, name: &str) -> UserAccount {
        UserAccount::new(id, name, "Signed in", true)
    }

    fn diags(c: &LockController) -> Vec<Diagnostic> {
        diagnose(
            c,
            None,
            &BatteryStatus::new(50, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            &AutoLockPolicy::default(),
            1_000,
        )
    }

    #[test]
    fn unique_label_cap_holds_for_tiny_caps_and_fallbacks() {
        let users = vec![user("a", "Alice"), user("b", "Alice")];
        for max in [0, 1, 4, 8, 12] {
            for i in 0..2 {
                let label = unique_user_label(&users, i, max);
                assert!(
                    label.chars().count() <= max,
                    "max {max} label {label:?} over cap"
                );
            }
        }
        let users = vec![user("a", "\u{202e}")];
        assert!(unique_user_label(&users, 0, 4).chars().count() <= 4);
        assert!(unique_user_label(&users, 999, 4).chars().count() <= 4);
    }

    #[test]
    fn unique_labels_disambiguate_confusable_twins() {
        // Case and homoglyph twins read identically; the
        // tree must not announce them identically.
        let users = vec![user("a", "Alice"), user("b", "alice"), user("c", "Аlice")];
        let labels: Vec<_> = (0..3).map(|i| unique_user_label(&users, i, 80)).collect();
        assert_ne!(labels[0], labels[1]);
        assert_ne!(labels[0], labels[2]);
        assert_ne!(labels[1], labels[2]);
        // Batch labels (tree path) agree and stay distinct.
        let batch = unique_user_labels(&users, &[0, 1, 2], 80);
        assert_eq!(batch, labels);
    }

    #[test]
    fn skeleton_folds_fullwidth_digits_and_circled_letters() {
        let c = LockController::new(
            vec![user("a", "User 2"), user("b", "User \u{ff12}")],
            CredentialKind::Pin,
        );
        assert!(diags(&c)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));
        let c = LockController::new(
            vec![user("a", "Alice"), user("b", "\u{24d0}lice")],
            CredentialKind::Pin,
        );
        assert!(diags(&c)
            .iter()
            .any(|d| d.code == "duplicate-display-label"));
    }

    #[test]
    fn announcement_never_has_dangling_separators() {
        let node = AccessNode {
            id: "x".into(),
            role: AccessRole::Button,
            label: "\u{202e}".into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        };
        assert_eq!(node.announcement(), "button");
    }

    #[test]
    fn diagnose_flags_parked_entry_after_unlock() {
        let mut c = LockController::new(vec![user("a", "Alice")], CredentialKind::Pin);
        for d in "1234".chars() {
            c.entry.push(d);
        }
        // Entry while locked and ready is normal.
        assert!(!diags(&c).iter().any(|d| d.code == "entry-parked"));
        c.phase = LockPhase::UnlockedDemo;
        let found = diags(&c);
        assert!(found.iter().any(|d| d.code == "entry-parked"));
        assert!(!is_healthy(&found));
        assert!(!format!("{found:?}").contains("1234"));
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    #[test]
    fn redact_before_cap_never_shows_partial_secret() {
        // Secret straddling the cap: capped-first would show
        // "note password=hunt"; redact-first shows none of it.
        let out = sanitize_redacted("note password=hunter2hunter2 end", 24);
        assert!(!out.contains("hunter"), "{out}");
        assert!(out.chars().count() <= 24, "{out}");
        // Invisible split joins during wide sanitise, then
        // the joined key is matched and redacted.
        let out = sanitize_redacted("pass\u{200b}word=hunter2", 80);
        assert_eq!(out, "password=<redacted>");
        // Value as the next word, Bearer, and URL userinfo.
        assert_eq!(
            sanitize_redacted("token: abc123 Bearer xyz789", 80),
            "token: <redacted> Bearer <redacted>"
        );
        assert_eq!(
            sanitize_redacted("see https://user:pw@host.example/x", 80),
            "see https://<redacted>@host.example/x"
        );
        // Bare words are not values: normal labels unchanged.
        for clean in ["Password entry only", "Secret Track", "Alice Token"] {
            assert_eq!(sanitize_redacted(clean, 80), clean);
            assert!(is_clean_label(clean, 80), "{clean}");
        }
        assert!(!is_clean_label("password=hunter2", 80));
    }

    #[test]
    fn shell_redactor_matches_agent_strength() {
        // Remy residuals: the shell copy used to match only
        // exact keys, leaking every shape below to the tree,
        // announcement and physical display while the agent
        // facade caught them. One canonical engine now.
        let cases: &[(&str, &str)] = &[
            ("Bearer abcdef123456", "abcdef123456"),
            ("Bearer=abcdef123456", "abcdef123456"),
            ("bearer: abcdef123456", "abcdef123456"),
            ("password hunter2", "hunter2"),
            ("password is hunter2", "hunter2"),
            ("db_password=hunter2", "hunter2"),
            ("myPassword: hunter2", "hunter2"),
            ("x-api-key: abcdef123456", "abcdef123456"),
            ("X-Api-Key=abcdef123456", "abcdef123456"),
            ("Cookie: session=abcdef123456; theme=dark", "abcdef123456"),
            ("Set-Cookie: session=abcdef123456", "abcdef123456"),
            ("passphrase = correct horse battery staple", "correct horse"),
            ("token abcdef123456", "abcdef123456"),
            ("session_token=abcdef123456", "abcdef123456"),
            ("//alice:hunter2@example.com/x", "hunter2"),
            ("alice:hunter2@example.com", "hunter2"),
            ("https://alice;hunter2@example.com/x", "hunter2"),
            ("https://example.com/cb?token=abcdef123456", "abcdef123456"),
            ("Authorization: Basic dXNlcjpodW50ZXIy", "dXNlcjpodW50ZXIy"),
            (
                "Digest username=\"alice\", response=\"0123456789abcdef\"",
                "0123456789abcdef",
            ),
            ("{\"password\": \"hunter2\"}", "hunter2"),
            ("password%3Dhunter2", "hunter2"),
            ("alice@example.com", "alice@example.com"),
            ("alice;hunter2@example.com", "hunter2"),
            ("alice|hunter2@example.com", "hunter2"),
            ("alice=hunter2@example.com", "hunter2"),
            ("/mnt/alice:hunter2@example.com", "hunter2"),
            ("//alice@example.com/x", "alice"),
            ("//alice:hunter2", "hunter2"),
            ("password=<redacted> hunter2", "hunter2"),
            ("Bearer [hidden] abcdef123456", "abcdef123456"),
            ("token=[redacted]abcdef123456", "abcdef123456"),
            ("Cookie: <redacted> session=abcdef123456", "abcdef123456"),
            ("/home/alice/.ssh/id_rsa", "/home/alice"),
        ];
        for (text, secret) in cases {
            let out = sanitize_redacted(text, 80);
            assert!(
                !out.contains(secret),
                "{text:?} -> {out:?} leaked {secret:?}"
            );
            assert!(out.contains(REDACTED), "{text:?} -> {out:?} unmarked");
            assert!(!is_clean_label(text, 80), "{text:?} judged clean");
        }
        // Cap-straddling compound/header secrets: no fragment.
        for text in [
            format!("{} db_password=hunter2hunter2", "A".repeat(56)),
            format!("{} Cookie: session=abcdef123456", "A".repeat(56)),
            format!("{} Bearer abcdef123456", "A".repeat(60)),
        ] {
            let out = sanitize_redacted(&text, 80);
            assert!(!out.contains("hunter"), "{out}");
            assert!(!out.contains("abcdef"), "{out}");
            assert!(out.chars().count() <= 80, "{out}");
        }
        // Tiny cap still judges the whole shape (wide window
        // floor): the value never reaches a 4-char label.
        let out = sanitize_redacted("password=hunter2", 4);
        assert!(!out.contains("hunt"), "{out}");
        assert!(out.chars().count() <= 4, "{out}");
    }

    #[test]
    fn shrinkage_cannot_pull_wide_boundary_fragment() {
        // Email straddling the wide cap (640 at cap 80):
        // host cut, shape unmatched, shrinkage from the
        // password redaction would expose `alice@…`.
        let text = format!("password={}, alice@example.com", "x".repeat(622));
        let out = sanitize_redacted(&text, 80);
        assert!(!out.contains("alice@"), "{out}");
        assert!(out.chars().count() <= 80, "{out}");
        // Intact secret beyond the cap but inside wide:
        // pulled in by shrinkage only in redacted form.
        let text = format!("password={} alice@example.com", "x".repeat(100));
        let out = sanitize_redacted(&text, 80);
        assert!(!out.contains("alice@example.com"), "{out}");
        // Long single-token label still shows its prefix:
        // the guard must not blank it.
        let out = sanitize_redacted(&"a".repeat(2000), 80);
        assert_eq!(out.chars().count(), 80, "{out}");
        assert!(out.starts_with("aaaa"), "{out}");
        // Idempotent re-redaction over representative shapes.
        for text in [
            "db_password=hunter2pw",
            "Cookie: session=abcdef123456",
            "Bearer abcdef123456",
            "password=<redacted>",
        ] {
            let once = sanitize_redacted(text, 80);
            assert_eq!(sanitize_redacted(&once, 80), once, "{text}");
        }
        assert!(is_clean_label("password=<redacted>", 80));
        assert!(!is_clean_label("password=[hidden]", 80));
    }

    #[test]
    fn grammar_node_ids_valid_secret_ids_not() {
        for id in [
            "status:lock",
            "user:3",
            "a11y:large-text",
            "pin:back",
            "credential",
            "unlock",
        ] {
            assert!(is_valid_node_id(id), "{id}");
        }
        for id in [
            "password:hunter2",
            "pin:1234",
            "alice@example.com",
            "token:abcdef123456",
        ] {
            assert!(!is_valid_node_id(id), "{id}");
        }
        // Internal status prose survives implicit pairing.
        for text in [
            "No auth backend; unlock fails closed",
            "unix_chkpwd auth requested but the current user is unknown",
            "MPRIS: checking session bus",
            "session locked",
        ] {
            assert_eq!(sanitize_redacted(text, 160), text, "{text}");
        }
        // Explicit forms still redact.
        assert!(!sanitize_redacted("auth=backend123", 80).contains("backend123"));
    }

    #[test]
    fn forged_node_announcement_redacts_secrets() {
        let node = AccessNode {
            id: "x".into(),
            role: AccessRole::Status,
            label: "token=abc123".into(),
            value: String::new(),
            detail: "pin: 1234".into(),
            enabled: true,
            focusable: false,
        };
        let ann = node.announcement();
        assert!(!ann.contains("abc123"), "{ann}");
        assert!(!ann.contains("1234"), "{ann}");
    }
}
