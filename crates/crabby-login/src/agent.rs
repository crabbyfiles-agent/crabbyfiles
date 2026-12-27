//! Semantic agent API: read-only, UI-free facade over greeter
//! state, following the suite pattern (explicit permissions,
//! action catalogue, audit trail) with a hard rule on top:
//! **there is no login or unlock action**. An agent may observe
//! that the greeter is up; it may never sign anyone in, submit a
//! credential, switch user/session, change language/keyboard or
//! accessibility settings, or trigger a power action. Attempts
//! are refused and audited.
//!
//! The snapshot is privacy-filtered by construction: user and
//! session *counts*, the selected display name and session name
//! (already visible on the greeter itself), locale/keyboard
//! codes, lockout state, accessibility active-count and whether
//! a power confirmation is pending. No usernames list, uids,
//! shells, home paths or credential data of any kind. Display
//! and session labels come from files other people can
//! influence, so every label this facade returns (snapshot,
//! tree, diagnostics, audit) is secret-redacted *before* its
//! length cap: a credential-shaped label (`password=...`,
//! `Authorization: Bearer ...`, a home path, an email) cannot
//! leak whole, in part across the cap, or after the cap.
//!
//! Library facade only, not a network service; see README.

use crate::model::{
    AccessibilitySettings, GreeterController, GreeterPhase, LocalePicker, PowerMenu,
};
// Tests construct PowerMenu phases directly via `super::*`.
#[cfg(test)]
use crate::model::PowerPhase;
use crate::shell::{self, AccessNode, Diagnostic};

/// Bound so refusal-spam cannot grow the audit trail without
/// limit. Oldest entries drop first and the drop is counted.
pub const MAX_AUDIT_ENTRIES: usize = 512;

/// Read grant for the agent facade. Sealed: constructed
/// only as [`AgentPermissions::denied`] or
/// [`AgentPermissions::read_only`], and an [`AgentApi`]
/// holding one can only ever narrow it
/// ([`AgentApi::revoke_read`]), never widen it. Deliberately
/// no can_control / can_login field: signing in is not a
/// permission this API can grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    can_read: bool,
}

impl AgentPermissions {
    pub fn denied() -> Self {
        Self { can_read: false }
    }
    pub fn read_only() -> Self {
        Self { can_read: true }
    }
    pub fn can_read(&self) -> bool {
        self.can_read
    }
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self::denied() // deny by default
    }
}

/// One audit record. Sealed: only [`AgentApi`] mints these,
/// so a downstream consumer cannot forge or mutate a trail
/// entry and present it as the facade's own record.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    at_unix: i64,
    action: String,
    detail: String,
    ok: bool,
}

impl AuditEntry {
    pub fn at_unix(&self) -> i64 {
        self.at_unix
    }
    pub fn action(&self) -> &str {
        &self.action
    }
    pub fn detail(&self) -> &str {
        &self.detail
    }
    pub fn ok(&self) -> bool {
        self.ok
    }
}

/// Debug carries the action and outcome only; detail text
/// never rides into logs.
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("at_unix", &self.at_unix)
            .field("action", &self.action)
            .field("ok", &self.ok)
            .finish_non_exhaustive()
    }
}

/// One catalogue entry. Sealed like [`AuditEntry`]: the
/// catalogue is the facade's statement of what is allowed,
/// not a struct callers can edit into an authorisation.
#[derive(Clone, PartialEq, Eq)]
pub struct ActionInfo {
    name: &'static str,
    description: &'static str,
    allowed: bool,
    reason: String,
}

impl ActionInfo {
    pub fn name(&self) -> &'static str {
        self.name
    }
    pub fn description(&self) -> &'static str {
        self.description
    }
    pub fn allowed(&self) -> bool {
        self.allowed
    }
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl std::fmt::Debug for ActionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionInfo")
            .field("name", &self.name)
            .field("allowed", &self.allowed)
            .finish_non_exhaustive()
    }
}

/// Privacy-filtered greeter snapshot for agents. Sealed:
/// only [`AgentApi::snapshot`] mints one, so a snapshot
/// cannot be forged or edited downstream into a claim
/// about greeter state the facade never made.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginSnapshot {
    /// True while waiting for a credential (always true outside
    /// the labelled demo flow).
    awaiting_sign_in: bool,
    user_count: usize,
    session_count: usize,
    /// Display name already shown on the greeter; no username/uid.
    selected_user: Option<String>,
    selected_session: Option<String>,
    selected_session_kind: Option<&'static str>,
    locale_code: &'static str,
    keyboard_code: &'static str,
    /// False when the picker index was forged/out of range
    /// and the code above is the fallback default, not a
    /// selection (login7).
    locale_index_valid: bool,
    keyboard_index_valid: bool,
    lockout_remaining_secs: i64,
    failed_attempts: u32,
    accessibility_active: u32,
    power_confirmation_pending: bool,
    /// True in preview/demo (length-only entry, nothing is
    /// verified or started); false only in `--greetd` mode,
    /// where secure entry is enabled and PAM/greetd own the
    /// real sign-in. Kept explicit so no consumer can
    /// mistake a preview snapshot for a real login state.
    preview_only: bool,
}

impl LoginSnapshot {
    pub fn awaiting_sign_in(&self) -> bool {
        self.awaiting_sign_in
    }
    pub fn user_count(&self) -> usize {
        self.user_count
    }
    pub fn session_count(&self) -> usize {
        self.session_count
    }
    pub fn selected_user(&self) -> Option<&str> {
        self.selected_user.as_deref()
    }
    pub fn selected_session(&self) -> Option<&str> {
        self.selected_session.as_deref()
    }
    pub fn selected_session_kind(&self) -> Option<&'static str> {
        self.selected_session_kind
    }
    pub fn locale_code(&self) -> &'static str {
        self.locale_code
    }
    pub fn keyboard_code(&self) -> &'static str {
        self.keyboard_code
    }
    pub fn locale_index_valid(&self) -> bool {
        self.locale_index_valid
    }
    pub fn keyboard_index_valid(&self) -> bool {
        self.keyboard_index_valid
    }
    pub fn lockout_remaining_secs(&self) -> i64 {
        self.lockout_remaining_secs
    }
    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }
    pub fn accessibility_active(&self) -> u32 {
        self.accessibility_active
    }
    pub fn power_confirmation_pending(&self) -> bool {
        self.power_confirmation_pending
    }
    pub fn preview_only(&self) -> bool {
        self.preview_only
    }
}

/// Debug shows counts and flags, never the selected display
/// or session labels: a snapshot in a log line must not
/// become a record of who was at the greeter.
impl std::fmt::Debug for LoginSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginSnapshot")
            .field("awaiting_sign_in", &self.awaiting_sign_in)
            .field("user_count", &self.user_count)
            .field("session_count", &self.session_count)
            .field("selected_user", &self.selected_user.is_some())
            .field("selected_session", &self.selected_session.is_some())
            .field("preview_only", &self.preview_only)
            .finish_non_exhaustive()
    }
}

const REDACTED: &str = "[redacted]";

/// How much sanitised text the redactor scans before the
/// final cap. Wider than any cap this facade applies (80
/// label / 192 audit detail) so a secret straddling the cap
/// is seen whole enough to redact, and text after a long
/// secret is judged before redaction shrinks it into view;
/// still bounded, so a hostile label cannot make redaction
/// (or the duplicate-label scan over 512 of them) unbounded.
/// The sanitiser's own raw scan bound applies before this.
/// When redaction shrinks a truncated wide window back
/// near the cap, the scan widens adaptively (bounded by
/// `REDACT_SCAN_MAX_CHARS`) so the tail that shrinkage
/// pulled into view is judged whole, not as the partial
/// fragment the first window happened to cut.
const REDACT_SCAN_CHARS: usize = 512;
const REDACT_SCAN_MAX_CHARS: usize = 4096;

/// Sanitise wide, redact secrets, *then* cap. Capping first
/// would leak the scanned prefix of a secret straddling the
/// cap; redacting first means no partial secret survives and
/// the cap only ever cuts already-safe text.
///
/// Truncation is probed (one extra sanitised character),
/// never inferred from a trailing ellipsis: an ellipsis in
/// the input is data, not proof the window cut there, and
/// a cut that lands on a space leaves no marker at all.
/// If the widest scan is still truncated and shrinkage
/// pulled its tail token into the cap window, that token
/// is dropped whole: its unseen continuation could be the
/// `@host` that makes it userinfo, the suffix that makes
/// it an opaque token, or the rest of a passphrase.
fn capped_redacted(text: &str, max_chars: usize) -> String {
    let mut scan = REDACT_SCAN_CHARS.max(max_chars);
    loop {
        let wide = shell::sanitize_display_text(text, scan);
        // Probe past the window; also treat input past the
        // sanitiser's raw scan bound (8192 chars in shell)
        // as possibly truncated even when the probe cannot
        // see past that bound either.
        let truncated = shell::sanitize_display_text(text, scan + 1).chars().count() > scan
            || text.chars().take(8193).count() > 8192;
        let mut redacted = redact_secrets(&wide);
        let redacted_len = redacted.chars().count();
        if truncated && scan < REDACT_SCAN_MAX_CHARS && redacted_len <= max_chars + 256 {
            scan = (scan * 2).min(REDACT_SCAN_MAX_CHARS);
            continue;
        }
        if truncated {
            guard_truncated_tail(
                &mut redacted,
                max_chars,
                redacted_len < wide.chars().count(),
            );
            if !redacted.ends_with('\u{2026}') {
                redacted.push('\u{2026}');
            }
        }
        return shell::sanitize_display_text(&redacted, max_chars);
    }
}

/// Drop a truncated scan's final token when it intersects
/// the cap window and could be a partial secret shape
/// (separator-bearing, key-shaped, short enough to complete
/// into an opaque/email/userinfo form) or when redaction
/// shrinkage is what pulled it into view. A long plain
/// token with no shrinkage is an ordinary long word; the
/// cap cutting it leaks no classification.
fn guard_truncated_tail(redacted: &mut String, max_chars: usize, shrank: bool) {
    let trimmed = redacted.trim_end_matches('\u{2026}');
    let Some(space) = trimmed.rfind(' ') else {
        // Single token: only guard a suspicious fragment.
        if shrank || tail_token_suspicious(trimmed) {
            redacted.clear();
        }
        return;
    };
    let tail = &trimmed[space + 1..];
    let tail_start = trimmed[..space].chars().count() + 1;
    if tail_start < max_chars && (shrank || tail_token_suspicious(tail)) {
        redacted.truncate(space);
    }
}

fn tail_token_suspicious(token: &str) -> bool {
    let token = token.trim_end_matches('\u{2026}');
    token.chars().count() <= 80
        || token.contains(['@', ':', '=', ';', '|', '/', '\\'])
        || is_secret_key(&token.to_ascii_lowercase())
}

/// A field another layer already capped (tree node text,
/// diagnostic message): its trailing ellipsis may be that
/// layer's truncation marker, and the unseen tail could
/// complete a secret shape the visible prefix only hints
/// at (`alice:hunter…` with `@host` past the cap). The
/// marker is not trusted as proof of safety: a suspicious
/// final token is dropped before redaction. Fields this
/// facade rebuilds from raw text do not need this guard.
fn capped_redacted_precapped(text: &str, max_chars: usize) -> String {
    if let Some(head) = text.strip_suffix('\u{2026}') {
        if let Some(space) = head.rfind(' ') {
            if tail_token_suspicious(&head[space + 1..]) {
                return capped_redacted(&head[..space], max_chars);
            }
        } else if tail_token_suspicious(head) {
            return capped_redacted("", max_chars);
        }
    }
    capped_redacted(text, max_chars)
}

/// Fold fullwidth ASCII (`ｐａｓｓｗｏｒｄ＝`), accented
/// Latin and Cyrillic/Greek homoglyphs to ASCII for
/// matching; the original characters are still emitted.
fn fold_char(c: char) -> char {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{3000}' => ' ',
        // Accented Latin vowels/consonants a key spelling
        // can hide behind (`pässword`).
        '\u{e0}'..='\u{e5}' | '\u{c0}'..='\u{c5}' => 'a',
        '\u{e8}'..='\u{eb}' | '\u{c8}'..='\u{cb}' => 'e',
        '\u{ec}'..='\u{ef}' | '\u{cc}'..='\u{cf}' => 'i',
        '\u{f2}'..='\u{f6}' | '\u{d2}'..='\u{d6}' | '\u{f8}' | '\u{d8}' => 'o',
        '\u{f9}'..='\u{fc}' | '\u{d9}'..='\u{dc}' => 'u',
        '\u{fd}' | '\u{ff}' | '\u{dd}' => 'y',
        '\u{f1}' | '\u{d1}' => 'n',
        '\u{e7}' | '\u{c7}' => 'c',
        // Cyrillic homoglyphs.
        '\u{430}' | '\u{410}' => 'a',
        '\u{435}' | '\u{415}' => 'e',
        '\u{43e}' | '\u{41e}' => 'o',
        '\u{440}' | '\u{420}' => 'p',
        '\u{441}' | '\u{421}' => 'c',
        '\u{445}' | '\u{425}' => 'x',
        '\u{443}' | '\u{423}' => 'y',
        '\u{456}' | '\u{406}' => 'i',
        '\u{0458}' | '\u{0408}' => 'j',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{04bb}' | '\u{04ba}' => 'h',
        // Greek homoglyphs.
        '\u{3b1}' | '\u{391}' => 'a',
        '\u{3b5}' | '\u{395}' => 'e',
        '\u{3bf}' | '\u{39f}' => 'o',
        '\u{3c1}' | '\u{3a1}' => 'p',
        '\u{3c4}' | '\u{3a4}' => 't',
        '\u{3c7}' | '\u{3a7}' => 'x',
        '\u{3bd}' | '\u{39d}' => 'v',
        '\u{3ba}' | '\u{39a}' => 'k',
        '\u{3b9}' | '\u{399}' => 'i',
        _ => c,
    }
}

fn is_combining_mark(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036f}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe20}'..='\u{fe2f}'
    )
}

/// Decode an encoded character at `i` for matching:
/// percent-encoding (repeatedly, so `password%253D` and
/// `pass%2577ord` still read as `password=`), HTML numeric
/// and common named entities (`&#61;`, `&equals;`), and
/// `\uXXXX` / `\xXX` escapes (`pass\u0077ord`). Returns
/// the decoded character and the raw length consumed.
/// Bounded layers; ASCII range only matters here.
fn decode_escape_at(chars: &[char], i: usize) -> Option<(char, usize)> {
    let mut pos = i;
    for _ in 0..4 {
        let (decoded, len) = decode_escape_once(chars, pos)?;
        if decoded == '%' {
            // Double encoding: `%253D` decodes once to the
            // text `%3D`, whose hex digits are the raw
            // characters after the first escape. Peel that
            // layer too when it spells a relevant ASCII
            // character (`%25253D` peels twice).
            let hi = chars.get(pos + len).and_then(|c| c.to_digit(16));
            let lo = chars.get(pos + len + 1).and_then(|c| c.to_digit(16));
            if let (Some(hi), Some(lo)) = (hi, lo) {
                if let Some(next) = char::from_u32(hi * 16 + lo) {
                    if next.is_ascii_alphanumeric()
                        || matches!(
                            next,
                            '%' | '='
                                | ':'
                                | '@'
                                | ' '
                                | '"'
                                | '\''
                                | '/'
                                | ';'
                                | '|'
                                | '_'
                                | '-'
                                | '.'
                                | '+'
                        )
                    {
                        if next == '%' {
                            // Synthetic percent: the next
                            // layer's hex digits follow.
                            pos += len;
                            // Re-enter with a virtual escape:
                            // treat pos as if it held `%XX`
                            // for the following pair by
                            // advancing past the pair here.
                            let hi2 = chars.get(pos + 2).and_then(|c| c.to_digit(16));
                            let lo2 = chars.get(pos + 3).and_then(|c| c.to_digit(16));
                            if let (Some(hi2), Some(lo2)) = (hi2, lo2) {
                                if let Some(final_c) = char::from_u32(hi2 * 16 + lo2) {
                                    if final_c.is_ascii() {
                                        return Some((final_c, pos + 4 - i));
                                    }
                                }
                            }
                            return Some(('%', pos + 2 - i));
                        }
                        return Some((next, pos + len + 2 - i));
                    }
                }
            }
        }
        return Some((decoded, pos + len - i));
    }
    None
}

fn decode_escape_once(chars: &[char], i: usize) -> Option<(char, usize)> {
    match chars.get(i).copied()? {
        '%' => {
            let hi = chars.get(i + 1)?.to_digit(16)?;
            let lo = chars.get(i + 2)?.to_digit(16)?;
            Some((char::from_u32(hi * 16 + lo)?, 3))
        }
        '&' => {
            // Numeric entity, decimal or hex, `;` required.
            if chars.get(i + 1) == Some(&'#') {
                let (radix, start) = if matches!(chars.get(i + 2), Some('x' | 'X')) {
                    (16, i + 3)
                } else {
                    (10, i + 2)
                };
                let mut value = 0u32;
                let mut j = start;
                while j < chars.len() && j - start < 6 {
                    let Some(d) = chars[j].to_digit(radix) else {
                        break;
                    };
                    value = value * radix + d;
                    j += 1;
                }
                if j > start && chars.get(j) == Some(&';') {
                    return Some((char::from_u32(value)?, j + 1 - i));
                }
                return None;
            }
            // Named entities that spell separators/quotes/@.
            let rest: String = chars[i + 1..].iter().take(10).collect();
            for (name, decoded) in [
                ("equals;", '='),
                ("colon;", ':'),
                ("semi;", ';'),
                ("commat;", '@'),
                ("sol;", '/'),
                ("bsol;", '\\'),
                ("vert;", '|'),
                ("quot;", '"'),
                ("apos;", '\''),
                ("amp;", '&'),
                ("lt;", '<'),
                ("gt;", '>'),
                ("percnt;", '%'),
                ("plus;", '+'),
                ("lowbar;", '_'),
                ("hyphen;", '-'),
                ("period;", '.'),
                ("lpar;", '('),
                ("rpar;", ')'),
                ("lsqb;", '['),
                ("rsqb;", ']'),
            ] {
                if rest.starts_with(name) {
                    return Some((decoded, 1 + name.len()));
                }
            }
            None
        }
        '\\' => match chars.get(i + 1).copied()? {
            'u' => {
                // \uXXXX or \u{XXXX}
                if chars.get(i + 2) == Some(&'{') {
                    let mut value = 0u32;
                    let mut j = i + 3;
                    while j < chars.len() && j - (i + 3) < 6 {
                        let Some(d) = chars[j].to_digit(16) else {
                            break;
                        };
                        value = value * 16 + d;
                        j += 1;
                    }
                    if j > i + 3 && chars.get(j) == Some(&'}') {
                        return Some((char::from_u32(value)?, j + 1 - i));
                    }
                    return None;
                }
                let mut value = 0u32;
                for k in 0..4 {
                    value = value * 16 + chars.get(i + 2 + k)?.to_digit(16)?;
                }
                Some((char::from_u32(value)?, 6))
            }
            'x' => {
                let hi = chars.get(i + 2)?.to_digit(16)?;
                let lo = chars.get(i + 3)?.to_digit(16)?;
                Some((char::from_u32(hi * 16 + lo)?, 4))
            }
            _ => None,
        },
        _ => None,
    }
}

/// The effective character at `i` (folded, or decoded when
/// encoded) and its raw length.
fn effective_char(chars: &[char], i: usize) -> Option<(char, usize)> {
    let c = *chars.get(i)?;
    if let Some((decoded, len)) = decode_escape_at(chars, i) {
        Some((fold_char(decoded), len))
    } else {
        Some((fold_char(c), 1))
    }
}

/// Match `pat` at `i` against effective characters,
/// optionally case-insensitively. Returns the raw index
/// past the match.
fn match_folded(chars: &[char], i: usize, pat: &str, case_insensitive: bool) -> Option<usize> {
    let mut pos = i;
    for p in pat.chars() {
        let (c, len) = effective_char(chars, pos)?;
        let ok = if case_insensitive {
            c.eq_ignore_ascii_case(&p)
        } else {
            c == p
        };
        if !ok {
            return None;
        }
        pos += len;
    }
    Some(pos)
}

/// A quote opening at `i` (raw, curly, or encoded):
/// returns the closing character and the raw length.
fn quote_at(chars: &[char], i: usize) -> Option<(char, usize)> {
    match chars.get(i).copied() {
        Some('"') => Some(('"', 1)),
        Some('\'') => Some(('\'', 1)),
        Some('`') => Some(('`', 1)),
        Some('\u{201c}') => Some(('\u{201d}', 1)),
        Some('\u{2018}') => Some(('\u{2019}', 1)),
        _ => match decode_escape_at(chars, i) {
            Some(('"', len)) => Some(('"', len)),
            Some(('\'', len)) => Some(('\'', len)),
            _ => None,
        },
    }
}

fn quote_close_len(chars: &[char], i: usize, close: char) -> Option<usize> {
    if chars.get(i) == Some(&close) {
        Some(1)
    } else if let Some((decoded, len)) = decode_escape_at(chars, i) {
        (decoded == close).then_some(len)
    } else {
        None
    }
}

/// Skip spaces (including encoded space/tab) that may
/// separate a key, its separator, and its value:
/// `password = value`, `password%20=%20value`.
fn skip_sep_spaces(chars: &[char], mut i: usize) -> usize {
    while i < chars.len() {
        let (c, len) = effective_char(chars, i).unwrap_or((chars[i], 1));
        if matches!(c, ' ' | '\t' | '\n' | '\r') {
            i += len;
        } else {
            break;
        }
    }
    i
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+')
}

fn is_token_start(chars: &[char], i: usize) -> bool {
    match effective_char(chars, i) {
        Some((c, _)) => c.is_ascii_alphanumeric() || c == '_',
        None => false,
    }
}

/// Read the word-ish token at `start`, returning its end
/// index and a normalised spelling for matching: lowercased,
/// fullwidth/homoglyph-folded, percent/entity/escape-decoded
/// (`pass%77ord`, `pass\u0077ord` are `password`), combining
/// marks dropped (`pa\u{301}ssword` is `password`).
/// Sanitising already stripped zero-width spoof characters
/// before this runs.
fn read_token(chars: &[char], start: usize) -> (usize, String) {
    let mut i = start;
    let mut normalized = String::new();
    while i < chars.len() {
        let c = chars[i];
        if is_combining_mark(c) {
            i += 1;
            continue;
        }
        let Some((f, len)) = effective_char(chars, i) else {
            break;
        };
        if is_token_char(f) {
            normalized.push(f.to_ascii_lowercase());
            i += len;
        } else {
            break;
        }
    }
    (i, normalized)
}

/// Is this normalised token a secret-bearing key, including
/// compound spellings with or without separators
/// (`my_password`, `myPassword`, `passwordHash`, `x-api-key`,
/// `proxy-authorization`, `auth.token`, `sessionKey`)?
/// Strong key words match as substrings of the stripped
/// token, so affixes cannot hide them; short/ambiguous
/// words (`auth`, `pin`, `pass`) must be a whole segment.
fn is_secret_key(normalized: &str) -> bool {
    let stripped: String = normalized
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if matches!(
        stripped.as_str(),
        "password"
            | "passwd"
            | "passphrase"
            | "passcode"
            | "pwd"
            | "pw"
            | "pin"
            | "otp"
            | "totp"
            | "mfa"
            | "secret"
            | "token"
            | "apikey"
            | "privatekey"
            | "credential"
            | "credentials"
            | "authorization"
            | "authentication"
            | "auth"
            | "cookie"
            | "cookie2"
            | "sessionid"
            | "username"
            | "nonce"
            | "cnonce"
            | "response"
            | "csrf"
            | "xsrf"
            | "signature"
            | "sid"
            | "2fa"
            | "uid"
            | "userid"
            | "login"
            | "account"
    ) {
        return true;
    }
    // Strong words anywhere: camelCase and affixed compounds
    // (`clientSecret`, `password2`, `bearerToken`) have no
    // separator for segment matching to find.
    if [
        "password",
        "passphrase",
        "passwd",
        "passcode",
        "secret",
        "token",
        "apikey",
        "privatekey",
        "credential",
        "authorization",
        "authentication",
        "cookie",
        "sessionid",
        "username",
        "phpsessid",
        "jsessionid",
        "sessionkey",
        "accesskey",
        "secretkey",
        "masterkey",
        "signingkey",
        "encryptionkey",
        "authkey",
        "sshkey",
    ]
    .iter()
    .any(|w| stripped.contains(w))
    {
        return true;
    }
    let segments: Vec<&str> = normalized
        .split(['-', '_', '.', '+'])
        .filter(|s| !s.is_empty())
        .collect();
    segments.iter().any(|s| {
        matches!(
            *s,
            "password"
                | "passwd"
                | "passphrase"
                | "passcode"
                | "pass"
                | "pwd"
                | "pin"
                | "otp"
                | "totp"
                | "secret"
                | "token"
                | "credential"
                | "credentials"
                | "authorization"
                | "authentication"
                | "authenticate"
                | "cookie"
                | "cookie2"
                | "username"
                | "nonce"
                | "cnonce"
                | "response"
                | "csrf"
                | "xsrf"
                | "signature"
                | "auth"
                | "sid"
                | "mfa"
                | "uid"
                | "userid"
                | "login"
                | "account"
        )
    }) || segments.windows(2).any(|w| {
        w[1] == "key"
            && matches!(
                w[0],
                "api"
                    | "private"
                    | "access"
                    | "session"
                    | "secret"
                    | "auth"
                    | "signing"
                    | "encryption"
                    | "master"
                    | "ssh"
                    | "client"
            )
            || (w[0] == "session" && w[1] == "id")
            || (w[0] == "client" && w[1] == "id")
            || (w[0] == "connect" && w[1] == "sid")
    })
}

/// Keys whose unquoted value is a phrase, not one token:
/// `passphrase: correct horse battery staple` must not
/// redact only `correct`. Continuation runs to a list
/// delimiter or the end of the label.
fn key_takes_phrase_value(normalized: &str) -> bool {
    let stripped: String = normalized
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    // Passphrase only: a password value is one token and
    // following prose (`password=<long> Alice`) is judged
    // and shown, while a passphrase is the phrase itself.
    stripped.contains("passphrase")
}

fn is_secret_value_char(c: char) -> bool {
    !c.is_whitespace()
        && !c.is_control()
        && !matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '<' | '>')
}

/// Is this consumed value just a redaction marker someone
/// planted (`[redacted]`, `<redacted>`, `***`)? A marker is
/// not trusted: a real secret parked behind it
/// (`password=[redacted] hunter2`) is still consumed.
fn is_marker_value(value: &[char]) -> bool {
    let text: String = value.iter().collect::<String>().to_ascii_lowercase();
    matches!(
        text.trim(),
        "[redacted]" | "<redacted>" | "(redacted)" | "redacted" | "***" | "xxx" | "[hidden]"
    )
}

/// After a marker value, consume one following token too:
/// the marker may be camouflage for the real secret.
fn consume_marker_follower(chars: &[char], i: &mut usize) {
    let next = skip_sep_spaces(chars, *i);
    if next > *i && next < chars.len() && is_secret_value_char(chars[next]) {
        let mut j = next;
        while j < chars.len() && is_secret_value_char(chars[j]) {
            j += 1;
        }
        *i = j;
    }
}

/// Consume one secret value at `*i`, appending `[redacted]`
/// (preserving surrounding quotes/brackets). Quoted values
/// may contain spaces; an unterminated quote consumes to
/// the end rather than leaking its tail. An empty value
/// (`password=`, `password=""`) redacts nothing.
fn redact_value(chars: &[char], i: &mut usize, out: &mut String) {
    let value_at = skip_sep_spaces(chars, *i);
    out.extend(&chars[*i..value_at]);
    *i = value_at;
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
        let marker = is_marker_value(&chars[content_at..*i]);
        if *i > content_at {
            out.push_str(REDACTED);
        }
        if let Some(clen) = quote_close_len(chars, *i, close) {
            out.extend(&chars[*i..*i + clen]);
            *i += clen;
        }
        if marker {
            consume_marker_follower(chars, i);
        }
    } else if matches!(chars.get(*i), Some('<' | '(' | '[' | '{')) {
        // Bracketed value: `password=<hunter2>`. The bracket
        // alone must not make the value read as empty.
        let open = chars[*i];
        let close = match open {
            '<' => '>',
            '(' => ')',
            '[' => ']',
            _ => '}',
        };
        let content_at = *i + 1;
        let mut j = content_at;
        while j < chars.len() && chars[j] != close && !chars[j].is_whitespace() {
            j += 1;
        }
        if chars.get(j) == Some(&close) && j > content_at {
            let marker = is_marker_value(&chars[*i..=j]);
            out.push(open);
            out.push_str(REDACTED);
            out.push(close);
            *i = j + 1;
            if marker {
                consume_marker_follower(chars, i);
            }
            return;
        }
        // Not a closed bracket value: fall through to the
        // plain token rule below.
        let value_at = *i;
        while *i < chars.len() && is_secret_value_char(chars[*i]) {
            *i += 1;
        }
        if *i > value_at {
            out.push_str(REDACTED);
        }
    } else {
        let value_at = *i;
        while *i < chars.len() && is_secret_value_char(chars[*i]) {
            *i += 1;
        }
        if *i > value_at {
            let marker = is_marker_value(&chars[value_at..*i]);
            out.push_str(REDACTED);
            if marker {
                consume_marker_follower(chars, i);
            }
        }
    }
}

/// Consume a phrase value: everything to a list delimiter
/// (`,` `;` `)` `]` `}` `|`) or the end. Quoted/bracketed
/// values keep their exact bounds via [`redact_value`].
fn redact_phrase_value(chars: &[char], i: &mut usize, out: &mut String) {
    let value_at = skip_sep_spaces(chars, *i);
    if quote_at(chars, value_at).is_some()
        || matches!(chars.get(value_at), Some('<' | '(' | '[' | '{'))
    {
        redact_value(chars, i, out);
        return;
    }
    out.extend(&chars[*i..value_at]);
    *i = value_at;
    let start = *i;
    while *i < chars.len() && !matches!(fold_char(chars[*i]), ',' | ';' | ')' | ']' | '}' | '|') {
        *i += 1;
    }
    // Trailing spaces before a delimiter are not secret.
    let mut end = *i;
    while end > start && chars[end - 1].is_whitespace() {
        end -= 1;
    }
    if end > start {
        out.push_str(REDACTED);
        out.extend(&chars[end..*i]);
    }
}

/// Parse an assignment separator after a key at `p`:
/// `=`, `:`, `:=`, `=>`, `->`, `|`, `;`, encoded/folded
/// spellings, with spacing and a JSON closing quote allowed
/// before it (`"password" : "value"`, `password = value`).
/// Returns the index past the separator and its kind.
fn parse_separator(chars: &[char], mut p: usize) -> Option<(usize, char)> {
    loop {
        p = skip_sep_spaces(chars, p);
        if let Some((_, qlen)) = quote_at(chars, p) {
            p += qlen;
        } else if fold_char(*chars.get(p).unwrap_or(&' ')) == '[' {
            // Indexed key: `password[0]=value`.
            let mut j = p + 1;
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            if j > p + 1 && chars.get(j) == Some(&']') {
                p = j + 1;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    let (f, len) = effective_char(chars, p)?;
    if matches!(f, '=' | ':' | '|' | ';') {
        let two = effective_char(chars, p + len)
            .map(|(next, _)| next)
            .is_some_and(|next| (f == ':' && next == '=') || (f == '=' && next == '>'));
        let extra = if two {
            effective_char(chars, p + len).map(|(_, l)| l).unwrap_or(1)
        } else {
            0
        };
        Some((p + len + extra, f))
    } else if f == '-' && effective_char(chars, p + len).is_some_and(|(next, _)| next == '>') {
        let extra = effective_char(chars, p + len).map(|(_, l)| l).unwrap_or(1);
        Some((p + len + extra, '-'))
    } else {
        None
    }
}

/// Redact a Digest/AWS parameter list (`username="u",
/// response="r", nonce="n", ...`): every parameter value
/// goes, whatever the parameter name. Returns false (and
/// consumes nothing) when no parameter shape follows.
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
        if matches!(chars.get(comma_at), Some(',' | ';')) {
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
                "glpat-",
                "xoxb-",
                "xoxp-",
                "xoxa-",
                "xapp-",
                "hf_",
                "npm_",
                "akia",
                "asia",
                "aiza",
                "ya29.",
            ]
            .iter()
            .any(|p| normalized.starts_with(p)))
}

/// Does this token look like a credential rather than a
/// prose word? Used where a scheme/key is followed by a
/// bare value (`Token abc123def`, `Password hunter2`):
/// ordinary labels (`Token Ring`, `Secret Garden`,
/// `Password entry`) must survive.
fn value_looks_credential(normalized: &str) -> bool {
    normalized.len() >= 12
        || (normalized.len() >= 6
            && normalized.bytes().any(|b| b.is_ascii_digit())
            && normalized.bytes().any(|b| b.is_ascii_alphabetic()))
        || (normalized.len() >= 8 && normalized.contains(['.', '-', '_', '+', '=']))
}

/// Redact secret-shaped substrings from already-sanitised
/// single-line text. Conservative by design: it would
/// rather over-redact a label than leak a credential or an
/// account identifier through the agent facade. Covers
/// key=value / key: value (spaced, quoted, bracketed,
/// percent/entity/escape-encoded, fullwidth, homoglyph,
/// camelCase and compound, two-word and `--flag`
/// spellings, phrase values for password/passphrase keys,
/// markers with a secret parked behind them), Bearer /
/// Basic / Digest / Token / Negotiate / NTLM schemes
/// (standalone and after `Authorization:`), whole
/// Authorization/Cookie/authenticate header values, URL
/// userinfo and bare `user<sep>pass@host` with any
/// separator, email addresses (encoded/`[at]` spellings
/// included), home-directory paths, XML secret elements,
/// PEM blocks and bare opaque tokens. Ordinary prose and
/// labels (`Password entry`, `Token Ring`) are untouched:
/// a separator, scheme shape, or credential-shaped value
/// is required.
fn redact_secrets(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        // PEM block: redact through the end of the label.
        if match_folded(&chars, i, "-----begin", true).is_some()
            || match_folded(&chars, i, "----- begin", true).is_some()
        {
            out.push_str(REDACTED);
            break;
        }
        // URL userinfo: scheme://user:pass@host, with the
        // scheme separator and `@` in folded/encoded form.
        if let Some(after) = match_folded(&chars, i, "://", false) {
            out.extend(&chars[i..after]);
            i = after;
            let seg_at = i;
            while i < chars.len() && !chars[i].is_whitespace() && quote_at(&chars, i).is_none() {
                i += 1;
            }
            // First effective `@` in the segment, and
            // whether a slash precedes it.
            let mut at = None;
            let mut slash_before_at = false;
            let mut sep_before_at = false;
            let mut j = seg_at;
            while j < i {
                let (c, len) = effective_char(&chars, j).unwrap_or((chars[j], 1));
                if c == '@' {
                    at = Some((j, len));
                    break;
                }
                if c == '/' {
                    slash_before_at = true;
                }
                if matches!(c, ':' | ';' | '|' | '=') {
                    sep_before_at = true;
                }
                j += len;
            }
            let is_userinfo =
                at.is_some_and(|(at, _)| at > seg_at && (sep_before_at || !slash_before_at));
            if is_userinfo {
                let (at, at_len) = at.unwrap_or((seg_at, 1));
                out.push_str(REDACTED);
                out.push('@');
                i = at + at_len;
            } else {
                // No userinfo: rescan the segment token by
                // token so a query secret (`?token=...`)
                // is still judged instead of emitted whole.
                i = seg_at;
            }
            continue;
        }
        // Home-directory paths leak the username, in any
        // folded/encoded spelling and case.
        let home_prefix = ["/home/", "/users/", "/var/home/", "/export/home/"]
            .iter()
            .find_map(|p| match_folded(&chars, i, p, true));
        if let Some(after) = home_prefix {
            out.push_str("~");
            i = after;
            while i < chars.len()
                && !matches!(effective_char(&chars, i), Some(('/' | '\\', _)))
                && !chars[i].is_whitespace()
                && quote_at(&chars, i).is_none()
            {
                i += 1;
            }
            continue;
        }
        // `~alice/...` names the account too (`~/` is own
        // home and carries no name).
        if chars[i] == '~'
            && is_token_start(&chars, i + 1)
            && (i == 0 || chars[i - 1].is_whitespace())
        {
            let (name_end, _) = read_token(&chars, i + 1);
            if matches!(effective_char(&chars, name_end), Some(('/', _))) {
                out.push('~');
                i = name_end;
                continue;
            }
        }
        if matches!(fold_char(chars[i]), 'C' | 'c')
            && (match_folded(&chars, i + 1, ":\\users\\", true).is_some()
                || match_folded(&chars, i + 1, ":/users/", true).is_some())
        {
            out.push_str("~\\");
            i += 9;
            while i < chars.len()
                && chars[i] != '\\'
                && chars[i] != '/'
                && !chars[i].is_whitespace()
            {
                i += 1;
            }
            continue;
        }
        // A percent-encoded/raw quote before a key is just
        // punctuation; emit it and let the key be judged.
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
        i = end;
        // Email / account identifier: token@domain, with
        // the `@` folded/encoded or spelled `[at]`/`(at)`.
        let at_len = match effective_char(&chars, i) {
            Some(('@', len)) => Some(len),
            _ => match_folded(&chars, i, "[at]", true)
                .or_else(|| match_folded(&chars, i, "(at)", true))
                .map(|after| after - i),
        };
        if let Some(at_len) = at_len {
            if is_token_start(&chars, i + at_len) {
                let (domain_end, _) = read_token(&chars, i + at_len);
                out.push_str(REDACTED);
                i = domain_end;
                continue;
            }
        }
        // XML secret element: <password attr="v">text</...>,
        // including unquoted attribute values.
        let prev_is_lt = start > 0
            && (fold_char(chars[start - 1]) == '<'
                || (start >= 4
                    && decode_escape_at(&chars, start - 4)
                        .is_some_and(|(d, len)| d == '<' && start - 4 + len == start)));
        if is_secret_key(&normalized) && prev_is_lt {
            out.extend(&chars[start..end]);
            let mut self_closing = false;
            while i < chars.len() && fold_char(chars[i]) != '>' {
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
                } else if fold_char(chars[i]) == '='
                    && i + 1 < chars.len()
                    && quote_at(&chars, i + 1).is_none()
                    && !chars[i + 1].is_whitespace()
                    && fold_char(chars[i + 1]) != '>'
                {
                    // Unquoted attribute value.
                    out.push(chars[i]);
                    i += 1;
                    let value_at = i;
                    while i < chars.len()
                        && !chars[i].is_whitespace()
                        && !matches!(fold_char(chars[i]), '>' | '/')
                    {
                        i += 1;
                    }
                    if i > value_at {
                        out.push_str(REDACTED);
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
        // Two-word keys: `api key = value`, `client secret: v`,
        // `pass phrase: correct horse`, `user name = alice`.
        if matches!(
            normalized.as_str(),
            "api"
                | "client"
                | "access"
                | "refresh"
                | "private"
                | "auth"
                | "session"
                | "pass"
                | "user"
                | "secret"
                | "master"
                | "signing"
                | "encryption"
                | "ssh"
                | "verification"
                | "security"
                | "recovery"
                | "backup"
                | "one-time"
        ) {
            let second_at = skip_sep_spaces(&chars, end);
            if second_at > end && is_token_start(&chars, second_at) {
                let (second_end, second) = read_token(&chars, second_at);
                let valid = matches!(
                    (normalized.as_str(), second.as_str()),
                    ("api", "key")
                        | ("client", "secret")
                        | ("access", "token")
                        | ("access", "key")
                        | ("refresh", "token")
                        | ("private", "key")
                        | ("auth", "token")
                        | ("auth", "key")
                        | ("session", "id")
                        | ("session", "token")
                        | ("session", "key")
                        | ("pass", "phrase")
                        | ("pass", "word")
                        | ("user", "name")
                        | ("secret", "key")
                        | ("master", "key")
                        | ("signing", "key")
                        | ("encryption", "key")
                        | ("ssh", "key")
                        | ("user", "id")
                        | ("verification", "code")
                        | ("security", "code")
                        | ("security", "answer")
                        | ("recovery", "code")
                        | ("backup", "code")
                        | ("one-time", "code")
                );
                if valid {
                    let phrase = matches!(
                        (normalized.as_str(), second.as_str()),
                        ("pass", "phrase") | ("pass", "word")
                    );
                    if let Some((sep_end, _)) = parse_separator(&chars, second_end) {
                        out.extend(&chars[start..sep_end]);
                        i = sep_end;
                        if phrase {
                            redact_phrase_value(&chars, &mut i, &mut out);
                        } else {
                            redact_value(&chars, &mut i, &mut out);
                        }
                        continue;
                    }
                    // `pass phrase correct horse...`: a phrase
                    // key followed by prose is the passphrase.
                    if phrase {
                        let value_at = skip_sep_spaces(&chars, second_end);
                        if value_at > second_end && value_at < chars.len() {
                            out.extend(&chars[start..second_end]);
                            i = second_end;
                            redact_phrase_value(&chars, &mut i, &mut out);
                            continue;
                        }
                    }
                }
            }
        }
        // `password hint: value`, `secret answer: value`:
        // a modifier word between key and separator does
        // not make the value safe to show.
        if is_secret_key(&normalized) {
            let second_at = skip_sep_spaces(&chars, end);
            if second_at > end && is_token_start(&chars, second_at) {
                let (second_end, second) = read_token(&chars, second_at);
                if matches!(second.as_str(), "hint" | "question" | "answer" | "code") {
                    if let Some((sep_end, _)) = parse_separator(&chars, second_end) {
                        out.extend(&chars[start..sep_end]);
                        i = sep_end;
                        if key_takes_phrase_value(&normalized) {
                            redact_phrase_value(&chars, &mut i, &mut out);
                        } else {
                            redact_value(&chars, &mut i, &mut out);
                        }
                        continue;
                    }
                }
            }
        }
        let separator = parse_separator(&chars, end);
        // `session=<cookie value>` is a cookie pair; the
        // colon form (`Session: GNOME`) is a label and the
        // bare word is not a secret key on its own.
        let session_cookie = matches!(normalized.as_str(), "session" | "user")
            && separator.is_some_and(|(_, kind)| kind == '=');
        if is_secret_key(&normalized) || session_cookie {
            if let Some((sep_end, _)) = separator {
                out.extend(&chars[start..sep_end]);
                i = sep_end;
                // `Authorization: Bearer <credential>`: the
                // scheme word is not the secret; keep it and
                // redact what follows. Same for Digest params.
                let scheme_at = skip_sep_spaces(&chars, i);
                let scheme = if is_token_start(&chars, scheme_at) {
                    read_token(&chars, scheme_at)
                } else {
                    (scheme_at, String::new())
                };
                if matches!(scheme.1.as_str(), "bearer" | "basic")
                    && normalized
                        .split(['-', '_', '.', '+'])
                        .any(|s| s == "authenticate")
                {
                    // `WWW-Authenticate: Basic realm="..."`
                    // carries parameters, not one credential
                    // token: the whole remainder goes.
                    out.extend(&chars[i..scheme.0]);
                    i = scheme.0;
                    let value_at = skip_sep_spaces(&chars, i);
                    out.extend(&chars[i..value_at]);
                    i = value_at;
                    if i < chars.len() {
                        out.push_str(REDACTED);
                        i = chars.len();
                    }
                } else if matches!(scheme.1.as_str(), "bearer" | "basic") {
                    out.extend(&chars[i..scheme.0]);
                    i = scheme.0;
                    redact_value(&chars, &mut i, &mut out);
                } else if scheme.1 == "digest" {
                    out.extend(&chars[i..scheme.0]);
                    i = scheme.0;
                    if !redact_digest_params(&chars, &mut i, &mut out) {
                        redact_value(&chars, &mut i, &mut out);
                    }
                } else if normalized == "auth"
                    || normalized.split(['-', '_', '.', '+']).any(|s| {
                        matches!(
                            s,
                            "authorization"
                                | "authentication"
                                | "authenticate"
                                | "cookie"
                                | "cookie2"
                        )
                    })
                {
                    // Whole header value: Digest params,
                    // `sessionid=...; theme=...`, Token
                    // schemes and continuations all leak
                    // under first-token redaction.
                    let value_at = skip_sep_spaces(&chars, i);
                    out.extend(&chars[i..value_at]);
                    i = value_at;
                    if i < chars.len() {
                        out.push_str(REDACTED);
                        i = chars.len();
                    }
                } else if key_takes_phrase_value(&normalized) {
                    redact_phrase_value(&chars, &mut i, &mut out);
                } else {
                    redact_value(&chars, &mut i, &mut out);
                }
                continue;
            }
            // Flag shape: `--password value` (or `-password`).
            if start >= 1
                && fold_char(chars[start - 1]) == '-'
                && end < chars.len()
                && matches!(fold_char(chars[end]), ' ' | '\t')
            {
                out.extend(&chars[start..end]);
                i = end;
                if key_takes_phrase_value(&normalized) {
                    redact_phrase_value(&chars, &mut i, &mut out);
                } else {
                    redact_value(&chars, &mut i, &mut out);
                }
                continue;
            }
            // Copula shape: `password is hunter2`,
            // `passphrase was correct horse...`.
            let copula_at = skip_sep_spaces(&chars, end);
            if copula_at > end && is_token_start(&chars, copula_at) {
                let (copula_end, copula) = read_token(&chars, copula_at);
                if matches!(copula.as_str(), "is" | "was") {
                    let value_at = skip_sep_spaces(&chars, copula_end);
                    if value_at > copula_end && value_at < chars.len() {
                        out.extend(&chars[start..copula_end]);
                        i = copula_end;
                        if key_takes_phrase_value(&normalized) {
                            redact_phrase_value(&chars, &mut i, &mut out);
                        } else {
                            redact_value(&chars, &mut i, &mut out);
                        }
                        continue;
                    }
                }
                // Bare shape: `Password hunter2`, `Token
                // abc123def` — only when the following token
                // looks like a credential, so prose labels
                // (`Password entry`, `Secret Garden`) stand.
                if value_looks_credential(&copula) {
                    out.extend(&chars[start..end]);
                    i = end;
                    if key_takes_phrase_value(&normalized) {
                        redact_phrase_value(&chars, &mut i, &mut out);
                    } else {
                        redact_value(&chars, &mut i, &mut out);
                    }
                    continue;
                }
            }
        }
        // Standalone auth schemes.
        if matches!(
            normalized.as_str(),
            "bearer"
                | "basic"
                | "token"
                | "negotiate"
                | "ntlm"
                | "oauth"
                | "ssh-rsa"
                | "ssh-ed25519"
                | "ecdsa-sha2-nistp256"
        ) {
            let mut value_at = end;
            let mut sep_len = 0;
            if let Some((c, len)) = effective_char(&chars, value_at) {
                if matches!(c, ':' | '=') {
                    sep_len = len;
                    value_at += len;
                }
            }
            let spaced_at = skip_sep_spaces(&chars, value_at);
            let has_value = (spaced_at > end || sep_len > 0)
                && spaced_at < chars.len()
                && (quote_at(&chars, spaced_at).is_some()
                    || is_secret_value_char(chars[spaced_at]));
            // `Token Ring` / `OAuth Session` are labels; the
            // ambiguous schemes need a credential-shaped
            // value. Bearer/Basic/ssh key types do not.
            let value_ok = has_value
                && (matches!(
                    normalized.as_str(),
                    "bearer" | "basic" | "ssh-rsa" | "ssh-ed25519" | "ecdsa-sha2-nistp256"
                ) || (is_token_start(&chars, spaced_at)
                    && value_looks_credential(&read_token(&chars, spaced_at).1)));
            if value_ok {
                out.extend(&chars[start..end]);
                i = end;
                redact_value(&chars, &mut i, &mut out);
                continue;
            }
        }
        // Standalone Digest / AWS / Signature parameter
        // lists, with an optional colon after the scheme.
        // Without a parameter shape (`Digest Session`)
        // nothing is consumed and the word stands.
        if matches!(
            normalized.as_str(),
            "digest" | "aws4-hmac-sha256" | "signature"
        ) {
            out.extend(&chars[start..end]);
            i = end;
            if let Some((c, len)) = effective_char(&chars, i) {
                if c == ':' {
                    out.extend(&chars[i..i + len]);
                    i += len;
                }
            }
            let _ = redact_digest_params(&chars, &mut i, &mut out);
            continue;
        }
        // Bare userinfo with any separator:
        // `user:pass@host`, `user;pass@host`,
        // `user|pass@host`, `user=pass@host`,
        // `user/pass@host`, encoded/folded spellings.
        if let Some((sep_c, sep_len)) = effective_char(&chars, end) {
            if matches!(sep_c, ':' | ';' | '|' | '=' | '/' | '\\') {
                let mut j = end + sep_len;
                let limit = (j + 160).min(chars.len());
                let mut at = None;
                while j < limit {
                    let (c, len) = effective_char(&chars, j).unwrap_or((chars[j], 1));
                    if c == '@' {
                        at = Some((j, len));
                        break;
                    }
                    if chars[j].is_whitespace()
                        || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']')
                    {
                        break;
                    }
                    j += len;
                }
                if let Some((at, at_len)) = at {
                    if at > end + sep_len && is_token_start(&chars, at + at_len) {
                        // Whole userinfo goes: the user half
                        // is an account identifier this
                        // facade must not leak.
                        out.push_str(REDACTED);
                        out.push('@');
                        i = at + at_len;
                        continue;
                    }
                }
            }
        }
        // Fused key-value: `password_hunter2`,
        // `token-abc123def`. The remainder must look like
        // a credential so `token-ring` / `secret-garden`
        // labels stand.
        let segments: Vec<&str> = normalized
            .split(['-', '_', '.', '+'])
            .filter(|seg| !seg.is_empty())
            .collect();
        if segments.len() > 1
            && is_secret_key(segments[0])
            && value_looks_credential(&segments[1..].join(""))
        {
            out.push_str(segments[0]);
            out.push_str("-[redacted]");
            continue;
        }
        // Bare base64 blob split by `/`/`+`/`=` padding:
        // one long run, not a path of short segments.
        if normalized.len() >= 16 && matches!(chars.get(end), Some('/' | '+' | '=')) {
            let mut j = start;
            while j < chars.len()
                && (chars[j].is_ascii_alphanumeric()
                    || matches!(chars[j], '+' | '/' | '=' | '-' | '_'))
            {
                j += 1;
            }
            if j - start >= 40 {
                out.push_str(REDACTED);
                i = j;
                continue;
            }
        }
        // Long mixed-case alphanumeric blob with no key.
        let raw = &chars[start..end];
        let mixed_blob = raw.len() >= 40
            && raw.iter().any(|c| c.is_ascii_uppercase())
            && raw.iter().any(|c| c.is_ascii_lowercase())
            && raw.iter().any(|c| c.is_ascii_digit())
            && raw
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        if token_is_opaque_secret(&normalized) || mixed_blob {
            out.push_str(REDACTED);
        } else {
            out.extend(&chars[start..end]);
        }
    }
    out
}

/// Replace exact identity tokens (username / session id)
/// in announcement text, bounded by non-identity
/// characters, before any cap: capping first could leave
/// a partial identity standing or cut the redaction in
/// half, and secret shrinkage could pull an identity the
/// cap had hidden back into view.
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

/// Agent-visible status detail, rebuilt from the raw
/// announcement wide: identity parenthetical and exact
/// username/session-id tokens are stripped before secret
/// redaction and before the cap, so neither the shell
/// tree's cap nor redaction shrinkage can leave a raw
/// username or session id standing in the detail.
fn announcement_for_agent(controller: &GreeterController) -> String {
    let wide = shell::sanitize_display_text(&controller.announcement, REDACT_SCAN_CHARS);
    let mut stripped = wide;
    for prefix in ["Signing in as ", "Session: "] {
        if let Some(rest) = stripped.strip_prefix(prefix) {
            if let Some(open) = rest.rfind(" (") {
                if let Some(close) = rest[open..].find(").") {
                    stripped = format!("{prefix}{}{}", &rest[..open], &rest[open + close + 1..]);
                    break;
                }
            }
        }
    }
    if let Some(user) = controller.current_user() {
        let username = shell::sanitize_display_text(&user.username, 64);
        stripped = replace_identity_token(&stripped, &username, "selected user");
    }
    if let Some(session) = controller.current_session() {
        let id = shell::sanitize_display_text(&session.id, 64);
        stripped = replace_identity_token(&stripped, &id, "selected session");
    }
    capped_redacted_precapped(&stripped, shell::MAX_LABEL_CHARS * 2)
}

/// Duplicate label with an index suffix that fits inside
/// the label cap and avoids colliding with a literal label
/// already in the tree.
fn unique_tree_label(
    base: &str,
    index: usize,
    taken: &std::collections::HashSet<String>,
) -> String {
    let disambiguate = |label: &str| {
        let suffix = format!(" ({})", index.saturating_add(1));
        let trimmed = shell::sanitize_display_text(
            label,
            shell::MAX_LABEL_CHARS.saturating_sub(suffix.len()),
        );
        format!("{trimmed}{suffix}")
    };
    let mut candidate = disambiguate(base);
    for _ in 0..16 {
        if !taken.contains(&candidate) {
            break;
        }
        candidate = disambiguate(&candidate);
    }
    candidate
}

pub struct AgentApi {
    permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

/// Debug carries counts and the grant only; audit detail
/// text never rides into logs.
impl std::fmt::Debug for AgentApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentApi")
            .field("can_read", &self.permissions.can_read())
            .field("audit_len", &self.audit.len())
            .field("audit_dropped", &self.audit_dropped)
            .finish_non_exhaustive()
    }
}

impl AgentApi {
    pub fn new(permissions: AgentPermissions) -> Self {
        Self {
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    /// Narrow the grant: read access can be revoked on a
    /// live facade, never widened. A denied facade stays
    /// denied; granting read means constructing a new one.
    pub fn revoke_read(&mut self) {
        self.permissions = AgentPermissions::denied();
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Evict the oldest successful read first
            // (login5): reads are routine and must never
            // erase refusal evidence; a refusal flood then
            // evicts only older refusals once no reads
            // remain. (The inverse policy let 512 snapshot
            // reads wipe a login refusal from the trail.)
            let pos = self.audit.iter().position(|e| e.ok()).unwrap_or(0);
            self.audit.remove(pos);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        // Monotonic, non-negative timestamps: the caller's
        // clock must not backdate a refusal behind earlier
        // entries or before the epoch.
        let at_unix = now
            .max(0)
            .max(self.audit.last().map(|e| e.at_unix).unwrap_or(0));
        self.audit.push(AuditEntry {
            at_unix,
            // Action names are caller-controlled: redact
            // before capping so a refused attempt can neither
            // bloat the audit entry nor park a secret in it,
            // whole or straddling the cap.
            action: capped_redacted(action, 64),
            // Detail likewise: it can embed caller text, and
            // 512 unbounded details would defeat the audit
            // bound (and invite log injection).
            detail: capped_redacted(&detail, 192),
            ok,
        });
    }

    /// Audit entries dropped because the trail hit its bound,
    /// or `None` without `can_read` — distinguishable from a
    /// readable trail that has dropped nothing (proof22).
    pub fn audit_dropped(&self) -> Option<usize> {
        if self.permissions.can_read() {
            Some(self.audit_dropped)
        } else {
            None
        }
    }

    /// Read the snapshot. Reads are audited like refusals
    /// (action name only, no snapshot data in the trail).
    pub fn snapshot(
        &mut self,
        controller: &GreeterController,
        locale: &LocalePicker,
        a11y: &AccessibilitySettings,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<LoginSnapshot, String> {
        if !self.permissions.can_read() {
            self.log(
                now_unix,
                "login_snapshot",
                "refused: agent may not read greeter state".into(),
                false,
            );
            return Err("permission denied: agent may not read greeter state".into());
        }
        self.log(
            now_unix,
            "login_snapshot",
            "read greeter snapshot".into(),
            true,
        );
        // Readout caps match discovery/model: past them a
        // duplicate scan cannot prove the selected label is
        // a unique target, so the snapshot selects nobody
        // (counts and `awaiting_sign_in: false` say why)
        // instead of naming a possibly wrong person/session.
        let users_oversized = controller.users.len() > 512;
        let sessions_oversized = controller.sessions.len() > 128;
        let lockout = if users_oversized {
            crate::model::LockoutState::default()
        } else {
            controller.current_lockout()
        };
        // Tree-identical disambiguation: suffix fits inside
        // the label cap instead of overflowing it.
        let disambiguate = |label: String, index: usize, dup: bool| {
            if dup {
                let suffix = format!(" ({})", index + 1);
                let base = shell::sanitize_display_text(
                    &label,
                    shell::MAX_LABEL_CHARS.saturating_sub(suffix.len()),
                );
                format!("{base}{suffix}")
            } else {
                label
            }
        };
        // Labels are secret-redacted before the cap, and
        // duplicates are judged on the redacted label: two
        // readouts differing only in a secret value are the
        // same agent-visible target and must disambiguate.
        // Empty-after-sanitising is `None`, not `Some("")`:
        // the latter reads as a selected identity.
        let selected_user = if users_oversized {
            None
        } else {
            controller.current_user().and_then(|u| {
                let label = capped_redacted(&u.display_name, shell::MAX_LABEL_CHARS);
                if label.is_empty() {
                    return None;
                }
                let dup = controller
                    .users
                    .iter()
                    .filter(|o| capped_redacted(&o.display_name, shell::MAX_LABEL_CHARS) == label)
                    .take(2)
                    .count()
                    > 1;
                Some(disambiguate(label, controller.selected_user, dup))
            })
        };
        let selected_session = if sessions_oversized {
            None
        } else {
            controller.current_session().and_then(|s| {
                let label = capped_redacted(&s.name, shell::MAX_LABEL_CHARS);
                if label.is_empty() {
                    return None;
                }
                // Duplicate by label alone, matching the
                // tree: same name in two kinds is still an
                // ambiguous label target.
                let dup = controller
                    .sessions
                    .iter()
                    .filter(|o| capped_redacted(&o.name, shell::MAX_LABEL_CHARS) == label)
                    .take(2)
                    .count()
                    > 1;
                Some(disambiguate(label, controller.selected_session, dup))
            })
        };
        // Kind only alongside a named session: a kind with
        // no label is a target claim without a target.
        let selected_session_kind = if selected_session.is_some() {
            controller.current_session().map(|s| s.kind.label())
        } else {
            None
        };
        Ok(LoginSnapshot {
            // Not "awaiting" when sign-in would be refused
            // (no user/session, family block, lockout, ...).
            // Oversized readout short-circuits here too, so
            // the snapshot never pays (or trusts) a duplicate
            // scan over a hostile readout; the model refuses
            // the same readouts, so this changes no outcome.
            awaiting_sign_in: controller.phase == GreeterPhase::Greeter
                && !users_oversized
                && !sessions_oversized
                && controller.signin_blocked_reason(now_unix).is_none(),
            user_count: controller.users.len(),
            session_count: controller.sessions.len(),
            selected_user,
            selected_session,
            selected_session_kind,
            locale_code: locale.locale().code,
            keyboard_code: locale.keyboard().code,
            locale_index_valid: locale.locale < crate::model::LOCALES.len(),
            keyboard_index_valid: locale.keyboard < crate::model::KEYBOARDS.len(),
            lockout_remaining_secs: lockout.remaining_secs(now_unix),
            failed_attempts: lockout.consecutive_failures(),
            accessibility_active: a11y.active_count(),
            power_confirmation_pending: power.confirmation_pending(now_unix),
            // Secure entry enabled is the real greetd path
            // whatever the phase says (login5): a forged
            // SignedInDemo phase in secure mode may still
            // hold a real secret and must not read preview.
            preview_only: !controller.secure_entry_enabled(),
        })
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read() {
            "allowed: read-only greeter snapshot".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let never = |what: &str| {
            format!(
                "never allowed: {what} requires the person at the keyboard and the OS authentication stack"
            )
        };
        vec![
            ActionInfo {
                name: "login_snapshot",
                description: "Read greeter state, counts and selection (privacy-filtered)",
                allowed: self.permissions.can_read(),
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "accessibility_tree",
                description: "Read the greeter accessibility/focus-order tree",
                allowed: self.permissions.can_read(),
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "diagnostics",
                description: "Read greeter validation diagnostics",
                allowed: self.permissions.can_read(),
                reason: read_reason,
            },
            ActionInfo {
                name: "login",
                description: "Sign a user in",
                allowed: false,
                reason: never("signing in"),
            },
            ActionInfo {
                name: "unlock",
                description: "Unlock a session",
                allowed: false,
                reason: never("unlocking"),
            },
            ActionInfo {
                name: "submit_credential",
                description: "Submit a password or PIN",
                allowed: false,
                reason: never("credential submission"),
            },
            ActionInfo {
                name: "switch_user",
                description: "Change the selected user",
                allowed: false,
                reason: never("user switching"),
            },
            ActionInfo {
                name: "change_session",
                description: "Change the selected desktop session",
                allowed: false,
                reason: never("session selection"),
            },
            ActionInfo {
                name: "power_action",
                description: "Sleep, restart or shut down",
                allowed: false,
                reason: never("power actions"),
            },
            ActionInfo {
                name: "change_locale_or_accessibility",
                description: "Change language, keyboard or accessibility settings",
                allowed: false,
                reason: never("greeter settings changes"),
            },
        ]
    }

    /// There is no login path. Exists so callers get a clear,
    /// audited refusal instead of a missing method to work around.
    pub fn attempt_login(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "login",
            "refused: agent API has no login action".into(),
            false,
        );
        Err("refused: the agent API cannot sign anyone in".into())
    }

    pub fn attempt_power(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "power_action",
            "refused: agent API has no power action".into(),
            false,
        );
        Err("refused: the agent API cannot trigger power actions".into())
    }

    /// Every catalogue mutation has a dedicated audited
    /// refusal, so no verb is a missing method to work
    /// around. None of these takes a target or a credential:
    /// there is nothing here to aim at the wrong user.
    pub fn attempt_unlock(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "unlock", "unlock a session")
    }

    pub fn attempt_submit_credential(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "submit_credential", "submit a credential")
    }

    pub fn attempt_switch_user(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "switch_user", "change the selected user")
    }

    pub fn attempt_change_session(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "change_session", "change the selected session")
    }

    pub fn attempt_change_locale_or_accessibility(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(
            now_unix,
            "change_locale_or_accessibility",
            "change greeter settings",
        )
    }

    fn refuse(
        &mut self,
        now_unix: i64,
        action: &'static str,
        what: &'static str,
    ) -> Result<(), String> {
        self.log(
            now_unix,
            action,
            format!("refused: agent API has no {action} action"),
            false,
        );
        Err(format!("refused: the agent API cannot {what}"))
    }

    /// Read-gated accessibility/focus-order tree. Same
    /// privacy rules as the snapshot: no usernames, uids,
    /// shells, exec lines or entry length.
    pub fn accessibility_tree(
        &mut self,
        controller: &GreeterController,
        locale: &LocalePicker,
        a11y: &AccessibilitySettings,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<Vec<AccessNode>, String> {
        if !self.permissions.can_read() {
            self.log(
                now_unix,
                "accessibility_tree",
                "refused: agent may not read greeter state".into(),
                false,
            );
            return Err("permission denied: agent may not read greeter state".into());
        }
        self.log(
            now_unix,
            "accessibility_tree",
            "read accessibility tree".into(),
            true,
        );
        // The tree sanitises and caps labels before this
        // facade sees them, and redaction after that cap
        // is NOT safe on its own: a userinfo/email/opaque
        // shape cut by the cap loses the `@`/suffix that
        // identifies it (`alice:hunter…` reads as prose),
        // and shrinkage can pull a fragment the cap hid
        // back into view. So user/session labels and the
        // status detail are rebuilt here from the raw
        // readout/announcement, redacted wide before any
        // cap; every other field goes through the
        // precapped guard, which distrusts a trailing
        // truncation ellipsis.
        let mut nodes = shell::accessibility_tree(controller, locale, a11y, power, now_unix);
        for node in &mut nodes {
            node.label = capped_redacted_precapped(&node.label, shell::MAX_LABEL_CHARS);
            node.value = capped_redacted_precapped(&node.value, shell::MAX_LABEL_CHARS);
            node.detail = capped_redacted_precapped(&node.detail, shell::MAX_LABEL_CHARS * 2);
        }
        // Rebuild user/session radio labels from raw names.
        // Duplicates are judged on the redacted label (two
        // names differing only in a secret value are the
        // same agent-visible target), with the tree's
        // fallback and index-suffix shapes preserved.
        for (prefix, is_user) in [("user:", true), ("session:", false)] {
            let mut bases: Vec<(usize, String)> = Vec::new();
            for node in &nodes {
                if let Some(index) = node
                    .id
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.parse::<usize>().ok())
                {
                    let raw = if is_user {
                        controller.users.get(index).map(|u| &u.display_name)
                    } else {
                        controller.sessions.get(index).map(|s| &s.name)
                    };
                    if let Some(raw) = raw {
                        let label = capped_redacted(raw, shell::MAX_LABEL_CHARS);
                        let label = if label.is_empty() {
                            if is_user {
                                format!("User {}", index + 1)
                            } else {
                                format!("Session {}", index + 1)
                            }
                        } else {
                            label
                        };
                        bases.push((index, label));
                    }
                }
            }
            let taken: std::collections::HashSet<String> =
                bases.iter().map(|(_, label)| label.clone()).collect();
            for node in &mut nodes {
                if let Some(index) = node
                    .id
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.parse::<usize>().ok())
                {
                    if let Some((_, base)) = bases.iter().find(|(i, _)| *i == index) {
                        let dup = bases.iter().filter(|(_, label)| label == base).count() > 1;
                        node.label = if dup {
                            unique_tree_label(base, index, &taken)
                        } else {
                            base.clone()
                        };
                    }
                }
            }
        }
        for node in &mut nodes {
            if node.id == "status:greeter" {
                node.detail = announcement_for_agent(controller);
            }
        }
        Ok(nodes)
    }

    /// Read-gated validation diagnostics (stable codes, no
    /// account identifiers in messages).
    pub fn diagnostics(
        &mut self,
        controller: &GreeterController,
        locale: &LocalePicker,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<Vec<Diagnostic>, String> {
        if !self.permissions.can_read() {
            self.log(
                now_unix,
                "diagnostics",
                "refused: agent may not read greeter state".into(),
                false,
            );
            return Err("permission denied: agent may not read greeter state".into());
        }
        self.log(now_unix, "diagnostics", "read diagnostics".into(), true);
        // Messages are static today; redact and cap anyway
        // so a future message embedding readout text cannot
        // leak a secret or grow unbounded through this API.
        let mut diags = shell::diagnose(controller, locale, power, now_unix);
        for diag in &mut diags {
            diag.message = capped_redacted_precapped(&diag.message, 256);
        }
        Ok(diags)
    }

    /// Deny-by-default dispatch for mutating verbs: every
    /// catalogue mutation — and every unknown verb — is refused
    /// and audited, with or without `confirmed`. Confirmation
    /// can never authorise signing in, switching, settings or
    /// power from this API; those need the person at the
    /// keyboard. Read verbs are not mutations and are refused
    /// here too, pointing at their dedicated methods.
    pub fn attempt_action(
        &mut self,
        action: &str,
        confirmed: bool,
        now_unix: i64,
    ) -> Result<(), String> {
        let known_read = matches!(
            action,
            "login_snapshot" | "accessibility_tree" | "diagnostics"
        );
        // Known catalogue verbs (reads and mutations) map to
        // their static names so the audit trail records what
        // was attempted; anything else is `<unknown>`. The
        // caller-controlled string itself is never embedded
        // in the audit detail or the error.
        let action_clean: &'static str = match action {
            "login_snapshot" => "login_snapshot",
            "accessibility_tree" => "accessibility_tree",
            "diagnostics" => "diagnostics",
            // Exact aliases canonicalise for the audit
            // trail; decorated or secret-bearing strings
            // ("login hunter2") stay `<unknown>` and are
            // never echoed. Case/whitespace variants are
            // unknown too: dispatch is exact-match only.
            "login" | "sign_in" | "authenticate" => "login",
            "unlock" => "unlock",
            "submit_credential" | "submit_password" | "enter_pin" | "type_password" => {
                "submit_credential"
            }
            "switch_user" | "select_user" | "change_user" => "switch_user",
            "change_session" | "select_session" => "change_session",
            "power_action" | "shutdown" | "restart" | "sleep" | "power_off" => "power_action",
            "change_locale_or_accessibility"
            | "change_language"
            | "change_keyboard"
            | "change_accessibility"
            | "toggle_accessibility" => "change_locale_or_accessibility",
            _ => "<unknown>",
        };
        let detail = if known_read && !self.permissions.can_read() {
            // Honest refusal: pointing a denied agent at the
            // dedicated method would imply it would succeed.
            format!("refused: permission denied: agent may not read greeter state ({action_clean})")
        } else if known_read {
            format!("refused: {action_clean} is a read verb; use its dedicated method")
        } else if confirmed {
            format!(
                "refused: {action_clean} is never allowed for agents, confirmation does not change that"
            )
        } else {
            format!("refused: {action_clean} is never allowed for agents")
        };
        self.log(now_unix, action_clean, detail, false);
        if known_read && !self.permissions.can_read() {
            Err("permission denied: agent may not read greeter state".into())
        } else {
            Err(format!(
                "refused: the agent API cannot perform {action_clean}"
            ))
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        if self.permissions.can_read() {
            &self.audit
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    #[test]
    fn snapshot_is_privacy_filtered_and_preview_labelled() {
        let controller = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.awaiting_sign_in() && snap.preview_only());
        assert_eq!(snap.user_count(), 3);
        assert_eq!(snap.session_count(), 3);
        assert_eq!(snap.selected_session(), Some("Crabby Shell"));
        // No username, uid, shell or exec leaks through Debug.
        let dbg = format!("{snap:?}");
        for secret in ["roshan", "1000", "/bin/bash", "crabby-shell"] {
            assert!(!dbg.contains(secret), "snapshot leaked {secret}");
        }
    }

    #[test]
    fn no_login_or_power_action_and_attempts_are_audited() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let actions = api.actions();
        assert!(actions
            .iter()
            .filter(|a| !matches!(
                a.name(),
                "login_snapshot" | "accessibility_tree" | "diagnostics"
            ))
            .all(|a| !a.allowed()));
        assert!(api.attempt_login(1_000).is_err());
        assert!(api.attempt_power(1_001).is_err());
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|e| !e.ok()));
        // Power-pending is visible as a boolean only.
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::Restart, 1_000);
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .unwrap();
        assert!(snap.power_confirmation_pending());
        // Read permission can be revoked entirely.
        let mut api = AgentApi::new(AgentPermissions::denied());
        assert!(!api.actions()[0].allowed());
        assert!(api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .is_err());
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn read_verbs_gated_and_mutations_always_refused() {
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(tree.iter().any(|n| n.id == "credential"));
        assert!(api
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_ok());
        // Confirmation never authorises a mutation.
        for action in ["login", "power_action", "switch_user", "nonsense-verb"] {
            assert!(api.attempt_action(action, true, 1_000).is_err(), "{action}");
            assert!(
                api.attempt_action(action, false, 1_000).is_err(),
                "{action}"
            );
        }
        assert!(api.attempt_action("login_snapshot", true, 1_000).is_err());
        // Read permission off: tree and diagnostics refuse too.
        let mut blind = AgentApi::new(AgentPermissions::denied());
        assert!(blind
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_err());
        assert!(blind
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_err());
    }

    #[test]
    fn hostile_action_name_cannot_bloat_or_inject_audit() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let hostile = format!("evil\n\u{202e}{}", "x".repeat(100_000));
        let err = api.attempt_action(&hostile, true, 1_000).unwrap_err();
        assert!(err.chars().count() <= 128, "error bounded: {}", err.len());
        let entry = api.audit().last().unwrap();
        assert!(entry.action().chars().count() <= 64);
        assert!(
            entry.detail().chars().count() <= 192,
            "audit detail bounded: {}",
            entry.detail().len()
        );
        assert!(!entry.detail().contains('\n') && !entry.detail().contains('\u{202e}'));
    }

    #[test]
    fn audit_trail_is_bounded_and_counted() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        for i in 0..(MAX_AUDIT_ENTRIES + 10) {
            let _ = api.attempt_login(i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), Some(10));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    #[test]
    fn proof17_expired_power_confirmation_is_not_pending() {
        // A confirmation whose deadline has passed is no
        // longer confirmable (confirm_at resets it), so
        // neither the snapshot nor diagnostics may report
        // it as still pending.
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let power = PowerMenu {
            phase: PowerPhase::Confirming(PowerAction::Restart),
            other_sessions: 0,
            confirm_deadline_unix: Some(100),
            other_sessions_at_request: Some(0),
        };
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .unwrap();
        let diags = api
            .diagnostics(&controller, &LocalePicker::default(), &power, 1_000)
            .unwrap();
        let diag_pending = diags.iter().any(|d| d.code == "power-confirmation-pending");
        assert!(
            !snap.power_confirmation_pending() && !diag_pending,
            "expired confirmation still pending: snapshot={}, diagnostics={}",
            snap.power_confirmation_pending(),
            diag_pending
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(AgentPermissions::denied());
        let _ = api.attempt_login(1_000);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.audit_dropped(), None);
    }

    #[test]
    fn default_permissions_deny_read_and_unknown_verb_not_echoed() {
        let mut api = AgentApi::new(AgentPermissions::default());
        let err = api
            .attempt_action("submit_credential hunter2", true, 1)
            .unwrap_err();
        assert!(!err.contains("hunter2"));
        let api2 = AgentApi::new(AgentPermissions::read_only());
        assert!(api2.audit().is_empty());
        let mut api3 = AgentApi::new(AgentPermissions::read_only());
        let _ = api3.attempt_action("submit_credential hunter2", true, 1);
        assert!(!api3.audit()[0].detail.contains("hunter2"));
        assert_eq!(api3.audit()[0].action, "<unknown>");
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn known_mutation_verbs_audited_by_static_name() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        for verb in [
            "login",
            "unlock",
            "submit_credential",
            "switch_user",
            "change_session",
            "power_action",
            "change_locale_or_accessibility",
        ] {
            let err = api.attempt_action(verb, true, 1_000).unwrap_err();
            assert!(err.contains(verb), "{err}");
            assert_eq!(api.audit().last().unwrap().action(), verb);
        }
        // Unknown / decorated verbs stay <unknown>, never echoed.
        let err = api
            .attempt_action("login hunter2", true, 1_000)
            .unwrap_err();
        assert!(!err.contains("hunter2"));
        assert_eq!(api.audit().last().unwrap().action(), "<unknown>");
    }

    #[test]
    fn reads_are_audited_and_preview_only_tracks_secure_entry() {
        let mut controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.preview_only());
        controller.enable_secure_entry();
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        assert!(!snap.preview_only(), "greetd mode is not preview");
        assert!(api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_002,
            )
            .is_ok());
        assert!(api
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_003
            )
            .is_ok());
        let actions: Vec<&str> = api.audit().iter().map(|e| e.action()).collect();
        assert_eq!(
            actions,
            [
                "login_snapshot",
                "login_snapshot",
                "accessibility_tree",
                "diagnostics"
            ]
        );
        assert!(api.audit().iter().all(|e| e.ok()));
        assert_eq!(api.audit_dropped(), Some(0));
        // Refused reads are audited too (visible once read
        // permission exists; here checked via the trail of a
        // blind api staying unreadable and dropped=None).
        let mut blind = AgentApi::new(AgentPermissions::denied());
        assert!(blind
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_004,
            )
            .is_err());
        assert!(blind.audit().is_empty());
        assert_eq!(blind.audit_dropped(), None);
    }
}

#[cfg(test)]
mod login5_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn login5_reads_do_not_erase_refusals() {
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_login(0);
        for i in 0..600 {
            let _ = api.snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                i,
            );
        }
        assert!(
            api.audit().iter().any(|e| !e.ok()),
            "refusal erased by reads"
        );
    }

    #[test]
    fn login5_secure_signed_in_demo_is_not_preview() {
        let mut controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        controller.enable_secure_entry();
        controller.phase = GreeterPhase::SignedInDemo;
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                0,
            )
            .unwrap();
        assert!(!snap.preview_only());
    }
}

#[cfg(test)]
mod login7_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};
    #[test]
    fn login7_snapshot_duplicates_and_forged_locale() {
        let users = vec![
            LoginUser::new("alice2", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("alice3", "Alice", 1001, "/bin/bash", "", false),
        ];
        let c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &c,
                &LocalePicker {
                    locale: 99,
                    keyboard: 99,
                },
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                100,
            )
            .unwrap();
        assert_eq!(snap.selected_user(), Some("Alice (1)"));
        assert!(!snap.locale_index_valid());
        assert!(!snap.keyboard_index_valid());
    }
}

#[cfg(test)]
mod login_depth_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, DesktopSession, LoginUser, SessionKind};

    #[test]
    fn permissions_only_narrow_and_debug_redacts() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        assert!(api.permissions().can_read());
        api.revoke_read();
        assert!(!api.permissions().can_read());
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        assert!(api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .is_err());
        // Denied stays denied; audit/action debug is minimal.
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_login(1_000);
        let entry_dbg = format!("{:?}", api.audit()[0]);
        assert!(!entry_dbg.contains("refused:"), "{entry_dbg}");
        let action_dbg = format!("{:?}", api.actions()[3]);
        assert!(action_dbg.contains("login"), "{action_dbg}");
        assert!(!action_dbg.contains("never allowed"), "{action_dbg}");
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        let snap_dbg = format!("{snap:?}");
        assert!(!snap_dbg.contains("Crabby Shell"), "{snap_dbg}");
        assert!(snap_dbg.contains("selected_session: true"), "{snap_dbg}");
    }

    #[test]
    fn audit_timestamps_monotonic_and_non_negative() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_login(-50);
        let _ = api.attempt_login(1_000);
        let _ = api.attempt_login(10);
        let times: Vec<i64> = api.audit().iter().map(|e| e.at_unix()).collect();
        assert_eq!(times, [0, 1_000, 1_000]);
    }

    #[test]
    fn dedicated_refusals_and_alias_canonicalisation() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        assert!(api.attempt_unlock(1).is_err());
        assert!(api.attempt_submit_credential(2).is_err());
        assert!(api.attempt_switch_user(3).is_err());
        assert!(api.attempt_change_session(4).is_err());
        assert!(api.attempt_change_locale_or_accessibility(5).is_err());
        let actions: Vec<&str> = api.audit().iter().map(|e| e.action()).collect();
        assert_eq!(
            actions,
            [
                "unlock",
                "submit_credential",
                "switch_user",
                "change_session",
                "change_locale_or_accessibility"
            ]
        );
        for (alias, canonical) in [
            ("sign_in", "login"),
            ("submit_password", "submit_credential"),
            ("select_user", "switch_user"),
            ("shutdown", "power_action"),
            ("change_language", "change_locale_or_accessibility"),
        ] {
            assert!(api.attempt_action(alias, true, 10).is_err());
            assert_eq!(api.audit().last().unwrap().action(), canonical, "{alias}");
        }
        // Decorated/case variants stay unknown and unechoed.
        for hostile in ["LOGIN", " login", "login hunter2", "shutdown now"] {
            let err = api.attempt_action(hostile, true, 11).unwrap_err();
            assert!(!err.contains("hunter2"), "{err}");
            assert_eq!(
                api.audit().last().unwrap().action(),
                "<unknown>",
                "{hostile}"
            );
        }
    }

    #[test]
    fn oversized_readout_selects_nobody() {
        let users: Vec<LoginUser> = (0..513)
            .map(|i| {
                LoginUser::new(
                    &format!("user{i}"),
                    "Alice",
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let controller = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(snap.user_count(), 513);
        assert_eq!(snap.selected_user(), None);
        assert!(!snap.awaiting_sign_in());
        assert_eq!(snap.failed_attempts(), 0);
        // Session side, same rule, and kind follows the label.
        let sessions: Vec<DesktopSession> = (0..129)
            .map(|i| DesktopSession {
                id: format!("session{i}"),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/gnome".into(),
                source: "/x".into(),
            })
            .collect();
        let controller = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        assert_eq!(snap.selected_session(), None);
        assert_eq!(snap.selected_session_kind(), None);
    }

    #[test]
    fn duplicate_session_label_across_kinds_disambiguated() {
        let sessions = vec![
            DesktopSession {
                id: "gnome-wayland".into(),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/a".into(),
                source: "/x".into(),
            },
            DesktopSession {
                id: "gnome-x11".into(),
                name: "GNOME".into(),
                kind: SessionKind::X11,
                exec: "/usr/bin/b".into(),
                source: "/y".into(),
            },
        ];
        let controller = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(snap.selected_session(), Some("GNOME (1)"));
        assert!(snap.selected_session_kind().is_some());
        // Empty-after-sanitising session name: no label, no kind.
        let sessions = vec![DesktopSession {
            id: "blank".into(),
            name: "\u{202e}\u{200b}".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/a".into(),
            source: "/x".into(),
        }];
        let controller = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        assert_eq!(snap.selected_session(), None);
        assert_eq!(snap.selected_session_kind(), None);
    }
}

#[cfg(test)]
mod login_depth2_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn redaction_covers_assignment_shapes() {
        for (input, secret) in [
            ("password=hunter2", "hunter2"),
            ("Alice password = hunter2 Bob", "hunter2"),
            ("password : hunter2", "hunter2"),
            ("\"password\": \"hunter two\"", "hunter"),
            ("'password' : 'hunter two'", "hunter"),
            ("password=\"hunter two\"", "hunter"),
            ("password%3Dhunter2", "hunter2"),
            ("password%3A%20hunter2", "hunter2"),
            ("%70assword=hunter2", "hunter2"),
            ("pass%77ord=hunter2", "hunter2"),
            ("%22password%22%3A%22hunter%20two%22", "hunter"),
            ("my_password=hunter2", "hunter2"),
            ("x-api-key: hunter2", "hunter2"),
            ("api key = hunter2", "hunter2"),
            ("client secret: hunter2", "hunter2"),
            ("--password hunter2", "hunter2"),
            ("pin=1234", "1234"),
            ("username=alice", "alice"),
            ("token:=hunter2", "hunter2"),
            ("secret=>hunter2", "hunter2"),
            (
                "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}hunter2",
                "hunter2",
            ),
            ("<password>hunter2</password>", "hunter2"),
            ("<password value=\"hunter2\"/>", "hunter2"),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
            assert!(
                out.contains(REDACTED) || out.contains('~'),
                "{input:?} -> {out:?}"
            );
        }
        assert_eq!(redact_secrets("password=hunter2"), "password=[redacted]");
        assert_eq!(
            redact_secrets("\"password\": \"hunter two\""),
            "\"password\": \"[redacted]\""
        );
        // Spoof-split keys are judged after sanitising.
        assert!(!capped_redacted("pass\u{200b}word=hunter2", 80).contains("hunter2"));
        assert!(!capped_redacted("pa\u{301}ssword=hunter2", 80).contains("hunter2"));
    }

    #[test]
    fn redaction_covers_auth_schemes_and_identifiers() {
        for (input, secret) in [
            ("Bearer abc.def.ghi", "abc.def"),
            ("Basic dXNlcjpwYXNz==", "dXNlcjpwYXNz"),
            ("Authorization: Bearer abc.def", "abc.def"),
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("auth: Bearer abc.def", "abc.def"),
            (
                "Digest username=\"alice\", response=\"deadbeef\", nonce=\"abc123\", qop=auth",
                "deadbeef",
            ),
            (
                "Authorization: Digest username=\"alice\", response=\"deadbeef\"",
                "alice",
            ),
            ("Cookie: sessionid=abc123; theme=dark", "abc123"),
            ("https://alice:hunter2@example.com/x", "hunter2"),
            ("https://example.com/?token=hunter2", "hunter2"),
            ("alice:hunter2@example.com", "alice"),
            ("alice@example.com", "alice"),
            ("/home/alice/Documents", "alice"),
            ("/Users/alice", "alice"),
            ("C:\\Users\\alice\\Documents", "alice"),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
            assert!(
                out.contains(REDACTED) || out.contains('~'),
                "{input:?} -> {out:?}"
            );
        }
        assert_eq!(
            redact_secrets("Authorization: Bearer abc.def"),
            "Authorization: Bearer [redacted]"
        );
        assert_eq!(redact_secrets("/home/alice/Documents"), "~/Documents");
        let digest =
            redact_secrets("Digest username=\"alice\", response=\"deadbeef\", nonce=\"abc123\"");
        assert!(
            !digest.contains("alice") && !digest.contains("abc123"),
            "{digest}"
        );
    }

    #[test]
    fn redaction_leaves_ordinary_labels_alone() {
        for label in [
            "Crabby Shell",
            "Password entry",
            "Token Ring",
            "Secret Garden",
            "English (US)",
            "Digest Session",
            "Basic",
            "password=",
            "password=\"\"",
            "Alice (1)",
            "en_US.UTF-8",
        ] {
            assert_eq!(redact_secrets(label), label, "{label:?}");
        }
    }

    #[test]
    fn redaction_before_cap_no_partial_secret() {
        // Secret value straddling the cap: no prefix leaks.
        let label = format!("{} password={}", "A".repeat(60), "hunter2".repeat(20));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("hunter"), "{out:?}");
        assert!(out.chars().count() <= 80, "{out:?}");
        // Key straddling the cap: secret past it never shows.
        let label = format!("{}password=hunter2", "A".repeat(76));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("hunter"), "{out:?}");
        assert!(out.chars().count() <= 80, "{out:?}");
        // Redaction shrinks a long secret so following text
        // is judged (and shown) instead of being capped away
        // unseen behind it.
        let label = format!("password={} Alice", "x".repeat(100));
        let out = capped_redacted(&label, 80);
        assert!(out.contains("Alice") && out.contains(REDACTED), "{out:?}");
        // Stripped-character padding cannot push a secret
        // past the scan while sanitising pulls it into view.
        let label = format!("{}password=hunter2 Alice", "\u{200b}".repeat(4_000));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("hunter"), "{out:?}");
        // Hostile length stays bounded.
        let out = capped_redacted(&"x".repeat(1_000_000), 80);
        assert!(out.chars().count() <= 80);
    }

    #[test]
    fn snapshot_tree_and_diagnostics_redact_secret_labels() {
        let users = vec![
            LoginUser::new("alice", "password=hunter2", 1000, "/bin/bash", "", false),
            LoginUser::new("bob", "password=correcthorse", 1001, "/bin/bash", "", false),
        ];
        let sessions = vec![DesktopSession {
            id: "gnome".into(),
            name: "Bearer abcdef".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome".into(),
            source: "/x".into(),
        }];
        let controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        // Differing only in the secret value: same redacted
        // label, so the duplicate suffix disambiguates.
        assert_eq!(snap.selected_user(), Some("password=[redacted] (1)"));
        assert_eq!(snap.selected_session(), Some("Bearer [redacted]"));
        let dbg = format!("{snap:?}");
        assert!(!dbg.contains("hunter2") && !dbg.contains("abcdef"), "{dbg}");
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        for node in &tree {
            for field in [&node.label, &node.value, &node.detail] {
                assert!(
                    !field.contains("hunter2")
                        && !field.contains("correcthorse")
                        && !field.contains("abcdef"),
                    "tree leaked via {field:?}"
                );
            }
        }
        let diags = api
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_002,
            )
            .unwrap();
        assert!(diags.iter().all(|d| !d.message.contains("hunter2")));
    }

    #[test]
    fn audit_and_debug_carry_no_secret_or_detail() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_action("login password=hunter2", true, 1_000);
        assert!(!api.audit()[0].detail().contains("hunter2"));
        assert!(!api.audit()[0].action().contains("hunter2"));
        let dbg = format!("{api:?}");
        assert!(dbg.contains("audit_len: 1"), "{dbg}");
        assert!(
            !dbg.contains("refused") && !dbg.contains("hunter2"),
            "{dbg}"
        );
        // The audit cap itself redacts before capping.
        assert!(!capped_redacted("login password=hunter2", 192).contains("hunter2"));
    }

    #[test]
    fn denied_read_verb_refusal_is_honest() {
        let mut blind = AgentApi::new(AgentPermissions::denied());
        let err = blind
            .attempt_action("login_snapshot", false, 1_000)
            .unwrap_err();
        assert!(err.contains("permission denied"), "{err}");
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let err = api
            .attempt_action("login_snapshot", false, 1_000)
            .unwrap_err();
        assert!(err.contains("cannot perform login_snapshot"), "{err}");
        assert!(
            api.audit()[0].detail().contains("dedicated method"),
            "{}",
            api.audit()[0].detail()
        );
    }
}

#[cfg(test)]
mod login_residual_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn residual_grammar_gaps() {
        for (input, secret) in [
            ("myPassword=hunter2x", "hunter2x"),
            ("passwordHash=hunter2x", "hunter2x"),
            ("authToken=hunter2x", "hunter2x"),
            ("apiKey=hunter2x", "hunter2x"),
            ("clientSecret=hunter2x", "hunter2x"),
            ("sessionKey=hunter2x", "hunter2x"),
            ("accessKey=hunter2x", "hunter2x"),
            ("passcode=hunter2x", "hunter2x"),
            ("csrf=hunter2x", "hunter2x"),
            ("signature=hunter2x", "hunter2x"),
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
            ("session=abc123def456; theme=dark", "abc123def456"),
            ("PHPSESSID=abc123def456", "abc123def456"),
            ("connect.sid=abc123def456", "abc123def456"),
            ("passphrase: correct horsebattery staple", "horsebattery"),
            ("password=[redacted] hunter2x", "hunter2x"),
            ("Bearer [redacted] hunter2x", "hunter2x"),
            ("password=<hunter2x>", "hunter2x"),
            ("password=<redacted> hunter2x", "hunter2x"),
            ("Password hunter2x", "hunter2x"),
            ("password is hunter2x", "hunter2x"),
            ("pass phrase: correct horsebattery", "horsebattery"),
            ("user name = alicex", "alicex"),
            ("~alicex/Documents", "alicex"),
            ("/var/home/alicex/Documents", "alicex"),
            ("C:/Users/alicex/Documents", "alicex"),
            ("<password value=hunter2x/>", "hunter2x"),
            ("Authorization: Bearer [redacted] hunter2x", "hunter2x"),
            ("user=alicex", "alicex"),
            ("uid=1000", "1000"),
            ("User Id=alicex; Password=hunter2x", "alicex"),
            ("verification code: 123456", "123456"),
            ("security answer: hunter2x", "hunter2x"),
            ("password hint: hunter2x", "hunter2x"),
            ("password[0]=hunter2x", "hunter2x"),
            ("password=`hunter2x`", "hunter2x"),
            ("password_hunter2x", "hunter2x"),
            ("----- BEGIN PRIVATE KEY ----- hunter2x", "hunter2x"),
        ] {
            let out = redact_secrets(input);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
        }
        for label in ["Token Ring", "Secret Garden", "Password entry"] {
            assert_eq!(redact_secrets(label), label, "{label:?}");
        }
        assert_eq!(capped_redacted("Alice\u{2026}", 80), "Alice\u{2026}");
        assert!(capped_redacted(&"Z".repeat(200), 80).starts_with("ZZZZ"));
    }

    #[test]
    fn residual_shrinkage_tail_guard() {
        // Long secret shrinks, pulling a userinfo whose `@`
        // sits past the wide scan window into the cap.
        let label = format!("password={} alice:hunter2x@example.com", "x".repeat(490));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("alice") && !out.contains("hunter"), "{out:?}");
        let label = format!("password={} alicex@example.com", "x".repeat(500));
        let out = capped_redacted(&label, 80);
        assert!(!out.contains("alicex"), "{out:?}");
    }

    #[test]
    fn residual_tree_redacts_before_shell_cap() {
        let display = format!("{} alice:hunter2x@example.com", "Z".repeat(66));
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
            name: format!("{} bobx@example.com", "Y".repeat(72)),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome".into(),
            source: "/x".into(),
        }];
        let mut controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        controller.announcement = format!("{} alice:hunter2x@example.com", "W".repeat(150));
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        for node in &tree {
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
        }
    }
    #[test]
    fn residual_tree_announcement_identity_and_duplicate_labels() {
        let users = vec![
            LoginUser::new("alicex", "password=hunter2x", 1000, "/bin/bash", "", false),
            LoginUser::new(
                "bobx",
                "password=correcthorsex",
                1001,
                "/bin/bash",
                "",
                false,
            ),
        ];
        let sessions = vec![DesktopSession {
            id: "gnome-secret-id".into(),
            name: "GNOME".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome".into(),
            source: "/x".into(),
        }];
        let mut controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        controller.announcement =
            "Signing in as Alice (alicex). Session: GNOME (Wayland, gnome-secret-id).".into();
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        let status = tree.iter().find(|n| n.id == "status:greeter").unwrap();
        assert!(
            !status.detail.contains("alicex") && !status.detail.contains("gnome-secret-id"),
            "{:?}",
            status.detail
        );
        // Differing only in the secret value: same redacted
        // label, disambiguated by index in the tree too.
        let labels: Vec<&str> = tree
            .iter()
            .filter(|n| n.id.starts_with("user:"))
            .map(|n| n.label.as_str())
            .collect();
        assert_eq!(
            labels,
            ["password=[redacted] (1)", "password=[redacted] (2)"]
        );
    }
}
