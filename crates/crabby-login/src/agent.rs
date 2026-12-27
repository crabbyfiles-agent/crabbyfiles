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
const REDACT_SCAN_CHARS: usize = 512;

/// Sanitise wide, redact secrets, *then* cap. Capping first
/// would leak the scanned prefix of a secret straddling the
/// cap; redacting first means no partial secret survives and
/// the cap only ever cuts already-safe text.
fn capped_redacted(text: &str, max_chars: usize) -> String {
    let wide = shell::sanitize_display_text(text, REDACT_SCAN_CHARS.max(max_chars));
    let mut redacted = redact_secrets(&wide);
    // The wide pass marked truncation with an ellipsis; if
    // redaction consumed it as part of a secret value, keep
    // the truncation honest instead of presenting a prefix
    // as the whole label.
    if wide.ends_with('\u{2026}') && !redacted.ends_with('\u{2026}') {
        redacted.push('\u{2026}');
    }
    shell::sanitize_display_text(&redacted, max_chars)
}

/// Fold fullwidth ASCII (`ｐａｓｓｗｏｒｄ＝`) to ASCII for
/// matching; the original characters are still emitted.
fn fold_char(c: char) -> char {
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{3000}' => ' ',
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

/// Percent-decode `%XX` at `i` (ASCII range only matters
/// for key/separator matching).
fn decode_pct(chars: &[char], i: usize) -> Option<char> {
    if chars.get(i) != Some(&'%') {
        return None;
    }
    let hi = chars.get(i + 1)?.to_digit(16)?;
    let lo = chars.get(i + 2)?.to_digit(16)?;
    char::from_u32(hi * 16 + lo)
}

/// A quote opening at `i` (raw, curly, or percent-encoded):
/// returns the closing character and the raw length.
fn quote_at(chars: &[char], i: usize) -> Option<(char, usize)> {
    match chars.get(i).copied() {
        Some('"') => Some(('"', 1)),
        Some('\'') => Some(('\'', 1)),
        Some('\u{201c}') => Some(('\u{201d}', 1)),
        Some('\u{2018}') => Some(('\u{2019}', 1)),
        _ => match decode_pct(chars, i) {
            Some('"') => Some(('"', 3)),
            Some('\'') => Some(('\'', 3)),
            _ => None,
        },
    }
}

fn quote_close_len(chars: &[char], i: usize, close: char) -> Option<usize> {
    if chars.get(i) == Some(&close) {
        Some(1)
    } else if decode_pct(chars, i) == Some(close) {
        Some(3)
    } else {
        None
    }
}

/// Skip spaces (including percent-encoded space/tab) that
/// may separate a key, its separator, and its value:
/// `password = value`, `password%20=%20value`.
fn skip_sep_spaces(chars: &[char], mut i: usize) -> usize {
    while i < chars.len() {
        let c = chars[i];
        if matches!(fold_char(c), ' ' | '\t' | '\n' | '\r')
            || matches!(decode_pct(chars, i), Some(' ' | '\t'))
        {
            i += if c == '%' { 3 } else { 1 };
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
                || matches!(decode_pct(chars, i), Some(d) if fold_char(d).is_ascii_alphanumeric() || fold_char(d) == '_')
        }
        None => false,
    }
}

/// Read the word-ish token at `start`, returning its end
/// index and a normalised spelling for matching: lowercased,
/// fullwidth-folded, percent-decoded (`pass%77ord` is
/// `password`), combining marks dropped (`pa\u{301}ssword`
/// is `password`). Sanitising already stripped zero-width
/// spoof characters before this runs.
fn read_token(chars: &[char], start: usize) -> (usize, String) {
    let mut i = start;
    let mut normalized = String::new();
    while i < chars.len() {
        let c = chars[i];
        let f = fold_char(c);
        if f.is_ascii_alphanumeric() || matches!(f, '_' | '-' | '.') {
            normalized.push(f.to_ascii_lowercase());
            i += 1;
        } else if is_combining_mark(c) {
            i += 1;
        } else if let Some(d) = decode_pct(chars, i) {
            let fd = fold_char(d);
            if fd.is_ascii_alphanumeric() || matches!(fd, '_' | '-' | '.') {
                normalized.push(fd.to_ascii_lowercase());
                i += 3;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    (i, normalized)
}

/// Is this normalised token a secret-bearing key, including
/// compound spellings (`my_password`, `x-api-key`,
/// `proxy-authorization`, `auth.token`)?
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
            | "auth"
            | "cookie"
            | "cookie2"
            | "sessionid"
            | "username"
            | "nonce"
            | "cnonce"
            | "response"
    ) {
        return true;
    }
    let segments: Vec<&str> = normalized
        .split(['-', '_', '.'])
        .filter(|s| !s.is_empty())
        .collect();
    segments.iter().any(|s| {
        matches!(
            *s,
            "password"
                | "passwd"
                | "passphrase"
                | "secret"
                | "token"
                | "credential"
                | "credentials"
                | "authorization"
                | "cookie"
                | "username"
                | "nonce"
                | "cnonce"
                | "response"
        )
    }) || segments
        .windows(2)
        .any(|w| (w[0] == "api" && w[1] == "key") || (w[0] == "private" && w[1] == "key"))
}

fn is_secret_value_char(c: char) -> bool {
    !c.is_whitespace()
        && !c.is_control()
        && !matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '<' | '>')
}

/// Consume one secret value at `*i`, appending `[redacted]`
/// (preserving surrounding quotes). Quoted values may
/// contain spaces; an unterminated quote consumes to the
/// end rather than leaking its tail. An empty value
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
        if *i > value_at {
            out.push_str(REDACTED);
        }
    }
}

/// Parse an assignment separator after a key at `p`:
/// `=`, `:`, `:=`, `=>`, percent-encoded `%3D`/`%3A`, with
/// spacing and a JSON closing quote allowed before it
/// (`"password" : "value"`, `password = value`). Returns
/// the index past the separator and whether it was a colon.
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
        match decode_pct(chars, p) {
            Some(d @ ('=' | ':')) => Some((p + 3, d == ':')),
            _ => None,
        }
    }
}

/// Redact a Digest parameter list (`username="u",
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

/// Redact secret-shaped substrings from already-sanitised
/// single-line text. Conservative by design: it would
/// rather over-redact a label than leak a credential or an
/// account identifier through the agent facade. Covers
/// key=value / key: value (spaced, quoted, percent-encoded,
/// fullwidth, two-word and `--flag` spellings), Bearer /
/// Basic / Digest schemes (standalone and after
/// `Authorization:`), whole Authorization/Cookie header
/// values, URL userinfo, bare `user:pass@host`, email
/// addresses, home-directory paths, XML secret elements,
/// PEM blocks and bare opaque tokens. Ordinary prose and
/// labels (`Password entry`, `Token Ring`) are untouched:
/// a separator or scheme shape is required.
fn redact_secrets(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        // PEM block: redact through the end of the label.
        if starts_with_at(&chars, i, "-----BEGIN") {
            out.push_str(REDACTED);
            break;
        }
        // URL userinfo: scheme://user:pass@host
        if starts_with_at(&chars, i, "://") {
            out.push_str("://");
            i += 3;
            let seg_at = i;
            while i < chars.len() && !chars[i].is_whitespace() && quote_at(&chars, i).is_none() {
                i += 1;
            }
            let segment = &chars[seg_at..i];
            let at = segment.iter().position(|&c| c == '@');
            let is_userinfo = at.is_some_and(|at| {
                at > 0 && (segment[..at].contains(&':') || !segment[..at].contains(&'/'))
            });
            if is_userinfo {
                out.push_str(REDACTED);
                out.push('@');
                i = seg_at + at.unwrap_or(0) + 1;
            } else {
                // No userinfo: rescan the segment token by
                // token so a query secret (`?token=...`)
                // is still judged instead of emitted whole.
                i = seg_at;
            }
            continue;
        }
        // Home-directory paths leak the username.
        let home_prefix = ["/home/", "/Users/", "/users/"]
            .iter()
            .find(|p| starts_with_at(&chars, i, p));
        if let Some(prefix) = home_prefix {
            out.push_str("~");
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
                s.iter()
                    .collect::<String>()
                    .to_ascii_lowercase()
                    .ends_with(":\\users\\")
            })
        {
            out.push_str("~\\");
            i += 9;
            while i < chars.len() && chars[i] != '\\' && !chars[i].is_whitespace() {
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
        // Email / account identifier: token@domain.
        if chars.get(i) == Some(&'@') && is_token_start(&chars, i + 1) {
            let (domain_end, _) = read_token(&chars, i + 1);
            out.push_str(REDACTED);
            i = domain_end;
            continue;
        }
        // XML secret element: <password attr="v">text</...>
        if is_secret_key(&normalized) && start > 0 && fold_char(chars[start - 1]) == '<' {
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
        // Two-word keys: `api key = value`, `client secret: v`.
        if matches!(
            normalized.as_str(),
            "api" | "client" | "access" | "refresh" | "private" | "auth" | "session"
        ) {
            let second_at = skip_sep_spaces(&chars, end);
            if second_at > end && is_token_start(&chars, second_at) {
                let (second_end, second) = read_token(&chars, second_at);
                let valid = matches!(
                    (normalized.as_str(), second.as_str()),
                    ("api", "key")
                        | ("client", "secret")
                        | ("access", "token")
                        | ("refresh", "token")
                        | ("private", "key")
                        | ("auth", "token")
                        | ("session", "id")
                        | ("session", "token")
                );
                if valid {
                    if let Some((sep_end, _)) = parse_separator(&chars, second_end) {
                        out.extend(&chars[start..sep_end]);
                        i = sep_end;
                        redact_value(&chars, &mut i, &mut out);
                        continue;
                    }
                }
            }
        }
        let separator = parse_separator(&chars, end);
        if is_secret_key(&normalized) {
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
                if scheme.1 == "bearer" || scheme.1 == "basic" {
                    out.extend(&chars[i..scheme.0]);
                    i = scheme.0;
                    redact_value(&chars, &mut i, &mut out);
                } else if scheme.1 == "digest" {
                    out.extend(&chars[i..scheme.0]);
                    i = scheme.0;
                    if !redact_digest_params(&chars, &mut i, &mut out) {
                        redact_value(&chars, &mut i, &mut out);
                    }
                } else if normalized
                    .split(['-', '_', '.'])
                    .any(|s| matches!(s, "authorization" | "cookie" | "cookie2"))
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
                    redact_value(&chars, &mut i, &mut out);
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
                redact_value(&chars, &mut i, &mut out);
                continue;
            }
        }
        // Standalone Bearer/Basic scheme.
        if normalized == "bearer" || normalized == "basic" {
            let mut value_at = end;
            if chars.get(value_at).is_some_and(|&c| fold_char(c) == ':') {
                value_at += 1;
            }
            let value_at = skip_sep_spaces(&chars, value_at);
            let has_value = value_at > end
                && value_at < chars.len()
                && (quote_at(&chars, value_at).is_some() || is_secret_value_char(chars[value_at]));
            if has_value {
                out.extend(&chars[start..end]);
                if chars.get(end).is_some_and(|&c| fold_char(c) == ':') {
                    out.push(chars[end]);
                    i = end + 1;
                } else {
                    i = end;
                }
                redact_value(&chars, &mut i, &mut out);
                continue;
            }
        }
        // Standalone Digest parameter list. Without a
        // parameter shape (`Digest Session`) nothing is
        // consumed and the word stands.
        if normalized == "digest" {
            out.extend(&chars[start..end]);
            i = end;
            let _ = redact_digest_params(&chars, &mut i, &mut out);
            continue;
        }
        // Bare userinfo: user:pass@host (no scheme).
        if let Some((sep_end, true)) = separator {
            let mut j = sep_end;
            while j < chars.len()
                && !matches!(chars[j], '@' | '/' | '"' | '\'')
                && !chars[j].is_whitespace()
            {
                j += 1;
            }
            if chars.get(j) == Some(&'@') && j > sep_end {
                // Whole userinfo goes: the user half is an
                // account identifier this facade must not leak.
                out.push_str(REDACTED);
                out.push('@');
                i = j + 1;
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
        // The tree sanitises and caps labels, but a
        // secret-shaped display/session name would still
        // ride through whole or straddling its cap; redact
        // every agent-visible text field on the way out.
        // (Redaction after the tree's cap is safe here: a
        // secret cut by that cap still shows its key, so
        // the partial value is consumed to the field end.)
        let mut nodes = shell::accessibility_tree(controller, locale, a11y, power, now_unix);
        for node in &mut nodes {
            node.label = capped_redacted(&node.label, shell::MAX_LABEL_CHARS);
            node.value = capped_redacted(&node.value, shell::MAX_LABEL_CHARS);
            node.detail = capped_redacted(&node.detail, shell::MAX_LABEL_CHARS * 2);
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
            diag.message = capped_redacted(&diag.message, 256);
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
