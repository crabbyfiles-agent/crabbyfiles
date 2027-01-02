//! Crabby classic Control Panel applets registry: a pure model
//! (no I/O, no new dependencies, no process execution) cataloguing
//! the classic Windows Control Panel / MMC applets users look for
//! by name, mapping each one honestly to its Crabby equivalent —
//! a sibling binary (`crabby-devmgr`, `crabby-services`, ...), a
//! Settings page deep-link, a collection view of this registry,
//! or an explicit not-implemented with the reason — and modelling
//! the Category / Large icons / Small icons views, search with
//! ranking, favourites/recent, a Credential Manager *metadata*
//! model (never secret values), and agent list/search/launch-plan
//! actions that are deny-by-default and always audited.
//!
//! Honesty rules, same as the sibling `settings_*.rs` modules:
//! this module decides and validates; it never spawns a process,
//! opens a window, reads a credential, or touches the filesystem.
//! [`plan_launch`] returns a shell-free argv / deep-link plan that
//! the shell integrator may execute after its own confirmation UI;
//! there is deliberately no `execute` method anywhere in this file.
//! Status values distinguish a shipped sibling binary from a
//! pure-model Settings page whose UI wiring is still pending, so
//! the catalogue can never claim coverage it does not have.
//!
//! Wiring (done in the shell): the catalogue renders as
//! registry rows under Default Apps > Control Panel, activation
//! routes through [`plan_launch`] carrying
//! `requires_confirmation` + page + anchor into the shell's
//! pending-confirm dialog (admin applets and Credential
//! Manager) and anchor scroll/focus, and [`UserState`] persists
//! in the settings file. The Category / Large icons / Small
//! icons views ([`category_view`] / [`icon_view`] /
//! [`layout_for`]) remain the layout model for a dedicated
//! Control Panel surface. See `docs/CONTROL_PANEL_APPLETS.md`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

// ------------------------------------------------------- bounded sinks
//
// Every caller/forged string that reaches an error, Debug,
// render, audit, or executor-adjacent sink goes through the
// helpers below. Judgement is bounded: only a fixed prefix
// window is ever scanned, however large the input, and a
// value that straddles the window fails closed (redacted /
// truncated with its true byte length) rather than being
// prefix-judged as benign. Credential judgement is a bounded
// generative heuristic (folded key assignments, bearer/basic
// markers, URL/bare userinfo) -- honest limits: a bare secret
// with no credential shape around it is indistinguishable
// from a benign slug and is not claimed detected; such values
// must never be placed in these fields by the integrator.

/// Longest search query judged; longer queries match nothing
/// rather than being truncated into a different query.
pub const MAX_SEARCH_QUERY_CHARS: usize = 256;
/// Aggregate budget for one saved-state text: complete lines
/// inside the budget are judged, the rest is ignored.
pub const MAX_STATE_BYTES: usize = 64 * 1024;
pub const MAX_STATE_LINES: usize = 4096;
/// Credential metadata entries held at once.
pub const MAX_CREDENTIAL_ENTRIES: usize = 1024;
/// In-memory audit entries kept; older entries are pruned in
/// halves so a flood of agent calls cannot grow memory or
/// turn pruning quadratic. The integrator persists/drains.
pub const MAX_AUDIT_ENTRIES: usize = 4096;
const MAX_SCAN_ENTRIES: usize = 4096;
const MAX_USERNAME_HINT_CHARS: usize = 254;
const MAX_STATE_LINE_BYTES: usize = 256;

/// Unicode general category Cf (format) characters, by range:
/// bidi controls/isolates, zero-width joiners/spaces, word
/// joiner, soft hyphen, tag characters, and script-specific
/// format marks. Invisible or text-reordering, so they have
/// no place in an identity, label, config key, or target.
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

/// The whole invisible / default-ignorable class, judged
/// alike wherever it sits: Cf format/bidi characters,
/// variation selectors, tag characters, Hangul and other
/// alphanumeric fillers (U+115F, U+1160, U+3164, U+FFA0),
/// Braille blank, Khmer inherent aq/aa, combining grapheme
/// joiner, Mongolian free variation selectors, unassigned
/// Specials, the whole U+E0000..=U+E0FFF block, object
/// replacement, and the Zl/Zp separators. Several are
/// alphanumeric, so an alphanumeric check alone would treat
/// an invisible-only spelling as a real identity.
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
            | '\u{fff0}'..='\u{fff8}'
            | '\u{fffc}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{0610}'..='\u{061a}'
        | '\u{064b}'..='\u{065f}' | '\u{0670}'
        | '\u{06d6}'..='\u{06dc}' | '\u{0e31}'
        | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
        | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
}

/// One folded character, or `None` for a scan drop
/// (invisible/control/combining/separator material).
/// Fullwidth, circled, accented, and common Cyrillic/Greek
/// lookalike forms fold to their ASCII base so a respelling
/// judges like its literal twin for duplicate, config-key,
/// and credential judgement. The stored spelling is never
/// rewritten by folding; folded forms only ever restrict.
fn fold_char(c: char, leet: bool) -> Option<char> {
    if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
        return None;
    }
    if leet {
        match c {
            '0' => return Some('o'),
            '1' => return Some('i'),
            '3' => return Some('e'),
            '4' | '@' => return Some('a'),
            '5' | '$' => return Some('s'),
            '7' => return Some('t'),
            _ => {}
        }
    }
    let mapped = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{24b6}'..='\u{24cf}' => char::from_u32(c as u32 - 0x24b6 + u32::from(b'a')).unwrap_or(c),
        '\u{24d0}'..='\u{24e9}' => char::from_u32(c as u32 - 0x24d0 + u32::from(b'a')).unwrap_or(c),
        '\u{24ea}' => '0',
        '\u{2460}'..='\u{2468}' => char::from_u32(c as u32 - 0x2460 + u32::from(b'1')).unwrap_or(c),
        '\u{0430}' | '\u{03b1}' | '\u{0410}' | '\u{0391}' => 'a',
        '\u{0435}' | '\u{03b5}' | '\u{0415}' | '\u{0395}' => 'e',
        '\u{043e}' | '\u{03bf}' | '\u{041e}' | '\u{039f}' => 'o',
        '\u{0440}' | '\u{03c1}' | '\u{0420}' | '\u{03a1}' => 'p',
        '\u{0441}' | '\u{0421}' => 'c',
        '\u{0445}' | '\u{03c7}' | '\u{0425}' | '\u{03a7}' => 'x',
        '\u{0443}' | '\u{0423}' => 'y',
        '\u{0456}' | '\u{0458}' | '\u{0406}' | '\u{0408}' => 'i',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{04bb}' | '\u{041d}' | '\u{0397}' => 'h',
        '\u{043a}' | '\u{041a}' | '\u{039a}' => 'k',
        '\u{043c}' | '\u{041c}' | '\u{039c}' => 'm',
        '\u{0442}' | '\u{0422}' | '\u{03a4}' => 't',
        '\u{0432}' | '\u{0412}' | '\u{0392}' => 'b',
        '\u{0433}' | '\u{0413}' => 'r',
        '\u{0434}' | '\u{0414}' => 'd',
        '\u{0437}' | '\u{0417}' => '3',
        '\u{043b}' | '\u{041b}' => 'n',
        '\u{043f}' | '\u{041f}' => 'n',
        '\u{0444}' | '\u{0424}' => 'o',
        '\u{0446}' | '\u{0426}' => 'u',
        '\u{0447}' | '\u{0427}' => '4',
        '\u{0448}' | '\u{0428}' => 'w',
        '\u{0449}' | '\u{0429}' => 'w',
        '\u{044a}' | '\u{042a}' => 'b',
        '\u{044b}' | '\u{042b}' => 'b',
        '\u{044c}' | '\u{042c}' => 'b',
        '\u{044d}' | '\u{042d}' => 'e',
        '\u{044e}' | '\u{042e}' => 'o',
        '\u{044f}' | '\u{042f}' => 'r',
        '\u{0396}' => 'z',
        '\u{0399}' => 'i',
        '\u{039d}' => 'n',
        '\u{00e0}'..='\u{00e5}' | '\u{00c0}'..='\u{00c5}' | '\u{00e6}' | '\u{00c6}' => 'a',
        '\u{00e8}'..='\u{00eb}' | '\u{00c8}'..='\u{00cb}' => 'e',
        '\u{00ec}'..='\u{00ef}' | '\u{00cc}'..='\u{00cf}' | '\u{0131}' => 'i',
        '\u{00f2}'..='\u{00f6}' | '\u{00d2}'..='\u{00d6}' | '\u{00f8}' | '\u{00d8}' => 'o',
        '\u{00f9}'..='\u{00fc}' | '\u{00d9}'..='\u{00dc}' => 'u',
        '\u{00fd}' | '\u{00ff}' | '\u{00dd}' => 'y',
        '\u{00f1}' | '\u{00d1}' => 'n',
        '\u{00e7}' | '\u{00c7}' => 'c',
        '\u{00df}' => 's',
        _ => c,
    };
    if mapped.is_ascii_alphanumeric() {
        Some(mapped.to_ascii_lowercase())
    } else {
        None
    }
}

/// Folded form with a cap on folded output. Raw length is
/// judged first, so a flood is never folded whole; scan
/// drops (invisible padding, separators) do not count
/// toward the output cap within that raw bound.
fn folded_key(text: &str, max_out: usize) -> Option<String> {
    if text.len() > 1024 {
        return None;
    }
    let mut out = String::new();
    for c in text.chars() {
        if let Some(mapped) = fold_char(c, false) {
            if out.len() >= max_out {
                return None;
            }
            out.push(mapped);
        }
    }
    Some(out)
}

const CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pwd",
    "secret",
    "secretkey",
    "clientsecret",
    "token",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "apikey",
    "accesskey",
    "privatekey",
    "recoverykey",
    "encryptionkey",
    "signingkey",
    "credential",
    "credentials",
    "authorization",
    "auth",
    "session",
    "sessionid",
    "cookie",
    "otp",
    "totp",
    "pin",
    "securitycode",
];

/// Words that make a credential key a topic, not a value:
/// "password settings" stands exact, "password hunter2"
/// does not.
const CREDENTIAL_TOPIC_WORDS: &[&str] = &[
    "settings",
    "setting",
    "manager",
    "management",
    "policy",
    "policies",
    "expired",
    "expiry",
    "reset",
    "recovery",
    "change",
    "changed",
    "required",
    "prompt",
    "field",
    "fields",
    "length",
    "strength",
    "history",
    "count",
    "status",
    "enabled",
    "disabled",
    "options",
    "option",
    "page",
    "help",
    "santa",
    "question",
    "questions",
    "hint",
    "hints",
    "entry",
    "entries",
    "store",
    "vault",
    "type",
    "types",
    "mode",
    "check",
    "validation",
    "rules",
    "rule",
];

fn value_end(text: &str, start: usize) -> usize {
    let mut end = start;
    for (off, c) in text[start..].char_indices() {
        if c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | '&' | '"' | '\'' | '<' | '>' | ')' | ']' | '}' | '|'
            )
        {
            break;
        }
        end = start + off + c.len_utf8();
    }
    end
}

/// Redact credential-shaped material in an already
/// window-bounded, invisible/control-sanitized string.
/// `truncated` says more input follows the window, so an
/// unterminated authority/value at the window end is
/// redacted whole rather than emitted in part.
fn redact_credentials_window(text: &str, truncated: bool) -> String {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    // URL userinfo and bare user:pass@host.
    let mut search_from = 0usize;
    while let Some(rel) = text[search_from..].find("://") {
        let auth_start = search_from + rel + 3;
        let auth_end = text[auth_start..]
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>')
            })
            .map(|i| auth_start + i)
            .unwrap_or(text.len());
        let authority = &text[auth_start..auth_end];
        if let Some(at) = authority.rfind('@') {
            if at > 0 {
                ranges.push((auth_start, auth_start + at));
            }
        } else if truncated && auth_end == text.len() && authority.contains(':') {
            ranges.push((auth_start, auth_end));
        }
        search_from = auth_end.max(auth_start);
        if search_from >= text.len() {
            break;
        }
    }
    for (at, _) in text.match_indices('@') {
        let start = text[..at]
            .rfind(|c: char| {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '<' | '(' | '[' | '{' | ';' | ',' | '=')
            })
            .map(|i| i + 1)
            .unwrap_or(0);
        let before = &text[start..at];
        if before.contains("://") {
            continue;
        }
        if let Some(colon) = before.find(':') {
            let (user, pass) = (&before[..colon], &before[colon + 1..]);
            let scheme_like = matches!(
                folded_key(user, 16).as_deref(),
                Some("mailto" | "tel" | "sip" | "sips")
            ) && !pass.contains(':');
            if !scheme_like && user.chars().any(|c| c.is_alphanumeric()) && !pass.is_empty() {
                ranges.push((start, at));
            }
        }
    }
    // Word tokens for key-assignment and bearer/basic forms.
    let mut tokens: Vec<(usize, usize, String)> = Vec::new();
    let mut tok_start: Option<usize> = None;
    for (i, c) in text.char_indices() {
        let word = c.is_alphanumeric() || matches!(c, '_' | '-' | '@' | '$');
        if word && tok_start.is_none() {
            tok_start = Some(i);
        } else if !word {
            if let Some(start) = tok_start.take() {
                let folded: String = text[start..i]
                    .chars()
                    .filter_map(|c| fold_char(c, true))
                    .collect();
                tokens.push((start, i, folded));
            }
        }
    }
    if let Some(start) = tok_start {
        let folded: String = text[start..]
            .chars()
            .filter_map(|c| fold_char(c, true))
            .collect();
        tokens.push((start, text.len(), folded));
    }
    for i in 0..tokens.len() {
        // Bearer / Basic marker.
        if matches!(tokens[i].2.as_str(), "bearer" | "basic") {
            if let Some(next) = tokens.get(i + 1) {
                let gap = &text[tokens[i].1..next.0];
                if gap.chars().all(|c| c.is_whitespace() || c == ':')
                    && !CREDENTIAL_TOPIC_WORDS.contains(&next.2.as_str())
                {
                    ranges.push((next.0, value_end(text, next.0)));
                }
            }
            continue;
        }
        // Credential key, possibly split across words
        // ("pass word", "api key", "client secret").
        let mut joined = String::new();
        for j in i..tokens.len().min(i + 3) {
            if j > i {
                let gap = &text[tokens[j - 1].1..tokens[j].0];
                if !gap.chars().all(|c| c.is_whitespace()) {
                    break;
                }
            }
            joined.push_str(&tokens[j].2);
            if joined.len() > 24 {
                break;
            }
            if !CREDENTIAL_KEYS.contains(&joined.as_str()) {
                continue;
            }
            let after = tokens[j].1;
            let rest = &text[after..];
            let skipped = rest.len()
                - rest
                    .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                    .len();
            let mut pos = after + skipped;
            let assignment = matches!(text[pos..].chars().next(), Some(':' | '='));
            if assignment {
                pos += 1;
                let rest = &text[pos..];
                pos += rest.len()
                    - rest
                        .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''))
                        .len();
            }
            if pos >= text.len() {
                break;
            }
            // A following word that is only a topic keeps
            // the phrase exact unless an explicit
            // assignment separator was present.
            if !assignment {
                if let Some(next) = tokens.get(j + 1) {
                    if next.0 == pos && CREDENTIAL_TOPIC_WORDS.contains(&next.2.as_str()) {
                        break;
                    }
                } else {
                    break;
                }
                // Bare juxtaposition only counts when the
                // gap is whitespace (not sentence
                // punctuation ending a topic phrase).
                if !text[after..pos].chars().all(|c| c.is_whitespace()) {
                    break;
                }
            }
            let end = value_end(text, pos);
            if end > pos {
                // `authorization: Bearer x` -- the marker
                // handling above redacts x; redacting the
                // marker word too is equally safe.
                ranges.push((pos, end));
            }
            break;
        }
    }
    if ranges.is_empty() {
        return text.to_string();
    }
    ranges.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end) in ranges {
        if end <= cursor {
            continue;
        }
        let start = start.max(cursor);
        out.push_str(&text[cursor..start]);
        out.push_str("***");
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Whether `text` carries credential-shaped material under
/// the bounded judgement above. Judged on a bounded window;
/// callers cap length first where exactness matters.
fn credential_looking(text: &str) -> bool {
    let window: String = text
        .chars()
        .take(4096)
        .filter(|c| !is_invisible_char(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    redact_credentials_window(&window, text.chars().take(4097).count() > 4096) != window
}

/// Render at most `max_chars` clean chars for any echo sink
/// (Display, Debug, refusal text, plan description, audit
/// detail). Benign in-cap text with no control/invisible/
/// credential material is exact. Anything else keeps a
/// sanitized, credential-redacted head plus the true byte
/// length, so a truncated/sanitized spelling never collides
/// silently with a benign one. Only a bounded prefix window
/// is scanned, however large the forged input, and
/// invisible padding does not count toward that window, so
/// padding cannot push a credential shape past judgement
/// while still being emitted.
fn bounded_render(text: &str, max_chars: usize) -> String {
    let mut window = String::new();
    let mut counted = 0usize;
    let mut scanned = 0usize;
    let mut had_forbidden = false;
    let mut window_truncated = false;
    for c in text.chars() {
        scanned += 1;
        if scanned > 16384 || counted > 1024 {
            window_truncated = true;
            break;
        }
        if is_invisible_char(c) {
            had_forbidden = true;
            continue;
        }
        if c.is_control() {
            had_forbidden = true;
            window.push(' ');
            counted += 1;
            continue;
        }
        window.push(c);
        counted += 1;
    }
    if window.len() < text.len() && !had_forbidden {
        window_truncated = true;
    }
    let clean = redact_credentials_window(&window, window_truncated);
    if !had_forbidden
        && !window_truncated
        && text.chars().take(max_chars + 1).count() <= max_chars
        && clean == text
    {
        return text.to_string();
    }
    let head: String = clean.chars().take(max_chars).collect();
    let head_truncated = clean.chars().take(max_chars + 1).count() > max_chars;
    if !had_forbidden && !window_truncated && !head_truncated {
        // Only credential redaction changed the text.
        return clean;
    }
    format!("{head}...({} bytes)", text.len())
}

/// Bound a hostile string before echoing it in a message:
/// at most 64 clean chars, credential-redacted, with the
/// true byte length when truncated or sanitized.
pub fn bounded_echo(text: &str) -> String {
    bounded_render(text, 64)
}

/// Bounded `; `-join for error lists: at most eight bounded
/// entries plus the true total, however large a forged vec.
fn bounded_join(items: &[String]) -> String {
    let mut parts: Vec<String> = items
        .iter()
        .take(8)
        .map(|item| bounded_render(item, 64))
        .collect();
    if items.len() > 8 {
        parts.push(format!("...({} total)", items.len()));
    }
    parts.join("; ")
}

fn bounded_debug_strings<'a>(
    items: impl IntoIterator<Item = &'a str>,
    total: usize,
) -> Vec<String> {
    let mut out: Vec<String> = items
        .into_iter()
        .take(8)
        .map(|item| bounded_render(item, 64))
        .collect();
    if total > 8 {
        out.push(format!("...({total} total)"));
    }
    out
}

/// Identity stored in an error: benign short ids exact,
/// anything else bounded/redacted so the error value itself
/// (and its Debug) cannot carry a flood or a secret.
fn bounded_id(id: &str) -> String {
    bounded_render(id, 64)
}

// ---------------------------------------------------------------- errors

#[derive(Clone, PartialEq, Eq)]
pub enum AppletsError {
    UnknownApplet(String),
    /// Caller tried to add arguments / a program the registry did
    /// not itself produce. Launch plans are registry-authored only.
    UnsafeLaunch(String),
    /// Applet exists but has no Crabby equivalent yet.
    NotImplemented {
        applet: String,
        reason: String,
    },
    InvalidCredentialMeta(String),
    DuplicateCredential(String),
    CredentialNotFound(String),
    InvalidState(String),
    AgentDenied {
        action: AgentAction,
        decision: AgentDecision,
    },
    InvalidAgentConfig(Vec<String>),
}

impl fmt::Debug for AppletsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppletsError::UnknownApplet(id) => f
                .debug_tuple("UnknownApplet")
                .field(&bounded_render(id, 64))
                .finish(),
            AppletsError::UnsafeLaunch(why) => f
                .debug_tuple("UnsafeLaunch")
                .field(&bounded_render(why, 128))
                .finish(),
            AppletsError::NotImplemented { applet, reason } => f
                .debug_struct("NotImplemented")
                .field("applet", &bounded_render(applet, 64))
                .field("reason", &bounded_render(reason, 128))
                .finish(),
            AppletsError::InvalidCredentialMeta(why) => f
                .debug_tuple("InvalidCredentialMeta")
                .field(&bounded_render(why, 128))
                .finish(),
            AppletsError::DuplicateCredential(id) => f
                .debug_tuple("DuplicateCredential")
                .field(&bounded_render(id, 64))
                .finish(),
            AppletsError::CredentialNotFound(id) => f
                .debug_tuple("CredentialNotFound")
                .field(&bounded_render(id, 64))
                .finish(),
            AppletsError::InvalidState(why) => f
                .debug_tuple("InvalidState")
                .field(&bounded_render(why, 128))
                .finish(),
            AppletsError::AgentDenied { action, decision } => f
                .debug_struct("AgentDenied")
                .field("action", action)
                .field("decision", decision)
                .finish(),
            AppletsError::InvalidAgentConfig(errs) => f
                .debug_tuple("InvalidAgentConfig")
                .field(&bounded_debug_strings(
                    errs.iter().map(|e| e.as_str()),
                    errs.len(),
                ))
                .finish(),
        }
    }
}

impl fmt::Display for AppletsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppletsError::UnknownApplet(id) => {
                write!(f, "unknown applet: {:?}", bounded_render(id, 64))
            }
            AppletsError::UnsafeLaunch(why) => {
                write!(f, "refused launch plan: {}", bounded_render(why, 128))
            }
            AppletsError::NotImplemented { applet, reason } => write!(
                f,
                "{:?} has no Crabby equivalent yet: {}",
                bounded_render(applet, 64),
                bounded_render(reason, 128)
            ),
            AppletsError::InvalidCredentialMeta(why) => {
                write!(
                    f,
                    "invalid credential metadata: {}",
                    bounded_render(why, 128)
                )
            }
            AppletsError::DuplicateCredential(id) => write!(
                f,
                "credential entry already exists: {:?}",
                bounded_render(id, 64)
            ),
            AppletsError::CredentialNotFound(id) => write!(
                f,
                "credential entry not found: {:?}",
                bounded_render(id, 64)
            ),
            AppletsError::InvalidState(why) => {
                write!(f, "invalid saved state: {}", bounded_render(why, 128))
            }
            AppletsError::AgentDenied { action, decision } => {
                write!(f, "agent action {} -> {:?}", action.label(), decision)
            }
            AppletsError::InvalidAgentConfig(errs) => {
                write!(f, "invalid agent configuration: {}", bounded_join(errs))
            }
        }
    }
}

impl std::error::Error for AppletsError {}

pub type AppletsResult<T> = Result<T, AppletsError>;

// ------------------------------------------------------------- categories

/// The eight classic Control Panel categories, in classic order.
/// Administrative Tools is not a ninth category in classic
/// Windows; it is a collection (see the `admin-tools` applet and
/// the `admin` flag), modelled the same way here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    SystemAndSecurity,
    NetworkAndInternet,
    HardwareAndSound,
    Programs,
    UserAccounts,
    AppearanceAndPersonalization,
    ClockAndRegion,
    EaseOfAccess,
}

impl Category {
    pub const ALL: [Category; 8] = [
        Category::SystemAndSecurity,
        Category::NetworkAndInternet,
        Category::HardwareAndSound,
        Category::Programs,
        Category::UserAccounts,
        Category::AppearanceAndPersonalization,
        Category::ClockAndRegion,
        Category::EaseOfAccess,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::SystemAndSecurity => "System and Security",
            Category::NetworkAndInternet => "Network and Internet",
            Category::HardwareAndSound => "Hardware and Sound",
            Category::Programs => "Programs",
            Category::UserAccounts => "User Accounts",
            Category::AppearanceAndPersonalization => "Appearance and Personalization",
            Category::ClockAndRegion => "Clock and Region",
            Category::EaseOfAccess => "Ease of Access",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Category::SystemAndSecurity => "system-and-security",
            Category::NetworkAndInternet => "network-and-internet",
            Category::HardwareAndSound => "hardware-and-sound",
            Category::Programs => "programs",
            Category::UserAccounts => "user-accounts",
            Category::AppearanceAndPersonalization => "appearance-and-personalization",
            Category::ClockAndRegion => "clock-and-region",
            Category::EaseOfAccess => "ease-of-access",
        }
    }

    pub fn from_slug(slug: &str) -> Option<Category> {
        // Exact spelling only: folded/invisible variants
        // never resolve to a category.
        if slug.len() > 64 || !is_slug(slug) {
            return None;
        }
        Category::ALL.into_iter().find(|c| c.slug() == slug)
    }
}

// ----------------------------------------------------------------- status

/// How real the Crabby equivalent is today. Ordered best-first;
/// [`Status::is_mapped`] is the coverage numerator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// A sibling binary crate exists in the workspace.
    Available,
    /// Equivalent exists but covers only part of the classic applet.
    Partial,
    /// Pure-model Settings page exists (`settings_*.rs`); the
    /// rendered UI / system wiring is still pending integration.
    ModelOnly,
    /// No equivalent. The mapping carries the honest reason.
    NotImplemented,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Available => "Available",
            Status::Partial => "Partial",
            Status::ModelOnly => "Model only (UI wiring pending)",
            Status::NotImplemented => "Not implemented",
        }
    }

    pub fn is_mapped(self) -> bool {
        !matches!(self, Status::NotImplemented)
    }
}

// ---------------------------------------------------------------- mapping

/// Where an applet goes in Crabby. All payloads are `&'static`
/// registry-authored constants — never caller-supplied strings —
/// which is what makes the launch-plan safety argument tractable.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mapping {
    /// Sibling binary in the suite, with fixed registry argv.
    Sibling {
        program: &'static str,
        args: &'static [&'static str],
    },
    /// Settings page deep-link: `crabby://settings/<page>#<anchor>`.
    Settings {
        page: &'static str,
        anchor: &'static str,
    },
    /// A filtered view of this registry itself (e.g. admin tools).
    Collection { filter: &'static str },
    /// Honest gap; payload is the user-visible reason / plan.
    NotImplemented { reason: &'static str },
}

impl Mapping {
    pub fn describe(&self) -> String {
        // Bounded render sink: catalogue strings are static
        // and exact; a forged mapping cannot flood or inject
        // control/invisible/credential material into a
        // confirmation dialog.
        match self {
            Mapping::Sibling { program, args } => {
                if args.is_empty() {
                    bounded_render(program, 64)
                } else {
                    let shown: Vec<String> =
                        args.iter().take(8).map(|a| bounded_render(a, 64)).collect();
                    let suffix = if args.len() > 8 {
                        format!(" ...({} args total)", args.len())
                    } else {
                        String::new()
                    };
                    bounded_render(
                        &format!(
                            "{} {}{suffix}",
                            bounded_render(program, 64),
                            shown.join(" ")
                        ),
                        160,
                    )
                }
            }
            Mapping::Settings { page, anchor } => bounded_render(
                &format!(
                    "Settings > {}#{}",
                    bounded_render(page, 64),
                    bounded_render(anchor, 64)
                ),
                160,
            ),
            Mapping::Collection { filter } => bounded_render(
                &format!("Control Panel collection: {}", bounded_render(filter, 64)),
                160,
            ),
            Mapping::NotImplemented { reason } => bounded_render(
                &format!("not implemented: {}", bounded_render(reason, 128)),
                160,
            ),
        }
    }
}

// ----------------------------------------------------------------- applet

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Applet {
    /// Stable slug, e.g. `programs-and-features`. Never rename:
    /// favourites/recent and deep-links key on it.
    pub id: &'static str,
    /// Classic display name users search for.
    pub name: &'static str,
    pub category: Category,
    /// Extra search terms (synonyms, task phrases).
    pub keywords: &'static [&'static str],
    pub description: &'static str,
    /// Classic Windows reference (`appwiz.cpl`, `devmgmt.msc`, ...)
    /// shown as a familiarity hint and searchable. Never executed.
    pub windows_ref: &'static str,
    pub status: Status,
    pub mapping: Mapping,
    /// Classic applet needs elevation / is an admin tool. Drives
    /// the confirmation requirement on the launch plan.
    pub admin: bool,
}

const fn sib(program: &'static str) -> Mapping {
    Mapping::Sibling { program, args: &[] }
}
const fn sib_args(program: &'static str, args: &'static [&'static str]) -> Mapping {
    Mapping::Sibling { program, args }
}
const fn page(page: &'static str, anchor: &'static str) -> Mapping {
    Mapping::Settings { page, anchor }
}
#[allow(dead_code)]
const fn gap(reason: &'static str) -> Mapping {
    Mapping::NotImplemented { reason }
}

use Category::*;
use Status::*;

/// The catalogue. Order here is declaration order only; every view
/// sorts deterministically (category order, then name).
pub const APPLETS: &[Applet] = &[
    // ------------------------------------------ System and Security
    Applet {
        id: "system",
        name: "System",
        category: SystemAndSecurity,
        keywords: &[
            "about",
            "device specifications",
            "ram",
            "processor",
            "computer name",
        ],
        description: "Device specifications, name, and system summary",
        windows_ref: "sysdm.cpl",
        status: ModelOnly,
        mapping: page("system-update", "about"),
        admin: false,
    },
    Applet {
        id: "advanced-system-settings",
        name: "Advanced System Settings",
        category: SystemAndSecurity,
        keywords: &[
            "environment variables",
            "performance options",
            "startup and recovery",
            "user profiles",
        ],
        description: "Performance, environment variables, startup and recovery",
        windows_ref: "sysdm.cpl (Advanced)",
        status: ModelOnly,
        mapping: page("advanced", "environment-variables"),
        admin: true,
    },
    Applet {
        id: "windows-security",
        name: "Windows Security",
        category: SystemAndSecurity,
        keywords: &[
            "defender",
            "antivirus",
            "security center",
            "virus protection",
        ],
        description: "Security centre: protection status and scans",
        windows_ref: "wscui.cpl",
        status: Available,
        mapping: sib("crabby-security"),
        admin: false,
    },
    Applet {
        id: "windows-firewall",
        name: "Windows Defender Firewall",
        category: SystemAndSecurity,
        keywords: &[
            "firewall",
            "inbound rules",
            "outbound rules",
            "allow an app",
        ],
        description: "Firewall state and per-app allow/block rules",
        windows_ref: "firewall.cpl",
        status: Available,
        mapping: sib("crabby-firewall"),
        admin: true,
    },
    Applet {
        id: "windows-update",
        name: "Windows Update",
        category: SystemAndSecurity,
        keywords: &["update", "check for updates", "patch", "optional updates"],
        description: "Check for, download, and review system updates",
        windows_ref: "wuapp / Settings > Windows Update",
        status: ModelOnly,
        mapping: page("system-update", "updates"),
        admin: true,
    },
    Applet {
        id: "backup-and-restore",
        name: "Backup and Restore",
        category: SystemAndSecurity,
        keywords: &["backup", "restore", "system image", "file history"],
        description: "Back up files and restore from a backup",
        windows_ref: "sdclt.exe",
        status: Available,
        mapping: sib("crabby-backup"),
        admin: false,
    },
    Applet {
        id: "recovery",
        name: "Recovery",
        category: SystemAndSecurity,
        keywords: &[
            "reset this pc",
            "advanced startup",
            "system restore",
            "recovery drive",
        ],
        description: "Reset, restore points, and advanced startup options",
        windows_ref: "recovery (Control Panel)",
        status: Available,
        mapping: sib("crabby-recovery"),
        admin: true,
    },
    Applet {
        // Crabby-native (no classic Windows equivalent): the
        // distro installer prototype. Partial, not Available,
        // because it is dry-run only: it seals an install
        // manifest and refuses real disk writes until the
        // helper/QEMU/hardware gates pass.
        id: "install-crabby-linux",
        name: "Install Crabby Linux",
        category: SystemAndSecurity,
        keywords: &[
            "install",
            "distro",
            "installer",
            "partition",
            "dual boot",
            "manifest",
        ],
        description: "Install Crabby Linux (prototype, dry-run manifest only)",
        windows_ref: "none (Crabby native)",
        status: Partial,
        mapping: sib("crabby-installer"),
        admin: true,
    },
    Applet {
        id: "storage-spaces",
        name: "Storage Spaces",
        category: SystemAndSecurity,
        keywords: &["storage pool", "raid", "mirrored volume"],
        description: "Pooled storage volumes across disks",
        windows_ref: "Storage Spaces (Control Panel)",
        status: ModelOnly,
        mapping: page("storage_spaces", "pools"),
        admin: true,
    },
    Applet {
        id: "bitlocker",
        name: "BitLocker Drive Encryption",
        category: SystemAndSecurity,
        keywords: &[
            "encryption",
            "device encryption",
            "encrypt drive",
            "recovery key",
        ],
        description: "Full-disk encryption state and recovery keys",
        windows_ref: "BitLocker (Control Panel)",
        status: Partial,
        mapping: page("privacy-security", "device-encryption"),
        admin: true,
    },
    Applet {
        id: "administrative-tools",
        name: "Administrative Tools",
        category: SystemAndSecurity,
        keywords: &["admin tools", "windows tools", "mmc", "snap-ins"],
        description: "Collection of administration applets in this registry",
        windows_ref: "Administrative Tools folder",
        status: ModelOnly,
        mapping: Mapping::Collection { filter: "admin" },
        admin: true,
    },
    Applet {
        id: "event-viewer",
        name: "Event Viewer",
        category: SystemAndSecurity,
        keywords: &[
            "event log",
            "logs",
            "application log",
            "system log",
            "errors",
        ],
        description: "Browse application, security, and system event logs",
        windows_ref: "eventvwr.msc",
        status: Available,
        mapping: sib("crabby-eventviewer"),
        admin: false,
    },
    Applet {
        id: "services",
        name: "Services",
        category: SystemAndSecurity,
        keywords: &["daemon", "start service", "stop service", "startup type"],
        description: "Start, stop, and configure background services",
        windows_ref: "services.msc",
        status: Available,
        mapping: sib("crabby-services"),
        admin: true,
    },
    Applet {
        id: "task-scheduler",
        name: "Task Scheduler",
        category: SystemAndSecurity,
        keywords: &["scheduled tasks", "cron", "run at logon", "trigger"],
        description: "Schedule programs to run on a trigger",
        windows_ref: "taskschd.msc",
        status: ModelOnly,
        mapping: page("scheduler", "tasks"),
        admin: true,
    },
    Applet {
        id: "computer-management",
        name: "Computer Management",
        category: SystemAndSecurity,
        keywords: &[
            "compmgmt",
            "shared folders",
            "local users",
            "disk management",
        ],
        description: "Collection: devices, disks, events, services, users",
        windows_ref: "compmgmt.msc",
        status: ModelOnly,
        mapping: Mapping::Collection { filter: "admin" },
        admin: true,
    },
    Applet {
        id: "group-policy-editor",
        name: "Group Policy Editor",
        category: SystemAndSecurity,
        keywords: &["gpedit", "policy", "administrative templates"],
        description: "Local group policy settings",
        windows_ref: "gpedit.msc",
        status: ModelOnly,
        mapping: page("policy", "computer"),
        admin: true,
    },
    Applet {
        id: "registry-editor",
        name: "Registry Editor",
        category: SystemAndSecurity,
        keywords: &["regedit", "registry", "hkey"],
        description: "Edit the system registry",
        windows_ref: "regedit.exe",
        status: ModelOnly,
        mapping: page("config_editor", "tree"),
        admin: true,
    },
    Applet {
        id: "performance-monitor",
        name: "Performance Monitor",
        category: SystemAndSecurity,
        keywords: &["perfmon", "resource monitor", "cpu usage", "counters"],
        description: "Live CPU, memory, disk, and network performance",
        windows_ref: "perfmon.msc",
        status: Partial,
        mapping: sib("crabby-task-manager"),
        admin: false,
    },
    Applet {
        id: "system-configuration",
        name: "System Configuration",
        category: SystemAndSecurity,
        keywords: &["msconfig", "boot options", "selective startup", "safe boot"],
        description: "Boot options and selective startup",
        windows_ref: "msconfig.exe",
        status: Partial,
        mapping: page("apps", "startup"),
        admin: true,
    },
    Applet {
        id: "troubleshooting",
        name: "Troubleshooting",
        category: SystemAndSecurity,
        keywords: &["fix problems", "diagnostics", "troubleshooter"],
        description: "Guided fix-it diagnostics for common problems",
        windows_ref: "Troubleshooting (Control Panel)",
        status: ModelOnly,
        mapping: page("troubleshooting", "flows"),
        admin: false,
    },
    Applet {
        id: "disk-cleanup",
        name: "Disk Cleanup",
        category: SystemAndSecurity,
        keywords: &["free up space", "temporary files", "cleanmgr"],
        description: "Free disk space by removing temporary files",
        windows_ref: "cleanmgr.exe",
        status: ModelOnly,
        mapping: page("storage", "cleanup"),
        admin: false,
    },
    Applet {
        id: "optimize-drives",
        name: "Defragment and Optimize Drives",
        category: SystemAndSecurity,
        keywords: &["defrag", "trim", "optimize", "ssd"],
        description: "Optimize and trim drives",
        windows_ref: "dfrgui.exe",
        status: ModelOnly,
        mapping: page("storage", "optimize"),
        admin: true,
    },
    // ---------------------------------------- Network and Internet
    Applet {
        id: "network-and-sharing-center",
        name: "Network and Sharing Center",
        category: NetworkAndInternet,
        keywords: &[
            "network status",
            "sharing",
            "active networks",
            "troubleshoot network",
        ],
        description: "Network status, sharing, and connection overview",
        windows_ref: "ncpa.cpl (sharing center)",
        status: ModelOnly,
        mapping: page("network", "status"),
        admin: false,
    },
    Applet {
        id: "network-connections",
        name: "Network Connections",
        category: NetworkAndInternet,
        keywords: &[
            "adapter",
            "ethernet",
            "wi-fi adapter",
            "disable adapter",
            "ncpa",
        ],
        description: "Enable, disable, and configure network adapters",
        windows_ref: "ncpa.cpl",
        status: ModelOnly,
        mapping: page("network", "adapters"),
        admin: true,
    },
    Applet {
        id: "internet-options",
        name: "Internet Options",
        category: NetworkAndInternet,
        keywords: &["proxy", "browser settings", "inetcpl", "connections tab"],
        description: "Proxy and browser connection settings",
        windows_ref: "inetcpl.cpl",
        status: Partial,
        mapping: sib_args("crabby-browser", &["--settings"]),
        admin: false,
    },
    Applet {
        id: "remote-settings",
        name: "Remote Settings",
        category: NetworkAndInternet,
        keywords: &[
            "remote desktop",
            "remote assistance",
            "allow remote connections",
        ],
        description: "Remote Desktop and Remote Assistance access",
        windows_ref: "sysdm.cpl (Remote)",
        status: ModelOnly,
        mapping: page("remote", "desktop"),
        admin: true,
    },
    // ------------------------------------------ Hardware and Sound
    Applet {
        id: "device-manager",
        name: "Device Manager",
        category: HardwareAndSound,
        keywords: &["drivers", "hardware", "unknown device", "update driver"],
        description: "Hardware devices and their drivers",
        windows_ref: "devmgmt.msc",
        status: Available,
        mapping: sib("crabby-devmgr"),
        admin: true,
    },
    Applet {
        id: "disk-management",
        name: "Disk Management",
        category: HardwareAndSound,
        keywords: &["partitions", "format drive", "drive letter", "volumes"],
        description: "Partitions, volumes, and drive letters",
        windows_ref: "diskmgmt.msc",
        status: Available,
        mapping: sib("crabby-diskmgr"),
        admin: true,
    },
    Applet {
        id: "devices-and-printers",
        name: "Devices and Printers",
        category: HardwareAndSound,
        keywords: &["printer", "print queue", "bluetooth devices", "add device"],
        description: "Printers and connected devices",
        windows_ref: "Devices and Printers",
        status: ModelOnly,
        mapping: page("devices", "printers"),
        admin: false,
    },
    Applet {
        id: "bluetooth",
        name: "Bluetooth & Devices",
        category: HardwareAndSound,
        keywords: &["pair device", "bluetooth headphones", "wireless"],
        description: "Pair and manage Bluetooth devices",
        windows_ref: "Settings > Bluetooth & devices",
        status: ModelOnly,
        mapping: page("devices", "bluetooth"),
        admin: false,
    },
    Applet {
        id: "sound",
        name: "Sound",
        category: HardwareAndSound,
        keywords: &[
            "speakers",
            "microphone",
            "playback devices",
            "recording",
            "volume",
        ],
        description: "Playback and recording devices, volume, system sounds",
        windows_ref: "mmsys.cpl",
        status: Partial,
        mapping: page("sound", "output"),
        admin: false,
    },
    Applet {
        id: "power-options",
        name: "Power Options",
        category: HardwareAndSound,
        keywords: &[
            "sleep",
            "hibernate",
            "power plan",
            "screen timeout",
            "battery",
        ],
        description: "Power plans, sleep, and screen timeout",
        windows_ref: "powercfg.cpl",
        status: ModelOnly,
        mapping: page("power_plans", "plans"),
        admin: false,
    },
    Applet {
        id: "mouse",
        name: "Mouse",
        category: HardwareAndSound,
        keywords: &[
            "pointer speed",
            "double-click speed",
            "scroll lines",
            "buttons",
        ],
        description: "Pointer speed, buttons, wheel, and double-click",
        windows_ref: "main.cpl",
        status: ModelOnly,
        mapping: page("input", "mouse"),
        admin: false,
    },
    Applet {
        id: "keyboard",
        name: "Keyboard",
        category: HardwareAndSound,
        keywords: &["repeat delay", "repeat rate", "cursor blink"],
        description: "Key repeat delay/rate and cursor blink",
        windows_ref: "main.cpl (Keyboard)",
        status: ModelOnly,
        mapping: page("input", "keyboard"),
        admin: false,
    },
    Applet {
        id: "game-controllers",
        name: "Game Controllers",
        category: HardwareAndSound,
        keywords: &["joystick", "gamepad", "controller calibration"],
        description: "Gamepads and joysticks, gaming settings",
        windows_ref: "joy.cpl",
        status: ModelOnly,
        mapping: page("gaming", "controllers"),
        admin: false,
    },
    Applet {
        id: "autoplay",
        name: "AutoPlay",
        category: HardwareAndSound,
        keywords: &["removable drive", "insert disc", "default action"],
        description: "What happens when media or devices are inserted",
        windows_ref: "AutoPlay (Control Panel)",
        status: Partial,
        mapping: page("devices", "autoplay"),
        admin: false,
    },
    Applet {
        id: "color-management",
        name: "Color Management",
        category: HardwareAndSound,
        keywords: &["icc profile", "calibrate display", "color profile"],
        description: "Display and printer colour profiles",
        windows_ref: "colorcpl.exe",
        status: ModelOnly,
        mapping: page("color", "profiles"),
        admin: false,
    },
    Applet {
        id: "phone-and-modem",
        name: "Phone and Modem",
        category: HardwareAndSound,
        keywords: &["dialing rules", "modem", "area code"],
        description: "Dialing rules and modem settings",
        windows_ref: "telephon.cpl",
        status: ModelOnly,
        mapping: page("phone_modem", "locations"),
        admin: false,
    },
    Applet {
        id: "directx-diagnostic",
        name: "DirectX Diagnostic Tool",
        category: HardwareAndSound,
        keywords: &["dxdiag", "graphics diagnostics", "gpu info"],
        description: "Graphics and sound hardware diagnostics",
        windows_ref: "dxdiag.exe",
        status: ModelOnly,
        mapping: page("graphics_diag", "report"),
        admin: false,
    },
    // ------------------------------------------------------ Programs
    Applet {
        id: "programs-and-features",
        name: "Programs and Features",
        category: Programs,
        keywords: &["uninstall", "installed apps", "remove program", "appwiz"],
        description: "Uninstall or change installed programs",
        windows_ref: "appwiz.cpl",
        status: ModelOnly,
        mapping: page("apps", "installed"),
        admin: true,
    },
    Applet {
        id: "default-programs",
        name: "Default Programs",
        category: Programs,
        keywords: &[
            "default apps",
            "file associations",
            "open with",
            "protocol defaults",
        ],
        description: "Default app per file type, protocol, and MIME type",
        windows_ref: "Default Programs (Control Panel)",
        status: ModelOnly,
        mapping: page("apps", "defaults"),
        admin: false,
    },
    Applet {
        id: "turn-windows-features-on-off",
        name: "Turn Windows Features On or Off",
        category: Programs,
        keywords: &["optional features", "enable feature", "disable feature"],
        description: "Optional system features and components",
        windows_ref: "OptionalFeatures.exe",
        status: ModelOnly,
        mapping: page("apps", "optional-features"),
        admin: true,
    },
    Applet {
        id: "startup-apps",
        name: "Startup Apps",
        category: Programs,
        keywords: &["run at startup", "autostart", "boot apps"],
        description: "Apps that run automatically at sign-in",
        windows_ref: "Task Manager > Startup",
        status: ModelOnly,
        mapping: page("apps", "startup"),
        admin: false,
    },
    // -------------------------------------------------- User Accounts
    Applet {
        id: "user-accounts",
        name: "User Accounts",
        category: UserAccounts,
        keywords: &[
            "change password",
            "account type",
            "administrator",
            "add user",
        ],
        description: "Your account, other users, and account types",
        windows_ref: "netplwiz / User Accounts",
        status: ModelOnly,
        mapping: page("accounts", "users"),
        admin: true,
    },
    Applet {
        id: "credential-manager",
        name: "Credential Manager",
        category: UserAccounts,
        keywords: &[
            "saved passwords",
            "web credentials",
            "windows credentials",
            "vault",
        ],
        description: "Saved credential entries (metadata model; secrets never shown here)",
        windows_ref: "Credential Manager (Control Panel)",
        status: ModelOnly,
        mapping: page("accounts", "credentials"),
        admin: false,
    },
    Applet {
        id: "mail",
        name: "Mail",
        category: UserAccounts,
        keywords: &["mail profiles", "email account", "outlook profiles"],
        description: "Mail accounts and profiles",
        windows_ref: "mlcfg32.cpl",
        status: Partial,
        mapping: sib("crabby-mail"),
        admin: false,
    },
    Applet {
        id: "family-safety",
        name: "Family Safety",
        category: UserAccounts,
        keywords: &["parental controls", "child account", "screen time limits"],
        description: "Child accounts and parental controls",
        windows_ref: "Family Safety (Control Panel)",
        status: ModelOnly,
        mapping: page("family", "children"),
        admin: true,
    },
    // ------------------------------- Appearance and Personalization
    Applet {
        id: "personalization",
        name: "Personalization",
        category: AppearanceAndPersonalization,
        keywords: &["theme", "wallpaper", "accent colour", "lock screen"],
        description: "Theme, wallpaper, accent, and lock screen",
        windows_ref: "Personalization (Control Panel)",
        status: Partial,
        mapping: page("personalization", "theme"),
        admin: false,
    },
    Applet {
        id: "display",
        name: "Display",
        category: AppearanceAndPersonalization,
        keywords: &[
            "screen resolution",
            "scaling",
            "brightness",
            "night light",
            "multiple displays",
        ],
        description: "Resolution, scaling, brightness, and night light",
        windows_ref: "desk.cpl",
        status: ModelOnly,
        mapping: page("display", "resolution"),
        admin: false,
    },
    Applet {
        id: "taskbar-and-navigation",
        name: "Taskbar and Navigation",
        category: AppearanceAndPersonalization,
        keywords: &["taskbar", "start menu", "multitasking", "snap windows"],
        description: "Taskbar, Start, and window multitasking behaviour",
        windows_ref: "Taskbar and Navigation",
        status: ModelOnly,
        mapping: page("multitasking", "taskbar"),
        admin: false,
    },
    Applet {
        id: "fonts",
        name: "Fonts",
        category: AppearanceAndPersonalization,
        keywords: &["install font", "font preview", "typefaces"],
        description: "Installed fonts and font installation",
        windows_ref: "Fonts (Control Panel)",
        status: ModelOnly,
        mapping: page("fonts", "families"),
        admin: false,
    },
    Applet {
        id: "file-explorer-options",
        name: "File Explorer Options",
        category: AppearanceAndPersonalization,
        keywords: &[
            "folder options",
            "show hidden files",
            "file extensions",
            "single click",
        ],
        description: "Folder view, hidden files, and click behaviour",
        windows_ref: "Folder Options (Control Panel)",
        status: ModelOnly,
        mapping: page("explorer_options", "view"),
        admin: false,
    },
    Applet {
        id: "indexing-options",
        name: "Indexing Options",
        category: AppearanceAndPersonalization,
        keywords: &["search index", "indexed locations", "rebuild index"],
        description: "Search index locations and status",
        windows_ref: "Indexing Options (Control Panel)",
        status: ModelOnly,
        mapping: page("search", "indexing"),
        admin: false,
    },
    Applet {
        id: "notifications",
        name: "Notification Area Icons",
        category: AppearanceAndPersonalization,
        keywords: &["system tray", "notification icons", "do not disturb"],
        description: "Notification icons and alert behaviour",
        windows_ref: "Notification Area Icons",
        status: ModelOnly,
        mapping: page("notifications", "icons"),
        admin: false,
    },
    Applet {
        id: "privacy",
        name: "Privacy",
        category: AppearanceAndPersonalization,
        keywords: &[
            "location",
            "camera access",
            "microphone access",
            "app permissions",
        ],
        description: "Location, camera, microphone, and app permissions",
        windows_ref: "Settings > Privacy",
        status: ModelOnly,
        mapping: page("privacy-security", "permissions"),
        admin: false,
    },
    // ---------------------------------------------- Clock and Region
    Applet {
        id: "date-and-time",
        name: "Date and Time",
        category: ClockAndRegion,
        keywords: &["clock", "time zone", "set time automatically", "calendar"],
        description: "Date, time, time zone, and automatic sync",
        windows_ref: "timedate.cpl",
        status: ModelOnly,
        mapping: page("time-language", "date-time"),
        admin: true,
    },
    Applet {
        id: "region",
        name: "Region",
        category: ClockAndRegion,
        keywords: &[
            "locale",
            "number format",
            "currency format",
            "regional format",
        ],
        description: "Regional number, date, and currency formats",
        windows_ref: "intl.cpl",
        status: ModelOnly,
        mapping: page("time-language", "region"),
        admin: false,
    },
    Applet {
        id: "language",
        name: "Language",
        category: ClockAndRegion,
        keywords: &[
            "keyboard layout",
            "display language",
            "input language",
            "add language",
        ],
        description: "Display language and keyboard layouts",
        windows_ref: "Language (Control Panel)",
        status: ModelOnly,
        mapping: page("time-language", "language"),
        admin: false,
    },
    // ------------------------------------------------ Ease of Access
    Applet {
        id: "ease-of-access-center",
        name: "Ease of Access Center",
        category: EaseOfAccess,
        keywords: &[
            "accessibility",
            "magnifier",
            "narrator",
            "high contrast",
            "text size",
        ],
        description: "Magnifier, narrator, contrast, and text scaling",
        windows_ref: "Ease of Access Center",
        status: ModelOnly,
        mapping: page("accessibility", "overview"),
        admin: false,
    },
    Applet {
        id: "speech-recognition",
        name: "Speech Recognition",
        category: EaseOfAccess,
        keywords: &["voice control", "dictation", "microphone setup"],
        description: "Voice control and dictation setup",
        windows_ref: "Speech Recognition (Control Panel)",
        status: ModelOnly,
        mapping: page("speech", "profiles"),
        admin: false,
    },
    Applet {
        id: "character-map",
        name: "Character Map",
        category: EaseOfAccess,
        keywords: &["symbols", "special characters", "unicode", "charmap"],
        description: "Browse and copy special characters",
        windows_ref: "charmap.exe",
        status: ModelOnly,
        mapping: page("charmap", "browse"),
        admin: false,
    },
];

/// Sibling binaries a launch plan may name. Anything else —
/// shells included — is refused by [`validate_argv`].
pub const ALLOWED_PROGRAMS: &[&str] = &[
    "crabby-backup",
    "crabby-browser",
    "crabby-clock",
    "crabby-devmgr",
    "crabby-diskmgr",
    "crabby-eventviewer",
    "crabby-files",
    "crabby-firewall",
    "crabby-installer",
    "crabby-mail",
    "crabby-recovery",
    "crabby-search",
    "crabby-security",
    "crabby-services",
    "crabby-shell",
    "crabby-store",
    "crabby-task-manager",
    "crabby-widgets",
    "crabbyfiles",
];

/// Settings page slugs a deep-link may name (one per
/// `settings_*.rs` model plus the shell's built-in categories).
pub const ALLOWED_PAGES: &[&str] = &[
    "accessibility",
    "advanced",
    "accounts",
    "apps",
    "charmap",
    "color",
    "config_editor",
    "control-panel",
    "devices",
    "explorer_options",
    "family",
    "display",
    "fonts",
    "gaming",
    "graphics_diag",
    "input",
    "multitasking",
    "network",
    "notifications",
    "personalization",
    "phone_modem",
    "policy",
    "power_plans",
    "privacy-security",
    "remote",
    "scheduler",
    "search",
    "sound",
    "speech",
    "storage",
    "storage_spaces",
    "system-update",
    "time-language",
    "troubleshooting",
];

// --------------------------------------------------------------- registry

pub fn applet(id: &str) -> Option<&'static Applet> {
    // Identity judged before lookup: overlong, folded, or
    // invisible spellings never resolve to an applet, and a
    // flood id costs a length check, not a catalogue scan.
    if !is_slug(id) {
        return None;
    }
    APPLETS.iter().find(|a| a.id == id)
}

pub fn applets_in(category: Category) -> Vec<&'static Applet> {
    let mut out: Vec<&Applet> = APPLETS.iter().filter(|a| a.category == category).collect();
    out.sort_by(|a, b| a.name.cmp(b.name).then(a.id.cmp(b.id)));
    out
}

pub fn admin_applets() -> Vec<&'static Applet> {
    let mut out: Vec<&Applet> = APPLETS.iter().filter(|a| a.admin).collect();
    out.sort_by(|a, b| a.name.cmp(b.name).then(a.id.cmp(b.id)));
    out
}

/// Catalogue self-check: unique ids/names, non-empty fields,
/// allowlisted targets, status/mapping agreement. Empty = valid.
/// Run in tests and (cheaply) at shell startup in debug builds.
pub fn validate_catalogue() -> Vec<String> {
    let mut errs = Vec::new();
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for a in APPLETS {
        if !ids.insert(a.id) {
            errs.push(format!("duplicate applet id {}", bounded_render(a.id, 64)));
        }
        if !names.insert(a.name) {
            errs.push(format!(
                "duplicate applet name {}",
                bounded_render(a.name, 64)
            ));
        }
        if !is_slug(a.id) {
            errs.push(format!(
                "applet id {} is not a slug",
                bounded_render(a.id, 64)
            ));
        }
        if a.name.trim().is_empty() || a.description.trim().is_empty() {
            errs.push(format!(
                "applet {} has empty name/description",
                bounded_render(a.id, 64)
            ));
        }
        if a.keywords.is_empty() || a.keywords.iter().any(|k| k.trim().is_empty()) {
            errs.push(format!(
                "applet {} has empty keywords",
                bounded_render(a.id, 64)
            ));
        }
        match (&a.mapping, a.status) {
            (Mapping::NotImplemented { reason }, Status::NotImplemented) => {
                if reason.trim().is_empty() {
                    errs.push(format!(
                        "applet {} gap has no reason",
                        bounded_render(a.id, 64)
                    ));
                }
            }
            (Mapping::NotImplemented { .. }, s) => {
                errs.push(format!(
                    "applet {} unmapped but status {s:?}",
                    bounded_render(a.id, 64)
                ));
            }
            (_, Status::NotImplemented) => {
                errs.push(format!(
                    "applet {} mapped but status NotImplemented",
                    bounded_render(a.id, 64)
                ));
            }
            (Mapping::Sibling { program, args }, _) => {
                if let Err(e) = validate_argv(program, args) {
                    errs.push(format!("applet {}: {e}", bounded_render(a.id, 64)));
                }
            }
            (Mapping::Settings { page, anchor }, _) => {
                if !ALLOWED_PAGES.contains(page) || !is_slug(anchor) {
                    errs.push(format!(
                        "applet {} bad settings target {}#{}",
                        bounded_render(a.id, 64),
                        bounded_render(page, 64),
                        bounded_render(anchor, 64)
                    ));
                }
            }
            (Mapping::Collection { filter }, _) => {
                if *filter != "admin" {
                    errs.push(format!(
                        "applet {} unknown collection {}",
                        bounded_render(a.id, 64),
                        bounded_render(filter, 64)
                    ));
                }
            }
        }
    }
    for cat in Category::ALL {
        if applets_in(cat).is_empty() {
            errs.push(format!("category {} has no applets", cat.label()));
        }
    }
    errs
}

pub fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

// ---------------------------------------------------------------- coverage

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub total: usize,
    pub available: usize,
    pub partial: usize,
    pub model_only: usize,
    pub not_implemented: usize,
}

/// Share of `total` in tenths of a percent, capped at
/// 100.0%: u128 math so huge/forged counts cannot overflow
/// the old `as u32 * 1000` (chief0941).
fn pct_tenths(part: usize, total: usize) -> u32 {
    if total == 0 {
        return 0;
    }
    ((part as u128 * 1000) / total as u128).min(1000) as u32
}

impl Coverage {
    pub fn mapped(&self) -> usize {
        // Saturating (chief0941): the fields are public, so a
        // forged/inconsistent count must not underflow.
        self.total.saturating_sub(self.not_implemented)
    }
    /// Mapped share in tenths of a percent (integer math; the UI
    /// formats `mapped_pct_tenths() / 10` with one decimal).
    pub fn mapped_pct_tenths(&self) -> u32 {
        pct_tenths(self.mapped(), self.total)
    }
    pub fn available_pct_tenths(&self) -> u32 {
        pct_tenths(self.available, self.total)
    }
}

pub fn coverage() -> Coverage {
    let mut c = Coverage {
        total: APPLETS.len(),
        ..Coverage::default()
    };
    for a in APPLETS {
        match a.status {
            Status::Available => c.available += 1,
            Status::Partial => c.partial += 1,
            Status::ModelOnly => c.model_only += 1,
            Status::NotImplemented => c.not_implemented += 1,
        }
    }
    c
}

pub fn coverage_in(category: Category) -> Coverage {
    let mut c = Coverage::default();
    for a in APPLETS.iter().filter(|a| a.category == category) {
        c.total += 1;
        match a.status {
            Status::Available => c.available += 1,
            Status::Partial => c.partial += 1,
            Status::ModelOnly => c.model_only += 1,
            Status::NotImplemented => c.not_implemented += 1,
        }
    }
    c
}

// ------------------------------------------------------------------- views

/// Classic "View by" modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewMode {
    Category,
    LargeIcons,
    SmallIcons,
}

impl ViewMode {
    pub const ALL: [ViewMode; 3] = [
        ViewMode::Category,
        ViewMode::LargeIcons,
        ViewMode::SmallIcons,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ViewMode::Category => "Category",
            ViewMode::LargeIcons => "Large icons",
            ViewMode::SmallIcons => "Small icons",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            ViewMode::Category => "category",
            ViewMode::LargeIcons => "large-icons",
            ViewMode::SmallIcons => "small-icons",
        }
    }

    pub fn from_slug(slug: &str) -> Option<ViewMode> {
        if slug.len() > 64 || !is_slug(slug) {
            return None;
        }
        ViewMode::ALL.into_iter().find(|v| v.slug() == slug)
    }
}

/// Geometry the renderer needs for a view at a given content
/// width. Pure arithmetic so screenshot QA can pin it exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutSpec {
    pub view: ViewMode,
    pub icon_px: u32,
    pub cell_w_px: u32,
    pub cell_h_px: u32,
    pub columns: u32,
    /// Category view groups under headings; icon views are flat.
    pub grouped: bool,
    /// Category view shows the top task links per category.
    pub show_task_links: bool,
}

pub fn layout_for(view: ViewMode, content_width_px: u32) -> LayoutSpec {
    let (icon_px, cell_w_px, cell_h_px, grouped, show_task_links) = match view {
        ViewMode::Category => (32, 360, 72, true, true),
        ViewMode::LargeIcons => (48, 112, 96, false, false),
        ViewMode::SmallIcons => (16, 220, 28, false, false),
    };
    let columns = (content_width_px / cell_w_px).max(1);
    LayoutSpec {
        view,
        icon_px,
        cell_w_px,
        cell_h_px,
        columns,
        grouped,
        show_task_links,
    }
}

/// One category block in Category view: heading, up to three
/// "task" links (the first applets alphabetically that are
/// mapped), then every applet in the category.
#[derive(Clone, PartialEq, Eq)]
pub struct CategoryBlock {
    pub category: Category,
    pub task_links: Vec<&'static Applet>,
    pub applets: Vec<&'static Applet>,
}

pub fn category_view() -> Vec<CategoryBlock> {
    Category::ALL
        .into_iter()
        .map(|category| {
            let applets = applets_in(category);
            let task_links = applets
                .iter()
                .filter(|a| a.status.is_mapped())
                .take(3)
                .copied()
                .collect();
            CategoryBlock {
                category,
                task_links,
                applets,
            }
        })
        .filter(|b| !b.applets.is_empty())
        .collect()
}

/// Flat alphabetical list for Large/Small icons views.
pub fn icon_view() -> Vec<&'static Applet> {
    let mut out: Vec<&Applet> = APPLETS.iter().collect();
    out.sort_by(|a, b| a.name.cmp(b.name).then(a.id.cmp(b.id)));
    out
}

// ------------------------------------------------------------------ search

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub applet: &'static Applet,
    pub score: u32,
}

/// Normalize judged to a cap first: an over-cap query or
/// forged catalogue field is refused whole, never scanned
/// or allocated to its end and never truncated into a
/// different spelling that could match.
fn normalize_bounded(s: &str, max_chars: usize) -> Option<String> {
    if s.len() > max_chars.saturating_mul(4) || s.chars().take(max_chars + 1).count() > max_chars {
        return None;
    }
    let mut out = String::with_capacity(s.len().min(max_chars));
    let mut last_was_space = true;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_was_space = false;
        } else if !last_was_space {
            out.push(' ');
            last_was_space = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    Some(out)
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut it = haystack.chars();
    needle.chars().all(|n| it.by_ref().any(|h| h == n))
}

fn score_with_query(applet: &Applet, q: &str) -> u32 {
    let name = normalize_bounded(applet.name, 512).unwrap_or_default();
    let mut score = 0u32;
    if name == q {
        score += 1000;
    } else if name.starts_with(q) {
        score += 600;
    } else if name.split_whitespace().any(|w| w.starts_with(q)) {
        score += 450;
    } else if name.contains(q) {
        score += 350;
    }
    let windows_ref = normalize_bounded(applet.windows_ref, 512).unwrap_or_default();
    if windows_ref == q {
        score += 500;
    } else if windows_ref.contains(q) {
        score += 200;
    }
    if normalize_bounded(applet.id, 512).as_deref() == Some(q) {
        score += 500;
    }
    // Keyword scan is aggregate-bounded: at most 32
    // keywords, each judged to its own cap.
    let mut keywords_norm: Vec<String> = Vec::new();
    for kw in applet.keywords.iter().take(32) {
        let Some(kw) = normalize_bounded(kw, 128) else {
            continue;
        };
        if kw == q {
            score += 400;
        } else if kw.starts_with(q) {
            score += 250;
        } else if kw.contains(q) {
            score += 150;
        }
        keywords_norm.push(kw);
    }
    let category = normalize_bounded(applet.category.label(), 512).unwrap_or_default();
    if category.contains(q) {
        score += 60;
    }
    let description = normalize_bounded(applet.description, 512).unwrap_or_default();
    if description.contains(q) {
        score += 80;
    }
    // Multi-token fallback: every query token appears somewhere.
    let tokens: Vec<&str> = q.split_whitespace().collect();
    if tokens.len() > 1 {
        let hay = format!(
            "{} {} {} {}",
            name,
            keywords_norm.join(" "),
            description,
            category
        );
        if tokens.iter().all(|t| hay.contains(t)) {
            score += 120;
        }
    }
    // Last resort: fuzzy subsequence on the name ("dvcmgr").
    if score == 0 && q.len() >= 3 && is_subsequence(&q.replace(' ', ""), &name.replace(' ', "")) {
        score += 40;
    }
    score
}

/// Score one applet against a query. Deterministic,
/// explainable weights; 0 = no hit. Exact/prefix name matches
/// dominate so "sound" finds Sound before "system sounds" text.
/// Queries over [`MAX_SEARCH_QUERY_CHARS`] score 0 whole.
pub fn score_applet(applet: &Applet, raw_query: &str) -> u32 {
    let Some(q) = normalize_bounded(raw_query, MAX_SEARCH_QUERY_CHARS) else {
        return 0;
    };
    if q.is_empty() {
        return 0;
    }
    score_with_query(applet, &q)
}

/// Ranked search. Empty query returns the flat icon-view order
/// with score 0 (the "show everything" state). Ties break by
/// name, then id — never by declaration order — so results are
/// stable across catalogue edits. An over-cap query returns
/// no hits rather than a truncated-query result.
pub fn search(raw_query: &str, limit: usize) -> Vec<SearchHit> {
    if limit == 0 {
        return Vec::new();
    }
    let Some(q) = normalize_bounded(raw_query, MAX_SEARCH_QUERY_CHARS) else {
        return Vec::new();
    };
    if q.is_empty() {
        return icon_view()
            .into_iter()
            .take(limit.min(APPLETS.len()))
            .map(|applet| SearchHit { applet, score: 0 })
            .collect();
    }
    let mut hits: Vec<SearchHit> = APPLETS
        .iter()
        .map(|applet| SearchHit {
            applet,
            score: score_with_query(applet, &q),
        })
        .filter(|h| h.score > 0)
        .collect();
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.applet.name.cmp(b.applet.name))
            .then(a.applet.id.cmp(b.applet.id))
    });
    hits.truncate(limit.min(APPLETS.len()));
    hits
}

// -------------------------------------------------------------- launch plan

/// A shell-free launch plan. The integrator executes
/// `program` with `args` via `Command::new(program).args(args)`
/// (never through a shell), or navigates to `deep_link`.
/// This module provides no way to run it.
#[derive(Clone, PartialEq, Eq)]
pub struct LaunchPlan {
    pub applet_id: &'static str,
    pub kind: LaunchKind,
    /// Admin applet: integrator must show its elevation /
    /// confirmation UI before acting on the plan.
    pub requires_confirmation: bool,
    pub status: Status,
}

#[derive(Clone, PartialEq, Eq)]
pub enum LaunchKind {
    SiblingBinary {
        program: String,
        args: Vec<String>,
    },
    SettingsDeepLink {
        uri: String,
        page: &'static str,
        anchor: &'static str,
    },
    Collection {
        filter: &'static str,
    },
}

impl LaunchPlan {
    /// Human-readable one-liner for confirmation dialogs / audit.
    /// Bounded render sink: registry plans are exact; a forged
    /// plan cannot flood the dialog or inject control,
    /// invisible, or credential material into it.
    pub fn describe(&self) -> String {
        match &self.kind {
            LaunchKind::SiblingBinary { program, args } => {
                if args.is_empty() {
                    bounded_render(program, 64)
                } else {
                    let shown: Vec<String> =
                        args.iter().take(8).map(|a| bounded_render(a, 64)).collect();
                    let suffix = if args.len() > 8 {
                        format!(" ...({} args total)", args.len())
                    } else {
                        String::new()
                    };
                    bounded_render(
                        &format!(
                            "{} {}{suffix}",
                            bounded_render(program, 64),
                            shown.join(" ")
                        ),
                        160,
                    )
                }
            }
            LaunchKind::SettingsDeepLink { uri, .. } => bounded_render(uri, 160),
            LaunchKind::Collection { filter } => bounded_render(
                &format!("control-panel collection:{}", bounded_render(filter, 64)),
                160,
            ),
        }
    }
}

/// Programs that must never appear in a plan, named explicitly so
/// refusal messages (and tests) are unambiguous.
pub const SHELL_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "rundll32",
    "rundll32.exe",
    "control",
    "control.exe",
    "explorer",
    "explorer.exe",
    "xdg-open",
    "open",
    "env",
    "sudo",
    "pkexec",
    "doas",
];

/// Validate a program + argv pair against the allowlist and the
/// shell-payload rules. Applied to every registry entry by
/// [`validate_catalogue`] and again inside [`plan_launch`], so a
/// future catalogue edit cannot smuggle a shell past the tests.
pub fn validate_argv(program: &str, args: &[&str]) -> AppletsResult<()> {
    let refuse = |why: String| Err(AppletsError::UnsafeLaunch(why));
    // Length judged before any scan or allocation: a flood
    // program/arg costs a length check, and every refusal
    // echo is bounded and credential-redacted (a refused
    // `--password=...` flag must not leak its value into
    // the error, a log, or a dialog).
    if program.len() > 64 {
        return refuse(format!(
            "program must be a bare sibling name, not a path: {:?}",
            bounded_render(program, 64)
        ));
    }
    if program.contains('/') || program.contains('\\') {
        return refuse(format!(
            "program must be a bare sibling name, not a path: {:?}",
            bounded_render(program, 64)
        ));
    }
    if SHELL_PROGRAMS
        .iter()
        .any(|shell| shell.eq_ignore_ascii_case(program))
    {
        return refuse(format!(
            "shell/launcher program refused: {:?}",
            bounded_render(program, 64)
        ));
    }
    if !ALLOWED_PROGRAMS.contains(&program) {
        return refuse(format!(
            "program not in sibling allowlist: {:?}",
            bounded_render(program, 64)
        ));
    }
    if args.len() > 4 {
        return refuse(format!("too many arguments ({})", args.len()));
    }
    for arg in args {
        if arg.is_empty() || arg.len() > 64 {
            return refuse(format!(
                "argument empty or too long: {:?}",
                bounded_render(arg, 64)
            ));
        }
        // Shell metacharacters, quoting, expansion, redirection,
        // chaining, newlines, URLs, path traversal, and the
        // whole control/invisible class: all refused. The
        // slug/flag vocabulary below would refuse these too;
        // naming them keeps the refusal honest.
        if has_forbidden_text_char(arg)
            || arg.chars().any(|c| {
                matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '$'
                        | '`'
                        | '>'
                        | '<'
                        | '"'
                        | '\''
                        | '\\'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                        | '*'
                        | '?'
                        | '~'
                        | '#'
                        | '!'
                        | ' '
                        | '\t'
                )
            })
        {
            return refuse(format!(
                "shell metacharacter in argument: {:?}",
                bounded_render(arg, 64)
            ));
        }
        if arg.contains("..") || arg.contains("://") || arg.starts_with('/') {
            return refuse(format!(
                "path/URL argument refused: {:?}",
                bounded_render(arg, 64)
            ));
        }
        // Flags only from a tiny registry vocabulary.
        if arg.starts_with('-') && !matches!(*arg, "--settings" | "--about") {
            return refuse(format!(
                "flag not in registry vocabulary: {:?}",
                bounded_render(arg, 64)
            ));
        }
        if !arg.starts_with('-') && !is_slug(arg) {
            return refuse(format!(
                "argument is not a plain slug: {:?}",
                bounded_render(arg, 64)
            ));
        }
    }
    Ok(())
}

/// Build the launch plan for an applet. `extra` is whatever a
/// caller (UI, agent, deep-link handler) tried to append; any
/// non-empty extra is refused outright — plans are authored by
/// the registry alone, so there is no injection surface to audit.
pub fn plan_launch(applet_id: &str, extra: &[&str]) -> AppletsResult<LaunchPlan> {
    let a = applet(applet_id).ok_or_else(|| AppletsError::UnknownApplet(bounded_id(applet_id)))?;
    if !extra.is_empty() {
        let shown: Vec<String> = extra
            .iter()
            .take(8)
            .map(|a| bounded_render(a, 64))
            .collect();
        let suffix = if extra.len() > 8 {
            format!(" ...({} total)", extra.len())
        } else {
            String::new()
        };
        return Err(AppletsError::UnsafeLaunch(format!(
            "caller-supplied arguments refused: {shown:?}{suffix}"
        )));
    }
    let kind = match a.mapping {
        Mapping::Sibling { program, args } => {
            validate_argv(program, args)?;
            LaunchKind::SiblingBinary {
                program: program.to_string(),
                args: args.iter().map(|s| s.to_string()).collect(),
            }
        }
        Mapping::Settings { page, anchor } => {
            if !ALLOWED_PAGES.contains(&page) || !is_slug(anchor) {
                return Err(AppletsError::UnsafeLaunch(format!(
                    "settings target not allowlisted: {}#{}",
                    bounded_render(page, 64),
                    bounded_render(anchor, 64)
                )));
            }
            LaunchKind::SettingsDeepLink {
                uri: format!("crabby://settings/{page}#{anchor}"),
                page,
                anchor,
            }
        }
        Mapping::Collection { filter } => {
            if filter != "admin" {
                return Err(AppletsError::UnsafeLaunch(format!(
                    "collection filter not allowlisted: {:?}",
                    bounded_render(filter, 64)
                )));
            }
            LaunchKind::Collection { filter }
        }
        Mapping::NotImplemented { reason } => {
            return Err(AppletsError::NotImplemented {
                applet: a.name.to_string(),
                reason: reason.to_string(),
            });
        }
    };
    Ok(LaunchPlan {
        applet_id: a.id,
        kind,
        requires_confirmation: a.admin || a.id == "credential-manager",
        status: a.status,
    })
}

// --------------------------------------------------------- favourites/recent

pub const MAX_RECENT: usize = 12;
pub const MAX_FAVOURITES: usize = 24;

/// Per-user registry state. Persisted by the integrator as the
/// line format below (same hand-editable, corrupt-tolerant
/// contract as the other settings modules).
#[derive(Clone, PartialEq, Eq)]
pub struct UserState {
    pub view: ViewMode,
    pub favourites: BTreeSet<String>,
    /// Most-recent first, de-duplicated, capped at [`MAX_RECENT`].
    pub recent: VecDeque<String>,
    pub launch_counts: BTreeMap<String, u32>,
}

impl Default for UserState {
    fn default() -> Self {
        Self {
            view: ViewMode::Category,
            favourites: BTreeSet::new(),
            recent: VecDeque::new(),
            launch_counts: BTreeMap::new(),
        }
    }
}

impl UserState {
    /// Toggle a favourite; returns the new state. Unknown ids and
    /// overflow past [`MAX_FAVOURITES`] are errors, not no-ops,
    /// so the UI can explain itself. A forged over-cap set can
    /// still be toggled down, never grown.
    pub fn toggle_favourite(&mut self, applet_id: &str) -> AppletsResult<bool> {
        if applet(applet_id).is_none() {
            return Err(AppletsError::UnknownApplet(bounded_id(applet_id)));
        }
        if self.favourites.remove(applet_id) {
            Ok(false)
        } else {
            if self.favourites.len() >= MAX_FAVOURITES {
                return Err(AppletsError::InvalidState(format!(
                    "favourites capped at {MAX_FAVOURITES}"
                )));
            }
            self.favourites.insert(applet_id.to_string());
            Ok(true)
        }
    }

    /// Record an activation the integrator actually performed
    /// (call after executing a plan, not when merely planning).
    /// The transition is validated against forged pub state:
    /// the recent scan is aggregate-bounded and the result is
    /// re-capped, and an over-large launch-count map is
    /// rebuilt from a bounded scan of known ids before the
    /// increment, so one call never scans or grows a flood.
    pub fn record_launch(&mut self, applet_id: &str) -> AppletsResult<()> {
        if applet(applet_id).is_none() {
            return Err(AppletsError::UnknownApplet(bounded_id(applet_id)));
        }
        let mut recent: VecDeque<String> = VecDeque::new();
        recent.push_front(applet_id.to_string());
        for id in self.recent.iter().take(MAX_SCAN_ENTRIES) {
            if recent.len() >= MAX_RECENT {
                break;
            }
            if id != applet_id {
                recent.push_back(id.clone());
            }
        }
        self.recent = recent;
        if self.launch_counts.len() > APPLETS.len() && !self.launch_counts.contains_key(applet_id) {
            // Known ids are at most the catalogue; anything
            // larger is forged/corrupt. Rebuild from a
            // bounded scan rather than retaining whole.
            let rebuilt: BTreeMap<String, u32> = self
                .launch_counts
                .iter()
                .take(MAX_SCAN_ENTRIES)
                .filter(|(id, _)| applet(id).is_some())
                .map(|(id, n)| (id.clone(), *n))
                .collect();
            self.launch_counts = rebuilt;
        }
        let count = self.launch_counts.entry(applet_id.to_string()).or_insert(0);
        *count = count.saturating_add(1);
        Ok(())
    }

    pub fn favourite_applets(&self) -> Vec<&'static Applet> {
        self.favourites
            .iter()
            .take(MAX_SCAN_ENTRIES)
            .filter_map(|id| applet(id))
            .take(MAX_FAVOURITES)
            .collect()
    }

    pub fn recent_applets(&self) -> Vec<&'static Applet> {
        self.recent
            .iter()
            .take(MAX_SCAN_ENTRIES)
            .filter_map(|id| applet(id))
            .take(MAX_RECENT)
            .collect()
    }

    /// Most-launched first (ties by name), for a "frequent" row.
    pub fn frequent_applets(&self, limit: usize) -> Vec<&'static Applet> {
        let mut rows: Vec<(&Applet, u32)> = self
            .launch_counts
            .iter()
            .take(MAX_SCAN_ENTRIES)
            .filter_map(|(id, n)| applet(id).map(|a| (a, *n)))
            .collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.name.cmp(b.0.name)));
        rows.into_iter()
            .take(limit.min(APPLETS.len()))
            .map(|(a, _)| a)
            .collect()
    }

    /// Drop ids the catalogue no longer knows (renamed/removed
    /// applets in an older saved file). Returns how many dropped.
    /// Explicit prune is linear in the collections the caller
    /// already holds; every other transition/render above is
    /// scan-bounded instead.
    pub fn prune_unknown(&mut self) -> usize {
        let before = self
            .favourites
            .len()
            .saturating_add(self.recent.len())
            .saturating_add(self.launch_counts.len());
        self.favourites.retain(|id| applet(id).is_some());
        self.recent.retain(|id| applet(id).is_some());
        self.launch_counts.retain(|id, _| applet(id).is_some());
        let after = self
            .favourites
            .len()
            .saturating_add(self.recent.len())
            .saturating_add(self.launch_counts.len());
        before.saturating_sub(after)
    }

    /// Bounded serializer: only catalogue ids are emitted
    /// (proof26 -- a forged pub-field id containing a newline
    /// injected whole store lines that deserialize then
    /// honored), each collection scan is capped, and the
    /// output reparses to the same capped known state.
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby control panel state v1\n");
        out.push_str(&format!("view={}\n", self.view.slug()));
        for id in self
            .favourites
            .iter()
            .take(MAX_SCAN_ENTRIES)
            .filter(|id| applet(id).is_some())
            .take(MAX_FAVOURITES)
        {
            out.push_str(&format!("favourite={id}\n"));
        }
        let mut seen_recent: BTreeSet<&str> = BTreeSet::new();
        let mut emitted_recent = 0usize;
        for id in self.recent.iter().take(MAX_SCAN_ENTRIES) {
            if emitted_recent >= MAX_RECENT {
                break;
            }
            if applet(id).is_some() && seen_recent.insert(id.as_str()) {
                out.push_str(&format!("recent={id}\n"));
                emitted_recent += 1;
            }
        }
        for (id, n) in self
            .launch_counts
            .iter()
            .take(MAX_SCAN_ENTRIES)
            .filter(|(id, _)| applet(id).is_some())
            .take(APPLETS.len())
        {
            out.push_str(&format!("count={id}:{n}\n"));
        }
        out
    }

    /// Corrupt-tolerant: unknown keys/lines are skipped, unknown
    /// applet ids pruned, caps re-applied. Never fails on shape.
    ///
    /// Aggregate-bounded: only complete lines inside
    /// [`MAX_STATE_BYTES`] / [`MAX_STATE_LINES`] are judged,
    /// each line to [`MAX_STATE_LINE_BYTES`]; a partial line
    /// at the budget edge is ignored whole, never parsed as
    /// a truncated grant. Exact keys/ids grant; folded
    /// respellings (case, fullwidth, invisible, separator
    /// variants) never grant a favourite/recent, and for the
    /// restrictive view/count settings a folded or
    /// wrong-typed duplicate restricts in either order: it
    /// claims the slot at the restrictive value (category
    /// view / no count) so an exact twin cannot grant past
    /// it, and it overrides an earlier exact grant.
    pub fn deserialize(text: &str) -> UserState {
        let mut st = UserState::default();
        // Complete-lines prefix inside the byte budget.
        let budgeted: &str = if text.len() <= MAX_STATE_BYTES {
            text
        } else {
            let mut end = MAX_STATE_BYTES;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            match text[..end].rfind('\n') {
                Some(nl) => &text[..=nl],
                None => "",
            }
        };
        let mut seen_view = false;
        let mut claimed_counts: BTreeSet<&'static str> = BTreeSet::new();
        for line in budgeted.lines().take(MAX_STATE_LINES) {
            if line.len() > MAX_STATE_LINE_BYTES {
                continue;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            // Folded key judgement: separators/invisibles
            // dropped, fullwidth/case folded. Exactness is
            // judged on the trimmed spelling alone.
            let folded = folded_key(key, 16);
            match (key, folded.as_deref()) {
                ("view", _) => {
                    if !seen_view {
                        seen_view = true;
                        if let Some(v) = ViewMode::from_slug(value) {
                            st.view = v;
                        }
                    }
                }
                (_, Some("view")) => {
                    // Folded view key: restrict-never-grant.
                    seen_view = true;
                    st.view = ViewMode::Category;
                }
                // Unknown ids are dropped at insert time, not
                // after the caps fill: otherwise a run of unknown
                // ids crowds out later known favourites/recents.
                // Folded favourite/recent keys or ids never add.
                ("favourite", _) => {
                    if applet(value).is_some() && st.favourites.len() < MAX_FAVOURITES {
                        st.favourites.insert(value.to_string());
                    }
                }
                ("recent", _) => {
                    if applet(value).is_some()
                        && !st.recent.iter().any(|id| id == value)
                        && st.recent.len() < MAX_RECENT
                    {
                        st.recent.push_back(value.to_string());
                    }
                }
                ("count", _) => {
                    let Some((id, n)) = value.rsplit_once(':') else {
                        continue;
                    };
                    if let Some(a) = applet(id) {
                        if claimed_counts.insert(a.id) {
                            // Strict digits only: a wrong-typed
                            // or overflowing first value claims
                            // the slot with no grant, so a
                            // later twin cannot rewrite it.
                            if !n.is_empty()
                                && n.len() <= 10
                                && n.bytes().all(|b| b.is_ascii_digit())
                            {
                                if let Ok(n) = n.parse::<u32>() {
                                    st.launch_counts.insert(a.id.to_string(), n);
                                }
                            }
                        }
                    } else if let Some(a) = folded_applet(id) {
                        // Folded identity in a count line
                        // restricts that applet's count.
                        claimed_counts.insert(a.id);
                        st.launch_counts.remove(a.id);
                    }
                }
                (_, Some("count")) => {
                    if let Some((id, _)) = value.rsplit_once(':') {
                        let target = applet(id).or_else(|| folded_applet(id));
                        if let Some(a) = target {
                            claimed_counts.insert(a.id);
                            st.launch_counts.remove(a.id);
                        }
                    }
                }
                _ => {}
            }
        }
        st.prune_unknown();
        st
    }
}

/// Applet whose folded id matches a folded respelling
/// (`SOUND`, `sou<ZWSP>nd`, fullwidth, `device manager`).
/// Restriction-only judgement: callers use it to claim /
/// restrict a slot, never to grant the respelled identity.
fn folded_applet(id: &str) -> Option<&'static Applet> {
    let folded = folded_key(id, 64)?;
    if folded.is_empty() {
        return None;
    }
    APPLETS
        .iter()
        .find(|a| folded_key(a.id, 64).as_deref() == Some(folded.as_str()))
}

// ------------------------------------------------- credential manager model

/// Credential Manager, metadata only. This model deliberately
/// has no field that could hold a secret: entries describe that
/// a credential exists, where it applies, and when it changed.
/// The secret itself belongs to the platform keyring layer and
/// is never read, returned, logged, or agent-visible here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CredentialKind {
    Web,
    Windows,
    Generic,
    Certificate,
}

impl CredentialKind {
    pub fn label(self) -> &'static str {
        match self {
            CredentialKind::Web => "Web credential",
            CredentialKind::Windows => "Windows credential",
            CredentialKind::Generic => "Generic credential",
            CredentialKind::Certificate => "Certificate-based credential",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CredentialMeta {
    pub id: String,
    pub kind: CredentialKind,
    /// Target the credential applies to: a host or service name.
    /// URLs with embedded credentials are rejected on insert.
    pub target: String,
    /// Display hint only (e.g. an account name the user chose to
    /// label the entry with). Rendered redacted by default.
    pub username_hint: String,
    pub created_unix: u64,
    pub modified_unix: u64,
    /// Whether the keyring layer holds a secret for this entry.
    pub has_secret: bool,
}

impl CredentialMeta {
    /// `alice@example.com` -> `a***@example.com`; short hints
    /// collapse to `***`. Safe for screenshots and audit logs.
    /// Benign hints redact exactly as before; a flood,
    /// control/invisible material, a credential-shaped hint
    /// (assignment, bearer marker, userinfo), or an invalid
    /// domain never renders any part of the value beyond at
    /// most the first visible alphanumeric character.
    pub fn redacted_username(&self) -> String {
        // Length judged before trimming, so a whitespace
        // flood is refused from its byte length alone.
        if self.username_hint.len() > MAX_USERNAME_HINT_CHARS * 4 {
            return "***".to_string();
        }
        let hint = self.username_hint.trim();
        if hint.is_empty() {
            return "(no username hint)".to_string();
        }
        if hint.chars().count() > MAX_USERNAME_HINT_CHARS
            || has_forbidden_text_char(hint)
            || credential_looking(hint)
        {
            return "***".to_string();
        }
        // First *char*, never first byte: `&hint[..1]` panics
        // on a multi-byte first character. It must be visible
        // material (an emoji lead stands exact), not a
        // combining/invisible/punctuation lead that spoofs
        // the redacted form.
        let first = hint.chars().next().unwrap_or('*');
        if first.is_whitespace()
            || first.is_ascii_punctuation()
            || is_invisible_char(first)
            || is_combining_mark(first)
        {
            return "***".to_string();
        }
        match hint.split_once('@') {
            Some((local, domain)) if local.chars().count() > 1 => {
                let domain_ok = !domain.is_empty()
                    && domain.len() <= 253
                    && !domain.chars().any(|c| {
                        c.is_whitespace()
                            || c.is_control()
                            || is_invisible_char(c)
                            || matches!(c, '@' | ':' | '/' | '?' | '#' | '\\')
                    })
                    && domain
                        .chars()
                        .any(|c| c.is_alphanumeric() && !is_invisible_char(c));
                if domain_ok {
                    format!("{first}***@{domain}")
                } else {
                    format!("{first}***")
                }
            }
            _ if hint.chars().count() > 2 => format!("{first}***"),
            _ => "***".to_string(),
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct CredentialVaultMeta {
    entries: BTreeMap<String, CredentialMeta>,
}

impl CredentialVaultMeta {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, mut meta: CredentialMeta) -> AppletsResult<()> {
        if !is_slug(&meta.id) {
            return Err(AppletsError::InvalidCredentialMeta(format!(
                "id must be a slug: {:?}",
                bounded_render(&meta.id, 64)
            )));
        }
        if self.entries.contains_key(&meta.id) {
            return Err(AppletsError::DuplicateCredential(meta.id.clone()));
        }
        if self.entries.len() >= MAX_CREDENTIAL_ENTRIES {
            return Err(AppletsError::InvalidCredentialMeta(format!(
                "credential metadata capped at {MAX_CREDENTIAL_ENTRIES} entries"
            )));
        }
        // Stored spellings are the trimmed ones judged here:
        // padding (including edge newlines) never survives
        // into a list, Debug, or audit render.
        if meta.target.len() > 1024 || meta.username_hint.len() > 2048 {
            return Err(AppletsError::InvalidCredentialMeta(
                "target and username hint must be bounded".into(),
            ));
        }
        let target = meta.target.trim().to_string();
        if target.is_empty() || target.len() > 253 {
            return Err(AppletsError::InvalidCredentialMeta(
                "target must be a non-empty host/service name".into(),
            ));
        }
        // A target must never smuggle a secret or spoof an
        // identity: no userinfo (scheme or bare), assignment,
        // bearer marker, query/fragment/parameter material,
        // percent-encoding, quoting, whitespace, or the
        // control/invisible class; and some visible
        // alphanumeric material must remain.
        let scheme_ok = match target.split_once("://") {
            Some((scheme, rest)) => {
                matches!(
                    folded_key(scheme, 16).as_deref(),
                    Some("http" | "https" | "ssh" | "ftp")
                ) && !rest.is_empty()
                    && !rest.starts_with('/')
            }
            None => true,
        };
        if !scheme_ok
            || credential_looking(&target)
            || target.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || is_invisible_char(c)
                    || matches!(
                        c,
                        '?' | '#'
                            | ';'
                            | '&'
                            | '='
                            | '%'
                            | '"'
                            | '\''
                            | '<'
                            | '>'
                            | '`'
                            | '\\'
                            | '^'
                            | '{'
                            | '}'
                            | '|'
                    )
            })
            || target.matches('@').count() > 1
            || !target
                .chars()
                .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
        {
            return Err(AppletsError::InvalidCredentialMeta(format!(
                "target looks like it embeds credentials or a query: {:?}",
                bounded_render(&target, 64)
            )));
        }
        let hint = meta.username_hint.trim().to_string();
        if hint.chars().count() > MAX_USERNAME_HINT_CHARS
            || has_forbidden_text_char(&hint)
            || credential_looking(&hint)
        {
            return Err(AppletsError::InvalidCredentialMeta(
                "username hint must be a bounded display hint, not credential material".into(),
            ));
        }
        if meta.modified_unix < meta.created_unix {
            return Err(AppletsError::InvalidCredentialMeta(
                "modified before created".into(),
            ));
        }
        // Folded duplicate identity: the same kind, target,
        // and hint under a case/fullwidth/invisible/separator
        // respelling is the same entry, not a second one
        // that spoofs the first in the list. Distinct
        // accounts on one target (different hints) stand.
        let folded_target = folded_key(&target, 253);
        let folded_hint = folded_key(&hint, MAX_USERNAME_HINT_CHARS);
        if let (Some(ft), Some(fh)) = (&folded_target, &folded_hint) {
            if !ft.is_empty() {
                let duplicate = self.entries.values().any(|e| {
                    e.kind == meta.kind
                        && folded_key(&e.target, 253).as_ref() == Some(ft)
                        && folded_key(&e.username_hint, MAX_USERNAME_HINT_CHARS).as_ref()
                            == Some(fh)
                });
                if duplicate {
                    return Err(AppletsError::DuplicateCredential(meta.id.clone()));
                }
            }
        }
        meta.target = target;
        meta.username_hint = hint;
        self.entries.insert(meta.id.clone(), meta);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> AppletsResult<CredentialMeta> {
        if !is_slug(id) {
            return Err(AppletsError::CredentialNotFound(bounded_id(id)));
        }
        self.entries
            .remove(id)
            .ok_or_else(|| AppletsError::CredentialNotFound(bounded_id(id)))
    }

    pub fn get(&self, id: &str) -> Option<&CredentialMeta> {
        if !is_slug(id) {
            return None;
        }
        self.entries.get(id)
    }

    /// Entries sorted by target, then id — the classic list order.
    /// Bounded by [`MAX_CREDENTIAL_ENTRIES`] at insert.
    pub fn list(&self) -> Vec<&CredentialMeta> {
        let mut out: Vec<&CredentialMeta> = self.entries.values().collect();
        out.sort_by(|a, b| a.target.cmp(&b.target).then(a.id.cmp(&b.id)));
        out
    }

    pub fn list_kind(&self, kind: CredentialKind) -> Vec<&CredentialMeta> {
        self.list().into_iter().filter(|e| e.kind == kind).collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ------------------------------------------------------ agent policy/audit

/// Actions an autonomous agent may request against the registry.
/// Note what is absent: there is no execute/open action (agents
/// get launch *plans*; a human confirms execution) and no
/// reveal-credential action at all — it is unrepresentable, not
/// merely denied, so no policy edit can enable it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    ListApplets,
    SearchApplets,
    GetLaunchPlan,
    ReadCredentialMeta,
    ToggleFavourite,
}

impl AgentAction {
    pub const ALL: [AgentAction; 5] = [
        AgentAction::ListApplets,
        AgentAction::SearchApplets,
        AgentAction::GetLaunchPlan,
        AgentAction::ReadCredentialMeta,
        AgentAction::ToggleFavourite,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AgentAction::ListApplets => "list control panel applets",
            AgentAction::SearchApplets => "search control panel applets",
            AgentAction::GetLaunchPlan => "get applet launch plan",
            AgentAction::ReadCredentialMeta => "read credential metadata",
            AgentAction::ToggleFavourite => "toggle applet favourite",
        }
    }

    pub fn is_read_only(self) -> bool {
        !matches!(self, AgentAction::ToggleFavourite)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentRule {
    Allow,
    Deny,
    RequireConfirmation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentDecision {
    Allowed,
    Denied,
    NeedsConfirmation,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuditConfig {
    pub enabled: bool,
    /// Absolute path or `~/...`; `..` segments are rejected.
    pub log_path: String,
    pub retention_days: u32,
    pub max_bytes: u64,
    /// Search queries can contain anything the user typed; the
    /// audit line stores only their length unless this is on.
    pub include_queries: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_path: "~/.local/share/crabby/agent-audit.log".to_string(),
            retention_days: 90,
            max_bytes: 10 * 1024 * 1024,
            include_queries: false,
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Deny-by-default: the default policy is disabled *and* has no
/// rules, so enabling the agent alone grants nothing; each
/// action needs an explicit rule. (Stricter than the read-allow
/// defaults in some sibling modules, per this module's spec.)
#[derive(Clone, PartialEq, Eq)]
pub struct AgentPolicy {
    pub enabled: bool,
    pub rules: BTreeMap<AgentAction, AgentRule>,
    pub audit: AuditConfig,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            rules: BTreeMap::new(),
            audit: AuditConfig::default(),
        }
    }
}

impl AgentPolicy {
    pub fn rule(&self, action: AgentAction) -> AgentRule {
        self.rules.get(&action).copied().unwrap_or(AgentRule::Deny)
    }

    pub fn decide(&self, action: AgentAction, user_confirmed: bool) -> AgentDecision {
        if !self.enabled {
            return AgentDecision::Denied;
        }
        // Revalidated on every decision, not only at gate
        // construction: policy fields are pub, so a mutated
        // policy (audit switched off, path/caps broken)
        // fails closed instead of granting unaudited.
        if !self.validate().is_valid() {
            return AgentDecision::Denied;
        }
        match self.rule(action) {
            AgentRule::Allow => AgentDecision::Allowed,
            AgentRule::Deny => AgentDecision::Denied,
            AgentRule::RequireConfirmation => {
                if user_confirmed {
                    AgentDecision::Allowed
                } else {
                    AgentDecision::NeedsConfirmation
                }
            }
        }
    }

    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::default();
        let audit = &self.audit;
        if self.enabled && !audit.enabled {
            report.errors.push(
                "agent is enabled but audit logging is off; agent actions must be auditable".into(),
            );
        }
        if !self.enabled && self.rules.values().any(|r| *r == AgentRule::Allow) {
            report
                .warnings
                .push("agent is disabled; Allow rules are inert until it is enabled".into());
        }
        if self.rule(AgentAction::ToggleFavourite) == AgentRule::Allow {
            report.warnings.push(
                "agent may toggle favourites without asking first (writes user state)".into(),
            );
        }
        if audit.enabled {
            // Judged on the stored spelling, bounded first:
            // padding, control/invisible material, backslash
            // separators, empty/dot-dot segments in any
            // respelling (fullwidth dots, percent-encoded),
            // a device sink, or a flood path are all errors,
            // never silently trimmed into a different file.
            let path = &audit.log_path;
            let bad_segment = path.len() <= 1024
                && path.split('/').any(|seg| {
                    let dots = seg
                        .chars()
                        .filter(|c| matches!(c, '.' | '\u{ff0e}' | '\u{2024}' | '\u{3002}'))
                        .count();
                    (seg.chars().count() >= 2 && dots == seg.chars().count())
                        || matches!(
                            seg.to_ascii_lowercase().as_str(),
                            "%2e%2e" | "%2e." | ".%2e" | "..%2f" | "%2e%2e%2f"
                        )
                });
            if path.len() > 1024 {
                report
                    .errors
                    .push("audit log path must be at most 1024 bytes".into());
            } else if path.is_empty() || path.trim() != path.as_str() {
                report
                    .errors
                    .push("audit log path must not be empty or padded".into());
            } else if has_forbidden_text_char(path) || path.contains('\\') {
                report.errors.push(
                    "audit log path must not contain control, invisible, or backslash characters"
                        .into(),
                );
            } else if !(path.starts_with('/') || path.starts_with("~/")) {
                report
                    .errors
                    .push("audit log path must be absolute or start with ~/".into());
            } else if path.starts_with("//") || path.contains("//") {
                report
                    .errors
                    .push("audit log path must not contain empty segments".into());
            } else if bad_segment {
                report
                    .errors
                    .push("audit log path must not contain .. segments".into());
            } else if path.ends_with('/') {
                report
                    .errors
                    .push("audit log path must name a file, not a directory".into());
            } else if path == "/dev/null" || path.starts_with("/dev/") {
                report
                    .errors
                    .push("audit log path must not be a device sink".into());
            }
            if audit.retention_days == 0 || audit.retention_days > 3650 {
                report
                    .errors
                    .push("audit retention must be between 1 and 3650 days".into());
            }
            if audit.max_bytes < 64 * 1024 {
                report
                    .errors
                    .push("audit log size cap must be at least 64 KiB".into());
            } else if audit.max_bytes > 1024 * 1024 * 1024 {
                report
                    .errors
                    .push("audit log size cap must be at most 1 GiB".into());
            }
            if audit.include_queries {
                report.warnings.push(
                    "audit log will contain raw search queries; keep off unless debugging".into(),
                );
            }
        }
        report
    }
}

/// One audited agent attempt — allowed, denied, or awaiting
/// confirmation. The gate appends one for *every* call.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub unix_time: u64,
    pub action: AgentAction,
    pub decision: AgentDecision,
    /// Applet id / result count / query length — never a secret,
    /// never a raw query unless `include_queries` is on.
    pub detail: String,
}

impl AuditEntry {
    pub fn to_line(&self) -> String {
        // One bounded line: control/invisible material and
        // credential shapes in a forged detail are sanitized
        // and redacted, never emitted as extra audit rows.
        format!(
            "{} agent {:?} {} {}",
            self.unix_time,
            self.decision,
            self.action.label(),
            bounded_render(&self.detail, 160)
        )
    }
}

/// The only agent-facing surface. Holds the policy and the
/// in-memory audit trail the integrator persists. Methods never
/// execute a launch plan and never return credential secrets
/// (the model has none to return).
#[derive(Clone, Default)]
pub struct AgentGate {
    pub policy: AgentPolicy,
    pub audit_log: Vec<AuditEntry>,
}

impl AgentGate {
    pub fn new(policy: AgentPolicy) -> AppletsResult<Self> {
        let report = policy.validate();
        if report.is_valid() {
            Ok(Self {
                policy,
                audit_log: Vec::new(),
            })
        } else {
            Err(AppletsError::InvalidAgentConfig(report.errors))
        }
    }

    fn gate(
        &mut self,
        action: AgentAction,
        user_confirmed: bool,
        unix_time: u64,
        detail: String,
    ) -> AppletsResult<()> {
        let decision = self.policy.decide(action, user_confirmed);
        if self.policy.audit.enabled {
            // Aggregate-bounded trail: prune the oldest half
            // at the cap (amortized, never quadratic), and
            // store only a bounded, redacted detail.
            if self.audit_log.len() >= MAX_AUDIT_ENTRIES {
                let keep = MAX_AUDIT_ENTRIES / 2;
                let drop = self.audit_log.len().saturating_sub(keep - 1);
                self.audit_log.drain(..drop);
            }
            self.audit_log.push(AuditEntry {
                unix_time,
                action,
                decision,
                detail: bounded_render(&detail, 160),
            });
        }
        match decision {
            AgentDecision::Allowed => Ok(()),
            _ => Err(AppletsError::AgentDenied { action, decision }),
        }
    }

    pub fn list(
        &mut self,
        category: Option<Category>,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<Vec<&'static Applet>> {
        let detail = category
            .map(|c| c.slug().to_string())
            .unwrap_or_else(|| "all".into());
        self.gate(AgentAction::ListApplets, user_confirmed, unix_time, detail)?;
        Ok(match category {
            Some(c) => applets_in(c),
            None => icon_view(),
        })
    }

    pub fn search(
        &mut self,
        query: &str,
        limit: usize,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<Vec<SearchHit>> {
        let detail = if self.policy.audit.include_queries {
            // Even opted-in query logging is bounded and
            // credential-redacted.
            format!("query={:?}", bounded_render(query, 64))
        } else {
            // Bounded count: a flood query is never scanned
            // whole for its audit line.
            let n = query.chars().take(MAX_SEARCH_QUERY_CHARS + 1).count();
            if n > MAX_SEARCH_QUERY_CHARS {
                format!("query_len=>{MAX_SEARCH_QUERY_CHARS}")
            } else {
                format!("query_len={n}")
            }
        };
        self.gate(
            AgentAction::SearchApplets,
            user_confirmed,
            unix_time,
            detail,
        )?;
        Ok(search(query, limit.min(64)))
    }

    /// Returns a plan for a human/integrator to confirm and run;
    /// the gate itself executes nothing.
    pub fn launch_plan(
        &mut self,
        applet_id: &str,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<LaunchPlan> {
        self.gate(
            AgentAction::GetLaunchPlan,
            user_confirmed,
            unix_time,
            format!("applet={}", bounded_render(applet_id, 64)),
        )?;
        plan_launch(applet_id, &[])
    }

    pub fn credential_meta(
        &mut self,
        vault: &CredentialVaultMeta,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<Vec<(String, CredentialKind, String)>> {
        self.gate(
            AgentAction::ReadCredentialMeta,
            user_confirmed,
            unix_time,
            format!("entries={}", vault.len()),
        )?;
        // Target + kind + redacted username only, bounded
        // in count and per-field render.
        Ok(vault
            .list()
            .into_iter()
            .take(MAX_CREDENTIAL_ENTRIES)
            .map(|e| {
                (
                    bounded_render(&e.target, 253),
                    e.kind,
                    e.redacted_username(),
                )
            })
            .collect())
    }

    pub fn toggle_favourite(
        &mut self,
        state: &mut UserState,
        applet_id: &str,
        user_confirmed: bool,
        unix_time: u64,
    ) -> AppletsResult<bool> {
        self.gate(
            AgentAction::ToggleFavourite,
            user_confirmed,
            unix_time,
            format!("applet={}", bounded_render(applet_id, 64)),
        )?;
        state.toggle_favourite(applet_id)
    }
}

// ------------------------------------------- bounded Debug impls
//
// Derived Debug would echo forged pub fields whole: a
// 100k-char id, a credential hint, a flooded audit log.
// These manual impls bound every string, redact credential
// material, and itemise at most eight entries per
// collection plus the true total. Benign small values keep
// their field names and exact short strings.

impl fmt::Debug for Mapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mapping::Sibling { program, args } => f
                .debug_struct("Sibling")
                .field("program", &bounded_render(program, 64))
                .field(
                    "args",
                    &bounded_debug_strings(args.iter().copied(), args.len()),
                )
                .finish(),
            Mapping::Settings { page, anchor } => f
                .debug_struct("Settings")
                .field("page", &bounded_render(page, 64))
                .field("anchor", &bounded_render(anchor, 64))
                .finish(),
            Mapping::Collection { filter } => f
                .debug_struct("Collection")
                .field("filter", &bounded_render(filter, 64))
                .finish(),
            Mapping::NotImplemented { reason } => f
                .debug_struct("NotImplemented")
                .field("reason", &bounded_render(reason, 128))
                .finish(),
        }
    }
}

impl fmt::Debug for Applet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Applet")
            .field("id", &bounded_render(self.id, 64))
            .field("name", &bounded_render(self.name, 64))
            .field("category", &self.category)
            .field(
                "keywords",
                &bounded_debug_strings(self.keywords.iter().copied(), self.keywords.len()),
            )
            .field("description", &bounded_render(self.description, 128))
            .field("windows_ref", &bounded_render(self.windows_ref, 64))
            .field("status", &self.status)
            .field("mapping", &self.mapping)
            .field("admin", &self.admin)
            .finish()
    }
}

impl fmt::Debug for CategoryBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CategoryBlock")
            .field("category", &self.category)
            .field(
                "task_links",
                &bounded_debug_strings(self.task_links.iter().map(|a| a.id), self.task_links.len()),
            )
            .field(
                "applets",
                &bounded_debug_strings(self.applets.iter().map(|a| a.id), self.applets.len()),
            )
            .finish()
    }
}

impl fmt::Debug for LaunchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LaunchKind::SiblingBinary { program, args } => f
                .debug_struct("SiblingBinary")
                .field("program", &bounded_render(program, 64))
                .field(
                    "args",
                    &bounded_debug_strings(args.iter().map(|a| a.as_str()), args.len()),
                )
                .finish(),
            LaunchKind::SettingsDeepLink { uri, page, anchor } => f
                .debug_struct("SettingsDeepLink")
                .field("uri", &bounded_render(uri, 128))
                .field("page", &bounded_render(page, 64))
                .field("anchor", &bounded_render(anchor, 64))
                .finish(),
            LaunchKind::Collection { filter } => f
                .debug_struct("Collection")
                .field("filter", &bounded_render(filter, 64))
                .finish(),
        }
    }
}

impl fmt::Debug for LaunchPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchPlan")
            .field("applet_id", &bounded_render(self.applet_id, 64))
            .field("kind", &self.kind)
            .field("requires_confirmation", &self.requires_confirmation)
            .field("status", &self.status)
            .finish()
    }
}

impl fmt::Debug for UserState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let counts: Vec<String> = self
            .launch_counts
            .iter()
            .take(8)
            .map(|(id, n)| format!("{}:{n}", bounded_render(id, 64)))
            .collect();
        f.debug_struct("UserState")
            .field("view", &self.view)
            .field(
                "favourites",
                &bounded_debug_strings(
                    self.favourites.iter().map(|id| id.as_str()),
                    self.favourites.len(),
                ),
            )
            .field(
                "recent",
                &bounded_debug_strings(self.recent.iter().map(|id| id.as_str()), self.recent.len()),
            )
            .field("launch_counts", &counts)
            .field("launch_counts_total", &self.launch_counts.len())
            .finish()
    }
}

impl fmt::Debug for CredentialMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The username hint is never echoed raw, even in
        // Debug: only its redacted form is renderable.
        f.debug_struct("CredentialMeta")
            .field("id", &bounded_render(&self.id, 64))
            .field("kind", &self.kind)
            .field("target", &bounded_render(&self.target, 128))
            .field("username_hint", &self.redacted_username())
            .field("created_unix", &self.created_unix)
            .field("modified_unix", &self.modified_unix)
            .field("has_secret", &self.has_secret)
            .finish()
    }
}

impl fmt::Debug for CredentialVaultMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries: Vec<&CredentialMeta> = self.entries.values().take(8).collect();
        f.debug_struct("CredentialVaultMeta")
            .field("entries", &entries)
            .field("entries_total", &self.entries.len())
            .finish()
    }
}

impl fmt::Debug for AuditConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditConfig")
            .field("enabled", &self.enabled)
            .field("log_path", &bounded_render(&self.log_path, 128))
            .field("retention_days", &self.retention_days)
            .field("max_bytes", &self.max_bytes)
            .field("include_queries", &self.include_queries)
            .finish()
    }
}

impl fmt::Debug for ValidationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidationReport")
            .field(
                "errors",
                &bounded_debug_strings(self.errors.iter().map(|e| e.as_str()), self.errors.len()),
            )
            .field(
                "warnings",
                &bounded_debug_strings(
                    self.warnings.iter().map(|e| e.as_str()),
                    self.warnings.len(),
                ),
            )
            .finish()
    }
}

impl fmt::Debug for AgentPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentPolicy")
            .field("enabled", &self.enabled)
            .field("rules", &self.rules)
            .field("audit", &self.audit)
            .finish()
    }
}

impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEntry")
            .field("unix_time", &self.unix_time)
            .field("action", &self.action)
            .field("decision", &self.decision)
            .field("detail", &bounded_render(&self.detail, 160))
            .finish()
    }
}

impl fmt::Debug for AgentGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entries: Vec<&AuditEntry> = self.audit_log.iter().take(8).collect();
        f.debug_struct("AgentGate")
            .field("policy", &self.policy)
            .field("audit_log", &entries)
            .field("audit_log_total", &self.audit_log.len())
            .finish()
    }
}

impl fmt::Debug for AppletCategoryInventory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppletCategoryInventory")
            .field("category_label", &bounded_render(self.category_label, 64))
            .field("total", &self.total)
            .field("mapped", &self.mapped)
            .field("admin", &self.admin)
            .finish()
    }
}

impl fmt::Debug for AppletInventoryHealth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let most: Vec<String> = self
            .most_launched
            .iter()
            .take(8)
            .map(|(id, n)| format!("{}:{n}", bounded_render(id, 64)))
            .collect();
        f.debug_struct("AppletInventoryHealth")
            .field("total", &self.total)
            .field("available", &self.available)
            .field("partial", &self.partial)
            .field("model_only", &self.model_only)
            .field("not_implemented", &self.not_implemented)
            .field("sibling_mapped", &self.sibling_mapped)
            .field("settings_mapped", &self.settings_mapped)
            .field("collection_mapped", &self.collection_mapped)
            .field("admin_applets", &self.admin_applets)
            .field("confirmation_gated", &self.confirmation_gated)
            .field("per_category_total", &self.per_category.len())
            .field(
                "gap_ids",
                &bounded_debug_strings(self.gap_ids.iter().copied(), self.gap_ids.len()),
            )
            .field(
                "model_only_ids",
                &bounded_debug_strings(
                    self.model_only_ids.iter().copied(),
                    self.model_only_ids.len(),
                ),
            )
            .field("favourites_known", &self.favourites_known)
            .field("favourites_unknown", &self.favourites_unknown)
            .field("recent_known", &self.recent_known)
            .field("recent_unknown", &self.recent_unknown)
            .field("recent_duplicates", &self.recent_duplicates)
            .field("launches_total", &self.launches_total)
            .field("launch_count_unknown", &self.launch_count_unknown)
            .field("most_launched", &most)
            .field("most_launched_total", &self.most_launched.len())
            .field("catalogue_valid", &self.catalogue_valid)
            .field("truncated", &self.truncated)
            .finish()
    }
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_is_complete_and_valid() {
        assert_eq!(validate_catalogue(), Vec::<String>::new());
        // The applets named in the spec must all be present.
        for id in [
            "programs-and-features",
            "device-manager",
            "disk-management",
            "event-viewer",
            "services",
            "windows-firewall",
            "network-connections",
            "power-options",
            "sound",
            "mouse",
            "keyboard",
            "fonts",
            "region",
            "date-and-time",
            "user-accounts",
            "credential-manager",
            "backup-and-restore",
            "recovery",
            "system",
            "administrative-tools",
        ] {
            assert!(applet(id).is_some(), "missing applet {id}");
        }
        assert!(
            APPLETS.len() >= 50,
            "catalogue too small: {}",
            APPLETS.len()
        );
        for cat in Category::ALL {
            assert!(
                !applets_in(cat).is_empty(),
                "empty category {}",
                cat.label()
            );
        }
    }

    #[test]
    fn mapping_coverage_is_honest_and_counted() {
        let c = coverage();
        assert_eq!(c.total, APPLETS.len());
        assert_eq!(
            c.available + c.partial + c.model_only + c.not_implemented,
            c.total
        );
        assert_eq!(c.mapped() + c.not_implemented, c.total);
        // Every mapped applet produces a plan; every gap refuses
        // with a reason. No silent dead ends in either direction.
        for a in APPLETS {
            match plan_launch(a.id, &[]) {
                Ok(plan) => {
                    assert!(a.status.is_mapped(), "{} planned but unmapped", a.id);
                    assert_eq!(plan.applet_id, a.id);
                }
                Err(AppletsError::NotImplemented { reason, .. }) => {
                    assert_eq!(a.status, Status::NotImplemented);
                    assert!(!reason.trim().is_empty());
                }
                Err(e) => panic!("{}: unexpected plan error {e}", a.id),
            }
        }
        // Coverage floor: most classic applets map somewhere, and
        // the gaps are the documented minority, not the norm.
        assert!(
            c.mapped_pct_tenths() >= 700,
            "mapped only {}%",
            c.mapped_pct_tenths() / 10
        );
        assert!(c.available >= 8, "expected sibling-binary applets");
        let per_cat: usize = Category::ALL
            .iter()
            .map(|cat| coverage_in(*cat).total)
            .sum();
        assert_eq!(per_cat, c.total);
    }

    #[test]
    fn chief0941_coverage_forged_counts_saturate() {
        // Regression (chief0941): Coverage fields are public, so
        // a forged/inconsistent count (not_implemented > total,
        // or a huge total) underflowed/overflowed mapped() and
        // the percent math (panic in debug, wrap in release).
        let forged = Coverage {
            total: 3,
            available: usize::MAX,
            partial: 0,
            model_only: 0,
            not_implemented: 9,
        };
        assert_eq!(forged.mapped(), 0);
        assert_eq!(forged.mapped_pct_tenths(), 0);
        assert_eq!(forged.available_pct_tenths(), 1000);
        let huge = Coverage {
            total: usize::MAX,
            available: usize::MAX / 2,
            partial: 0,
            model_only: 0,
            not_implemented: 0,
        };
        assert_eq!(huge.mapped(), usize::MAX);
        assert_eq!(huge.mapped_pct_tenths(), 1000);
        assert_eq!(huge.available_pct_tenths(), 499);
    }

    #[test]
    fn install_crabby_linux_applet_is_honest_and_confirmed() {
        let a = applet("install-crabby-linux").expect("installer applet catalogued");
        // Dry-run prototype: Partial, never claimed Available,
        // and the description says so where users read it.
        assert_eq!(a.status, Status::Partial);
        assert!(a.description.contains("dry-run"), "{}", a.description);
        assert!(a.admin);
        let plan = plan_launch("install-crabby-linux", &[]).unwrap();
        assert!(plan.requires_confirmation, "admin applet must confirm");
        assert_eq!(plan.describe(), "crabby-installer");
        // Searchable by the words a user would type.
        assert!(search("install linux", 5)
            .iter()
            .any(|h| h.applet.id == "install-crabby-linux"));
        // Caller-supplied args still refused outright.
        assert!(plan_launch("install-crabby-linux", &["--yes"]).is_err());
    }

    #[test]
    fn category_and_icon_views_cover_everything_once() {
        let blocks = category_view();
        assert_eq!(blocks.len(), Category::ALL.len());
        let grouped: usize = blocks.iter().map(|b| b.applets.len()).sum();
        assert_eq!(grouped, APPLETS.len());
        for b in &blocks {
            assert!(b.task_links.len() <= 3);
            assert!(b.task_links.iter().all(|a| a.status.is_mapped()));
            assert!(b.applets.iter().all(|a| a.category == b.category));
        }
        let flat = icon_view();
        assert_eq!(flat.len(), APPLETS.len());
        let mut names: Vec<&str> = flat.iter().map(|a| a.name).collect();
        let sorted = {
            let mut v = names.clone();
            v.sort();
            v
        };
        assert_eq!(names, sorted);
        names.dedup();
        assert_eq!(names.len(), APPLETS.len());
        // Admin collection is a real, non-empty subset.
        let admin = admin_applets();
        assert!(admin.len() >= 10 && admin.iter().all(|a| a.admin));
    }

    #[test]
    fn layout_geometry_is_pinned() {
        let cat = layout_for(ViewMode::Category, 1080);
        assert!(cat.grouped && cat.show_task_links && cat.columns == 3);
        let large = layout_for(ViewMode::LargeIcons, 896);
        assert_eq!(
            (large.icon_px, large.columns, large.grouped),
            (48, 8, false)
        );
        let small = layout_for(ViewMode::SmallIcons, 660);
        assert_eq!((small.icon_px, small.columns), (16, 3));
        // Narrow windows still get one column, never zero.
        for view in ViewMode::ALL {
            assert_eq!(layout_for(view, 10).columns, 1);
            assert_eq!(ViewMode::from_slug(view.slug()), Some(view));
        }
    }

    #[test]
    fn search_ranks_exact_then_keyword_then_text() {
        let hits = search("sound", 10);
        assert_eq!(hits[0].applet.id, "sound");
        assert_eq!(search("uninstall", 5)[0].applet.id, "programs-and-features");
        assert_eq!(search("Device Manager", 5)[0].applet.id, "device-manager");
        assert_eq!(
            search("appwiz.cpl", 5)[0].applet.id,
            "programs-and-features"
        );
        assert_eq!(search("firewall", 5)[0].applet.id, "windows-firewall");
        assert_eq!(
            search("saved passwords", 5)[0].applet.id,
            "credential-manager"
        );
        // Multi-token and fuzzy fallbacks still find the applet.
        assert!(search("disk partitions", 10)
            .iter()
            .any(|h| h.applet.id == "disk-management"));
        assert!(search("dvcmngr", 10)
            .iter()
            .any(|h| h.applet.id == "device-manager"));
        // Deterministic: same query, same order; scores descending.
        let a = search("settings", 20);
        let b = search("settings", 20);
        assert_eq!(a, b);
        assert!(a.windows(2).all(|w| w[0].score >= w[1].score));
        // Empty query = everything, alphabetical; nonsense = nothing.
        assert_eq!(search("", usize::MAX).len(), APPLETS.len());
        assert!(search("zzzzqqqq", 10).is_empty());
        assert_eq!(search("sound", 1).len(), 1);
    }

    #[test]
    fn launch_plans_are_shell_free_and_allowlisted() {
        let plan = plan_launch("device-manager", &[]).unwrap();
        assert_eq!(
            plan.kind,
            LaunchKind::SiblingBinary {
                program: "crabby-devmgr".into(),
                args: vec![]
            }
        );
        assert!(plan.requires_confirmation, "admin applet must confirm");
        let plan = plan_launch("programs-and-features", &[]).unwrap();
        match &plan.kind {
            LaunchKind::SettingsDeepLink { uri, .. } => {
                assert_eq!(uri, "crabby://settings/apps#installed")
            }
            other => panic!("expected deep link, got {other:?}"),
        }
        assert!(matches!(
            plan_launch("administrative-tools", &[]).unwrap().kind,
            LaunchKind::Collection { filter: "admin" }
        ));
        assert!(
            plan_launch("credential-manager", &[])
                .unwrap()
                .requires_confirmation
        );
        // Round 3 completed the map: no applet is a gap any more.
        assert_eq!(coverage().not_implemented, 0);
        match &plan_launch("speech-recognition", &[]).unwrap().kind {
            LaunchKind::SettingsDeepLink { uri, .. } => {
                assert_eq!(uri, "crabby://settings/speech#profiles")
            }
            other => panic!("expected deep link, got {other:?}"),
        }
        match &plan_launch("fonts", &[]).unwrap().kind {
            LaunchKind::SettingsDeepLink { uri, .. } => {
                assert_eq!(uri, "crabby://settings/fonts#families")
            }
            other => panic!("expected deep link, got {other:?}"),
        }
        assert!(matches!(
            plan_launch("nope", &[]),
            Err(AppletsError::UnknownApplet(_))
        ));
        // Caller-supplied extras are always refused, even benign ones.
        for extra in [&["--help"][..], &["; rm -rf ~"][..], &["x"][..]] {
            assert!(matches!(
                plan_launch("services", extra),
                Err(AppletsError::UnsafeLaunch(_))
            ));
        }
    }

    #[test]
    fn argv_validation_refuses_shell_payloads() {
        for (program, args) in [
            ("sh", &["-c", "id"][..]),
            ("bash", &[][..]),
            ("cmd.exe", &["/c", "dir"][..]),
            ("powershell", &["-Command", "id"][..]),
            ("rundll32", &["shell32.dll,Control_RunDLL"][..]),
            ("control.exe", &["appwiz.cpl"][..]),
            ("sudo", &["crabby-services"][..]),
            ("/usr/bin/crabby-services", &[][..]),
            ("../crabby-services", &[][..]),
            ("not-a-crabby-binary", &[][..]),
            ("crabby-services", &[";id"][..]),
            ("crabby-services", &["$(id)"][..]),
            ("crabby-services", &["a|b"][..]),
            ("crabby-services", &["a&&b"][..]),
            ("crabby-services", &["`id`"][..]),
            ("crabby-services", &["--exec=id"][..]),
            ("crabby-services", &["../../etc/passwd"][..]),
            ("crabby-services", &["https://example.com/x"][..]),
            ("crabby-services", &["two words"][..]),
            ("crabby-services", &[""][..]),
        ] {
            assert!(
                validate_argv(program, args).is_err(),
                "must refuse {program} {args:?}"
            );
        }
        // Registry vocabulary passes.
        assert!(validate_argv("crabby-devmgr", &[]).is_ok());
        assert!(validate_argv("crabby-browser", &["--settings"]).is_ok());
        assert!(validate_argv("crabby-shell", &["--about"]).is_ok());
        // And every catalogue entry already satisfies it.
        for a in APPLETS {
            if let Mapping::Sibling { program, args } = a.mapping {
                assert!(validate_argv(program, args).is_ok(), "{}", a.id);
            }
        }
    }

    #[test]
    fn favourites_recent_and_state_roundtrip() {
        let mut st = UserState::default();
        assert_eq!(st.view, ViewMode::Category);
        assert!(st.toggle_favourite("sound").unwrap());
        assert!(st.toggle_favourite("mouse").unwrap());
        assert!(!st.toggle_favourite("sound").unwrap());
        assert!(st.toggle_favourite("nope").is_err());
        for id in ["sound", "mouse", "sound", "keyboard"] {
            st.record_launch(id).unwrap();
        }
        // Most-recent first, de-duplicated.
        let recent: Vec<&str> = st.recent_applets().iter().map(|a| a.id).collect();
        assert_eq!(recent, ["keyboard", "sound", "mouse"]);
        assert_eq!(st.frequent_applets(1)[0].id, "sound");
        st.view = ViewMode::SmallIcons;
        let back = UserState::deserialize(&st.serialize());
        assert_eq!(back, st);
        // Corrupt / stale files degrade, never crash.
        let messy = UserState::deserialize(
            "view=bogus\nfavourite=sound\nfavourite=gone-applet\nrecent=mouse\nrecent=mouse\n\
             count=sound:notanumber\ncount=mouse:3\nunknown=line\nno-equals\n",
        );
        assert_eq!(messy.view, ViewMode::Category);
        assert_eq!(messy.favourite_applets().len(), 1);
        assert_eq!(messy.recent_applets().len(), 1);
        assert_eq!(messy.launch_counts.get("mouse"), Some(&3));
        // Recent cap holds under churn.
        let mut churn = UserState::default();
        for a in APPLETS.iter().take(MAX_RECENT + 5) {
            churn.record_launch(a.id).unwrap();
        }
        assert_eq!(churn.recent.len(), MAX_RECENT);
    }

    #[test]
    fn credential_model_holds_metadata_never_secrets() {
        let mut vault = CredentialVaultMeta::new();
        let meta = CredentialMeta {
            id: "example-web".into(),
            kind: CredentialKind::Web,
            target: "example.com".into(),
            username_hint: "alice@example.com".into(),
            created_unix: 100,
            modified_unix: 200,
            has_secret: true,
        };
        assert_eq!(meta.redacted_username(), "a***@example.com");
        vault.add(meta.clone()).unwrap();
        assert!(matches!(
            vault.add(meta),
            Err(AppletsError::DuplicateCredential(_))
        ));
        // Targets smuggling credentials are refused.
        for target in [
            "https://alice:hunter2@example.com",
            "example.com?token=x",
            "a b",
            "",
        ] {
            let bad = CredentialMeta {
                id: "bad".into(),
                kind: CredentialKind::Generic,
                target: target.into(),
                username_hint: String::new(),
                created_unix: 0,
                modified_unix: 0,
                has_secret: false,
            };
            assert!(vault.add(bad).is_err(), "must refuse target {target:?}");
        }
        assert_eq!(vault.list_kind(CredentialKind::Web).len(), 1);
        assert!(vault.remove("example-web").is_ok());
        assert!(vault.is_empty());
        assert!(matches!(
            vault.remove("example-web"),
            Err(AppletsError::CredentialNotFound(_))
        ));
    }

    #[test]
    fn agent_is_deny_by_default_and_always_audited() {
        // Default policy: disabled, no rules -> everything denied,
        // even read-only list, even "confirmed".
        let mut gate = AgentGate::new(AgentPolicy::default()).unwrap();
        assert!(gate.list(None, true, 1).is_err());
        assert!(gate.search("sound", 5, true, 2).is_err());
        assert!(gate.launch_plan("sound", true, 3).is_err());
        assert_eq!(gate.audit_log.len(), 3);
        assert!(gate
            .audit_log
            .iter()
            .all(|e| e.decision == AgentDecision::Denied));

        // Enabling alone grants nothing without explicit rules.
        let mut policy = AgentPolicy {
            enabled: true,
            ..AgentPolicy::default()
        };
        let mut gate = AgentGate::new(policy.clone()).unwrap();
        assert!(gate.list(None, false, 4).is_err());

        // Explicit read rules work; write/plan stay gated.
        policy
            .rules
            .insert(AgentAction::ListApplets, AgentRule::Allow);
        policy
            .rules
            .insert(AgentAction::SearchApplets, AgentRule::Allow);
        policy
            .rules
            .insert(AgentAction::GetLaunchPlan, AgentRule::RequireConfirmation);
        let mut gate = AgentGate::new(policy).unwrap();
        assert_eq!(gate.list(None, false, 5).unwrap().len(), APPLETS.len());
        assert_eq!(
            gate.search("sound", 5, false, 6).unwrap()[0].applet.id,
            "sound"
        );
        // Query text is not in the audit line by default.
        assert!(gate
            .audit_log
            .last()
            .unwrap()
            .detail
            .contains("query_len=5"));
        assert!(matches!(
            gate.launch_plan("services", false, 7),
            Err(AppletsError::AgentDenied {
                decision: AgentDecision::NeedsConfirmation,
                ..
            })
        ));
        let plan = gate.launch_plan("services", true, 8).unwrap();
        assert_eq!(plan.describe(), "crabby-services");
        // Favourite toggle has no rule -> denied; state untouched.
        let mut st = UserState::default();
        assert!(gate.toggle_favourite(&mut st, "sound", true, 9).is_err());
        assert!(st.favourites.is_empty());
        // Every attempt above was audited, in order.
        assert_eq!(gate.audit_log.len(), 5);
        assert!(gate.audit_log.iter().all(|e| !e.to_line().contains('\n')));
    }

    #[test]
    fn agent_config_validation_fails_closed() {
        // Enabled without audit is an error, gate refuses to build.
        let mut policy = AgentPolicy {
            enabled: true,
            ..AgentPolicy::default()
        };
        policy.audit.enabled = false;
        assert!(!policy.validate().is_valid());
        assert!(AgentGate::new(policy).is_err());
        // Bad audit paths / caps are errors.
        for path in ["relative.log", "~/../escape.log", "~/dir/"] {
            let mut p = AgentPolicy::default();
            p.audit.log_path = path.into();
            assert!(!p.validate().is_valid(), "path {path}");
        }
        let mut p = AgentPolicy::default();
        p.audit.retention_days = 0;
        assert!(!p.validate().is_valid());
        // Read-only classification is what docs/policy UI rely on.
        assert!(
            AgentAction::ALL
                .iter()
                .filter(|a| !a.is_read_only())
                .count()
                == 1
        );
    }
    #[test]
    fn chunk3_catalogue_counts_and_confirmation_flags() {
        let coverage = coverage();
        assert_eq!(coverage.total, 61);
        assert_eq!(coverage.available, 8);
        assert_eq!(coverage.partial, 9);
        assert_eq!(coverage.model_only, 44);
        assert_eq!(coverage.not_implemented, 0);
        assert_eq!(admin_applets().len(), 24);
        // Every admin applet and Credential Manager requires
        // confirmation; no other applet does.
        for a in APPLETS {
            let plan = plan_launch(a.id, &[]).unwrap();
            assert_eq!(
                plan.requires_confirmation,
                a.admin || a.id == "credential-manager",
                "{}",
                a.id
            );
        }
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    fn meta(hint: &str) -> CredentialMeta {
        CredentialMeta {
            id: "x".into(),
            kind: CredentialKind::Generic,
            target: "example.com".into(),
            username_hint: hint.into(),
            created_unix: 0,
            modified_unix: 0,
            has_secret: false,
        }
    }
    #[test]
    fn redacted_username_multibyte_first_char_never_panics() {
        assert_eq!(
            meta("\u{e9}lise@example.com").redacted_username(),
            "\u{e9}***@example.com"
        );
        assert_eq!(meta("\u{e9}\u{e9}\u{e9}").redacted_username(), "\u{e9}***");
        assert_eq!(meta("\u{1f600}abc").redacted_username(), "\u{1f600}***");
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    #[test]
    fn proof15_unknown_favourites_must_not_crowd_out_known() {
        // Unknown ids must not consume the favourites/recent caps
        // before pruning, crowding out a later known applet.
        let mut text = String::new();
        for i in 0..MAX_FAVOURITES {
            text.push_str(&format!("favourite=unknown-{i}\n"));
        }
        text.push_str("favourite=sound\n");
        for i in 0..MAX_RECENT {
            text.push_str(&format!("recent=unknown-{i}\n"));
        }
        text.push_str("recent=sound\n");
        let st = UserState::deserialize(&text);
        assert!(
            st.favourites.contains("sound"),
            "unknown favourites crowded out sound: {:?}",
            st.favourites
        );
        assert!(
            st.recent.iter().any(|id| id == "sound"),
            "unknown recents crowded out sound: {:?}",
            st.recent
        );
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_forged_user_state_cannot_inject_view_line() {
        let mut st = UserState::default();
        st.favourites.insert("sound\nview=large-icons".into());
        st.recent.push_back("sound\nview=large-icons".into());
        st.launch_counts.insert("sound\nview=large-icons".into(), 3);
        st.launch_counts.insert("sound".into(), u32::MAX);
        let reloaded = UserState::deserialize(&st.serialize());
        assert_eq!(
            reloaded.view,
            ViewMode::Category,
            "forged favourite id injected a view= line on serialize"
        );
        assert!(reloaded.favourites.is_empty());
        assert!(reloaded.recent.is_empty());
        // A forged maxed count must not panic the next launch.
        let mut st2 = reloaded;
        assert!(st2.record_launch("sound").is_ok());
        assert_eq!(st2.launch_counts["sound"], u32::MAX);
    }
    #[test]
    fn proof30_applet_state_duplicate_view_first_wins() {
        let st = UserState::deserialize("view=category\nview=large-icons\n");
        assert_eq!(st.view, ViewMode::Category, "duplicate rewrote view mode");
    }
}

// ---------- applet inventory / health digest (scope bundle) ----------
//
// Pure, non-visual planning surface: one bounded digest over
// the static applet catalogue plus the caller's saved
// [`UserState`] (favourites / recent / launch counts), for a
// Control Panel status line or an agent inventory answer. It
// launches nothing, mutates nothing, and never echoes unknown
// caller ids: stale favourites/recents/counts are counted, not
// named, and every name in the output is a static catalogue id
// or category label. Forged/oversized state fails closed:
// each collection scan is capped, launch totals saturate, and
// truncation is reported instead of prefix-judged as whole.

/// Hard cap on saved-state entries judged per collection by
/// [`plan_applet_inventory_health`]. Real state is capped far
/// below this ([`MAX_FAVOURITES`] / [`MAX_RECENT`]); anything
/// larger is forged or corrupt and is counted as truncated.
pub const MAX_APPLET_DIGEST_SCAN: usize = 4096;

/// Hard cap on static applet ids itemised per list in the
/// digest (gaps, model-only, most-launched). Counts stay
/// exact past the cap; only the lists stop.
pub const MAX_APPLET_DIGEST_LIST: usize = 32;

/// Bounded per-category inventory counts, classic order.
#[derive(Clone, PartialEq, Eq)]
pub struct AppletCategoryInventory {
    pub category_label: &'static str,
    pub total: usize,
    pub mapped: usize,
    pub admin: usize,
}

/// Inventory + health digest for the applet catalogue and one
/// saved user state. Counts and static names only.
#[derive(Clone, PartialEq, Eq)]
pub struct AppletInventoryHealth {
    pub total: usize,
    pub available: usize,
    pub partial: usize,
    pub model_only: usize,
    pub not_implemented: usize,
    pub sibling_mapped: usize,
    pub settings_mapped: usize,
    pub collection_mapped: usize,
    pub admin_applets: usize,
    /// Applets whose launch plan requires confirmation
    /// (admin applets and Credential Manager).
    pub confirmation_gated: usize,
    pub per_category: Vec<AppletCategoryInventory>,
    /// Static ids of not-implemented applets, capped.
    pub gap_ids: Vec<&'static str>,
    /// Static ids of model-only applets, capped.
    pub model_only_ids: Vec<&'static str>,
    pub favourites_known: usize,
    pub favourites_unknown: usize,
    pub recent_known: usize,
    pub recent_unknown: usize,
    pub recent_duplicates: usize,
    /// Saturating sum of launch counts for known applets.
    pub launches_total: u64,
    pub launch_count_unknown: usize,
    /// Most-launched known applets: (static id, count),
    /// count-descending then id order, capped.
    pub most_launched: Vec<(&'static str, u32)>,
    /// [`validate_catalogue`] found no structural fault.
    pub catalogue_valid: bool,
    /// True when any saved-state scan hit its cap.
    pub truncated: bool,
}

impl AppletInventoryHealth {
    /// Applets with any Crabby equivalent.
    pub fn mapped(&self) -> usize {
        self.total.saturating_sub(self.not_implemented)
    }

    /// Mapped share in tenths of a percent, integer math.
    pub fn mapped_pct_tenths(&self) -> u32 {
        pct_tenths(self.mapped(), self.total)
    }

    /// Saved state references only catalogue applets, with no
    /// duplicates and no truncated judgement.
    pub fn state_clean(&self) -> bool {
        !self.truncated
            && self.favourites_unknown == 0
            && self.recent_unknown == 0
            && self.recent_duplicates == 0
            && self.launch_count_unknown == 0
    }

    /// Catalogue valid and saved state clean.
    pub fn healthy(&self) -> bool {
        self.catalogue_valid && self.state_clean()
    }

    /// One-line counts-only summary; no caller ids.
    pub fn summary(&self) -> String {
        format!(
            "{}/{} applet(s) mapped ({} available, {} partial, {} model-only, \
             {} not implemented), {} admin, {} favourite(s), {} recent, \
             {} launch(es){}",
            self.mapped(),
            self.total,
            self.available,
            self.partial,
            self.model_only,
            self.not_implemented,
            self.admin_applets,
            self.favourites_known,
            self.recent_known,
            self.launches_total,
            if self.truncated { ", truncated" } else { "" },
        )
    }
}

/// Build the inventory/health digest. Planning only: reads the
/// static catalogue and the supplied state, mutates neither,
/// and bounds every scan (see caps above).
pub fn plan_applet_inventory_health(state: &UserState) -> AppletInventoryHealth {
    let cov = coverage();
    let mut sibling_mapped = 0usize;
    let mut settings_mapped = 0usize;
    let mut collection_mapped = 0usize;
    let mut admin_applets = 0usize;
    let mut confirmation_gated = 0usize;
    let mut gap_ids: Vec<&'static str> = Vec::new();
    let mut model_only_ids: Vec<&'static str> = Vec::new();
    for a in APPLETS {
        match a.mapping {
            Mapping::Sibling { .. } => sibling_mapped += 1,
            Mapping::Settings { .. } => settings_mapped += 1,
            Mapping::Collection { .. } => collection_mapped += 1,
            Mapping::NotImplemented { .. } => {}
        }
        if a.admin {
            admin_applets += 1;
        }
        if a.admin || a.id == "credential-manager" {
            confirmation_gated += 1;
        }
        if a.status == Status::NotImplemented && gap_ids.len() < MAX_APPLET_DIGEST_LIST {
            gap_ids.push(a.id);
        }
        if a.status == Status::ModelOnly && model_only_ids.len() < MAX_APPLET_DIGEST_LIST {
            model_only_ids.push(a.id);
        }
    }

    let per_category: Vec<AppletCategoryInventory> = Category::ALL
        .into_iter()
        .map(|cat| {
            let in_cat = applets_in(cat);
            AppletCategoryInventory {
                category_label: cat.label(),
                total: in_cat.len(),
                mapped: in_cat.iter().filter(|a| a.status.is_mapped()).count(),
                admin: in_cat.iter().filter(|a| a.admin).count(),
            }
        })
        .collect();

    let truncated = state.favourites.len() > MAX_APPLET_DIGEST_SCAN
        || state.recent.len() > MAX_APPLET_DIGEST_SCAN
        || state.launch_counts.len() > MAX_APPLET_DIGEST_SCAN;

    let mut favourites_known = 0usize;
    let mut favourites_unknown = 0usize;
    for id in state.favourites.iter().take(MAX_APPLET_DIGEST_SCAN) {
        if applet(id).is_some() {
            favourites_known += 1;
        } else {
            favourites_unknown += 1;
        }
    }

    let mut recent_known = 0usize;
    let mut recent_unknown = 0usize;
    let mut recent_duplicates = 0usize;
    let mut seen_recent: BTreeSet<&str> = BTreeSet::new();
    for id in state.recent.iter().take(MAX_APPLET_DIGEST_SCAN) {
        // Overlong ids are unknown without entering the
        // seen set, so forged flood strings are never
        // compared whole against each other.
        if id.len() > 64 {
            recent_unknown += 1;
            continue;
        }
        if !seen_recent.insert(id.as_str()) {
            recent_duplicates += 1;
            continue;
        }
        if applet(id).is_some() {
            recent_known += 1;
        } else {
            recent_unknown += 1;
        }
    }

    let mut launches_total: u64 = 0;
    let mut launch_count_unknown = 0usize;
    let mut launched: Vec<(&'static str, u32)> = Vec::new();
    for (id, count) in state.launch_counts.iter().take(MAX_APPLET_DIGEST_SCAN) {
        match applet(id) {
            Some(a) => {
                launches_total = launches_total.saturating_add(u64::from(*count));
                if *count > 0 {
                    launched.push((a.id, *count));
                }
            }
            None => launch_count_unknown += 1,
        }
    }
    launched.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    launched.truncate(MAX_APPLET_DIGEST_LIST);

    AppletInventoryHealth {
        total: cov.total,
        available: cov.available,
        partial: cov.partial,
        model_only: cov.model_only,
        not_implemented: cov.not_implemented,
        sibling_mapped,
        settings_mapped,
        collection_mapped,
        admin_applets,
        confirmation_gated,
        per_category,
        gap_ids,
        model_only_ids,
        favourites_known,
        favourites_unknown,
        recent_known,
        recent_unknown,
        recent_duplicates,
        launches_total,
        launch_count_unknown,
        most_launched: launched,
        catalogue_valid: validate_catalogue().is_empty(),
        truncated,
    }
}

#[cfg(test)]
mod registry_profiles_scope_tests {
    use super::*;

    #[test]
    fn scope_applet_digest_counts_catalogue() {
        let d = plan_applet_inventory_health(&UserState::default());
        assert_eq!(d.total, APPLETS.len());
        assert_eq!(
            d.available + d.partial + d.model_only + d.not_implemented,
            d.total
        );
        assert_eq!(d.mapped() + d.not_implemented, d.total);
        assert_eq!(
            d.sibling_mapped + d.settings_mapped + d.collection_mapped,
            d.mapped()
        );
        assert_eq!(d.per_category.len(), Category::ALL.len());
        assert_eq!(
            d.per_category.iter().map(|c| c.total).sum::<usize>(),
            d.total
        );
        assert!(d.gap_ids.len() <= MAX_APPLET_DIGEST_LIST);
        assert!(d.gap_ids.iter().all(|id| applet(id)
            .map(|a| a.status == Status::NotImplemented)
            .unwrap_or(false)));
        assert!(d.catalogue_valid);
        assert!(d.healthy());
        assert!(d.summary().contains("applet(s) mapped"));
    }

    #[test]
    fn scope_applet_digest_classifies_saved_state_without_echo() {
        let known = APPLETS[0].id;
        let known2 = APPLETS[1].id;
        let mut st = UserState::default();
        st.favourites.insert(known.to_string());
        st.favourites.insert("no-such-applet-zzz".to_string());
        st.recent.push_back(known.to_string());
        st.recent.push_back(known.to_string());
        st.recent.push_back("ghost-applet-zzz".to_string());
        st.launch_counts.insert(known.to_string(), 5);
        st.launch_counts.insert(known2.to_string(), 9);
        st.launch_counts.insert("phantom-zzz".to_string(), 100);
        let d = plan_applet_inventory_health(&st);
        assert_eq!(d.favourites_known, 1);
        assert_eq!(d.favourites_unknown, 1);
        assert_eq!(d.recent_known, 1);
        assert_eq!(d.recent_duplicates, 1);
        assert_eq!(d.recent_unknown, 1);
        assert_eq!(d.launches_total, 14);
        assert_eq!(d.launch_count_unknown, 1);
        assert_eq!(d.most_launched[0], (known2, 9));
        assert!(!d.state_clean());
        assert!(!d.healthy());
        let rendered = format!("{d:?} {}", d.summary());
        assert!(!rendered.contains("no-such-applet-zzz"));
        assert!(!rendered.contains("ghost-applet-zzz"));
        assert!(!rendered.contains("phantom-zzz"));
    }

    #[test]
    fn scope_applet_digest_flood_and_forged_state_fail_closed() {
        let mut st = UserState::default();
        for i in 0..MAX_APPLET_DIGEST_SCAN + 100 {
            st.favourites.insert(format!("forged-{i}"));
            st.recent.push_back(format!("forged-{i}"));
            st.launch_counts.insert(format!("forged-{i}"), u32::MAX);
        }
        let known = APPLETS[0].id;
        st.launch_counts.insert(known.to_string(), u32::MAX);
        let d = plan_applet_inventory_health(&st);
        assert!(d.truncated);
        assert!(!d.state_clean());
        assert_eq!(d.favourites_unknown, MAX_APPLET_DIGEST_SCAN);
        assert!(d.recent_unknown <= MAX_APPLET_DIGEST_SCAN);
        // Unknown forged counts never inflate the launch total,
        // and the truncated scan fails closed rather than
        // crediting entries past the cap.
        assert!(d.launches_total <= u64::from(u32::MAX));
        assert!(!format!("{d:?}").contains("forged-"));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn meta(id: &str, target: &str, hint: &str) -> CredentialMeta {
        CredentialMeta {
            id: id.into(),
            kind: CredentialKind::Web,
            target: target.into(),
            username_hint: hint.into(),
            created_unix: 100,
            modified_unix: 200,
            has_secret: true,
        }
    }

    #[test]
    fn bounded_sinks_redact_credentials_and_floods() {
        // Benign exact.
        assert_eq!(bounded_echo("sound"), "sound");
        assert_eq!(bounded_echo("password settings"), "password settings");
        assert_eq!(bounded_echo("alice@example.com"), "alice@example.com");
        // Generative credential shapes, incl. respellings.
        for (input, secret) in [
            ("password=hunter2", "hunter2"),
            ("pass\u{200b}word: hunter2", "hunter2"),
            (
                "\u{ff30}\u{ff21}\u{ff33}\u{ff33}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}=hunter2",
                "hunter2",
            ),
            ("\"api_key\": \"hunter2\"", "hunter2"),
            ("https://alice:hunter2@example.com/login", "hunter2"),
            ("alice:hunter2@example.com", "hunter2"),
            ("Authorization: Bearer hunter2", "hunter2"),
            ("token = hunter2; other=1", "hunter2"),
            ("p4ssw0rd=hunter2", "hunter2"),
        ] {
            let out = bounded_echo(input);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
            assert!(out.contains("***"), "{input:?} -> {out:?}");
        }
        // Flood + invisible/control injection bounded, one line.
        let flood = format!("sound\n\u{1b}[31m\u{202e}{}", "x".repeat(100_000));
        let out = bounded_echo(&flood);
        assert!(out.len() < 160, "{}", out.len());
        assert!(!out.contains('\n') && !out.contains('\u{202e}'));
        // Error Display/Debug carry no flood or secret.
        let err = AppletsError::UnsafeLaunch(format!("password=hunter2 {}", "y".repeat(50_000)));
        for rendered in [format!("{err}"), format!("{err:?}")] {
            assert!(rendered.len() < 300, "{}", rendered.len());
            assert!(!rendered.contains("hunter2"));
        }
        let err = AppletsError::InvalidAgentConfig(vec!["z".repeat(50_000); 100]);
        assert!(format!("{err}").len() < 800);
        assert!(format!("{err:?}").len() < 800);
    }

    #[test]
    fn argv_and_launch_sinks_judged() {
        // Refused flag value never echoes.
        let err = validate_argv("crabby-services", &["--password=hunter2"]).unwrap_err();
        assert!(!format!("{err} {err:?}").contains("hunter2"));
        // Flood program / invisible arg refused, bounded echo.
        assert!(validate_argv(&"x".repeat(100_000), &[]).is_err());
        assert!(validate_argv("crabby-services", &["sou\u{200b}nd"]).is_err());
        assert!(validate_argv("crabby-services", &["\u{ff53}ound"]).is_err());
        assert!(validate_argv("SH", &[]).is_err());
        // Benign vocabulary exact.
        assert!(validate_argv("crabby-browser", &["--settings"]).is_ok());
        assert_eq!(
            plan_launch("services", &[]).unwrap().describe(),
            "crabby-services"
        );
        // Forged plan describe/Debug bounded and sanitized.
        let forged = LaunchPlan {
            applet_id: "sound",
            kind: LaunchKind::SiblingBinary {
                program: format!("evil\n{}", "x".repeat(50_000)),
                args: vec!["password=hunter2".into(); 100],
            },
            requires_confirmation: false,
            status: Status::Available,
        };
        for rendered in [forged.describe(), format!("{forged:?}")] {
            assert!(rendered.len() < 600, "{}", rendered.len());
            assert!(!rendered.contains("hunter2") && !rendered.contains('\n'));
        }
        // Unknown id error stores no flood.
        let err = plan_launch(&"x".repeat(50_000), &[]).unwrap_err();
        assert!(format!("{err:?}").len() < 200);
    }

    #[test]
    fn search_and_identity_floods_bounded() {
        assert!(search(&"sound ".repeat(10_000), 10).is_empty());
        assert!(search(&" ".repeat(100_000), 10).is_empty());
        assert_eq!(search("sound", 10)[0].applet.id, "sound");
        assert_eq!(search("", 3).len(), 3);
        // Folded/invisible identities never resolve.
        assert!(applet("SOUND").is_none());
        assert!(applet("sou\u{200b}nd").is_none());
        assert!(applet("\u{ff53}ound").is_none());
        assert!(Category::from_slug("programs\u{200b}").is_none());
        assert!(ViewMode::from_slug("CATEGORY").is_none());
    }

    #[test]
    fn state_serializer_bounded_reparsing_no_injection() {
        let mut st = UserState::default();
        st.toggle_favourite("sound").unwrap();
        st.record_launch("sound").unwrap();
        st.view = ViewMode::LargeIcons;
        assert_eq!(UserState::deserialize(&st.serialize()), st);
        // Forged flood state: serialize scan/output bounded,
        // reparse grants only known capped ids.
        let mut forged = UserState::default();
        for i in 0..20_000 {
            forged
                .favourites
                .insert(format!("forged-{i}\nview=small-icons"));
            forged.recent.push_back("sound".into());
            forged.launch_counts.insert(format!("forged-{i}"), u32::MAX);
        }
        let text = forged.serialize();
        assert!(text.len() < 4096, "{}", text.len());
        let back = UserState::deserialize(&text);
        assert_eq!(back.view, ViewMode::Category);
        assert!(back.favourites.is_empty());
        assert_eq!(back.recent.len(), 1);
        assert!(forged.favourite_applets().len() <= MAX_FAVOURITES);
        assert!(forged.recent_applets().len() <= MAX_RECENT);
        assert!(format!("{forged:?}").len() < 2000);
        // Record launch on forged state re-caps in one call.
        forged.record_launch("mouse").unwrap();
        assert_eq!(forged.recent.len(), MAX_RECENT);
        assert_eq!(forged.recent.front().map(|s| s.as_str()), Some("mouse"));
    }

    #[test]
    fn state_folded_wrong_typed_duplicates_restrict_both_orders() {
        // Folded keys/ids never grant favourites/recents.
        let st = UserState::deserialize(
            "FAVOURITE=sound\nfavourite=SOUND\nfavourite=sou\u{200b}nd\n\
             Recent=mouse\nrecent=\u{ff4d}ouse\n",
        );
        assert!(st.favourites.is_empty() && st.recent.is_empty());
        // Folded view/count restrict in either order.
        for text in [
            "view=large-icons\nVIEW=small-icons\n",
            "VIEW=small-icons\nview=large-icons\n",
            "view=large-icons\nview\u{200b}=small-icons\n",
        ] {
            assert_eq!(
                UserState::deserialize(text).view,
                ViewMode::Category,
                "{text:?}"
            );
        }
        for text in [
            "count=sound:999\nCOUNT=sound:0\n",
            "COUNT=sound:0\ncount=sound:999\n",
            "count=sound:999\ncount=SOUND:0\n",
            "count=SOUND:0\ncount=sound:999\n",
        ] {
            assert!(
                UserState::deserialize(text)
                    .launch_counts
                    .get("sound")
                    .is_none(),
                "{text:?}"
            );
        }
        // Wrong-typed first count claims the slot; valid
        // first count cannot be rewritten by a twin.
        assert!(
            UserState::deserialize("count=sound:evil\ncount=sound:999\n")
                .launch_counts
                .get("sound")
                .is_none()
        );
        assert!(
            UserState::deserialize("count=sound:99999999999999\ncount=sound:999\n")
                .launch_counts
                .get("sound")
                .is_none()
        );
        assert_eq!(
            UserState::deserialize("count=sound:3\ncount=sound:999\n").launch_counts["sound"],
            3
        );
        // Aggregate budget: entries past the budget, and a
        // partial line at the edge, grant nothing.
        let mut text = "#".to_string();
        text.push_str(&"x".repeat(MAX_STATE_BYTES));
        text.push_str("\nfavourite=sound\n");
        assert!(UserState::deserialize(&text).favourites.is_empty());
        let mut text = "favourite=mouse\n".to_string();
        text.push_str(&"#".repeat(MAX_STATE_BYTES));
        text.push_str("favourite=sound");
        let st = UserState::deserialize(&text);
        assert!(st.favourites.contains("mouse") && !st.favourites.contains("sound"));
    }

    #[test]
    fn credential_validation_and_redaction_benign_exact() {
        let mut vault = CredentialVaultMeta::new();
        vault
            .add(meta("example-web", "example.com", "alice@example.com"))
            .unwrap();
        assert_eq!(vault.list()[0].redacted_username(), "a***@example.com");
        // Distinct account on the same target stands.
        vault
            .add(meta("example-web-2", "example.com", "bob@example.com"))
            .unwrap();
        // Folded duplicate identity refused.
        assert!(vault
            .add(meta("example-web-3", "EXAMPLE.com", "ALICE@example.com"))
            .is_err());
        // Secret-smuggling targets/hints refused.
        for (target, hint) in [
            ("alice:hunter2@example.com", "alice"),
            ("https://alice:hunter2@example.com", "alice"),
            ("example.com?token=hunter2", "alice"),
            ("example.com#hunter2", "alice"),
            ("exam\u{200b}ple.com", "alice"),
            ("example.com", "password=hunter2"),
            ("example.com", "Bearer hunter2"),
            ("example.com", "alice\u{202e}@example.com"),
            ("...", "alice"),
        ] {
            assert!(
                vault.add(meta("bad", target, hint)).is_err(),
                "must refuse {target:?} / {hint:?}"
            );
        }
        // Padding is normalized, never stored.
        vault
            .add(meta("padded", "  example.org\n", " carol@example.org "))
            .unwrap();
        let padded = vault.get("padded").unwrap();
        assert_eq!(padded.target, "example.org");
        assert_eq!(padded.username_hint, "carol@example.org");
        // Redaction: benign exact, hostile collapses.
        assert_eq!(
            meta("x", "example.com", "\u{e9}lise@example.com").redacted_username(),
            "\u{e9}***@example.com"
        );
        assert_eq!(
            meta("x", "example.com", "alice").redacted_username(),
            "a***"
        );
        assert_eq!(
            meta("x", "example.com", "").redacted_username(),
            "(no username hint)"
        );
        for hint in [
            "password=hunter2",
            "alice:hunter2@example.com",
            "\u{200b}alice@example.com",
            "alice@exam\u{202e}ple.com",
        ] {
            let out = meta("x", "example.com", hint).redacted_username();
            assert!(
                !out.contains("hunter2") && !out.contains('\u{202e}'),
                "{hint:?} -> {out:?}"
            );
        }
        let flood = meta("x", "example.com", &format!("alice@{}", "x".repeat(50_000)));
        assert_eq!(flood.redacted_username(), "***");
        // Debug never echoes the raw hint.
        let dbg = format!("{:?}", meta("x", "example.com", "alice@example.com"));
        assert!(!dbg.contains("alice@"), "{dbg}");
        assert!(dbg.contains("a***@example.com"), "{dbg}");
    }

    #[test]
    fn agent_policy_mutation_and_audit_flood_fail_closed() {
        let mut policy = AgentPolicy {
            enabled: true,
            ..AgentPolicy::default()
        };
        policy
            .rules
            .insert(AgentAction::ListApplets, AgentRule::Allow);
        policy
            .rules
            .insert(AgentAction::SearchApplets, AgentRule::Allow);
        let mut gate = AgentGate::new(policy).unwrap();
        assert!(gate.list(None, false, 1).is_ok());
        // Mutating pub policy after construction cannot grant
        // unaudited actions.
        gate.policy.audit.enabled = false;
        assert!(gate.list(None, false, 2).is_err());
        gate.policy.audit.enabled = true;
        gate.policy.audit.log_path = "/dev/null".into();
        assert!(gate.list(None, false, 3).is_err());
        gate.policy.audit.log_path = "~/.local/share/crabby/agent-audit.log".into();
        // Audit detail: flood id and credential query bounded.
        let _ = gate.launch_plan(&format!("password=hunter2{}", "x".repeat(50_000)), true, 4);
        gate.policy.audit.include_queries = true;
        let _ = gate.search("password=hunter2", 5, false, 5);
        for entry in &gate.audit_log {
            assert!(entry.detail.len() < 200);
            assert!(!entry.to_line().contains("hunter2"));
            assert!(!entry.to_line().contains('\n'));
        }
        // Audit trail aggregate cap under call flood.
        for t in 0..(MAX_AUDIT_ENTRIES + 100) {
            let _ = gate.list(None, false, t as u64);
        }
        assert!(gate.audit_log.len() <= MAX_AUDIT_ENTRIES);
        assert!(format!("{gate:?}").len() < 4000);
        // Audit path respellings refused.
        for path in [
            "~/../escape.log",
            "~/\u{ff0e}\u{ff0e}/escape.log",
            "~/%2e%2e/escape.log",
            "~\\..\\escape.log",
            "//server/share/audit.log",
            "/tmp//audit.log",
            "~/audit\u{202e}.log",
            " ~/audit.log",
        ] {
            let mut p = AgentPolicy::default();
            p.audit.log_path = path.into();
            assert!(!p.validate().is_valid(), "path {path:?}");
        }
    }
}
