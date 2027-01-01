//! Settings Leap-5 depth: change journal with undo/redo, diff
//! against a baseline, and redacted export.
//!
//! Settings modules validate and persist values; profiles and
//! bundles snapshot them. What was missing is the history in
//! between: what changed, when, from what to what, and how to
//! undo it. This journal records key/value transitions as
//! opaque strings (the owning settings module re-validates on
//! apply, so a crafted journal cannot smuggle an invalid value
//! past validation). Sensitive keys are redacted in export and
//! their values are never journaled at all: a change to a
//! sensitive key records only that it changed.
//!
//! Hardening, to the same standard as the landed Settings
//! bundles: identities are refused, never sanitized into a
//! different identity; the whole Cf/default-ignorable
//! invisible class (including the alphanumeric fillers, the
//! Braille blank and the whole Tags block) is refused in keys
//! and values; sensitive-key judgement folds case, separator,
//! fullwidth, circled, combining, invisible, confusable and
//! accented spellings and only ever restricts, never grants;
//! every render (describe rows, Debug, Display, status and
//! error echoes) is bounded with head, true length and tail
//! hash, and credential-shaped material never echoes; the
//! text serializer is canonical, bounded and injection-proof
//! with an exact benign round-trip; floods stay bounded and
//! linear, judged before any cap, scan or clone that could
//! let padding shield a restrictive spelling.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Owed verification, named in every bundle report:
/// real-hardware change-history smoke on Windows/macOS/Linux
/// (journal record/undo/redo against live settings, cursor
/// persistence across restart, redacted export). Owner:
/// chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware change-history smoke on Windows/macOS/Linux; owner chief/hardware";
pub const MAX_JOURNAL: usize = 1024;
pub const REDACTED: &str = "<redacted>";
pub const MAX_KEY_LEN: usize = 128;
pub const MAX_VALUE_CHARS: usize = 512;
/// Aggregate journal text budget. A maximal benign journal
/// (1024 entries, 128-byte keys, two 512-char values escaped
/// to at most 4 bytes per char, plus seq/time/source/flag
/// overhead) fits well under this; anything larger is not a
/// journal this serializer wrote and resets to empty rather
/// than loading a partial, dishonest history.
pub const MAX_TEXT_BYTES: usize = 6 * 1024 * 1024;
pub const MAX_EXPORT_KEYS: usize = 1024;
pub const MAX_DIFF_KEYS: usize = 1024;
/// Latest timestamp the journal accepts (9999-12-31 UTC).
/// Times are strict: negative or absurd-future stamps are
/// refused, never clamped into a different history.
pub const MAX_AT_UNIX: i64 = 253_402_300_799;
/// Folded sensitive-key judgement budget: dropped padding,
/// marks and separators never count toward it, so invisible
/// padding cannot shield a restrictive key; a key whose
/// folded identity alone exceeds it is not a settings key
/// and is treated as sensitive (restrict, never grant).
const MAX_FOLDED_KEY_CHARS: usize = 1024;
const MAX_LINE_BYTES: usize = 8192;
const MAX_GARBAGE_LINES: usize = 64;

/// Unicode general category Cf (format) characters, by range.
/// Note: these invisible/combining tables are pinned to the
/// Unicode version current when written; on a Unicode bump,
/// re-check the Cf/default-ignorable and combining-mark ranges
/// for newly assigned code points. Key folding below also drops
/// every unmapped character, so a newly assigned mark still
/// cannot respell a restrictive key past the fold.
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
/// selectors, tags (whole U+E0000..=U+E0FFF block), alphanumeric
/// fillers (U+115F/U+1160/U+3164/U+FFA0), Braille blank U+2800,
/// Khmer inherent, grapheme joiner, unassigned Specials, and
/// Zl/Zp separators.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180d}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2065}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

/// Identity judgement: at least one visible alphanumeric.
/// Invisible-only or punctuation-only identities are refused,
/// never sanitized into a different identity.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
        .take(512)
        .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
}

fn sanitize(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .filter(|c| !c.is_control() && !is_invisible_char(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn tail_hash(text: &str) -> u64 {
    let bytes = text.as_bytes();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes
        .iter()
        .take(256)
        .chain(bytes[bytes.len().saturating_sub(256)..].iter())
    {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Render at most `max_chars` clean chars; overflow keeps head,
/// true byte length, and a tail hash. Benign in-cap text with no
/// control/invisible or credential-shaped material is exact;
/// credential-shaped values are redacted (see below).
fn bounded_render(text: &str, max_chars: usize) -> String {
    if text.len() <= max_chars.saturating_mul(4).saturating_add(128)
        && text.chars().take(max_chars + 1).count() <= max_chars
        && !has_forbidden_text_char(text)
    {
        return redact_credentials(text);
    }
    let head = redact_credentials(&sanitize(text, max_chars));
    format!("{head}...({} bytes, {:016x})", text.len(), tail_hash(text))
}

/// Bound a hostile string before echoing it in a message/Debug.
pub fn bounded_echo(text: &str) -> String {
    bounded_render(text, 32)
}

/// One credential-name judgement for every sink in this bundle:
/// journal/export key sensitivity, bounded echo in all three
/// modules, argv split/assignment refusal, and deep-link row
/// refusal all call this, so the surfaces cannot disagree about
/// what a credential name is.
///
/// The judgement is by category, not by spelling list. A name
/// arms when a credential stem (`password`, `pass`, `pwd`,
/// `pin`, `auth`, `cookie`, `session`, `key`, `token`,
/// `secret`, `otp`, ...) is the whole name, the final
/// component (`user.session`, `wifi-password`, `userpwd`), or
/// carries a material/identity residue (`session-id`,
/// `sessionid`, `auth-code`, `secret-key`, `key-store`), with
/// plural and trailing-digit spellings (`passwords`, `pass2`,
/// `session2`) and leet respellings (`p4ss`, `sessi0n`) judged
/// as the same stem. Code/phrase compounds arm over a
/// credential prefix class (`verification-code`, `seed-phrase`,
/// `ssh-key` via the final `key`).
///
/// Documented benign classes stand exact: whole words that
/// merely contain a stem (`keyboard`, `author`, `tokenizer`,
/// `secretary`, `passage`, `monkey`, `compass`), and topic
/// compounds where the stem is followed by a topic/policy word
/// rather than material (`session-timeout`, `cookie-banner`,
/// `auth-settings`, `key-feature`, `pass-through`,
/// `password-manager`). An unknown residue after a stem arms
/// fail-closed; only the documented topic class stands.
pub(crate) fn credential_name_judgement(components: &[String]) -> bool {
    if components.is_empty() {
        return false;
    }
    if components.iter().enumerate().any(|(idx, component)| {
        credential_component_judgement(component, components.get(idx + 1).map(String::as_str))
    }) {
        return true;
    }
    // Joined spelling (`sessionid`, `verificationcode`,
    // `userpwd`) judged as one component.
    components.len() > 1 && credential_component_judgement(&components.concat(), None)
}

const CREDENTIAL_STEMS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pass",
    "pwd",
    "pin",
    "otp",
    "totp",
    "secret",
    "token",
    "credential",
    "bearer",
    "basic",
    "auth",
    "authorization",
    "authenticator",
    "cookie",
    "session",
    "key",
    "apikey",
    "privatekey",
    "accesskey",
    "psk",
    "mnemonic",
    "mfa",
    "2fa",
];

/// Whole benign words containing a stem as a substring; these
/// are ordinary vocabulary, never credential names.
const BENIGN_CREDENTIAL_WORDS: &[&str] = &[
    "keyboard",
    "author",
    "tokenizer",
    "secretary",
    "passage",
    "authentic",
    "monkey",
    "hockey",
    "donkey",
    "turkey",
    "whiskey",
    "compass",
    "bypass",
    "surpass",
    "trespass",
    "hairpin",
    "pushpin",
    "dropin",
    "barcode",
    "zipcode",
    "catchphrase",
    "shipping",
];

/// Topic/policy words: a stem followed by one of these names a
/// setting or a prose topic, not credential material.
const CREDENTIAL_TOPIC_WORDS: &[&str] = &[
    "timeout",
    "banner",
    "recipe",
    "settings",
    "setting",
    "feature",
    "features",
    "through",
    "manager",
    "management",
    "policy",
    "count",
    "drop",
    "location",
    "list",
    "field",
    "fields",
    "prompt",
    "entry",
    "screen",
    "lock",
    "protection",
    "protected",
    "wake",
    "on",
    "off",
    "required",
    "enabled",
    "disabled",
    "ring",
    "menu",
    "board",
    "layout",
    "name",
    "login",
    // Derivational residues of the benign whole words above
    // (`key-board`, `auth-or`, `token-izer`, `secret-ary`,
    // `pass-age`, `auth-entic`).
    "or",
    "izer",
    "ary",
    "age",
    "entic",
];

/// Prefix class for `code`/`phrase`/`factor` compounds: the
/// suffix alone is ordinary (`barcode`, `catchphrase`), over
/// one of these prefixes it is credential material.
const CREDENTIAL_COMPOUND_PREFIXES: &[&str] = &[
    "verification",
    "reset",
    "backup",
    "recovery",
    "seed",
    "auth",
    "otp",
    "totp",
    "pin",
    "pass",
    "ssh",
    "gpg",
    "master",
    "encryption",
    "signing",
    "api",
    "access",
    "private",
    "secret",
    "session",
    "cookie",
    "token",
    "password",
    "user",
    "admin",
    "client",
    "app",
    "shared",
    "onetime",
    "two",
    "multi",
    "second",
];

/// Spelling variants of one folded component judged as the
/// same name: trailing-digit stem (`pass2` -> `pass`), plural
/// stem (`passwords`/`passes`/`cookies` -> singular), and the
/// leet respelling (`p4ss` -> `pass`, `secre7` -> `secret`).
fn credential_component_variants(component: &str) -> Vec<String> {
    fn singular(word: &str) -> String {
        if let Some(stem) = word.strip_suffix("ies") {
            // `secretaries` -> `secretary`; `cookies` keeps its
            // `ie` through the plain `s` strip below as well.
            format!("{stem}y")
        } else if let Some(stem) = word.strip_suffix("es") {
            stem.to_string()
        } else if let Some(stem) = word.strip_suffix('s') {
            stem.to_string()
        } else {
            word.to_string()
        }
    }
    let leet: String = component
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            other => other,
        })
        .collect();
    let mut variants = Vec::new();
    for base in [component.to_string(), leet] {
        let digit_stem = base
            .trim_end_matches(|c: char| c.is_ascii_digit())
            .to_string();
        for candidate in [base, digit_stem] {
            if !candidate.is_empty() && !variants.contains(&candidate) {
                variants.push(candidate.clone());
            }
            let singular = singular(&candidate);
            if !singular.is_empty() && !variants.contains(&singular) {
                variants.push(singular);
            }
            // `cookies` -> `cookie` (the `ies` rule above yields
            // `cooky`, judged additionally, never instead).
            if let Some(stem) = candidate.strip_suffix('s') {
                if !stem.is_empty() && !variants.iter().any(|v| v == stem) {
                    variants.push(stem.to_string());
                }
            }
        }
    }
    variants
}

/// Can `remainder` be segmented entirely into topic words
/// (`onwake` -> `on` + `wake`, `boardlayout` -> `board` +
/// `layout`)? Bounded dynamic programming over the remainder.
fn credential_topic_remainder(remainder: &str) -> bool {
    if remainder.is_empty() {
        return false;
    }
    let bytes = remainder.as_bytes();
    let mut reachable = vec![false; bytes.len() + 1];
    reachable[0] = true;
    for start in 0..bytes.len() {
        if !reachable[start] {
            continue;
        }
        for topic in CREDENTIAL_TOPIC_WORDS {
            let end = start + topic.len();
            if end <= bytes.len() && &bytes[start..end] == topic.as_bytes() {
                reachable[end] = true;
            }
        }
    }
    reachable[bytes.len()]
}

fn credential_component_judgement(component: &str, next: Option<&str>) -> bool {
    for variant in credential_component_variants(component) {
        if BENIGN_CREDENTIAL_WORDS.contains(&variant.as_str()) {
            continue;
        }
        if CREDENTIAL_STEMS.contains(&variant.as_str()) {
            // Whole/final stem arms; a following topic word
            // (`session-timeout`) stands, any other following
            // component (`session-id`, `session-xyz`) arms.
            match next {
                None => return true,
                Some(next) => {
                    let topic = credential_component_variants(next)
                        .iter()
                        .any(|v| CREDENTIAL_TOPIC_WORDS.contains(&v.as_str()));
                    if !topic {
                        return true;
                    }
                }
            }
            continue;
        }
        // Stem carrying a residue: material/unknown residue
        // arms (`sessionid`, `authcode`, `keystore`), a topic
        // residue stands (`sessiontimeout`, `keyboard`).
        for stem in CREDENTIAL_STEMS {
            if let Some(remainder) = variant.strip_prefix(stem) {
                if !remainder.is_empty() && !credential_topic_remainder(remainder) {
                    return true;
                }
            }
            // Modifier carrying a final stem (`userpwd`,
            // `wifipassword`, `xyzsession`) arms; the benign
            // whole words above are the documented exception.
            if let Some(prefix) = variant.strip_suffix(stem) {
                if !prefix.is_empty() {
                    return true;
                }
            }
        }
        // Code/phrase/factor compound over the credential
        // prefix class (`verificationcode`, `seedphrase`).
        for suffix in ["code", "phrase", "factor"] {
            if let Some(prefix) = variant.strip_suffix(suffix) {
                if CREDENTIAL_COMPOUND_PREFIXES.contains(&prefix) {
                    return true;
                }
            }
        }
    }
    false
}

/// Benign value judgement shared by the same sinks: a boolean/
/// policy value after a credential name (`require-password
/// true`, `password=true`) is never credential material, and
/// in space-separated prose a topic noun (`password manager`,
/// `session timeout`, `cookie banner`, `pin drop`,
/// `passwords are hashed`) stands exact. In assignment
/// position only the boolean/policy class stands; any other
/// assigned value after a judged name is material.
pub(crate) fn credential_benign_value(value_word: &str, assignment: bool) -> bool {
    const BOOLEAN_VALUES: &[&str] = &[
        "true", "false", "yes", "no", "on", "off", "enabled", "disabled", "required", "none",
        "null",
    ];
    if BOOLEAN_VALUES.contains(&value_word) {
        return true;
    }
    if assignment {
        return false;
    }
    const TOPIC_VALUES: &[&str] = &[
        "manager",
        "management",
        "policy",
        "change",
        "reset",
        "expired",
        "settings",
        "setting",
        "field",
        "fields",
        "prompt",
        "entry",
        "authentication",
        "auth",
        "wake",
        "login",
        "screen",
        "lock",
        "protection",
        "protected",
        "timeout",
        "banner",
        "recipe",
        "feature",
        "drop",
        "location",
        "count",
        "list",
        "through",
        "are",
        "is",
        "expire",
        "expires",
        "hashed",
        "stored",
        "shown",
        "soon",
    ];
    TOPIC_VALUES.contains(&value_word)
}

/// One percent/entity escape at the head of `text`
/// (`%77`, `&#119;`, `&#x77;`), as byte length plus decoded
/// char. Malformed escapes are not escapes.
pub(crate) fn credential_escape_at(text: &str) -> Option<(usize, char)> {
    let bytes = text.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'%' {
        let hex = std::str::from_utf8(&bytes[1..3]).ok()?;
        let value = u8::from_str_radix(hex, 16).ok()?;
        return Some((3, char::from(value)));
    }
    if text.starts_with("&#") {
        // Bound by bytes without slicing inside a character:
        // a multibyte body (`&#` plus euro signs) can put byte
        // 12 inside a char, and that malformed shape must be
        // judged, never panic.
        let end = text
            .char_indices()
            .take_while(|(index, _)| *index < 12)
            .find_map(|(index, c)| (c == ';').then_some(index))?;
        let body = &text[2..end];
        let value = if let Some(hex) = body.strip_prefix(['x', 'X']) {
            u32::from_str_radix(hex, 16).ok()?
        } else {
            body.parse::<u32>().ok()?
        };
        return char::from_u32(value).map(|decoded| (end + 1, decoded));
    }
    None
}

/// Byte and char length of an escape-shaped shield at the
/// head of `text`: a malformed percent/entity spelling
/// (`%zz`, `&#zz;`, `&#` plus multibyte symbols) or a valid
/// escape whose decoded char cannot continue a word. A
/// shield carries no name letters of its own, so judgement
/// drops it and the surrounding name judges as spelled:
/// `pass&#` plus euro signs plus `=value` is the `pass`
/// marker with an assignment, and the benign twin
/// `passage&#` plus euro signs plus `=west` stays exact.
/// Encoded assignment/space separators are not shields;
/// the lookahead judges those as their decoded twin.
pub(crate) fn credential_escape_shield_len(text: &str) -> Option<(usize, usize)> {
    if let Some((len, decoded)) = credential_escape_at(text) {
        if matches!(decoded, '=' | ':' | ' ') {
            return None;
        }
        return Some((len, len));
    }
    let shield_symbol = |c: char| {
        !c.is_alphanumeric()
            && !c.is_whitespace()
            && !matches!(
                c,
                '=' | ':' | ',' | ';' | '[' | ']' | '(' | ')' | '"' | '\''
            )
    };
    if let Some(rest) = text.strip_prefix("&#") {
        // A terminated malformed entity is one shield however
        // its body is spelled, bounded by chars so a
        // multibyte body never slices inside a character.
        if let Some((index, _)) = rest
            .char_indices()
            .take(16)
            .find(|(_, c)| *c == ';' || c.is_whitespace() || matches!(c, '=' | ':'))
            .filter(|(_, c)| *c == ';')
        {
            let byte_len = 2 + index + 1;
            return Some((byte_len, text[..byte_len].chars().count()));
        }
        let mut byte_len = 2usize;
        let mut char_len = 2usize;
        for c in rest.chars() {
            if !shield_symbol(c) {
                break;
            }
            byte_len += c.len_utf8();
            char_len += 1;
        }
        return Some((byte_len, char_len));
    }
    if let Some(rest) = text.strip_prefix('%') {
        let mut byte_len = 1usize;
        let mut char_len = 1usize;
        let mut chars = rest.chars().peekable();
        if chars.peek().is_some_and(|c| shield_symbol(*c)) {
            for c in chars {
                if !shield_symbol(c) {
                    break;
                }
                byte_len += c.len_utf8();
                char_len += 1;
            }
        } else {
            // A malformed percent body is two chars, judged
            // as no letters (`passage%zz=west` stays exact,
            // `pa%zzss=value` is the `pass` marker).
            for c in chars.take(2) {
                if c.is_whitespace() || matches!(c, '=' | ':' | ',' | ';') {
                    break;
                }
                byte_len += c.len_utf8();
                char_len += 1;
            }
        }
        return Some((byte_len, char_len));
    }
    None
}

/// Decode percent/entity escapes for judgement only, up to
/// three passes (`pass%2577ord` -> `pass%77ord` ->
/// `password`); the rendered marker spelling stays exact.
/// Callers pass bounded text, so this stays linear.
pub(crate) fn decode_credential_escapes(text: &str) -> String {
    let mut current = text.to_string();
    for _ in 0..3 {
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        let mut changed = false;
        while !rest.is_empty() {
            if let Some((len, decoded)) = credential_escape_at(rest) {
                out.push(decoded);
                rest = &rest[len..];
                changed = true;
            } else if let Some((len, _)) = credential_escape_shield_len(rest) {
                // Malformed escape shield: no name letters,
                // dropped for judgement only.
                rest = &rest[len..];
                changed = true;
            } else {
                let next = rest.chars().next().unwrap();
                out.push(next);
                rest = &rest[next.len_utf8()..];
            }
        }
        current = out;
        if !changed {
            break;
        }
    }
    current
}

/// Credential-shaped values never echo through a render: a
/// marker word (`password`, `token`, `api-key`, `bearer`, ...)
/// followed by an assignment or a space-separated value, and
/// URL userinfo passwords, redact the value. The marker itself
/// and benign text (`guest helper`, `tokenizer`, a lone
/// `password`) are exact. Callers pass only bounded text (a
/// short string or a sanitized head), so the scan is linear in
/// a bounded input; a secret extending past the head is cut
/// with the head and its in-head part redacts.
fn redact_credentials(text: &str) -> String {
    // URL userinfo: scheme://user:password@host.
    let mut text = text.to_string();
    if let Some(scheme_end) = text.find("://") {
        let rest = &text[scheme_end + 3..];
        let seg_len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        let segment = &rest[..seg_len];
        if let Some(at) = segment.rfind('@') {
            if let Some(colon) = segment[..at].find(':') {
                let start = scheme_end + 3 + colon + 1;
                let end = scheme_end + 3 + at;
                text.replace_range(start..end, "[redacted]");
            }
        }
    }
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let byte_at = |i: usize| chars.get(i).map(|(b, _)| *b).unwrap_or(text.len());
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i].1;
        if !c.is_alphanumeric() || is_invisible_char(c) {
            out.push(c);
            i += 1;
            continue;
        }
        // One word, with internal `-`/`_`/`.` between letters
        // (`api-key`, `user_password`) and encoded letters or
        // separators inside it (`pass%77ord`, `pass&#119;ord`
        // judge as `password`; an encoded assignment separator
        // ends the word and is judged in the lookahead below).
        let word_start = i;
        let mut j = i;
        while j < chars.len() {
            let wc = chars[j].1;
            if wc.is_alphanumeric() && !is_invisible_char(wc) {
                j += 1;
            } else if matches!(wc, '-' | '_' | '.')
                && j + 1 < chars.len()
                && chars[j + 1].1.is_alphanumeric()
            {
                j += 1;
            } else if matches!(wc, '%' | '&') {
                match credential_escape_at(&text[byte_at(j)..]) {
                    Some((len, decoded))
                        if (decoded.is_alphanumeric()
                            || matches!(decoded, '-' | '_' | '.' | '%' | '&'))
                            && j + len < chars.len()
                            && (chars[j + len].1.is_alphanumeric()
                                || matches!(chars[j + len].1, '%' | '&')) =>
                    {
                        j += len;
                    }
                    // Escape-shaped shield inside or after
                    // the name (`pass&#` plus multibyte
                    // symbols plus `=value`): part of the
                    // marker spelling, no name letters, so
                    // the assignment/value after it judges
                    // against the name as spelled and the
                    // benign twin stays exact.
                    _ => match credential_escape_shield_len(&text[byte_at(j)..]) {
                        Some((_, char_len)) => j += char_len,
                        None => break,
                    },
                }
            } else {
                break;
            }
        }
        let word = &text[byte_at(word_start)..byte_at(j)];
        let decoded_word = decode_credential_escapes(word);
        let components: Vec<String> = decoded_word
            .split(['-', '_', '.'])
            .map(|part| {
                part.chars()
                    .filter_map(|pc| {
                        fold_key_char(pc).or_else(|| {
                            pc.is_alphanumeric()
                                .then(|| pc.to_lowercase().next().unwrap_or(pc))
                        })
                    })
                    .collect()
            })
            .collect();
        let marker_name = credential_name_judgement(&components);
        // Look ahead for `=value`, `: value`, `%3Dvalue`, or a
        // space-separated value.
        let mut k = j;
        while k < chars.len() && chars[k].1 == ' ' {
            k += 1;
        }
        let mut had_space = k > j;
        let mut assignment = false;
        let mut value_at = k;
        if k < chars.len() && matches!(chars[k].1, '=' | ':' | '\u{ff1d}' | '\u{ff1a}') {
            assignment = true;
            value_at = k + 1;
        } else if k < chars.len() {
            // Encoded assignment/space separator (`%3D`, `%3A`,
            // `&#61;`, `%20`) judges as its decoded twin.
            if let Some((len, decoded)) = credential_escape_at(&text[byte_at(k)..]) {
                if matches!(decoded, '=' | ':') {
                    assignment = true;
                    value_at = k + len;
                } else if decoded == ' ' {
                    had_space = true;
                    value_at = k + len;
                }
            }
        }
        if assignment {
            while value_at < chars.len() && chars[value_at].1 == ' ' {
                value_at += 1;
            }
        }
        // The value word, folded, for the benign exemption:
        // boolean/policy values (`password=true`) and policy
        // nouns (`password manager`, `password on wake`) are
        // not credential material and stay exact.
        let value_word: String = {
            let mut v = String::new();
            let mut vi = value_at;
            if vi < chars.len() && matches!(chars[vi].1, '"' | '\'') {
                vi += 1;
            }
            while vi < chars.len() && chars[vi].1.is_alphanumeric() && v.len() < 24 {
                if let Some(m) = fold_key_char(chars[vi].1) {
                    v.push(m);
                }
                vi += 1;
            }
            v
        };
        let marker = marker_name
            && (assignment || had_space)
            && !credential_benign_value(&value_word, assignment);
        let value_present = value_at < chars.len()
            && !matches!(
                chars[value_at].1,
                ' ' | ',' | ';' | ')' | ']' | '}' | '>' | '&'
            );
        if !marker || !value_present {
            out.push_str(word);
            i = j;
            continue;
        }
        // Keep the marker and separator exact; redact the value.
        out.push_str(&text[byte_at(word_start)..byte_at(value_at)]);
        let quote = matches!(chars[value_at].1, '"' | '\'').then(|| chars[value_at].1);
        if let Some(q) = quote {
            out.push(q);
            value_at += 1;
        }
        out.push_str("[redacted]");
        // The value is the whole phrase to the next delimiter,
        // not one token: a multi-word passphrase, a header
        // scheme plus blob (`authorization: Bearer <blob>`),
        // and a nested marker (`session cookie <blob>`) must
        // not leak past the first word.
        let mut end = value_at;
        while end < chars.len() {
            let vc = chars[end].1;
            let stop = match quote {
                Some(q) => vc == q,
                None => matches!(vc, ',' | ';' | ')' | ']' | '}' | '>' | '&' | '"' | '\''),
            };
            if stop {
                break;
            }
            end += 1;
        }
        if let Some(q) = quote {
            if end < chars.len() {
                out.push(q);
                end += 1;
            }
        }
        i = end;
    }
    out
}

fn bounded_debug_items<T>(items: &[T], render: impl Fn(&T) -> String) -> Vec<String> {
    let mut out: Vec<String> = items.iter().take(8).map(|i| render(i)).collect();
    if items.len() > 8 {
        out.push(format!("...({} total)", items.len()));
    }
    out
}

/// Combining-mark ranges (the same table the color/fonts key
/// fold uses). Marks outside these ranges are still dropped by
/// `fold_key_char`, which maps only known letter spellings and
/// drops everything else, so the category is covered
/// generatively rather than by this list alone.
fn is_combining_mark(c: char) -> bool {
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

/// Fold one character of a config key (or a profile identity
/// being judged against a grant) to its ASCII identity letter,
/// or `None` for material that is dropped: control/invisible
/// padding, combining marks, separators, punctuation, and any
/// other unmapped character. Mapped spellings are the same
/// classes the color/fonts fold uses — case, fullwidth, circled,
/// Cyrillic/Greek confusables, accented Latin to its base —
/// extended generatively over the regular Unicode blocks
/// (parenthesized/regional/squared letters, mathematical
/// alphanumeric styles, Latin Extended) so a respelling is
/// judged as the key it imitates. Dropping unmapped material
/// means padding and marks never count toward any length bound
/// and can never shield a restrictive key. This fold judges
/// identity only; it never grants (callers require the exact
/// spelling for a grant).
fn fold_key_char(c: char) -> Option<char> {
    if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
        return None;
    }
    let n = c as u32;
    // Regular letter blocks, by formula: fullwidth, circled and
    // parenthesized letters, regional indicators, squared and
    // negative circled/squared letters.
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
        // Mathematical alphanumeric styles: thirteen blocks of
        // capital A-Z followed by small a-z (a few holes are
        // reserved code points; folding them is restrictive
        // only, never a grant).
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
    // Fullwidth digits/punctuation fold like their ASCII twins;
    // punctuation then drops below.
    let c = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(n - 0xfee0).unwrap_or(c),
        _ => c,
    };
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    let mapped = match c {
        // Cyrillic lookalikes of Latin letters (small + capital),
        // the color/fonts table plus its capital twins.
        '\u{0430}' | '\u{0410}' => 'a',
        '\u{0435}' | '\u{0415}' | '\u{0451}' | '\u{0401}' | '\u{044d}' | '\u{042d}'
        | '\u{0454}' | '\u{0404}' => 'e',
        '\u{043e}' | '\u{041e}' | '\u{0444}' | '\u{0424}' | '\u{044e}' | '\u{042e}' => 'o',
        '\u{0440}' | '\u{0420}' => 'p',
        '\u{0441}' | '\u{0421}' => 'c',
        '\u{0445}' | '\u{0425}' => 'x',
        '\u{0443}' | '\u{0423}' => 'y',
        '\u{0456}' | '\u{0406}' | '\u{0458}' | '\u{0408}' | '\u{0457}' | '\u{0407}' => 'i',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{04bb}' | '\u{04ba}' | '\u{043d}' | '\u{041d}' => 'h',
        '\u{043a}' | '\u{041a}' => 'k',
        '\u{043c}' | '\u{041c}' => 'm',
        '\u{0442}' | '\u{0422}' => 't',
        '\u{0432}' | '\u{0412}' | '\u{044a}' | '\u{042a}' | '\u{044b}' | '\u{042b}'
        | '\u{044c}' | '\u{042c}' => 'b',
        '\u{0433}' | '\u{0413}' | '\u{044f}' | '\u{042f}' | '\u{0491}' | '\u{0490}' => 'r',
        '\u{0434}' | '\u{0414}' => 'd',
        '\u{0437}' | '\u{0417}' => '3',
        '\u{043b}' | '\u{041b}' | '\u{043f}' | '\u{041f}' => 'n',
        '\u{0446}' | '\u{0426}' => 'u',
        '\u{0447}' | '\u{0427}' => '4',
        '\u{0448}' | '\u{0428}' | '\u{0449}' | '\u{0429}' => 'w',
        '\u{0431}' | '\u{0411}' => '6',
        '\u{0436}' | '\u{0416}' => 'x',
        '\u{0438}' | '\u{0418}' | '\u{0439}' | '\u{0419}' => 'n',
        '\u{0452}' | '\u{0402}' => 'b',
        '\u{0453}' | '\u{0403}' => 'r',
        '\u{045a}' | '\u{040a}' => 'h',
        '\u{045b}' | '\u{040b}' => 'h',
        '\u{045c}' | '\u{040c}' => 'k',
        '\u{045e}' | '\u{040e}' => 'y',
        '\u{045f}' | '\u{040f}' => 'u',
        // Greek lookalikes of Latin letters (small + capital).
        '\u{03b1}' | '\u{0391}' => 'a',
        '\u{03b2}' | '\u{0392}' => 'b',
        '\u{03b3}' | '\u{0393}' => 'r',
        '\u{03b4}' | '\u{0394}' => 'd',
        '\u{03b5}' | '\u{0395}' => 'e',
        '\u{03b6}' | '\u{0396}' => 'z',
        '\u{03b7}' | '\u{0397}' => 'n',
        '\u{03b8}' | '\u{0398}' => 'o',
        '\u{03b9}' | '\u{0399}' | '\u{03ca}' | '\u{03aa}' => 'i',
        '\u{03ba}' | '\u{039a}' => 'k',
        '\u{03bb}' | '\u{039b}' => 'l',
        '\u{03bc}' | '\u{039c}' => 'm',
        '\u{03bd}' | '\u{039d}' => 'v',
        '\u{03be}' | '\u{039e}' => 'x',
        '\u{03bf}' | '\u{039f}' => 'o',
        '\u{03c0}' | '\u{03a0}' => 'n',
        '\u{03c1}' | '\u{03a1}' => 'p',
        '\u{03c2}' | '\u{03c3}' | '\u{03a3}' | '\u{03f2}' | '\u{03f9}' => 'c',
        '\u{03c4}' | '\u{03a4}' => 't',
        '\u{03c5}' | '\u{03a5}' | '\u{03cb}' | '\u{03ab}' => 'u',
        '\u{03c6}' | '\u{03a6}' => 'o',
        '\u{03c7}' | '\u{03a7}' => 'x',
        '\u{03c8}' | '\u{03a8}' => 'y',
        '\u{03c9}' | '\u{03a9}' => 'w',
        // Accented Latin folds to its base letter: Latin-1,
        // Latin Extended-A/B letter groups, and the Latin
        // Extended Additional base-letter ranges.
        '\u{00e0}'..='\u{00e6}'
        | '\u{00c0}'..='\u{00c6}'
        | '\u{0100}'..='\u{0105}'
        | '\u{01ce}'
        | '\u{01cd}'
        | '\u{01df}'
        | '\u{01de}'
        | '\u{01e1}'
        | '\u{01e0}'
        | '\u{01fb}'
        | '\u{01fa}'
        | '\u{0201}'
        | '\u{0200}'
        | '\u{0203}'
        | '\u{0202}'
        | '\u{0227}'
        | '\u{0226}'
        | '\u{1e00}'..='\u{1e01}'
        | '\u{1ea0}'..='\u{1eb7}' => 'a',
        '\u{1e02}'..='\u{1e07}' => 'b',
        '\u{00e7}' | '\u{00c7}' | '\u{0106}'..='\u{010d}' | '\u{1e08}'..='\u{1e09}' => 'c',
        '\u{00f0}' | '\u{00d0}' | '\u{010e}'..='\u{0111}' | '\u{1e0a}'..='\u{1e13}' => 'd',
        '\u{00e8}'..='\u{00eb}'
        | '\u{00c8}'..='\u{00cb}'
        | '\u{0112}'..='\u{011b}'
        | '\u{0205}'
        | '\u{0204}'
        | '\u{0207}'
        | '\u{0206}'
        | '\u{0229}'
        | '\u{0228}'
        | '\u{1e14}'..='\u{1e1d}'
        | '\u{1eb8}'..='\u{1ec7}' => 'e',
        '\u{1e1e}'..='\u{1e1f}' => 'f',
        '\u{011c}'..='\u{0123}'
        | '\u{01e7}'
        | '\u{01e6}'
        | '\u{01f5}'
        | '\u{01f4}'
        | '\u{1e20}'..='\u{1e21}' => 'g',
        '\u{0124}'..='\u{0127}'
        | '\u{021f}'
        | '\u{021e}'
        | '\u{1e22}'..='\u{1e2b}'
        | '\u{1e96}' => 'h',
        '\u{00ec}'..='\u{00ef}'
        | '\u{00cc}'..='\u{00cf}'
        | '\u{0128}'..='\u{0131}'
        | '\u{01d0}'
        | '\u{01cf}'
        | '\u{0209}'
        | '\u{0208}'
        | '\u{020b}'
        | '\u{020a}'
        | '\u{1e2c}'..='\u{1e2f}'
        | '\u{1ec8}'..='\u{1ecb}' => 'i',
        '\u{0134}'..='\u{0135}' | '\u{01f0}' => 'j',
        '\u{0136}'..='\u{0138}' | '\u{01e9}' | '\u{01e8}' | '\u{1e30}'..='\u{1e35}' => 'k',
        '\u{0139}'..='\u{0142}' | '\u{1e36}'..='\u{1e3b}' => 'l',
        '\u{1e3c}'..='\u{1e43}' => 'm',
        '\u{00f1}'
        | '\u{00d1}'
        | '\u{0143}'..='\u{014b}'
        | '\u{01f9}'
        | '\u{01f8}'
        | '\u{0215}'
        | '\u{0214}'
        | '\u{1e44}'..='\u{1e4b}' => 'n',
        '\u{00f2}'..='\u{00f6}'
        | '\u{00d2}'..='\u{00d6}'
        | '\u{00f8}'
        | '\u{00d8}'
        | '\u{014c}'..='\u{0153}'
        | '\u{01d2}'
        | '\u{01d1}'
        | '\u{01eb}'
        | '\u{01ea}'
        | '\u{01ed}'
        | '\u{01ec}'
        | '\u{01ff}'
        | '\u{01fe}'
        | '\u{020d}'
        | '\u{020c}'
        | '\u{020f}'
        | '\u{020e}'
        | '\u{022b}'
        | '\u{022a}'
        | '\u{022d}'
        | '\u{022c}'
        | '\u{022f}'
        | '\u{022e}'
        | '\u{0231}'
        | '\u{0230}'
        | '\u{1e4c}'..='\u{1e53}'
        | '\u{1ecc}'..='\u{1ee3}' => 'o',
        '\u{1e54}'..='\u{1e57}' => 'p',
        '\u{0154}'..='\u{0159}'
        | '\u{0211}'
        | '\u{0210}'
        | '\u{0213}'
        | '\u{0212}'
        | '\u{1e58}'..='\u{1e5f}' => 'r',
        '\u{00df}'
        | '\u{015a}'..='\u{0161}'
        | '\u{0219}'
        | '\u{0218}'
        | '\u{1e60}'..='\u{1e69}'
        | '\u{1e9b}' => 's',
        '\u{00fe}'
        | '\u{00de}'
        | '\u{0162}'..='\u{0167}'
        | '\u{021b}'
        | '\u{021a}'
        | '\u{1e6a}'..='\u{1e71}'
        | '\u{1e97}' => 't',
        '\u{00f9}'..='\u{00fc}'
        | '\u{00d9}'..='\u{00dc}'
        | '\u{0168}'..='\u{0173}'
        | '\u{01d4}'
        | '\u{01d3}'
        | '\u{01d6}'
        | '\u{01d5}'
        | '\u{01d8}'
        | '\u{01d7}'
        | '\u{01da}'
        | '\u{01d9}'
        | '\u{01dc}'
        | '\u{01db}'
        | '\u{0217}'
        | '\u{0216}'
        | '\u{1e72}'..='\u{1e7b}'
        | '\u{1ee4}'..='\u{1ef1}' => 'u',
        '\u{1e7c}'..='\u{1e7f}' => 'v',
        '\u{0174}'..='\u{0175}' | '\u{1e80}'..='\u{1e89}' | '\u{1e98}' => 'w',
        '\u{1e8a}'..='\u{1e8d}' => 'x',
        '\u{00fd}'
        | '\u{00ff}'
        | '\u{00dd}'
        | '\u{0176}'..='\u{0178}'
        | '\u{0233}'
        | '\u{0232}'
        | '\u{1e8e}'..='\u{1e8f}'
        | '\u{1e99}'
        | '\u{1ef2}'..='\u{1ef9}' => 'y',
        '\u{0179}'..='\u{017e}' | '\u{1e90}'..='\u{1e95}' => 'z',
        '\u{017f}' => 's',
        // Latin Extended-B and IPA letter spellings of the
        // same base letters (horn/stroke/hook forms included).
        '\u{0250}'..='\u{0252}' | '\u{023a}' | '\u{028c}' => 'a',
        '\u{0180}'..='\u{0185}' | '\u{0253}' => 'b',
        '\u{0187}'..='\u{0188}' | '\u{0255}' | '\u{023b}'..='\u{023c}' => 'c',
        '\u{0189}'..='\u{018c}' | '\u{0256}'..='\u{0257}' => 'd',
        '\u{018e}'..='\u{0190}'
        | '\u{0258}'..='\u{025e}'
        | '\u{0246}'..='\u{0247}'
        | '\u{029a}' => 'e',
        '\u{0191}'..='\u{0192}' => 'f',
        '\u{0193}' | '\u{0260}'..='\u{0261}' | '\u{029b}' => 'g',
        '\u{0265}'..='\u{0267}' => 'h',
        '\u{0196}'..='\u{0197}' | '\u{0268}'..='\u{0269}' => 'i',
        '\u{025f}' | '\u{0248}'..='\u{0249}' => 'j',
        '\u{0198}'..='\u{0199}' => 'k',
        '\u{019a}' | '\u{026b}'..='\u{026e}' | '\u{023d}' => 'l',
        '\u{019c}' | '\u{026f}'..='\u{0271}' => 'm',
        '\u{019d}'..='\u{019e}' | '\u{0272}'..='\u{0273}' => 'n',
        '\u{019f}'..='\u{01a1}' | '\u{0275}'..='\u{0278}' | '\u{0254}' => 'o',
        '\u{01a4}'..='\u{01a5}' => 'p',
        '\u{024a}'..='\u{024b}' | '\u{02a0}' => 'q',
        '\u{01a6}' | '\u{0279}'..='\u{027d}' | '\u{0281}' | '\u{024c}'..='\u{024d}' => 'r',
        '\u{01a9}'..='\u{01aa}' | '\u{0282}'..='\u{0283}' | '\u{0286}' | '\u{023f}' => 's',
        '\u{01ab}'..='\u{01ae}' | '\u{0287}'..='\u{0288}' | '\u{023e}' => 't',
        '\u{01af}'..='\u{01b1}' | '\u{0289}'..='\u{028a}' => 'u',
        '\u{01b2}' | '\u{028b}' => 'v',
        '\u{01b3}'..='\u{01b4}' | '\u{028e}' | '\u{024e}'..='\u{024f}' => 'y',
        '\u{01b5}'..='\u{01b7}' | '\u{0290}'..='\u{0293}' | '\u{0240}' => 'z',
        // Small-capital and modifier spellings of Latin letters.
        '\u{1d00}' => 'a',
        '\u{0299}' => 'b',
        '\u{1d04}' => 'c',
        '\u{1d05}' => 'd',
        '\u{1d07}' => 'e',
        '\u{a730}' => 'f',
        '\u{0262}' => 'g',
        '\u{029c}' => 'h',
        '\u{026a}' => 'i',
        '\u{1d0a}' => 'j',
        '\u{1d0b}' => 'k',
        '\u{029f}' => 'l',
        '\u{1d0d}' => 'm',
        '\u{0274}' => 'n',
        '\u{1d0f}' => 'o',
        '\u{1d18}' => 'p',
        '\u{0280}' => 'r',
        '\u{a731}' => 's',
        '\u{1d1b}' => 't',
        '\u{1d1c}' => 'u',
        '\u{1d20}' => 'v',
        '\u{1d21}' => 'w',
        '\u{028f}' => 'y',
        '\u{1d22}' => 'z',
        _ => return None,
    };
    Some(mapped)
}

/// One folded key character plus whether its source spelling
/// was uppercase (for camelCase segment boundaries), or a
/// segment boundary, or dropped padding/mark material.
/// Dropped material never creates a boundary, so
/// `pass<invisible>word` is one segment; visible separators
/// do, so `pass.word` is two (and the phrase judgement in
/// the bundle list still catches it).
enum Folded {
    Drop,
    Boundary,
    Char(char, bool),
}

fn fold_key_char_ext(c: char) -> Folded {
    if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
        return Folded::Drop;
    }
    // Circled / superscript / subscript digit spellings fold
    // to their ASCII digit before the letter fold drops them.
    let digit = match c {
        '\u{2460}'..='\u{2468}' => Some((c as u32 - 0x2460 + 1) as u8),
        '\u{24ea}' => Some(0),
        '\u{2070}' => Some(0),
        '\u{00b9}' => Some(1),
        '\u{00b2}' => Some(2),
        '\u{00b3}' => Some(3),
        '\u{2074}'..='\u{2079}' => Some((c as u32 - 0x2074 + 4) as u8),
        '\u{2080}'..='\u{2089}' => Some((c as u32 - 0x2080) as u8),
        _ => None,
    };
    if let Some(d) = digit {
        return Folded::Char(char::from(b'0' + d), false);
    }
    // Symbol confusables inside a word spelling.
    match c {
        '@' | '\u{ff20}' => return Folded::Char('a', false),
        '$' | '\u{ff04}' => return Folded::Char('s', false),
        '!' | '\u{ff01}' => return Folded::Char('i', false),
        _ => {}
    }
    if let Some(mapped) = fold_key_char(c) {
        let upper = c.is_uppercase()
            || matches!(c as u32, 0x24b6..=0x24cf | 0x1f130..=0x1f149 | 0x1f150..=0x1f169 | 0x1f170..=0x1f189);
        return Folded::Char(mapped, upper);
    }
    if c.is_alphanumeric() {
        // An unmapped alphanumeric (another script) keeps a
        // boundary-free identity slot: it can neither spell a
        // sensitive segment nor split one apart.
        return Folded::Char('\u{1}', c.is_uppercase());
    }
    Folded::Boundary
}

/// Folded segments of a key, bounded by folded output only.
/// `None` once the folded identity exceeds the budget.
fn folded_segments(key: &str) -> Option<Vec<String>> {
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut total = 0usize;
    let mut prev_lower_or_digit = false;
    for c in key.chars() {
        match fold_key_char_ext(c) {
            Folded::Drop => {}
            Folded::Boundary => {
                if !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                prev_lower_or_digit = false;
            }
            Folded::Char(mapped, upper) => {
                if upper && prev_lower_or_digit && !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                total += 1;
                if total > MAX_FOLDED_KEY_CHARS {
                    return None;
                }
                current.push(mapped);
                prev_lower_or_digit = !upper;
            }
        }
    }
    if !current.is_empty() {
        segments.push(current);
    }
    Some(segments)
}

/// Leet/confusable-digit spelling of a folded segment string
/// (`p4ssw0rd` -> `password`), judged as an extra variant so
/// the plain variant keeps its trailing-digit stem rule
/// (`password1` stays sensitive through the plain spelling).
fn leet_variant(folded: &str) -> String {
    folded
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            other => other,
        })
        .collect()
}

/// Keys whose values must never be journaled or exported.
/// Delegates to the settings-bundle list so journal, export
/// and import all redact exactly the same keys, judged on
/// folded spellings first: case, separator, fullwidth,
/// circled, combining, invisible, confusable and accented
/// respellings of a sensitive key are the same restrictive
/// key in either order, and invisible padding cannot shield
/// one. Folding only ever restricts; it never grants a key
/// a cleaner identity than the one it was spelled with.
/// Documented topic-compound keys (`cookie.banner`,
/// `auth.settings`, `key.feature`, `pin.drop`,
/// `accounts.require.password.on.wake`) stand in every sink,
/// so the bundle segment list must not re-restrict a key the
/// shared judgement stands. Only a key whose every sensitive
/// segment is a credential stem followed by a topic word (or
/// a benign whole word) is exempted; security-posture
/// segments/phrases, family-child and proxy-user keys keep
/// the bundle judgement exactly.
fn credential_topic_key_stands(segments: &[String]) -> bool {
    const BUNDLE_SENSITIVE_SEGMENTS: &[&str] = &[
        "password",
        "passwords",
        "passwd",
        "passphrase",
        "passcode",
        "passcodes",
        "secret",
        "secrets",
        "token",
        "tokens",
        "credential",
        "credentials",
        "pin",
        "pins",
        "key",
        "keys",
        "auth",
        "bearer",
        "cookie",
        "cookies",
        "totp",
        "otp",
        "psk",
        "apikey",
        "autologin",
        "agent",
        "signin",
        "location",
        "microphone",
        "camera",
        "hotspot",
    ];
    const BUNDLE_SENSITIVE_PHRASES: &[&[&str]] = &[
        &["agent", "access"],
        &["auto", "login"],
        &["remote", "desktop"],
        &["nearby", "discoverable"],
        &["activity", "history"],
        &["pass", "code"],
        &["pass", "word"],
        &["sign", "in"],
    ];
    if BUNDLE_SENSITIVE_PHRASES.iter().any(|phrase| {
        segments
            .windows(phrase.len())
            .any(|window| window.iter().map(String::as_str).eq(phrase.iter().copied()))
    }) {
        return false;
    }
    if segments.iter().any(|seg| seg == "family")
        && segments
            .iter()
            .any(|seg| matches!(seg.as_str(), "child" | "children" | "kid" | "kids"))
    {
        return false;
    }
    if segments
        .windows(2)
        .any(|w| w[0] == "ext" && w[1] == "family")
    {
        return false;
    }
    if segments.iter().any(|seg| seg == "proxy")
        && segments
            .iter()
            .any(|seg| matches!(seg.as_str(), "user" | "username" | "login"))
    {
        return false;
    }
    let mut exempted = false;
    let stands = segments.iter().enumerate().all(|(idx, segment)| {
        let variants = credential_component_variants(segment);
        if variants
            .iter()
            .any(|v| BENIGN_CREDENTIAL_WORDS.contains(&v.as_str()))
        {
            exempted = true;
            return true;
        }
        if variants
            .iter()
            .any(|v| CREDENTIAL_TOPIC_WORDS.contains(&v.as_str()))
        {
            return true;
        }
        let stem_followed_by_topic = variants
            .iter()
            .any(|v| CREDENTIAL_STEMS.contains(&v.as_str()))
            && segments.get(idx + 1).is_some_and(|next| {
                credential_component_variants(next)
                    .iter()
                    .any(|v| CREDENTIAL_TOPIC_WORDS.contains(&v.as_str()))
            });
        if stem_followed_by_topic {
            exempted = true;
            return true;
        }
        // Ordinary segment: exempt only when the bundle list
        // does not name it sensitive in its own right.
        !variants
            .iter()
            .any(|v| BUNDLE_SENSITIVE_SEGMENTS.contains(&v.as_str()))
    });
    // Only a key that actually carries a stood topic/benign
    // credential segment is exempted; an ordinary key keeps
    // the bundle/concatenated judgement (`proxyuser`).
    stands && exempted
}

pub fn is_sensitive_key(key: &str) -> bool {
    let Some(segments) = folded_segments(key) else {
        return true;
    };
    if segments.is_empty() {
        // No visible alphanumeric identity at all: fail closed.
        return true;
    }
    // The shared credential-name judgement first, so journal,
    // export, echo, argv and row sinks agree on `pass`, `pwd`,
    // `session`, `session.id`, `sessionid`, `user.session`
    // and every compound/plural/digit spelling of them.
    if credential_name_judgement(&segments) {
        return true;
    }
    if credential_topic_key_stands(&segments) {
        return false;
    }
    let dotted = segments.join(".");
    let joined = segments.concat();
    // Concatenated credential names with no separator or
    // camel boundary to segment on (`accesstoken` beside
    // `accessToken`): an explicit vocabulary, so benign
    // whole words that merely contain a marker (`keyboard`,
    // `author`, `tokenizer`, `secretary`) stay exportable.
    const CONCATENATED: &[&str] = &[
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "apitoken",
        "authtoken",
        "sessiontoken",
        "sessioncookie",
        "clientsecret",
        "appsecret",
        "sharedsecret",
        "proxyuser",
        "proxyusername",
        "userpassword",
        "adminpassword",
        "passwordhash",
        "privatekey",
        "secretkey",
        "userpin",
        "pincode",
        "otpcode",
        "totpsecret",
    ];
    if segments
        .iter()
        .any(|seg| CONCATENATED.contains(&seg.as_str()))
        || CONCATENATED.contains(&joined.as_str())
    {
        return true;
    }
    crate::settings_bundle::is_sensitive_key(&dotted)
        || crate::settings_bundle::is_sensitive_key(&joined)
        || crate::settings_bundle::is_sensitive_key(&leet_variant(&dotted))
        || crate::settings_bundle::is_sensitive_key(&leet_variant(&joined))
}

/// Folded identity used only to spot duplicate spellings of
/// one key inside a snapshot map. `None` for an identity
/// with no visible alphanumeric or past the folded budget;
/// such keys are malformed and restrict, never grant.
fn folded_identity(key: &str) -> Option<String> {
    let segments = folded_segments(key)?;
    if segments.is_empty() {
        return None;
    }
    let joined = segments.concat();
    (joined.len() <= MAX_KEY_LEN).then_some(joined)
}

/// A settings key identity, exact or refused: 1..=128 bytes
/// of ASCII alphanumerics joined by single `.`/`_`/`-`
/// separators, starting and ending alphanumeric. Leading or
/// trailing padding is refused, never trimmed into another
/// key; invisible, punctuation-only and separator-only
/// spellings have no visible identity and are refused.
fn valid_key(key: &str) -> bool {
    if key.is_empty() || key.len() > MAX_KEY_LEN || !has_visible_alphanumeric(key) {
        return false;
    }
    let bytes = key.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    let mut prev_sep = false;
    for &b in bytes {
        if b.is_ascii_alphanumeric() {
            prev_sep = false;
        } else if matches!(b, b'.' | b'_' | b'-') {
            if prev_sep {
                return false;
            }
            prev_sep = true;
        } else {
            return false;
        }
    }
    true
}

/// A journaled value, judged before any clone: at most 512
/// chars, no control characters and nothing from the whole
/// invisible/default-ignorable class (Cf, variation
/// selectors, the whole Tags block, alphanumeric fillers,
/// Braille blank, Zl/Zp). A value is rendered in undo
/// labels, where such material would reorder or hide what
/// undo restores. The scan stops at the first refusal or
/// past the cap, so a flood value is never fully scanned
/// or cloned to be refused.
fn valid_value(v: &str) -> bool {
    let mut count = 0usize;
    for c in v.chars() {
        count += 1;
        if count > MAX_VALUE_CHARS || c.is_control() || is_invisible_char(c) {
            return false;
        }
    }
    true
}

fn valid_at_unix(at_unix: i64) -> bool {
    (0..=MAX_AT_UNIX).contains(&at_unix)
}

/// Credential judgement for one already-validated value:
/// URL userinfo (including fullwidth/confusable slash and
/// scheme spellings, judged on a folded copy of the bounded
/// value) and credential assignments (`password=...`,
/// `bearer ...`) under any key. An invalid or oversized
/// value is sensitive by default: it is never rendered or
/// stored to find out.
fn value_is_sensitive(v: &str) -> bool {
    if !valid_value(v) {
        return true;
    }
    if crate::settings_bundle::value_has_url_credentials(v) {
        return true;
    }
    // Fold fullwidth/confusable punctuation spellings of a
    // URL or assignment to ASCII, then re-judge. Combining
    // marks drop, so `pass<mark>word=...` still restricts.
    let folded: String = v
        .chars()
        .filter(|c| !is_combining_mark(*c))
        .map(|c| match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{2044}' | '\u{2215}' | '\u{29f8}' => '/',
            '\u{29f5}' => '\\',
            other => other,
        })
        .collect();
    if folded != v && crate::settings_bundle::value_has_url_credentials(&folded) {
        return true;
    }
    // Assignment / bearer shapes: the bounded render would
    // redact them, which is exactly the judgement needed.
    if redact_credentials(&folded) != folded || redact_credentials(v) != v {
        return true;
    }
    // Header / key-material shapes the assignment scan does
    // not name: Authorization and Cookie headers, session
    // assignments, PEM private-key material, and a Basic
    // credential blob. Judged on the folded bounded value;
    // a lone benign word (`basic`, `session`) stays exact.
    let lower = folded.to_ascii_lowercase();
    if [
        "authorization:",
        "authorization =",
        "authorization=",
        "cookie:",
        "cookie =",
        "cookie=",
        "session=",
        "session:",
        "private key",
        "privatekey",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return true;
    }
    if let Some(rest) = lower.split("basic ").nth(1) {
        let blob = rest.split_whitespace().next().unwrap_or("");
        if blob.len() >= 8
            && blob
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        {
            return true;
        }
    }
    false
}

fn esc(s: &str) -> String {
    if s == "-" {
        return "%2D".into();
    }
    foundation::text::escape_percent_field(s)
}

/// Canonical inverse of `esc`: only the escapes the
/// serializer itself emits (`%25 %09 %0A %0D %2D`, uppercase)
/// decode; any other percent spelling is malformed and the
/// line is dropped whole, never repaired into a different
/// value. Single pass, bounded by the line cap.
fn unesc(s: &str) -> Option<String> {
    if !s.contains('%') {
        return Some(s.to_string());
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let code = s.get(i + 1..i + 3)?;
            let decoded = match code {
                "25" => '%',
                "09" => '\t',
                "0A" => '\n',
                "0D" => '\r',
                "2D" => '-',
                _ => return None,
            };
            out.push(decoded);
            i += 3;
        } else {
            let ch_len = s[i..].chars().next()?.len_utf8();
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
        }
    }
    Some(out)
}

/// Strict canonical decimal: digits only, no sign, no
/// leading zeros (except `0` itself), no padding. Overflow
/// is malformed, never wrapped or clamped.
fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

fn parse_canonical_i64(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || digits.len() > 19 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    if s == "-0" {
        return None;
    }
    s.parse().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeSource {
    User,
    ProfileApply,
    Import,
    Undo,
    Redo,
    Agent,
    Reset,
}
impl ChangeSource {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeSource::User => "user",
            ChangeSource::ProfileApply => "profile",
            ChangeSource::Import => "import",
            ChangeSource::Undo => "undo",
            ChangeSource::Redo => "redo",
            ChangeSource::Agent => "agent",
            ChangeSource::Reset => "reset",
        }
    }
    /// Exact spelling only: a folded, padded or respelled
    /// source is not granted the identity it imitates.
    pub fn parse(s: &str) -> Option<ChangeSource> {
        match s {
            "user" => Some(ChangeSource::User),
            "profile" => Some(ChangeSource::ProfileApply),
            "import" => Some(ChangeSource::Import),
            "undo" => Some(ChangeSource::Undo),
            "redo" => Some(ChangeSource::Redo),
            "agent" => Some(ChangeSource::Agent),
            "reset" => Some(ChangeSource::Reset),
            _ => None,
        }
    }
}
impl fmt::Display for ChangeSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ChangeEntry {
    pub seq: u64,
    pub at_unix: i64,
    pub key: String,
    /// None = key was unset / removed, or value withheld
    /// (sensitive key; see `redacted`).
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub source: ChangeSource,
    pub redacted: bool,
}

impl ChangeEntry {
    /// True when this entry's values must never render or
    /// serialize, judged fresh on every surface so a forged
    /// pub-field entry (redacted flag cleared, sensitive key
    /// respelled, credential value planted) still hides.
    fn values_hidden(&self) -> bool {
        self.redacted
            || !valid_key(&self.key)
            || is_sensitive_key(&self.key)
            || self.old_value.as_deref().is_some_and(value_is_sensitive)
            || self.new_value.as_deref().is_some_and(value_is_sensitive)
    }

    /// One bounded display row. A benign entry (valid key,
    /// in-cap clean values) renders exactly; a forged entry
    /// renders bounded head/length/tail-hash and hidden
    /// values, never the raw flood or secret.
    pub fn describe(&self) -> String {
        let key = bounded_render(&self.key, MAX_KEY_LEN);
        if self.values_hidden() {
            return format!("{key} changed (value hidden)");
        }
        match (&self.old_value, &self.new_value) {
            (Some(o), Some(n)) => format!(
                "{key}: {} -> {}",
                bounded_render(o, MAX_VALUE_CHARS),
                bounded_render(n, MAX_VALUE_CHARS)
            ),
            (None, Some(n)) => {
                format!("{key} set to {}", bounded_render(n, MAX_VALUE_CHARS))
            }
            (Some(o), None) => {
                format!("{key} cleared (was {})", bounded_render(o, MAX_VALUE_CHARS))
            }
            (None, None) => format!("{key} touched"),
        }
    }
}

impl fmt::Display for ChangeEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

fn debug_value(hidden: bool, value: &Option<String>) -> Option<String> {
    value.as_ref().map(|v| {
        if hidden {
            REDACTED.to_string()
        } else {
            bounded_render(v, 128)
        }
    })
}

impl fmt::Debug for ChangeEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hidden = self.values_hidden();
        f.debug_struct("ChangeEntry")
            .field("seq", &self.seq)
            .field("at_unix", &self.at_unix)
            .field("key", &bounded_render(&self.key, 128))
            .field("old_value", &debug_value(hidden, &self.old_value))
            .field("new_value", &debug_value(hidden, &self.new_value))
            .field("source", &self.source)
            .field("redacted", &self.redacted)
            .finish()
    }
}

/// One key's difference between two snapshots.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyDiff {
    pub key: String,
    pub baseline: Option<String>,
    pub current: Option<String>,
}

impl KeyDiff {
    fn values_hidden(&self) -> bool {
        !valid_key(&self.key)
            || is_sensitive_key(&self.key)
            || self.baseline.as_deref().is_some_and(value_is_sensitive)
            || self.current.as_deref().is_some_and(value_is_sensitive)
    }
    /// One bounded display row; benign diffs render exactly.
    pub fn describe(&self) -> String {
        let key = bounded_render(&self.key, MAX_KEY_LEN);
        if self.values_hidden() {
            return format!("{key} changed (value hidden)");
        }
        match (&self.baseline, &self.current) {
            (Some(b), Some(c)) => format!(
                "{key}: {} -> {}",
                bounded_render(b, MAX_VALUE_CHARS),
                bounded_render(c, MAX_VALUE_CHARS)
            ),
            (None, Some(c)) => {
                format!("{key} set to {}", bounded_render(c, MAX_VALUE_CHARS))
            }
            (Some(b), None) => {
                format!("{key} cleared (was {})", bounded_render(b, MAX_VALUE_CHARS))
            }
            (None, None) => format!("{key} unchanged"),
        }
    }
}

impl fmt::Display for KeyDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

impl fmt::Debug for KeyDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hidden = self.values_hidden();
        f.debug_struct("KeyDiff")
            .field("key", &bounded_render(&self.key, 128))
            .field("baseline", &debug_value(hidden, &self.baseline))
            .field("current", &debug_value(hidden, &self.current))
            .finish()
    }
}

#[derive(Clone, PartialEq)]
pub struct SettingsJournal {
    entries: Vec<ChangeEntry>,
    /// Entries after this index are the redo tail.
    cursor: usize,
    next_seq: u64,
}

impl fmt::Debug for SettingsJournal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsJournal")
            .field(
                "entries",
                &bounded_debug_items(&self.entries, |e| format!("{e:?}")),
            )
            .field("cursor", &self.cursor)
            .field("next_seq", &self.next_seq)
            .finish()
    }
}

impl Default for SettingsJournal {
    fn default() -> Self {
        // Must agree with `new()`: a derived default had
        // next_seq 0, so the first change recorded into a
        // missing/corrupt journal (load_from's default) got
        // seq 0 and was dropped as hostile on reload.
        SettingsJournal::new()
    }
}

impl SettingsJournal {
    pub fn new() -> Self {
        SettingsJournal {
            entries: Vec::new(),
            cursor: 0,
            next_seq: 1,
        }
    }
    pub fn entries(&self) -> &[ChangeEntry] {
        &self.entries[..self.cursor.min(self.entries.len())]
    }
    pub fn len(&self) -> usize {
        self.cursor.min(self.entries.len())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn can_undo(&self) -> bool {
        self.len() > 0
    }
    pub fn can_redo(&self) -> bool {
        self.cursor < self.entries.len()
    }

    /// Bounded display rows for the applied history, oldest
    /// first; at most `limit` rows (itself capped), each row
    /// bounded and credential-redacted by `describe`.
    pub fn describe_rows(&self, limit: usize) -> Vec<String> {
        self.entries()
            .iter()
            .take(limit.min(MAX_JOURNAL))
            .map(|e| e.describe())
            .collect()
    }

    fn push_entry(&mut self, entry: ChangeEntry) {
        self.entries.truncate(self.cursor.min(self.entries.len()));
        self.entries.push(entry);
        self.cursor = self.entries.len();
        if self.entries.len() > MAX_JOURNAL {
            let excess = self.entries.len() - MAX_JOURNAL;
            self.entries.drain(..excess);
            self.cursor = self.cursor.saturating_sub(excess);
        }
    }

    /// Record a change. No-op changes (old == new) and invalid
    /// keys/values/timestamps are refused whole, with the
    /// journal (including any redo tail) left exactly as it
    /// was. Recording truncates the redo tail, like every
    /// editor. Sensitive values are dropped, never stored:
    /// judgement happens on the borrowed values before any
    /// clone, and only a stored benign value is cloned.
    pub fn record(
        &mut self,
        key: &str,
        old: Option<&str>,
        new: Option<&str>,
        source: ChangeSource,
        at_unix: i64,
    ) -> Result<u64, String> {
        if !valid_key(key) {
            return Err("invalid settings key".into());
        }
        if !valid_at_unix(at_unix) {
            return Err("invalid timestamp".into());
        }
        if old.is_some_and(|v| !valid_value(v)) {
            return Err("invalid old value".into());
        }
        if new.is_some_and(|v| !valid_value(v)) {
            return Err("invalid new value".into());
        }
        if old == new {
            return Err("no change to record".into());
        }
        // Credentialed values are never journaled, even under
        // a non-sensitive key (proxy URLs, assignments): the
        // journal and its undo labels must not carry the
        // secret. Folded sensitive-key spellings restrict
        // exactly like the plain spelling.
        let redacted = is_sensitive_key(key)
            || old.is_some_and(value_is_sensitive)
            || new.is_some_and(value_is_sensitive);
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or("settings journal sequence exhausted")?;
        self.next_seq = next_seq;
        self.push_entry(ChangeEntry {
            seq,
            at_unix,
            key: key.to_string(),
            old_value: if redacted {
                None
            } else {
                old.map(str::to_string)
            },
            new_value: if redacted {
                None
            } else {
                new.map(str::to_string)
            },
            source,
            redacted,
        });
        Ok(seq)
    }

    /// Record a marker for a bulk change (reset/import/profile)
    /// whose individual values are not journaled: always
    /// redacted, so undo/redo skip it instead of trying to set
    /// a marker id and blocking earlier entries.
    pub fn record_marker(
        &mut self,
        key: &str,
        source: ChangeSource,
        at_unix: i64,
    ) -> Result<u64, String> {
        if !valid_key(key) {
            return Err("invalid settings key".into());
        }
        if !valid_at_unix(at_unix) {
            return Err("invalid timestamp".into());
        }
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or("settings journal sequence exhausted")?;
        self.next_seq = next_seq;
        self.push_entry(ChangeEntry {
            seq,
            at_unix,
            key: key.to_string(),
            old_value: None,
            new_value: None,
            source,
            redacted: true,
        });
        Ok(seq)
    }

    /// Undo the latest change: returns (key, value to restore).
    /// Redacted entries cannot be undone (the value was never
    /// stored) and are skipped over, reported as None for that
    /// step so the caller can say so honestly.
    pub fn undo(&mut self) -> Option<(String, Option<String>)> {
        self.cursor = self.cursor.min(self.entries.len());
        while self.cursor > 0 {
            self.cursor -= 1;
            let e = &self.entries[self.cursor];
            if !e.redacted && !e.values_hidden() {
                return Some((e.key.clone(), e.old_value.clone()));
            }
        }
        None
    }

    pub fn redo(&mut self) -> Option<(String, Option<String>)> {
        self.cursor = self.cursor.min(self.entries.len());
        while self.cursor < self.entries.len() {
            let e = self.entries[self.cursor].clone();
            self.cursor += 1;
            if !e.redacted && !e.values_hidden() {
                return Some((e.key, e.new_value));
            }
        }
        None
    }

    /// True when an undo step would actually restore a value
    /// (a journal of only redacted entries cannot undo, and the
    /// GUI button must say so instead of offering a dead click).
    pub fn can_undo_change(&self) -> bool {
        self.entries()
            .iter()
            .any(|e| !e.redacted && !e.values_hidden())
    }
    pub fn can_redo_change(&self) -> bool {
        self.entries[self.cursor.min(self.entries.len())..]
            .iter()
            .any(|e| !e.redacted && !e.values_hidden())
    }
    /// The entry the next undo/redo would restore (redacted
    /// entries are skipped), for button subtitles.
    pub fn next_undo_entry(&self) -> Option<&ChangeEntry> {
        self.entries()
            .iter()
            .rev()
            .find(|e| !e.redacted && !e.values_hidden())
    }

    /// The entry `undo` would restore, without moving the
    /// cursor (redacted entries are skipped exactly as undo
    /// skips them, so a status label can never promise a
    /// restore undo would not perform, or name a hidden
    /// value). Alias of [`Self::next_undo_entry`].
    pub fn peek_undo(&self) -> Option<&ChangeEntry> {
        self.next_undo_entry()
    }

    /// The entry `redo` would re-apply, without moving the
    /// cursor; same redacted-skip rule as `redo`.
    /// Alias of [`Self::next_redo_entry`].
    pub fn peek_redo(&self) -> Option<&ChangeEntry> {
        self.next_redo_entry()
    }
    pub fn next_redo_entry(&self) -> Option<&ChangeEntry> {
        self.entries[self.cursor.min(self.entries.len())..]
            .iter()
            .find(|e| !e.redacted && !e.values_hidden())
    }
    /// Redacted entries an undo/redo step would skip over.
    pub fn skipped_redacted(&self, undo: bool) -> usize {
        if undo {
            self.entries()
                .iter()
                .rev()
                .take_while(|e| e.redacted || e.values_hidden())
                .count()
        } else {
            self.entries[self.cursor.min(self.entries.len())..]
                .iter()
                .take_while(|e| e.redacted || e.values_hidden())
                .count()
        }
    }

    /// History for one key, newest first. The key identity is
    /// exact: a padded, folded or otherwise respelled key is
    /// refused (empty), never sanitized into another key's
    /// history.
    pub fn history_for(&self, key: &str) -> Vec<&ChangeEntry> {
        if !valid_key(key) {
            return Vec::new();
        }
        self.entries()
            .iter()
            .rev()
            .filter(|e| e.key == key)
            .collect()
    }

    /// Changes since a timestamp (exclusive), oldest first, for
    /// a "what changed today" view. Extreme bounds saturate
    /// naturally: nothing is after `i64::MAX`, everything is
    /// after `i64::MIN`.
    pub fn since(&self, after_unix: i64) -> Vec<&ChangeEntry> {
        self.entries()
            .iter()
            .filter(|e| e.at_unix > after_unix)
            .collect()
    }

    /// Keys changed most often, for surfacing frequently-tweaked
    /// settings. Ties break alphabetically. The limit is
    /// capped at the journal bound.
    pub fn most_changed(&self, limit: usize) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for e in self.entries() {
            *counts.entry(e.key.as_str()).or_default() += 1;
        }
        let mut v: Vec<(String, usize)> = counts
            .into_iter()
            .map(|(k, c)| (k.to_string(), c))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v.truncate(limit.min(MAX_JOURNAL));
        v
    }

    /// Canonical bounded serialization. Every emitted entry
    /// is re-judged: a hidden entry serializes withheld
    /// (`-`/`-`, flag 1) whatever its fields claim, and an
    /// entry that could not have been recorded (invalid
    /// key/value/time, no-op transition) is omitted rather
    /// than written as a change nobody made. The cursor is
    /// recomputed over emitted entries. A benign journal
    /// serializes byte-exactly as before and reparses to
    /// itself.
    pub fn to_text(&self) -> String {
        let mut out = String::from("crabby-settings-journal\t1\n");
        let cursor = self.cursor.min(self.entries.len());
        let mut emitted_cursor = 0usize;
        for (idx, e) in self.entries.iter().take(MAX_JOURNAL).enumerate() {
            if e.seq == 0 || !valid_key(&e.key) || !valid_at_unix(e.at_unix) {
                continue;
            }
            let hidden = e.values_hidden();
            if !hidden {
                let values_ok = e.old_value.as_deref().is_none_or(valid_value)
                    && e.new_value.as_deref().is_none_or(valid_value);
                if !values_ok || e.old_value == e.new_value {
                    continue;
                }
            }
            out.push_str(&format!(
                "entry\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                e.seq,
                e.at_unix,
                esc(&e.key),
                if hidden {
                    "-".to_string()
                } else {
                    e.old_value
                        .as_deref()
                        .map(esc)
                        .unwrap_or_else(|| "-".into())
                },
                if hidden {
                    "-".to_string()
                } else {
                    e.new_value
                        .as_deref()
                        .map(esc)
                        .unwrap_or_else(|| "-".into())
                },
                e.source.as_str(),
                hidden as u8,
            ));
            if idx < cursor {
                emitted_cursor += 1;
            }
        }
        out.push_str(&format!("cursor\t{emitted_cursor}\n"));
        out
    }

    /// Parse a journal, fail-closed. The header is mandatory
    /// and exact; aggregate text past the budget, more valid
    /// entries than the journal holds, or a garbage flood
    /// resets to empty rather than loading a partial history
    /// that misstates what can be undone. Individual hostile
    /// lines are dropped whole, never repaired into a
    /// different change, and a malformed entry tombstones its
    /// sequence number so a later duplicate cannot reuse it.
    /// The first cursor line wins; anything after it is
    /// appended forgery and ignored.
    pub fn from_text(text: &str) -> SettingsJournal {
        let mut j = SettingsJournal::new();
        if text.len() > MAX_TEXT_BYTES {
            return j;
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-settings-journal\t1") {
            return j;
        }
        let mut cursor: Option<usize> = None;
        let mut garbage = 0usize;
        let mut max_seen_seq: u64 = 0;
        for line in lines {
            if cursor.is_some() {
                break;
            }
            if line.len() > MAX_LINE_BYTES {
                garbage += 1;
                if garbage > MAX_GARBAGE_LINES {
                    return SettingsJournal::new();
                }
                continue;
            }
            // Bounded field split: at most 9 fields are ever
            // materialized, however many tabs the line holds.
            let mut fields = line.split('\t');
            let head = fields.next().unwrap_or("");
            match head {
                "entry" => {
                    let rest: Vec<&str> = fields.take(8).collect();
                    let [seq, at, key, old, new, source, redacted] = rest.as_slice() else {
                        garbage += 1;
                        if garbage > MAX_GARBAGE_LINES {
                            return SettingsJournal::new();
                        }
                        continue;
                    };
                    let Some(seq) = parse_canonical_u64(seq) else {
                        garbage += 1;
                        if garbage > MAX_GARBAGE_LINES {
                            return SettingsJournal::new();
                        }
                        continue;
                    };
                    // Tombstone: even a malformed entry burns
                    // its sequence number, in either order a
                    // duplicate or reordered seq is refused.
                    let seq_ok = seq > max_seen_seq;
                    max_seen_seq = max_seen_seq.max(seq);
                    let parsed = (
                        parse_canonical_i64(at),
                        unesc(key).filter(|k| valid_key(k)),
                        ChangeSource::parse(source),
                    );
                    let (Some(at), Some(key), Some(source)) = parsed else {
                        continue;
                    };
                    if !seq_ok || !valid_at_unix(at) || !matches!(*redacted, "0" | "1") {
                        continue;
                    }
                    // Both value fields must be canonical
                    // escapes of valid values (or `-`), even
                    // for a redacted entry: malformed material
                    // is dropped, not silently withheld into a
                    // marker nobody recorded.
                    let decode = |v: &str| -> Option<Option<String>> {
                        if v == "-" {
                            Some(None)
                        } else {
                            unesc(v).filter(|d| valid_value(d)).map(Some)
                        }
                    };
                    let (Some(old_value), Some(new_value)) = (decode(old), decode(new)) else {
                        continue;
                    };
                    let redacted = *redacted == "1"
                        || is_sensitive_key(&key)
                        || old_value.as_deref().is_some_and(value_is_sensitive)
                        || new_value.as_deref().is_some_and(value_is_sensitive);
                    if !redacted && old_value == new_value {
                        continue;
                    }
                    if j.entries.len() >= MAX_JOURNAL {
                        // Aggregate budget exceeded: reset
                        // rather than keep the oldest slice
                        // and present it as the whole history.
                        return SettingsJournal::new();
                    }
                    j.next_seq = j.next_seq.max(seq.saturating_add(1));
                    j.entries.push(ChangeEntry {
                        seq,
                        at_unix: at,
                        key,
                        old_value: if redacted { None } else { old_value },
                        new_value: if redacted { None } else { new_value },
                        source,
                        redacted,
                    });
                }
                "cursor" => {
                    let rest: Vec<&str> = fields.take(2).collect();
                    match rest.as_slice() {
                        [v] => match parse_canonical_u64(v) {
                            Some(v) => {
                                cursor = Some(
                                    usize::try_from(v)
                                        .unwrap_or(usize::MAX)
                                        .min(j.entries.len()),
                                );
                            }
                            None => {
                                garbage += 1;
                                if garbage > MAX_GARBAGE_LINES {
                                    return SettingsJournal::new();
                                }
                            }
                        },
                        _ => {
                            garbage += 1;
                            if garbage > MAX_GARBAGE_LINES {
                                return SettingsJournal::new();
                            }
                        }
                    }
                }
                _ => {
                    garbage += 1;
                    if garbage > MAX_GARBAGE_LINES {
                        return SettingsJournal::new();
                    }
                }
            }
        }
        j.cursor = cursor.unwrap_or(j.entries.len()).min(j.entries.len());
        j
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        // Unique create_new temp + rename, owner-only on Unix:
        // a predictable temp name would let a pre-planted
        // symlink redirect the truncate onto another file, and
        // the journal names every changed key.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("txt.tmp-{}-{nonce}", std::process::id()));
        let write_tmp = |tmp: &Path| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(tmp)?;
            f.write_all(self.to_text().as_bytes())?;
            f.sync_all()
        };
        if let Err(e) = write_tmp(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
    pub fn load_from(path: &Path) -> SettingsJournal {
        // Bounded by the same aggregate budget the serializer
        // guarantees; a planted oversized file is refused
        // whole rather than slurped.
        // Single non-blocking regular-only open: a planted
        // FIFO/device at the journal path must not block the
        // Settings/Search status read forever, and a
        // metadata-then-open pair lets a swap slip one in.
        let Some(buf) = crate::core::read_bytes_bounded(path, MAX_TEXT_BYTES as u64, true) else {
            return SettingsJournal::default();
        };
        String::from_utf8(buf)
            .map(|t| SettingsJournal::from_text(&t))
            .unwrap_or_default()
    }
}

pub fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings-journal.txt")
}

/// Outcome of one shared undo/redo step (GUI buttons, agent
/// verbs and the CLI all run this, so they cannot drift).
#[derive(Clone, PartialEq, Eq)]
pub enum JournalStep {
    Applied {
        id: String,
        value: Option<String>,
        status: String,
        skipped_redacted: usize,
    },
    Nothing {
        skipped_redacted: usize,
    },
}

impl fmt::Debug for JournalStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalStep::Applied {
                id,
                value,
                status,
                skipped_redacted,
            } => {
                let hidden = !valid_key(id)
                    || is_sensitive_key(id)
                    || value.as_deref().is_some_and(value_is_sensitive);
                f.debug_struct("Applied")
                    .field("id", &bounded_render(id, 128))
                    .field("value", &debug_value(hidden, value))
                    .field("status", &bounded_render(status, 128))
                    .field("skipped_redacted", skipped_redacted)
                    .finish()
            }
            JournalStep::Nothing { skipped_redacted } => f
                .debug_struct("Nothing")
                .field("skipped_redacted", skipped_redacted)
                .finish(),
        }
    }
}

impl fmt::Display for JournalStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalStep::Applied { status, .. } => f.write_str(&bounded_render(status, 256)),
            JournalStep::Nothing { skipped_redacted } => {
                write!(f, "nothing to apply ({skipped_redacted} hidden skipped)")
            }
        }
    }
}

/// Run one undo (`undo=true`) or redo step: move the cursor
/// past any redacted entries (skipped, counted, never guessed),
/// then hand the (id, value) to `apply`, which must re-validate
/// through the settings set path. On refusal the cursor is
/// restored exactly (including the skipped redacted entries),
/// so journal state stays honest. The caller persists the
/// journal and the settings after `Applied`. Status and error
/// echoes from `apply` are bounded and credential-redacted;
/// a benign short status stays exact.
pub fn apply_journal_step(
    journal: &mut SettingsJournal,
    undo: bool,
    apply: impl FnOnce(&str, &str) -> Result<String, String>,
) -> Result<JournalStep, String> {
    let saved_cursor = journal.cursor.min(journal.entries.len());
    journal.cursor = saved_cursor;
    let skipped = journal.skipped_redacted(undo);
    let step = if undo { journal.undo() } else { journal.redo() };
    let Some((id, value)) = step else {
        // Nothing restorable: the cursor walked over redacted
        // entries only; restore it so history display and
        // can-undo state do not silently change.
        let skipped = if undo {
            saved_cursor
        } else {
            journal.entries.len() - saved_cursor
        };
        journal.cursor = saved_cursor;
        return Ok(JournalStep::Nothing {
            skipped_redacted: skipped,
        });
    };
    // Defense in depth: never hand apply an identity or value
    // the journal itself would have refused or hidden.
    if !valid_key(&id) || is_sensitive_key(&id) || value.as_deref().is_some_and(value_is_sensitive)
    {
        journal.cursor = saved_cursor;
        return Err("journal entry refused".into());
    }
    match apply(&id, value.as_deref().unwrap_or("")) {
        Ok(status) => Ok(JournalStep::Applied {
            id,
            value,
            status: bounded_render(&status, 256),
            skipped_redacted: skipped,
        }),
        Err(e) => {
            journal.cursor = saved_cursor;
            Err(bounded_render(&e, 256))
        }
    }
}

/// Folded-duplicate judgement over one snapshot map, in
/// either order: when two spellings of one folded identity
/// disagree, or any spelling is malformed, sensitive or
/// carries a sensitive/invalid value, the identity is
/// tombstoned (most-restrictive wins) and its value never
/// renders. Identical benign duplicates are one change,
/// rendered once. Only candidate identities are tracked, so
/// the tracked set stays bounded however large the map is;
/// the scan itself is linear in the map already in memory.
fn duplicate_tombstones(
    map: &BTreeMap<String, String>,
    candidates: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut seen: BTreeMap<String, (&String, bool)> = BTreeMap::new();
    let mut tombstoned = BTreeSet::new();
    for (key, value) in map {
        let Some(identity) = folded_identity(key) else {
            continue;
        };
        if !candidates.contains(&identity) {
            continue;
        }
        let bad = !valid_key(key)
            || is_sensitive_key(key)
            || !valid_value(value)
            || value_is_sensitive(value);
        match seen.get(&identity) {
            None => {
                seen.insert(identity, (value, bad));
            }
            Some((first_value, first_bad)) => {
                if *first_bad || bad || *first_value != value {
                    tombstoned.insert(identity);
                }
            }
        }
    }
    tombstoned
}

/// Diff two snapshots (baseline vs current), sorted by key,
/// bounded to `MAX_DIFF_KEYS` rows. Sensitive keys report
/// presence only, never values; folded sensitive spellings,
/// malformed keys/values, credential values and disagreeing
/// folded duplicates redact the same way in either order.
/// Benign in-cap diffs are exact. Values are judged on the
/// borrowed map entries before any clone.
pub fn diff_snapshots(
    baseline: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Vec<KeyDiff> {
    // Merge the two sorted key streams without collecting
    // either map; collect only bounded changed candidates.
    let mut candidates: Vec<&String> = Vec::new();
    let mut candidate_identities: BTreeSet<String> = BTreeSet::new();
    let mut base_keys = baseline.keys().peekable();
    let mut cur_keys = current.keys().peekable();
    loop {
        let key = match (base_keys.peek(), cur_keys.peek()) {
            (None, None) => break,
            (Some(b), None) => {
                let k = *b;
                base_keys.next();
                k
            }
            (None, Some(c)) => {
                let k = *c;
                cur_keys.next();
                k
            }
            (Some(b), Some(c)) => match b.cmp(c) {
                std::cmp::Ordering::Less => {
                    let k = *b;
                    base_keys.next();
                    k
                }
                std::cmp::Ordering::Greater => {
                    let k = *c;
                    cur_keys.next();
                    k
                }
                std::cmp::Ordering::Equal => {
                    let k = *b;
                    base_keys.next();
                    cur_keys.next();
                    k
                }
            },
        };
        if baseline.get(key) == current.get(key) {
            continue;
        }
        if candidates.len() >= MAX_DIFF_KEYS {
            continue;
        }
        // One row per folded identity; a second spelling is
        // judged by the tombstone scan, not rendered twice.
        if let Some(identity) = folded_identity(key) {
            if !candidate_identities.insert(identity) {
                continue;
            }
        }
        candidates.push(key);
    }
    let mut tombstoned = duplicate_tombstones(baseline, &candidate_identities);
    tombstoned.extend(duplicate_tombstones(current, &candidate_identities));
    candidates
        .into_iter()
        .map(|key| {
            let (b, c) = (baseline.get(key), current.get(key));
            let hidden = !valid_key(key)
                || is_sensitive_key(key)
                || folded_identity(key).is_some_and(|id| tombstoned.contains(&id))
                || b.is_some_and(|v| value_is_sensitive(v))
                || c.is_some_and(|v| value_is_sensitive(v));
            let render = |v: Option<&String>| -> Option<String> {
                v.map(|v| {
                    if hidden {
                        REDACTED.to_string()
                    } else {
                        v.clone()
                    }
                })
            };
            KeyDiff {
                key: bounded_render(key, MAX_KEY_LEN),
                baseline: render(b),
                current: render(c),
            }
        })
        .collect()
}

/// Export a snapshot as `key=value` lines for sharing/support,
/// with sensitive values redacted, bounded to
/// `MAX_EXPORT_KEYS` keys with an honest truncation marker.
/// Keys are validated exact identities; anything malformed
/// is dropped rather than exported raw, and a clean key with
/// a malformed, credential or sensitive value exports as
/// `<redacted>` so the shape stays visible without the
/// secret. Folded duplicates that disagree tombstone the
/// identity to `<redacted>` in either order. Benign in-cap
/// exports are exact, and no value can inject a line: control
/// and invisible material is invalid and redacts.
pub fn export_redacted(snapshot: &BTreeMap<String, String>) -> String {
    let mut candidates: Vec<(&String, &String)> = Vec::new();
    let mut candidate_identities: BTreeSet<String> = BTreeSet::new();
    let mut valid_total = 0usize;
    for (key, value) in snapshot {
        if !valid_key(key) {
            continue;
        }
        valid_total = valid_total.saturating_add(1);
        if candidates.len() >= MAX_EXPORT_KEYS {
            continue;
        }
        if let Some(identity) = folded_identity(key) {
            if !candidate_identities.insert(identity) {
                continue;
            }
        }
        candidates.push((key, value));
    }
    let tombstoned = duplicate_tombstones(snapshot, &candidate_identities);
    let mut out = String::from("# CrabbyFiles settings export (sensitive values redacted)\n");
    for (key, value) in candidates {
        let hidden = is_sensitive_key(key)
            || folded_identity(key).is_some_and(|id| tombstoned.contains(&id))
            || value_is_sensitive(value);
        if hidden {
            out.push_str(&format!("{key}={REDACTED}\n"));
        } else {
            out.push_str(&format!("{key}={value}\n"));
        }
    }
    if valid_total > MAX_EXPORT_KEYS {
        out.push_str(&format!(
            "# truncated: export bounded to {MAX_EXPORT_KEYS} keys\n"
        ));
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_undo_redo_and_tail_truncation() {
        let mut j = SettingsJournal::new();
        j.record("theme", Some("light"), Some("dark"), ChangeSource::User, 10)
            .unwrap();
        j.record("theme", Some("dark"), Some("glass"), ChangeSource::User, 20)
            .unwrap();
        assert!(j
            .record(
                "theme",
                Some("glass"),
                Some("glass"),
                ChangeSource::User,
                21
            )
            .is_err());
        assert!(j
            .record("bad key!", None, Some("x"), ChangeSource::User, 21)
            .is_err());
        assert_eq!(j.undo(), Some(("theme".into(), Some("dark".into()))));
        assert!(j.can_redo());
        assert_eq!(j.redo(), Some(("theme".into(), Some("glass".into()))));
        j.undo();
        // New change truncates the redo tail.
        j.record("accent", None, Some("blue"), ChangeSource::User, 30)
            .unwrap();
        assert!(!j.can_redo());
        assert_eq!(j.len(), 2);
        assert_eq!(j.history_for("theme").len(), 1);
    }

    #[test]
    fn sensitive_values_never_stored_or_exported() {
        let mut j = SettingsJournal::new();
        j.record(
            "account.password",
            Some("hunter2"),
            Some("correct horse"),
            ChangeSource::User,
            1,
        )
        .unwrap();
        let text = j.to_text();
        assert!(!text.contains("hunter2") && !text.contains("correct horse"));
        assert_eq!(
            j.entries()[0].describe(),
            "account.password changed (value hidden)"
        );
        assert_eq!(j.undo(), None, "redacted change cannot be undone");
        let snap: BTreeMap<String, String> = [
            ("theme".into(), "dark".into()),
            ("sync.token".into(), "abc123".into()),
        ]
        .into_iter()
        .collect();
        let export = export_redacted(&snap);
        assert!(export.contains("theme=dark"));
        assert!(!export.contains("abc123"));
        assert!(export.contains(REDACTED));
    }

    #[test]
    fn diff_and_most_changed_and_since() {
        let base: BTreeMap<String, String> = [("a".into(), "1".into()), ("b".into(), "2".into())]
            .into_iter()
            .collect();
        let cur: BTreeMap<String, String> = [("a".into(), "9".into()), ("c".into(), "3".into())]
            .into_iter()
            .collect();
        let diff = diff_snapshots(&base, &cur);
        assert_eq!(diff.len(), 3);
        assert_eq!(diff[0].key, "a");
        assert_eq!(diff[1].current, None);
        let mut j = SettingsJournal::new();
        for t in 0..3 {
            j.record("theme", Some("a"), Some("b"), ChangeSource::User, t)
                .unwrap();
        }
        j.record("accent", None, Some("red"), ChangeSource::User, 99)
            .unwrap();
        assert_eq!(j.most_changed(1), vec![("theme".to_string(), 3)]);
        assert_eq!(j.since(2).len(), 1);
    }

    #[test]
    fn persistence_roundtrip_with_cursor_and_corrupt() {
        let mut j = SettingsJournal::new();
        j.record(
            "theme",
            Some("light"),
            Some("dark"),
            ChangeSource::ProfileApply,
            5,
        )
        .unwrap();
        j.record("volume", Some("50"), None, ChangeSource::Reset, 6)
            .unwrap();
        j.undo();
        let back = SettingsJournal::from_text(&j.to_text());
        assert_eq!(back, j);
        assert!(back.can_redo());
        // Corrupt lines skipped; a sensitive key smuggled with a
        // value in the file is re-redacted on load.
        let corrupt = "crabby-settings-journal\t1\nentry\t1\t5\taccount.pin\t1234\t5678\tuser\t0\ngarbage\ncursor\t99\n";
        let loaded = SettingsJournal::from_text(corrupt);
        assert_eq!(loaded.len(), 1);
        assert!(loaded.entries()[0].redacted);
        assert_eq!(loaded.entries()[0].old_value, None);
    }

    #[test]
    fn hostile_journal_lines_dropped_not_repaired() {
        // Invalid present value must not become "unset"
        // (undo would clear a key never cleared); duplicate/
        // reordered/zero seq, bad redacted flag and no-op
        // transitions are dropped whole.
        let text = "\
crabby-settings-journal\t1\n\
entry\t1\t5\ttheme\tlight\tdark\tuser\t0\n\
entry\t1\t6\ttheme\tdark\tglass\tuser\t0\n\
entry\t0\t7\taccent\t-\tblue\tuser\t0\n\
entry\t2\t8\taccent\t-\tbad%09value\tuser\t0\n\
entry\t3\t9\taccent\tblue\tblue\tuser\t0\n\
entry\t4\t10\taccent\t-\tblue\tuser\tyes\n\
entry\t5\t11\taccent\t-\tblue\tuser\t0\n\
cursor\t2\n";
        let j = SettingsJournal::from_text(text);
        assert_eq!(j.len(), 2);
        assert_eq!(j.entries()[0].key, "theme");
        assert_eq!(j.entries()[1].seq, 5);
        assert_eq!(j.entries()[1].new_value.as_deref(), Some("blue"));
    }

    #[test]
    fn peek_matches_undo_redo_without_moving_cursor() {
        let mut j = SettingsJournal::new();
        j.record("theme", Some("light"), Some("dark"), ChangeSource::User, 1)
            .unwrap();
        j.record(
            "account.password",
            Some("a"),
            Some("b"),
            ChangeSource::User,
            2,
        )
        .unwrap();
        // Peek skips the redacted tail exactly like undo.
        assert_eq!(j.peek_undo().map(|e| e.key.as_str()), Some("theme"));
        assert_eq!(j.len(), 2, "peek must not move the cursor");
        assert_eq!(j.undo(), Some(("theme".into(), Some("light".into()))));
        assert_eq!(j.peek_redo().map(|e| e.key.as_str()), Some("theme"));
        assert_eq!(j.redo(), Some(("theme".into(), Some("dark".into()))));
        assert_eq!(j.peek_redo(), None, "redacted tail is not redoable");
    }

    #[test]
    fn journal_step_skips_redacted_and_restores_cursor_on_refusal() {
        let mut j = SettingsJournal::new();
        j.record("theme", Some("dark"), Some("glass"), ChangeSource::User, 1)
            .unwrap();
        j.record(
            "account.password",
            Some("old-secret"),
            Some("new-secret"),
            ChangeSource::User,
            2,
        )
        .unwrap();
        assert!(j.can_undo_change());
        assert_eq!(j.next_undo_entry().unwrap().key, "theme");
        assert_eq!(j.skipped_redacted(true), 1);
        let before = j.clone();
        let err = apply_journal_step(&mut j, true, |_, _| Err("refused".to_string()));
        assert_eq!(err.unwrap_err(), "refused");
        assert_eq!(j, before);
        let step = apply_journal_step(&mut j, true, |id, v| Ok(format!("{id}={v}"))).unwrap();
        match step {
            JournalStep::Applied {
                id,
                value,
                skipped_redacted,
                ..
            } => {
                assert_eq!(id, "theme");
                assert_eq!(value.as_deref(), Some("dark"));
                assert_eq!(skipped_redacted, 1);
            }
            other => panic!("expected Applied, got {other:?}"),
        }
        assert!(!j.can_undo_change());
        assert!(j.can_redo_change());
        assert!(matches!(
            apply_journal_step(&mut j, false, |_, _| Ok("ok".into())).unwrap(),
            JournalStep::Applied { .. }
        ));
        assert!(matches!(
            apply_journal_step(&mut j, false, |_, _| Ok("ok".into())).unwrap(),
            JournalStep::Nothing { .. }
        ));
        let mut only = SettingsJournal::new();
        only.record(
            "account.password",
            Some("a"),
            Some("b"),
            ChangeSource::User,
            3,
        )
        .unwrap();
        let before = only.clone();
        match apply_journal_step(&mut only, true, |_, _| Ok("ok".into())).unwrap() {
            JournalStep::Nothing { skipped_redacted } => assert_eq!(skipped_redacted, 1),
            other => panic!("expected Nothing, got {other:?}"),
        }
        assert_eq!(only, before);
        assert!(!only.can_undo_change());
    }

    #[test]
    fn proof4_default_journal_first_record_survives_reload() {
        // load_from returns default for a missing file; the
        // first change recorded into it must not get seq 0
        // (which from_text then drops as hostile).
        let mut j = SettingsJournal::default();
        let seq = j
            .record("theme", Some("light"), Some("dark"), ChangeSource::User, 1)
            .unwrap();
        assert!(seq > 0);
        let back = SettingsJournal::from_text(&j.to_text());
        assert_eq!(back.len(), 1);
        assert_eq!(back.peek_undo().map(|e| e.key.as_str()), Some("theme"));
    }

    #[test]
    fn proof4_seq_exhaustion_never_panics_or_duplicates() {
        let text = format!(
            "crabby-settings-journal\t1\nentry\t{}\t5\ttheme\tlight\tdark\tuser\t0\ncursor\t1\n",
            u64::MAX - 1
        );
        let mut j = SettingsJournal::from_text(&text);
        // Recording past the seq space is refused, not a
        // debug panic / release wrap to a duplicate seq.
        assert!(j
            .record("accent", None, Some("blue"), ChangeSource::User, 6)
            .is_err());
        assert!(j.record_marker("bulk", ChangeSource::Import, 6).is_err());
        assert_eq!(j.len(), 1);
    }

    #[test]
    fn proof4_appended_cursor_or_entry_cannot_flip_undo() {
        let mut j = SettingsJournal::new();
        j.record("theme", Some("light"), Some("dark"), ChangeSource::User, 1)
            .unwrap();
        j.undo();
        let mut text = j.to_text();
        // Appended second cursor must not resurrect the
        // undone entry as applied (first cursor wins).
        text.push_str("cursor\t1\n");
        let back = SettingsJournal::from_text(&text);
        assert_eq!(back.len(), 0);
        assert!(back.can_redo_change());
        // An entry planted after the cursor line must not
        // become a redoable change nobody undid.
        let mut text2 = j.to_text();
        text2.push_str("entry\t99\t2\taccent\t-\tblue\tuser\t0\n");
        let mut back2 = SettingsJournal::from_text(&text2);
        assert_eq!(
            back2.redo(),
            Some(("theme".into(), Some("dark".into()))),
            "only the genuinely undone entry redoes"
        );
        assert_eq!(back2.redo(), None);
    }

    #[test]
    fn proof4_bidi_values_refused() {
        let mut j = SettingsJournal::new();
        assert!(j
            .record(
                "theme",
                Some("light"),
                Some("dark\u{202e}evil"),
                ChangeSource::User,
                1
            )
            .is_err());
        let text = "entry\t1\t5\ttheme\tlight\tdark\u{202e}evil\tuser\t0\ncursor\t1\n";
        assert_eq!(SettingsJournal::from_text(text).len(), 0);
    }

    #[test]
    fn proof4_url_credential_values_never_journaled_or_exported() {
        let mut j = SettingsJournal::new();
        j.record(
            "network.proxy",
            Some("http://user:oldpass@host"),
            Some("http://user:newpass@host"),
            ChangeSource::User,
            1,
        )
        .unwrap();
        let text = j.to_text();
        assert!(
            !text.contains("oldpass") && !text.contains("newpass"),
            "{text}"
        );
        assert!(j.entries()[0].redacted);
        assert_eq!(j.undo(), None);
        // A planted journal line carrying credentials is
        // re-redacted on load.
        let planted =
            "crabby-settings-journal\t1\nentry\t1\t5\tnetwork.proxy\thttp://user:pass@host\tdirect\tuser\t0\ncursor\t1\n";
        let loaded = SettingsJournal::from_text(planted);
        assert!(loaded.entries()[0].redacted);
        assert_eq!(loaded.entries()[0].old_value, None);
        // Snapshot diff/export redact credentialed values too.
        let snap: BTreeMap<String, String> =
            [("network.proxy".into(), "http://user:pass@host".into())]
                .into_iter()
                .collect();
        assert!(!export_redacted(&snap).contains("pass@host"));
        let diff = diff_snapshots(&BTreeMap::new(), &snap);
        assert_eq!(diff[0].current.as_deref(), Some(REDACTED));
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_journal_without_header_is_not_a_journal() {
        let j = SettingsJournal::from_text("entry\t1\t100\ta.b\told\tnew\tuser\t0\ncursor\t1\n");
        assert!(
            j.is_empty() && !j.can_undo(),
            "headerless text loaded as journal"
        );
        let j2 = SettingsJournal::from_text(
            "foreign\t9\nentry\t1\t100\ta.b\told\tnew\tuser\t0\ncursor\t1\n",
        );
        assert!(j2.is_empty(), "foreign-header text loaded as journal");
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    fn journal_with(key: &str, old: Option<&str>, new: Option<&str>) -> SettingsJournal {
        let mut j = SettingsJournal::new();
        j.record(key, old, new, ChangeSource::User, 10).unwrap();
        j
    }

    #[test]
    fn pin_backlog_owed_named_not_claimed() {
        assert_eq!(
            TESTING_BACKLOG_OWED,
            "real-hardware change-history smoke on Windows/macOS/Linux; owner chief/hardware"
        );
    }

    #[test]
    fn pin_complete_invisible_class_refused_in_values_and_keys() {
        // Whole Cf class, fillers, Braille blank, whole Tags
        // block, variation selectors, Zl/Zp, unassigned
        // Specials: every one refused in a value and a key.
        let invisible = [
            '\u{00ad}',
            '\u{0600}',
            '\u{0605}',
            '\u{061c}',
            '\u{06dd}',
            '\u{070f}',
            '\u{0890}',
            '\u{0891}',
            '\u{08e2}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2064}',
            '\u{2066}',
            '\u{206f}',
            '\u{feff}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{110bd}',
            '\u{110cd}',
            '\u{13430}',
            '\u{1343f}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{1d182}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{180d}',
            '\u{2028}',
            '\u{2029}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{e0000}',
            '\u{e0fff}',
            '\u{e0100}',
            '\u{e01ef}',
        ];
        for c in invisible {
            assert!(is_invisible_char(c), "U+{:04X} not invisible", c as u32);
            let mut j = SettingsJournal::new();
            let value = format!("dark{c}evil");
            assert!(
                j.record("theme", Some("light"), Some(&value), ChangeSource::User, 1)
                    .is_err(),
                "U+{:04X} accepted in value",
                c as u32
            );
            let key = format!("theme{c}mode");
            assert!(
                j.record(&key, None, Some("on"), ChangeSource::User, 1)
                    .is_err(),
                "U+{:04X} accepted in key",
                c as u32
            );
            assert!(j.is_empty());
        }
        // Benign twin: a combining accent is visible text and
        // round-trips exactly.
        let j = journal_with("label", None, Some("cafe\u{301}"));
        assert_eq!(j.entries()[0].new_value.as_deref(), Some("cafe\u{301}"));
        assert_eq!(SettingsJournal::from_text(&j.to_text()), j);
    }

    #[test]
    fn pin_identity_refused_never_sanitized() {
        for key in [
            "",
            " theme",
            "theme ",
            ".theme",
            "theme.",
            "theme..mode",
            "-",
            "...",
            "\u{2800}",
            "\u{115f}",
            "th eme",
            "th/eme",
            "theme\nmode",
            "_theme",
            "theme-",
            "a..b",
        ] {
            let mut j = SettingsJournal::new();
            assert!(
                j.record(key, None, Some("on"), ChangeSource::User, 1)
                    .is_err(),
                "{key:?} accepted as a key identity"
            );
            assert!(j.record_marker(key, ChangeSource::Reset, 1).is_err());
        }
        // History lookup is exact-identity too.
        let j = journal_with("theme", Some("light"), Some("dark"));
        assert_eq!(j.history_for("theme").len(), 1);
        assert!(j.history_for(" theme").is_empty());
        assert!(j.history_for("THEME").is_empty());
        assert!(j.history_for(&"t".repeat(5000)).is_empty());
        // Benign twin with every separator spelling exact.
        let j = journal_with("ext.gaming-mode_1", None, Some("on"));
        assert_eq!(j.history_for("ext.gaming-mode_1").len(), 1);
        // Key/value caps are exact boundaries.
        let key128 = "k".repeat(MAX_KEY_LEN);
        assert!(journal_with(&key128, None, Some("on")).len() == 1);
        let mut j = SettingsJournal::new();
        assert!(j
            .record(
                &"k".repeat(MAX_KEY_LEN + 1),
                None,
                Some("on"),
                ChangeSource::User,
                1
            )
            .is_err());
        let value512 = "v".repeat(MAX_VALUE_CHARS);
        assert_eq!(
            journal_with("theme", None, Some(&value512)).entries()[0]
                .new_value
                .as_deref(),
            Some(value512.as_str())
        );
        assert!(j
            .record(
                "theme",
                None,
                Some(&"v".repeat(MAX_VALUE_CHARS + 1)),
                ChangeSource::User,
                1
            )
            .is_err());
    }

    #[test]
    fn pin_folded_sensitive_spellings_restrict_never_grant() {
        for key in [
            "account.password",
            "ACCOUNT.PASSWORD",
            "account/pass-word",
            "passWord",
            "password1",
            "p4ssword",
            "p.a.s.s.w.o.r.d",
            "pass_word",
            "api-key",
            "apikey",
            "accessToken",
            "clientSecret",
            "ext.family.child.name",
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}", // fullwidth
            "\u{24df}\u{24d0}\u{24e2}\u{24e2}\u{24e6}\u{24de}\u{24e1}\u{24d3}", // circled
            "p\u{301}assword",                                                  // combining mark
            "pass\u{200b}word",  // invisible padding inside
            "pass\u{115f}word",  // alphanumeric filler
            "pass\u{2800}word",  // Braille blank
            "pass\u{e0041}word", // Tags block
            "\u{440}assword",    // Cyrillic confusable
            "p\u{e1}ssword",     // accented
            "\u{1d429}assword",  // mathematical bold
            "\u{24ab}assword",   // parenthesized
            "p@ssword",
            "pa$$word",
            "accesstoken",
            "clientsecret",
            "proxyuser",
            "privatekey",
            "userpin",
        ] {
            assert!(is_sensitive_key(key), "{key:?} not judged sensitive");
        }
        // Invisible padding cannot shield a restrictive key,
        // however much of it there is.
        let padded = format!("{}password", "\u{200b}".repeat(5000));
        assert!(is_sensitive_key(&padded));
        let padded = format!("pass{}word", "\u{e0001}".repeat(5000));
        assert!(is_sensitive_key(&padded));
        // A folded identity past the budget fails closed; a
        // long benign key under it does not.
        assert!(is_sensitive_key(&"a".repeat(MAX_FOLDED_KEY_CHARS + 1)));
        assert!(!is_sensitive_key(&"a".repeat(200)));
        assert!(is_sensitive_key("..."));
        assert!(is_sensitive_key(""));
        // Benign twins: whole-segment judgement stays exact.
        for key in [
            "keyboard",
            "author",
            "shipping",
            "tokenizer",
            "theme",
            "passage",
            "secretary",
            "authentic",
            "monkey",
            "display.brightness_pct",
        ] {
            assert!(!is_sensitive_key(key), "{key:?} wrongly sensitive");
        }
        // ASCII folded spellings record redacted, both orders.
        for key in ["p4ssword", "passWord", "pass.word", "password1"] {
            let j = journal_with(key, Some("old-secret"), Some("new-secret"));
            assert!(j.entries()[0].redacted, "{key} not redacted");
            assert!(!j.to_text().contains("secret"));
            assert_eq!(
                j.entries()[0].describe(),
                format!("{key} changed (value hidden)")
            );
        }
    }

    #[test]
    fn pin_credential_values_redacted_benign_twins_exact() {
        for value in [
            "http://user:pass@host",
            "https://token@host/path",
            "//user:pass@host",
            "password=hunter2",
            "api-key: abc123",
            "Bearer abc123",
            "\u{ff48}\u{ff54}\u{ff54}\u{ff50}\u{ff1a}\u{ff0f}\u{ff0f}user:pass@host",
            "pass\u{301}word=hunter2",
            "Authorization: Basic dXNlcjpwYXNz",
            "Cookie: session=abc123",
            "-----BEGIN PRIVATE KEY-----",
        ] {
            for (old, new) in [(Some(value), Some("direct")), (Some("direct"), Some(value))] {
                let j = journal_with("network.proxy", old, new);
                assert!(j.entries()[0].redacted, "{value:?} journaled in the clear");
                assert!(!j.to_text().contains("hunter2"));
                assert!(!j.to_text().contains("abc123"));
                assert!(!format!("{:?}", j.entries()[0]).contains("pass@host"));
            }
        }
        // Benign twins stay exact through record/describe/export.
        for value in [
            "https://example.com/path",
            "tokenizer",
            "password",
            "guest helper",
            "basic",
            "session",
        ] {
            let j = journal_with("theme", None, Some(value));
            assert!(!j.entries()[0].redacted, "{value:?} wrongly redacted");
            assert_eq!(j.entries()[0].describe(), format!("theme set to {value}"));
        }
    }

    #[test]
    fn pin_credential_name_judgement_all_sinks_both_orders() {
        // Standard credential names and their plural/digit/
        // compound neighbours: sensitive as keys, redacted as
        // assignment/space values, in journal and export, with
        // the secret in either position.
        for key in [
            "pin",
            "pass",
            "pwd",
            "auth",
            "session",
            "session.id",
            "sessionid",
            "user.session",
            "cookie",
            "passwords",
            "pass2",
            "pwd2",
            "otp2",
            "sessions",
            "auth.code",
            "verification.code",
            "seed.phrase",
            "mnemonic",
            "mfa",
            "2fa",
            "ssh.key",
            "key.store",
            "userpwd",
            "basic",
        ] {
            assert!(is_sensitive_key(key), "{key:?} not judged sensitive");
            for (old, new) in [
                (Some("hunter2secret"), Some("direct")),
                (Some("direct"), Some("hunter2secret")),
            ] {
                let j = journal_with(key, old, new);
                assert!(j.entries()[0].redacted, "{key} journaled in the clear");
                assert!(!j.to_text().contains("hunter2secret"));
                assert!(!format!("{:?}", j.entries()[0]).contains("hunter2secret"));
            }
            let snap: BTreeMap<String, String> = [(key.to_string(), "hunter2secret".to_string())]
                .into_iter()
                .collect();
            assert!(
                !export_redacted(&snap).contains("hunter2secret"),
                "{key} exported in the clear"
            );
            for echo in [
                format!("{key}=hunter2secret"),
                format!("{key} hunter2secret"),
            ] {
                let rendered = bounded_echo(&echo);
                assert!(
                    !rendered.contains("hunter2secret") && rendered.contains("[redacted]"),
                    "{echo:?} echoed: {rendered}"
                );
            }
        }
        // The same names as values under a benign key.
        for name in [
            "pin",
            "pass",
            "pwd",
            "auth",
            "session",
            "session-id",
            "cookie",
        ] {
            for value in [
                format!("{name}=hunter2secret"),
                format!("{name} hunter2secret"),
            ] {
                for (old, new) in [
                    (Some(value.as_str()), Some("direct")),
                    (Some("direct"), Some(value.as_str())),
                ] {
                    let j = journal_with("theme", old, new);
                    assert!(j.entries()[0].redacted, "{value:?} journaled in the clear");
                    assert!(!j.to_text().contains("hunter2secret"));
                }
                let snap: BTreeMap<String, String> =
                    [("theme".to_string(), value.clone())].into_iter().collect();
                assert!(!export_redacted(&snap).contains("hunter2secret"));
            }
        }
        // Benign twins stay exact as keys, values and echoes.
        for key in [
            "keyboard.layout",
            "author.name",
            "tokenizer",
            "secretary",
            "session.timeout",
            "cookie.banner",
            "auth.settings",
            "key.feature",
            "pass.through",
            "pin.drop",
        ] {
            assert!(!is_sensitive_key(key), "{key:?} wrongly sensitive");
            let j = journal_with(key, None, Some("on"));
            assert!(!j.entries()[0].redacted, "{key} wrongly redacted");
            assert_eq!(j.entries()[0].describe(), format!("{key} set to on"));
            let snap: BTreeMap<String, String> =
                [(key.to_string(), "on".to_string())].into_iter().collect();
            assert!(export_redacted(&snap).contains(&format!("{key}=on")));
        }
        for benign in [
            "session timeout",
            "cookie banner",
            "auth settings",
            "key feature",
            "pass through",
            "pin drop",
            "passwords are hashed",
            "require-password true",
        ] {
            assert_eq!(bounded_echo(benign), benign);
            let j = journal_with("theme", None, Some(benign));
            assert!(!j.entries()[0].redacted, "{benign:?} wrongly redacted");
        }
        for echo in [
            "pass%77ord=hunter2secret",
            "pass%2577ord=hunter2secret",
            "pass&#119;ord=hunter2secret",
            "password%20hunter2secret",
            "password&#61;hunter2secret",
            "pin%3Dhunter2secret",
            "session%2Did=hunter2secret",
        ] {
            let rendered = bounded_echo(echo);
            assert!(
                !rendered.contains("hunter2secret") && rendered.contains("[redacted]"),
                "{echo:?} echoed: {rendered}"
            );
        }
        assert_eq!(bounded_echo("passage=west"), "passage=west");
        assert_eq!(bounded_echo("cookie recipe"), "cookie recipe");
        assert_eq!(bounded_echo("session count=3"), "session count=3");
        // Malformed multibyte entity shield: byte 12 falls
        // inside a euro sign, so the bounded entity scan must
        // judge by char boundary, never panic, and the shield
        // carries no name letters in any sink or order.
        for echo in [
            "pass&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=hunter2secret",
            "pa&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}ss=hunter2secret",
            "pass&#\u{20ac}\u{20ac}\u{20ac}\u{20ac} hunter2secret",
            "pass%zz=hunter2secret",
            "pass&#zz;=hunter2secret",
            "pa%zzss=hunter2secret",
            "pass&#\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}=hunter2secret",
            "pass&#\u{1f600}\u{1f600}\u{1f600}=hunter2secret",
            "pass%\u{20ac}\u{20ac}\u{20ac}\u{20ac}=hunter2secret",
        ] {
            let rendered = bounded_echo(echo);
            assert!(
                !rendered.contains("hunter2secret") && rendered.contains("[redacted]"),
                "{echo:?} echoed: {rendered}"
            );
            for (old, new) in [(Some(echo), Some("direct")), (Some("direct"), Some(echo))] {
                let j = journal_with("theme", old, new);
                assert!(j.entries()[0].redacted, "{echo:?} journaled in the clear");
                assert!(!j.to_text().contains("hunter2secret"));
            }
            let snap: BTreeMap<String, String> = [("theme".to_string(), echo.to_string())]
                .into_iter()
                .collect();
            assert!(!export_redacted(&snap).contains("hunter2secret"));
        }
        let shield_key = "pass&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}";
        assert!(is_sensitive_key(shield_key));
        // The shield key itself is refused as a journal key
        // (never sanitized into a cleaner identity) and
        // redacts in export.
        let mut j = SettingsJournal::new();
        assert!(j
            .record(
                shield_key,
                Some("direct"),
                Some("hunter2secret"),
                ChangeSource::User,
                1,
            )
            .is_err());
        let snap: BTreeMap<String, String> =
            [(shield_key.to_string(), "hunter2secret".to_string())]
                .into_iter()
                .collect();
        assert!(!export_redacted(&snap).contains("hunter2secret"));
        for benign in [
            "passage&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=west",
            "keyboard&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=layout",
            "theme&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=dark",
            "passage%zz=west",
            "passage&#zz;=west",
            "passage%\u{20ac}\u{20ac}\u{20ac}\u{20ac}=west",
        ] {
            assert_eq!(bounded_echo(benign), benign);
            let j = journal_with("theme", None, Some(benign));
            assert!(!j.entries()[0].redacted, "{benign:?} wrongly redacted");
            assert_eq!(j.entries()[0].describe(), format!("theme set to {benign}"));
        }
        for echo in [
            "authorization: Bearer hunter2secret",
            "authorization: Basic hunter2secret",
            "cookie: session hunter2secret",
            "session cookie hunter2secret",
            "password correct horse hunter2secret",
            "basic hunter2secret",
            "basic settings",
        ] {
            let rendered = bounded_echo(echo);
            if echo == "basic settings" {
                assert_eq!(rendered, echo);
            } else {
                assert!(
                    !rendered.contains("hunter2secret") && rendered.contains("[redacted]"),
                    "{echo:?} echoed: {rendered}"
                );
            }
        }
    }

    #[test]
    fn pin_bounded_render_debug_display_and_errors() {
        // Forged pub-field entry: flood key, secret value,
        // redacted flag cleared. Nothing raw may render.
        let forged = ChangeEntry {
            seq: 1,
            at_unix: 1,
            key: "k".repeat(5000),
            old_value: Some("password=hunter2".into()),
            new_value: Some("x".repeat(5000)),
            source: ChangeSource::User,
            redacted: false,
        };
        for rendered in [
            forged.describe(),
            format!("{forged}"),
            format!("{forged:?}"),
            bounded_echo(&forged.key),
        ] {
            assert!(!rendered.contains("hunter2"), "{rendered}");
            assert!(rendered.len() < 700, "{} bytes", rendered.len());
        }
        assert!(format!("{forged:?}").contains("...(5000 bytes,"));
        let diff = KeyDiff {
            key: "account.password".into(),
            baseline: Some("hunter2".into()),
            current: Some("correct horse".into()),
        };
        assert!(!format!("{diff:?}").contains("hunter2"));
        assert_eq!(diff.describe(), "account.password changed (value hidden)");
        // Journal Debug is bounded however many entries.
        let mut j = SettingsJournal::new();
        for i in 0..50 {
            j.record("theme", Some("a"), Some("b"), ChangeSource::User, i)
                .unwrap();
        }
        let debug = format!("{j:?}");
        assert!(debug.contains("(50 total)"), "{debug}");
        assert!(debug.len() < 3000, "{} bytes", debug.len());
        assert_eq!(j.describe_rows(usize::MAX).len(), 50);
        assert_eq!(j.describe_rows(3).len(), 3);
        // Apply status/error echoes are bounded and redacted;
        // benign status is exact; cursor restores on refusal.
        let mut j = journal_with("theme", Some("light"), Some("dark"));
        let err = apply_journal_step(&mut j, true, |_, _| {
            Err(format!("password=hunter2 {}", "x".repeat(5000)))
        })
        .unwrap_err();
        assert!(!err.contains("hunter2") && err.len() < 400, "{err}");
        assert_eq!(j.len(), 1, "cursor not restored after refusal");
        match apply_journal_step(&mut j, true, |id, v| Ok(format!("{id}={v}"))).unwrap() {
            JournalStep::Applied { status, .. } => assert_eq!(status, "theme=light"),
            other => panic!("expected Applied, got {other:?}"),
        }
        // Source identity is exact; Display is the slug.
        assert_eq!(ChangeSource::parse("user"), Some(ChangeSource::User));
        assert_eq!(ChangeSource::parse("USER"), None);
        assert_eq!(ChangeSource::parse(" user"), None);
        assert_eq!(ChangeSource::parse("\u{ff55}ser"), None);
        assert_eq!(ChangeSource::ProfileApply.to_string(), "profile");
    }

    #[test]
    fn pin_serializer_benign_exact_and_injection_proof() {
        // Benign values that look like escapes/sentinels
        // round-trip exactly and the text is stable.
        let mut j = SettingsJournal::new();
        for (i, value) in [
            "-",
            "%2D",
            "%09",
            "100%",
            "a=b",
            " spaced ",
            "",
            "caf\u{e9}",
        ]
        .iter()
        .enumerate()
        {
            j.record("theme", None, Some(value), ChangeSource::User, i as i64)
                .unwrap();
        }
        let text = j.to_text();
        let back = SettingsJournal::from_text(&text);
        assert_eq!(back, j);
        assert_eq!(back.to_text(), text);
        // Control material cannot be recorded to inject lines.
        let mut j = SettingsJournal::new();
        for value in ["a\nentry\t9", "a\tb", "a\rb"] {
            assert!(j
                .record("theme", None, Some(value), ChangeSource::User, 1)
                .is_err());
        }
        // Non-canonical escapes, folded sources, non-canonical
        // numbers and out-of-range times drop whole.
        for line in [
            "entry\t1\t5\ttheme\tlight\t%41ark\tuser\t0",
            "entry\t1\t5\ttheme\tlight\t%2dark\tuser\t0",
            "entry\t1\t5\ttheme\tlight\t%zz\tuser\t0",
            "entry\t1\t5\ttheme\tlight\tbad%09value\tuser\t0",
            "entry\t1\t5\ttheme\tlight\tdark\tUSER\t0",
            "entry\t1\t5\ttheme\tlight\tdark\t user\t0",
            "entry\t+1\t5\ttheme\tlight\tdark\tuser\t0",
            "entry\t01\t5\ttheme\tlight\tdark\tuser\t0",
            "entry\t18446744073709551616\t5\ttheme\tlight\tdark\tuser\t0",
            "entry\t1\t-1\ttheme\tlight\tdark\tuser\t0",
            "entry\t1\t+5\ttheme\tlight\tdark\tuser\t0",
            "entry\t1\t05\ttheme\tlight\tdark\tuser\t0",
            "entry\t1\t253402300800\ttheme\tlight\tdark\tuser\t0",
            "entry\t1\t5\ttheme\tlight\tdark\tuser\t2",
            "entry\t1\t5\t theme\tlight\tdark\tuser\t0",
            "entry\t1\t5\ttheme..mode\tlight\tdark\tuser\t0",
        ] {
            let text = format!("crabby-settings-journal\t1\n{line}\ncursor\t1\n");
            assert_eq!(
                SettingsJournal::from_text(&text).len(),
                0,
                "{line:?} loaded"
            );
        }
        // Boundary time loads exact.
        let text = format!(
            "crabby-settings-journal\t1\nentry\t1\t{MAX_AT_UNIX}\ttheme\tlight\tdark\tuser\t0\ncursor\t1\n"
        );
        assert_eq!(
            SettingsJournal::from_text(&text).entries()[0].at_unix,
            MAX_AT_UNIX
        );
        // A redacted entry with malformed value material is
        // dropped, not withheld into a marker.
        let text =
            "crabby-settings-journal\t1\nentry\t1\t5\taccount.pin\t%41\t5678\tuser\t1\ncursor\t1\n";
        assert_eq!(SettingsJournal::from_text(text).len(), 0);
        // Folded sensitive keys planted with values re-redact.
        for key in ["p4ssword", "passWord", "pass.word"] {
            let text = format!(
                "crabby-settings-journal\t1\nentry\t1\t5\t{key}\told-secret\tnew-secret\tuser\t0\ncursor\t1\n"
            );
            let loaded = SettingsJournal::from_text(&text);
            assert!(loaded.entries()[0].redacted, "{key} loaded in the clear");
            assert_eq!(loaded.entries()[0].old_value, None);
            assert!(!loaded.to_text().contains("secret"));
        }
        // Malformed cursor spellings do not move the cursor
        // from its honest default.
        for cursor in ["+0", "00", " 0", "0 "] {
            let text = format!(
                "crabby-settings-journal\t1\nentry\t1\t5\ttheme\tlight\tdark\tuser\t0\ncursor\t{cursor}\n"
            );
            assert_eq!(
                SettingsJournal::from_text(&text).len(),
                1,
                "cursor {cursor:?}"
            );
        }
    }

    #[test]
    fn pin_duplicates_tombstone_and_aggregate_budgets_reset() {
        // Malformed duplicate first: its seq is tombstoned, so
        // the later valid duplicate cannot reuse it.
        let text = "\
crabby-settings-journal\t1\n\
entry\t5\t5\ttheme\tlight\t%41ark\tuser\t0\n\
entry\t5\t6\ttheme\tlight\tdark\tuser\t0\n\
entry\t6\t7\taccent\t-\tblue\tuser\t0\n\
cursor\t1\n";
        let j = SettingsJournal::from_text(text);
        assert_eq!(j.len(), 1);
        assert_eq!(j.entries()[0].seq, 6);
        // Valid first, malformed duplicate after: valid stands,
        // later seq still loads.
        let text = "\
crabby-settings-journal\t1\n\
entry\t5\t5\ttheme\tlight\tdark\tuser\t0\n\
entry\t5\t6\ttheme\tdark\t%41lass\tuser\t0\n\
entry\t6\t7\taccent\t-\tblue\tuser\t0\n\
cursor\t2\n";
        let j = SettingsJournal::from_text(text);
        assert_eq!(j.len(), 2);
        assert_eq!(j.entries()[1].seq, 6);
        // Aggregate entry budget: past MAX_JOURNAL valid
        // entries resets whole, never a partial history.
        let mut text = String::from("crabby-settings-journal\t1\n");
        for i in 1..=(MAX_JOURNAL + 1) {
            text.push_str(&format!("entry\t{i}\t5\ttheme\ta{i}\tb{i}\tuser\t0\n"));
        }
        text.push_str(&format!("cursor\t{}\n", MAX_JOURNAL + 1));
        assert!(SettingsJournal::from_text(&text).is_empty());
        // Exactly MAX_JOURNAL benign entries load exact.
        let mut text = String::from("crabby-settings-journal\t1\n");
        for i in 1..=MAX_JOURNAL {
            text.push_str(&format!("entry\t{i}\t5\ttheme\ta{i}\tb{i}\tuser\t0\n"));
        }
        text.push_str(&format!("cursor\t{MAX_JOURNAL}\n"));
        assert_eq!(SettingsJournal::from_text(&text).len(), MAX_JOURNAL);
        // Garbage flood and oversized text reset whole.
        let mut text = String::from("crabby-settings-journal\t1\n");
        for _ in 0..(MAX_GARBAGE_LINES + 1) {
            text.push_str("garbage\n");
        }
        text.push_str("entry\t1\t5\ttheme\tlight\tdark\tuser\t0\ncursor\t1\n");
        assert!(SettingsJournal::from_text(&text).is_empty());
        assert!(SettingsJournal::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_empty());
        // One oversized line is garbage, not a flood vector;
        // the valid entry after it still loads.
        let text = format!(
            "crabby-settings-journal\t1\nentry\t1\t5\ttheme\t{}\tdark\tuser\t0\nentry\t2\t6\taccent\t-\tblue\tuser\t0\ncursor\t1\n",
            "a".repeat(MAX_LINE_BYTES)
        );
        let j = SettingsJournal::from_text(&text);
        assert_eq!(j.len(), 1);
        assert_eq!(j.entries()[0].key, "accent");
    }

    #[test]
    fn pin_numeric_time_extremes_strict() {
        let mut j = SettingsJournal::new();
        for at in [-1, MAX_AT_UNIX + 1, i64::MIN, i64::MAX] {
            assert!(j
                .record("theme", None, Some("dark"), ChangeSource::User, at)
                .is_err());
            assert!(j.record_marker("bulk", ChangeSource::Reset, at).is_err());
        }
        assert!(j.is_empty());
        j.record("theme", None, Some("dark"), ChangeSource::User, 0)
            .unwrap();
        j.record(
            "accent",
            None,
            Some("blue"),
            ChangeSource::User,
            MAX_AT_UNIX,
        )
        .unwrap();
        assert_eq!(j.since(i64::MAX).len(), 0);
        assert_eq!(j.since(i64::MIN).len(), 2);
        assert_eq!(j.since(0).len(), 1);
        assert!(j.most_changed(0).is_empty());
        assert_eq!(j.most_changed(usize::MAX).len(), 2);
    }

    #[test]
    fn pin_failed_record_preserves_redo_tail_both_orders() {
        let mut j = journal_with("theme", Some("light"), Some("dark"));
        assert_eq!(j.undo(), Some(("theme".into(), Some("light".into()))));
        for attempt in [
            j.record("bad key!", None, Some("x"), ChangeSource::User, 2),
            j.record("theme", Some("dark"), Some("dark"), ChangeSource::User, 2),
            j.record("theme", None, Some("x\u{202e}"), ChangeSource::User, 2),
            j.record("theme", None, Some("glass"), ChangeSource::User, -1),
            j.record_marker("bad key!", ChangeSource::Reset, 2),
        ] {
            assert!(attempt.is_err());
            assert!(j.can_redo_change(), "failed record ate the redo tail");
        }
        assert_eq!(j.redo(), Some(("theme".into(), Some("dark".into()))));
    }

    #[test]
    fn pin_diff_export_duplicates_and_floods_bounded() {
        // Disagreeing folded duplicates tombstone in either
        // construction order; identical benign duplicates
        // render once exact.
        for entries in [
            vec![("theme", "dark"), ("THEME", "light")],
            vec![("THEME", "light"), ("theme", "dark")],
        ] {
            let snap: BTreeMap<String, String> = entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let export = export_redacted(&snap);
            assert_eq!(export.matches(REDACTED).count(), 1, "{export}");
            assert!(
                !export.contains("=dark") && !export.contains("=light"),
                "{export}"
            );
        }
        let snap: BTreeMap<String, String> = [("theme", "dark"), ("THEME", "dark")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let export = export_redacted(&snap);
        assert_eq!(export.matches("=dark").count(), 1, "{export}");
        // Diff duplicate tombstone, both sides.
        let base: BTreeMap<String, String> = [("theme", "dark"), ("THEME", "light")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let cur: BTreeMap<String, String> = [("theme", "glass"), ("THEME", "light")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let diff = diff_snapshots(&base, &cur);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].baseline.as_deref(), Some(REDACTED));
        assert_eq!(diff[0].current.as_deref(), Some(REDACTED));
        // Folded sensitive key: diff redacts, export drops the
        // malformed identity without leaking the value.
        let fullwidth = "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}";
        let snap: BTreeMap<String, String> = [(fullwidth.to_string(), "hunter2".to_string())]
            .into_iter()
            .collect();
        let diff = diff_snapshots(&BTreeMap::new(), &snap);
        assert_eq!(diff[0].current.as_deref(), Some(REDACTED));
        assert!(!export_redacted(&snap).contains("hunter2"));
        // Malformed/huge values redact; benign values exact.
        let snap: BTreeMap<String, String> = [
            ("theme".to_string(), "dark".to_string()),
            ("label".to_string(), "a=b".to_string()),
            ("broken".to_string(), "x\u{202e}y".to_string()),
            ("huge".to_string(), "x".repeat(5000)),
        ]
        .into_iter()
        .collect();
        let export = export_redacted(&snap);
        assert!(export.contains("theme=dark\n"), "{export}");
        assert!(export.contains("label=a=b\n"), "{export}");
        assert!(export.contains(&format!("broken={REDACTED}\n")), "{export}");
        assert!(export.contains(&format!("huge={REDACTED}\n")), "{export}");
        assert!(export.len() < 1024);
        let diff = diff_snapshots(&BTreeMap::new(), &snap);
        assert!(diff
            .iter()
            .all(|d| d.current.as_deref() != Some("x\u{202e}y")));
        // Flood maps: bounded output, honest truncation.
        let big: BTreeMap<String, String> = (0..1100)
            .map(|i| (format!("key{i:04}"), "v".to_string()))
            .collect();
        let export = export_redacted(&big);
        assert_eq!(
            export.lines().count(),
            MAX_EXPORT_KEYS + 2,
            "header+keys+marker"
        );
        assert!(export.contains("# truncated:"));
        assert_eq!(diff_snapshots(&BTreeMap::new(), &big).len(), MAX_DIFF_KEYS);
    }
}
