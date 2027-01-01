//! Crabby Settings > Apps: a pure model (no I/O, no new dependencies)
//! covering installed apps, default apps by extension/protocol/MIME
//! type, startup apps, optional features, per-app permissions,
//! uninstall planning with typed confirmation, per-app storage,
//! agent action policy + audit configuration validation, and a
//! Linux `.desktop` entry parser richer than the launcher's.
//!
//! Honesty rules: this module decides and validates; it never
//! touches the filesystem, package manager, or registry itself.
//! Callers apply a confirmed [`UninstallPlan`] / feature change
//! through the platform layer and report the real result. Sizes
//! are whatever the caller measured; unknown install dates are 0.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Owed verification, named in every bundle report: real-hardware
/// apps smoke on Windows/macOS/Linux (installed/default/startup
/// apply and read-back, optional features, permissions, confirmed
/// uninstall via Flatpak/winget, screen-reader announcement).
/// Owner: chief/hardware. Not claimed done; offline model tests
/// only here.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware apps smoke on Windows/macOS/Linux; owner chief/hardware";

/// Hostile-input caps: forged structs and parsed text are judged
/// by length/count before scanning, cloning, or allocating, so no
/// sink here is unbounded. Benign values sit far below every cap.
pub const MAX_INSTALLED_APPS: usize = 4096;
pub const MAX_DEFAULT_ASSIGNMENTS: usize = 1024;
pub const MAX_STARTUP_ENTRIES: usize = 1024;
pub const MAX_OPTIONAL_FEATURES: usize = 4096;
pub const MAX_FEATURE_DEPENDENCIES: usize = 256;
pub const MAX_EXPLICIT_PERMISSIONS: usize = 16384;
pub const MAX_AUDIT_EVENTS: usize = 16384;
pub const MAX_VALIDATION_ISSUES: usize = 64;
const MAX_NAME_BYTES: usize = 256;
const MAX_FIELD_BYTES: usize = 1024;
const MAX_EXEC_BYTES: usize = 4096;
const MAX_LIST_ITEMS: usize = 256;
const MAX_DESKTOP_BYTES: usize = 1024 * 1024;
const MAX_DESKTOP_LINES: usize = 16384;
const MAX_LINE_BYTES: usize = 8192;
const MAX_CONFIG_BYTES: usize = 768 * 1024;
const MAX_CONFIG_LINES: usize = 65_536;
const MAX_CONFIG_KEY_BYTES: usize = 4096;
const MAX_CONFIG_KEY_ORDINARY_BYTES: usize = 128;
const MAX_CONFIG_EXCESS_SCAN_BYTES: usize = 256 * 1024;

/// Unicode general category Cf (format) characters, by range.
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
/// fillers, Braille blank, Khmer inherent, grapheme joiner,
/// unassigned Specials, and Zl/Zp separators.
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

fn tail_hash(bytes: &[u8]) -> u64 {
    // Hash only bounded head/tail material plus true length, so
    // distinct floods stay distinct without scanning them whole.
    let mut hash: u64 = 0xcbf29ce484222325;
    let head = &bytes[..bytes.len().min(256)];
    let tail = &bytes[bytes.len().saturating_sub(256)..];
    for b in head.iter().chain(tail).copied() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash ^= bytes.len() as u64;
    hash.wrapping_mul(0x100000001b3)
}

/// Render at most `max_chars` clean chars; overflow or forbidden
/// characters keep a neutralised head, the true byte length, and
/// a tail hash. Benign in-cap text is exact. Judged from a
/// bounded prefix plus byte length, never a whole flood.
fn bounded_render(text: &str, max_chars: usize) -> String {
    let mut count = 0usize;
    let mut clean = true;
    for c in text.chars().take(max_chars.saturating_add(1)) {
        count += 1;
        if c.is_control() || is_invisible_char(c) {
            clean = false;
        }
    }
    if clean && count <= max_chars {
        return text.to_string();
    }
    let head_chars = (max_chars / 2).max(8);
    let mut head = String::new();
    for c in text.chars().take(head_chars) {
        if c.is_control() || is_invisible_char(c) {
            head.push('\u{fffd}');
        } else {
            head.push(c);
        }
    }
    format!(
        "{head}...({} bytes, {:016x})",
        text.len(),
        tail_hash(text.as_bytes())
    )
}

/// Bounded path rendering judged by byte length before any

/// Identity text (app/feature/startup names): bounded, no
/// control/invisible spoofing, and at least one visible
/// alphanumeric -- a filler/Braille/tag-only name is refused,
/// never rendered as a blank identity. Caller judges length
/// first when the input may be a flood; this also re-checks.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_alphanumeric() && !c.is_control() && !is_invisible_char(c))
}

fn valid_identity_text(text: &str, max_bytes: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_bytes
        && !has_forbidden_text_char(text)
        && has_visible_alphanumeric(text)
}

/// Descriptive text may be empty, but never carries control or
/// invisible material past its cap.
fn valid_descriptive_text(text: &str, max_bytes: usize) -> bool {
    text.len() <= max_bytes && !has_forbidden_text_char(text)
}

fn bounded_vec(items: &[String], max_items: usize, max_chars: usize) -> Vec<String> {
    items
        .iter()
        .take(max_items)
        .map(|item| bounded_render(item, max_chars))
        .collect()
}

fn bounded_detail_vec(items: &[String], max_items: usize, max_chars: usize) -> Vec<String> {
    items
        .iter()
        .take(max_items)
        .map(|item| bounded_detail(item, max_chars))
        .collect()
}

/// Redact credential material in audit/executor detail as one
/// judgement class: credential-key assignments (glued, spaced,
/// split across words, or whitespace-joined), bearer/basic
/// markers, and URL userinfo (scheme or scheme-relative).
/// Judged on the already-bounded sanitized prefix, after
/// bounded percent/entity decoding of joiners (see
/// `bounded_detail`), so encoded shapes judge like their
/// literal twins. A key is credential material by segment
/// identity, not by merely starting with a needle, so benign
/// secretary/tokenizer/pinpoint/author/authentic/passage
/// assignments and password-policy prose stay exact. The
/// credential-key class is one judgement: segment-exact short
/// keys (pass, pin, pwd, auth, otp, mfa, 2fa, key) plus
/// compound endings (passcode, passkey, secretkey, accesskey,
/// authcode, recoverycode, cookie, session, userpwd, oauth,
/// verification/reset/backup code, seed phrase, ssh/gpg/
/// encryption/signing/master key, keystore/keypair, and any
/// glued compound ending in a long needle or in key/code/
/// phrase over a credential stem). Plural and digit-suffixed
/// spellings (passwords, tokens, pwd2) judge like their base.
/// Ordinary key/code/phrase bearers (monkey, hockey, barcode,
/// zipcode, catchphrase, keyboard) stand. In a multi-
/// segment label a weak/context segment (cookie, session,
/// pass, otp, auth, pin, pwd) judges only as the last
/// segment or before a material segment (cookie-value,
/// session-id), so benign cookie-recipe/session-count/
/// otp-policy/pass-through labels stay exact; a strong
/// segment judges unless a topic segment follows
/// (password-policy). Authorization is a needle in its own
/// right, with a following bearer/basic marker left for the
/// marker judgement so the scheme word stays visible. An
/// assignment value runs to the end of the detail or a real
/// delimiter (comma, semicolon, bracket, next assignment
/// field, or marker), whatever its word shapes: a digit or
/// punctuation mark inside a later passphrase word does not
/// end the secret, and a plain tail after an assignment
/// (token = abc def ghi) is eaten whole, pinned as the
/// accepted fail-closed boundary.
fn redact_detail(text: &str) -> String {
    const NEEDLES: [&str; 30] = [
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
        // otp is judged segment-exact / compound-ending
        // below like the other short keys.
        "otp",
        "mnemonic",
        "mfa",
        "2fa",
        "key",
    ];
    const WEAK: [&str; 8] = [
        "pass", "cookie", "session", "otp", "pin", "pwd", "auth", "key",
    ];
    const TOPIC: [&str; 16] = [
        "policy", "policies", "rules", "count", "menu", "status", "settings", "recipe", "recipes",
        "guide", "help", "info", "page", "expiry", "timeout", "limit",
    ];
    const MATERIAL: [&str; 20] = [
        "hash", "value", "key", "code", "token", "secret", "id", "data", "field", "header",
        "digest", "salt", "cookie", "session", "entry", "material", "store", "pair", "ring",
        "file",
    ];
    fn folded(token: &str) -> String {
        token
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }
    // Plural/digit-suffixed spelling judges like its base
    // (passwords, cookies, tokens, pwd2, otp2); the base is
    // only a judgement form, never an output rewrite.
    fn base_form(k: &str) -> &str {
        let no_digits = k.trim_end_matches(|c: char| c.is_ascii_digit());
        let base = if no_digits.len() < k.len() {
            no_digits
        } else {
            k
        };
        if base.ends_with('s') && !base.ends_with("ss") {
            &base[..base.len() - 1]
        } else {
            base
        }
    }
    fn credential_folded(k: &str) -> bool {
        fn core(k: &str) -> bool {
            NEEDLES.iter().any(|needle| {
                k == *needle
                    // Glued compound ending in a long needle
                    // (userpassword, authtoken, mycookie,
                    // usersession); short pin/pass only by
                    // exact segment so hairpin/spin/compass
                    // stand.
                    || (needle.len() >= 5 && k.len() > needle.len() && k.ends_with(needle))
            })
                // Short compound endings with no common
                // benign bearer: userpwd, myotp, oauth,
                // usermfa, my2fa.
                || ["pwd", "otp", "auth", "mfa", "2fa"]
                    .iter()
                    .any(|ending| k.len() > ending.len() && k.ends_with(ending))
                // Glued needle plus material suffix
                // (sessionid, tokenhash, authheader,
                // cookievalue, keystore, keypair); a topic
                // or ordinary suffix stands (sessioncount,
                // cookierecipe, secretary, tokenizer,
                // keyboard, keynote).
                || NEEDLES.iter().any(|needle| {
                    k.strip_prefix(needle).is_some_and(|rest| {
                        MATERIAL.contains(&rest) || NEEDLES.contains(&rest)
                    })
                })
                // Compound key/code/phrase endings over a
                // credential stem judge as one class
                // (sshkey, encryptionkey, masterkey,
                // verificationcode, resetcode, backupcode,
                // seedphrase), not by enumerating stems.
                // Ordinary bearers of those endings stand:
                // monkey/hockey/donkey/turkey/whiskey/
                // turnkey, barcode/zipcode/postcode/
                // areacode/countrycode/sourcecode,
                // catchphrase.
                || k.strip_suffix("key").is_some_and(|stem| {
                    stem.len() >= 2
                        && !matches!(
                            stem,
                            "mon" | "hoc" | "don" | "tur" | "whis" | "turn" | "low"
                        )
                })
                || k.strip_suffix("code").is_some_and(|stem| {
                    stem.len() >= 3
                        && !matches!(
                            stem,
                            "bar"
                                | "zip"
                                | "post"
                                | "area"
                                | "country"
                                | "source"
                                | "dress"
                                | "html"
                                | "uni"
                                | "morse"
                        )
                })
                || k.strip_suffix("phrase")
                    .is_some_and(|stem| {
                        stem.len() >= 3 && !matches!(stem, "catch" | "para")
                    })
        }
        core(k) || {
            let base = base_form(k);
            base != k && core(base)
        }
    }
    fn weak_segment(seg: &str) -> bool {
        WEAK.contains(&seg) || WEAK.contains(&base_form(seg))
    }
    fn credential_key(token: &str) -> bool {
        // Segment identity: split on non-alphanumerics and
        // camel humps; any exact segment, or the joined
        // segments, may be the needle (api_key, apiKey,
        // pass-word). A single ordinary segment that merely
        // starts with a needle (secretary, tokenizer,
        // pinpoint, passwordpolicy) is benign.
        let mut segments: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut prev_lower = false;
        for c in token.chars() {
            if c.is_ascii_alphanumeric() {
                if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                    segments.push(std::mem::take(&mut cur));
                }
                prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
                cur.push(c.to_ascii_lowercase());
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
        if credential_folded(&segments.concat()) {
            return true;
        }
        if segments.len() <= 1 {
            return segments.first().is_some_and(|seg| credential_folded(seg));
        }
        // Multi-segment label: a needle as the last segment
        // judges (user-password, session-cookie); a strong
        // needle judges unless a topic segment follows
        // (password-hash, not password-policy); a weak/
        // context needle judges only before a material
        // segment (cookie-value, session-id, not
        // cookie-recipe, session-count, pass-through).
        segments.iter().enumerate().any(|(i, seg)| {
            if !credential_folded(seg) {
                return false;
            }
            match segments.get(i + 1) {
                None => true,
                Some(next) if TOPIC.contains(&next.as_str()) => false,
                Some(next) if weak_segment(seg) => {
                    MATERIAL.contains(&next.as_str()) || credential_folded(next)
                }
                Some(_) => true,
            }
        })
    }
    fn word_end(text: &str) -> usize {
        text.find(|c: char| {
            c.is_whitespace() || matches!(c, '=' | ':' | ',' | ';' | ')' | ']' | '}' | '+')
        })
        .unwrap_or(text.len())
    }
    fn quoted_end(value: &str) -> Option<usize> {
        let quote = value.chars().next()?;
        if !matches!(quote, '"' | '\'') {
            return None;
        }
        // Redact through the unescaped closing quote; an
        // escaped quote does not end the value.
        let mut escaped = false;
        for (i, c) in value.char_indices().skip(1) {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == quote {
                return Some(i + c.len_utf8());
            }
        }
        Some(value.len())
    }
    fn value_end(value: &str) -> usize {
        quoted_end(value).unwrap_or_else(|| {
            value
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}'))
                .unwrap_or(value.len())
        })
    }
    // Assignment-value extent: the value runs to the end of
    // the detail or a real delimiter, whatever its word
    // shapes. A digit or punctuation mark inside a later
    // passphrase word does not end the secret (password =
    // correct horse2 battery, password = correct horse
    // battery!), and a plain tail is eaten whole (token =
    // abc def ghi, pinned accepted boundary). Extension
    // stops only at a comma/semicolon/bracket delimiter, a
    // following assignment field (word glued to '=' or
    // ':'), a following credential key, or a bearer/basic
    // marker, so multi-field detail (password=hunter2
    // token: abc) keeps its later fields judged on their
    // own.
    fn passphrase_end(value: &str, first_end: usize) -> usize {
        let mut end = first_end;
        loop {
            let tail = &value[end..];
            let gap_len = tail.len() - tail.trim_start_matches([' ', '\t']).len();
            if gap_len == 0 || end + gap_len >= value.len() {
                return end;
            }
            let next = &value[end + gap_len..];
            let next_end = value_end(next);
            let next_word = &next[..next_end];
            if next_word.is_empty()
                || matches!(folded(next_word).as_str(), "bearer" | "basic")
                || credential_key(next_word)
                || next[next_end..].starts_with(|c: char| matches!(c, '=' | ':'))
            {
                return end;
            }
            end += gap_len + next_end;
        }
    }
    // Userinfo authority at the start of `rest` after a
    // scheme or scheme-relative marker: returns the byte
    // range of the userinfo to replace.
    fn userinfo_range(rest: &str) -> Option<(usize, usize)> {
        let authority_start = if let Some(pos) = rest.find("://") {
            if pos > word_end(rest) {
                return None;
            }
            pos + 3
        } else if rest.starts_with("//") {
            2
        } else {
            return None;
        };
        let after = &rest[authority_start..];
        // Authority ends at the first path/query/fragment
        // marker or prose delimiter; userinfo runs to the
        // last '@' inside it, so a password containing '@'
        // (user:p@ss@host) cannot leak its tail.
        let authority_end = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(after.len());
        let at = after[..authority_end].rfind('@')?;
        if at == 0 {
            return None;
        }
        Some((authority_start, authority_start + at))
    }

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some((start, end)) = userinfo_range(rest) {
            out.push_str(&rest[..start]);
            out.push_str("[redacted]");
            rest = &rest[end..];
            continue;
        }
        // Candidate key: one word, or up to three words whose
        // joined folding is a credential key (pass word,
        // api key, private key, auth key split across
        // tokens). A bearer/basic marker never joins (Basic
        // password is marker plus value, not a split key),
        // and a following word that is itself a credential
        // key is judged on its own, never swallowed into
        // the joined key.
        let first_end = word_end(rest);
        let first = &rest[..first_end];
        let mut key_end = first_end;
        let mut is_key = credential_key(first);
        let marker = matches!(folded(first).as_str(), "bearer" | "basic");
        if !marker {
            let mut joined = folded(first);
            let mut cursor = first_end;
            for _ in 0..2 {
                let gap = &rest[cursor..];
                let gap_len = gap.len() - gap.trim_start().len();
                if gap_len == 0 || cursor + gap_len >= rest.len() {
                    break;
                }
                let next = &rest[cursor + gap_len..];
                let next_end = word_end(next);
                // A material word that completes a compound
                // key joins it (auth key, api key, master
                // key) even though bare key now judges on
                // its own; any other credential word is
                // judged on its own, never swallowed.
                let candidate = format!("{joined}{}", folded(&next[..next_end]));
                if next_end == 0
                    || (credential_key(&next[..next_end])
                        && !(MATERIAL.contains(&folded(&next[..next_end]).as_str())
                            && credential_folded(&candidate)))
                {
                    break;
                }
                joined.push_str(&folded(&next[..next_end]));
                cursor += gap_len + next_end;
                // Split-word joining is stem-judged, so two
                // benign words that merely glue into a
                // key/code/phrase ending (banana hockey)
                // never become a key: the joined form must
                // be an exact needle, start from a needle,
                // or be a credential stem plus key/code/
                // phrase (verification code, seed phrase,
                // master key, factor code).
                let stem_join = matches!(
                    folded(&next[..next_end]).as_str(),
                    "key" | "code" | "phrase"
                ) && matches!(
                    folded(first).as_str(),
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
                );
                if credential_folded(&joined)
                    && (!is_key || NEEDLES.contains(&joined.as_str()))
                    && (NEEDLES.contains(&joined.as_str())
                        || credential_folded(&folded(first))
                        || stem_join)
                {
                    key_end = cursor;
                    is_key = true;
                    break;
                }
                if joined.len() > 32 {
                    break;
                }
            }
        }
        if (is_key || marker) && key_end < rest.len() {
            let after_key = &rest[key_end..];
            // Separator shapes: glued =/:, spaced =/:,
            // form-encoded '+', or whitespace alone before
            // the value.
            let sep_len = after_key.len()
                - after_key
                    .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '=' | ':' | '+'))
                    .len();
            let has_assignment_sep = after_key[..sep_len].chars().any(|c| matches!(c, '=' | ':'));
            let value = &after_key[sep_len..];
            if sep_len > 0 && !value.is_empty() {
                // Whitespace-joined prose guard: a credential
                // word followed by a topic/status phrase is
                // prose, not a value (password policy
                // updated, password changed today, token
                // count = 3, cookie recipe updated, session
                // count = 3, otp policy updated, basic
                // settings, basic credentials are stored).
                // A topic word alone after the key/marker is
                // the same prose shape. Assignment separators
                // and quoted values always redact; a basic
                // marker redacts its value however short or
                // plain (Basic abc123, Basic password) unless
                // the same prose guard judges it a topic
                // phrase, and a bearer marker always redacts.
                // An authorization key whose value opens with
                // a bearer/basic marker leaves the marker for
                // its own judgement (Authorization: Basic
                // [redacted]).
                let v_end = value_end(value);
                let v_word = &value[..v_end];
                let after_value = value[v_end..].trim_start();
                let scheme_marker = is_key
                    && matches!(folded(v_word).as_str(), "bearer" | "basic")
                    && quoted_end(value).is_none();
                let after_word_end = word_end(after_value);
                let first_folded = folded(first);
                // Weak context / plural key plus an alphabetic
                // phrase is prose (cookie banner shown, pin
                // drop location, key feature list, tokens
                // expire soon, passwords are hashed); its
                // whitespace credential value must be
                // credential-shaped, assignment always
                // redacts. Pinned boundary, not hidden.
                let weak_context = is_key
                    && key_end == first_end
                    && (matches!(
                        base_form(&first_folded),
                        "cookie" | "session" | "otp" | "auth" | "pin" | "key"
                    ) || (first_folded.ends_with('s')
                        && credential_folded(base_form(&first_folded))));
                let prose = scheme_marker
                    || (!has_assignment_sep
                        && folded(first) != "bearer"
                        && quoted_end(value).is_none()
                        && v_word.chars().all(|c| c.is_ascii_alphabetic())
                        && !after_value.starts_with(|c: char| matches!(c, ',' | ';'))
                        && (TOPIC.contains(&folded(v_word).as_str())
                            || (!after_value.is_empty()
                                && (folded(v_word).ends_with("ed")
                                    || after_value
                                        .starts_with(|c: char| matches!(c, '=' | ':'))
                                    // Credential noun plus copula
                                    // is prose about credentials,
                                    // not a value (basic
                                    // credentials are stored).
                                    || (credential_key(v_word)
                                        && matches!(
                                            folded(&after_value[..after_word_end])
                                                .as_str(),
                                            "are" | "is" | "was" | "were" | "have"
                                                | "has" | "been"
                                        ))
                                    // Copula plus participle is
                                    // prose (token is stored);
                                    // copula plus a plain word
                                    // still redacts.
                                    || (matches!(
                                        folded(v_word).as_str(),
                                        "are" | "is" | "was" | "were" | "have" | "has"
                                            | "been"
                                    ) && folded(&after_value[..after_word_end])
                                        .ends_with("ed"))
                                    || (weak_context
                                        && !MATERIAL.contains(&folded(v_word).as_str())
                                        && !credential_key(v_word))))));
                if prose && credential_key(v_word) {
                    // Prose about credentials (basic
                    // credentials are stored): copy the
                    // credential noun through so it is not
                    // re-judged as a key over the copula.
                    out.push_str(&rest[..key_end + sep_len + v_end]);
                    rest = &value[v_end..];
                    continue;
                }
                if !prose {
                    // Credential-key values may be multi-word
                    // passphrases; marker values are one word.
                    let extent = if is_key && quoted_end(value).is_none() {
                        passphrase_end(value, v_end)
                    } else {
                        v_end
                    };
                    out.push_str(&rest[..key_end + sep_len]);
                    out.push_str("[redacted]");
                    rest = &value[extent..];
                    continue;
                }
            }
        }
        // Copy one word plus its separator.
        let advance = if first_end == 0 {
            rest.chars().next().map(char::len_utf8).unwrap_or(0)
        } else {
            first_end
                + rest[first_end..]
                    .chars()
                    .next()
                    .map(char::len_utf8)
                    .unwrap_or(0)
        };
        out.push_str(&rest[..advance]);
        rest = &rest[advance..];
    }
    out
}

/// Decode percent/entity joiners before credential
/// judgement, bounded: at most three passes over the
/// already-bounded prefix, each pass no longer than its
/// input, so double-encoded shapes (password%253Dhunter2)
/// judge like their literal twins and floods stay linear.
/// Percent escapes, numeric entities (decimal/hex, with or
/// without the closing semicolon), common named separator
/// entities, and backslash u/x escapes decode when they
/// spell printable ASCII. A malformed escape in credential
/// position fails closed: it becomes an assignment
/// separator, so password%zzhunter2 and password&#zz;hunter2
/// redact instead of copying through; malformed escapes
/// elsewhere (100% sure) stay exact. Fullwidth compatibility
/// separators fold to their ASCII twins before judgement, so
/// password with a fullwidth equals/colon redacts like the
/// ASCII spelling; fullwidth letters stay as written.
fn decode_encoded_joiners(text: &str) -> String {
    fn printable(code: u32) -> Option<char> {
        char::from_u32(code).filter(|c| matches!(c, ' '..='~' | '\t'))
    }
    fn hex_val(bytes: &[u8]) -> Option<u32> {
        let mut value: u32 = 0;
        for b in bytes {
            value = value * 16 + char::from(*b).to_digit(16)?;
        }
        Some(value)
    }
    fn named_entity(name: &str) -> Option<char> {
        match name.to_ascii_lowercase().as_str() {
            "equals" => Some('='),
            "colon" => Some(':'),
            "tab" | "nbsp" => Some(' '),
            "newline" => Some(' '),
            "sol" => Some('/'),
            "commat" => Some('@'),
            "semi" => Some(';'),
            "comma" => Some(','),
            "hyphen" | "dash" => Some('-'),
            "lowbar" => Some('_'),
            "period" => Some('.'),
            "plus" => Some('+'),
            "percnt" => Some('%'),
            "amp" => Some('&'),
            "num" => Some('#'),
            _ => None,
        }
    }
    // One decoding pass; also reports whether anything
    // changed so iteration stops at a fixed point.
    fn pass(text: &str) -> (String, bool) {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut changed = false;
        let mut i = 0;
        while i < bytes.len() {
            let rest = &text[i..];
            // Fullwidth compatibility separator folds to its
            // ASCII twin (equals, colon, plus, comma,
            // semicolon, brackets, hyphen, underscore, dot,
            // percent, ampersand, ideographic space).
            if let Some(c) = rest.chars().next() {
                let folded = match c {
                    '\u{ff1d}' => Some('='),
                    '\u{ff1a}' => Some(':'),
                    '\u{ff0b}' => Some('+'),
                    '\u{ff0c}' => Some(','),
                    '\u{ff1b}' => Some(';'),
                    '\u{ff08}' => Some('('),
                    '\u{ff09}' => Some(')'),
                    '\u{ff3b}' => Some('['),
                    '\u{ff3d}' => Some(']'),
                    '\u{ff5b}' => Some('{'),
                    '\u{ff5d}' => Some('}'),
                    '\u{ff0d}' => Some('-'),
                    '\u{ff3f}' => Some('_'),
                    '\u{ff0e}' => Some('.'),
                    '\u{ff05}' => Some('%'),
                    '\u{ff06}' => Some('&'),
                    '\u{3000}' => Some(' '),
                    _ => None,
                };
                if let Some(folded) = folded {
                    out.push(folded);
                    i += c.len_utf8();
                    changed = true;
                    continue;
                }
            }
            // Percent escape.
            if rest.starts_with('%') {
                if i + 3 <= bytes.len() {
                    if let Some(c) = hex_val(&bytes[i + 1..i + 3]).and_then(printable) {
                        out.push(c);
                        i += 3;
                        changed = true;
                        continue;
                    }
                }
                out.push('%');
                i += 1;
                continue;
            }
            // Numeric / named entity.
            if rest.starts_with("&#") {
                let body = &rest[2..];
                let (digits, radix) = if let Some(hex) = body.strip_prefix(['x', 'X']) {
                    (
                        hex.chars()
                            .take_while(|c| c.is_ascii_hexdigit())
                            .collect::<String>(),
                        16,
                    )
                } else {
                    (
                        body.chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect::<String>(),
                        10,
                    )
                };
                if !digits.is_empty() && digits.len() <= 6 {
                    if let Some(c) = u32::from_str_radix(&digits, radix).ok().and_then(printable) {
                        let mut consumed = 2 + digits.len() + usize::from(radix == 16);
                        if rest[consumed..].starts_with(';') {
                            consumed += 1;
                        }
                        out.push(c);
                        i += consumed;
                        changed = true;
                        continue;
                    }
                }
                out.push('&');
                i += 1;
                continue;
            }
            if rest.starts_with('&') {
                let name: String = rest[1..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .collect();
                if !name.is_empty() && rest[1 + name.len()..].starts_with(';') {
                    if let Some(c) = named_entity(&name) {
                        out.push(c);
                        i += 1 + name.len() + 1;
                        changed = true;
                        continue;
                    }
                }
                out.push('&');
                i += 1;
                continue;
            }
            // Backslash u/x escape.
            if rest.starts_with("\\u") || rest.starts_with("\\x") {
                let width = if rest.starts_with("\\u") { 4 } else { 2 };
                if i + 2 + width <= bytes.len() {
                    if let Some(c) = hex_val(&bytes[i + 2..i + 2 + width]).and_then(printable) {
                        out.push(c);
                        i += 2 + width;
                        changed = true;
                        continue;
                    }
                }
                out.push('\\');
                i += 1;
                continue;
            }
            let c = rest.chars().next().unwrap_or('\0');
            out.push(c);
            i += c.len_utf8();
        }
        (out, changed)
    }
    let mut current = text.to_string();
    for _ in 0..3 {
        let (next, changed) = pass(&current);
        current = next;
        if !changed {
            break;
        }
    }
    // Malformed escapes left in credential position fail
    // closed as assignment separators. Judged on the word
    // immediately before the escape marker.
    let mut out = String::with_capacity(current.len());
    let mut rest = current.as_str();
    while !rest.is_empty() {
        let marker = rest.find(['%', '&']);
        let Some(pos) = marker else {
            out.push_str(rest);
            break;
        };
        let before = &rest[..pos];
        // Advance past the separator char itself, however
        // wide it is: a multibyte char immediately before a
        // malformed escape must not land inside that char.
        let word_start = before
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .map(|(p, c)| p + c.len_utf8())
            .unwrap_or(0);
        let word = &before[word_start..];
        // Probe the word as a key through the same
        // judgement the detail sink applies.
        let credential_position = !word.is_empty()
            && redact_detail(&format!("{word} hunter2")) != format!("{word} hunter2");
        out.push_str(before);
        if credential_position {
            out.push('=');
            // Skip the marker, any entity scaffolding, the
            // malformed escape body, and a trailing
            // semicolon, so no delimiter inside the escape
            // can strand the value after it
            // (password%3;hunter2, password&#zz;hunter2).
            let tail = &rest[pos..];
            let scaffold = if tail.starts_with("&#x") || tail.starts_with("&#X") {
                3
            } else if tail.starts_with("&#") {
                2
            } else {
                1
            };
            let body_len = tail[scaffold..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .map(char::len_utf8)
                .sum::<usize>();
            let mut skip = scaffold + body_len;
            if tail[skip..].starts_with(';') {
                skip += 1;
            }
            rest = &tail[skip..];
        } else {
            let c = rest[pos..].chars().next().unwrap_or('%');
            out.push(c);
            rest = &rest[pos + c.len_utf8()..];
        }
    }
    out
}

fn bounded_detail(text: &str, max_chars: usize) -> String {
    // Control/invisible material becomes a separator before
    // sanitizing, so tab-joined or filler-joined credential
    // shapes judge like their spaced twins instead of being
    // glued into one token. Only a bounded prefix is read.
    let separated: String = text
        .chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .map(|c| {
            if c.is_control() || is_invisible_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let clean = sanitize(&separated, max_chars * 2);
    let decoded = decode_encoded_joiners(&clean);
    let redacted = redact_detail(&decoded);
    redacted.chars().take(max_chars).collect()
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

/// Fold a config key to its identity: case, separators,
/// fullwidth/circled forms, common confusables, combining
/// marks, and invisible/default-ignorable characters are all
/// dropped or mapped, so a respelled restrictive key judges as
/// itself and cannot bypass first-wins duplicate protection.
/// Caller bounds the input length before folding.
fn fold_config_key(key: &str) -> String {
    let mut out = String::new();
    for c in key.chars() {
        if c.is_control() || is_invisible_char(c) {
            continue;
        }
        // Combining marks: a mark on a visible base folds to the
        // base; a combining-only spelling folds to nothing.
        if matches!(c,
            '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
            | '\u{0591}'..='\u{05bd}' | '\u{0610}'..='\u{061a}'
            | '\u{064b}'..='\u{065f}' | '\u{0670}'
            | '\u{06d6}'..='\u{06dc}' | '\u{0e31}'
            | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
            | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
        {
            continue;
        }
        let mapped = match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{24b6}'..='\u{24cf}' => {
                char::from_u32(c as u32 - 0x24b6 + u32::from(b'a')).unwrap_or(c)
            }
            '\u{24d0}'..='\u{24e9}' => {
                char::from_u32(c as u32 - 0x24d0 + u32::from(b'a')).unwrap_or(c)
            }
            // Cyrillic / Greek lookalikes of Latin letters.
            '\u{0430}' | '\u{03b1}' => 'a',
            '\u{0435}' | '\u{03b5}' => 'e',
            '\u{043e}' | '\u{03bf}' => 'o',
            '\u{0440}' | '\u{03c1}' => 'p',
            '\u{0441}' => 'c',
            '\u{0445}' | '\u{03c7}' => 'x',
            '\u{0443}' => 'y',
            '\u{0456}' | '\u{0458}' => 'i',
            '\u{0455}' => 's',
            '\u{04bb}' => 'h',
            '\u{043a}' => 'k',
            '\u{043c}' => 'm',
            '\u{043d}' => 'h',
            '\u{0442}' => 't',
            '\u{0432}' => 'b',
            '\u{0433}' => 'r',
            '\u{0434}' => 'd',
            '\u{0437}' => '3',
            '\u{043b}' => 'n',
            '\u{043f}' => 'n',
            '\u{0444}' => 'o',
            '\u{0446}' => 'u',
            '\u{0447}' => '4',
            '\u{0448}' => 'w',
            '\u{0449}' => 'w',
            '\u{044a}' => 'b',
            '\u{044b}' => 'b',
            '\u{044c}' => 'b',
            '\u{044d}' => 'e',
            '\u{044e}' => 'o',
            '\u{044f}' => 'r',
            '\u{0410}' => 'a',
            '\u{0412}' => 'b',
            '\u{0415}' => 'e',
            '\u{041a}' => 'k',
            '\u{041c}' => 'm',
            '\u{041d}' => 'h',
            '\u{041e}' => 'o',
            '\u{0420}' => 'p',
            '\u{0421}' => 'c',
            '\u{0422}' => 't',
            '\u{0425}' => 'x',
            // Accented Latin folds to its base letter.
            '\u{00e0}'..='\u{00e5}' | '\u{00c0}'..='\u{00c5}' => 'a',
            '\u{00e8}'..='\u{00eb}' | '\u{00c8}'..='\u{00cb}' => 'e',
            '\u{00ec}'..='\u{00ef}' | '\u{00cc}'..='\u{00cf}' => 'i',
            '\u{00f2}'..='\u{00f6}' | '\u{00d2}'..='\u{00d6}' => 'o',
            '\u{00f9}'..='\u{00fc}' | '\u{00d9}'..='\u{00dc}' => 'u',
            '\u{00fd}' | '\u{00ff}' | '\u{00dd}' => 'y',
            '\u{00f1}' | '\u{00d1}' => 'n',
            '\u{00e7}' | '\u{00c7}' => 'c',
            _ => c,
        };
        if mapped.is_ascii_alphanumeric() {
            out.push(mapped.to_ascii_lowercase());
        }
        // Every separator / punctuation spelling is dropped.
    }
    out
}

// ---------------------------------------------------------------- errors

#[derive(Clone, PartialEq, Eq)]
pub enum AppsError {
    InvalidAppId(String),
    EmptyName,
    EmptyExec(String),
    DuplicateApp(String),
    AppNotFound(String),
    InvalidExtension(String),
    InvalidProtocol(String),
    InvalidMimeType(String),
    /// App does not declare it can handle this extension/protocol/MIME.
    NotCapable {
        app: String,
        capability: String,
    },
    DuplicateStartupEntry(String),
    StartupNotFound(String),
    InvalidDelay(u32),
    DuplicateFeature(String),
    FeatureNotFound(String),
    MissingDependency {
        feature: String,
        dependency: String,
    },
    DependencyCycle(String),
    /// Disabling is blocked by installed features that depend on it.
    FeatureInUse {
        feature: String,
        dependents: Vec<String>,
    },
    SystemAppProtected(String),
    ConfirmationMismatch,
    PlanNotConfirmed,
    PlanAlreadyResolved,
    InvalidAgentConfig(Vec<String>),
    /// A bounded collection is full; the entry was refused whole,
    /// never truncated into a different identity.
    TooManyEntries,
}

// Manual Debug: forged error payloads are bounded and
// credential-redacted, never echoed as a flood. Benign payloads
// render exactly as the derived form did.
impl fmt::Debug for AppsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppsError::InvalidAppId(v) => f
                .debug_tuple("InvalidAppId")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::EmptyName => write!(f, "EmptyName"),
            AppsError::EmptyExec(v) => f
                .debug_tuple("EmptyExec")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::DuplicateApp(v) => f
                .debug_tuple("DuplicateApp")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::AppNotFound(v) => f
                .debug_tuple("AppNotFound")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::InvalidExtension(v) => f
                .debug_tuple("InvalidExtension")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::InvalidProtocol(v) => f
                .debug_tuple("InvalidProtocol")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::InvalidMimeType(v) => f
                .debug_tuple("InvalidMimeType")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::NotCapable { app, capability } => f
                .debug_struct("NotCapable")
                .field("app", &bounded_detail(app, 128))
                .field("capability", &bounded_detail(capability, 128))
                .finish(),
            AppsError::DuplicateStartupEntry(v) => f
                .debug_tuple("DuplicateStartupEntry")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::StartupNotFound(v) => f
                .debug_tuple("StartupNotFound")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::InvalidDelay(d) => f.debug_tuple("InvalidDelay").field(d).finish(),
            AppsError::DuplicateFeature(v) => f
                .debug_tuple("DuplicateFeature")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::FeatureNotFound(v) => f
                .debug_tuple("FeatureNotFound")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::MissingDependency {
                feature,
                dependency,
            } => f
                .debug_struct("MissingDependency")
                .field("feature", &bounded_detail(feature, 128))
                .field("dependency", &bounded_detail(dependency, 128))
                .finish(),
            AppsError::DependencyCycle(v) => f
                .debug_tuple("DependencyCycle")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::FeatureInUse {
                feature,
                dependents,
            } => f
                .debug_struct("FeatureInUse")
                .field("feature", &bounded_detail(feature, 128))
                .field("dependents_len", &dependents.len())
                .field("dependents", &bounded_vec(dependents, 16, 128))
                .finish(),
            AppsError::SystemAppProtected(v) => f
                .debug_tuple("SystemAppProtected")
                .field(&bounded_detail(v, 128))
                .finish(),
            AppsError::ConfirmationMismatch => write!(f, "ConfirmationMismatch"),
            AppsError::PlanNotConfirmed => write!(f, "PlanNotConfirmed"),
            AppsError::PlanAlreadyResolved => write!(f, "PlanAlreadyResolved"),
            AppsError::InvalidAgentConfig(errs) => f
                .debug_tuple("InvalidAgentConfig")
                .field(&bounded_detail_vec(errs, 16, 256))
                .finish(),
            AppsError::TooManyEntries => write!(f, "TooManyEntries"),
        }
    }
}

impl fmt::Display for AppsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Every echoed payload is bounded/redacted first; benign
        // ids and messages render exactly as before.
        match self {
            AppsError::InvalidAppId(id) => {
                write!(f, "invalid app id: {:?}", bounded_detail(id, 128))
            }
            AppsError::EmptyName => write!(f, "app name must not be empty"),
            AppsError::EmptyExec(id) => {
                write!(f, "app {} has no exec command", bounded_detail(id, 128))
            }
            AppsError::DuplicateApp(id) => {
                write!(f, "app already installed: {}", bounded_detail(id, 128))
            }
            AppsError::AppNotFound(id) => {
                write!(f, "app not found: {}", bounded_detail(id, 128))
            }
            AppsError::InvalidExtension(e) => {
                write!(f, "invalid file extension: {:?}", bounded_detail(e, 128))
            }
            AppsError::InvalidProtocol(p) => {
                write!(f, "invalid protocol scheme: {:?}", bounded_detail(p, 128))
            }
            AppsError::InvalidMimeType(m) => {
                write!(f, "invalid MIME type: {:?}", bounded_detail(m, 128))
            }
            AppsError::NotCapable { app, capability } => {
                write!(
                    f,
                    "{} does not declare handling {}",
                    bounded_detail(app, 128),
                    bounded_detail(capability, 128)
                )
            }
            AppsError::DuplicateStartupEntry(id) => {
                write!(
                    f,
                    "startup entry already exists: {}",
                    bounded_detail(id, 128)
                )
            }
            AppsError::StartupNotFound(id) => {
                write!(f, "startup entry not found: {}", bounded_detail(id, 128))
            }
            AppsError::InvalidDelay(d) => write!(f, "startup delay too large: {d}s"),
            AppsError::DuplicateFeature(id) => {
                write!(f, "feature already known: {}", bounded_detail(id, 128))
            }
            AppsError::FeatureNotFound(id) => {
                write!(f, "feature not found: {}", bounded_detail(id, 128))
            }
            AppsError::MissingDependency {
                feature,
                dependency,
            } => write!(
                f,
                "feature {} depends on unknown {}",
                bounded_detail(feature, 128),
                bounded_detail(dependency, 128)
            ),
            AppsError::DependencyCycle(id) => {
                write!(f, "dependency cycle involving {}", bounded_detail(id, 128))
            }
            AppsError::FeatureInUse {
                feature,
                dependents,
            } => {
                write!(
                    f,
                    "feature {} is required by installed: {}",
                    bounded_detail(feature, 128),
                    bounded_vec(dependents, 16, 128).join(", ")
                )?;
                if dependents.len() > 16 {
                    write!(f, ", ... ({} total)", dependents.len())?;
                }
                Ok(())
            }
            AppsError::SystemAppProtected(id) => {
                write!(
                    f,
                    "system app cannot be uninstalled: {}",
                    bounded_detail(id, 128)
                )
            }
            AppsError::ConfirmationMismatch => {
                write!(f, "typed confirmation does not match the app name")
            }
            AppsError::PlanNotConfirmed => write!(f, "uninstall plan is not confirmed"),
            AppsError::PlanAlreadyResolved => {
                write!(f, "uninstall plan was already confirmed/cancelled/executed")
            }
            AppsError::InvalidAgentConfig(errs) => {
                write!(
                    f,
                    "invalid agent configuration: {}",
                    bounded_detail_vec(errs, 16, 256).join("; ")
                )
            }
            AppsError::TooManyEntries => write!(f, "too many entries"),
        }
    }
}

impl std::error::Error for AppsError {}

pub type AppsResult<T> = Result<T, AppsError>;

// ------------------------------------------------------------ normalizers

/// App ids are reverse-DNS-ish or plain slugs: ASCII alphanumerics,
/// `.`, `-`, `_`; visible alphanumeric start, no trailing dot, no
/// `..`, max 128 chars. Judged by length before scanning, and the
/// error payload is bounded/redacted before it is cloned.
pub fn validate_app_id(id: &str) -> AppsResult<()> {
    let ok = !id.is_empty()
        && id.len() <= 128
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && !id.ends_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if ok {
        Ok(())
    } else {
        Err(AppsError::InvalidAppId(bounded_detail(id, 128)))
    }
}

/// `.PDF`, `pdf`, ` PDF ` all normalize to `pdf`. Compound
/// extensions (`tar.gz`) are rejected: defaults key on the final
/// extension, matching Explorer/freedesktop behaviour. Length is
/// judged before trimming or lowercasing clones the input.
pub fn normalize_extension(raw: &str) -> AppsResult<String> {
    if raw.len() > 64 {
        return Err(AppsError::InvalidExtension(bounded_detail(raw, 128)));
    }
    let e = raw.trim().trim_start_matches('.').to_ascii_lowercase();
    let ok = !e.is_empty()
        && e.len() <= 16
        && e.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && e.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if ok {
        Ok(e)
    } else {
        Err(AppsError::InvalidExtension(bounded_detail(raw, 128)))
    }
}

/// `HTTPS://`, `mailto:` and `mailto` all normalize to the bare
/// scheme. Schemes start with a letter, then letters/digits/`+`/`-`/`.`.
pub fn normalize_protocol(raw: &str) -> AppsResult<String> {
    if raw.len() > 64 {
        return Err(AppsError::InvalidProtocol(bounded_detail(raw, 128)));
    }
    let mut p = raw.trim().to_ascii_lowercase();
    if let Some(stripped) = p.strip_suffix("://") {
        p = stripped.to_string();
    } else if let Some(stripped) = p.strip_suffix(':') {
        p = stripped.to_string();
    }
    let mut chars = p.chars();
    let ok = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && p.len() <= 32
        && !p.ends_with('.')
        && !p.contains("..")
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if ok {
        Ok(p)
    } else {
        Err(AppsError::InvalidProtocol(bounded_detail(raw, 128)))
    }
}

pub fn normalize_mime(raw: &str) -> AppsResult<String> {
    if raw.len() > 128 {
        return Err(AppsError::InvalidMimeType(bounded_detail(raw, 128)));
    }
    let m = raw.trim().to_ascii_lowercase();
    let valid_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_'))
    };
    match m.split_once('/') {
        Some((top, sub)) if valid_part(top) && valid_part(sub) && !sub.contains('/') => Ok(m),
        _ => Err(AppsError::InvalidMimeType(bounded_detail(raw, 128))),
    }
}

fn normalize_list(raw: &[String], f: fn(&str) -> AppsResult<String>) -> AppsResult<Vec<String>> {
    // Count judged before scanning/cloning any item.
    if raw.len() > MAX_LIST_ITEMS {
        return Err(AppsError::TooManyEntries);
    }
    let mut out = BTreeSet::new();
    for item in raw {
        out.insert(f(item)?);
    }
    Ok(out.into_iter().collect())
}

/// Human-readable byte size, binary units, one decimal past bytes.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Compare dotted numeric versions (`1.10.0` > `1.9.9`); non-numeric
/// suffixes compare lexically per component. Returns -1/0/1.
/// Over-long versions are judged by length before splitting or
/// cloning: an over-long string is never the newer version.
pub fn compare_versions(a: &str, b: &str) -> i32 {
    match (a.len() > 256, b.len() > 256) {
        (true, true) => return 0,
        (true, false) => return -1,
        (false, true) => return 1,
        (false, false) => {}
    }
    // Numeric components compare as digit strings (proof28):
    // a component past u64 must not parse-fail to 0 and read
    // as older than 1.0.
    let parts = |v: &str| -> Vec<(String, String)> {
        v.trim_start_matches('v')
            .split('.')
            .take(32)
            .map(|p| {
                let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
                let numeric = digits.trim_start_matches('0').to_string();
                (numeric, p[digits.len()..].to_string())
            })
            .collect()
    };
    let (pa, pb) = (parts(a), parts(b));
    for i in 0..pa.len().max(pb.len()) {
        let (na, sa) = pa.get(i).cloned().unwrap_or_default();
        let (nb, sb) = pb.get(i).cloned().unwrap_or_default();
        // Longer digit string (leading zeros stripped) is the
        // larger number; equal length compares lexically.
        let numeric = na.len().cmp(&nb.len()).then_with(|| na.cmp(&nb));
        if numeric != std::cmp::Ordering::Equal {
            return if numeric == std::cmp::Ordering::Less {
                -1
            } else {
                1
            };
        }
        // A bare release outranks a suffixed pre-release (1.0 > 1.0rc1).
        match (sa.is_empty(), sb.is_empty()) {
            (true, false) => return 1,
            (false, true) => return -1,
            _ if sa != sb => return if sa < sb { -1 } else { 1 },
            _ => {}
        }
    }
    0
}

// ---------------------------------------------------------- installed apps

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallSource {
    System,
    User,
    CrabbyStore,
    Flatpak,
    Sideloaded,
    Portable,
}

impl InstallSource {
    pub fn label(self) -> &'static str {
        match self {
            InstallSource::System => "System",
            InstallSource::User => "Installed for this user",
            InstallSource::CrabbyStore => "Crabby Store",
            InstallSource::Flatpak => "Flatpak",
            InstallSource::Sideloaded => "Sideloaded",
            InstallSource::Portable => "Portable",
        }
    }
    /// System-source installs need admin rights to remove.
    pub fn requires_admin(self) -> bool {
        matches!(self, InstallSource::System)
    }
}

#[derive(Clone, PartialEq)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub source: InstallSource,
    /// Program files, user data, and reclaimable cache, as measured
    /// by the caller.
    pub size_bytes: u64,
    pub data_bytes: u64,
    pub cache_bytes: u64,
    /// Unix seconds; 0 = unknown.
    pub installed_unix: i64,
    pub exec: String,
    pub icon: String,
    pub categories: Vec<String>,
    pub mime_types: Vec<String>,
    pub protocols: Vec<String>,
    pub extensions: Vec<String>,
    /// Ships with the OS; protected from uninstall.
    pub system: bool,
    pub update_version: Option<String>,
}

impl InstalledApp {
    pub fn new(id: &str, name: &str, exec: &str) -> Self {
        // Lengths judged before cloning: a flooded identity
        // converts to empty so validate() refuses it, rather
        // than cloning the flood into the model.
        Self {
            id: if id.len() <= 128 {
                id.to_string()
            } else {
                String::new()
            },
            name: if name.len() <= MAX_NAME_BYTES {
                name.to_string()
            } else {
                String::new()
            },
            publisher: String::new(),
            version: String::new(),
            source: InstallSource::User,
            size_bytes: 0,
            data_bytes: 0,
            cache_bytes: 0,
            installed_unix: 0,
            exec: if exec.len() <= MAX_EXEC_BYTES {
                exec.to_string()
            } else {
                String::new()
            },
            icon: String::new(),
            categories: Vec::new(),
            mime_types: Vec::new(),
            protocols: Vec::new(),
            extensions: Vec::new(),
            system: false,
            update_version: None,
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.size_bytes
            .saturating_add(self.data_bytes)
            .saturating_add(self.cache_bytes)
    }

    pub fn uninstallable(&self) -> bool {
        !self.system
    }

    pub fn update_available(&self) -> bool {
        match &self.update_version {
            Some(v) => compare_versions(v, &self.version) > 0,
            None => false,
        }
    }

    /// Validate and normalize capability lists in place. Every
    /// field is judged by length/count before scanning or
    /// cloning; identity fields need a visible alphanumeric and
    /// carry no control/invisible spoofing.
    pub fn validate(&mut self) -> AppsResult<()> {
        validate_app_id(&self.id)?;
        if !valid_identity_text(self.name.trim(), MAX_NAME_BYTES) {
            return Err(AppsError::EmptyName);
        }
        if self.exec.len() > MAX_EXEC_BYTES
            || self.exec.trim().is_empty()
            || self
                .exec
                .chars()
                .any(|c| (c.is_control() && c != '\t') || is_invisible_char(c))
            || !has_visible_alphanumeric(&self.exec)
        {
            return Err(AppsError::EmptyExec(bounded_detail(&self.id, 128)));
        }
        if !valid_descriptive_text(&self.publisher, MAX_NAME_BYTES)
            || !valid_descriptive_text(&self.version, 128)
            || !valid_descriptive_text(&self.icon, MAX_FIELD_BYTES)
            || self
                .update_version
                .as_deref()
                .is_some_and(|v| !valid_descriptive_text(v, 128))
        {
            return Err(AppsError::InvalidAppId(bounded_detail(&self.id, 128)));
        }
        if self.categories.len() > 64
            || self
                .categories
                .iter()
                .any(|c| c.len() > 128 || !valid_identity_text(c.trim(), 128))
        {
            return Err(AppsError::TooManyEntries);
        }
        self.extensions = normalize_list(&self.extensions, normalize_extension)?;
        self.protocols = normalize_list(&self.protocols, normalize_protocol)?;
        self.mime_types = normalize_list(&self.mime_types, normalize_mime)?;
        self.categories.sort();
        self.categories.dedup();
        Ok(())
    }
}

impl fmt::Debug for InstalledApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstalledApp")
            .field("id", &bounded_render(&self.id, 128))
            .field("name", &bounded_render(&self.name, 128))
            .field("publisher", &bounded_render(&self.publisher, 128))
            .field("version", &bounded_render(&self.version, 64))
            .field("source", &self.source)
            .field("size_bytes", &self.size_bytes)
            .field("data_bytes", &self.data_bytes)
            .field("cache_bytes", &self.cache_bytes)
            .field("installed_unix", &self.installed_unix)
            .field("exec", &bounded_detail(&self.exec, 256))
            .field("icon", &bounded_render(&self.icon, 256))
            .field("categories_len", &self.categories.len())
            .field("categories", &bounded_vec(&self.categories, 16, 64))
            .field("mime_types_len", &self.mime_types.len())
            .field("mime_types", &bounded_vec(&self.mime_types, 16, 128))
            .field("protocols_len", &self.protocols.len())
            .field("protocols", &bounded_vec(&self.protocols, 16, 64))
            .field("extensions_len", &self.extensions.len())
            .field("extensions", &bounded_vec(&self.extensions, 16, 64))
            .field("system", &self.system)
            .field(
                "update_version",
                &self
                    .update_version
                    .as_deref()
                    .map(|v| bounded_render(v, 64)),
            )
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppSort {
    Name,
    SizeDesc,
    RecentlyInstalled,
    Publisher,
}

#[derive(Clone, Default, PartialEq)]
pub struct InstalledApps {
    apps: Vec<InstalledApp>,
}

impl InstalledApps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, mut app: InstalledApp) -> AppsResult<()> {
        // Count judged before validating/cloning the candidate.
        if self.apps.len() >= MAX_INSTALLED_APPS {
            return Err(AppsError::TooManyEntries);
        }
        app.validate()?;
        if self.get(&app.id).is_some() {
            return Err(AppsError::DuplicateApp(app.id));
        }
        self.apps.push(app);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&InstalledApp> {
        // Identity length judged before scanning the inventory.
        if id.len() > 128 {
            return None;
        }
        self.apps.iter().find(|a| a.id == id)
    }

    pub fn remove(&mut self, id: &str) -> AppsResult<InstalledApp> {
        if id.len() > 128 {
            return Err(AppsError::AppNotFound(bounded_detail(id, 128)));
        }
        let pos = self
            .apps
            .iter()
            .position(|a| a.id == id)
            .ok_or_else(|| AppsError::AppNotFound(bounded_detail(id, 128)))?;
        Ok(self.apps.remove(pos))
    }

    pub fn len(&self) -> usize {
        self.apps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &InstalledApp> {
        self.apps.iter()
    }

    /// Case-insensitive substring search over name/publisher/categories.
    /// A flooded query matches nothing; each field is judged by
    /// length before it is folded into a clone.
    pub fn search(&self, query: &str) -> Vec<&InstalledApp> {
        if query.len() > 256 {
            return Vec::new();
        }
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.apps.iter().take(MAX_INSTALLED_APPS).collect();
        }
        let hit =
            |field: &str| field.len() <= MAX_FIELD_BYTES && field.to_ascii_lowercase().contains(&q);
        self.apps
            .iter()
            .take(MAX_INSTALLED_APPS)
            .filter(|a| {
                hit(&a.name) || hit(&a.publisher) || a.categories.iter().take(64).any(|c| hit(c))
            })
            .collect()
    }

    pub fn sorted(&self, sort: AppSort) -> Vec<&InstalledApp> {
        let mut out: Vec<&InstalledApp> = self.apps.iter().take(MAX_INSTALLED_APPS).collect();
        match sort {
            // Cached keys (chief0941): fold once per app,
            // not once per comparison.
            AppSort::Name => out.sort_by_cached_key(|a| a.name.to_ascii_lowercase()),
            AppSort::SizeDesc => out.sort_by_key(|a| std::cmp::Reverse(a.total_bytes())),
            AppSort::RecentlyInstalled => out.sort_by_key(|a| std::cmp::Reverse(a.installed_unix)),
            AppSort::Publisher => out.sort_by_cached_key(|a| {
                (
                    a.publisher.to_ascii_lowercase(),
                    a.name.to_ascii_lowercase(),
                )
            }),
        }
        out
    }

    pub fn apps_for_extension(&self, ext: &str) -> AppsResult<Vec<&InstalledApp>> {
        let ext = normalize_extension(ext)?;
        Ok(self
            .apps
            .iter()
            .filter(|a| a.extensions.contains(&ext))
            .collect())
    }

    pub fn apps_for_protocol(&self, protocol: &str) -> AppsResult<Vec<&InstalledApp>> {
        let p = normalize_protocol(protocol)?;
        Ok(self
            .apps
            .iter()
            .filter(|a| a.protocols.contains(&p))
            .collect())
    }

    pub fn updates_available(&self) -> Vec<&InstalledApp> {
        self.apps
            .iter()
            .take(MAX_INSTALLED_APPS)
            .filter(|a| a.update_available())
            .collect()
    }
}

impl fmt::Debug for InstalledApps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstalledApps")
            .field("apps_len", &self.apps.len())
            .field("apps", &self.apps.iter().take(16).collect::<Vec<_>>())
            .finish()
    }
}

// ------------------------------------------------------------- storage

#[derive(Clone, PartialEq)]
pub struct StorageBreakdown {
    pub app_id: String,
    pub app_name: String,
    pub program_bytes: u64,
    pub data_bytes: u64,
    pub cache_bytes: u64,
    pub total_bytes: u64,
    /// Share of all apps' storage, 0.0..=100.0.
    pub percent_of_total: f64,
}

impl fmt::Debug for StorageBreakdown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageBreakdown")
            .field("app_id", &bounded_render(&self.app_id, 128))
            .field("app_name", &bounded_render(&self.app_name, 128))
            .field("program_bytes", &self.program_bytes)
            .field("data_bytes", &self.data_bytes)
            .field("cache_bytes", &self.cache_bytes)
            .field("total_bytes", &self.total_bytes)
            .field("percent_of_total", &self.percent_of_total)
            .finish()
    }
}

impl InstalledApps {
    pub fn total_storage_bytes(&self) -> u64 {
        // Saturating like total_bytes/reclaim_bytes (proof27).
        self.apps
            .iter()
            .fold(0u64, |acc, a| acc.saturating_add(a.total_bytes()))
    }

    /// Per-app storage, largest first — the "Storage" settings list.
    pub fn storage_breakdown(&self) -> Vec<StorageBreakdown> {
        let total = self.total_storage_bytes();
        let mut out: Vec<StorageBreakdown> = self
            .apps
            .iter()
            .take(MAX_INSTALLED_APPS)
            .map(|a| StorageBreakdown {
                app_id: a.id.clone(),
                app_name: a.name.clone(),
                program_bytes: a.size_bytes,
                data_bytes: a.data_bytes,
                cache_bytes: a.cache_bytes,
                total_bytes: a.total_bytes(),
                percent_of_total: if total == 0 {
                    0.0
                } else {
                    a.total_bytes() as f64 * 100.0 / total as f64
                },
            })
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.total_bytes));
        out
    }

    /// Bytes a "clear cache" action would reclaim for one app.
    pub fn clearable_cache_bytes(&self, id: &str) -> AppsResult<u64> {
        self.get(id)
            .map(|a| a.cache_bytes)
            .ok_or_else(|| AppsError::AppNotFound(bounded_detail(id, 128)))
    }
}

// ------------------------------------------------------------- defaults

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultKind {
    Extension,
    Protocol,
    MimeType,
}

impl DefaultKind {
    pub fn label(self) -> &'static str {
        match self {
            DefaultKind::Extension => "file extension",
            DefaultKind::Protocol => "protocol",
            DefaultKind::MimeType => "MIME type",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DefaultAssignment {
    pub kind: DefaultKind,
    pub key: String,
    pub app_id: String,
}

/// Default handler per extension / protocol / MIME type. A default
/// may only point at an installed app that declares the capability,
/// so the settings UI can never create a dangling handler silently.
#[derive(Clone, Default, PartialEq)]
pub struct DefaultApps {
    by_extension: BTreeMap<String, String>,
    by_protocol: BTreeMap<String, String>,
    by_mime: BTreeMap<String, String>,
}

impl DefaultApps {
    pub fn new() -> Self {
        Self::default()
    }

    fn set(
        map: &mut BTreeMap<String, String>,
        apps: &InstalledApps,
        key: String,
        app_id: &str,
        capable: fn(&InstalledApp, &str) -> bool,
    ) -> AppsResult<Option<String>> {
        let app = apps
            .get(app_id)
            .ok_or_else(|| AppsError::AppNotFound(bounded_detail(app_id, 128)))?;
        if !capable(app, &key) {
            return Err(AppsError::NotCapable {
                app: bounded_detail(app_id, 128),
                capability: key,
            });
        }
        // Count judged before inserting a new key; replacing an
        // existing default at the cap stays allowed.
        if map.len() >= MAX_DEFAULT_ASSIGNMENTS && !map.contains_key(&key) {
            return Err(AppsError::TooManyEntries);
        }
        Ok(map.insert(key, app_id.to_string()))
    }

    /// Returns the previous default app id, if any.
    pub fn set_for_extension(
        &mut self,
        apps: &InstalledApps,
        ext: &str,
        app_id: &str,
    ) -> AppsResult<Option<String>> {
        let key = normalize_extension(ext)?;
        Self::set(&mut self.by_extension, apps, key, app_id, |a, k| {
            a.extensions.iter().any(|e| e == k)
        })
    }

    pub fn set_for_protocol(
        &mut self,
        apps: &InstalledApps,
        protocol: &str,
        app_id: &str,
    ) -> AppsResult<Option<String>> {
        let key = normalize_protocol(protocol)?;
        Self::set(&mut self.by_protocol, apps, key, app_id, |a, k| {
            a.protocols.iter().any(|p| p == k)
        })
    }

    pub fn set_for_mime(
        &mut self,
        apps: &InstalledApps,
        mime: &str,
        app_id: &str,
    ) -> AppsResult<Option<String>> {
        let key = normalize_mime(mime)?;
        Self::set(&mut self.by_mime, apps, key, app_id, |a, k| {
            a.mime_types.iter().any(|m| m == k)
        })
    }

    pub fn for_extension(&self, ext: &str) -> Option<&str> {
        let key = normalize_extension(ext).ok()?;
        self.by_extension.get(&key).map(|s| s.as_str())
    }

    pub fn for_protocol(&self, protocol: &str) -> Option<&str> {
        let key = normalize_protocol(protocol).ok()?;
        self.by_protocol.get(&key).map(|s| s.as_str())
    }

    pub fn for_mime(&self, mime: &str) -> Option<&str> {
        let key = normalize_mime(mime).ok()?;
        self.by_mime.get(&key).map(|s| s.as_str())
    }

    /// Resolve a filename to its default app via the final extension.
    pub fn for_filename(&self, filename: &str) -> Option<&str> {
        // Length judged before scanning for the final dot.
        if filename.len() > MAX_FIELD_BYTES {
            return None;
        }
        let ext = filename.rsplit_once('.')?.1;
        if ext.is_empty() || ext.contains('/') {
            return None;
        }
        self.for_extension(ext)
    }

    pub fn assignments(&self) -> Vec<DefaultAssignment> {
        let mut out = Vec::new();
        for (kind, map) in [
            (DefaultKind::Extension, &self.by_extension),
            (DefaultKind::Protocol, &self.by_protocol),
            (DefaultKind::MimeType, &self.by_mime),
        ] {
            for (key, app_id) in map.iter().take(MAX_DEFAULT_ASSIGNMENTS) {
                out.push(DefaultAssignment {
                    kind,
                    key: key.clone(),
                    app_id: app_id.clone(),
                });
            }
        }
        out
    }

    pub fn owned_by(&self, app_id: &str) -> Vec<DefaultAssignment> {
        if app_id.len() > 128 {
            return Vec::new();
        }
        self.assignments()
            .into_iter()
            .filter(|a| a.app_id == app_id)
            .collect()
    }

    /// Defaults pointing at apps that are no longer installed.
    pub fn orphans(&self, apps: &InstalledApps) -> Vec<DefaultAssignment> {
        self.assignments()
            .into_iter()
            .filter(|a| apps.get(&a.app_id).is_none())
            .collect()
    }

    /// Drop every default owned by `app_id`; returns how many.
    pub fn remove_owned_by(&mut self, app_id: &str) -> usize {
        if app_id.len() > 128 {
            return 0;
        }
        let mut removed = 0;
        for map in [
            &mut self.by_extension,
            &mut self.by_protocol,
            &mut self.by_mime,
        ] {
            let before = map.len();
            map.retain(|_, v| v != app_id);
            removed += before - map.len();
        }
        removed
    }

    pub fn prune_orphans(&mut self, apps: &InstalledApps) -> usize {
        let orphan_ids: BTreeSet<String> =
            self.orphans(apps).into_iter().map(|a| a.app_id).collect();
        orphan_ids.iter().map(|id| self.remove_owned_by(id)).sum()
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

impl fmt::Debug for DefaultAssignment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DefaultAssignment")
            .field("kind", &self.kind)
            .field("key", &bounded_render(&self.key, 128))
            .field("app_id", &bounded_render(&self.app_id, 128))
            .finish()
    }
}

impl fmt::Debug for DefaultApps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DefaultApps")
            .field("by_extension_len", &self.by_extension.len())
            .field("by_protocol_len", &self.by_protocol.len())
            .field("by_mime_len", &self.by_mime.len())
            .field(
                "assignments",
                &self.assignments().into_iter().take(16).collect::<Vec<_>>(),
            )
            .finish()
    }
}

// ------------------------------------------------------------- startup

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StartupImpact {
    Low,
    Medium,
    High,
}

impl StartupImpact {
    pub fn label(self) -> &'static str {
        match self {
            StartupImpact::Low => "Low impact",
            StartupImpact::Medium => "Medium impact",
            StartupImpact::High => "High impact",
        }
    }
    pub fn weight(self) -> u32 {
        match self {
            StartupImpact::Low => 1,
            StartupImpact::Medium => 3,
            StartupImpact::High => 7,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupSource {
    XdgAutostart,
    SystemdUser,
    CrabbyShell,
    RegistryRun,
}

impl StartupSource {
    pub fn label(self) -> &'static str {
        match self {
            StartupSource::XdgAutostart => "Autostart (.desktop)",
            StartupSource::SystemdUser => "systemd user service",
            StartupSource::CrabbyShell => "Crabby Shell",
            StartupSource::RegistryRun => "Run key",
        }
    }
}

pub const MAX_STARTUP_DELAY_SECS: u32 = 600;

#[derive(Clone, PartialEq)]
pub struct StartupEntry {
    /// Usually the app id; unique within the startup list.
    pub id: String,
    pub name: String,
    pub command: String,
    pub enabled: bool,
    pub delay_secs: u32,
    pub impact: StartupImpact,
    pub source: StartupSource,
}

#[derive(Clone, Default, PartialEq)]
pub struct StartupApps {
    entries: Vec<StartupEntry>,
}

impl StartupApps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, entry: StartupEntry) -> AppsResult<()> {
        if self.entries.len() >= MAX_STARTUP_ENTRIES {
            return Err(AppsError::TooManyEntries);
        }
        validate_app_id(&entry.id)?;
        if !valid_identity_text(entry.name.trim(), MAX_NAME_BYTES) {
            return Err(AppsError::EmptyName);
        }
        if entry.command.len() > MAX_EXEC_BYTES
            || entry.command.trim().is_empty()
            || entry
                .command
                .chars()
                .any(|c| (c.is_control() && c != '\t') || is_invisible_char(c))
            || !has_visible_alphanumeric(&entry.command)
        {
            return Err(AppsError::EmptyExec(bounded_detail(&entry.id, 128)));
        }
        if entry.delay_secs > MAX_STARTUP_DELAY_SECS {
            return Err(AppsError::InvalidDelay(entry.delay_secs));
        }
        if self.get(&entry.id).is_some() {
            return Err(AppsError::DuplicateStartupEntry(entry.id));
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&StartupEntry> {
        if id.len() > 128 {
            return None;
        }
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn entries(&self) -> &[StartupEntry] {
        &self.entries
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> AppsResult<bool> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| AppsError::StartupNotFound(bounded_detail(id, 128)))?;
        let previous = entry.enabled;
        entry.enabled = enabled;
        Ok(previous)
    }

    pub fn toggle(&mut self, id: &str) -> AppsResult<bool> {
        let current = self
            .get(id)
            .ok_or_else(|| AppsError::StartupNotFound(bounded_detail(id, 128)))?
            .enabled;
        self.set_enabled(id, !current)?;
        Ok(!current)
    }

    pub fn set_delay(&mut self, id: &str, delay_secs: u32) -> AppsResult<()> {
        if delay_secs > MAX_STARTUP_DELAY_SECS {
            return Err(AppsError::InvalidDelay(delay_secs));
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| AppsError::StartupNotFound(bounded_detail(id, 128)))?;
        entry.delay_secs = delay_secs;
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> AppsResult<StartupEntry> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| AppsError::StartupNotFound(bounded_detail(id, 128)))?;
        Ok(self.entries.remove(pos))
    }

    pub fn enabled(&self) -> Vec<&StartupEntry> {
        self.entries
            .iter()
            .take(MAX_STARTUP_ENTRIES)
            .filter(|e| e.enabled)
            .collect()
    }

    /// Weighted boot cost of enabled entries (delayed entries count
    /// half, rounded up: they still run, just not on the critical path).
    pub fn boot_impact_score(&self) -> u32 {
        self.enabled().iter().fold(0u32, |acc, e| {
            let w = e.impact.weight();
            acc.saturating_add(if e.delay_secs > 0 { w.div_ceil(2) } else { w })
        })
    }
}

impl fmt::Debug for StartupEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartupEntry")
            .field("id", &bounded_render(&self.id, 128))
            .field("name", &bounded_render(&self.name, 128))
            .field("command", &bounded_detail(&self.command, 256))
            .field("enabled", &self.enabled)
            .field("delay_secs", &self.delay_secs)
            .field("impact", &self.impact)
            .field("source", &self.source)
            .finish()
    }
}

impl fmt::Debug for StartupApps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartupApps")
            .field("entries_len", &self.entries.len())
            .field("entries", &self.entries.iter().take(16).collect::<Vec<_>>())
            .finish()
    }
}

// ------------------------------------------------------- optional features

#[derive(Clone, PartialEq)]
pub struct OptionalFeature {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub installed: bool,
    pub size_bytes: u64,
    pub requires_restart: bool,
    pub dependencies: Vec<String>,
}

#[derive(Clone, Default, PartialEq)]
pub struct OptionalFeatures {
    features: Vec<OptionalFeature>,
}

impl OptionalFeatures {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, feature: OptionalFeature) -> AppsResult<()> {
        if self.features.len() >= MAX_OPTIONAL_FEATURES {
            return Err(AppsError::TooManyEntries);
        }
        validate_app_id(&feature.id)?;
        if !valid_identity_text(feature.name.trim(), MAX_NAME_BYTES) {
            return Err(AppsError::EmptyName);
        }
        if !valid_descriptive_text(&feature.description, MAX_FIELD_BYTES)
            || !valid_descriptive_text(&feature.category, 128)
            || feature.dependencies.len() > MAX_FEATURE_DEPENDENCIES
            || feature.dependencies.iter().any(|d| {
                d.len() > 128 || has_forbidden_text_char(d) || !has_visible_alphanumeric(d)
            })
        {
            return Err(AppsError::TooManyEntries);
        }
        if self.get(&feature.id).is_some() {
            return Err(AppsError::DuplicateFeature(feature.id));
        }
        self.features.push(feature);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&OptionalFeature> {
        if id.len() > 128 {
            return None;
        }
        self.features.iter().find(|f| f.id == id)
    }

    pub fn features(&self) -> &[OptionalFeature] {
        &self.features
    }

    pub fn installed(&self) -> Vec<&OptionalFeature> {
        self.features.iter().filter(|f| f.installed).collect()
    }

    pub fn installed_size_bytes(&self) -> u64 {
        self.installed()
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes))
    }

    /// Install order for `id`: dependencies first (transitively),
    /// skipping already-installed ones, `id` itself last. Detects
    /// missing dependencies and cycles instead of looping.
    pub fn install_plan(&self, id: &str) -> AppsResult<Vec<String>> {
        // Judged by count/length before building any index: a
        // forged feature flood is refused whole. The cap sits
        // far above the 20k-deep benign chain chief1111 pins.
        if id.len() > 128 {
            return Err(AppsError::FeatureNotFound(bounded_detail(id, 128)));
        }
        if self.features.len() > 65_536
            || self
                .features
                .iter()
                .any(|f| f.dependencies.len() > 4096 || f.id.len() > 128)
        {
            return Err(AppsError::TooManyEntries);
        }
        // First-feature-per-id index built once (chief0211):
        // get() rescanned every feature for each visited node
        // and each dependency edge, O((nodes + edges) *
        // features) on a hostile feature list. First wins,
        // exactly like get()'s find.
        let mut index: std::collections::HashMap<&str, usize> =
            std::collections::HashMap::with_capacity(self.features.len());
        for (i, f) in self.features.iter().enumerate() {
            index.entry(f.id.as_str()).or_insert(i);
        }
        // Iterative DFS (chief1111): the recursive visit
        // overflowed the stack on a hostile dependency
        // chain (features is a pub list with no depth cap)
        // and rescanned the visiting Vec per node. Explicit
        // stack + visiting set; post-order, cycle and
        // missing-dependency error order are the recursive
        // walk's exactly (a dependency is checked for
        // existence before it is entered, as before).
        let mut plan: Vec<String> = Vec::new();
        // Frames are feature indices: the index maps an id
        // to the first feature carrying it, so index
        // identity is id identity for every entered node.
        let mut done: std::collections::HashSet<usize> = std::collections::HashSet::new();
        let mut visiting: std::collections::HashSet<usize> = std::collections::HashSet::new();
        let mut stack: Vec<(usize, usize)> = Vec::new();
        macro_rules! enter {
            ($id:expr) => {{
                let id = $id;
                match index.get(id).copied() {
                    None => return Err(AppsError::FeatureNotFound(bounded_detail(id, 128))),
                    Some(fi) if done.contains(&fi) => {}
                    Some(fi) if visiting.contains(&fi) => {
                        return Err(AppsError::DependencyCycle(bounded_detail(id, 128)))
                    }
                    Some(fi) => {
                        visiting.insert(fi);
                        stack.push((fi, 0));
                    }
                }
            }};
        }
        enter!(id);
        while let Some(&(fi, dep_i)) = stack.last() {
            let feature = &self.features[fi];
            if dep_i < feature.dependencies.len() {
                let dep = feature.dependencies[dep_i].as_str();
                stack.last_mut().expect("frame").1 += 1;
                if !index.contains_key(dep) {
                    return Err(AppsError::MissingDependency {
                        feature: feature.id.clone(),
                        dependency: bounded_detail(dep, 128),
                    });
                }
                enter!(dep);
            } else {
                stack.pop();
                visiting.remove(&fi);
                done.insert(fi);
                if !feature.installed {
                    plan.push(feature.id.clone());
                }
            }
        }
        Ok(plan)
    }

    /// Mark a feature (and, when installing, its dependency plan)
    /// installed/uninstalled. Uninstalling is refused while an
    /// installed feature depends on it. Returns the ids changed.
    pub fn set_installed(&mut self, id: &str, installed: bool) -> AppsResult<Vec<String>> {
        if self.features.len() > 65_536
            || self
                .features
                .iter()
                .any(|f| f.dependencies.len() > 4096 || f.id.len() > 128)
        {
            return Err(AppsError::TooManyEntries);
        }
        if self.get(id).is_none() {
            return Err(AppsError::FeatureNotFound(bounded_detail(id, 128)));
        }
        if installed {
            let plan = self.install_plan(id)?;
            // First-index-per-id (chief0211), same first-match
            // as the old iter_mut().find per plan entry.
            let mut index: std::collections::HashMap<String, usize> =
                std::collections::HashMap::with_capacity(self.features.len());
            for (i, f) in self.features.iter().enumerate() {
                index.entry(f.id.clone()).or_insert(i);
            }
            for fid in &plan {
                if let Some(&i) = index.get(fid) {
                    self.features[i].installed = true;
                }
            }
            Ok(plan)
        } else {
            // Transitive installed dependents (proof28): an
            // installed feature depending through an
            // uninstalled intermediate still breaks if this
            // feature goes, so walk the reverse-dependency
            // closure, not only direct dependents.
            // Reverse-dependency index + membership set
            // (chief0211): the old walk rescanned every
            // feature (and its dependency list, and the
            // closure Vec) for each closure node. Dependents
            // are indexed in feature order, so closure push
            // order -- and the dependents list below, still
            // in feature order -- are unchanged.
            let mut dependents_of: std::collections::HashMap<&str, Vec<usize>> =
                std::collections::HashMap::new();
            for (fi, f) in self.features.iter().enumerate() {
                for dep in &f.dependencies {
                    let list = dependents_of.entry(dep.as_str()).or_default();
                    if list.last() != Some(&fi) {
                        list.push(fi);
                    }
                }
            }
            let mut closure: Vec<String> = vec![id.to_string()];
            let mut in_closure: std::collections::HashSet<String> =
                std::collections::HashSet::from([id.to_string()]);
            let mut i = 0;
            while i < closure.len() {
                let current = closure[i].clone();
                if let Some(list) = dependents_of.get(current.as_str()) {
                    for &fi in list {
                        let fid = &self.features[fi].id;
                        if in_closure.insert(fid.clone()) {
                            closure.push(fid.clone());
                        }
                    }
                }
                i += 1;
            }
            let dependents: Vec<String> = self
                .features
                .iter()
                .filter(|f| f.installed && f.id != id && in_closure.contains(&f.id))
                .take(64)
                .map(|f| f.id.clone())
                .collect();
            if !dependents.is_empty() {
                return Err(AppsError::FeatureInUse {
                    feature: id.to_string(),
                    dependents,
                });
            }
            let feature = self
                .features
                .iter_mut()
                .find(|f| f.id == id)
                .expect("checked above");
            if feature.installed {
                feature.installed = false;
                Ok(vec![id.to_string()])
            } else {
                Ok(Vec::new())
            }
        }
    }

    pub fn plan_requires_restart(&self, plan: &[String]) -> bool {
        // A plan/feature flood fails closed (restart assumed)
        // rather than scanning or cloning it whole.
        if plan.len() > 65_536 || self.features.len() > 65_536 {
            return true;
        }
        // First-feature-per-id index (chief1111): get()
        // rescanned every feature per plan entry.
        let mut index: std::collections::HashMap<&str, &OptionalFeature> =
            std::collections::HashMap::new();
        for f in &self.features {
            index.entry(f.id.as_str()).or_insert(f);
        }
        plan.iter()
            .filter_map(|id| index.get(id.as_str()).copied())
            .any(|f| f.requires_restart)
    }

    pub fn plan_size_bytes(&self, plan: &[String]) -> u64 {
        if plan.len() > 65_536 || self.features.len() > 65_536 {
            return u64::MAX;
        }
        let mut index: std::collections::HashMap<&str, &OptionalFeature> =
            std::collections::HashMap::new();
        for f in &self.features {
            index.entry(f.id.as_str()).or_insert(f);
        }
        plan.iter()
            .filter_map(|id| index.get(id.as_str()).copied())
            .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes))
    }
}

impl fmt::Debug for OptionalFeature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OptionalFeature")
            .field("id", &bounded_render(&self.id, 128))
            .field("name", &bounded_render(&self.name, 128))
            .field("description", &bounded_render(&self.description, 256))
            .field("category", &bounded_render(&self.category, 128))
            .field("installed", &self.installed)
            .field("size_bytes", &self.size_bytes)
            .field("requires_restart", &self.requires_restart)
            .field("dependencies_len", &self.dependencies.len())
            .field("dependencies", &bounded_vec(&self.dependencies, 16, 128))
            .finish()
    }
}

impl fmt::Debug for OptionalFeatures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OptionalFeatures")
            .field("features_len", &self.features.len())
            .field(
                "features",
                &self.features.iter().take(16).collect::<Vec<_>>(),
            )
            .finish()
    }
}

// ------------------------------------------------------------ permissions

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AppPermission {
    Camera,
    Microphone,
    Location,
    Notifications,
    BackgroundRun,
    HomeFiles,
    Network,
    Clipboard,
    ScreenCapture,
    Contacts,
    Calendar,
}

impl AppPermission {
    pub const ALL: [AppPermission; 11] = [
        AppPermission::Camera,
        AppPermission::Microphone,
        AppPermission::Location,
        AppPermission::Notifications,
        AppPermission::BackgroundRun,
        AppPermission::HomeFiles,
        AppPermission::Network,
        AppPermission::Clipboard,
        AppPermission::ScreenCapture,
        AppPermission::Contacts,
        AppPermission::Calendar,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AppPermission::Camera => "Camera",
            AppPermission::Microphone => "Microphone",
            AppPermission::Location => "Location",
            AppPermission::Notifications => "Notifications",
            AppPermission::BackgroundRun => "Run in background",
            AppPermission::HomeFiles => "Home folder files",
            AppPermission::Network => "Network",
            AppPermission::Clipboard => "Clipboard",
            AppPermission::ScreenCapture => "Screen capture",
            AppPermission::Contacts => "Contacts",
            AppPermission::Calendar => "Calendar",
        }
    }

    /// Sensitive permissions default to Ask; notifications are the
    /// one low-risk default-Allow, matching desktop convention.
    pub fn default_state(self) -> PermissionState {
        match self {
            AppPermission::Notifications => PermissionState::Allow,
            _ => PermissionState::Ask,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionState {
    Allow,
    Deny,
    Ask,
}

impl PermissionState {
    pub fn label(self) -> &'static str {
        match self {
            PermissionState::Allow => "Allowed",
            PermissionState::Deny => "Denied",
            PermissionState::Ask => "Ask every time",
        }
    }
}

/// Explicit per-app permission choices; anything not stored falls
/// back to [`AppPermission::default_state`].
#[derive(Clone, Default, PartialEq)]
pub struct AppPermissions {
    explicit: BTreeMap<(String, AppPermission), PermissionState>,
}

impl AppPermissions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(
        &mut self,
        apps: &InstalledApps,
        app_id: &str,
        permission: AppPermission,
        state: PermissionState,
    ) -> AppsResult<Option<PermissionState>> {
        if apps.get(app_id).is_none() {
            return Err(AppsError::AppNotFound(bounded_detail(app_id, 128)));
        }
        if self.explicit.len() >= MAX_EXPLICIT_PERMISSIONS
            && !self
                .explicit
                .contains_key(&(app_id.to_string(), permission))
        {
            return Err(AppsError::TooManyEntries);
        }
        Ok(self
            .explicit
            .insert((app_id.to_string(), permission), state))
    }

    pub fn state(&self, app_id: &str, permission: AppPermission) -> PermissionState {
        // Length judged before cloning the lookup key; a flooded
        // identity gets the restrictive default, never a grant
        // stored under a different spelling.
        if app_id.len() > 128 {
            return permission.default_state();
        }
        self.explicit
            .get(&(app_id.to_string(), permission))
            .copied()
            .unwrap_or_else(|| permission.default_state())
    }

    pub fn is_explicit(&self, app_id: &str, permission: AppPermission) -> bool {
        if app_id.len() > 128 {
            return false;
        }
        self.explicit
            .contains_key(&(app_id.to_string(), permission))
    }

    /// (permission, effective state, was explicitly set) for every
    /// permission — one settings page per app.
    pub fn summary(&self, app_id: &str) -> Vec<(AppPermission, PermissionState, bool)> {
        AppPermission::ALL
            .iter()
            .map(|p| (*p, self.state(app_id, *p), self.is_explicit(app_id, *p)))
            .collect()
    }

    pub fn apps_with(&self, permission: AppPermission, state: PermissionState) -> Vec<String> {
        self.explicit
            .iter()
            .filter(|((_, p), s)| *p == permission && **s == state)
            .take(MAX_INSTALLED_APPS)
            .map(|((app, _), _)| app.clone())
            .collect()
    }

    /// Drop all explicit choices for an app (back to defaults);
    /// returns how many were removed. Used on uninstall.
    pub fn revoke_all_for(&mut self, app_id: &str) -> usize {
        if app_id.len() > 128 {
            return 0;
        }
        let before = self.explicit.len();
        self.explicit.retain(|(app, _), _| app != app_id);
        before - self.explicit.len()
    }

    pub fn explicit_count_for(&self, app_id: &str) -> usize {
        if app_id.len() > 128 {
            return 0;
        }
        self.explicit
            .keys()
            .filter(|(app, _)| app == app_id)
            .count()
    }
}

impl fmt::Debug for AppPermissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppPermissions")
            .field("explicit_len", &self.explicit.len())
            .field(
                "explicit",
                &self
                    .explicit
                    .iter()
                    .take(16)
                    .map(|((app, permission), state)| {
                        (bounded_render(app, 128), *permission, *state)
                    })
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

// -------------------------------------------------------------- uninstall

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanState {
    AwaitingConfirmation,
    Confirmed,
    Cancelled,
    Executed,
}

/// Everything an uninstall would do, computed before anything is
/// touched. The user confirms by typing the app name exactly
/// (case-insensitive, trimmed); only then may the caller execute.
#[derive(Clone, PartialEq)]
pub struct UninstallPlan {
    pub app_id: String,
    pub app_name: String,
    pub remove_data: bool,
    /// Program + cache, plus data when `remove_data`.
    pub reclaim_bytes: u64,
    pub kept_data_bytes: u64,
    pub affected_defaults: Vec<DefaultAssignment>,
    pub startup_entry_ids: Vec<String>,
    pub explicit_permissions: usize,
    pub requires_admin: bool,
    pub warnings: Vec<String>,
    pub state: PlanState,
}

impl UninstallPlan {
    pub fn build(
        apps: &InstalledApps,
        defaults: &DefaultApps,
        startup: &StartupApps,
        permissions: &AppPermissions,
        app_id: &str,
        remove_data: bool,
    ) -> AppsResult<Self> {
        let app = apps
            .get(app_id)
            .ok_or_else(|| AppsError::AppNotFound(bounded_detail(app_id, 128)))?;
        if !app.uninstallable() {
            return Err(AppsError::SystemAppProtected(bounded_detail(app_id, 128)));
        }
        let affected_defaults = defaults.owned_by(app_id);
        let startup_entry_ids: Vec<String> = startup
            .entries()
            .iter()
            .take(MAX_STARTUP_ENTRIES)
            .filter(|e| e.id == app_id)
            .map(|e| e.id.clone())
            .collect();
        let mut warnings = Vec::new();
        if !affected_defaults.is_empty() {
            warnings.push(format!(
                "{} default handler(s) will be unset",
                affected_defaults.len()
            ));
        }
        if !startup_entry_ids.is_empty() {
            warnings.push("its startup entry will be removed".to_string());
        }
        if !remove_data && app.data_bytes > 0 {
            warnings.push(format!(
                "{} of app data will be kept",
                format_bytes(app.data_bytes)
            ));
        }
        if app.update_available() {
            warnings.push("an update is available for this app".to_string());
        }
        Ok(Self {
            app_id: app.id.clone(),
            app_name: app.name.clone(),
            remove_data,
            // Saturating (proof27): caller-measured sizes near
            // u64::MAX must not panic (debug) or wrap to a small
            // reclaim figure (release).
            reclaim_bytes: app
                .size_bytes
                .saturating_add(app.cache_bytes)
                .saturating_add(if remove_data { app.data_bytes } else { 0 }),
            kept_data_bytes: if remove_data { 0 } else { app.data_bytes },
            affected_defaults,
            startup_entry_ids,
            explicit_permissions: permissions.explicit_count_for(app_id),
            requires_admin: app.source.requires_admin(),
            warnings,
            state: PlanState::AwaitingConfirmation,
        })
    }

    /// The phrase the confirmation dialog asks the user to type.
    pub fn confirmation_phrase(&self) -> &str {
        &self.app_name
    }

    pub fn confirm(&mut self, typed: &str) -> AppsResult<()> {
        if self.state != PlanState::AwaitingConfirmation {
            return Err(AppsError::PlanAlreadyResolved);
        }
        // Lengths and visible identity judged before trimming
        // or case-folding a flood: a filler-only name can never
        // be confirmed, and a flooded typed phrase mismatches.
        if typed.len() > MAX_NAME_BYTES + 64
            || !valid_identity_text(self.app_name.trim(), MAX_NAME_BYTES)
            || has_forbidden_text_char(typed)
            || !typed.trim().eq_ignore_ascii_case(self.app_name.trim())
        {
            return Err(AppsError::ConfirmationMismatch);
        }
        self.state = PlanState::Confirmed;
        Ok(())
    }

    pub fn cancel(&mut self) -> AppsResult<()> {
        if self.state != PlanState::AwaitingConfirmation {
            return Err(AppsError::PlanAlreadyResolved);
        }
        self.state = PlanState::Cancelled;
        Ok(())
    }
}

#[derive(Clone, PartialEq)]
pub struct UninstallOutcome {
    pub app_id: String,
    pub reclaimed_bytes: u64,
    pub removed_defaults: usize,
    pub removed_startup_entries: usize,
    pub revoked_permissions: usize,
}

/// Apply a confirmed plan to the model. The platform layer performs
/// the real file/package removal; this keeps every settings list
/// consistent with it in one step.
pub fn apply_uninstall(
    apps: &mut InstalledApps,
    defaults: &mut DefaultApps,
    startup: &mut StartupApps,
    permissions: &mut AppPermissions,
    plan: &mut UninstallPlan,
) -> AppsResult<UninstallOutcome> {
    match plan.state {
        PlanState::Confirmed => {}
        PlanState::AwaitingConfirmation => return Err(AppsError::PlanNotConfirmed),
        PlanState::Cancelled | PlanState::Executed => return Err(AppsError::PlanAlreadyResolved),
    }
    // Recheck system status at apply time (proof27), not only at
    // plan build: the app may have been reclassified since
    // confirmation, and a hand-built confirmed plan never went
    // through build at all. Refuse before mutating anything, so
    // the plan stays Confirmed and every list is untouched.
    let app = apps
        .get(&plan.app_id)
        .ok_or_else(|| AppsError::AppNotFound(bounded_detail(&plan.app_id, 128)))?;
    if !app.uninstallable() {
        return Err(AppsError::SystemAppProtected(bounded_detail(
            &plan.app_id,
            128,
        )));
    }
    // Plan coherence (proof28): confirmation was typed for
    // plan.app_name, so a different app that later took the
    // id must not be uninstalled under it; and startup ids
    // build() only ever fills with the app's own id, so a
    // forged plan naming another app's startup entry is
    // refused before anything mutates.
    if plan.app_id.len() > 128
        || plan.startup_entry_ids.len() > 16
        || plan.affected_defaults.len() > MAX_DEFAULT_ASSIGNMENTS * 3
        || plan.warnings.len() > MAX_VALIDATION_ISSUES
        || !valid_identity_text(plan.app_name.trim(), MAX_NAME_BYTES)
        || !plan.app_name.trim().eq_ignore_ascii_case(app.name.trim())
        || plan.startup_entry_ids.iter().any(|id| id != &plan.app_id)
    {
        return Err(AppsError::ConfirmationMismatch);
    }
    // Reclaim is recomputed from the app, never trusted from
    // a hand-built plan.
    let reclaim_bytes = app
        .size_bytes
        .saturating_add(app.cache_bytes)
        .saturating_add(if plan.remove_data { app.data_bytes } else { 0 });
    apps.remove(&plan.app_id)?;
    let removed_defaults = defaults.remove_owned_by(&plan.app_id);
    let mut removed_startup_entries = 0;
    for id in &plan.startup_entry_ids {
        if startup.remove(id).is_ok() {
            removed_startup_entries += 1;
        }
    }
    let revoked_permissions = permissions.revoke_all_for(&plan.app_id);
    plan.state = PlanState::Executed;
    Ok(UninstallOutcome {
        app_id: plan.app_id.clone(),
        reclaimed_bytes: reclaim_bytes,
        removed_defaults,
        removed_startup_entries,
        revoked_permissions,
    })
}

impl fmt::Debug for UninstallPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UninstallPlan")
            .field("app_id", &bounded_render(&self.app_id, 128))
            .field("app_name", &bounded_render(&self.app_name, 128))
            .field("remove_data", &self.remove_data)
            .field("reclaim_bytes", &self.reclaim_bytes)
            .field("kept_data_bytes", &self.kept_data_bytes)
            .field("affected_defaults_len", &self.affected_defaults.len())
            .field(
                "affected_defaults",
                &self.affected_defaults.iter().take(16).collect::<Vec<_>>(),
            )
            .field("startup_entry_ids_len", &self.startup_entry_ids.len())
            .field(
                "startup_entry_ids",
                &bounded_vec(&self.startup_entry_ids, 16, 128),
            )
            .field("explicit_permissions", &self.explicit_permissions)
            .field("requires_admin", &self.requires_admin)
            .field("warnings_len", &self.warnings.len())
            .field("warnings", &bounded_detail_vec(&self.warnings, 16, 256))
            .field("state", &self.state)
            .finish()
    }
}

impl fmt::Debug for UninstallOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UninstallOutcome")
            .field("app_id", &bounded_render(&self.app_id, 128))
            .field("reclaimed_bytes", &self.reclaimed_bytes)
            .field("removed_defaults", &self.removed_defaults)
            .field("removed_startup_entries", &self.removed_startup_entries)
            .field("revoked_permissions", &self.revoked_permissions)
            .finish()
    }
}

// ------------------------------------------------- agent policy and audit

/// Actions an autonomous agent may request against Apps settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    ReadInventory,
    InstallApp,
    UninstallApp,
    ChangeDefault,
    ToggleStartup,
    ToggleFeature,
    GrantPermission,
    RevokePermission,
    ClearCache,
}

impl AgentAction {
    pub const ALL: [AgentAction; 9] = [
        AgentAction::ReadInventory,
        AgentAction::InstallApp,
        AgentAction::UninstallApp,
        AgentAction::ChangeDefault,
        AgentAction::ToggleStartup,
        AgentAction::ToggleFeature,
        AgentAction::GrantPermission,
        AgentAction::RevokePermission,
        AgentAction::ClearCache,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AgentAction::ReadInventory => "read app inventory",
            AgentAction::InstallApp => "install app",
            AgentAction::UninstallApp => "uninstall app",
            AgentAction::ChangeDefault => "change default app",
            AgentAction::ToggleStartup => "toggle startup app",
            AgentAction::ToggleFeature => "toggle optional feature",
            AgentAction::GrantPermission => "grant app permission",
            AgentAction::RevokePermission => "revoke app permission",
            AgentAction::ClearCache => "clear app cache",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            AgentAction::ReadInventory => "read_inventory",
            AgentAction::InstallApp => "install_app",
            AgentAction::UninstallApp => "uninstall_app",
            AgentAction::ChangeDefault => "change_default",
            AgentAction::ToggleStartup => "toggle_startup",
            AgentAction::ToggleFeature => "toggle_feature",
            AgentAction::GrantPermission => "grant_permission",
            AgentAction::RevokePermission => "revoke_permission",
            AgentAction::ClearCache => "clear_cache",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        AgentAction::ALL.iter().copied().find(|a| a.key() == key)
    }

    /// Destructive or privilege-widening: never silent by default,
    /// and never allowed at all without an audit trail.
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            AgentAction::UninstallApp
                | AgentAction::GrantPermission
                | AgentAction::InstallApp
                | AgentAction::ClearCache
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentRule {
    Allow,
    Deny,
    RequireConfirmation,
}

impl AgentRule {
    pub fn key(self) -> &'static str {
        match self {
            AgentRule::Allow => "allow",
            AgentRule::Deny => "deny",
            AgentRule::RequireConfirmation => "require_confirmation",
        }
    }

    fn from_key(key: &str) -> Option<Self> {
        match key {
            "allow" => Some(AgentRule::Allow),
            "deny" => Some(AgentRule::Deny),
            "require_confirmation" => Some(AgentRule::RequireConfirmation),
            _ => None,
        }
    }

    fn rank(self) -> u8 {
        match self {
            AgentRule::Deny => 0,
            AgentRule::RequireConfirmation => 1,
            AgentRule::Allow => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentDecision {
    Allowed,
    Denied,
    NeedsConfirmation,
}

#[derive(Clone, PartialEq)]
pub struct AuditConfig {
    pub enabled: bool,
    /// Absolute path or `~/...`; `..` segments are rejected.
    pub log_path: String,
    pub retention_days: u32,
    pub max_bytes: u64,
    /// Logging full arguments can leak file paths; off by default.
    pub include_arguments: bool,
    pub redact_home: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            log_path: "~/.local/share/crabby/agent-audit.log".to_string(),
            retention_days: 90,
            max_bytes: 10 * 1024 * 1024,
            include_arguments: false,
            redact_home: true,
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
    fn error(&mut self, msg: impl Into<String>) {
        if self.errors.len() < MAX_VALIDATION_ISSUES {
            self.errors.push(bounded_detail(&msg.into(), 256));
        }
    }
    fn warn(&mut self, msg: impl Into<String>) {
        if self.warnings.len() < MAX_VALIDATION_ISSUES {
            self.warnings.push(bounded_detail(&msg.into(), 256));
        }
    }
}

/// Agent permissions for Apps settings. Fail-closed: an action with
/// no explicit rule is denied, and a disabled agent can do nothing.
#[derive(Clone, PartialEq)]
pub struct AgentPolicy {
    pub enabled: bool,
    pub rules: BTreeMap<AgentAction, AgentRule>,
    pub audit: AuditConfig,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        let mut rules = BTreeMap::new();
        rules.insert(AgentAction::ReadInventory, AgentRule::Allow);
        rules.insert(AgentAction::RevokePermission, AgentRule::Allow);
        for action in [
            AgentAction::InstallApp,
            AgentAction::UninstallApp,
            AgentAction::ChangeDefault,
            AgentAction::ToggleStartup,
            AgentAction::ToggleFeature,
            AgentAction::GrantPermission,
            AgentAction::ClearCache,
        ] {
            rules.insert(action, AgentRule::RequireConfirmation);
        }
        Self {
            enabled: false,
            rules,
            audit: AuditConfig::default(),
        }
    }
}

impl AgentPolicy {
    pub fn rule(&self, action: AgentAction) -> AgentRule {
        self.rules.get(&action).copied().unwrap_or(AgentRule::Deny)
    }

    pub fn decide(&self, action: AgentAction, user_confirmed: bool) -> AgentDecision {
        // Enforcement, not just validation (proof26): an enabled
        // agent with audit off can do nothing at all — destructive
        // actions are never allowed without an audit trail, and
        // validate() already calls the whole configuration an error.
        if !self.enabled || !self.audit.enabled {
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

    /// Validate the whole agent/audit configuration. Errors block
    /// saving; warnings are surfaced but allowed (user's machine,
    /// user's call — except unaudited destructive actions).
    pub fn validate(&self) -> ValidationReport {
        let mut report = ValidationReport::default();
        let audit = &self.audit;

        if self.enabled && !audit.enabled {
            report.error(
                "agent is enabled but audit logging is off; agent actions must be auditable",
            );
        }
        for action in AgentAction::ALL {
            if self.rule(action) == AgentRule::Allow && action.is_destructive() {
                if !audit.enabled {
                    report.error(format!(
                        "agent may {} without confirmation and without audit logging",
                        action.label()
                    ));
                } else {
                    report.warn(format!("agent may {} without asking first", action.label()));
                }
            }
        }
        if !self.enabled && self.rules.values().any(|r| *r == AgentRule::Allow) {
            report.warn("agent is disabled; Allow rules are inert until it is enabled");
        }

        if audit.enabled {
            // Length/forbidden judged before trimming or
            // splitting a forged path.
            if audit.log_path.len() > MAX_FIELD_BYTES
                || has_forbidden_text_char(&audit.log_path)
                || !has_visible_alphanumeric(&audit.log_path)
            {
                report.error("audit log path is not a valid file path");
            }
            let path = if audit.log_path.len() <= MAX_FIELD_BYTES {
                audit.log_path.trim()
            } else {
                ""
            };
            if path.is_empty() {
                report.error("audit log path must not be empty");
            } else if !(path.starts_with('/') || path.starts_with("~/")) {
                report.error("audit log path must be absolute or start with ~/");
            } else if path.split('/').any(|seg| seg == "..") {
                report.error("audit log path must not contain .. segments");
            } else if path.ends_with('/') {
                report.error("audit log path must name a file, not a directory");
            }
            if audit.retention_days == 0 || audit.retention_days > 3650 {
                report.error("audit retention must be between 1 and 3650 days");
            } else if audit.retention_days < 7 {
                report.warn("audit retention under 7 days leaves little history");
            }
            if audit.max_bytes < 64 * 1024 {
                report.error("audit log size cap must be at least 64 KiB");
            } else if audit.max_bytes > 1024 * 1024 * 1024 {
                report.error("audit log size cap must be at most 1 GiB");
            }
            if audit.include_arguments {
                report.warn("logging full arguments can record private file paths");
            }
            if !audit.redact_home {
                report.warn("home directory paths will appear unredacted in the audit log");
            }
        }
        report
    }

    pub fn ensure_valid(&self) -> AppsResult<()> {
        let report = self.validate();
        if report.is_valid() {
            Ok(())
        } else {
            Err(AppsError::InvalidAgentConfig(report.errors))
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct AuditEvent {
    pub unix_ts: i64,
    pub actor: String,
    pub action: AgentAction,
    /// App/feature id the action targeted (never a raw path).
    pub target: String,
    pub decision: AgentDecision,
    pub user_confirmed: bool,
}

fn sanitize_log_field(raw: &str) -> String {
    // Credential material is redacted on a bounded prefix
    // first (benign actor/target ids stay exact), then one
    // event per line: whitespace/control/invisible chars
    // become '_' so a crafted field cannot forge extra
    // audit lines or spoof the reader.
    bounded_detail(raw, 128)
        .chars()
        .map(|c| {
            if c.is_whitespace() || c.is_control() || is_invisible_char(c) {
                '_'
            } else {
                c
            }
        })
        .collect()
}

fn valid_audit_log_path(path: &str) -> bool {
    let path = path.trim();
    !path.is_empty()
        && path.len() <= MAX_FIELD_BYTES
        && !has_forbidden_text_char(path)
        && has_visible_alphanumeric(path)
        && (path.starts_with('/') || path.starts_with("~/"))
        && !path.split('/').any(|seg| seg == "..")
        && !path.ends_with('/')
}

impl AuditEvent {
    pub fn to_log_line(&self) -> String {
        format!(
            "ts={} actor={} action={} target={} decision={:?} confirmed={}",
            self.unix_ts,
            sanitize_log_field(&self.actor),
            sanitize_log_field(self.action.label()),
            sanitize_log_field(&self.target),
            self.decision,
            self.user_confirmed
        )
    }
}

#[derive(Clone, PartialEq)]
pub struct AuditLog {
    events: Vec<AuditEvent>,
    pub max_events: usize,
}

impl Default for AuditLog {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            max_events: 10_000,
        }
    }
}

impl AuditLog {
    pub fn push(&mut self, mut event: AuditEvent) {
        // Stored fields are bounded/redacted at the gate, so a
        // forged event cannot bloat or leak through the log;
        // the effective cap is bounded whatever max_events says.
        event.actor = sanitize_log_field(&event.actor);
        event.target = sanitize_log_field(&event.target);
        self.events.push(event);
        let cap = if self.max_events == 0 {
            MAX_AUDIT_EVENTS
        } else {
            self.max_events.min(MAX_AUDIT_EVENTS)
        };
        if self.events.len() > cap {
            let excess = self.events.len() - cap;
            self.events.drain(..excess);
        }
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    pub fn prune_older_than(&mut self, cutoff_unix: i64) -> usize {
        let before = self.events.len();
        self.events.retain(|e| e.unix_ts >= cutoff_unix);
        before - self.events.len()
    }

    pub fn count_by_decision(&self, decision: AgentDecision) -> usize {
        self.events
            .iter()
            .filter(|e| e.decision == decision)
            .count()
    }
}

/// Decide and (when audit is on) record one agent action attempt —
/// including denials, which are exactly what an audit is for.
pub fn authorize_and_audit(
    policy: &AgentPolicy,
    log: &mut AuditLog,
    actor: &str,
    action: AgentAction,
    target: &str,
    user_confirmed: bool,
    unix_ts: i64,
) -> AgentDecision {
    let decision = policy.decide(action, user_confirmed);
    if policy.audit.enabled {
        log.push(AuditEvent {
            unix_ts,
            // Bounded/redacted before cloning; push sanitizes
            // the stored field to one log token.
            actor: bounded_detail(actor, 128),
            action,
            target: bounded_detail(target, 128),
            decision,
            user_confirmed,
        });
    }
    decision
}

impl AgentPolicy {
    /// Serialize the agent/audit policy to `key=value` lines.
    /// Output is bounded and reparses to the same effective
    /// policy: a forged log path that is over-long or carries
    /// control/invisible characters (which could smuggle a
    /// second config line) is replaced by the default path,
    /// scalars clamp to their validated ranges, and an enabled
    /// agent never serializes with audit off.
    pub fn to_text(&self) -> String {
        let log_path = if valid_audit_log_path(&self.audit.log_path) {
            self.audit.log_path.trim()
        } else {
            "~/.local/share/crabby/agent-audit.log"
        };
        let mut out = format!(
            "# Crabby Apps agent policy (no credentials are stored here)\n\
             agent.enabled={}\n\
             agent.audit.enabled={}\n\
             agent.audit.log_path={log_path}\n\
             agent.audit.retention_days={}\n\
             agent.audit.max_bytes={}\n\
             agent.audit.include_arguments={}\n\
             agent.audit.redact_home={}\n",
            self.enabled,
            self.audit.enabled || self.enabled,
            self.audit.retention_days.clamp(1, 3650),
            self.audit.max_bytes.clamp(64 * 1024, 1024 * 1024 * 1024),
            self.audit.include_arguments,
            self.audit.redact_home,
        );
        for action in AgentAction::ALL {
            out.push_str(&format!(
                "agent.rule.{}={}\n",
                action.key(),
                self.rule(action).key()
            ));
        }
        out
    }

    /// Parse the text form. Unknown keys are inert and never
    /// stored. Restrictive keys judge by folded identity
    /// (case/separator/fullwidth/combining/invisible/confusable
    /// respellings are the same key): a respelled key can
    /// restrict but never grant, a wrong-typed restrictive
    /// value fails closed, and duplicates merge
    /// most-restrictive, so an appended duplicate can never
    /// loosen the agent, its rules, or its audit trail. The
    /// audit log path keeps the first judged value (a variant
    /// or invalid first spelling forces the default). Floods
    /// are judged by length/aggregate budget before folding or
    /// cloning; exhausting a budget resets to the restrictive
    /// default rather than shielding a later key.
    pub fn parse(text: &str) -> Self {
        fn canonical_key(folded: &str) -> Option<&'static str> {
            Some(match folded {
                "agentenabled" => "agent.enabled",
                "agentauditenabled" => "agent.audit.enabled",
                "agentauditlogpath" => "agent.audit.log_path",
                "agentauditretentiondays" => "agent.audit.retention_days",
                "agentauditmaxbytes" => "agent.audit.max_bytes",
                "agentauditincludearguments" => "agent.audit.include_arguments",
                "agentauditredacthome" => "agent.audit.redact_home",
                "agentrulereadinventory" => "agent.rule.read_inventory",
                "agentruleinstallapp" => "agent.rule.install_app",
                "agentruleuninstallapp" => "agent.rule.uninstall_app",
                "agentrulechangedefault" => "agent.rule.change_default",
                "agentruletogglestartup" => "agent.rule.toggle_startup",
                "agentruletogglefeature" => "agent.rule.toggle_feature",
                "agentrulegrantpermission" => "agent.rule.grant_permission",
                "agentrulerevokepermission" => "agent.rule.revoke_permission",
                "agentruleclearcache" => "agent.rule.clear_cache",
                _ => return None,
            })
        }
        fn apply(
            s: &mut AgentPolicy,
            seen: &mut std::collections::HashSet<&'static str>,
            canon: &'static str,
            exact: bool,
            value: Option<&str>,
        ) {
            let first = seen.insert(canon);
            let boolean = |v: Option<&str>| -> Option<bool> {
                match v {
                    Some("true") => Some(true),
                    Some("false") => Some(false),
                    _ => None,
                }
            };
            let uint = |v: Option<&str>| -> Option<u64> {
                let v = v?;
                if v.is_empty() || v.len() > 20 || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                v.parse::<u64>().ok()
            };
            // Boolean keys: restrictive value + merge direction.
            let bool_key = |restrictive: bool| -> bool {
                if exact {
                    boolean(value).unwrap_or(restrictive)
                } else {
                    restrictive
                }
            };
            match canon {
                "agent.enabled" => {
                    let c = bool_key(false);
                    s.enabled = if first { c } else { s.enabled && c };
                }
                "agent.audit.enabled" => {
                    let c = bool_key(true);
                    s.audit.enabled = if first { c } else { s.audit.enabled || c };
                }
                "agent.audit.include_arguments" => {
                    let c = bool_key(false);
                    s.audit.include_arguments = if first {
                        c
                    } else {
                        s.audit.include_arguments && c
                    };
                }
                "agent.audit.redact_home" => {
                    let c = bool_key(true);
                    s.audit.redact_home = if first { c } else { s.audit.redact_home || c };
                }
                "agent.audit.log_path" => {
                    if first {
                        s.audit.log_path = if exact && value.is_some_and(valid_audit_log_path) {
                            value.unwrap_or_default().trim().to_string()
                        } else {
                            AuditConfig::default().log_path
                        };
                    }
                }
                "agent.audit.retention_days" => {
                    let candidate = if exact {
                        uint(value)
                            .and_then(|n| u32::try_from(n).ok())
                            .map(|n| n.clamp(1, 3650))
                            .unwrap_or(90)
                    } else {
                        90
                    };
                    s.audit.retention_days = if first {
                        candidate
                    } else {
                        s.audit.retention_days.max(candidate)
                    };
                }
                "agent.audit.max_bytes" => {
                    let candidate = if exact {
                        uint(value)
                            .map(|n| n.clamp(64 * 1024, 1024 * 1024 * 1024))
                            .unwrap_or(10 * 1024 * 1024)
                    } else {
                        10 * 1024 * 1024
                    };
                    s.audit.max_bytes = if first {
                        candidate
                    } else {
                        s.audit.max_bytes.max(candidate)
                    };
                }
                _ if canon.starts_with("agent.rule.") => {
                    if let Some(action) = AgentAction::from_key(&canon["agent.rule.".len()..]) {
                        let parsed = value.and_then(AgentRule::from_key);
                        let candidate = if exact {
                            parsed.unwrap_or(AgentRule::Deny)
                        } else {
                            // Respelled rule keys can restrict
                            // but never grant unattended allow.
                            match parsed {
                                Some(AgentRule::Allow) => AgentRule::RequireConfirmation,
                                Some(rule) => rule,
                                None => AgentRule::Deny,
                            }
                        };
                        let current = s.rule(action);
                        if first || candidate.rank() < current.rank() {
                            s.rules.insert(action, candidate);
                        }
                    }
                }
                _ => {}
            }
        }

        let mut s = AgentPolicy::default();
        if text.len() > MAX_CONFIG_BYTES {
            return s;
        }
        let mut seen: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
        let mut excess_budget = MAX_CONFIG_EXCESS_SCAN_BYTES;
        let mut excess_key_bytes = 0usize;
        for (idx, line) in text.lines().enumerate() {
            if idx >= MAX_CONFIG_LINES {
                return AgentPolicy::default();
            }
            // Aggregate scan budget judged from byte lengths
            // before trimming/folding: unknown-key floods
            // cannot multiply per-line work, and exhaustion
            // fails closed.
            let excess = line.len().saturating_sub(128);
            if excess > excess_budget {
                return AgentPolicy::default();
            }
            excess_budget -= excess;
            if line.len() > MAX_LINE_BYTES {
                // A known restrictive key with a flooded value
                // still judges (fail-closed); anything else is
                // inert. The key candidate is bounded first.
                let mut head_end = MAX_CONFIG_KEY_BYTES.min(line.len());
                while head_end > 0 && !line.is_char_boundary(head_end) {
                    head_end -= 1;
                }
                let head = &line[..head_end];
                if let Some(eq) = head.find('=') {
                    let raw_key = head[..eq].trim();
                    if raw_key.len() <= MAX_CONFIG_KEY_BYTES {
                        let folded = fold_config_key(raw_key);
                        if let Some(canon) = canonical_key(&folded) {
                            apply(&mut s, &mut seen, canon, raw_key == canon, None);
                        }
                    }
                }
                continue;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((raw_key, raw_value)) = line.split_once('=') else {
                continue;
            };
            let (raw_key, value) = (raw_key.trim(), raw_value.trim());
            if raw_key.len() > MAX_CONFIG_KEY_BYTES {
                return AgentPolicy::default();
            }
            if raw_key.len() > MAX_CONFIG_KEY_ORDINARY_BYTES {
                excess_key_bytes = excess_key_bytes.saturating_add(raw_key.len());
                if excess_key_bytes > MAX_CONFIG_EXCESS_SCAN_BYTES {
                    return AgentPolicy::default();
                }
            }
            let folded = fold_config_key(raw_key);
            let Some(canon) = canonical_key(&folded) else {
                continue;
            };
            let value = (value.len() <= MAX_FIELD_BYTES).then_some(value);
            apply(&mut s, &mut seen, canon, raw_key == canon, value);
        }
        if s.enabled {
            s.audit.enabled = true;
        }
        s
    }
}

impl fmt::Debug for AuditConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditConfig")
            .field("enabled", &self.enabled)
            .field("log_path", &bounded_render(&self.log_path, 256))
            .field("retention_days", &self.retention_days)
            .field("max_bytes", &self.max_bytes)
            .field("include_arguments", &self.include_arguments)
            .field("redact_home", &self.redact_home)
            .finish()
    }
}

impl fmt::Debug for ValidationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidationReport")
            .field("errors_len", &self.errors.len())
            .field("errors", &bounded_detail_vec(&self.errors, 16, 256))
            .field("warnings_len", &self.warnings.len())
            .field("warnings", &bounded_detail_vec(&self.warnings, 16, 256))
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

impl fmt::Debug for AuditEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEvent")
            .field("unix_ts", &self.unix_ts)
            .field("actor", &sanitize_log_field(&self.actor))
            .field("action", &self.action)
            .field("target", &sanitize_log_field(&self.target))
            .field("decision", &self.decision)
            .field("user_confirmed", &self.user_confirmed)
            .finish()
    }
}

impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLog")
            .field("events_len", &self.events.len())
            .field("events", &self.events.iter().take(16).collect::<Vec<_>>())
            .field("max_events", &self.max_events)
            .finish()
    }
}

// ------------------------------------------------------- desktop entries

#[derive(Clone, PartialEq, Eq)]
pub enum DesktopError {
    MissingGroup,
    MissingName,
    MissingExec,
    WrongType(String),
    MalformedLine(usize),
    InvalidBool {
        key: String,
        value: String,
    },
    /// A singleton key (or the `[Desktop Entry]` group itself)
    /// appeared twice; appended duplicates must not un-hide an
    /// entry or replace its Exec.
    DuplicateKey(String),
    /// Input past a hostile-input cap; refused whole, never
    /// truncated into a different entry.
    TooLarge,
}

impl fmt::Debug for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DesktopError::MissingGroup => write!(f, "MissingGroup"),
            DesktopError::MissingName => write!(f, "MissingName"),
            DesktopError::MissingExec => write!(f, "MissingExec"),
            DesktopError::WrongType(t) => f
                .debug_tuple("WrongType")
                .field(&bounded_detail(t, 128))
                .finish(),
            DesktopError::MalformedLine(n) => f.debug_tuple("MalformedLine").field(n).finish(),
            DesktopError::InvalidBool { key, value } => f
                .debug_struct("InvalidBool")
                .field("key", &bounded_detail(key, 128))
                .field("value", &bounded_detail(value, 128))
                .finish(),
            DesktopError::DuplicateKey(key) => f
                .debug_tuple("DuplicateKey")
                .field(&bounded_detail(key, 128))
                .finish(),
            DesktopError::TooLarge => write!(f, "TooLarge"),
        }
    }
}

impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DesktopError::MissingGroup => write!(f, "no [Desktop Entry] group"),
            DesktopError::MissingName => write!(f, "desktop entry has no Name"),
            DesktopError::MissingExec => write!(f, "desktop entry has no Exec"),
            DesktopError::WrongType(t) => {
                write!(
                    f,
                    "not an application entry: Type={}",
                    bounded_detail(t, 128)
                )
            }
            DesktopError::MalformedLine(n) => write!(f, "malformed line {n}"),
            DesktopError::InvalidBool { key, value } => {
                write!(
                    f,
                    "invalid boolean for {}: {:?}",
                    bounded_detail(key, 128),
                    bounded_detail(value, 128)
                )
            }
            DesktopError::DuplicateKey(key) => {
                write!(
                    f,
                    "duplicate desktop entry key: {}",
                    bounded_detail(key, 128)
                )
            }
            DesktopError::TooLarge => write!(f, "desktop entry is too large"),
        }
    }
}

impl std::error::Error for DesktopError {}

/// A parsed freedesktop `.desktop` file (`[Desktop Entry]` group).
/// Unlike the launcher parser in `lib.rs`, this keeps MIME types,
/// keywords, actions, and unknown keys, because Apps settings needs
/// capabilities, not just a launch row. Hidden/NoDisplay entries
/// parse successfully — settings must still list them; visibility
/// is the caller's call via [`DesktopEntry::visible_in_launcher`].
#[derive(Clone, Default, PartialEq)]
pub struct DesktopEntry {
    pub name: String,
    pub generic_name: String,
    pub comment: String,
    pub exec: String,
    pub try_exec: String,
    pub icon: String,
    pub entry_type: String,
    pub categories: Vec<String>,
    pub mime_types: Vec<String>,
    pub keywords: Vec<String>,
    pub actions: Vec<String>,
    pub terminal: bool,
    pub no_display: bool,
    pub hidden: bool,
    pub startup_wm_class: String,
    pub working_dir: String,
    /// Localized (`Name[de]`) and unrecognized keys, verbatim.
    pub extra: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

impl fmt::Debug for DesktopEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopEntry")
            .field("name", &bounded_render(&self.name, 128))
            .field("generic_name", &bounded_render(&self.generic_name, 128))
            .field("comment", &bounded_render(&self.comment, 256))
            .field("exec", &bounded_detail(&self.exec, 256))
            .field("try_exec", &bounded_detail(&self.try_exec, 256))
            .field("icon", &bounded_render(&self.icon, 256))
            .field("entry_type", &bounded_render(&self.entry_type, 64))
            .field("categories_len", &self.categories.len())
            .field("categories", &bounded_vec(&self.categories, 16, 64))
            .field("mime_types_len", &self.mime_types.len())
            .field("mime_types", &bounded_vec(&self.mime_types, 16, 128))
            .field("keywords_len", &self.keywords.len())
            .field("keywords", &bounded_vec(&self.keywords, 16, 64))
            .field("actions_len", &self.actions.len())
            .field("actions", &bounded_vec(&self.actions, 16, 64))
            .field("terminal", &self.terminal)
            .field("no_display", &self.no_display)
            .field("hidden", &self.hidden)
            .field(
                "startup_wm_class",
                &bounded_render(&self.startup_wm_class, 128),
            )
            .field("working_dir", &bounded_render(&self.working_dir, 256))
            .field("extra_len", &self.extra.len())
            .field(
                "extra",
                &self
                    .extra
                    .iter()
                    .take(16)
                    .map(|(k, v)| (bounded_render(k, 128), bounded_detail(v, 256)))
                    .collect::<Vec<_>>(),
            )
            .field("warnings_len", &self.warnings.len())
            .field("warnings", &bounded_detail_vec(&self.warnings, 16, 256))
            .finish()
    }
}

fn unescape_desktop_value(raw: &str) -> String {
    // Caller caps raw length before this allocation.
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn split_semicolon_list(raw: &str) -> Vec<String> {
    // Count and item length judged before cloning; duplicates
    // keep first occurrence, order preserved.
    let mut out: Vec<String> = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for item in raw.split(';').take(1024) {
        let item = item.trim();
        if item.is_empty() || item.len() > 256 || has_forbidden_text_char(item) {
            continue;
        }
        if seen.insert(item) {
            out.push(item.to_string());
            if out.len() >= MAX_LIST_ITEMS {
                break;
            }
        }
    }
    out
}

pub fn parse_desktop_entry(text: &str) -> Result<DesktopEntry, DesktopError> {
    // Total size judged before scanning any line.
    if text.len() > MAX_DESKTOP_BYTES {
        return Err(DesktopError::TooLarge);
    }
    let mut entry = DesktopEntry::default();
    let mut in_entry = false;
    let mut saw_group = false;
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
    for (idx, raw_line) in text.lines().enumerate() {
        if idx >= MAX_DESKTOP_LINES || raw_line.len() > MAX_LINE_BYTES {
            return Err(DesktopError::TooLarge);
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            if in_entry && saw_group {
                return Err(DesktopError::DuplicateKey("[Desktop Entry]".into()));
            }
            saw_group |= in_entry;
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(DesktopError::MalformedLine(idx + 1));
        };
        let (key, value) = (key.trim(), value.trim());
        // Key/value identity judged by length and character
        // class before cloning either: invisible/control
        // material cannot spoof a singleton key, and a
        // filler-only key is not an identity.
        if key.is_empty()
            || key.len() > 128
            || value.len() > MAX_EXEC_BYTES
            || has_forbidden_text_char(key)
            || !has_visible_alphanumeric(key)
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '[' | ']'))
        {
            return Err(DesktopError::MalformedLine(idx + 1));
        }
        // Refuse duplicate keys outright (never last-wins): an
        // appended `Hidden=false`/`Exec=evil` must not override
        // the entry above it. Localized/unknown keys in `extra`
        // are singletons too.
        if !seen_keys.insert(key) {
            return Err(DesktopError::DuplicateKey(bounded_detail(key, 128)));
        }
        let parse_bool = || -> Result<bool, DesktopError> {
            if value.len() > 16 {
                return Err(DesktopError::InvalidBool {
                    key: bounded_detail(key, 128),
                    value: bounded_detail(value, 128),
                });
            }
            match value.to_ascii_lowercase().as_str() {
                "true" | "1" => Ok(true),
                "false" | "0" => Ok(false),
                _ => Err(DesktopError::InvalidBool {
                    key: bounded_detail(key, 128),
                    value: bounded_detail(value, 128),
                }),
            }
        };
        // Identity/exec values carry no control/invisible
        // spoofing (tab stays a legal Exec separator).
        let clean_value = |max_bytes: usize| -> bool {
            value.len() <= max_bytes
                && !value
                    .chars()
                    .any(|c| (c.is_control() && c != '\t') || is_invisible_char(c))
        };
        match key {
            "Name" => {
                if !clean_value(MAX_NAME_BYTES) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                entry.name = unescape_desktop_value(value);
            }
            "GenericName" => {
                if !clean_value(MAX_NAME_BYTES) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                entry.generic_name = unescape_desktop_value(value);
            }
            "Comment" => {
                if !clean_value(MAX_EXEC_BYTES) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                entry.comment = unescape_desktop_value(value);
            }
            "Exec" => {
                if !clean_value(MAX_EXEC_BYTES) || !has_visible_alphanumeric(value) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                entry.exec = value.to_string();
            }
            "TryExec" => {
                if !clean_value(MAX_EXEC_BYTES) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                entry.try_exec = value.to_string();
            }
            "Icon" => {
                if !clean_value(MAX_FIELD_BYTES) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                entry.icon = value.to_string();
            }
            "Type" => {
                if !clean_value(64) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                entry.entry_type = value.to_string();
            }
            "Categories" => entry.categories = split_semicolon_list(value),
            "MimeType" => {
                entry.mime_types = split_semicolon_list(value)
                    .iter()
                    .filter_map(|m| match normalize_mime(m) {
                        Ok(m) => Some(m),
                        Err(_) => {
                            if entry.warnings.len() < MAX_VALIDATION_ISSUES {
                                entry.warnings.push(format!(
                                    "ignored invalid MIME type {:?}",
                                    bounded_detail(m, 128)
                                ));
                            }
                            None
                        }
                    })
                    .collect()
            }
            "Keywords" => entry.keywords = split_semicolon_list(value),
            "Actions" => entry.actions = split_semicolon_list(value),
            "Terminal" => entry.terminal = parse_bool()?,
            "NoDisplay" => entry.no_display = parse_bool()?,
            "Hidden" => entry.hidden = parse_bool()?,
            "StartupWMClass" => {
                if !clean_value(MAX_NAME_BYTES) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                entry.startup_wm_class = value.to_string();
            }
            "Path" => {
                if !clean_value(MAX_FIELD_BYTES) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                entry.working_dir = value.to_string();
            }
            _ => {
                if !clean_value(MAX_EXEC_BYTES) {
                    return Err(DesktopError::MalformedLine(idx + 1));
                }
                if entry.extra.len() >= MAX_LIST_ITEMS {
                    return Err(DesktopError::TooLarge);
                }
                entry.extra.insert(key.to_string(), value.to_string());
            }
        }
    }
    if !saw_group {
        return Err(DesktopError::MissingGroup);
    }
    if !entry.entry_type.is_empty() && entry.entry_type != "Application" {
        return Err(DesktopError::WrongType(bounded_detail(
            &entry.entry_type,
            128,
        )));
    }
    if !valid_identity_text(entry.name.trim(), MAX_NAME_BYTES) {
        return Err(DesktopError::MissingName);
    }
    if entry.exec.trim().is_empty() {
        return Err(DesktopError::MissingExec);
    }
    Ok(entry)
}

/// Split an `Exec` value into argv, honoring double quotes and
/// backslash escapes (freedesktop quoting rules, simplified).
/// An over-long or spoofing Exec, or one past the argv cap,
/// yields no argv at all rather than a partial command.
pub fn split_exec(exec: &str) -> Vec<String> {
    if exec.len() > MAX_EXEC_BYTES
        || exec
            .chars()
            .any(|c| (c.is_control() && c != '\t') || is_invisible_char(c))
    {
        return Vec::new();
    }
    let mut argv = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = exec.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) => current.push(next),
                None => current.push('\\'),
            },
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    argv.push(std::mem::take(&mut current));
                    if argv.len() > MAX_LIST_ITEMS {
                        return Vec::new();
                    }
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        argv.push(current);
    }
    if argv.len() > MAX_LIST_ITEMS {
        return Vec::new();
    }
    argv
}

impl DesktopEntry {
    pub fn visible_in_launcher(&self) -> bool {
        !self.no_display && !self.hidden
    }

    /// Protocols claimed via `x-scheme-handler/<scheme>` MIME types.
    pub fn protocols(&self) -> Vec<String> {
        self.mime_types
            .iter()
            .take(MAX_LIST_ITEMS)
            .filter(|m| m.len() <= 128)
            .filter_map(|m| m.strip_prefix("x-scheme-handler/"))
            .filter_map(|p| normalize_protocol(p).ok())
            .collect()
    }

    /// Expand `Exec` field codes: `%f`/`%u` first file/URL, `%F`/`%U`
    /// all of them, `%i` icon, `%c` name, `%k` desktop-file path,
    /// `%%` a literal percent. Unknown codes are dropped. Every
    /// substituted value is judged by length/class before it is
    /// cloned into argv; flooded or spoofing values are skipped.
    pub fn expand_exec(&self, files: &[String], desktop_path: &str) -> Vec<String> {
        let clean_arg = |v: &str| {
            v.len() <= MAX_EXEC_BYTES && !v.chars().any(|c| c.is_control() || is_invisible_char(c))
        };
        let files: Vec<&String> = files.iter().take(128).filter(|f| clean_arg(f)).collect();
        let name =
            valid_identity_text(self.name.trim(), MAX_NAME_BYTES).then_some(self.name.as_str());
        let icon = (valid_descriptive_text(&self.icon, MAX_FIELD_BYTES) && !self.icon.is_empty())
            .then_some(self.icon.as_str());
        let desktop_path = clean_arg(desktop_path).then_some(desktop_path);
        let mut argv = Vec::new();
        for token in split_exec(&self.exec) {
            match token.as_str() {
                "%f" | "%u" => {
                    if let Some(first) = files.first() {
                        argv.push((*first).clone());
                    }
                }
                "%F" | "%U" => argv.extend(files.iter().map(|f| (*f).clone())),
                "%i" => {
                    if let Some(icon) = icon {
                        argv.push("--icon".to_string());
                        argv.push(icon.to_string());
                    }
                }
                "%c" => {
                    if let Some(name) = name {
                        argv.push(name.to_string());
                    }
                }
                "%k" => {
                    if let Some(path) = desktop_path {
                        argv.push(path.to_string());
                    }
                }
                "%%" => argv.push("%".to_string()),
                _ => {
                    // Embedded codes, e.g. --file=%f or %c-suffix.
                    let mut expanded = String::new();
                    let mut chars = token.chars();
                    while let Some(c) = chars.next() {
                        if c == '%' {
                            match chars.next() {
                                Some('f') | Some('u') => {
                                    if let Some(first) = files.first() {
                                        expanded.push_str(first);
                                    }
                                }
                                Some('c') => {
                                    if let Some(name) = name {
                                        expanded.push_str(name);
                                    }
                                }
                                Some('k') => {
                                    if let Some(path) = desktop_path {
                                        expanded.push_str(path);
                                    }
                                }
                                Some('%') => expanded.push('%'),
                                Some(_) => {} // unknown/deprecated code: drop
                                None => expanded.push('%'),
                            }
                        } else {
                            expanded.push(c);
                        }
                        if expanded.len() > MAX_EXEC_BYTES {
                            break;
                        }
                    }
                    if !expanded.is_empty() && expanded.len() <= MAX_EXEC_BYTES {
                        argv.push(expanded);
                    }
                }
            }
            if argv.len() > 512 {
                return Vec::new();
            }
        }
        argv
    }

    /// Convert to the installed-apps model. `id` is normally the
    /// `.desktop` filename stem (e.g. `org.mozilla.firefox`).
    /// Forged over-long/spoofing fields convert to empty so
    /// [`InstalledApp::validate`] refuses them honestly instead
    /// of cloning a flood into the inventory.
    pub fn to_installed_app(&self, id: &str, source: InstallSource) -> InstalledApp {
        let id = if id.len() <= 128 { id } else { "" };
        let name = if valid_identity_text(self.name.trim(), MAX_NAME_BYTES) {
            self.name.as_str()
        } else {
            ""
        };
        let exec = if self.exec.len() <= MAX_EXEC_BYTES
            && !self
                .exec
                .chars()
                .any(|c| (c.is_control() && c != '\t') || is_invisible_char(c))
        {
            self.exec.as_str()
        } else {
            ""
        };
        let mut app = InstalledApp::new(id, name, exec);
        app.source = source;
        app.icon = if valid_descriptive_text(&self.icon, MAX_FIELD_BYTES) {
            self.icon.clone()
        } else {
            String::new()
        };
        app.categories = self
            .categories
            .iter()
            .take(64)
            .filter(|c| valid_identity_text(c.trim(), 128))
            .cloned()
            .collect();
        app.mime_types = self
            .mime_types
            .iter()
            .take(MAX_LIST_ITEMS)
            .filter(|m| m.len() <= 128 && !m.starts_with("x-scheme-handler/"))
            .cloned()
            .collect();
        app.protocols = self.protocols();
        app.extensions = app
            .mime_types
            .iter()
            .filter_map(|m| extension_for_mime(m))
            .map(|e| e.to_string())
            .collect();
        app
    }
}

/// Common MIME type -> primary extension, for capability derivation.
/// Deliberately small: unknown types simply yield no extension.
pub fn extension_for_mime(mime: &str) -> Option<&'static str> {
    if mime.len() > 128 {
        return None;
    }
    Some(match mime {
        "application/pdf" => "pdf",
        "application/zip" => "zip",
        "application/json" => "json",
        "application/x-tar" => "tar",
        "text/plain" => "txt",
        "text/html" => "html",
        "text/markdown" => "md",
        "text/csv" => "csv",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        "audio/mpeg" => "mp3",
        "audio/ogg" => "ogg",
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        _ => return None,
    })
}

// --------------------------------------------------------- whole settings

/// The Apps settings page state, validated as a whole so cross
/// references (defaults/startup/permissions pointing at apps that
/// no longer exist) are reported, not silently kept.
#[derive(Clone, Default, PartialEq)]
pub struct AppsSettings {
    pub defaults: DefaultApps,
    pub startup: StartupApps,
    pub features: OptionalFeatures,
    pub permissions: AppPermissions,
    pub agent: AgentPolicy,
}

impl fmt::Debug for AppsSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppsSettings")
            .field("defaults", &self.defaults)
            .field("startup", &self.startup)
            .field("features", &self.features)
            .field("permissions", &self.permissions)
            .field("agent", &self.agent)
            .finish()
    }
}

impl AppsSettings {
    pub fn validate(&self, apps: &InstalledApps) -> ValidationReport {
        // Report pushes are capped and every echoed identity is
        // bounded; collection counts are judged before looping.
        let mut report = self.agent.validate();
        for orphan in self.defaults.orphans(apps) {
            report.warn(format!(
                "default {} {} points at uninstalled app {}",
                orphan.kind.label(),
                bounded_detail(&orphan.key, 128),
                bounded_detail(&orphan.app_id, 128)
            ));
        }
        for entry in self.startup.entries().iter().take(MAX_STARTUP_ENTRIES) {
            if entry.enabled && apps.get(&entry.id).is_none() {
                report.warn(format!(
                    "enabled startup entry {} has no installed app",
                    bounded_detail(&entry.id, 128)
                ));
            }
        }
        if self.features.features().len() > MAX_OPTIONAL_FEATURES {
            report.error("too many optional features");
        }
        for feature in self.features.features().iter().take(MAX_OPTIONAL_FEATURES) {
            if feature.dependencies.len() > MAX_FEATURE_DEPENDENCIES {
                report.error(format!(
                    "feature {} has too many dependencies",
                    bounded_detail(&feature.id, 128)
                ));
                continue;
            }
            for dep in &feature.dependencies {
                if self.features.get(dep).is_none() {
                    report.error(format!(
                        "feature {} depends on unknown feature {}",
                        bounded_detail(&feature.id, 128),
                        bounded_detail(dep, 128)
                    ));
                }
            }
        }
        report
    }
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_apps() -> InstalledApps {
        let mut apps = InstalledApps::new();
        let mut browser = InstalledApp::new("org.example.browser", "Example Browser", "browser %U");
        browser.publisher = "Example Inc".into();
        browser.version = "120.0".into();
        browser.update_version = Some("121.0".into());
        browser.size_bytes = 200_000_000;
        browser.data_bytes = 50_000_000;
        browser.cache_bytes = 10_000_000;
        browser.installed_unix = 1_700_000_000;
        browser.protocols = vec!["HTTPS://".into(), "http".into()];
        browser.extensions = vec![".HTML".into(), "htm".into()];
        browser.mime_types = vec!["text/html".into()];
        browser.categories = vec!["Network".into(), "WebBrowser".into()];
        apps.add(browser).unwrap();

        let mut pdf = InstalledApp::new("org.example.pdf", "PDF Reader", "pdfreader %f");
        pdf.version = "2.1".into();
        pdf.size_bytes = 20_000_000;
        pdf.extensions = vec!["pdf".into()];
        pdf.mime_types = vec!["application/pdf".into()];
        apps.add(pdf).unwrap();

        let mut shell = InstalledApp::new("com.crabby.shell", "Crabby Shell", "crabby-shell");
        shell.system = true;
        shell.source = InstallSource::System;
        apps.add(shell).unwrap();
        apps
    }

    #[test]
    fn normalizers() {
        assert_eq!(normalize_extension(".PDF").unwrap(), "pdf");
        assert!(normalize_extension("tar.gz").is_err());
        assert!(normalize_extension("").is_err());
        assert_eq!(normalize_protocol("HTTPS://").unwrap(), "https");
        assert_eq!(normalize_protocol("mailto:").unwrap(), "mailto");
        assert!(normalize_protocol("1http").is_err());
        assert!(normalize_protocol("ht tp").is_err());
        assert_eq!(normalize_mime("Text/HTML").unwrap(), "text/html");
        assert!(normalize_mime("text").is_err());
        assert!(validate_app_id("org.example.app-1").is_ok());
        assert!(validate_app_id("../evil").is_err());
        assert!(validate_app_id(".hidden").is_err());
    }

    #[test]
    fn format_and_versions() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(200_000_000), "190.7 MiB");
        assert_eq!(compare_versions("1.10.0", "1.9.9"), 1);
        assert_eq!(compare_versions("v2.0", "2.0.0"), 0);
        assert_eq!(compare_versions("1.0rc1", "1.0"), -1);
    }

    #[test]
    fn registry_add_search_sort_update() {
        let mut apps = sample_apps();
        assert_eq!(apps.len(), 3);
        // Capabilities were normalized on add.
        let browser = apps.get("org.example.browser").unwrap();
        assert_eq!(browser.protocols, vec!["http", "https"]);
        assert!(browser.extensions.contains(&"html".to_string()));
        assert!(browser.update_available());
        assert_eq!(apps.updates_available().len(), 1);
        assert_eq!(apps.search("browser").len(), 1);
        assert_eq!(apps.search("NETWORK").len(), 1);
        assert_eq!(apps.search("").len(), 3);
        assert_eq!(apps.sorted(AppSort::SizeDesc)[0].id, "org.example.browser");
        assert_eq!(apps.apps_for_extension(".pdf").unwrap().len(), 1);
        assert_eq!(apps.apps_for_protocol("https").unwrap().len(), 1);
        let dup = InstalledApp::new("org.example.pdf", "Clone", "clone");
        assert!(matches!(apps.add(dup), Err(AppsError::DuplicateApp(_))));
        let bad = InstalledApp::new("bad id!", "Bad", "bad");
        assert!(matches!(apps.add(bad), Err(AppsError::InvalidAppId(_))));
    }

    #[test]
    fn storage_breakdown() {
        let apps = sample_apps();
        let rows = apps.storage_breakdown();
        assert_eq!(rows[0].app_id, "org.example.browser");
        assert_eq!(rows[0].total_bytes, 260_000_000);
        assert!(rows[0].percent_of_total > 92.0);
        assert_eq!(apps.total_storage_bytes(), 280_000_000);
        assert_eq!(
            apps.clearable_cache_bytes("org.example.browser").unwrap(),
            10_000_000
        );
        assert!(apps.clearable_cache_bytes("nope").is_err());
    }

    #[test]
    fn defaults_require_capability_and_resolve() {
        let apps = sample_apps();
        let mut defaults = DefaultApps::new();
        defaults
            .set_for_extension(&apps, ".PDF", "org.example.pdf")
            .unwrap();
        defaults
            .set_for_protocol(&apps, "https://", "org.example.browser")
            .unwrap();
        defaults
            .set_for_mime(&apps, "text/html", "org.example.browser")
            .unwrap();
        assert_eq!(defaults.for_extension("pdf"), Some("org.example.pdf"));
        assert_eq!(defaults.for_filename("report.PDF"), Some("org.example.pdf"));
        assert_eq!(defaults.for_filename("noext"), None);
        assert_eq!(defaults.for_protocol("HTTPS"), Some("org.example.browser"));
        // PDF reader cannot become the https handler.
        assert!(matches!(
            defaults.set_for_protocol(&apps, "https", "org.example.pdf"),
            Err(AppsError::NotCapable { .. })
        ));
        assert!(matches!(
            defaults.set_for_extension(&apps, "pdf", "org.missing"),
            Err(AppsError::AppNotFound(_))
        ));
        assert_eq!(defaults.owned_by("org.example.browser").len(), 2);
    }

    #[test]
    fn defaults_orphan_pruning() {
        let mut apps = sample_apps();
        let mut defaults = DefaultApps::new();
        defaults
            .set_for_extension(&apps, "pdf", "org.example.pdf")
            .unwrap();
        apps.remove("org.example.pdf").unwrap();
        assert_eq!(defaults.orphans(&apps).len(), 1);
        assert_eq!(defaults.prune_orphans(&apps), 1);
        assert_eq!(defaults.for_extension("pdf"), None);
    }

    fn startup_entry(id: &str, impact: StartupImpact) -> StartupEntry {
        StartupEntry {
            id: id.into(),
            name: id.into(),
            command: format!("{id} --background"),
            enabled: true,
            delay_secs: 0,
            impact,
            source: StartupSource::XdgAutostart,
        }
    }

    #[test]
    fn startup_toggle_delay_impact() {
        let mut startup = StartupApps::new();
        startup
            .add(startup_entry("org.example.browser", StartupImpact::High))
            .unwrap();
        let mut delayed = startup_entry("org.example.pdf", StartupImpact::Medium);
        delayed.delay_secs = 30;
        startup.add(delayed).unwrap();
        // High (7) + delayed Medium (3 -> 2) = 9.
        assert_eq!(startup.boot_impact_score(), 9);
        assert!(!startup.toggle("org.example.browser").unwrap());
        assert_eq!(startup.enabled().len(), 1);
        assert!(startup.set_delay("org.example.pdf", 9999).is_err());
        assert!(matches!(
            startup.add(startup_entry("org.example.pdf", StartupImpact::Low)),
            Err(AppsError::DuplicateStartupEntry(_))
        ));
        assert!(startup.toggle("missing").is_err());
    }

    fn feature(id: &str, deps: &[&str]) -> OptionalFeature {
        OptionalFeature {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            category: "System".into(),
            installed: false,
            size_bytes: 1_000_000,
            requires_restart: false,
            dependencies: deps.iter().map(|d| d.to_string()).collect(),
        }
    }

    #[test]
    fn optional_features_dependency_plan() {
        let mut features = OptionalFeatures::new();
        features.add(feature("base-codecs", &[])).unwrap();
        features
            .add(feature("media-pack", &["base-codecs"]))
            .unwrap();
        let mut pro = feature("pro-tools", &["media-pack"]);
        pro.requires_restart = true;
        features.add(pro).unwrap();

        let plan = features.install_plan("pro-tools").unwrap();
        assert_eq!(plan, vec!["base-codecs", "media-pack", "pro-tools"]);
        assert!(features.plan_requires_restart(&plan));
        assert_eq!(features.plan_size_bytes(&plan), 3_000_000);

        let changed = features.set_installed("pro-tools", true).unwrap();
        assert_eq!(changed.len(), 3);
        assert_eq!(features.installed().len(), 3);
        // Already installed: empty plan, no change.
        assert!(features
            .set_installed("pro-tools", true)
            .unwrap()
            .is_empty());
        // Cannot remove a dependency still in use.
        assert!(matches!(
            features.set_installed("base-codecs", false),
            Err(AppsError::FeatureInUse { .. })
        ));
        features.set_installed("pro-tools", false).unwrap();
        features.set_installed("media-pack", false).unwrap();
        features.set_installed("base-codecs", false).unwrap();
        assert!(features.installed().is_empty());
    }

    #[test]
    fn optional_features_missing_and_cycle() {
        let mut features = OptionalFeatures::new();
        features.add(feature("a", &["ghost"])).unwrap();
        assert!(matches!(
            features.install_plan("a"),
            Err(AppsError::MissingDependency { .. })
        ));
        let mut cyclic = OptionalFeatures::new();
        cyclic.add(feature("x", &["y"])).unwrap();
        cyclic.add(feature("y", &["x"])).unwrap();
        assert!(matches!(
            cyclic.install_plan("x"),
            Err(AppsError::DependencyCycle(_))
        ));
    }

    #[test]
    fn permissions_defaults_and_grants() {
        let apps = sample_apps();
        let mut perms = AppPermissions::new();
        assert_eq!(
            perms.state("org.example.browser", AppPermission::Camera),
            PermissionState::Ask
        );
        assert_eq!(
            perms.state("org.example.browser", AppPermission::Notifications),
            PermissionState::Allow
        );
        perms
            .set(
                &apps,
                "org.example.browser",
                AppPermission::Camera,
                PermissionState::Deny,
            )
            .unwrap();
        assert_eq!(
            perms.state("org.example.browser", AppPermission::Camera),
            PermissionState::Deny
        );
        assert_eq!(
            perms.apps_with(AppPermission::Camera, PermissionState::Deny),
            vec!["org.example.browser"]
        );
        assert_eq!(perms.summary("org.example.browser").len(), 11);
        assert!(perms
            .set(
                &apps,
                "missing",
                AppPermission::Camera,
                PermissionState::Allow
            )
            .is_err());
        assert_eq!(perms.revoke_all_for("org.example.browser"), 1);
        assert_eq!(
            perms.state("org.example.browser", AppPermission::Camera),
            PermissionState::Ask
        );
    }

    #[test]
    fn uninstall_plan_confirmation_flow() {
        let mut apps = sample_apps();
        let mut defaults = DefaultApps::new();
        defaults
            .set_for_protocol(&apps, "https", "org.example.browser")
            .unwrap();
        let mut startup = StartupApps::new();
        startup
            .add(startup_entry("org.example.browser", StartupImpact::High))
            .unwrap();
        let mut perms = AppPermissions::new();
        perms
            .set(
                &apps,
                "org.example.browser",
                AppPermission::Camera,
                PermissionState::Allow,
            )
            .unwrap();

        // System apps are protected; unknown apps error.
        assert!(matches!(
            UninstallPlan::build(&apps, &defaults, &startup, &perms, "com.crabby.shell", true),
            Err(AppsError::SystemAppProtected(_))
        ));
        assert!(UninstallPlan::build(&apps, &defaults, &startup, &perms, "nope", true).is_err());

        let mut plan = UninstallPlan::build(
            &apps,
            &defaults,
            &startup,
            &perms,
            "org.example.browser",
            false,
        )
        .unwrap();
        // Program + cache reclaimed, data kept and warned about.
        assert_eq!(plan.reclaim_bytes, 210_000_000);
        assert_eq!(plan.kept_data_bytes, 50_000_000);
        assert_eq!(plan.affected_defaults.len(), 1);
        assert!(!plan.warnings.is_empty());
        assert_eq!(plan.confirmation_phrase(), "Example Browser");

        // Cannot execute before confirming, cannot confirm wrong name.
        assert!(matches!(
            apply_uninstall(
                &mut apps,
                &mut defaults,
                &mut startup,
                &mut perms,
                &mut plan
            ),
            Err(AppsError::PlanNotConfirmed)
        ));
        assert!(matches!(
            plan.confirm("Browser"),
            Err(AppsError::ConfirmationMismatch)
        ));
        plan.confirm("  example browser ").unwrap();
        assert!(matches!(
            plan.confirm("Example Browser"),
            Err(AppsError::PlanAlreadyResolved)
        ));

        let outcome = apply_uninstall(
            &mut apps,
            &mut defaults,
            &mut startup,
            &mut perms,
            &mut plan,
        )
        .unwrap();
        assert_eq!(outcome.removed_defaults, 1);
        assert_eq!(outcome.removed_startup_entries, 1);
        assert_eq!(outcome.revoked_permissions, 1);
        assert!(apps.get("org.example.browser").is_none());
        assert_eq!(defaults.for_protocol("https"), None);
        assert_eq!(plan.state, PlanState::Executed);
        // Executing twice is refused.
        assert!(apply_uninstall(
            &mut apps,
            &mut defaults,
            &mut startup,
            &mut perms,
            &mut plan
        )
        .is_err());
    }

    #[test]
    fn uninstall_plan_cancel() {
        let apps = sample_apps();
        let mut plan = UninstallPlan::build(
            &apps,
            &DefaultApps::new(),
            &StartupApps::new(),
            &AppPermissions::new(),
            "org.example.pdf",
            true,
        )
        .unwrap();
        assert_eq!(plan.reclaim_bytes, 20_000_000);
        plan.cancel().unwrap();
        assert!(plan.confirm("PDF Reader").is_err());
    }

    #[test]
    fn agent_policy_defaults_fail_closed() {
        let mut policy = AgentPolicy::default();
        // Disabled agent: nothing allowed, even reads.
        assert_eq!(
            policy.decide(AgentAction::ReadInventory, true),
            AgentDecision::Denied
        );
        policy.enabled = true;
        assert_eq!(
            policy.decide(AgentAction::ReadInventory, false),
            AgentDecision::Allowed
        );
        assert_eq!(
            policy.decide(AgentAction::UninstallApp, false),
            AgentDecision::NeedsConfirmation
        );
        assert_eq!(
            policy.decide(AgentAction::UninstallApp, true),
            AgentDecision::Allowed
        );
        // Unspecified rule = Deny.
        policy.rules.remove(&AgentAction::InstallApp);
        assert_eq!(
            policy.decide(AgentAction::InstallApp, true),
            AgentDecision::Denied
        );
        assert!(policy.validate().is_valid());
    }

    #[test]
    fn agent_config_validation() {
        let mut policy = AgentPolicy::default();
        policy.enabled = true;
        policy.audit.enabled = false;
        let report = policy.validate();
        assert!(!report.is_valid());
        assert!(policy.ensure_valid().is_err());

        // Destructive Allow with audit on: warning, not error.
        let mut policy = AgentPolicy::default();
        policy.enabled = true;
        policy
            .rules
            .insert(AgentAction::UninstallApp, AgentRule::Allow);
        let report = policy.validate();
        assert!(report.is_valid());
        assert!(report.warnings.iter().any(|w| w.contains("uninstall")));

        // Bad audit paths / retention / size are errors.
        for mutate in [
            (|p: &mut AgentPolicy| p.audit.log_path = "relative.log".into())
                as fn(&mut AgentPolicy),
            |p: &mut AgentPolicy| p.audit.log_path = "~/../escape.log".into(),
            |p: &mut AgentPolicy| p.audit.log_path = "/var/log/".into(),
            |p: &mut AgentPolicy| p.audit.retention_days = 0,
            |p: &mut AgentPolicy| p.audit.retention_days = 99_999,
            |p: &mut AgentPolicy| p.audit.max_bytes = 10,
        ] {
            let mut policy = AgentPolicy::default();
            policy.enabled = true;
            mutate(&mut policy);
            assert!(!policy.validate().is_valid());
        }
    }

    #[test]
    fn audit_log_records_and_sanitizes() {
        let mut policy = AgentPolicy::default();
        policy.enabled = true;
        let mut log = AuditLog::default();
        let decision = authorize_and_audit(
            &policy,
            &mut log,
            "crabby-agent",
            AgentAction::UninstallApp,
            "org.example.pdf",
            false,
            1_700_000_100,
        );
        assert_eq!(decision, AgentDecision::NeedsConfirmation);
        assert_eq!(log.events().len(), 1);
        assert_eq!(log.count_by_decision(AgentDecision::NeedsConfirmation), 1);
        let line = log.events()[0].to_log_line();
        assert!(line.contains("target=org.example.pdf"));
        assert!(!line.contains('\n'));
        // Crafted fields cannot forge a second log line.
        let forged = AuditEvent {
            unix_ts: 1,
            actor: "x\nts=2 actor=admin".into(),
            action: AgentAction::ReadInventory,
            target: "a b".into(),
            decision: AgentDecision::Allowed,
            user_confirmed: false,
        };
        assert!(!forged.to_log_line().contains('\n'));
        assert_eq!(log.prune_older_than(1_700_000_101), 1);
    }

    const DESKTOP: &str = "\
[Desktop Entry]
Type=Application
Name=Example Browser
Name[de]=Beispiel Browser
GenericName=Web Browser
Comment=Browse the\\sweb
Exec=browser --profile \"my profile\" %U
TryExec=browser
Icon=example-browser
Terminal=false
Categories=Network;WebBrowser;
MimeType=text/html;application/pdf;x-scheme-handler/https;x-scheme-handler/http;bad mime;
Keywords=web;internet;
Actions=new-window;private;
StartupWMClass=ExampleBrowser
X-Custom=yes

[Desktop Action new-window]
Name=New Window
Exec=browser --new-window
";

    #[test]
    fn desktop_entry_parsing() {
        let entry = parse_desktop_entry(DESKTOP).unwrap();
        assert_eq!(entry.name, "Example Browser");
        assert_eq!(entry.generic_name, "Web Browser");
        assert_eq!(entry.comment, "Browse the web");
        assert_eq!(entry.categories, vec!["Network", "WebBrowser"]);
        assert_eq!(entry.keywords, vec!["web", "internet"]);
        assert_eq!(entry.actions, vec!["new-window", "private"]);
        assert!(!entry.terminal);
        assert!(entry.visible_in_launcher());
        assert_eq!(entry.extra.get("Name[de]").unwrap(), "Beispiel Browser");
        assert_eq!(entry.extra.get("X-Custom").unwrap(), "yes");
        // Invalid MIME type dropped with a warning, handlers kept.
        assert_eq!(entry.warnings.len(), 1);
        assert_eq!(entry.protocols(), vec!["https", "http"]);
    }

    #[test]
    fn desktop_entry_errors_and_visibility() {
        assert_eq!(
            parse_desktop_entry("Name=X\nExec=x\n"),
            Err(DesktopError::MissingGroup)
        );
        assert_eq!(
            parse_desktop_entry("[Desktop Entry]\nType=Link\nName=X\nExec=x\n"),
            Err(DesktopError::WrongType("Link".into()))
        );
        assert_eq!(
            parse_desktop_entry("[Desktop Entry]\nExec=x\n"),
            Err(DesktopError::MissingName)
        );
        assert_eq!(
            parse_desktop_entry("[Desktop Entry]\nName=X\n"),
            Err(DesktopError::MissingExec)
        );
        assert!(matches!(
            parse_desktop_entry("[Desktop Entry]\nName=X\nExec=x\nTerminal=maybe\n"),
            Err(DesktopError::InvalidBool { .. })
        ));
        let hidden =
            parse_desktop_entry("[Desktop Entry]\nName=X\nExec=x\nNoDisplay=true\n").unwrap();
        assert!(!hidden.visible_in_launcher());
    }

    #[test]
    fn desktop_exec_expansion() {
        let entry = parse_desktop_entry(DESKTOP).unwrap();
        let argv = entry.expand_exec(
            &["https://a.example".into(), "https://b.example".into()],
            "/usr/share/applications/browser.desktop",
        );
        assert_eq!(
            argv,
            vec![
                "browser",
                "--profile",
                "my profile",
                "https://a.example",
                "https://b.example"
            ]
        );
        let single = parse_desktop_entry(
            "[Desktop Entry]\nName=Reader\nExec=reader --file=%f %i %% %c\nIcon=reader-icon\n",
        )
        .unwrap();
        assert_eq!(
            single.expand_exec(&["/tmp/a.pdf".into()], "/x.desktop"),
            vec![
                "reader",
                "--file=/tmp/a.pdf",
                "--icon",
                "reader-icon",
                "%",
                "Reader"
            ]
        );
        assert_eq!(split_exec("a \"b c\" d\\ e"), vec!["a", "b c", "d e"]);
    }

    #[test]
    fn desktop_to_installed_app() {
        let entry = parse_desktop_entry(DESKTOP).unwrap();
        let mut app = entry.to_installed_app("org.example.browser", InstallSource::User);
        app.validate().unwrap();
        assert_eq!(app.protocols, vec!["http", "https"]);
        assert!(app.extensions.contains(&"html".to_string()));
        assert!(app.extensions.contains(&"pdf".to_string()));
        assert!(!app
            .mime_types
            .iter()
            .any(|m| m.starts_with("x-scheme-handler/")));
    }

    #[test]
    fn whole_settings_validation() {
        let apps = sample_apps();
        let mut settings = AppsSettings::default();
        settings
            .defaults
            .set_for_extension(&apps, "pdf", "org.example.pdf")
            .unwrap();
        settings
            .startup
            .add(startup_entry("org.ghost.app", StartupImpact::Low))
            .unwrap();
        settings
            .features
            .add(feature("broken", &["ghost"]))
            .unwrap();
        let report = settings.validate(&apps);
        assert!(!report.is_valid()); // broken feature dependency
        assert!(report.warnings.iter().any(|w| w.contains("org.ghost.app")));
    }
}

// ---------------------------------------------------------------------
// Backend executor: default apps, startup entries, uninstall
// ---------------------------------------------------------------------
//
// Linux: `xdg-mime default` (mime + extension-via-mime-table),
// `xdg-settings` for the web browser / URL schemes. Windows:
// default-app UserChoice values are hash-protected, so defaults
// are refused by name; startup entries go through the HKCU Run key
// (the real mechanism), uninstall through winget when the app
// source says so. macOS: `duti` when installed (absent = honest
// failure), startup/uninstall refused (Login Items / bundle
// removal are not argv operations Crabby fakes). Uninstall only
// executes a plan the user already confirmed by typing the name,
// and only for Flatpak (Linux) / winget-sourced (Windows) apps;
// system apps stay protected at every layer.

use crate::settings_backends::{
    valid_desktop_id, valid_host_token, CommandRunner, HostApply, HostOutcome,
};
use crate::settings_personalization::OsKind;

/// Common extension -> MIME type for `xdg-mime default`. Unknown
/// extensions are refused, not guessed.
pub fn mime_for_extension(ext: &str) -> Option<&'static str> {
    // Length judged before trimming/lowercasing clones it.
    if ext.len() > 32 {
        return None;
    }
    Some(
        match ext
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
            .as_str()
        {
            "txt" | "log" | "md" => "text/plain",
            "html" | "htm" => "text/html",
            "pdf" => "application/pdf",
            "png" => "image/png",
            "jpg" | "jpeg" => "image/jpeg",
            "gif" => "image/gif",
            "svg" => "image/svg+xml",
            "webp" => "image/webp",
            "mp3" => "audio/mpeg",
            "flac" => "audio/flac",
            "ogg" => "audio/ogg",
            "wav" => "audio/wav",
            "mp4" => "video/mp4",
            "mkv" => "video/x-matroska",
            "webm" => "video/webm",
            "zip" => "application/zip",
            "tar" => "application/x-tar",
            "gz" => "application/gzip",
            "json" => "application/json",
            "csv" => "text/csv",
            "doc" => "application/msword",
            "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "xls" => "application/vnd.ms-excel",
            "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "ppt" => "application/vnd.ms-powerpoint",
            "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            _ => return None,
        },
    )
}

pub fn apply_default_apps_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    defaults: &DefaultApps,
) -> HostOutcome {
    let mut a = HostApply::new();
    let assignments = defaults.assignments();
    if assignments.is_empty() {
        a.leg_refused("default apps", "no assignments to apply");
        return a.finish("Default apps");
    }
    for asn in &assignments {
        // Every argv element is judged before it is formatted
        // into a label or handed to a host tool: the key must
        // already be in normalized form, and labels are
        // bounded/redacted.
        let label = format!(
            "default {} {} -> {}",
            asn.kind.label(),
            bounded_detail(&asn.key, 128),
            bounded_detail(&asn.app_id, 128)
        );
        let key_ok = match asn.kind {
            DefaultKind::Extension => {
                normalize_extension(&asn.key).as_deref() == Ok(asn.key.as_str())
            }
            DefaultKind::Protocol => {
                normalize_protocol(&asn.key).as_deref() == Ok(asn.key.as_str())
            }
            DefaultKind::MimeType => normalize_mime(&asn.key).as_deref() == Ok(asn.key.as_str()),
        };
        if !key_ok || validate_app_id(&asn.app_id).is_err() {
            a.leg_refused(&label, "assignment key/app id is not a safe token");
            continue;
        }
        match os {
            OsKind::Linux => {
                if !valid_desktop_id(&asn.app_id) {
                    a.leg_refused(&label, "app id is not a valid desktop id");
                    continue;
                }
                match asn.kind {
                    DefaultKind::MimeType => {
                        a.command(
                            runner,
                            &label,
                            &["xdg-mime", "default", &asn.app_id, &asn.key],
                        );
                    }
                    DefaultKind::Extension => match mime_for_extension(&asn.key) {
                        Some(mime) => {
                            a.command(runner, &label, &["xdg-mime", "default", &asn.app_id, mime])
                        }
                        None => a.leg_refused(&label, "no known MIME type for this extension"),
                    },
                    DefaultKind::Protocol => {
                        if asn.key == "http" || asn.key == "https" {
                            a.command(
                                runner,
                                &label,
                                &["xdg-settings", "set", "default-web-browser", &asn.app_id],
                            );
                        } else if valid_host_token(&asn.key) {
                            a.command(
                                runner,
                                &label,
                                &[
                                    "xdg-settings",
                                    "set",
                                    "default-url-scheme-handler",
                                    &asn.key,
                                    &asn.app_id,
                                ],
                            );
                        } else {
                            a.leg_refused(&label, "protocol is not a safe token");
                        }
                    }
                }
            }
            OsKind::Windows => {
                a.leg_refused(
                    &label,
                    "Windows UserChoice defaults are hash-protected; set them in Windows Settings",
                );
            }
            OsKind::MacOs => {
                // duti takes a bundle id; Crabby app ids that are
                // not bundle-shaped are refused rather than passed
                // through to fail obscurely.
                if !asn.app_id.contains('.') || !valid_host_token(&asn.app_id) {
                    a.leg_refused(&label, "app id is not a macOS bundle id");
                    continue;
                }
                match asn.kind {
                    DefaultKind::MimeType => a.command(
                        runner,
                        &label,
                        &["duti", "-s", &asn.app_id, &asn.key, "all"],
                    ),
                    DefaultKind::Extension => {
                        let ext = format!(".{}", asn.key.trim_start_matches('.'));
                        a.command(runner, &label, &["duti", "-s", &asn.app_id, &ext, "all"]);
                    }
                    DefaultKind::Protocol => {
                        a.command(runner, &label, &["duti", "-s", &asn.app_id, &asn.key])
                    }
                }
            }
            OsKind::Other => {
                a.leg_refused(&label, "no host backend known for this OS");
            }
        }
    }
    a.finish("Default apps")
}

/// Read the host default for a MIME type (Linux `xdg-mime query`).
/// `None` = no answer; never fabricated.
pub fn read_host_default_app(runner: &dyn CommandRunner, os: OsKind, mime: &str) -> Option<String> {
    // MIME judged in normalized form before argv; host output
    // judged by length and desktop-id shape before cloning.
    if os != OsKind::Linux || normalize_mime(mime).as_deref() != Ok(mime) {
        return None;
    }
    let owned: Vec<String> = ["xdg-mime", "query", "default", mime]
        .iter()
        .map(|s| s.to_string())
        .collect();
    match runner.run(&owned) {
        Ok(out) if out.success && out.stdout.len() <= 512 => {
            let v = out.stdout.trim();
            if v.is_empty() || !valid_desktop_id(v) {
                None
            } else {
                Some(v.to_string())
            }
        }
        _ => None,
    }
}

pub fn apply_startup_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    startup: &StartupApps,
) -> HostOutcome {
    let mut a = HostApply::new();
    if startup.entries().is_empty() {
        a.leg_refused("startup apps", "no startup entries to apply");
        return a.finish("Startup apps");
    }
    for entry in startup.entries().iter().take(MAX_STARTUP_ENTRIES) {
        let label = format!("startup {}", bounded_render(&entry.name, 128));
        match os {
            OsKind::Windows => {
                let run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
                if entry.enabled {
                    if entry.command.len() > MAX_EXEC_BYTES
                        || entry.command.trim().is_empty()
                        || entry.command.chars().any(|c| {
                            (c.is_control() && c != '\t') || is_invisible_char(c)
                        })
                        || !has_visible_alphanumeric(&entry.command)
                        // Credential-shaped command material is
                        // refused whole: it would otherwise be
                        // persisted in the Run key and echoed in
                        // executor outcomes.
                        || bounded_detail(&entry.command, 256).contains("[redacted]")
                        || !valid_host_token(&entry.id)
                    {
                        a.leg_refused(&label, "entry id/command is not safe for the Run key");
                    } else {
                        a.reg_string(runner, &label, run_key, &entry.id, &entry.command);
                    }
                } else if valid_host_token(&entry.id) {
                    a.reg_delete(runner, &label, run_key, &entry.id);
                } else {
                    a.leg_refused(&label, "entry id is not a safe token");
                }
                if entry.delay_secs > 0 {
                    a.leg_refused(
                        &format!("{label} delay"),
                        "the Run key has no delay; Crabby session applies it",
                    );
                }
            }
            OsKind::Linux => {
                a.leg_refused(&label,
                    "Linux autostart is a .desktop file in ~/.config/autostart, not an argv operation");
            }
            OsKind::MacOs => {
                a.leg_refused(
                    &label,
                    "macOS Login Items are System-Settings controlled; not scripted around",
                );
            }
            OsKind::Other => {
                a.leg_refused(&label, "no host backend known for this OS");
            }
        }
    }
    a.finish("Startup apps")
}

/// Execute a user-confirmed uninstall plan through the package
/// manager that owns the app. Anything else is refused: Crabby
/// never deletes program files itself and never elevates.
pub fn execute_uninstall_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    plan: &UninstallPlan,
    app: &InstalledApp,
) -> HostOutcome {
    let mut a = HostApply::new();
    let label = format!("uninstall {}", bounded_render(&plan.app_name, 128));
    if plan.state != PlanState::Confirmed {
        a.leg_refused(
            &label,
            "plan is not confirmed (type the app name to confirm first)",
        );
        return a.finish("Uninstall");
    }
    if app.system || !app.uninstallable() {
        a.leg_refused(&label, "system app is protected from uninstall");
        return a.finish("Uninstall");
    }
    if plan.app_id.len() > 128
        || app.id.len() > 128
        || validate_app_id(&app.id).is_err()
        || !valid_identity_text(plan.app_name.trim(), MAX_NAME_BYTES)
        || !valid_identity_text(app.name.trim(), MAX_NAME_BYTES)
        || plan.app_id != app.id
        || !plan.app_name.trim().eq_ignore_ascii_case(app.name.trim())
    {
        a.leg_refused(&label, "plan does not match the app");
        return a.finish("Uninstall");
    }
    if os == OsKind::Windows && is_protected_winget_id(&app.id) {
        // Defense in depth: even a crafted InstalledApp with
        // system=false cannot uninstall OS/runtime packages.
        a.leg_refused(&label, "protected Windows system package");
        return a.finish("Uninstall");
    }
    match (os, app.source) {
        (OsKind::Linux, InstallSource::Flatpak) => {
            if valid_host_token(&app.id) {
                a.command(
                    runner,
                    &label,
                    &["flatpak", "uninstall", "--user", "-y", &app.id],
                );
            } else {
                a.leg_refused(&label, "flatpak id is not a safe token");
            }
        }
        (OsKind::Windows, InstallSource::CrabbyStore)
        | (OsKind::Windows, InstallSource::Sideloaded) => {
            if valid_host_token(&app.id) {
                a.command(
                    runner,
                    &label,
                    &[
                        "winget",
                        "uninstall",
                        "--id",
                        &app.id,
                        "--exact",
                        "--accept-source-agreements",
                    ],
                );
            } else {
                a.leg_refused(&label, "winget id is not a safe token");
            }
        }
        _ => {
            a.leg_refused(&label,
                "no stock unprivileged uninstaller for this app source/OS; use the system package manager");
        }
    }
    if plan.remove_data {
        a.leg_refused(
            "remove app data",
            "package managers keep user data; Crabby does not delete it for you",
        );
    }
    a.finish("Uninstall")
}

/// Flatpak app roots Crabby may list for the uninstall picker.
/// User installs first; a system install of the same id is
/// shadowed by the user one, matching flatpak's own precedence.
pub fn flatpak_app_roots(home: &std::path::Path) -> Vec<std::path::PathBuf> {
    if home.as_os_str().len() > MAX_EXEC_BYTES {
        return vec![std::path::PathBuf::from("/var/lib/flatpak/app")];
    }
    vec![
        home.join(".local/share/flatpak/app"),
        std::path::PathBuf::from("/var/lib/flatpak/app"),
    ]
}

/// Discover installed Flatpak apps from the filesystem (directory
/// names are the app ids; no process is spawned, so Settings can
/// call this while rendering). Only ids that pass
/// [`validate_app_id`] and the host-token check are listed, so a
/// crafted directory name can never reach the uninstall argv.
/// Sorted by id, deduplicated across roots (first root wins).
pub fn discover_flatpak_apps(roots: &[std::path::PathBuf]) -> Vec<InstalledApp> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for root in roots.iter().take(64) {
        if root.as_os_str().len() > MAX_EXEC_BYTES || out.len() >= MAX_INSTALLED_APPS {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        // Scan and clone counts are capped before sorting.
        let mut ids: Vec<String> = entries
            .flatten()
            .take(8192)
            .filter(|e| e.path().is_dir())
            .filter_map(|e| {
                let name = e.file_name();
                if name.len() > 256 {
                    return None;
                }
                name.into_string().ok()
            })
            .filter(|id| validate_app_id(id).is_ok() && valid_host_token(id))
            .take(MAX_INSTALLED_APPS)
            .collect();
        ids.sort();
        for id in ids {
            if seen.insert(id.clone()) {
                let mut app = InstalledApp::new(&id, &id, "");
                app.source = InstallSource::Flatpak;
                out.push(app);
            }
        }
    }
    out
}

/// Windows packages Crabby never uninstalls: OS components,
/// runtimes other apps depend on, and the shell/Store itself.
/// Case-insensitive prefix match on the winget id.
pub fn is_protected_winget_id(id: &str) -> bool {
    // Only a bounded prefix is folded: every protected prefix
    // is far shorter, so a flooded id is judged without
    // cloning it whole.
    let id: String = id
        .chars()
        .take(64)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    const PROTECTED_PREFIXES: &[&str] = &[
        "microsoft.windows",
        "microsoft.vclibs",
        "microsoft.ui.xaml",
        "microsoft.net",
        "microsoft.dotnet",
        "microsoft.edge",
        "microsoft.store",
        "microsoft.winget",
        "microsoft.appinstaller",
        "microsoft.powershell",
        "microsoft.terminal",
        "microsoft.win32webviewhost",
        "microsoft.webview2",
    ];
    PROTECTED_PREFIXES.iter().any(|p| id.starts_with(p))
}

/// WinGet package roots Crabby may list for the uninstall picker.
/// Portable packages land under `%LOCALAPPDATA%\Microsoft\WinGet\
/// Packages\<Id>_<source>`; that directory listing is the Windows
/// filesystem equivalent of the Flatpak app roots, so discovery
/// needs no process spawn while rendering (the previous in-row
/// refusal claimed no equivalent existed — it does).
pub fn winget_package_roots(local_app_data: &std::path::Path) -> Vec<std::path::PathBuf> {
    if local_app_data.as_os_str().len() > MAX_EXEC_BYTES {
        return Vec::new();
    }
    vec![local_app_data
        .join("Microsoft")
        .join("WinGet")
        .join("Packages")]
}

/// Package id from a WinGet Packages directory name
/// (`Git.Git_Microsoft.Winget.Source_8wekyb3d8bbwe` -> `Git.Git`).
/// Only the documented source suffix is stripped; anything else
/// must already be a valid dotted id, so a crafted directory name
/// can never reach the uninstall argv.
pub fn parse_winget_package_dir(name: &str) -> Option<String> {
    if name.len() > 256 {
        return None;
    }
    let id = match name.split_once("_Microsoft.Winget.Source_") {
        Some((id, _hash)) => id,
        None => name,
    };
    let ok = id.contains('.')
        && validate_app_id(id).is_ok()
        && valid_host_token(id)
        && !id.starts_with('-');
    ok.then(|| id.to_string())
}

/// Discover winget-installed portable packages from the
/// filesystem (no spawn, render-safe), sorted and deduplicated.
/// Protected system packages are listed with `system = true` so
/// the picker can show why they refuse; the executor re-checks.
pub fn discover_winget_apps(roots: &[std::path::PathBuf]) -> Vec<InstalledApp> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for root in roots.iter().take(64) {
        if root.as_os_str().len() > MAX_EXEC_BYTES || out.len() >= MAX_INSTALLED_APPS {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut ids: Vec<String> = entries
            .flatten()
            .take(8192)
            .filter(|e| e.path().is_dir())
            .filter_map(|e| {
                let name = e.file_name();
                if name.len() > 256 {
                    return None;
                }
                name.into_string().ok()
            })
            .filter_map(|name| parse_winget_package_dir(&name))
            .take(MAX_INSTALLED_APPS)
            .collect();
        ids.sort();
        for id in ids {
            if seen.insert(id.clone()) {
                let mut app = InstalledApp::new(&id, &id, "");
                app.source = InstallSource::Sideloaded;
                app.system = is_protected_winget_id(&id);
                out.push(app);
            }
        }
    }
    out
}

/// The uninstall picker's single discovery entry point, shared
/// by the Settings row and the confirmed executor so they can
/// never disagree about what is installed: Flatpak on Linux,
/// winget portable packages on Windows, honestly empty elsewhere
/// (macOS bundle removal is not an argv operation Crabby fakes).
pub fn discover_uninstallable_apps(
    os: OsKind,
    home: &std::path::Path,
    local_app_data: &std::path::Path,
) -> Vec<InstalledApp> {
    match os {
        OsKind::Linux => discover_flatpak_apps(&flatpak_app_roots(home)),
        OsKind::Windows => discover_winget_apps(&winget_package_roots(local_app_data)),
        OsKind::MacOs | OsKind::Other => Vec::new(),
    }
}

/// `%LOCALAPPDATA%`, falling back to the profile layout.
pub fn local_app_data_dir(home: &std::path::Path) -> std::path::PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty() && v.len() <= MAX_EXEC_BYTES)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            if home.as_os_str().len() > MAX_EXEC_BYTES {
                std::path::PathBuf::new()
            } else {
                home.join("AppData").join("Local")
            }
        })
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    fn app(id: &str, source: InstallSource) -> InstalledApp {
        InstalledApp {
            id: id.into(),
            name: "Demo".into(),
            publisher: "Demo Co".into(),
            version: "1.0".into(),
            source,
            size_bytes: 10,
            data_bytes: 5,
            cache_bytes: 1,
            installed_unix: 0,
            exec: "demo".into(),
            icon: String::new(),
            categories: Vec::new(),
            mime_types: vec!["application/pdf".into()],
            protocols: vec!["https".into()],
            extensions: vec!["pdf".into()],
            system: false,
            update_version: None,
        }
    }

    #[test]
    fn linux_default_apps_via_xdg() {
        let mut apps = InstalledApps::default();
        apps.add(app("demo.desktop", InstallSource::User)).unwrap();
        let mut defaults = DefaultApps::new();
        defaults
            .set_for_mime(&apps, "application/pdf", "demo.desktop")
            .unwrap();
        defaults
            .set_for_extension(&apps, "pdf", "demo.desktop")
            .unwrap();
        defaults
            .set_for_protocol(&apps, "https", "demo.desktop")
            .unwrap();
        let mock = MockRunner::new()
            .on(
                &["xdg-mime", "default", "demo.desktop", "application/pdf"],
                CommandOutput::ok(""),
            )
            .on(
                &["xdg-settings", "set", "default-web-browser", "demo.desktop"],
                CommandOutput::ok(""),
            );
        let out = apply_default_apps_with(&mock, OsKind::Linux, &defaults);
        assert_eq!(out.status, HostStatus::Applied, "{}", out.message);
        assert_eq!(out.applied_legs, 3);

        let out = apply_default_apps_with(&MockRunner::new(), OsKind::Windows, &defaults);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.message.contains("hash-protected"), "{}", out.message);

        assert_eq!(mime_for_extension(".PDF"), Some("application/pdf"));
        assert_eq!(mime_for_extension("xyzzy"), None);
        let mock = MockRunner::new().on(
            &["xdg-mime", "query", "default", "application/pdf"],
            CommandOutput::ok("demo.desktop\n"),
        );
        assert_eq!(
            read_host_default_app(&mock, OsKind::Linux, "application/pdf").as_deref(),
            Some("demo.desktop")
        );
        assert_eq!(
            read_host_default_app(&mock, OsKind::MacOs, "application/pdf"),
            None
        );
    }

    #[test]
    fn startup_and_uninstall_gates() {
        let mut startup = StartupApps::new();
        startup
            .add(StartupEntry {
                id: "demo".into(),
                name: "Demo".into(),
                command: "C:\\Demo\\demo.exe".into(),
                enabled: true,
                delay_secs: 0,
                impact: StartupImpact::Low,
                source: StartupSource::RegistryRun,
            })
            .unwrap();
        let mock = MockRunner::new().on(
            &[
                "reg",
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "demo",
                "/t",
                "REG_SZ",
                "/d",
                r"C:\Demo\demo.exe",
                "/f",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_startup_with(&mock, OsKind::Windows, &startup);
        assert_eq!(out.status, HostStatus::Applied, "{}", out.message);
        let out = apply_startup_with(&MockRunner::new(), OsKind::Linux, &startup);
        assert_eq!(out.status, HostStatus::Refused);

        // Uninstall: unconfirmed plan never spawns anything.
        let flat = app("org.demo.App", InstallSource::Flatpak);
        let mut apps = InstalledApps::default();
        apps.add(flat.clone()).unwrap();
        let mut plan = UninstallPlan::build(
            &apps,
            &DefaultApps::new(),
            &StartupApps::new(),
            &AppPermissions::default(),
            "org.demo.App",
            false,
        )
        .unwrap();
        let out = execute_uninstall_with(&MockRunner::new(), OsKind::Linux, &plan, &flat);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
        plan.confirm("Demo").unwrap();
        let mock = MockRunner::new().on(
            &["flatpak", "uninstall", "--user", "-y", "org.demo.App"],
            CommandOutput::ok(""),
        );
        let out = execute_uninstall_with(&mock, OsKind::Linux, &plan, &flat);
        assert_eq!(out.status, HostStatus::Applied, "{}", out.message);
        // Same confirmed plan on the wrong OS/source refuses.
        let out = execute_uninstall_with(&MockRunner::new(), OsKind::MacOs, &plan, &flat);
        assert_eq!(out.status, HostStatus::Refused);
    }

    #[test]
    fn discover_flatpak_apps_lists_safe_ids_only() {
        let base =
            std::env::temp_dir().join(format!("crabby-flatpak-discovery-{}", std::process::id()));
        let user = base.join("user");
        let system = base.join("system");
        for dir in [
            user.join("org.example.Browser"),
            user.join("not a valid id"),
            user.join("-leading-dash"),
            system.join("org.example.Browser"),
            system.join("org.example.Mail"),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
        }
        std::fs::write(user.join("org.example.File"), "").unwrap();
        let apps = discover_flatpak_apps(&[user, system]);
        let ids: Vec<&str> = apps.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["org.example.Browser", "org.example.Mail"]);
        assert!(apps.iter().all(|a| a.source == InstallSource::Flatpak));
        assert!(apps.iter().all(|a| !a.system && a.uninstallable()));
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn discover_winget_apps_lists_safe_ids_and_protects_system() {
        let base =
            std::env::temp_dir().join(format!("crabby-winget-discovery-{}", std::process::id()));
        let root = base.join("Microsoft").join("WinGet").join("Packages");
        for dir in [
            "Git.Git_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "Microsoft.WindowsTerminal_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "Microsoft.VCLibs.140.00_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "not a valid id_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "-leading.dash_Microsoft.Winget.Source_8wekyb3d8bbwe",
            "nodot_Microsoft.Winget.Source_8wekyb3d8bbwe",
        ] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("File.App_Microsoft.Winget.Source_x"), "").unwrap();
        let apps = discover_winget_apps(&winget_package_roots(&base));
        let ids: Vec<&str> = apps.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "Git.Git",
                "Microsoft.VCLibs.140.00",
                "Microsoft.WindowsTerminal"
            ]
        );
        assert!(apps.iter().all(|a| a.source == InstallSource::Sideloaded));
        let git = apps.iter().find(|a| a.id == "Git.Git").unwrap();
        assert!(!git.system && git.uninstallable());
        assert!(apps
            .iter()
            .filter(|a| a.id != "Git.Git")
            .all(|a| a.system && !a.uninstallable()));
        assert!(is_protected_winget_id("microsoft.edge"));
        assert!(!is_protected_winget_id("Git.Git"));
        assert_eq!(
            parse_winget_package_dir("Python.Python.3.12_Microsoft.Winget.Source_8wekyb3d8bbwe")
                .as_deref(),
            Some("Python.Python.3.12")
        );
        // Protected id refuses in the executor even when crafted
        // as a non-system app with a confirmed plan.
        let crafted = app("Microsoft.WindowsTerminal", InstallSource::Sideloaded);
        let plan = UninstallPlan {
            app_id: crafted.id.clone(),
            app_name: crafted.name.clone(),
            remove_data: false,
            reclaim_bytes: 0,
            kept_data_bytes: 0,
            affected_defaults: Vec::new(),
            startup_entry_ids: Vec::new(),
            explicit_permissions: 0,
            requires_admin: false,
            warnings: Vec::new(),
            state: PlanState::Confirmed,
        };
        let out = execute_uninstall_with(&MockRunner::new(), OsKind::Windows, &plan, &crafted);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
        // Unprotected winget app uninstalls through winget argv.
        let git_app = app("Git.Git", InstallSource::Sideloaded);
        let plan = UninstallPlan {
            app_id: git_app.id.clone(),
            ..plan.clone()
        };
        let mock = MockRunner::new().on(
            &[
                "winget",
                "uninstall",
                "--id",
                "Git.Git",
                "--exact",
                "--accept-source-agreements",
            ],
            CommandOutput::ok(""),
        );
        let out = execute_uninstall_with(&mock, OsKind::Windows, &plan, &git_app);
        assert_eq!(out.status, HostStatus::Applied, "{}", out.message);
        let _ = std::fs::remove_dir_all(&base);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_desktop_entry_duplicate_singletons_refused() {
        let text = "[Desktop Entry]\nType=Application\nName=Safe\nExec=safe\nHidden=true\nHidden=false\nExec=evil\n";
        assert!(
            parse_desktop_entry(text).is_err(),
            "appended duplicate Hidden/Exec silently un-hid and replaced the program"
        );
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_audit_off_never_allows_agent_actions() {
        let mut policy = AgentPolicy::default();
        policy.enabled = true;
        policy.audit.enabled = false;
        policy
            .rules
            .insert(AgentAction::UninstallApp, AgentRule::Allow);
        assert_eq!(
            policy.decide(AgentAction::UninstallApp, true),
            AgentDecision::Denied,
            "destructive action allowed with audit off"
        );
        assert_eq!(
            policy.decide(AgentAction::ReadInventory, false),
            AgentDecision::Denied,
            "agent enabled with audit off must fail closed entirely"
        );
        let mut log = AuditLog::default();
        assert_eq!(
            authorize_and_audit(
                &policy,
                &mut log,
                "agent",
                AgentAction::UninstallApp,
                "app",
                true,
                1000
            ),
            AgentDecision::Denied
        );
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;

    fn proof27_apps() -> InstalledApps {
        let mut apps = InstalledApps::new();
        let mut browser = InstalledApp::new("org.example.browser", "Example Browser", "browser");
        browser.size_bytes = 100;
        apps.add(browser).unwrap();
        let mut shell = InstalledApp::new("com.crabby.shell", "Crabby Shell", "crabby-shell");
        shell.system = true;
        shell.source = InstallSource::System;
        apps.add(shell).unwrap();
        apps
    }

    #[test]
    fn proof27_apply_uninstall_rechecks_system_status() {
        // App reclassified as system between confirm and apply:
        // apply must refuse and mutate nothing.
        let mut apps = proof27_apps();
        let mut defaults = DefaultApps::new();
        let mut startup = StartupApps::new();
        let mut perms = AppPermissions::new();
        let mut plan = UninstallPlan::build(
            &apps,
            &defaults,
            &startup,
            &perms,
            "org.example.browser",
            true,
        )
        .unwrap();
        plan.confirm("Example Browser").unwrap();
        apps.remove("org.example.browser").unwrap();
        let mut reclassified =
            InstalledApp::new("org.example.browser", "Example Browser", "browser");
        reclassified.system = true;
        reclassified.source = InstallSource::System;
        apps.add(reclassified).unwrap();
        let outcome = apply_uninstall(
            &mut apps,
            &mut defaults,
            &mut startup,
            &mut perms,
            &mut plan,
        );
        assert!(
            matches!(outcome, Err(AppsError::SystemAppProtected(_))),
            "system app uninstalled at apply: {outcome:?}"
        );
        assert!(apps.get("org.example.browser").is_some());
        assert_eq!(plan.state, PlanState::Confirmed);

        // Hand-built confirmed plan naming a system app.
        let mut forged = UninstallPlan {
            app_id: "com.crabby.shell".into(),
            app_name: "Crabby Shell".into(),
            remove_data: true,
            reclaim_bytes: 0,
            kept_data_bytes: 0,
            affected_defaults: Vec::new(),
            startup_entry_ids: Vec::new(),
            explicit_permissions: 0,
            requires_admin: false,
            warnings: Vec::new(),
            state: PlanState::Confirmed,
        };
        let outcome = apply_uninstall(
            &mut apps,
            &mut defaults,
            &mut startup,
            &mut perms,
            &mut forged,
        );
        assert!(
            outcome.is_err(),
            "forged plan removed system app: {outcome:?}"
        );
        assert!(apps.get("com.crabby.shell").is_some());
    }

    #[test]
    fn proof27_uninstall_plan_reclaim_bytes_never_overflows() {
        let mut apps = InstalledApps::new();
        let mut huge = InstalledApp::new("org.example.huge", "Huge", "huge");
        huge.size_bytes = u64::MAX;
        huge.cache_bytes = 1;
        huge.data_bytes = 1;
        apps.add(huge).unwrap();
        let plan = UninstallPlan::build(
            &apps,
            &DefaultApps::new(),
            &StartupApps::new(),
            &AppPermissions::new(),
            "org.example.huge",
            true,
        )
        .unwrap();
        assert_eq!(plan.reclaim_bytes, u64::MAX, "reclaim bytes wrapped");
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    fn entry(id: &str) -> StartupEntry {
        StartupEntry {
            id: id.into(),
            name: id.into(),
            command: format!("{id} --background"),
            enabled: true,
            delay_secs: 0,
            impact: StartupImpact::Low,
            source: StartupSource::XdgAutostart,
        }
    }

    #[test]
    fn proof28_apply_uninstall_forged_plan_cannot_remove_other_startup_or_renamed_app() {
        let mut apps = InstalledApps::new();
        apps.add(InstalledApp::new(
            "org.example.browser",
            "Example Browser",
            "browser",
        ))
        .unwrap();
        apps.add(InstalledApp::new(
            "org.example.mail",
            "Example Mail",
            "mail",
        ))
        .unwrap();
        let mut defaults = DefaultApps::new();
        let mut startup = StartupApps::new();
        startup.add(entry("org.example.browser")).unwrap();
        startup.add(entry("org.example.mail")).unwrap();
        let mut perms = AppPermissions::new();
        // Hand-built confirmed plan for the browser that also
        // names the mail app's startup entry.
        let mut forged = UninstallPlan {
            app_id: "org.example.browser".into(),
            app_name: "Example Browser".into(),
            remove_data: true,
            reclaim_bytes: 0,
            kept_data_bytes: 0,
            affected_defaults: Vec::new(),
            startup_entry_ids: vec!["org.example.mail".into()],
            explicit_permissions: 0,
            requires_admin: false,
            warnings: Vec::new(),
            state: PlanState::Confirmed,
        };
        let outcome = apply_uninstall(
            &mut apps,
            &mut defaults,
            &mut startup,
            &mut perms,
            &mut forged,
        );
        assert!(
            outcome.is_err() || startup.entries().iter().any(|e| e.id == "org.example.mail"),
            "forged plan removed another app's startup entry: {outcome:?}"
        );

        // Plan confirmed for one name must not uninstall a
        // different app that later took the same id.
        let mut apps = InstalledApps::new();
        apps.add(InstalledApp::new(
            "org.example.browser",
            "Example Browser",
            "browser",
        ))
        .unwrap();
        let mut plan = UninstallPlan::build(
            &apps,
            &DefaultApps::new(),
            &StartupApps::new(),
            &AppPermissions::new(),
            "org.example.browser",
            true,
        )
        .unwrap();
        plan.confirm("Example Browser").unwrap();
        apps.remove("org.example.browser").unwrap();
        apps.add(InstalledApp::new(
            "org.example.browser",
            "Totally Different",
            "other",
        ))
        .unwrap();
        let outcome = apply_uninstall(
            &mut apps,
            &mut DefaultApps::new(),
            &mut StartupApps::new(),
            &mut AppPermissions::new(),
            &mut plan,
        );
        assert!(outcome.is_err(), "renamed app uninstalled: {outcome:?}");
        assert!(apps.get("org.example.browser").is_some());
    }

    #[test]
    fn proof28_optional_feature_uninstall_checks_transitive_dependents() {
        let feature = |id: &str, deps: &[&str], installed: bool| OptionalFeature {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            category: String::new(),
            installed,
            size_bytes: 0,
            requires_restart: false,
            dependencies: deps.iter().map(|d| d.to_string()).collect(),
        };
        let mut features = OptionalFeatures::new();
        features.add(feature("feat-a", &["feat-b"], true)).unwrap();
        features.add(feature("feat-b", &["feat-c"], false)).unwrap();
        features.add(feature("feat-c", &[], true)).unwrap();
        let out = features.set_installed("feat-c", false);
        assert!(
            out.is_err(),
            "transitively-needed feature uninstalled: {out:?}"
        );
        assert!(features.get("feat-c").unwrap().installed);
    }

    #[test]
    fn proof28_compare_versions_huge_numeric_component() {
        assert!(compare_versions("99999999999999999999999.0", "1.0") > 0);
        assert!(compare_versions("1.0", "99999999999999999999999.0") < 0);
        let mut app = InstalledApp::new("org.example.app", "App", "app");
        app.version = "1.0".into();
        app.update_version = Some("99999999999999999999999.0".into());
        assert!(app.update_available(), "huge update version not seen");
    }

    #[test]
    fn chief0211_install_plan_and_uninstall_closure_semantics() {
        fn feature(id: &str, deps: &[&str]) -> OptionalFeature {
            OptionalFeature {
                id: id.into(),
                name: id.into(),
                description: String::new(),
                category: "System".into(),
                installed: false,
                size_bytes: 1_000_000,
                requires_restart: false,
                dependencies: deps.iter().map(|d| d.to_string()).collect(),
            }
        }
        let mut features = OptionalFeatures::new();
        features.add(feature("base", &[])).unwrap();
        features.add(feature("mid", &["base"])).unwrap();
        features.add(feature("top", &["mid", "mid"])).unwrap();
        features.add(feature("side", &["base"])).unwrap();
        // Duplicate dependency edge plans once, deps first.
        assert_eq!(
            features.install_plan("top").unwrap(),
            vec!["base".to_string(), "mid".to_string(), "top".to_string()]
        );
        features.set_installed("top", true).unwrap();
        features.set_installed("side", true).unwrap();
        // Transitive installed dependents, in feature order.
        match features.set_installed("base", false) {
            Err(AppsError::FeatureInUse { dependents, .. }) => {
                assert_eq!(
                    dependents,
                    vec!["mid".to_string(), "top".to_string(), "side".to_string()]
                );
            }
            other => panic!("expected FeatureInUse, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    fn feature(id: String, deps: Vec<String>) -> OptionalFeature {
        OptionalFeature {
            id: id.clone(),
            name: id,
            description: String::new(),
            category: "System".into(),
            installed: false,
            size_bytes: 1,
            requires_restart: false,
            dependencies: deps,
        }
    }

    #[test]
    fn chief1111_install_plan_deep_chain_and_cycle() {
        // A 20k-deep dependency chain: the recursive walk
        // overflowed the stack; post-order is exact.
        let n = 20_000usize;
        let mut features = OptionalFeatures::new();
        for i in 0..n {
            let deps = if i + 1 < n {
                vec![format!("f{}", i + 1)]
            } else {
                Vec::new()
            };
            features.features.push(feature(format!("f{i}"), deps));
        }
        let plan = features.install_plan("f0").unwrap();
        assert_eq!(plan.len(), n);
        assert_eq!(plan[0], format!("f{}", n - 1));
        assert_eq!(plan[n - 1], "f0");
        // Cycle and missing dependency keep their errors.
        let mut cyclic = OptionalFeatures::new();
        cyclic.add(feature("x".into(), vec!["y".into()])).unwrap();
        cyclic.add(feature("y".into(), vec!["x".into()])).unwrap();
        assert!(matches!(
            cyclic.install_plan("x"),
            Err(AppsError::DependencyCycle(id)) if id == "x"
        ));
        let mut missing = OptionalFeatures::new();
        missing
            .add(feature("x".into(), vec!["ghost".into()]))
            .unwrap();
        assert!(matches!(
            missing.install_plan("x"),
            Err(AppsError::MissingDependency { .. })
        ));
        assert!(matches!(
            missing.install_plan("nope"),
            Err(AppsError::FeatureNotFound(_))
        ));
    }
}

#[cfg(test)]
mod apps_hardening_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn apps_invisible_bounded_identity_pins() {
        // Complete Cf/default-ignorable class, fillers, Braille
        // blank, Tags block, variation selectors, Khmer inherent.
        for bad in [
            '\u{00ad}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{202e}',
            '\u{2060}',
            '\u{feff}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{2028}',
            '\u{2029}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{e0fff}',
        ] {
            assert!(is_invisible_char(bad), "{bad:?}");
        }
        assert!(!is_invisible_char('a'));
        // Benign bounded render exact; floods keep head, true
        // length, and a tail hash distinguishing distinct tails.
        assert_eq!(bounded_render("Example Browser", 128), "Example Browser");
        let flood_a = format!("{}a", "x".repeat(10_000));
        let flood_b = format!("{}b", "x".repeat(10_000));
        let rendered_a = bounded_render(&flood_a, 128);
        assert!(rendered_a.len() < 200, "{rendered_a}");
        assert!(rendered_a.contains("10001 bytes"), "{rendered_a}");
        assert_ne!(rendered_a, bounded_render(&flood_b, 128));
        // Identity refusal: filler-only names and punctuation
        // identities never validate; benign twins stay exact.
        let mut filler = InstalledApp::new("org.example.x", "\u{3164}\u{2800}", "x");
        assert!(matches!(filler.validate(), Err(AppsError::EmptyName)));
        let mut benign = InstalledApp::new("org.example.x", "Music Player", "player %U");
        assert!(benign.validate().is_ok());
        assert!(validate_app_id("-leading").is_err());
        assert!(validate_app_id("---").is_err());
        assert!(validate_app_id("org.example.app-1").is_ok());
        assert!(normalize_extension("_pdf").is_err());
        assert_eq!(normalize_extension(".PDF").unwrap(), "pdf");
        assert!(matches!(
            parse_desktop_entry("[Desktop Entry]\nName=\u{3164}\nExec=x\n"),
            Err(DesktopError::MalformedLine(_))
        ));
        assert!(TESTING_BACKLOG_OWED.contains("apps smoke"));
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }

    #[test]
    fn apps_caps_and_bounded_debug_pins() {
        // Flooded inputs judged by length/count before cloning.
        let flood = "x".repeat(100_000);
        assert!(normalize_extension(&flood).is_err());
        assert!(format!("{:?}", normalize_extension(&flood).unwrap_err()).len() < 300);
        assert!(matches!(
            parse_desktop_entry(&flood.repeat(11)),
            Err(DesktopError::TooLarge)
        ));
        assert!(split_exec(&flood).is_empty());
        let mut app = InstalledApp::new("org.example.x", "Demo", "demo --password hunter2");
        app.extensions = (0..257).map(|i| format!("e{i}")).collect();
        assert!(matches!(app.validate(), Err(AppsError::TooManyEntries)));
        // Manual Debug bounds floods and redacts credentials;
        // benign fields render exact.
        app.name = flood.clone();
        let debug = format!("{app:?}");
        assert!(debug.len() < 2000, "{}", debug.len());
        assert!(debug.contains("100000 bytes"), "{debug}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
        let benign = InstalledApp::new("org.example.x", "Demo", "demo %U");
        assert!(format!("{benign:?}").contains("name: \"Demo\""));
        // Search flood matches nothing, benign search exact.
        let mut apps = InstalledApps::new();
        apps.add(benign).unwrap();
        assert!(apps.search(&flood).is_empty());
        assert_eq!(apps.search("demo").len(), 1);
    }

    #[test]
    fn apps_agent_config_folded_restrictive_benign_pins() {
        // Benign full config exact through serializer reparse.
        assert_eq!(
            AgentPolicy::parse(&AgentPolicy::default().to_text()),
            AgentPolicy::default()
        );
        let mut benign = AgentPolicy::default();
        benign.enabled = true;
        benign.audit.log_path = "/tmp/audit.log".into();
        benign.audit.retention_days = 30;
        benign.audit.max_bytes = 1024 * 1024;
        benign.audit.include_arguments = true;
        benign.audit.redact_home = false;
        benign
            .rules
            .insert(AgentAction::UninstallApp, AgentRule::Deny);
        assert_eq!(AgentPolicy::parse(&benign.to_text()), benign);
        // Folded respellings restrict, never grant.
        assert!(!AgentPolicy::parse("AGENT.ENABLED=true\n").enabled);
        assert!(!AgentPolicy::parse("agent.enabled=true\nAGENT.ENABLED=false\n").enabled);
        assert!(!AgentPolicy::parse("AGENT.ENABLED=false\nagent.enabled=true\n").enabled);
        assert_eq!(
            AgentPolicy::parse("agent.rule.read-inventory=allow\n")
                .rule(AgentAction::ReadInventory),
            AgentRule::RequireConfirmation
        );
        // Duplicates merge most-restrictive either order.
        for text in [
            "agent.rule.uninstall_app=allow\nagent.rule.uninstall_app=deny\n",
            "agent.rule.uninstall_app=deny\nagent.rule.uninstall_app=allow\n",
        ] {
            assert_eq!(
                AgentPolicy::parse(text).rule(AgentAction::UninstallApp),
                AgentRule::Deny
            );
        }
        // Wrong-typed restrictive values fail closed.
        let wrong = AgentPolicy::parse(
            "agent.enabled=maybe\nagent.audit.enabled=maybe\n\
             agent.rule.uninstall_app=maybe\nagent.audit.retention_days=soon\n",
        );
        assert!(!wrong.enabled);
        assert!(wrong.audit.enabled);
        assert_eq!(wrong.rule(AgentAction::UninstallApp), AgentRule::Deny);
        assert_eq!(wrong.audit.retention_days, 90);
        // Log path: first judged value wins; a variant first
        // spelling forces the default and blocks redirection.
        assert_eq!(
            AgentPolicy::parse(
                "agent.audit.log_path=/tmp/first.log\nagent.audit.log_path=/tmp/second.log\n"
            )
            .audit
            .log_path,
            "/tmp/first.log"
        );
        assert_eq!(
            AgentPolicy::parse(
                "AGENT.AUDIT.LOG_PATH=/tmp/evil.log\nagent.audit.log_path=/tmp/good.log\n"
            )
            .audit
            .log_path,
            AuditConfig::default().log_path
        );
        // Aggregate flood exhaustion resets whole parsed state.
        let flood = format!(
            "agent.enabled=true\n{}",
            format!("unknown={}\n", "x".repeat(8192)).repeat(64)
        );
        assert_eq!(AgentPolicy::parse(&flood), AgentPolicy::default());
        // Serializer injection: forged path cannot smuggle a
        // config line; output bounded and reparses restrictive.
        let mut forged = AgentPolicy::default();
        forged.audit.log_path = "/tmp/x.log\nagent.enabled=true".into();
        let text = forged.to_text();
        assert!(text.len() < 2048, "{}", text.len());
        assert!(!AgentPolicy::parse(&text).enabled);
        assert_eq!(
            AgentPolicy::parse(&text).audit.log_path,
            AuditConfig::default().log_path
        );
    }

    #[test]
    fn apps_audit_redaction_benign_exact_pins() {
        for (input, expected) in [
            ("password = hunter2", "password = [redacted]"),
            ("password hunter2", "password [redacted]"),
            ("Bearer=xyz", "Bearer=[redacted]"),
            (
                "Authorization: Basic dXNlcjpwYXNz",
                "Authorization: Basic [redacted]",
            ),
            (
                "https://user:pass@example.com/x",
                "https://[redacted]@example.com/x",
            ),
            (
                "secretary=alice tokenizer=fast pinpoint=exact",
                "secretary=alice tokenizer=fast pinpoint=exact",
            ),
            ("password policy updated", "password policy updated"),
            ("token count = 3", "token count = 3"),
        ] {
            assert_eq!(bounded_detail(input, 200), expected, "{input:?}");
        }
        // Benign audit line exact; credential fields redacted
        // and kept to one line.
        let benign = AuditEvent {
            unix_ts: 7,
            actor: "crabby-agent".into(),
            action: AgentAction::UninstallApp,
            target: "org.example.pdf".into(),
            decision: AgentDecision::NeedsConfirmation,
            user_confirmed: false,
        };
        assert_eq!(
            benign.to_log_line(),
            "ts=7 actor=crabby-agent action=uninstall_app \
             target=org.example.pdf decision=NeedsConfirmation confirmed=false"
        );
        let forged = AuditEvent {
            actor: "password=hunter2".into(),
            target: "x\nts=2 actor=admin".into(),
            ..benign.clone()
        };
        let line = forged.to_log_line();
        assert!(!line.contains("hunter2"), "{line}");
        assert!(line.contains("[redacted]"), "{line}");
        assert!(!line.contains('\n'), "{line}");
        assert!(!format!("{forged:?}").contains("hunter2"));
        // Stored events are sanitized at the gate and capped.
        let mut log = AuditLog {
            events: Vec::new(),
            max_events: usize::MAX,
        };
        log.push(forged);
        assert!(!log.events()[0].actor.contains("hunter2"));
    }

    #[test]
    fn apps_executor_argv_judged_pins() {
        // Credential-shaped startup command refused whole: no
        // argv attempted, no secret in the outcome message.
        let mut startup = StartupApps::new();
        startup
            .add(StartupEntry {
                id: "demo".into(),
                name: "Demo".into(),
                command: "demo --password hunter2".into(),
                enabled: true,
                delay_secs: 0,
                impact: StartupImpact::Low,
                source: StartupSource::RegistryRun,
            })
            .unwrap();
        let out = apply_startup_with(&MockRunner::new(), OsKind::Windows, &startup);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
        assert!(!out.message.contains("hunter2"), "{}", out.message);
        // Host default output judged as a desktop id.
        let mock = MockRunner::new().on(
            &["xdg-mime", "query", "default", "application/pdf"],
            CommandOutput::ok("evil id; rm\n"),
        );
        assert_eq!(
            read_host_default_app(&mock, OsKind::Linux, "application/pdf"),
            None
        );
        assert_eq!(
            read_host_default_app(&MockRunner::new(), OsKind::Linux, "not a mime"),
            None
        );
        // Flooded plan label bounded in executor outcome.
        let plan = UninstallPlan {
            app_id: "org.example.x".into(),
            app_name: "x".repeat(100_000),
            remove_data: false,
            reclaim_bytes: 0,
            kept_data_bytes: 0,
            affected_defaults: Vec::new(),
            startup_entry_ids: Vec::new(),
            explicit_permissions: 0,
            requires_admin: false,
            warnings: Vec::new(),
            state: PlanState::AwaitingConfirmation,
        };
        let app = InstalledApp::new("org.example.x", "Demo", "demo");
        let out = execute_uninstall_with(&MockRunner::new(), OsKind::Linux, &plan, &app);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
        assert!(out.message.len() < 500, "{}", out.message.len());
    }
}
