//! Privacy & Security settings model for Crabby Shell.
//!
//! Pure `std`, no dependencies, and deliberately not wired into
//! `lib.rs` yet: this is the self-contained model the shell renders
//! once the parent integration adds `pub mod
//! settings_privacy_security;`. It compiles and tests standalone
//! with `rustc --test`.
//!
//! Defaults are the privacy promise, not a suggestion:
//! - every global app-permission switch (camera, microphone,
//!   location, files) starts **off**, and a per-app grant is
//!   ineffective while its global switch is off;
//! - telemetry is off and locked off (Crabby collects none, matching
//!   `settings.rs`); a hand-edited config asking for it is coerced
//!   back off with a validation issue, never honoured;
//! - diagnostics are local-only, off by default, redacted, and
//!   sharing one always needs per-report consent;
//! - activity history is off by default, local, capped, and pruned
//!   by retention;
//! - default policy for new apps is ask (or deny) per kind and
//!   can never be allow; temporary grants and queued prompts
//!   are runtime-only and never persisted; the recent-access
//!   log records app/kind/outcome/time only (no paths, no
//!   coordinates, no content), is capped, pruned by retention,
//!   and can be disabled and cleared;
//! - agent (AI/automation) capabilities are **deny by default**,
//!   high-risk capabilities can never hold a standing allow, every
//!   authorization decision lands in an audit log, and reversible
//!   agent actions carry an undo entry.
//!
//! Honesty rules, as in `settings.rs`: firewall / antivirus /
//! encryption fields are *status supplied by a probe*, not values
//! this model detects or changes. Their rows are links to the
//! owning settings surface (internal `@settings/...` routes the
//! shell resolves), never external URLs and never a fake toggle
//! that pretends to flip a system service.

use std::fmt;

/// Owed verification, named in every bundle report: real-hardware
/// privacy/security smoke on Windows/macOS/Linux (camera/mic/
/// location consent, screen lock, diagnostics, agent audit).
/// Owner: chief/hardware. Not claimed done; offline model tests
/// only here.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware privacy/security smoke on Windows/macOS/Linux; owner chief/hardware";

/// Hostile-input caps: forged structs and parsed text are judged
/// by length/count before scanning, cloning, or allocating, so no
/// sink here is unbounded. Benign values sit far below every cap.
pub const MAX_VALIDATION_ISSUES: usize = 64;
pub const MAX_APP_GRANTS: usize = 4096;
const MAX_AGENT_GRANTS: usize = 64;
const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONFIG_LINES: usize = 16_384;
const MAX_CONFIG_LINE_BYTES: usize = 8192;
const MAX_CONFIG_KEY_BYTES: usize = 4096;
const MAX_CONFIG_KEY_ORDINARY_BYTES: usize = 128;
const MAX_CONFIG_EXCESS_SCAN_BYTES: usize = 256 * 1024;
const MAX_GRANT_SCAN: usize = 65_536;

/// Unicode general category Cf (format) characters, by range.
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
        | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}'
        | '\u{08e2}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}' | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}')
}

/// Whole invisible/default-ignorable class: Cf, variation
/// selectors, tags (whole U+E0000..=U+E0FFF block), alphanumeric
/// fillers (U+115F/U+1160/U+3164/U+FFA0), Braille blank, Khmer
/// inherent, grapheme joiner, unassigned Specials, Zl/Zp.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180d}'
            | '\u{2028}'..='\u{2029}' | '\u{2065}' | '\u{2800}'
            | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}' | '\u{e0000}'..='\u{e0fff}')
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

/// Display sink for forged string fields: bounded head +
/// length + tail hash, then credential redaction, so neither a
/// flood nor a credential-shaped identity echoes whole.
/// Benign in-cap text is exact.
fn bounded_text(text: &str, max_chars: usize) -> String {
    bounded_detail(
        &bounded_render(text, max_chars),
        max_chars.saturating_add(32),
    )
}

/// Identity text (agent name, category, probe label): bounded by
/// byte length before any scan, no control/invisible spoofing,
/// and at least one visible alphanumeric character, so an
/// invisible-only or punctuation-only identity is refused.
fn valid_identity_text(text: &str, max_bytes: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_bytes
        && !has_forbidden_text_char(text)
        && text
            .chars()
            .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
}

/// Bounded identity for storage/display; `fallback` when the
/// supplied identity is flooded, invisible-only, or spoofed.
/// Benign identities are exact (trimmed, as before).
fn bounded_identity(text: &str, max_bytes: usize, fallback: &str) -> String {
    if text.len() > max_bytes.saturating_mul(2).saturating_add(32) {
        return fallback.to_string();
    }
    let trimmed = text.trim();
    if valid_identity_text(trimmed, max_bytes) {
        bounded_text(trimmed, max_bytes)
    } else {
        fallback.to_string()
    }
}

/// Bounded Debug list: first `cap` entries (each itself bounded
/// by its manual Debug) plus the true total.
fn debug_list<T: fmt::Debug>(items: &[T], cap: usize) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().take(cap).enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&format!("{item:?}"));
    }
    if items.len() > cap {
        out.push_str(&format!(", ...({} total)", items.len()));
    }
    out.push(']');
    out
}

fn push_issue(issues: &mut Vec<Issue>, issue: Issue) {
    if issues.len() < MAX_VALIDATION_ISSUES {
        issues.push(issue);
    }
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

/// Redact one argv for Debug: credential material inside an
/// argument, and the argument(s) following a credential key
/// or bearer/basic marker, never echo. Key-only judgement
/// runs on the decoded form, so encoded key/marker args
/// (--pass%77ord, --password%zz, --bear%65r) consume their
/// following element like their literal twins, while benign
/// encoded args (--pass%61ge, hello) stay verbatim and
/// consume nothing. A key-only credential arg (--password,
/// --pass, --otp, --cookie, password) redacts the following
/// element whatever its shape, dash-leading included
/// (["password", "-hunter2"]), then every following plain
/// element as one multi-word passphrase (["password",
/// "correct", "horse"] redacts both words), stopping at a
/// later flag or assignment element, which is then judged
/// on its own; that extent is the pinned fail-closed
/// boundary. A marker-only arg (Basic, Bearer) redacts
/// exactly the following element. A space-containing key
/// arg carries its value inside the same element (password
/// hunter2, pass hunter2) and does not consume the
/// following benign element.
fn bounded_argv(argv: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    // Following elements to redact: one for a marker,
    // passphrase extent for a credential key. The first
    // passphrase element is the value position and redacts
    // whatever its shape; later plain elements continue it.
    let mut redact_one = false;
    let mut redact_passphrase = false;
    let mut passphrase_started = false;
    for arg in argv.iter().take(8) {
        if redact_one {
            out.push("[redacted]".to_string());
            redact_one = false;
            continue;
        }
        if redact_passphrase {
            if !passphrase_started {
                out.push("[redacted]".to_string());
                passphrase_started = true;
                continue;
            }
            let plain = !arg.starts_with('-') && !arg.contains(['=', ':']);
            if plain {
                out.push("[redacted]".to_string());
                continue;
            }
            redact_passphrase = false;
            passphrase_started = false;
        }
        let detail = bounded_detail(arg, 128);
        // Judge key-only shape on the decoded, separator-
        // folded form, bounded like the detail sink.
        let separated: String = arg
            .chars()
            .take(576)
            .map(|c| {
                if c.is_control() || is_invisible_char(c) {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        let judged = decode_encoded_joiners(&sanitize(&separated, 256));
        let trimmed = judged.trim().trim_start_matches('-');
        let key = trimmed
            .split(|c: char| matches!(c, '=' | ':' | '+' | ' ' | '\t'))
            .next()
            .unwrap_or("");
        let folded_key: String = key
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let marker = matches!(folded_key.as_str(), "bearer" | "basic");
        // Key-only shape: nothing after the key but trailing
        // separators. A value inside the same element,
        // spaced or assigned, is judged in place by the
        // detail sink and consumes nothing.
        let after_key = &trimmed[key.len()..];
        let key_only = after_key
            .chars()
            .all(|c| matches!(c, '=' | ':' | '+' | '-' | '_' | '.'));
        let credential =
            !key.is_empty() && redact_detail(&format!("{key} hunter2")) != format!("{key} hunter2");
        if key_only && (marker || credential) {
            if marker {
                redact_one = true;
            } else {
                redact_passphrase = true;
                passphrase_started = false;
            }
            out.push(detail);
        } else if detail.contains("[redacted]")
            || arg.chars().count() > 128
            || arg.chars().any(|c| c.is_control() || is_invisible_char(c))
        {
            out.push(detail);
        } else {
            // Benign arg verbatim, encoded spelling included.
            out.push(arg.trim().to_string());
        }
    }
    out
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

// Manual bounded Debug for every string/vec-bearing struct:
// forged fields render head + true length + tail hash, audit
// text is credential-redacted, and vecs show a bounded prefix
// plus total. Benign values render exactly as derived Debug did.
impl fmt::Debug for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issue")
            .field("severity", &self.severity)
            .field("code", &self.code)
            .field("message", &bounded_detail(&self.message, 256))
            .finish()
    }
}
impl fmt::Debug for AppGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppGrant")
            .field("app_id", &bounded_text(&self.app_id, 128))
            .field("kind", &self.kind)
            .field("decision", &self.decision)
            .field("scope", &self.scope)
            .finish()
    }
}
impl fmt::Debug for TempGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempGrant")
            .field("app_id", &bounded_text(&self.app_id, 128))
            .field("kind", &self.kind)
            .field("scope", &self.scope)
            .field("expires_unix", &self.expires_unix)
            .field("uses_left", &self.uses_left)
            .field("granted_unix", &self.granted_unix)
            .finish()
    }
}
impl fmt::Debug for PermissionPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PermissionPrompt")
            .field("id", &self.id)
            .field("app_id", &bounded_text(&self.app_id, 128))
            .field("kind", &self.kind)
            .field("area", &self.area.as_deref().map(|a| bounded_text(a, 32)))
            .field("requested_unix", &self.requested_unix)
            .field("expires_unix", &self.expires_unix)
            .finish()
    }
}
impl fmt::Debug for AccessEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessEntry")
            .field("at_unix", &self.at_unix)
            .field("app_id", &bounded_text(&self.app_id, 128))
            .field("kind", &self.kind)
            .field("outcome", &self.outcome)
            .field("area", &self.area.as_deref().map(|a| bounded_text(a, 32)))
            .finish()
    }
}
impl fmt::Debug for AccessRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccessRequest::Allowed => write!(f, "Allowed"),
            AccessRequest::Denied(a) => f.debug_tuple("Denied").field(a).finish(),
            AccessRequest::Prompt(p) => f.debug_tuple("Prompt").field(p).finish(),
        }
    }
}
impl fmt::Debug for UsageSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsageSummary")
            .field("app_id", &bounded_text(&self.app_id, 128))
            .field("kind", &self.kind)
            .field("allowed", &self.allowed)
            .field("denied", &self.denied)
            .field("prompted", &self.prompted)
            .field("last_unix", &self.last_unix)
            .finish()
    }
}
impl fmt::Debug for ActivityEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActivityEntry")
            .field("at_unix", &self.at_unix)
            .field("category", &bounded_text(&self.category, 48))
            .field("summary", &bounded_detail(&self.summary, 160))
            .finish()
    }
}
impl fmt::Debug for EncryptionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionStatus")
            .field("disk", &self.disk)
            .field("home_folder", &self.home_folder)
            .field("algorithm", &bounded_detail(&self.algorithm, 64))
            .field("recovery_key_backed_up", &self.recovery_key_backed_up)
            .finish()
    }
}
impl fmt::Debug for ProtectionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectionStatus")
            .field("firewall", &self.firewall)
            .field("antivirus", &self.antivirus)
            .field("antivirus_name", &bounded_detail(&self.antivirus_name, 128))
            .field("last_scan_unix", &self.last_scan_unix)
            .field("definitions_updated_unix", &self.definitions_updated_unix)
            .finish()
    }
}
impl fmt::Debug for SecurityLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityLink")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("desc", &bounded_detail(&self.desc, 256))
            .field("target", &self.target)
            .field("status", &bounded_text(&self.status, 64))
            .finish()
    }
}
impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("at_unix", &self.at_unix)
            .field("agent", &bounded_text(&self.agent, 64))
            .field("capability", &self.capability)
            .field("summary", &bounded_detail(&self.summary, 160))
            .field("outcome", &self.outcome)
            .finish()
    }
}
impl fmt::Debug for UndoEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UndoEntry")
            .field("id", &self.id)
            .field("at_unix", &self.at_unix)
            .field("agent", &bounded_text(&self.agent, 64))
            .field("capability", &self.capability)
            .field("summary", &bounded_detail(&self.summary, 160))
            .field("inverse", &bounded_detail(&self.inverse, 160))
            .field("expires_unix", &self.expires_unix)
            .field("undone", &self.undone)
            .finish()
    }
}
impl fmt::Debug for PrivacySecuritySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivacySecuritySettings")
            .field("camera", &self.camera)
            .field("microphone", &self.microphone)
            .field("location", &self.location)
            .field("files", &self.files)
            .field("telemetry", &self.telemetry)
            .field("diagnostics", &self.diagnostics)
            .field("activity", &self.activity)
            .field("auto_lock_minutes", &self.auto_lock_minutes)
            .field("require_password_on_wake", &self.require_password_on_wake)
            .field("default_camera", &self.default_camera)
            .field("default_microphone", &self.default_microphone)
            .field("default_location", &self.default_location)
            .field("default_files", &self.default_files)
            .field("access_log_enabled", &self.access_log_enabled)
            .field("access_log_retention_days", &self.access_log_retention_days)
            .field("encryption", &self.encryption)
            .field("protection", &self.protection)
            .field("app_grants", &debug_list(&self.app_grants, 8))
            .field("agent_grants", &debug_list(&self.agent_grants, 11))
            .field("activity_entries", &debug_list(&self.activity_entries, 8))
            .field("temp_grants", &debug_list(&self.temp_grants, 8))
            .field("prompts", &debug_list(&self.prompts, 8))
            .field("access_log", &debug_list(&self.access_log, 8))
            .field("next_prompt_id", &self.next_prompt_id)
            .field("audit", &debug_list(&self.audit, 8))
            .field("undo_stack", &debug_list(&self.undo_stack, 8))
            .field("next_seq", &self.next_seq)
            .finish()
    }
}
impl fmt::Debug for RowKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RowKind::Info(v) => f
                .debug_tuple("Info")
                .field(&bounded_detail(v, 256))
                .finish(),
            RowKind::Toggle { on, locked } => f
                .debug_struct("Toggle")
                .field("on", on)
                .field("locked", locked)
                .finish(),
            RowKind::Link { target, status } => f
                .debug_struct("Link")
                .field("target", target)
                .field("status", &bounded_text(status, 64))
                .finish(),
        }
    }
}
impl fmt::Debug for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Row")
            .field("id", &self.id)
            .field("section", &self.section)
            .field("label", &bounded_text(&self.label, 128))
            .field("desc", &bounded_detail(&self.desc, 256))
            .field("kind", &self.kind)
            .finish()
    }
}

// ---------- shared validation vocabulary ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Issue {
    pub severity: Severity,
    /// Stable machine-readable code, e.g. `"telemetry-locked"`.
    pub code: &'static str,
    pub message: String,
}

impl Issue {
    fn new(severity: Severity, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity,
            code,
            message: message.into(),
        }
    }
    fn warn(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Severity::Warning, code, message)
    }
    fn error(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(Severity::Error, code, message)
    }
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{:?}] {}: {}",
            self.severity,
            self.code,
            bounded_detail(&self.message, 256)
        )
    }
}

// ---------- app permissions ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PermissionKind {
    Camera,
    Microphone,
    Location,
    Files,
}

impl PermissionKind {
    pub const ALL: [PermissionKind; 4] = [
        PermissionKind::Camera,
        PermissionKind::Microphone,
        PermissionKind::Location,
        PermissionKind::Files,
    ];
    pub fn label(self) -> &'static str {
        match self {
            PermissionKind::Camera => "Camera",
            PermissionKind::Microphone => "Microphone",
            PermissionKind::Location => "Location",
            PermissionKind::Files => "Files",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            PermissionKind::Camera => "camera",
            PermissionKind::Microphone => "microphone",
            PermissionKind::Location => "location",
            PermissionKind::Files => "files",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        Self::ALL
            .iter()
            .copied()
            .find(|k| k.key() == key.trim().to_ascii_lowercase())
    }
}

/// Per-app decision. `Ask` is the implicit state for an app with no
/// grant row; it never grants access by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Deny,
    Ask,
    Allow,
}

impl Decision {
    pub fn key(self) -> &'static str {
        match self {
            Decision::Deny => "deny",
            Decision::Ask => "ask",
            Decision::Allow => "allow",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "deny" | "denied" | "off" => Some(Decision::Deny),
            "ask" | "prompt" => Some(Decision::Ask),
            "allow" | "allowed" | "on" => Some(Decision::Allow),
            _ => None,
        }
    }
}

/// How much of the filesystem a Files grant covers. Only meaningful
/// for `PermissionKind::Files`; validation strips it elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileScope {
    Documents,
    Downloads,
    Pictures,
    Home,
    /// Everything the user can read. Allowed, but always warned on.
    FullDisk,
}

impl FileScope {
    pub fn label(self) -> &'static str {
        match self {
            FileScope::Documents => "Documents only",
            FileScope::Downloads => "Downloads only",
            FileScope::Pictures => "Pictures only",
            FileScope::Home => "Home folder",
            FileScope::FullDisk => "Full disk",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            FileScope::Documents => "documents",
            FileScope::Downloads => "downloads",
            FileScope::Pictures => "pictures",
            FileScope::Home => "home",
            FileScope::FullDisk => "full_disk",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "documents" => Some(FileScope::Documents),
            "downloads" => Some(FileScope::Downloads),
            "pictures" => Some(FileScope::Pictures),
            "home" => Some(FileScope::Home),
            "full_disk" | "fulldisk" | "full" => Some(FileScope::FullDisk),
            _ => None,
        }
    }
    /// Does this scope cover a path under `area`? `area` is one of
    /// the scope keys; `Home` covers the home sub-areas, `FullDisk`
    /// covers everything. Unknown areas are covered only by
    /// `FullDisk`.
    pub fn covers(self, area: &str) -> bool {
        if area.len() > 32 {
            return false;
        }
        let area = area.trim().to_ascii_lowercase();
        match self {
            FileScope::FullDisk => true,
            FileScope::Home => matches!(
                area.as_str(),
                "home" | "documents" | "downloads" | "pictures"
            ),
            s => s.key() == area,
        }
    }
}

/// App ids are desktop-entry style (`org.example.App`) or plain
/// slugs (`firefox`). No paths, no whitespace, no `..`, so an id
/// can never double as a filesystem path or config injection.
pub fn valid_app_id(id: &str) -> bool {
    // Byte length judged before trimming a padded flood; the
    // first character must be a visible alphanumeric, so an
    // invisible/punctuation-only identity is refused.
    if id.len() > 256 {
        return false;
    }
    let id = id.trim();
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && !id.ends_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[derive(Clone, PartialEq, Eq)]
pub struct AppGrant {
    pub app_id: String,
    pub kind: PermissionKind,
    pub decision: Decision,
    /// Required for an allowed Files grant; `None` otherwise.
    pub scope: Option<FileScope>,
}

/// Result of an effective-access check, with the reason so the UI
/// can explain *why* instead of showing a bare denial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Allowed,
    /// Global switch for this kind is off; grants are inert.
    DeniedGlobalOff,
    /// The user explicitly denied this app.
    DeniedByUser,
    /// No standing grant: prompt the user, do not proceed yet.
    AskFirst,
    /// Files grant exists but does not cover the requested area.
    DeniedOutsideScope,
    /// No grant, and the default policy for this kind is deny.
    DeniedByDefault,
}

impl Access {
    pub fn is_allowed(self) -> bool {
        self == Access::Allowed
    }
    pub fn explain(self, kind: PermissionKind) -> String {
        match self {
            Access::Allowed => format!("{} access allowed", kind.label()),
            Access::DeniedGlobalOff => {
                format!("{} access is off for all apps", kind.label())
            }
            Access::DeniedByUser => format!("{} access denied for this app", kind.label()),
            Access::AskFirst => format!("Ask before allowing {} access", kind.label()),
            Access::DeniedOutsideScope => {
                "This app's file access does not cover that folder".into()
            }
            Access::DeniedByDefault => {
                format!("New apps are denied {} access by default", kind.label())
            }
        }
    }
}

// ---------- default policies, temporary grants, prompts, access log ----------

/// What happens for an app with no standing grant and no live
/// temporary grant. Deliberately has no `Allow` variant: a
/// default-allow policy would silently grant every future app
/// sensor/file access, so it is unrepresentable here and a
/// config asking for it is reported and ignored (see
/// `parse_config`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultPolicy {
    /// Prompt the user the first time each app asks.
    Ask,
    /// Refuse without prompting until the user grants the app
    /// explicitly in Settings.
    Deny,
}

impl DefaultPolicy {
    pub fn label(self) -> &'static str {
        match self {
            DefaultPolicy::Ask => "Ask each new app",
            DefaultPolicy::Deny => "Deny new apps",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            DefaultPolicy::Ask => "ask",
            DefaultPolicy::Deny => "deny",
        }
    }
    /// Strict: only `ask`/`deny` (plus `prompt` as an alias for
    /// ask). `allow` returns `None` on purpose.
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "ask" | "prompt" => Some(DefaultPolicy::Ask),
            "deny" | "denied" => Some(DefaultPolicy::Deny),
            _ => None,
        }
    }
}

impl Default for DefaultPolicy {
    fn default() -> Self {
        DefaultPolicy::Ask
    }
}

/// A short-lived grant: "allow once" from a prompt, or "allow
/// for N minutes" from Settings. Temporary grants are runtime
/// state only and are never written to config text, so a
/// restart can never resurrect one the user forgot about.
/// They are still inert while the global switch is off, and a
/// standing `Deny` always beats them.
#[derive(Clone, PartialEq, Eq)]
pub struct TempGrant {
    pub app_id: String,
    pub kind: PermissionKind,
    pub scope: Option<FileScope>,
    /// Unix seconds; `None` means bounded only by `uses_left`.
    pub expires_unix: Option<i64>,
    /// Remaining uses; `None` means bounded only by expiry.
    /// At least one of the two bounds must be present.
    pub uses_left: Option<u32>,
    pub granted_unix: i64,
}

impl TempGrant {
    pub fn is_live(&self, now_unix: i64) -> bool {
        self.expires_unix.is_none_or(|e| now_unix < e) && self.uses_left.is_none_or(|u| u > 0)
    }
    /// Seconds until expiry at `now_unix`, if time-bounded.
    pub fn seconds_left(&self, now_unix: i64) -> Option<i64> {
        self.expires_unix.map(|e| e.saturating_sub(now_unix).max(0))
    }
}

/// The four answers a permission prompt offers. `*Once` answers
/// store nothing standing; `*Always` answers write a standing
/// grant the user can later revoke in Settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptChoice {
    AllowOnce,
    AllowAlways,
    DenyOnce,
    DenyAlways,
}

impl PromptChoice {
    pub fn key(self) -> &'static str {
        match self {
            PromptChoice::AllowOnce => "allow_once",
            PromptChoice::AllowAlways => "allow_always",
            PromptChoice::DenyOnce => "deny_once",
            PromptChoice::DenyAlways => "deny_always",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "allow_once" | "once" => Some(PromptChoice::AllowOnce),
            "allow_always" | "always" => Some(PromptChoice::AllowAlways),
            "deny_once" => Some(PromptChoice::DenyOnce),
            "deny_always" | "never" => Some(PromptChoice::DenyAlways),
            _ => None,
        }
    }
    pub fn allows(self) -> bool {
        matches!(self, PromptChoice::AllowOnce | PromptChoice::AllowAlways)
    }
}

/// One queued permission prompt. The shell renders it; the
/// model only queues, deduplicates and resolves it. Prompts
/// expire so a stale dialog can never be answered hours later
/// for a request the app has long abandoned.
#[derive(Clone, PartialEq, Eq)]
pub struct PermissionPrompt {
    pub id: u64,
    pub app_id: String,
    pub kind: PermissionKind,
    /// Files area key the app asked for, if any. Never a path.
    pub area: Option<String>,
    pub requested_unix: i64,
    pub expires_unix: i64,
}

impl PermissionPrompt {
    pub fn question(&self) -> String {
        match self.kind {
            PermissionKind::Files => match &self.area {
                Some(area) => format!(
                    "Allow {} to access your {} folder?",
                    bounded_text(&self.app_id, 128),
                    bounded_text(area, 32)
                ),
                None => format!(
                    "Allow {} to access your files?",
                    bounded_text(&self.app_id, 128)
                ),
            },
            kind => format!(
                "Allow {} to use your {}?",
                bounded_text(&self.app_id, 128),
                kind.label().to_ascii_lowercase()
            ),
        }
    }
}

/// How long a queued prompt stays answerable.
pub const PROMPT_TTL_SECS: i64 = 120;
/// Cap on queued prompts; a misbehaving app cannot flood the
/// shell with dialogs (further requests are denied, logged).
pub const MAX_PENDING_PROMPTS: usize = 16;
/// Cap on temporary grants held at once.
pub const MAX_TEMP_GRANTS: usize = 256;
/// Cap on recent-access entries kept in memory.
pub const MAX_ACCESS_ENTRIES: usize = 1000;
/// Longest temporary grant the model will create (24 h).
pub const MAX_TEMP_GRANT_SECS: i64 = 86_400;

/// Outcome recorded for one access attempt. `Prompted` means
/// the user had not answered yet when the attempt was logged;
/// the resolution logs its own entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessOutcome {
    Allowed,
    AllowedTemporary,
    Denied,
    Prompted,
}

impl AccessOutcome {
    pub fn key(self) -> &'static str {
        match self {
            AccessOutcome::Allowed => "allowed",
            AccessOutcome::AllowedTemporary => "allowed_temporary",
            AccessOutcome::Denied => "denied",
            AccessOutcome::Prompted => "prompted",
        }
    }
    pub fn is_allowed(self) -> bool {
        matches!(
            self,
            AccessOutcome::Allowed | AccessOutcome::AllowedTemporary
        )
    }
}

/// One recent-access entry: which app touched (or tried to
/// touch) which permission, when, and what happened. Holds no
/// paths, coordinates, or content — `area` is a scope key such
/// as `"documents"`, never a filesystem path.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessEntry {
    pub at_unix: i64,
    pub app_id: String,
    pub kind: PermissionKind,
    pub outcome: AccessOutcome,
    pub area: Option<String>,
}

impl AccessEntry {
    pub fn describe(&self) -> String {
        let what = match self.outcome {
            AccessOutcome::Allowed => "was allowed",
            AccessOutcome::AllowedTemporary => "was allowed once",
            AccessOutcome::Denied => "was denied",
            AccessOutcome::Prompted => "asked for",
        };
        match &self.area {
            Some(area) => format!(
                "{} {} {} access ({})",
                bounded_text(&self.app_id, 128),
                what,
                self.kind.label().to_ascii_lowercase(),
                bounded_text(area, 32)
            ),
            None => format!(
                "{} {} {} access",
                bounded_text(&self.app_id, 128),
                what,
                self.kind.label().to_ascii_lowercase()
            ),
        }
    }
}

/// Result of `request_access`: proceed, refuse, or show the
/// queued prompt and wait for `resolve_prompt`.
#[derive(Clone, PartialEq, Eq)]
pub enum AccessRequest {
    Allowed,
    Denied(Access),
    Prompt(PermissionPrompt),
}

/// Per-(app, kind) usage roll-up for the "recently used by"
/// lists and the agent facade.
#[derive(Clone, PartialEq, Eq)]
pub struct UsageSummary {
    pub app_id: String,
    pub kind: PermissionKind,
    pub allowed: usize,
    pub denied: usize,
    pub prompted: usize,
    pub last_unix: i64,
}

/// Per-kind overview card data for the permissions page header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KindOverview {
    pub kind: PermissionKind,
    pub global_on: bool,
    pub default_policy: DefaultPolicy,
    pub allowed_apps: usize,
    pub denied_apps: usize,
    pub ask_apps: usize,
    pub temp_grants: usize,
    pub pending_prompts: usize,
    pub last_access_unix: Option<i64>,
}

/// One cell of the app x permission matrix the page renders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatrixCell {
    pub kind: PermissionKind,
    /// Standing decision (`Ask` when no grant row exists).
    pub decision: Decision,
    pub scope: Option<FileScope>,
    pub has_temp_grant: bool,
    pub last_access_unix: Option<i64>,
}

/// Settings navigation entry for the privacy surface: stable
/// id, internal route, and the search keywords that should
/// find it. Keywords are plain words; matching is substring
/// over the joined keyword text (see `matches_privacy_query`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivacyNavEntry {
    pub id: &'static str,
    pub label: &'static str,
    pub route: &'static str,
    pub keywords: &'static str,
}

pub const PRIVACY_NAV: [PrivacyNavEntry; 6] = [
    PrivacyNavEntry {
        id: "privacy.permissions",
        label: "App permissions",
        route: "@settings/privacy-security/permissions",
        keywords: "permissions camera microphone mic location files folders grant revoke allow deny ask default policy",
    },
    PrivacyNavEntry {
        id: "privacy.recent-access",
        label: "Recent permission access",
        route: "@settings/privacy-security/recent-access",
        keywords: "recent access usage history who used camera microphone location log",
    },
    PrivacyNavEntry {
        id: "privacy.agent-access",
        label: "Agent permissions",
        route: "@settings/privacy-security/agent",
        keywords: "agent ai automation capabilities audit undo allow once",
    },
    PrivacyNavEntry {
        id: "privacy.activity",
        label: "Activity history",
        route: "@settings/privacy-security/activity",
        keywords: "activity history timeline record clear retention",
    },
    PrivacyNavEntry {
        id: "privacy.diagnostics",
        label: "Diagnostics & telemetry",
        route: "@settings/privacy-security/diagnostics",
        keywords: "telemetry diagnostics crash reports data collection feedback",
    },
    PrivacyNavEntry {
        id: "privacy.security-status",
        label: "Security status",
        route: "@settings/privacy-security/status",
        keywords: "firewall antivirus encryption disk lock screen protection scan",
    },
];

/// Every keyword that should surface the privacy page in
/// settings search, deduplicated, in nav order.
pub fn privacy_search_keywords() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for entry in PRIVACY_NAV {
        for word in entry.keywords.split_whitespace() {
            if !out.contains(&word) {
                out.push(word);
            }
        }
    }
    out
}

/// Nav entries matching a settings-search query. Empty query
/// matches everything; otherwise every whitespace-separated
/// term must appear in the label or keywords.
pub fn matches_privacy_query(query: &str) -> Vec<&'static PrivacyNavEntry> {
    if query.len() > 512 {
        return Vec::new();
    }
    let terms: Vec<String> = query
        .split_whitespace()
        .take(16)
        .map(|t| t.to_ascii_lowercase())
        .collect();
    PRIVACY_NAV
        .iter()
        .filter(|e| {
            let hay = format!("{} {}", e.label, e.keywords).to_ascii_lowercase();
            terms.iter().all(|t| hay.contains(t.as_str()))
        })
        .collect()
}

// ---------- telemetry, diagnostics, activity history ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    /// Local crash/diagnostic reports. Off by default.
    pub local_reports: bool,
    /// Locked `true`: sharing a report always needs consent for
    /// that specific report; there is no standing upload consent.
    pub share_requires_consent: bool,
    /// Locked `true`: paths and user names are redacted from any
    /// report before it is shown or shared.
    pub redact_paths: bool,
    /// Local retention, clamped to 1..=90 days.
    pub retention_days: u16,
}

impl Default for Diagnostics {
    fn default() -> Self {
        Self {
            local_reports: false,
            share_requires_consent: true,
            redact_paths: true,
            retention_days: 30,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityHistory {
    /// Off by default. When off, `record_activity` stores nothing.
    pub enabled: bool,
    /// Clamped to 1..=365 days.
    pub retention_days: u16,
    /// Clamped to 10..=5000 entries; oldest dropped first.
    pub max_entries: usize,
}

impl Default for ActivityHistory {
    fn default() -> Self {
        Self {
            enabled: false,
            retention_days: 30,
            max_entries: 500,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ActivityEntry {
    pub at_unix: i64,
    pub category: String,
    /// Already redacted/truncated by `record_activity`.
    pub summary: String,
}

// ---------- encryption & protection status (probe-supplied) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionState {
    Unknown,
    Encrypted,
    NotEncrypted,
    PartiallyEncrypted,
}

impl EncryptionState {
    pub fn label(self) -> &'static str {
        match self {
            EncryptionState::Unknown => "Unknown",
            EncryptionState::Encrypted => "Encrypted",
            EncryptionState::NotEncrypted => "Not encrypted",
            EncryptionState::PartiallyEncrypted => "Partially encrypted",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionStatus {
    pub disk: EncryptionState,
    pub home_folder: EncryptionState,
    /// e.g. "LUKS2", "FileVault", "BitLocker"; empty if unknown.
    /// Display only; this model never claims an algorithm it was
    /// not told about.
    pub algorithm: String,
    /// Whether the user confirmed a recovery key is backed up
    /// somewhere other than this device.
    pub recovery_key_backed_up: bool,
}

impl Default for EncryptionStatus {
    fn default() -> Self {
        Self {
            disk: EncryptionState::Unknown,
            home_folder: EncryptionState::Unknown,
            algorithm: String::new(),
            recovery_key_backed_up: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Unknown,
    On,
    Off,
    NotInstalled,
}

impl ServiceState {
    pub fn label(self) -> &'static str {
        match self {
            ServiceState::Unknown => "Unknown",
            ServiceState::On => "On",
            ServiceState::Off => "Off",
            ServiceState::NotInstalled => "Not installed",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "unknown" => Some(ServiceState::Unknown),
            "on" | "active" | "running" => Some(ServiceState::On),
            "off" | "inactive" | "stopped" => Some(ServiceState::Off),
            "not_installed" | "missing" | "none" => Some(ServiceState::NotInstalled),
            _ => None,
        }
    }
}

/// Firewall / antivirus status as reported by a system probe.
/// Timestamps are unix seconds; `None` means "probe did not say",
/// which health evaluation treats as unknown, never as fresh.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProtectionStatus {
    pub firewall: ServiceState,
    pub antivirus: ServiceState,
    pub antivirus_name: String,
    pub last_scan_unix: Option<i64>,
    pub definitions_updated_unix: Option<i64>,
}

impl Default for ServiceState {
    fn default() -> Self {
        ServiceState::Unknown
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Good,
    Warning,
    Critical,
    Unknown,
}

impl Health {
    pub fn label(self) -> &'static str {
        match self {
            Health::Good => "Protected",
            Health::Warning => "Needs attention",
            Health::Critical => "At risk",
            Health::Unknown => "Status unknown",
        }
    }
}

/// A link row target. Internal shell routes only; opening the
/// owning surface is the shell's job.
#[derive(Clone, PartialEq, Eq)]
pub struct SecurityLink {
    pub id: &'static str,
    pub label: &'static str,
    pub desc: String,
    /// Internal route, e.g. `@settings/privacy-security/firewall`.
    pub target: &'static str,
    pub status: String,
}

// ---------- agent permissions, audit, undo ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AgentCapability {
    ReadFiles,
    WriteFiles,
    DeleteFiles,
    RunCommands,
    NetworkAccess,
    SendMessages,
    SpendMoney,
    ChangeSettings,
    UseCamera,
    UseMicrophone,
    UseLocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Low,
    Medium,
    High,
    Critical,
}

impl AgentCapability {
    pub const ALL: [AgentCapability; 11] = [
        AgentCapability::ReadFiles,
        AgentCapability::WriteFiles,
        AgentCapability::DeleteFiles,
        AgentCapability::RunCommands,
        AgentCapability::NetworkAccess,
        AgentCapability::SendMessages,
        AgentCapability::SpendMoney,
        AgentCapability::ChangeSettings,
        AgentCapability::UseCamera,
        AgentCapability::UseMicrophone,
        AgentCapability::UseLocation,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentCapability::ReadFiles => "Read files",
            AgentCapability::WriteFiles => "Write files",
            AgentCapability::DeleteFiles => "Delete files",
            AgentCapability::RunCommands => "Run commands",
            AgentCapability::NetworkAccess => "Network access",
            AgentCapability::SendMessages => "Send messages",
            AgentCapability::SpendMoney => "Spend money",
            AgentCapability::ChangeSettings => "Change settings",
            AgentCapability::UseCamera => "Use camera",
            AgentCapability::UseMicrophone => "Use microphone",
            AgentCapability::UseLocation => "Use location",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            AgentCapability::ReadFiles => "read_files",
            AgentCapability::WriteFiles => "write_files",
            AgentCapability::DeleteFiles => "delete_files",
            AgentCapability::RunCommands => "run_commands",
            AgentCapability::NetworkAccess => "network",
            AgentCapability::SendMessages => "send_messages",
            AgentCapability::SpendMoney => "spend_money",
            AgentCapability::ChangeSettings => "change_settings",
            AgentCapability::UseCamera => "camera",
            AgentCapability::UseMicrophone => "microphone",
            AgentCapability::UseLocation => "location",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.key() == key.trim().to_ascii_lowercase())
    }
    pub fn risk(self) -> Risk {
        match self {
            AgentCapability::ReadFiles | AgentCapability::UseLocation => Risk::Medium,
            AgentCapability::WriteFiles
            | AgentCapability::NetworkAccess
            | AgentCapability::ChangeSettings
            | AgentCapability::UseCamera
            | AgentCapability::UseMicrophone => Risk::High,
            AgentCapability::DeleteFiles
            | AgentCapability::RunCommands
            | AgentCapability::SendMessages
            | AgentCapability::SpendMoney => Risk::Critical,
        }
    }
    /// Critical capabilities may be allowed once, with explicit
    /// confirmation, but never as a standing grant.
    pub fn standing_allow_forbidden(self) -> bool {
        self.risk() == Risk::Critical
    }
    /// The app-permission kind that must also be globally on for
    /// sensor capabilities, so an agent grant can never bypass the
    /// user's camera/mic/location master switch.
    pub fn gated_by(self) -> Option<PermissionKind> {
        match self {
            AgentCapability::UseCamera => Some(PermissionKind::Camera),
            AgentCapability::UseMicrophone => Some(PermissionKind::Microphone),
            AgentCapability::UseLocation => Some(PermissionKind::Location),
            AgentCapability::ReadFiles
            | AgentCapability::WriteFiles
            | AgentCapability::DeleteFiles => Some(PermissionKind::Files),
            _ => None,
        }
    }
}

/// Standing agent decision. Default for every capability is
/// `Deny`; absence of a grant row means `Deny`, not `Ask`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentDecision {
    Deny,
    Ask,
    /// Standing allow. Forbidden for critical capabilities.
    Allow,
    /// One authorization, then back to `Deny`. Consumed by
    /// `authorize_agent`.
    AllowOnce,
}

impl AgentDecision {
    pub fn key(self) -> &'static str {
        match self {
            AgentDecision::Deny => "deny",
            AgentDecision::Ask => "ask",
            AgentDecision::Allow => "allow",
            AgentDecision::AllowOnce => "allow_once",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "deny" | "denied" | "off" => Some(AgentDecision::Deny),
            "ask" | "prompt" => Some(AgentDecision::Ask),
            "allow" | "allowed" | "on" => Some(AgentDecision::Allow),
            "allow_once" | "once" => Some(AgentDecision::AllowOnce),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentGrant {
    pub capability: AgentCapability,
    pub decision: AgentDecision,
    /// Optional expiry (unix seconds). An expired grant is `Deny`.
    pub expires_unix: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    Allowed,
    Denied,
    /// Needs the user's confirmation before anything happens.
    PendingConfirmation,
    Completed,
    Failed,
    Undone,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Monotonic sequence number, never reused even after the log
    /// is capped.
    pub seq: u64,
    pub at_unix: i64,
    pub agent: String,
    pub capability: AgentCapability,
    /// Redacted, truncated description of the target/action.
    pub summary: String,
    pub outcome: AuditOutcome,
}

#[derive(Clone, PartialEq, Eq)]
pub struct UndoEntry {
    pub id: u64,
    pub at_unix: i64,
    pub agent: String,
    pub capability: AgentCapability,
    /// What was done, redacted.
    pub summary: String,
    /// How to reverse it, redacted (e.g. the restore path). The
    /// shell/executor performs the reversal; this model only
    /// tracks that it is available, unexpired, and used once.
    pub inverse: String,
    pub expires_unix: Option<i64>,
    pub undone: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoError {
    NotFound,
    AlreadyUndone,
    Expired,
}

impl fmt::Display for UndoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UndoError::NotFound => write!(f, "no such undoable action"),
            UndoError::AlreadyUndone => write!(f, "action was already undone"),
            UndoError::Expired => write!(f, "undo window has expired"),
        }
    }
}

impl std::error::Error for UndoError {}

/// Mask credential material and bound to 160 chars, so
/// audit/activity text can be shown and exported without
/// leaking secrets. One judgement class (see `redact_detail`):
/// credential-key assignments in glued/spaced/split/encoded
/// shapes, bearer/basic markers, and URL userinfo, judged on a
/// bounded prefix before any whole-flood scan or clone. Benign
/// secretary/tokenizer/password-policy/monkey text is exact; a
/// plain tail after an assignment is eaten whole (pinned
/// fail-closed boundary).
pub fn redact_summary(text: &str) -> String {
    bounded_detail(text, 160)
}

// ---------- the settings aggregate ----------

pub const MAX_AUDIT_ENTRIES: usize = 1000;
pub const MAX_UNDO_ENTRIES: usize = 200;
/// Antivirus scan/definitions older than this are stale.
pub const SCAN_STALE_SECS: i64 = 7 * 86_400;

#[derive(Clone, PartialEq)]
pub struct PrivacySecuritySettings {
    // Global master switches; all off by default.
    pub camera: bool,
    pub microphone: bool,
    pub location: bool,
    pub files: bool,
    /// Locked off. Present as a field so a config file asking for
    /// telemetry round-trips through validation and is reported,
    /// but `effective_telemetry()` is always `false` and
    /// `sanitize()` forces this back to `false`.
    pub telemetry: bool,
    pub diagnostics: Diagnostics,
    pub activity: ActivityHistory,
    /// Minutes of inactivity before the screen locks; 0 = never
    /// (allowed, but warned on). Clamped to 0..=240.
    pub auto_lock_minutes: u16,
    pub require_password_on_wake: bool,
    // Default policy for apps with no grant, per kind.
    default_camera: DefaultPolicy,
    default_microphone: DefaultPolicy,
    default_location: DefaultPolicy,
    default_files: DefaultPolicy,
    /// Recent-access log switch. On by default so the user can
    /// see which app used a sensor; entries hold no paths,
    /// coordinates or content, and turning it off stops all
    /// recording (clearing is a separate, explicit action).
    pub access_log_enabled: bool,
    /// Clamped to 1..=90 days.
    pub access_log_retention_days: u16,
    // Probe-supplied status; not persisted in the config text.
    pub encryption: EncryptionStatus,
    pub protection: ProtectionStatus,
    app_grants: Vec<AppGrant>,
    agent_grants: Vec<AgentGrant>,
    activity_entries: Vec<ActivityEntry>,
    temp_grants: Vec<TempGrant>,
    prompts: Vec<PermissionPrompt>,
    access_log: Vec<AccessEntry>,
    next_prompt_id: u64,
    audit: Vec<AuditEntry>,
    undo_stack: Vec<UndoEntry>,
    next_seq: u64,
}

impl Default for PrivacySecuritySettings {
    fn default() -> Self {
        Self {
            camera: false,
            microphone: false,
            location: false,
            files: false,
            telemetry: false,
            diagnostics: Diagnostics::default(),
            activity: ActivityHistory::default(),
            auto_lock_minutes: 5,
            require_password_on_wake: true,
            default_camera: DefaultPolicy::Ask,
            default_microphone: DefaultPolicy::Ask,
            default_location: DefaultPolicy::Ask,
            default_files: DefaultPolicy::Ask,
            access_log_enabled: true,
            access_log_retention_days: 7,
            encryption: EncryptionStatus::default(),
            protection: ProtectionStatus::default(),
            app_grants: Vec::new(),
            agent_grants: Vec::new(),
            activity_entries: Vec::new(),
            temp_grants: Vec::new(),
            prompts: Vec::new(),
            access_log: Vec::new(),
            next_prompt_id: 1,
            audit: Vec::new(),
            undo_stack: Vec::new(),
            next_seq: 1,
        }
    }
}

impl PrivacySecuritySettings {
    pub fn global_enabled(&self, kind: PermissionKind) -> bool {
        match kind {
            PermissionKind::Camera => self.camera,
            PermissionKind::Microphone => self.microphone,
            PermissionKind::Location => self.location,
            PermissionKind::Files => self.files,
        }
    }

    pub fn set_global(&mut self, kind: PermissionKind, on: bool) {
        match kind {
            PermissionKind::Camera => self.camera = on,
            PermissionKind::Microphone => self.microphone = on,
            PermissionKind::Location => self.location = on,
            PermissionKind::Files => self.files = on,
        }
        // Turning a master switch off never deletes per-app
        // grants; they simply become inert until it is back on.
    }

    /// Telemetry cannot be turned on. Returns the issue explaining
    /// why, for the UI status line.
    pub fn set_telemetry(&mut self, on: bool) -> Result<(), Issue> {
        self.telemetry = false;
        if on {
            Err(Issue::error(
                "telemetry-locked",
                "Telemetry is always off in Crabby; nothing is collected",
            ))
        } else {
            Ok(())
        }
    }

    pub fn effective_telemetry(&self) -> bool {
        false
    }

    // ----- app grants -----

    pub fn app_grants(&self) -> &[AppGrant] {
        &self.app_grants
    }

    pub fn app_decision(&self, app_id: &str, kind: PermissionKind) -> Decision {
        if !valid_app_id(app_id) {
            return Decision::Ask;
        }
        if self.app_grants.len() > MAX_GRANT_SCAN {
            // Flooded grant table cannot be judged safely;
            // fail closed rather than honour a buried allow.
            return Decision::Deny;
        }
        // Duplicates merge most-restrictively, never first-wins:
        // a forged allow beside a deny still denies.
        let rank = |d: Decision| match d {
            Decision::Deny => 0,
            Decision::Ask => 1,
            Decision::Allow => 2,
        };
        self.app_grants
            .iter()
            .filter(|g| g.app_id == app_id && g.kind == kind)
            .map(|g| g.decision)
            .min_by_key(|d| rank(*d))
            .unwrap_or(Decision::Ask)
    }

    /// Insert or replace one grant, validating the app id and the
    /// Files-scope rules up front (config loading uses the lenient
    /// `sanitize` path instead).
    pub fn set_app_permission(
        &mut self,
        app_id: &str,
        kind: PermissionKind,
        decision: Decision,
        scope: Option<FileScope>,
    ) -> Result<(), Issue> {
        if app_id.len() > 256 || !valid_app_id(app_id) {
            return Err(Issue::error(
                "invalid-app-id",
                format!("{} is not a valid app id", bounded_text(app_id, 64)),
            ));
        }
        let app_id = app_id.trim();
        if kind != PermissionKind::Files && scope.is_some() {
            return Err(Issue::error(
                "scope-not-applicable",
                format!("{} grants do not take a file scope", kind.label()),
            ));
        }
        if kind == PermissionKind::Files && decision == Decision::Allow && scope.is_none() {
            return Err(Issue::error(
                "files-scope-required",
                "Allowing file access requires choosing a folder scope",
            ));
        }
        if self.app_grants.len() > MAX_GRANT_SCAN {
            self.app_grants.clear();
        }
        let replacing = self
            .app_grants
            .iter()
            .any(|g| g.app_id == app_id && g.kind == kind);
        if !replacing && self.app_grants.len() >= MAX_APP_GRANTS {
            return Err(Issue::error(
                "too-many-app-grants",
                "Too many app grants to judge safely",
            ));
        }
        self.app_grants
            .retain(|g| !(g.app_id == app_id && g.kind == kind));
        self.app_grants.push(AppGrant {
            app_id: app_id.to_string(),
            kind,
            decision,
            scope: if kind == PermissionKind::Files {
                scope
            } else {
                None
            },
        });
        self.app_grants
            .sort_by(|a, b| a.app_id.cmp(&b.app_id).then(a.kind.key().cmp(b.kind.key())));
        Ok(())
    }

    pub fn revoke_app_permission(&mut self, app_id: &str, kind: PermissionKind) -> bool {
        let before = self.app_grants.len();
        self.app_grants
            .retain(|g| !(g.app_id == app_id && g.kind == kind));
        self.app_grants.len() != before
    }

    /// Remove every grant for an app (e.g. on uninstall).
    pub fn revoke_all_for_app(&mut self, app_id: &str) -> usize {
        let before = self.app_grants.len();
        self.app_grants.retain(|g| g.app_id != app_id);
        before - self.app_grants.len()
    }

    pub fn apps_with(&self, kind: PermissionKind, decision: Decision) -> Vec<&str> {
        self.app_grants
            .iter()
            .take(MAX_GRANT_SCAN)
            .filter(|g| g.kind == kind && g.decision == decision)
            .map(|g| g.app_id.as_str())
            .take(MAX_APP_GRANTS)
            .collect()
    }

    /// Effective access for an app. `area` is only consulted for
    /// Files (a scope key such as `"documents"`); pass `None` for
    /// the other kinds.
    pub fn check_app(&self, app_id: &str, kind: PermissionKind, area: Option<&str>) -> Access {
        if !valid_app_id(app_id) {
            return Access::DeniedByUser;
        }
        if !self.global_enabled(kind) {
            return Access::DeniedGlobalOff;
        }
        match self.app_decision(app_id, kind) {
            Decision::Deny => Access::DeniedByUser,
            Decision::Ask => match self.default_policy(kind) {
                DefaultPolicy::Ask => Access::AskFirst,
                DefaultPolicy::Deny => Access::DeniedByDefault,
            },
            Decision::Allow => {
                if kind == PermissionKind::Files {
                    // Every duplicate allow grant's scope must
                    // cover the area; a narrow duplicate cannot
                    // be widened by a broad one, and a scoped
                    // grant with no established area is not an
                    // area-less allow (proof26).
                    let Some(area) = area else {
                        return Access::AskFirst;
                    };
                    let mut any = false;
                    for g in self
                        .app_grants
                        .iter()
                        .take(MAX_GRANT_SCAN)
                        .filter(|g| g.app_id == app_id && g.kind == kind)
                    {
                        any = true;
                        match g.scope {
                            None => return Access::AskFirst,
                            Some(scope) if !scope.covers(area) => {
                                return Access::DeniedOutsideScope;
                            }
                            Some(_) => {}
                        }
                    }
                    if any {
                        Access::Allowed
                    } else {
                        Access::AskFirst
                    }
                } else {
                    Access::Allowed
                }
            }
        }
    }

    // ----- agent grants, audit, undo -----

    pub fn agent_grants(&self) -> &[AgentGrant] {
        &self.agent_grants
    }

    /// Standing decision for a capability at `now_unix`.
    /// Deny-by-default: no grant row, or an expired one, is `Deny`.
    pub fn agent_decision(&self, cap: AgentCapability, now_unix: i64) -> AgentDecision {
        if self.agent_grants.len() > MAX_AGENT_GRANTS {
            return AgentDecision::Deny;
        }
        // Duplicates merge most-restrictively; an expired row
        // is a deny and wins over a live allow duplicate.
        let rank = |d: AgentDecision| match d {
            AgentDecision::Deny => 0,
            AgentDecision::Ask => 1,
            AgentDecision::AllowOnce => 2,
            AgentDecision::Allow => 3,
        };
        self.agent_grants
            .iter()
            .filter(|g| g.capability == cap)
            .map(|g| {
                if g.expires_unix.is_some_and(|e| now_unix >= e) {
                    AgentDecision::Deny
                } else {
                    g.decision
                }
            })
            .min_by_key(|d| rank(*d))
            .unwrap_or(AgentDecision::Deny)
    }

    pub fn set_agent_permission(
        &mut self,
        cap: AgentCapability,
        decision: AgentDecision,
        expires_unix: Option<i64>,
    ) -> Result<(), Issue> {
        if decision == AgentDecision::Allow && cap.standing_allow_forbidden() {
            return Err(Issue::error(
                "agent-standing-allow-forbidden",
                format!(
                    "{} is high-risk: allow it once or ask each time, never as a standing grant",
                    cap.label()
                ),
            ));
        }
        if self.agent_grants.len() > MAX_AGENT_GRANTS {
            self.agent_grants.clear();
        }
        self.agent_grants.retain(|g| g.capability != cap);
        // Deny is the default, so storing it explicitly is only
        // needed to record an expiry-free explicit denial; keep
        // the row either way so the UI can show the choice.
        self.agent_grants.push(AgentGrant {
            capability: cap,
            decision,
            expires_unix,
        });
        self.agent_grants.sort_by_key(|g| g.capability.key());
        Ok(())
    }

    fn push_audit(
        &mut self,
        now_unix: i64,
        agent: &str,
        cap: AgentCapability,
        summary: &str,
        outcome: AuditOutcome,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() - MAX_AUDIT_ENTRIES + 1;
            self.audit.drain(..excess);
        }
        self.audit.push(AuditEntry {
            seq,
            at_unix: now_unix,
            agent: bounded_identity(agent, 64, "unknown-agent"),
            capability: cap,
            summary: redact_summary(summary),
            outcome,
        });
        seq
    }

    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Authorize one agent action. Always writes an audit entry,
    /// including for denials. `AllowOnce` is consumed (back to
    /// deny-by-default) whether or not the caller then succeeds.
    /// Sensor/file capabilities additionally require the matching
    /// global app-permission switch to be on.
    pub fn authorize_agent(
        &mut self,
        agent: &str,
        cap: AgentCapability,
        summary: &str,
        now_unix: i64,
    ) -> AuditOutcome {
        // Invisible/punctuation-only or flooded agent identity
        // is refused, never authorized under a spoofed name.
        if agent.len() > 128 || !valid_identity_text(agent.trim(), 64) {
            self.push_audit(now_unix, agent, cap, summary, AuditOutcome::Denied);
            return AuditOutcome::Denied;
        }
        if let Some(kind) = cap.gated_by() {
            if !self.global_enabled(kind) {
                self.push_audit(now_unix, agent, cap, summary, AuditOutcome::Denied);
                return AuditOutcome::Denied;
            }
        }
        let outcome = match self.agent_decision(cap, now_unix) {
            AgentDecision::Allow => AuditOutcome::Allowed,
            AgentDecision::AllowOnce => {
                self.agent_grants.retain(|g| g.capability != cap);
                AuditOutcome::Allowed
            }
            AgentDecision::Ask => AuditOutcome::PendingConfirmation,
            AgentDecision::Deny => AuditOutcome::Denied,
        };
        self.push_audit(now_unix, agent, cap, summary, outcome);
        outcome
    }

    /// Record a finished agent action. When `inverse` is given the
    /// action becomes undoable until `undo_expires_unix` (or
    /// indefinitely); the returned id is the undo id, otherwise
    /// the audit sequence number.
    pub fn record_agent_action(
        &mut self,
        agent: &str,
        cap: AgentCapability,
        summary: &str,
        inverse: Option<&str>,
        success: bool,
        now_unix: i64,
        undo_expires_unix: Option<i64>,
    ) -> u64 {
        let outcome = if success {
            AuditOutcome::Completed
        } else {
            AuditOutcome::Failed
        };
        let seq = self.push_audit(now_unix, agent, cap, summary, outcome);
        let identity_ok = agent.len() <= 128 && valid_identity_text(agent.trim(), 64);
        if success && identity_ok {
            if let Some(inverse) = inverse {
                if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
                    let excess = self.undo_stack.len() - MAX_UNDO_ENTRIES + 1;
                    self.undo_stack.drain(..excess);
                }
                self.undo_stack.push(UndoEntry {
                    id: seq,
                    at_unix: now_unix,
                    agent: bounded_identity(agent, 64, "unknown-agent"),
                    capability: cap,
                    summary: redact_summary(summary),
                    inverse: redact_summary(inverse),
                    expires_unix: undo_expires_unix,
                    undone: false,
                });
                if self.undo_stack.len() > MAX_UNDO_ENTRIES {
                    let excess = self.undo_stack.len() - MAX_UNDO_ENTRIES;
                    self.undo_stack.drain(..excess);
                }
            }
        }
        seq
    }

    pub fn undoable(&self, now_unix: i64) -> Vec<&UndoEntry> {
        self.undo_stack
            .iter()
            .take(MAX_UNDO_ENTRIES)
            .filter(|u| !u.undone && u.expires_unix.is_none_or(|e| now_unix < e))
            .collect()
    }

    /// Mark an action undone (the caller performs the actual
    /// reversal described by `inverse`). One-shot: a second undo,
    /// an unknown id, or an expired window is an error, and the
    /// successful undo is itself audited.
    pub fn undo(&mut self, id: u64, now_unix: i64) -> Result<UndoEntry, UndoError> {
        let entry = self
            .undo_stack
            .iter_mut()
            .take(MAX_UNDO_ENTRIES)
            .find(|u| u.id == id)
            .ok_or(UndoError::NotFound)?;
        if entry.undone {
            return Err(UndoError::AlreadyUndone);
        }
        if entry.expires_unix.is_some_and(|e| now_unix >= e) {
            return Err(UndoError::Expired);
        }
        entry.undone = true;
        // Bounded copy: a forged entry's flooded fields are
        // judged/redacted before cloning, never echoed whole.
        let done = UndoEntry {
            id: entry.id,
            at_unix: entry.at_unix,
            agent: bounded_identity(&entry.agent, 64, "unknown-agent"),
            capability: entry.capability,
            summary: bounded_detail(&entry.summary, 160),
            inverse: bounded_detail(&entry.inverse, 160),
            expires_unix: entry.expires_unix,
            undone: true,
        };
        self.push_audit(
            now_unix,
            &done.agent.clone(),
            done.capability,
            &format!("Undo: {}", done.summary),
            AuditOutcome::Undone,
        );
        Ok(done)
    }

    // ----- activity history -----

    pub fn activity_entries(&self) -> &[ActivityEntry] {
        &self.activity_entries
    }

    /// Record one activity item. Stores nothing (and returns
    /// `false`) while history is disabled, which is the default.
    pub fn record_activity(&mut self, now_unix: i64, category: &str, summary: &str) -> bool {
        if !self.activity.enabled {
            return false;
        }
        // Identity judged by length first: invisible-only or
        // flooded category/summary stores nothing.
        if category.len() > 128 || !valid_identity_text(category.trim(), 48) {
            return false;
        }
        if !summary
            .chars()
            .take(512)
            .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
        {
            return false;
        }
        let max = self.activity.max_entries.clamp(10, 5000);
        if self.activity_entries.len() >= max {
            let excess = self.activity_entries.len() - max + 1;
            self.activity_entries.drain(..excess);
        }
        self.activity_entries.push(ActivityEntry {
            at_unix: now_unix,
            category: bounded_identity(category, 48, "general"),
            summary: redact_summary(summary),
        });
        self.prune_activity(now_unix);
        true
    }

    /// Drop entries past retention or over the cap. Returns how
    /// many were removed.
    pub fn prune_activity(&mut self, now_unix: i64) -> usize {
        let before = self.activity_entries.len();
        if self.activity_entries.len() > 5000 {
            let excess = self.activity_entries.len() - 5000;
            self.activity_entries.drain(..excess);
        }
        let cutoff =
            now_unix.saturating_sub(i64::from(self.activity.retention_days.clamp(1, 365)) * 86_400);
        self.activity_entries.retain(|e| e.at_unix >= cutoff);
        let max = self.activity.max_entries.clamp(10, 5000);
        if self.activity_entries.len() > max {
            let excess = self.activity_entries.len() - max;
            self.activity_entries.drain(..excess);
        }
        before - self.activity_entries.len()
    }

    pub fn clear_activity(&mut self) -> usize {
        let n = self.activity_entries.len();
        self.activity_entries.clear();
        n
    }

    // ----- status summaries & links -----

    /// Overall firewall/antivirus/encryption health with the
    /// reasons, worst-first. Unknown probe data yields `Unknown`
    /// (or a warning alongside a known-good half), never `Good`.
    pub fn protection_health(&self, now_unix: i64) -> (Health, Vec<String>) {
        let p = &self.protection;
        let mut health = Health::Good;
        let mut reasons: Vec<String> = Vec::new();
        let mut raise = |h: Health, why: String, health: &mut Health| {
            let rank = |x: Health| match x {
                Health::Good => 0,
                Health::Unknown => 1,
                Health::Warning => 2,
                Health::Critical => 3,
            };
            if rank(h) > rank(*health) {
                *health = h;
            }
            reasons.push(why);
        };
        match p.firewall {
            ServiceState::On => {}
            ServiceState::Off => raise(Health::Critical, "Firewall is off".into(), &mut health),
            ServiceState::NotInstalled => raise(
                Health::Warning,
                "No firewall is installed".into(),
                &mut health,
            ),
            ServiceState::Unknown => raise(
                Health::Unknown,
                "Firewall status unknown".into(),
                &mut health,
            ),
        }
        match p.antivirus {
            ServiceState::On => {
                if p.last_scan_unix
                    .is_none_or(|t| now_unix.saturating_sub(t) > SCAN_STALE_SECS)
                {
                    raise(
                        Health::Warning,
                        "Antivirus scan is overdue or never ran".into(),
                        &mut health,
                    );
                }
                if p.definitions_updated_unix
                    .is_none_or(|t| now_unix.saturating_sub(t) > SCAN_STALE_SECS)
                {
                    raise(
                        Health::Warning,
                        "Antivirus definitions are stale or unknown".into(),
                        &mut health,
                    );
                }
            }
            ServiceState::Off => raise(Health::Critical, "Antivirus is off".into(), &mut health),
            ServiceState::NotInstalled => raise(
                Health::Warning,
                "No antivirus is installed".into(),
                &mut health,
            ),
            ServiceState::Unknown => raise(
                Health::Unknown,
                "Antivirus status unknown".into(),
                &mut health,
            ),
        }
        match self.encryption.disk {
            EncryptionState::Encrypted => {
                if !self.encryption.recovery_key_backed_up {
                    raise(
                        Health::Warning,
                        "Disk is encrypted but no recovery-key backup is confirmed".into(),
                        &mut health,
                    );
                }
            }
            EncryptionState::NotEncrypted => {
                raise(Health::Warning, "Disk is not encrypted".into(), &mut health)
            }
            EncryptionState::PartiallyEncrypted => raise(
                Health::Warning,
                "Disk is only partially encrypted".into(),
                &mut health,
            ),
            EncryptionState::Unknown => raise(
                Health::Unknown,
                "Disk encryption status unknown".into(),
                &mut health,
            ),
        }
        if reasons.is_empty() {
            reasons.push("Firewall and antivirus on, disk encrypted".into());
        }
        (health, reasons)
    }

    pub fn encryption_summary(&self) -> String {
        let e = &self.encryption;
        let algo = if valid_identity_text(e.algorithm.trim(), 64) {
            format!(" ({})", bounded_text(e.algorithm.trim(), 64))
        } else {
            String::new()
        };
        format!(
            "Disk: {}{}; home folder: {}; recovery key backup {}",
            e.disk.label(),
            algo,
            e.home_folder.label(),
            if e.recovery_key_backed_up {
                "confirmed"
            } else {
                "not confirmed"
            }
        )
    }

    /// Status rows that link to the owning surface. The shell
    /// resolves `@settings/...` routes; this model never opens a
    /// browser or a system tool itself.
    pub fn security_links(&self, now_unix: i64) -> Vec<SecurityLink> {
        let (health, _) = self.protection_health(now_unix);
        let p = &self.protection;
        let av_name = bounded_identity(&p.antivirus_name, 128, "Antivirus");
        vec![
            SecurityLink {
                id: "security.overview",
                label: "Protection overview",
                desc: "Firewall, antivirus and encryption at a glance".into(),
                target: "@settings/privacy-security/overview",
                status: health.label().into(),
            },
            SecurityLink {
                id: "security.firewall",
                label: "Firewall",
                desc: "Managed by the system firewall service".into(),
                target: "@settings/privacy-security/firewall",
                status: p.firewall.label().into(),
            },
            SecurityLink {
                id: "security.antivirus",
                label: "Antivirus",
                desc: format!("{av_name}; scans and definitions"),
                target: "@settings/privacy-security/antivirus",
                status: p.antivirus.label().into(),
            },
            SecurityLink {
                id: "security.encryption",
                label: "Disk encryption",
                desc: self.encryption_summary(),
                target: "@settings/privacy-security/encryption",
                status: self.encryption.disk.label().into(),
            },
            SecurityLink {
                id: "security.agent_audit",
                label: "Agent activity & undo",
                desc: format!(
                    "{} audited decision(s), {} undoable action(s)",
                    self.audit.len(),
                    self.undoable(now_unix).len()
                ),
                target: "@settings/privacy-security/agent-audit",
                status: format!("{} entries", self.audit.len()),
            },
        ]
    }
}

// ---------- default policies, temporary grants, prompts, access log ----------

impl PrivacySecuritySettings {
    fn policy_slot(&mut self, kind: PermissionKind) -> &mut DefaultPolicy {
        match kind {
            PermissionKind::Camera => &mut self.default_camera,
            PermissionKind::Microphone => &mut self.default_microphone,
            PermissionKind::Location => &mut self.default_location,
            PermissionKind::Files => &mut self.default_files,
        }
    }

    pub fn default_policy(&self, kind: PermissionKind) -> DefaultPolicy {
        match kind {
            PermissionKind::Camera => self.default_camera,
            PermissionKind::Microphone => self.default_microphone,
            PermissionKind::Location => self.default_location,
            PermissionKind::Files => self.default_files,
        }
    }

    /// Set the default policy for new apps. There is no allow
    /// variant to pass (see `DefaultPolicy`); the string form
    /// used by config/agent callers goes through
    /// `set_default_policy_key`, which rejects `"allow"`.
    pub fn set_default_policy(&mut self, kind: PermissionKind, policy: DefaultPolicy) {
        *self.policy_slot(kind) = policy;
    }

    pub fn set_default_policy_key(&mut self, kind: PermissionKind, key: &str) -> Result<(), Issue> {
        match DefaultPolicy::from_key(key) {
            Some(policy) => {
                self.set_default_policy(kind, policy);
                Ok(())
            }
            None => Err(Issue::error(
                "default-policy-allow-forbidden",
                format!(
                    "{} is not a default policy; new apps are asked or denied, never allowed by default",
                    bounded_text(key, 64)
                ),
            )),
        }
    }

    // ----- temporary grants -----

    pub fn temp_grants(&self) -> &[TempGrant] {
        &self.temp_grants
    }

    /// Live temporary grants only, at `now_unix`.
    pub fn live_temp_grants(&self, now_unix: i64) -> Vec<&TempGrant> {
        self.temp_grants
            .iter()
            .take(MAX_TEMP_GRANTS)
            .filter(|g| g.is_live(now_unix))
            .collect()
    }

    fn validate_temp(
        &self,
        app_id: &str,
        kind: PermissionKind,
        scope: Option<FileScope>,
    ) -> Result<String, Issue> {
        if app_id.len() > 256 || !valid_app_id(app_id) {
            return Err(Issue::error(
                "invalid-app-id",
                format!("{} is not a valid app id", bounded_text(app_id, 64)),
            ));
        }
        let app_id = app_id.trim();
        if kind != PermissionKind::Files && scope.is_some() {
            return Err(Issue::error(
                "scope-not-applicable",
                format!("{} grants do not take a file scope", kind.label()),
            ));
        }
        if kind == PermissionKind::Files && scope.is_none() {
            return Err(Issue::error(
                "files-scope-required",
                "Allowing file access requires choosing a folder scope",
            ));
        }
        Ok(app_id.to_string())
    }

    /// Grant `app_id` access for the next `minutes` minutes
    /// (clamped to 1 minute..=24 hours). Replaces any existing
    /// temporary grant for the same app+kind.
    pub fn grant_temporary_minutes(
        &mut self,
        app_id: &str,
        kind: PermissionKind,
        scope: Option<FileScope>,
        minutes: i64,
        now_unix: i64,
    ) -> Result<(), Issue> {
        let app_id = self.validate_temp(app_id, kind, scope)?;
        let secs = (minutes.saturating_mul(60)).clamp(60, MAX_TEMP_GRANT_SECS);
        self.push_temp(TempGrant {
            app_id,
            kind,
            scope: if kind == PermissionKind::Files {
                scope
            } else {
                None
            },
            expires_unix: Some(now_unix.saturating_add(secs)),
            uses_left: None,
            granted_unix: now_unix,
        });
        Ok(())
    }

    /// Grant exactly `uses` accesses (clamped to 1..=100).
    pub fn grant_temporary_uses(
        &mut self,
        app_id: &str,
        kind: PermissionKind,
        scope: Option<FileScope>,
        uses: u32,
        now_unix: i64,
    ) -> Result<(), Issue> {
        let app_id = self.validate_temp(app_id, kind, scope)?;
        self.push_temp(TempGrant {
            app_id,
            kind,
            scope: if kind == PermissionKind::Files {
                scope
            } else {
                None
            },
            expires_unix: None,
            uses_left: Some(uses.clamp(1, 100)),
            granted_unix: now_unix,
        });
        Ok(())
    }

    fn push_temp(&mut self, grant: TempGrant) {
        if self.temp_grants.len() > MAX_GRANT_SCAN {
            self.temp_grants.clear();
        }
        self.temp_grants
            .retain(|g| !(g.app_id == grant.app_id && g.kind == grant.kind));
        if self.temp_grants.len() >= MAX_TEMP_GRANTS {
            let excess = self.temp_grants.len() - MAX_TEMP_GRANTS + 1;
            self.temp_grants.drain(..excess);
        }
        self.temp_grants.push(grant);
    }

    pub fn revoke_temporary(&mut self, app_id: &str, kind: PermissionKind) -> bool {
        let before = self.temp_grants.len();
        self.temp_grants
            .retain(|g| !(g.app_id == app_id && g.kind == kind));
        self.temp_grants.len() != before
    }

    /// Drop expired/exhausted temporary grants and stale
    /// prompts. Returns how many of each were removed.
    pub fn prune_transient(&mut self, now_unix: i64) -> (usize, usize) {
        let before = self.temp_grants.len();
        self.temp_grants.retain(|g| g.is_live(now_unix));
        let grants = before - self.temp_grants.len();
        let before = self.prompts.len();
        self.prompts.retain(|p| now_unix < p.expires_unix);
        (grants, before - self.prompts.len())
    }

    fn live_temp(&self, app_id: &str, kind: PermissionKind, now_unix: i64) -> Option<&TempGrant> {
        self.temp_grants
            .iter()
            .take(MAX_TEMP_GRANTS)
            .find(|g| g.app_id == app_id && g.kind == kind && g.is_live(now_unix))
    }

    /// Effective access at a point in time, including temporary
    /// grants and the default policy. Order: global switch,
    /// standing deny, standing allow (scope-checked), live
    /// temporary grant (scope-checked), default policy.
    /// Read-only: use `request_access` to consume a use and
    /// log the attempt.
    pub fn check_app_at(
        &self,
        app_id: &str,
        kind: PermissionKind,
        area: Option<&str>,
        now_unix: i64,
    ) -> Access {
        if !valid_app_id(app_id) {
            return Access::DeniedByUser;
        }
        if !self.global_enabled(kind) {
            return Access::DeniedGlobalOff;
        }
        match self.app_decision(app_id, kind) {
            Decision::Deny => return Access::DeniedByUser,
            Decision::Allow => {
                if kind != PermissionKind::Files {
                    return Access::Allowed;
                }
                let Some(area) = area else {
                    return Access::AskFirst;
                };
                for g in self
                    .app_grants
                    .iter()
                    .take(MAX_GRANT_SCAN)
                    .filter(|g| g.app_id == app_id && g.kind == kind)
                {
                    match g.scope {
                        None => return Access::AskFirst,
                        Some(scope) if !scope.covers(area) => {
                            return Access::DeniedOutsideScope;
                        }
                        Some(_) => {}
                    }
                }
                return Access::Allowed;
            }
            Decision::Ask => {}
        }
        if self.temp_grants.len() > MAX_GRANT_SCAN {
            return Access::DeniedByUser;
        }
        // Every live duplicate temporary grant must cover the
        // request; a narrow duplicate is never widened.
        let mut any_temp = false;
        for temp in self
            .temp_grants
            .iter()
            .filter(|g| g.app_id == app_id && g.kind == kind && g.is_live(now_unix))
        {
            any_temp = true;
            let access = self.scope_check(kind, temp.scope, area);
            if access != Access::Allowed {
                return access;
            }
        }
        if any_temp {
            return Access::Allowed;
        }
        match self.default_policy(kind) {
            DefaultPolicy::Ask => Access::AskFirst,
            DefaultPolicy::Deny => Access::DeniedByDefault,
        }
    }

    fn grant_scope(&self, app_id: &str, kind: PermissionKind) -> Option<FileScope> {
        // Narrowest scope among duplicates, for display.
        let rank = |s: FileScope| match s {
            FileScope::Documents | FileScope::Downloads | FileScope::Pictures => 0,
            FileScope::Home => 1,
            FileScope::FullDisk => 2,
        };
        self.app_grants
            .iter()
            .take(MAX_GRANT_SCAN)
            .filter(|g| g.app_id == app_id && g.kind == kind)
            .filter_map(|g| g.scope)
            .min_by_key(|s| rank(*s))
    }

    fn scope_check(
        &self,
        kind: PermissionKind,
        scope: Option<FileScope>,
        area: Option<&str>,
    ) -> Access {
        if kind != PermissionKind::Files {
            return Access::Allowed;
        }
        match (scope, area) {
            (Some(s), Some(a)) if !s.covers(a) => Access::DeniedOutsideScope,
            (None, _) => Access::AskFirst,
            (Some(_), None) => Access::AskFirst,
            _ => Access::Allowed,
        }
    }

    // ----- access requests & prompts -----

    pub fn pending_prompts(&self) -> &[PermissionPrompt] {
        &self.prompts
    }

    /// One app asking for access right now. Allowed/denied
    /// attempts are logged; an `AskFirst` outcome queues (or
    /// reuses) a prompt instead of granting anything. A live
    /// use-bounded temporary grant is consumed here, and only
    /// here, so peeking with `check_app_at` never burns a use.
    pub fn request_access(
        &mut self,
        app_id: &str,
        kind: PermissionKind,
        area: Option<&str>,
        now_unix: i64,
    ) -> AccessRequest {
        if app_id.len() > 256 || !valid_app_id(app_id) {
            self.record_access(now_unix, app_id, kind, AccessOutcome::Denied, area);
            return AccessRequest::Denied(Access::DeniedByUser);
        }
        let app_id = app_id.trim();
        // Area judged by length and normalised to a scope key
        // before any clone; path-like/flooded areas store none.
        let area_key: Option<String> = area.and_then(|a| {
            if a.len() > 32 {
                return None;
            }
            let lowered = a.trim().to_ascii_lowercase();
            FileScope::from_key(&lowered).map(|_| lowered)
        });
        self.prune_transient(now_unix);
        if self.prompts.len() > MAX_PENDING_PROMPTS {
            let excess = self.prompts.len() - MAX_PENDING_PROMPTS;
            self.prompts.drain(..excess);
        }
        let access = self.check_app_at(app_id, kind, area, now_unix);
        match access {
            Access::Allowed => {
                let temporary = self.app_decision(app_id, kind) != Decision::Allow;
                if temporary {
                    self.consume_temp_use(app_id, kind);
                }
                self.record_access(
                    now_unix,
                    app_id,
                    kind,
                    if temporary {
                        AccessOutcome::AllowedTemporary
                    } else {
                        AccessOutcome::Allowed
                    },
                    area_key.as_deref(),
                );
                AccessRequest::Allowed
            }
            Access::AskFirst => {
                if let Some(pos) = self
                    .prompts
                    .iter()
                    .take(MAX_PENDING_PROMPTS)
                    .position(|p| p.app_id == app_id && p.kind == kind)
                {
                    // Judge the stored prompt before cloning it.
                    if self.prompts[pos]
                        .area
                        .as_deref()
                        .is_some_and(|a| a.len() > 32 || FileScope::from_key(a).is_none())
                    {
                        self.prompts[pos].area = None;
                    }
                    return AccessRequest::Prompt(self.prompts[pos].clone());
                }
                if self.prompts.len() >= MAX_PENDING_PROMPTS {
                    self.record_access(
                        now_unix,
                        app_id,
                        kind,
                        AccessOutcome::Denied,
                        area_key.as_deref(),
                    );
                    return AccessRequest::Denied(Access::AskFirst);
                }
                let prompt = PermissionPrompt {
                    id: self.next_prompt_id,
                    app_id: app_id.to_string(),
                    kind,
                    area: area_key.clone(),
                    requested_unix: now_unix,
                    expires_unix: now_unix.saturating_add(PROMPT_TTL_SECS),
                };
                self.next_prompt_id = self.next_prompt_id.saturating_add(1);
                self.prompts.push(prompt.clone());
                self.record_access(
                    now_unix,
                    app_id,
                    kind,
                    AccessOutcome::Prompted,
                    area_key.as_deref(),
                );
                AccessRequest::Prompt(prompt)
            }
            denied => {
                self.record_access(
                    now_unix,
                    app_id,
                    kind,
                    AccessOutcome::Denied,
                    area_key.as_deref(),
                );
                AccessRequest::Denied(denied)
            }
        }
    }

    fn consume_temp_use(&mut self, app_id: &str, kind: PermissionKind) {
        if let Some(g) = self
            .temp_grants
            .iter_mut()
            .find(|g| g.app_id == app_id && g.kind == kind)
        {
            if let Some(uses) = g.uses_left.as_mut() {
                *uses = uses.saturating_sub(1);
            }
        }
        self.temp_grants
            .retain(|g| g.uses_left.is_none_or(|u| u > 0));
    }

    /// Answer a queued prompt. `scope` is required to allow
    /// Files (once or always) and rejected for other kinds.
    /// Returns the access the app now has for the area it
    /// asked about; the caller re-runs its request.
    pub fn resolve_prompt(
        &mut self,
        prompt_id: u64,
        choice: PromptChoice,
        scope: Option<FileScope>,
        now_unix: i64,
    ) -> Result<Access, Issue> {
        let Some(pos) = self
            .prompts
            .iter()
            .take(1024)
            .position(|p| p.id == prompt_id)
        else {
            return Err(Issue::error(
                "prompt-not-found",
                format!("no pending permission prompt {prompt_id}"),
            ));
        };
        // Judge identity/area before cloning the prompt.
        if !valid_app_id(&self.prompts[pos].app_id)
            || self.prompts[pos]
                .area
                .as_deref()
                .is_some_and(|a| a.len() > 32 || FileScope::from_key(a).is_none())
        {
            self.prompts.remove(pos);
            return Err(Issue::error(
                "prompt-invalid",
                "this permission prompt was invalid; the app must ask again",
            ));
        }
        let prompt = self.prompts[pos].clone();
        if now_unix >= prompt.expires_unix {
            self.prompts.remove(pos);
            return Err(Issue::error(
                "prompt-expired",
                "this permission prompt expired; the app must ask again",
            ));
        }
        if choice.allows() {
            // Validate before consuming the prompt, so a missing
            // file scope leaves the prompt answerable.
            self.validate_temp(&prompt.app_id, prompt.kind, scope)?;
        }
        self.prompts.remove(pos);
        match choice {
            PromptChoice::AllowOnce => {
                self.grant_temporary_uses(&prompt.app_id, prompt.kind, scope, 1, now_unix)?;
            }
            PromptChoice::AllowAlways => {
                self.set_app_permission(&prompt.app_id, prompt.kind, Decision::Allow, scope)?;
            }
            PromptChoice::DenyOnce => {}
            PromptChoice::DenyAlways => {
                self.set_app_permission(&prompt.app_id, prompt.kind, Decision::Deny, None)?;
            }
        }
        let access = self.check_app_at(
            &prompt.app_id,
            prompt.kind,
            prompt.area.as_deref(),
            now_unix,
        );
        self.record_access(
            now_unix,
            &prompt.app_id,
            prompt.kind,
            if choice.allows() && access.is_allowed() {
                AccessOutcome::Allowed
            } else {
                AccessOutcome::Denied
            },
            prompt.area.as_deref(),
        );
        Ok(access)
    }

    /// Dismiss a prompt without answering (treated as deny
    /// once; nothing is stored).
    pub fn dismiss_prompt(&mut self, prompt_id: u64) -> bool {
        let before = self.prompts.len();
        self.prompts.retain(|p| p.id != prompt_id);
        self.prompts.len() != before
    }

    // ----- recent-access log -----

    pub fn access_log(&self) -> &[AccessEntry] {
        &self.access_log
    }

    /// Record one attempt. Stores nothing while the log is
    /// disabled. Area is normalised to a scope key; anything
    /// path-like is dropped rather than stored.
    pub fn record_access(
        &mut self,
        now_unix: i64,
        app_id: &str,
        kind: PermissionKind,
        outcome: AccessOutcome,
        area: Option<&str>,
    ) -> bool {
        if !self.access_log_enabled {
            return false;
        }
        let area = area.and_then(|a| {
            if a.len() > 32 {
                return None;
            }
            let lowered = a.trim().to_ascii_lowercase();
            FileScope::from_key(&lowered).map(|_| lowered)
        });
        if self.access_log.len() >= MAX_ACCESS_ENTRIES {
            let excess = self.access_log.len() - MAX_ACCESS_ENTRIES + 1;
            self.access_log.drain(..excess);
        }
        self.access_log.push(AccessEntry {
            at_unix: now_unix,
            // Invalid/flooded identity stores a placeholder,
            // never an invisible or unbounded app id.
            app_id: if valid_app_id(app_id) {
                app_id.trim().to_string()
            } else {
                "invalid-app".to_string()
            },
            kind,
            outcome,
            area,
        });
        self.prune_access_log(now_unix);
        true
    }

    /// Drop entries past retention or over the cap.
    pub fn prune_access_log(&mut self, now_unix: i64) -> usize {
        let before = self.access_log.len();
        if self.access_log.len() > MAX_ACCESS_ENTRIES {
            let excess = self.access_log.len() - MAX_ACCESS_ENTRIES;
            self.access_log.drain(..excess);
        }
        let cutoff = now_unix
            .saturating_sub(i64::from(self.access_log_retention_days.clamp(1, 90)) * 86_400);
        self.access_log.retain(|e| e.at_unix >= cutoff);
        before - self.access_log.len()
    }

    pub fn clear_access_log(&mut self) -> usize {
        let n = self.access_log.len();
        self.access_log.clear();
        n
    }

    /// Newest-first recent entries, optionally filtered.
    pub fn recent_access(
        &self,
        kind: Option<PermissionKind>,
        app_id: Option<&str>,
        limit: usize,
    ) -> Vec<&AccessEntry> {
        if app_id.is_some_and(|a| a.len() > 256) {
            return Vec::new();
        }
        self.access_log
            .iter()
            .rev()
            .take(4096)
            .filter(|e| kind.is_none_or(|k| e.kind == k))
            .filter(|e| app_id.is_none_or(|a| e.app_id == a))
            .take(limit.min(MAX_ACCESS_ENTRIES))
            .collect()
    }

    /// Apps that were allowed `kind` since `since_unix`,
    /// most recent first, deduplicated.
    pub fn apps_recently_using(&self, kind: PermissionKind, since_unix: i64) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for e in self.access_log.iter().rev().take(4096) {
            if out.len() >= 1024 {
                break;
            }
            if e.kind == kind
                && e.at_unix >= since_unix
                && e.outcome.is_allowed()
                && seen.insert(e.app_id.as_str())
            {
                out.push(e.app_id.as_str());
            }
        }
        out
    }

    /// Usage roll-up since `since_unix`, busiest first.
    pub fn usage_summary(&self, since_unix: i64) -> Vec<UsageSummary> {
        let mut out: Vec<UsageSummary> = Vec::new();
        let mut index: std::collections::HashMap<(&str, PermissionKind), usize> =
            std::collections::HashMap::new();
        // Newest capped window only; hash index keeps the
        // roll-up linear instead of quadratic on forged logs.
        let start = self.access_log.len().saturating_sub(MAX_ACCESS_ENTRIES);
        for e in self.access_log[start..]
            .iter()
            .filter(|e| e.at_unix >= since_unix)
        {
            let row = match index.get(&(e.app_id.as_str(), e.kind)) {
                Some(&i) => &mut out[i],
                None => {
                    if out.len() >= 1024 {
                        continue;
                    }
                    index.insert((e.app_id.as_str(), e.kind), out.len());
                    out.push(UsageSummary {
                        app_id: bounded_text(&e.app_id, 128),
                        kind: e.kind,
                        allowed: 0,
                        denied: 0,
                        prompted: 0,
                        last_unix: e.at_unix,
                    });
                    out.last_mut().expect("just pushed")
                }
            };
            match e.outcome {
                AccessOutcome::Allowed | AccessOutcome::AllowedTemporary => row.allowed += 1,
                AccessOutcome::Denied => row.denied += 1,
                AccessOutcome::Prompted => row.prompted += 1,
            }
            row.last_unix = row.last_unix.max(e.at_unix);
        }
        out.sort_by(|a, b| {
            (b.allowed + b.denied + b.prompted)
                .cmp(&(a.allowed + a.denied + a.prompted))
                .then(b.last_unix.cmp(&a.last_unix))
                .then(a.app_id.cmp(&b.app_id))
        });
        out
    }

    pub fn last_access_unix(&self, app_id: &str, kind: PermissionKind) -> Option<i64> {
        if app_id.len() > 256 {
            return None;
        }
        self.access_log
            .iter()
            .rev()
            .take(4096)
            .find(|e| e.app_id == app_id && e.kind == kind && e.outcome.is_allowed())
            .map(|e| e.at_unix)
    }

    // ----- overviews for the page / facade -----

    pub fn kind_overview(&self, kind: PermissionKind, now_unix: i64) -> KindOverview {
        KindOverview {
            kind,
            global_on: self.global_enabled(kind),
            default_policy: self.default_policy(kind),
            allowed_apps: self.apps_with(kind, Decision::Allow).len(),
            denied_apps: self.apps_with(kind, Decision::Deny).len(),
            ask_apps: self.apps_with(kind, Decision::Ask).len(),
            temp_grants: self
                .temp_grants
                .iter()
                .take(MAX_TEMP_GRANTS)
                .filter(|g| g.kind == kind && g.is_live(now_unix))
                .count(),
            pending_prompts: self
                .prompts
                .iter()
                .take(MAX_PENDING_PROMPTS)
                .filter(|p| p.kind == kind)
                .count(),
            last_access_unix: self
                .access_log
                .iter()
                .rev()
                .take(4096)
                .find(|e| e.kind == kind && e.outcome.is_allowed())
                .map(|e| e.at_unix),
        }
    }

    pub fn permission_overview(&self, now_unix: i64) -> Vec<KindOverview> {
        PermissionKind::ALL
            .iter()
            .map(|k| self.kind_overview(*k, now_unix))
            .collect()
    }

    /// The app x permission matrix row for one app.
    pub fn app_matrix(&self, app_id: &str, now_unix: i64) -> Vec<MatrixCell> {
        PermissionKind::ALL
            .iter()
            .map(|kind| MatrixCell {
                kind: *kind,
                decision: self.app_decision(app_id, *kind),
                scope: self.grant_scope(app_id, *kind),
                has_temp_grant: self.live_temp(app_id, *kind, now_unix).is_some(),
                last_access_unix: self.last_access_unix(app_id, *kind),
            })
            .collect()
    }

    /// Every app id the page should list: standing grants,
    /// temporary grants and recent access, sorted.
    pub fn known_app_ids(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut push = |id: &str, out: &mut Vec<String>| {
            if out.len() < 1024 && valid_app_id(id) && seen.insert(id.trim().to_string()) {
                out.push(id.trim().to_string());
            }
        };
        for g in self.app_grants.iter().take(MAX_GRANT_SCAN) {
            push(&g.app_id, &mut out);
        }
        for g in self.temp_grants.iter().take(MAX_TEMP_GRANTS) {
            push(&g.app_id, &mut out);
        }
        for e in self.access_log.iter().rev().take(4096) {
            push(&e.app_id, &mut out);
        }
        out.sort();
        out
    }

    /// Reset every app permission to the private defaults:
    /// standing and temporary grants gone, prompts dismissed,
    /// default policies back to Ask. Global switches and the
    /// access log are left alone (separate user choices).
    /// Returns (standing removed, temporary removed).
    pub fn reset_app_permissions(&mut self) -> (usize, usize) {
        let standing = self.app_grants.len();
        let temp = self.temp_grants.len();
        self.app_grants.clear();
        self.temp_grants.clear();
        self.prompts.clear();
        for kind in PermissionKind::ALL {
            self.set_default_policy(kind, DefaultPolicy::Ask);
        }
        (standing, temp)
    }
}

// ---------- validation & sanitization ----------

impl PrivacySecuritySettings {
    /// Report every problem with the current state without
    /// changing it. `sanitize` fixes the fixable ones.
    pub fn validate(&self, now_unix: i64) -> Vec<Issue> {
        let mut issues = Vec::new();
        if self.telemetry {
            push_issue(
                &mut issues,
                Issue::error(
                    "telemetry-locked",
                    "Telemetry was requested in config; Crabby collects none and it stays off",
                ),
            );
        }
        if !self.diagnostics.share_requires_consent {
            push_issue(
                &mut issues,
                Issue::error(
                    "diagnostics-consent-locked",
                    "Sharing diagnostics always requires per-report consent",
                ),
            );
        }
        if !self.diagnostics.redact_paths {
            push_issue(
                &mut issues,
                Issue::error(
                    "diagnostics-redaction-locked",
                    "Diagnostics redaction cannot be turned off",
                ),
            );
        }
        if !(1..=90).contains(&self.diagnostics.retention_days) {
            push_issue(
                &mut issues,
                Issue::warn(
                    "diagnostics-retention-range",
                    "Diagnostics retention must be 1..=90 days",
                ),
            );
        }
        if !(1..=365).contains(&self.activity.retention_days) {
            push_issue(
                &mut issues,
                Issue::warn(
                    "activity-retention-range",
                    "Activity retention must be 1..=365 days",
                ),
            );
        }
        if !(10..=5000).contains(&self.activity.max_entries) {
            push_issue(
                &mut issues,
                Issue::warn(
                    "activity-cap-range",
                    "Activity history cap must be 10..=5000 entries",
                ),
            );
        }
        if self.auto_lock_minutes == 0 {
            push_issue(
                &mut issues,
                Issue::warn("auto-lock-never", "Screen never locks automatically"),
            );
        } else if self.auto_lock_minutes > 240 {
            push_issue(
                &mut issues,
                Issue::warn("auto-lock-range", "Auto-lock must be 0..=240 minutes"),
            );
        }
        if !self.require_password_on_wake {
            push_issue(
                &mut issues,
                Issue::warn(
                    "password-on-wake-off",
                    "No password is required when the device wakes",
                ),
            );
        }
        if self.app_grants.len() > MAX_APP_GRANTS {
            push_issue(&mut issues, Issue::error(
                "too-many-app-grants",
                "Too many app grants to judge safely; excess will be dropped most-restrictively",
            ));
        }
        let mut seen: std::collections::HashSet<(&str, PermissionKind)> =
            std::collections::HashSet::new();
        for g in self.app_grants.iter().take(MAX_GRANT_SCAN) {
            if issues.len() >= MAX_VALIDATION_ISSUES {
                break;
            }
            if !valid_app_id(&g.app_id) {
                push_issue(
                    &mut issues,
                    Issue::error(
                        "invalid-app-id",
                        format!(
                            "{} is not a valid app id; grant will be dropped",
                            bounded_text(&g.app_id, 64)
                        ),
                    ),
                );
            }
            if seen.contains(&(g.app_id.as_str(), g.kind)) {
                push_issue(
                    &mut issues,
                    Issue::warn(
                        "duplicate-app-grant",
                        format!(
                            "Duplicate {} grant for {}; the most restrictive wins",
                            g.kind.label(),
                            bounded_text(&g.app_id, 64)
                        ),
                    ),
                );
            } else {
                seen.insert((g.app_id.as_str(), g.kind));
            }
            if g.kind != PermissionKind::Files && g.scope.is_some() {
                push_issue(
                    &mut issues,
                    Issue::error(
                        "scope-not-applicable",
                        format!(
                            "{} grant for {} carries a file scope",
                            g.kind.label(),
                            bounded_text(&g.app_id, 64)
                        ),
                    ),
                );
            }
            if g.kind == PermissionKind::Files && g.decision == Decision::Allow {
                match g.scope {
                    None => push_issue(
                        &mut issues,
                        Issue::error(
                            "files-scope-required",
                            format!(
                                "{} may read files with no folder scope; downgraded to ask",
                                bounded_text(&g.app_id, 64)
                            ),
                        ),
                    ),
                    Some(FileScope::FullDisk) => push_issue(
                        &mut issues,
                        Issue::warn(
                            "files-full-disk",
                            format!("{} can read the full disk", bounded_text(&g.app_id, 64)),
                        ),
                    ),
                    _ => {}
                }
            }
            if g.decision == Decision::Allow && !self.global_enabled(g.kind) {
                push_issue(
                    &mut issues,
                    Issue::new(
                        Severity::Info,
                        "grant-inert-global-off",
                        format!(
                            "{} is allowed {} but the global switch is off, so it has no effect",
                            bounded_text(&g.app_id, 64),
                            g.kind.label()
                        ),
                    ),
                );
            }
        }
        for g in self.agent_grants.iter().take(MAX_AGENT_GRANTS) {
            if g.decision == AgentDecision::Allow && g.capability.standing_allow_forbidden() {
                push_issue(
                    &mut issues,
                    Issue::error(
                        "agent-standing-allow-forbidden",
                        format!(
                            "Agent capability {} cannot hold a standing allow; downgraded to ask",
                            g.capability.label()
                        ),
                    ),
                );
            }
            if g.expires_unix.is_some_and(|e| now_unix >= e) {
                push_issue(
                    &mut issues,
                    Issue::new(
                        Severity::Info,
                        "agent-grant-expired",
                        format!(
                            "Agent grant for {} has expired and denies",
                            g.capability.label()
                        ),
                    ),
                );
            }
        }
        if !(1..=90).contains(&self.access_log_retention_days) {
            push_issue(
                &mut issues,
                Issue::warn(
                    "access-log-retention-range",
                    "Recent-access retention must be 1..=90 days",
                ),
            );
        }
        for g in self.temp_grants.iter().take(4096) {
            if issues.len() >= MAX_VALIDATION_ISSUES {
                break;
            }
            if !valid_app_id(&g.app_id) {
                push_issue(
                    &mut issues,
                    Issue::error(
                        "invalid-app-id",
                        format!(
                            "{} is not a valid app id; temporary grant will be dropped",
                            bounded_text(&g.app_id, 64)
                        ),
                    ),
                );
            }
            if g.expires_unix.is_none() && g.uses_left.is_none() {
                push_issue(
                    &mut issues,
                    Issue::error(
                        "temp-grant-unbounded",
                        format!(
                            "Temporary {} grant for {} has no expiry and no use limit; dropped",
                            g.kind.label(),
                            bounded_text(&g.app_id, 64)
                        ),
                    ),
                );
            }
            if g.kind == PermissionKind::Files && g.scope.is_none() {
                push_issue(
                    &mut issues,
                    Issue::error(
                        "files-scope-required",
                        format!(
                            "Temporary file grant for {} has no folder scope; dropped",
                            bounded_text(&g.app_id, 64)
                        ),
                    ),
                );
            }
            if !g.is_live(now_unix) {
                push_issue(
                    &mut issues,
                    Issue::new(
                        Severity::Info,
                        "temp-grant-expired",
                        format!(
                            "Temporary {} grant for {} has expired",
                            g.kind.label(),
                            bounded_text(&g.app_id, 64)
                        ),
                    ),
                );
            }
        }
        let (health, reasons) = self.protection_health(now_unix);
        if health == Health::Critical || health == Health::Warning {
            for r in reasons {
                push_issue(&mut issues, Issue::warn("protection-health", r));
            }
        }
        issues
    }

    /// Coerce the state into a safe one, returning the issues that
    /// were found (and, where possible, fixed). Never panics and
    /// never *grants* anything the input did not already grant:
    /// fixes only remove, downgrade, clamp, or cap. Flooded vecs
    /// are judged by count before scanning/cloning; duplicates
    /// merge most-restrictively via a hash index (linear, never
    /// quadratic).
    pub fn sanitize(&mut self, now_unix: i64) -> Vec<Issue> {
        let mut issues = self.validate(now_unix);
        self.telemetry = false;
        self.diagnostics.share_requires_consent = true;
        self.diagnostics.redact_paths = true;
        self.diagnostics.retention_days = self.diagnostics.retention_days.clamp(1, 90);
        self.activity.retention_days = self.activity.retention_days.clamp(1, 365);
        self.activity.max_entries = self.activity.max_entries.clamp(10, 5000);
        self.auto_lock_minutes = self.auto_lock_minutes.min(240);
        self.access_log_retention_days = self.access_log_retention_days.clamp(1, 90);
        if !valid_identity_text(self.encryption.algorithm.trim(), 64) {
            self.encryption.algorithm.clear();
        } else {
            self.encryption.algorithm = bounded_text(self.encryption.algorithm.trim(), 64);
        }
        if !valid_identity_text(self.protection.antivirus_name.trim(), 128) {
            self.protection.antivirus_name.clear();
        } else {
            self.protection.antivirus_name =
                bounded_text(self.protection.antivirus_name.trim(), 128);
        }
        // App grants: drop invalid ids, strip stray scopes,
        // downgrade unscoped file allows to Ask. Duplicates
        // merge most-restrictively: an appended `allow` must
        // never override an earlier `deny` for the same grant.
        fn rank(d: Decision) -> u8 {
            match d {
                Decision::Deny => 0,
                Decision::Ask => 1,
                Decision::Allow => 2,
            }
        }
        if self.app_grants.len() > MAX_GRANT_SCAN {
            self.app_grants.clear();
            push_issue(
                &mut issues,
                Issue::error(
                    "too-many-app-grants",
                    "App grant flood dropped; defaults apply",
                ),
            );
        } else {
            let mut kept: Vec<AppGrant> = Vec::new();
            let mut index: std::collections::HashMap<(String, PermissionKind), usize> =
                std::collections::HashMap::new();
            for mut g in std::mem::take(&mut self.app_grants) {
                if !valid_app_id(&g.app_id) {
                    continue;
                }
                g.app_id = g.app_id.trim().to_string();
                if g.kind != PermissionKind::Files {
                    g.scope = None;
                }
                if g.kind == PermissionKind::Files
                    && g.decision == Decision::Allow
                    && g.scope.is_none()
                {
                    g.decision = Decision::Ask;
                }
                let key = (g.app_id.clone(), g.kind);
                match index.get(&key) {
                    Some(&i) => {
                        if rank(g.decision) < rank(kept[i].decision) {
                            kept[i] = g;
                        }
                    }
                    None => {
                        index.insert(key, kept.len());
                        kept.push(g);
                    }
                }
            }
            if kept.len() > MAX_APP_GRANTS {
                // Keep the most restrictive rows under the cap.
                kept.sort_by(|a, b| {
                    rank(a.decision)
                        .cmp(&rank(b.decision))
                        .then(a.app_id.cmp(&b.app_id))
                        .then(a.kind.key().cmp(b.kind.key()))
                });
                kept.truncate(MAX_APP_GRANTS);
            }
            kept.sort_by(|a, b| a.app_id.cmp(&b.app_id).then(a.kind.key().cmp(b.kind.key())));
            self.app_grants = kept;
        }
        // Agent grants: duplicates merge most-restrictively;
        // critical standing allows downgrade to Ask. A flooded
        // table clears to deny-by-default.
        fn agent_rank(d: AgentDecision) -> u8 {
            match d {
                AgentDecision::Deny => 0,
                AgentDecision::Ask => 1,
                AgentDecision::AllowOnce => 2,
                AgentDecision::Allow => 3,
            }
        }
        if self.agent_grants.len() > MAX_AGENT_GRANTS {
            self.agent_grants.clear();
        } else {
            let mut kept: Vec<AgentGrant> = Vec::new();
            for mut g in std::mem::take(&mut self.agent_grants) {
                if g.decision == AgentDecision::Allow && g.capability.standing_allow_forbidden() {
                    g.decision = AgentDecision::Ask;
                }
                if let Some(existing) = kept.iter_mut().find(|k| k.capability == g.capability) {
                    if agent_rank(g.decision) < agent_rank(existing.decision) {
                        *existing = g;
                    }
                } else {
                    kept.push(g);
                }
            }
            kept.sort_by_key(|g| g.capability.key());
            self.agent_grants = kept;
        }
        // Temporary grants: only bounded, scoped, valid, live
        // ones survive; duplicates merge to the narrowest
        // scope, earliest expiry, and fewest uses.
        if self.temp_grants.len() > MAX_GRANT_SCAN {
            self.temp_grants.clear();
        } else {
            let scope_rank = |s: Option<FileScope>| match s {
                Some(FileScope::Documents)
                | Some(FileScope::Downloads)
                | Some(FileScope::Pictures) => 0,
                Some(FileScope::Home) => 1,
                Some(FileScope::FullDisk) => 2,
                None => 3,
            };
            let mut kept: Vec<TempGrant> = Vec::new();
            let mut index: std::collections::HashMap<(String, PermissionKind), usize> =
                std::collections::HashMap::new();
            for mut g in std::mem::take(&mut self.temp_grants) {
                if !valid_app_id(&g.app_id)
                    || !g.is_live(now_unix)
                    || (g.expires_unix.is_none() && g.uses_left.is_none())
                    || (g.kind == PermissionKind::Files && g.scope.is_none())
                    || (g.kind != PermissionKind::Files && g.scope.is_some())
                {
                    continue;
                }
                g.app_id = g.app_id.trim().to_string();
                let key = (g.app_id.clone(), g.kind);
                match index.get(&key) {
                    Some(&i) => {
                        let e = &mut kept[i];
                        if scope_rank(g.scope) < scope_rank(e.scope) {
                            e.scope = g.scope;
                        }
                        e.expires_unix = match (e.expires_unix, g.expires_unix) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        };
                        e.uses_left = match (e.uses_left, g.uses_left) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        };
                        e.granted_unix = e.granted_unix.min(g.granted_unix);
                    }
                    None => {
                        index.insert(key, kept.len());
                        kept.push(g);
                    }
                }
            }
            kept.sort_by(|a, b| a.app_id.cmp(&b.app_id).then(a.kind.key().cmp(b.kind.key())));
            kept.truncate(MAX_TEMP_GRANTS);
            self.temp_grants = kept;
        }
        // Prompts: valid identity/area, unexpired, deduped, capped.
        if self.prompts.len() > 4096 {
            self.prompts.clear();
        } else {
            let mut seen_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
            self.prompts.retain_mut(|p| {
                if now_unix >= p.expires_unix || !valid_app_id(&p.app_id) || !seen_ids.insert(p.id)
                {
                    return false;
                }
                p.app_id = p.app_id.trim().to_string();
                if p.area
                    .as_deref()
                    .is_some_and(|a| a.len() > 32 || FileScope::from_key(a).is_none())
                {
                    p.area = None;
                }
                true
            });
            self.prompts.truncate(MAX_PENDING_PROMPTS);
            if let Some(max_id) = self.prompts.iter().map(|p| p.id).max() {
                self.next_prompt_id = self.next_prompt_id.max(max_id.saturating_add(1));
            }
        }
        // Access log: valid identities and scope-key areas only.
        if self.access_log.len() > MAX_ACCESS_ENTRIES {
            let excess = self.access_log.len() - MAX_ACCESS_ENTRIES;
            self.access_log.drain(..excess);
        }
        self.access_log.retain_mut(|e| {
            if !valid_app_id(&e.app_id) {
                return false;
            }
            e.app_id = e.app_id.trim().to_string();
            if e.area
                .as_deref()
                .is_some_and(|a| a.len() > 32 || FileScope::from_key(a).is_none())
            {
                e.area = None;
            }
            true
        });
        self.prune_access_log(now_unix);
        // Activity: valid category, redacted summary, capped.
        if self.activity_entries.len() > 5000 {
            let excess = self.activity_entries.len() - 5000;
            self.activity_entries.drain(..excess);
        }
        self.activity_entries.retain_mut(|e| {
            if e.category.len() > 128 || !valid_identity_text(e.category.trim(), 48) {
                return false;
            }
            e.category = bounded_identity(&e.category, 48, "general");
            e.summary = redact_summary(&e.summary);
            true
        });
        self.prune_activity(now_unix);
        // Audit/undo: capped, identities bounded, text redacted
        // even when forged structs bypassed the record paths.
        if self.audit.len() > MAX_AUDIT_ENTRIES {
            let excess = self.audit.len() - MAX_AUDIT_ENTRIES;
            self.audit.drain(..excess);
        }
        for e in &mut self.audit {
            e.agent = bounded_identity(&e.agent, 64, "unknown-agent");
            e.summary = redact_summary(&e.summary);
        }
        if let Some(max_seq) = self.audit.iter().map(|e| e.seq).max() {
            self.next_seq = self.next_seq.max(max_seq.saturating_add(1));
        }
        if self.undo_stack.len() > MAX_UNDO_ENTRIES {
            let excess = self.undo_stack.len() - MAX_UNDO_ENTRIES;
            self.undo_stack.drain(..excess);
        }
        let mut seen_undo: std::collections::HashSet<u64> = std::collections::HashSet::new();
        self.undo_stack.retain_mut(|u| {
            if !seen_undo.insert(u.id) {
                return false;
            }
            u.agent = bounded_identity(&u.agent, 64, "unknown-agent");
            u.summary = redact_summary(&u.summary);
            u.inverse = redact_summary(&u.inverse);
            true
        });
        issues
    }
}

// ---------- config text (key=value, like ShellConfig) ----------

fn parse_bool(v: &str) -> Option<bool> {
    if v.len() > 16 {
        return None;
    }
    foundation::text::parse_bool_loose(v)
}

/// Folded identity -> canonical config key.
fn canonical_privacy_key(folded: &str) -> Option<&'static str> {
    Some(match folded {
        "privacycamera" => "privacy.camera",
        "privacymicrophone" => "privacy.microphone",
        "privacylocation" => "privacy.location",
        "privacyfiles" => "privacy.files",
        "privacytelemetry" => "privacy.telemetry",
        "diagnosticslocalreports" => "diagnostics.local_reports",
        "diagnosticsretentiondays" => "diagnostics.retention_days",
        "activityenabled" => "activity.enabled",
        "activityretentiondays" => "activity.retention_days",
        "activitymaxentries" => "activity.max_entries",
        "securityautolockminutes" => "security.auto_lock_minutes",
        "securityrequirepasswordonwake" => "security.require_password_on_wake",
        "privacydefaultpolicycamera" => "privacy.default_policy.camera",
        "privacydefaultpolicymicrophone" => "privacy.default_policy.microphone",
        "privacydefaultpolicylocation" => "privacy.default_policy.location",
        "privacydefaultpolicyfiles" => "privacy.default_policy.files",
        "privacyaccesslogenabled" => "privacy.access_log.enabled",
        "privacyaccesslogretentiondays" => "privacy.access_log.retention_days",
        "apppermission" => "app_permission",
        "agentpermission" => "agent_permission",
        _ => return None,
    })
}

/// Most-restrictive posture, used when a flood/budget prevents
/// judging the config safely: nothing granted, new apps denied,
/// shortest retentions, fastest lock, password required.
fn restrictive_settings() -> PrivacySecuritySettings {
    let mut s = PrivacySecuritySettings::default();
    for kind in PermissionKind::ALL {
        s.set_default_policy(kind, DefaultPolicy::Deny);
    }
    s.access_log_enabled = false;
    s.access_log_retention_days = 1;
    s.diagnostics.retention_days = 1;
    s.activity.retention_days = 1;
    s.activity.max_entries = 10;
    s.auto_lock_minutes = 1;
    s.require_password_on_wake = true;
    s
}

impl PrivacySecuritySettings {
    /// Parse `key=value` config text. Restrictive keys judge by
    /// folded identity (case/separator/fullwidth/combining/
    /// invisible/confusable respellings are the same key): a
    /// respelled key can only restrict, never grant, a
    /// wrong-typed restrictive value fails closed, and duplicate
    /// keys merge most-restrictively, so an appended duplicate
    /// or respelling can never loosen an earlier strict value.
    /// Floods are judged by total/line/key/aggregate budgets
    /// before folding, scanning, or cloning; exhausting a budget
    /// resets to the restrictive posture rather than shielding a
    /// later restrictive key. The result is always sanitized.
    ///
    /// Grant lines repeat:
    /// `app_permission=<app_id>:<kind>:<decision>[:<scope>]` and
    /// `agent_permission=<capability>:<decision>[:<expires_unix>]`.
    /// Probe status (firewall/antivirus/encryption), activity
    /// entries, audit and undo are runtime state and are not read
    /// from config.
    pub fn parse_config(text: &str, now_unix: i64) -> (Self, Vec<Issue>) {
        fn budget_reset(
            now_unix: i64,
            mut issues: Vec<Issue>,
        ) -> (PrivacySecuritySettings, Vec<Issue>) {
            let mut s = restrictive_settings();
            push_issue(
                &mut issues,
                Issue::error(
                    "config-budget-exceeded",
                    "Config too large to judge safely; restrictive defaults apply",
                ),
            );
            issues.extend(s.sanitize(now_unix));
            issues.truncate(MAX_VALIDATION_ISSUES);
            (s, issues)
        }
        let mut s = Self::default();
        let mut issues = Vec::new();
        if text.len() > MAX_CONFIG_BYTES {
            return budget_reset(now_unix, issues);
        }
        let mut seen: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
        let mut excess_key_bytes = 0usize;
        let mut aggregate_key_bytes = 0usize;
        let mut grant_lines = 0usize;
        for (lineno, raw) in text.lines().enumerate() {
            if lineno >= MAX_CONFIG_LINES {
                return budget_reset(now_unix, issues);
            }
            // Judge line length before trimming/splitting a flood.
            if raw.len() > MAX_CONFIG_LINE_BYTES {
                // A known restrictive key with a flooded value
                // still judges (fail-closed); anything else inert.
                let mut head_end = MAX_CONFIG_KEY_BYTES.min(raw.len());
                while head_end > 0 && !raw.is_char_boundary(head_end) {
                    head_end -= 1;
                }
                let head = &raw[..head_end];
                if let Some(eq) = head.find('=') {
                    let raw_key = head[..eq].trim();
                    if raw_key.len() <= MAX_CONFIG_KEY_BYTES {
                        if let Some(canon) = canonical_privacy_key(&fold_config_key(raw_key)) {
                            apply_privacy_key(
                                &mut s,
                                &mut seen,
                                &mut issues,
                                canon,
                                raw_key == canon,
                                None,
                            );
                        }
                    }
                }
                continue;
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((raw_key, raw_value)) = line.split_once('=') else {
                push_issue(
                    &mut issues,
                    Issue::warn(
                        "config-malformed-line",
                        format!("line {} is not key=value and was ignored", lineno + 1),
                    ),
                );
                continue;
            };
            let (raw_key, value) = (raw_key.trim(), raw_value.trim());
            if raw_key.len() > MAX_CONFIG_KEY_BYTES {
                return budget_reset(now_unix, issues);
            }
            if raw_key.len() > MAX_CONFIG_KEY_ORDINARY_BYTES {
                excess_key_bytes = excess_key_bytes.saturating_add(raw_key.len());
                if excess_key_bytes > MAX_CONFIG_EXCESS_SCAN_BYTES {
                    return budget_reset(now_unix, issues);
                }
            }
            aggregate_key_bytes = aggregate_key_bytes.saturating_add(raw_key.len());
            if aggregate_key_bytes > 1024 * 1024 {
                return budget_reset(now_unix, issues);
            }
            let Some(canon) = canonical_privacy_key(&fold_config_key(raw_key)) else {
                push_issue(
                    &mut issues,
                    Issue::warn(
                        "config-unknown-key",
                        format!("unknown key {} was ignored", bounded_detail(raw_key, 64)),
                    ),
                );
                continue;
            };
            if canon == "app_permission" || canon == "agent_permission" {
                grant_lines += 1;
                if grant_lines > MAX_GRANT_SCAN {
                    return budget_reset(now_unix, issues);
                }
            }
            let exact = raw_key == canon;
            // Value judged by length before parsing/cloning.
            let value = (value.len() <= 4096).then_some(value);
            apply_privacy_key(&mut s, &mut seen, &mut issues, canon, exact, value);
        }
        issues.extend(s.sanitize(now_unix));
        issues.truncate(MAX_VALIDATION_ISSUES);
        (s, issues)
    }

    /// Serialize preferences and grants. Output is bounded and
    /// reparses to the same (sanitized) settings: forged grants
    /// are merged most-restrictively, invalid/injected identities
    /// omitted, unscoped file allows and critical standing agent
    /// allows downgraded, `allow_once` never persisted, numerics
    /// clamped to their sanitized ranges, and telemetry written
    /// as the locked `false` it always effectively is. Runtime
    /// state (probe status, activity, audit, undo) is excluded.
    pub fn to_config_text(&self) -> String {
        let mut out = String::from("# Crabby privacy & security settings\n");
        out.push_str(&format!("privacy.camera={}\n", self.camera));
        out.push_str(&format!("privacy.microphone={}\n", self.microphone));
        out.push_str(&format!("privacy.location={}\n", self.location));
        out.push_str(&format!("privacy.files={}\n", self.files));
        out.push_str("privacy.telemetry=false\n");
        out.push_str(&format!(
            "diagnostics.local_reports={}\n",
            self.diagnostics.local_reports
        ));
        out.push_str(&format!(
            "diagnostics.retention_days={}\n",
            self.diagnostics.retention_days.clamp(1, 90)
        ));
        out.push_str(&format!("activity.enabled={}\n", self.activity.enabled));
        out.push_str(&format!(
            "activity.retention_days={}\n",
            self.activity.retention_days.clamp(1, 365)
        ));
        out.push_str(&format!(
            "activity.max_entries={}\n",
            self.activity.max_entries.clamp(10, 5000)
        ));
        out.push_str(&format!(
            "security.auto_lock_minutes={}\n",
            self.auto_lock_minutes.min(240)
        ));
        for kind in PermissionKind::ALL {
            out.push_str(&format!(
                "privacy.default_policy.{}={}\n",
                kind.key(),
                self.default_policy(kind).key()
            ));
        }
        out.push_str(&format!(
            "privacy.access_log.enabled={}\n",
            self.access_log_enabled
        ));
        out.push_str(&format!(
            "privacy.access_log.retention_days={}\n",
            self.access_log_retention_days.clamp(1, 90)
        ));
        out.push_str(&format!(
            "security.require_password_on_wake={}\n",
            self.require_password_on_wake
        ));
        // App grants merged most-restrictively; a flooded table
        // emits none (defaults apply) rather than a buried allow.
        if self.app_grants.len() <= MAX_GRANT_SCAN {
            fn rank(d: Decision) -> u8 {
                match d {
                    Decision::Deny => 0,
                    Decision::Ask => 1,
                    Decision::Allow => 2,
                }
            }
            let mut kept: Vec<AppGrant> = Vec::new();
            let mut index: std::collections::HashMap<(String, PermissionKind), usize> =
                std::collections::HashMap::new();
            for g in &self.app_grants {
                if !valid_app_id(&g.app_id) {
                    continue;
                }
                let mut grant = AppGrant {
                    app_id: g.app_id.trim().to_string(),
                    kind: g.kind,
                    decision: g.decision,
                    scope: if g.kind == PermissionKind::Files {
                        g.scope
                    } else {
                        None
                    },
                };
                if grant.kind == PermissionKind::Files
                    && grant.decision == Decision::Allow
                    && grant.scope.is_none()
                {
                    grant.decision = Decision::Ask;
                }
                let key = (grant.app_id.clone(), grant.kind);
                match index.get(&key) {
                    Some(&i) => {
                        if rank(grant.decision) < rank(kept[i].decision) {
                            kept[i] = grant;
                        }
                    }
                    None => {
                        index.insert(key, kept.len());
                        kept.push(grant);
                    }
                }
            }
            if kept.len() > MAX_APP_GRANTS {
                kept.sort_by(|a, b| {
                    rank(a.decision)
                        .cmp(&rank(b.decision))
                        .then(a.app_id.cmp(&b.app_id))
                        .then(a.kind.key().cmp(b.kind.key()))
                });
                kept.truncate(MAX_APP_GRANTS);
                kept.sort_by(|a, b| a.app_id.cmp(&b.app_id).then(a.kind.key().cmp(b.kind.key())));
            }
            for g in &kept {
                out.push_str(&format!(
                    "app_permission={}:{}:{}",
                    g.app_id,
                    g.kind.key(),
                    g.decision.key()
                ));
                if let Some(scope) = g.scope {
                    out.push_str(&format!(":{}", scope.key()));
                }
                out.push('\n');
            }
        }
        if self.agent_grants.len() <= MAX_AGENT_GRANTS {
            fn agent_rank(d: AgentDecision) -> u8 {
                match d {
                    AgentDecision::Deny => 0,
                    AgentDecision::Ask => 1,
                    AgentDecision::AllowOnce => 2,
                    AgentDecision::Allow => 3,
                }
            }
            let mut kept: Vec<AgentGrant> = Vec::new();
            for g in &self.agent_grants {
                let mut grant = g.clone();
                if grant.decision == AgentDecision::Allow
                    && grant.capability.standing_allow_forbidden()
                {
                    grant.decision = AgentDecision::Ask;
                }
                if let Some(existing) = kept.iter_mut().find(|k| k.capability == grant.capability) {
                    if agent_rank(grant.decision) < agent_rank(existing.decision) {
                        *existing = grant;
                    }
                } else {
                    kept.push(grant);
                }
            }
            for g in &kept {
                if g.decision == AgentDecision::AllowOnce {
                    continue;
                }
                out.push_str(&format!(
                    "agent_permission={}:{}",
                    g.capability.key(),
                    g.decision.key()
                ));
                if let Some(exp) = g.expires_unix {
                    out.push_str(&format!(":{exp}"));
                }
                out.push('\n');
            }
        }
        out
    }
}

/// Apply one judged config key. `exact` is the canonical
/// spelling; a respelled key or a wrong-typed/flooded value
/// (`value: None`) yields the restrictive candidate, never a
/// grant. First occurrence sets, duplicates merge
/// most-restrictively.
fn apply_privacy_key(
    s: &mut PrivacySecuritySettings,
    seen: &mut std::collections::HashSet<&'static str>,
    issues: &mut Vec<Issue>,
    canon: &'static str,
    exact: bool,
    value: Option<&str>,
) {
    let first = seen.insert(canon);
    if !first && canon != "app_permission" && canon != "agent_permission" {
        push_issue(
            issues,
            Issue::warn(
                "config-duplicate-key",
                format!("duplicate {canon} merged most-restrictively"),
            ),
        );
    }
    // Exact, bounded boolean only; anything else is wrong-typed.
    let boolean = |issues: &mut Vec<Issue>| -> Option<bool> {
        if !exact {
            return None;
        }
        match value.and_then(parse_bool) {
            Some(b) => Some(b),
            None => {
                push_issue(
                    issues,
                    Issue::warn(
                        "config-invalid-bool",
                        format!(
                            "{canon}={} is not a boolean; failing closed",
                            bounded_detail(value.unwrap_or(""), 64)
                        ),
                    ),
                );
                None
            }
        }
    };
    let number = |issues: &mut Vec<Issue>| -> Option<i64> {
        if !exact {
            return None;
        }
        let parsed = value
            .filter(|v| v.len() <= 20)
            .and_then(|v| v.parse::<i64>().ok());
        if parsed.is_none() {
            push_issue(
                issues,
                Issue::warn(
                    "config-invalid-number",
                    format!(
                        "{canon}={} is not a number; failing closed",
                        bounded_detail(value.unwrap_or(""), 64)
                    ),
                ),
            );
        }
        parsed
    };
    // Grant-like boolean: restrictive false, duplicates AND.
    macro_rules! grant_bool {
        ($slot:expr) => {{
            let candidate = boolean(issues).unwrap_or(false);
            $slot = if first { candidate } else { $slot && candidate };
        }};
    }
    // Retention/count: restrictive minimum, duplicates min.
    macro_rules! min_num {
        ($slot:expr, $restrictive:expr, $conv:expr) => {{
            let candidate = match number(issues) {
                Some(n) => ($conv)(n),
                None => $restrictive,
            };
            $slot = if first {
                candidate
            } else {
                $slot.min(candidate)
            };
        }};
    }
    match canon {
        "privacy.camera" => grant_bool!(s.camera),
        "privacy.microphone" => grant_bool!(s.microphone),
        "privacy.location" => grant_bool!(s.location),
        "privacy.files" => grant_bool!(s.files),
        "diagnostics.local_reports" => grant_bool!(s.diagnostics.local_reports),
        "activity.enabled" => grant_bool!(s.activity.enabled),
        "privacy.access_log.enabled" => grant_bool!(s.access_log_enabled),
        "privacy.telemetry" => {
            // Recorded only so validation reports an exact
            // request; sanitize forces it back off. A respelled
            // or wrong-typed value never requests it.
            let candidate = boolean(issues).unwrap_or(false);
            s.telemetry = if first {
                candidate
            } else {
                s.telemetry || candidate
            };
        }
        "security.require_password_on_wake" => {
            let candidate = boolean(issues).unwrap_or(true);
            s.require_password_on_wake = if first {
                candidate
            } else {
                s.require_password_on_wake || candidate
            };
        }
        "diagnostics.retention_days" => {
            min_num!(s.diagnostics.retention_days, 1, |n: i64| {
                n.clamp(0, i64::from(u16::MAX)) as u16
            })
        }
        "activity.retention_days" => {
            min_num!(s.activity.retention_days, 1, |n: i64| {
                n.clamp(0, i64::from(u16::MAX)) as u16
            })
        }
        "privacy.access_log.retention_days" => {
            min_num!(s.access_log_retention_days, 1, |n: i64| {
                n.clamp(0, i64::from(u16::MAX)) as u16
            })
        }
        "activity.max_entries" => {
            min_num!(s.activity.max_entries, 10, |n: i64| {
                n.clamp(0, 1_000_000) as usize
            })
        }
        "security.auto_lock_minutes" => {
            // 0 (never) is the permissive end; wrong-typed,
            // negative, or respelled fails closed to 1 minute,
            // and a duplicate 0 cannot loosen a finite value.
            let candidate = match number(issues) {
                Some(n) if n >= 0 => n.clamp(0, i64::from(u16::MAX)) as u16,
                _ => 1,
            };
            s.auto_lock_minutes = if first {
                candidate
            } else if s.auto_lock_minutes == 0 {
                candidate
            } else if candidate == 0 {
                s.auto_lock_minutes
            } else {
                s.auto_lock_minutes.min(candidate)
            };
        }
        "privacy.default_policy.camera"
        | "privacy.default_policy.microphone"
        | "privacy.default_policy.location"
        | "privacy.default_policy.files" => {
            let kind = match canon {
                "privacy.default_policy.camera" => PermissionKind::Camera,
                "privacy.default_policy.microphone" => PermissionKind::Microphone,
                "privacy.default_policy.location" => PermissionKind::Location,
                _ => PermissionKind::Files,
            };
            let candidate = if exact {
                match value
                    .filter(|v| v.len() <= 32)
                    .and_then(DefaultPolicy::from_key)
                {
                    Some(policy) => policy,
                    None => {
                        push_issue(
                            issues,
                            Issue::warn(
                                "config-invalid-default-policy",
                                format!(
                                    "{canon}={} ignored; new apps are denied",
                                    bounded_detail(value.unwrap_or(""), 64)
                                ),
                            ),
                        );
                        DefaultPolicy::Deny
                    }
                }
            } else {
                DefaultPolicy::Deny
            };
            if first || candidate == DefaultPolicy::Deny {
                s.set_default_policy(kind, candidate);
            }
        }
        "app_permission" => {
            let parsed = value.filter(|v| v.len() <= 256).and_then(|v| {
                let parts: Vec<&str> = v.split(':').collect();
                if parts.len() < 3 || parts.len() > 4 {
                    return None;
                }
                Some(parts)
            });
            let Some(parts) = parsed else {
                push_issue(
                    issues,
                    Issue::warn(
                        "config-invalid-app-permission",
                        format!(
                            "app_permission={} was ignored",
                            bounded_detail(value.unwrap_or(""), 64)
                        ),
                    ),
                );
                return;
            };
            let app_id = parts[0].trim();
            if !valid_app_id(app_id) {
                push_issue(
                    issues,
                    Issue::warn(
                        "invalid-app-id",
                        format!(
                            "app_permission={} was ignored",
                            bounded_detail(value.unwrap_or(""), 64)
                        ),
                    ),
                );
                return;
            }
            let Some(kind) = PermissionKind::from_key(parts[1]) else {
                // Unjudgeable kind for a known app fails closed
                // for every kind.
                for kind in PermissionKind::ALL {
                    s.app_grants.push(AppGrant {
                        app_id: app_id.to_string(),
                        kind,
                        decision: Decision::Deny,
                        scope: None,
                    });
                }
                push_issue(
                    issues,
                    Issue::warn(
                        "config-invalid-app-permission",
                        "app_permission with unknown kind denied for all kinds",
                    ),
                );
                return;
            };
            let decision = Decision::from_key(parts[2]);
            let scope = match parts.get(3) {
                Some(sc) => match FileScope::from_key(sc) {
                    Some(scope) => Some(scope),
                    None => {
                        s.app_grants.push(AppGrant {
                            app_id: app_id.to_string(),
                            kind,
                            decision: Decision::Deny,
                            scope: None,
                        });
                        push_issue(
                            issues,
                            Issue::warn(
                                "config-invalid-app-permission",
                                "app_permission with unknown scope denied",
                            ),
                        );
                        return;
                    }
                },
                None => None,
            };
            let Some(mut decision) = decision else {
                s.app_grants.push(AppGrant {
                    app_id: app_id.to_string(),
                    kind,
                    decision: Decision::Deny,
                    scope: None,
                });
                push_issue(
                    issues,
                    Issue::warn(
                        "config-invalid-app-permission",
                        "app_permission with unknown decision denied",
                    ),
                );
                return;
            };
            if !exact && decision == Decision::Allow {
                // Respelled grant key can restrict, never grant.
                decision = Decision::Ask;
            }
            s.app_grants.push(AppGrant {
                app_id: app_id.to_string(),
                kind,
                decision,
                scope,
            });
        }
        "agent_permission" => {
            let parsed = value.filter(|v| v.len() <= 256).and_then(|v| {
                let parts: Vec<&str> = v.split(':').collect();
                if parts.len() < 2 || parts.len() > 3 {
                    return None;
                }
                Some(parts)
            });
            let Some(parts) = parsed else {
                push_issue(
                    issues,
                    Issue::warn(
                        "config-invalid-agent-permission",
                        format!(
                            "agent_permission={} was ignored",
                            bounded_detail(value.unwrap_or(""), 64)
                        ),
                    ),
                );
                return;
            };
            let Some(capability) = AgentCapability::from_key(parts[0]) else {
                push_issue(
                    issues,
                    Issue::warn(
                        "config-invalid-agent-permission",
                        format!(
                            "agent_permission={} was ignored",
                            bounded_detail(value.unwrap_or(""), 64)
                        ),
                    ),
                );
                return;
            };
            let deny_row = |s: &mut PrivacySecuritySettings| {
                s.agent_grants.push(AgentGrant {
                    capability,
                    decision: AgentDecision::Deny,
                    expires_unix: None,
                });
            };
            let Some(mut decision) = AgentDecision::from_key(parts[1]) else {
                deny_row(s);
                push_issue(
                    issues,
                    Issue::warn(
                        "config-invalid-agent-permission",
                        "agent_permission with unknown decision denied",
                    ),
                );
                return;
            };
            if decision == AgentDecision::AllowOnce {
                // A persisted allow_once would resurrect a
                // one-time grant on every reload; refuse it,
                // restricting any earlier allow to ask.
                if s.agent_grants.iter().any(|g| g.capability == capability) {
                    s.agent_grants.push(AgentGrant {
                        capability,
                        decision: AgentDecision::Ask,
                        expires_unix: None,
                    });
                }
                push_issue(
                    issues,
                    Issue::warn(
                        "config-allow-once-not-persisted",
                        "agent_permission allow_once ignored: never persisted",
                    ),
                );
                return;
            }
            let expires_unix = match parts.get(2) {
                Some(e) => match e.trim().parse::<i64>() {
                    Ok(n) if e.trim().len() <= 20 => Some(n),
                    _ => {
                        deny_row(s);
                        push_issue(
                            issues,
                            Issue::warn(
                                "config-invalid-agent-permission",
                                "agent_permission with invalid expiry denied",
                            ),
                        );
                        return;
                    }
                },
                None => None,
            };
            if !exact && decision == AgentDecision::Allow {
                decision = AgentDecision::Ask;
            }
            s.agent_grants.push(AgentGrant {
                capability,
                decision,
                expires_unix,
            });
        }
        _ => {}
    }
}

// ---------- row model the shell renders ----------

#[derive(Clone, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    /// Opens an internal `@settings/...` route; `status` is the
    /// probe-supplied state shown on the row.
    Link {
        target: &'static str,
        status: String,
    },
}

#[derive(Clone, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub section: &'static str,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

fn toggle_row(
    id: &'static str,
    section: &'static str,
    label: &str,
    desc: String,
    on: bool,
    locked: bool,
) -> Row {
    Row {
        id,
        section,
        label: label.into(),
        desc,
        kind: RowKind::Toggle { on, locked },
    }
}

impl PrivacySecuritySettings {
    pub fn rows(&self, now_unix: i64) -> Vec<Row> {
        let mut rows = Vec::new();
        for kind in PermissionKind::ALL {
            let allowed = self.apps_with(kind, Decision::Allow).len();
            rows.push(toggle_row(
                match kind {
                    PermissionKind::Camera => "privacy.camera",
                    PermissionKind::Microphone => "privacy.microphone",
                    PermissionKind::Location => "privacy.location",
                    PermissionKind::Files => "privacy.files",
                },
                "App permissions",
                &format!("{} access", kind.label()),
                format!("Master switch for all apps; {allowed} app(s) allowed individually"),
                self.global_enabled(kind),
                false,
            ));
        }
        for kind in PermissionKind::ALL {
            let overview = self.kind_overview(kind, now_unix);
            rows.push(Row {
                id: match kind {
                    PermissionKind::Camera => "privacy.default.camera",
                    PermissionKind::Microphone => "privacy.default.microphone",
                    PermissionKind::Location => "privacy.default.location",
                    PermissionKind::Files => "privacy.default.files",
                },
                section: "App permissions",
                label: format!("New apps: {} access", kind.label()),
                desc: format!(
                    "{}; {} allowed, {} denied, {} temporary grant(s), {} pending prompt(s)",
                    overview.default_policy.label(),
                    overview.allowed_apps,
                    overview.denied_apps,
                    overview.temp_grants,
                    overview.pending_prompts
                ),
                kind: RowKind::Info(overview.default_policy.key().into()),
            });
        }
        rows.push(toggle_row(
            "privacy.access_log.enabled",
            "Recent access",
            "Record recent permission access",
            format!(
                "Which app used camera, microphone, location or files; local only, kept {} day(s), no paths or content; {} recorded",
                self.access_log_retention_days,
                self.access_log.len()
            ),
            self.access_log_enabled,
            false,
        ));
        rows.push(Row {
            id: "privacy.access_log.clear",
            section: "Recent access",
            label: "Clear recent access".into(),
            desc: match self.recent_access(None, None, 1).first() {
                Some(e) => format!("Latest: {}", e.describe()),
                None => "Nothing recorded yet".into(),
            },
            kind: RowKind::Info(format!("{} entries", self.access_log.len())),
        });
        rows.push(toggle_row(
            "privacy.telemetry",
            "Telemetry & diagnostics",
            "Telemetry",
            "Crabby collects none. This cannot be turned on.".into(),
            false,
            true,
        ));
        rows.push(toggle_row(
            "diagnostics.local_reports",
            "Telemetry & diagnostics",
            "Local diagnostic reports",
            format!(
                "Stored on this device only, redacted, kept {} day(s); sharing always asks first",
                self.diagnostics.retention_days
            ),
            self.diagnostics.local_reports,
            false,
        ));
        rows.push(toggle_row(
            "activity.enabled",
            "Activity history",
            "Record activity history",
            format!(
                "Local only, kept {} day(s), up to {} entries; {} recorded",
                self.activity.retention_days,
                self.activity.max_entries,
                self.activity_entries.len()
            ),
            self.activity.enabled,
            false,
        ));
        rows.push(Row {
            id: "activity.clear",
            section: "Activity history",
            label: "Clear activity history".into(),
            desc: "Deletes every recorded entry on this device".into(),
            kind: RowKind::Info(format!("{} entries", self.activity_entries.len())),
        });
        for link in self.security_links(now_unix) {
            rows.push(Row {
                id: link.id,
                section: "Security status",
                label: link.label.into(),
                desc: link.desc,
                kind: RowKind::Link {
                    target: link.target,
                    status: link.status,
                },
            });
        }
        rows.push(Row {
            id: "security.auto_lock",
            section: "Security status",
            label: "Lock screen automatically".into(),
            desc: if self.require_password_on_wake {
                "Password required on wake".into()
            } else {
                "No password required on wake".into()
            },
            kind: RowKind::Info(if self.auto_lock_minutes == 0 {
                "Never".into()
            } else {
                format!("After {} min", self.auto_lock_minutes)
            }),
        });
        for cap in AgentCapability::ALL {
            let decision = self.agent_decision(cap, now_unix);
            rows.push(Row {
                id: match cap {
                    AgentCapability::ReadFiles => "agent.read_files",
                    AgentCapability::WriteFiles => "agent.write_files",
                    AgentCapability::DeleteFiles => "agent.delete_files",
                    AgentCapability::RunCommands => "agent.run_commands",
                    AgentCapability::NetworkAccess => "agent.network",
                    AgentCapability::SendMessages => "agent.send_messages",
                    AgentCapability::SpendMoney => "agent.spend_money",
                    AgentCapability::ChangeSettings => "agent.change_settings",
                    AgentCapability::UseCamera => "agent.camera",
                    AgentCapability::UseMicrophone => "agent.microphone",
                    AgentCapability::UseLocation => "agent.location",
                },
                section: "Agent permissions",
                label: cap.label().into(),
                desc: format!(
                    "{:?} risk{}; every decision is audited",
                    cap.risk(),
                    if cap.standing_allow_forbidden() {
                        ", no standing allow"
                    } else {
                        ""
                    }
                ),
                kind: RowKind::Info(match decision {
                    AgentDecision::Deny => "Denied".into(),
                    AgentDecision::Ask => "Ask each time".into(),
                    AgentDecision::Allow => "Allowed".into(),
                    AgentDecision::AllowOnce => "Allowed once".into(),
                }),
            });
        }
        rows
    }

    /// Apply a toggle-row interaction by id. Returns a status
    /// line; locked and non-toggle rows are explanatory no-ops.
    /// The caller persists `to_config_text()` afterwards.
    pub fn apply_toggle(&mut self, id: &str) -> String {
        if id.len() > 64 {
            return String::new();
        }
        let on_off = |b: bool| if b { "on" } else { "off" };
        match id {
            "privacy.camera" | "privacy.microphone" | "privacy.location" | "privacy.files" => {
                let kind = PermissionKind::from_key(id.trim_start_matches("privacy."))
                    .expect("static row id");
                let on = !self.global_enabled(kind);
                self.set_global(kind, on);
                format!("{} access {}", kind.label(), on_off(on))
            }
            "privacy.telemetry" => "Telemetry is always off in Crabby".into(),
            "diagnostics.local_reports" => {
                self.diagnostics.local_reports = !self.diagnostics.local_reports;
                format!(
                    "Local diagnostic reports {}",
                    on_off(self.diagnostics.local_reports)
                )
            }
            "activity.enabled" => {
                self.activity.enabled = !self.activity.enabled;
                format!("Activity history {}", on_off(self.activity.enabled))
            }
            "activity.clear" => format!("Cleared {} activity entries", self.clear_activity()),
            "privacy.default.camera"
            | "privacy.default.microphone"
            | "privacy.default.location"
            | "privacy.default.files" => {
                let kind = PermissionKind::from_key(id.trim_start_matches("privacy.default."))
                    .expect("static row id");
                let next = match self.default_policy(kind) {
                    DefaultPolicy::Ask => DefaultPolicy::Deny,
                    DefaultPolicy::Deny => DefaultPolicy::Ask,
                };
                self.set_default_policy(kind, next);
                format!("New apps: {} access - {}", kind.label(), next.label())
            }
            "privacy.access_log.enabled" => {
                self.access_log_enabled = !self.access_log_enabled;
                format!(
                    "Recent permission access recording {}",
                    on_off(self.access_log_enabled)
                )
            }
            "privacy.access_log.clear" => {
                format!("Cleared {} recent-access entries", self.clear_access_log())
            }
            _ => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    #[test]
    fn defaults_are_private() {
        let s = PrivacySecuritySettings::default();
        for kind in PermissionKind::ALL {
            assert!(!s.global_enabled(kind), "{kind:?} must start off");
            assert_eq!(
                s.check_app("org.example.App", kind, None),
                Access::DeniedGlobalOff
            );
        }
        assert!(!s.effective_telemetry());
        assert!(!s.diagnostics.local_reports);
        assert!(s.diagnostics.share_requires_consent && s.diagnostics.redact_paths);
        assert!(!s.activity.enabled);
        assert!(s.require_password_on_wake);
        for cap in AgentCapability::ALL {
            assert_eq!(
                s.agent_decision(cap, NOW),
                AgentDecision::Deny,
                "{cap:?} must deny by default"
            );
        }
    }

    #[test]
    fn app_permissions_global_gate_and_scope() {
        let mut s = PrivacySecuritySettings::default();
        s.set_app_permission(
            "org.example.Camera",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        // Grant is inert while the master switch is off.
        assert_eq!(
            s.check_app("org.example.Camera", PermissionKind::Camera, None),
            Access::DeniedGlobalOff
        );
        s.set_global(PermissionKind::Camera, true);
        assert_eq!(
            s.check_app("org.example.Camera", PermissionKind::Camera, None),
            Access::Allowed
        );
        assert_eq!(
            s.check_app("org.other.App", PermissionKind::Camera, None),
            Access::AskFirst
        );
        s.set_app_permission(
            "org.other.App",
            PermissionKind::Camera,
            Decision::Deny,
            None,
        )
        .unwrap();
        assert_eq!(
            s.check_app("org.other.App", PermissionKind::Camera, None),
            Access::DeniedByUser
        );
        // Files: scope required, scope enforced, Home covers sub-areas.
        assert!(s
            .set_app_permission(
                "org.example.Files",
                PermissionKind::Files,
                Decision::Allow,
                None
            )
            .is_err());
        s.set_app_permission(
            "org.example.Files",
            PermissionKind::Files,
            Decision::Allow,
            Some(FileScope::Documents),
        )
        .unwrap();
        s.set_global(PermissionKind::Files, true);
        assert_eq!(
            s.check_app(
                "org.example.Files",
                PermissionKind::Files,
                Some("documents")
            ),
            Access::Allowed
        );
        assert_eq!(
            s.check_app(
                "org.example.Files",
                PermissionKind::Files,
                Some("downloads")
            ),
            Access::DeniedOutsideScope
        );
        assert!(FileScope::Home.covers("pictures") && !FileScope::Home.covers("system"));
        assert!(FileScope::FullDisk.covers("system"));
        // Invalid ids and stray scopes are rejected, revocation works.
        assert!(s
            .set_app_permission("../evil", PermissionKind::Camera, Decision::Allow, None)
            .is_err());
        assert!(s
            .set_app_permission(
                "org.example.Camera",
                PermissionKind::Camera,
                Decision::Allow,
                Some(FileScope::Home)
            )
            .is_err());
        assert_eq!(s.revoke_all_for_app("org.example.Camera"), 1);
        assert!(s.revoke_app_permission("org.other.App", PermissionKind::Camera));
        assert!(!valid_app_id("has space") && !valid_app_id(".hidden") && valid_app_id("firefox"));
    }

    #[test]
    fn telemetry_and_diagnostics_are_locked() {
        let mut s = PrivacySecuritySettings::default();
        assert!(s.set_telemetry(true).is_err());
        assert!(!s.telemetry && !s.effective_telemetry());
        assert!(s.set_telemetry(false).is_ok());
        // Even direct field tampering is coerced by sanitize.
        s.telemetry = true;
        s.diagnostics.share_requires_consent = false;
        s.diagnostics.redact_paths = false;
        let issues = s.sanitize(NOW);
        assert!(!s.telemetry);
        assert!(s.diagnostics.share_requires_consent && s.diagnostics.redact_paths);
        assert!(issues.iter().any(|i| i.code == "telemetry-locked"));
        assert_eq!(
            s.apply_toggle("privacy.telemetry"),
            "Telemetry is always off in Crabby"
        );
    }

    #[test]
    fn activity_history_off_by_default_prunes_and_clears() {
        let mut s = PrivacySecuritySettings::default();
        assert!(!s.record_activity(NOW, "files", "opened report.txt"));
        assert!(s.activity_entries().is_empty());
        s.activity.enabled = true;
        s.activity.retention_days = 1;
        s.activity.max_entries = 10;
        assert!(s.record_activity(NOW - 2 * 86_400, "files", "old entry"));
        // Recording a fresh entry prunes the expired one.
        assert!(s.record_activity(NOW, "files", "token=abc123 opened x"));
        assert_eq!(s.activity_entries().len(), 1);
        assert!(!s.activity_entries()[0].summary.contains("abc123"));
        for i in 0..15 {
            s.record_activity(NOW, "apps", &format!("launch {i}"));
        }
        assert_eq!(s.activity_entries().len(), 10);
        assert_eq!(s.clear_activity(), 10);
        assert!(s.activity_entries().is_empty());
    }

    #[test]
    fn agent_deny_default_audit_allow_once_and_undo() {
        let mut s = PrivacySecuritySettings::default();
        s.set_global(PermissionKind::Files, true);
        // Deny by default, and the denial is audited.
        assert_eq!(
            s.authorize_agent(
                "agent-a",
                AgentCapability::WriteFiles,
                "write notes.txt",
                NOW
            ),
            AuditOutcome::Denied
        );
        assert_eq!(s.audit_log().len(), 1);
        assert_eq!(s.audit_log()[0].outcome, AuditOutcome::Denied);
        // Critical capabilities cannot hold a standing allow.
        assert!(s
            .set_agent_permission(AgentCapability::DeleteFiles, AgentDecision::Allow, None)
            .is_err());
        assert!(s
            .set_agent_permission(AgentCapability::SpendMoney, AgentDecision::Allow, None)
            .is_err());
        // Ask -> pending; AllowOnce -> allowed exactly once.
        s.set_agent_permission(AgentCapability::DeleteFiles, AgentDecision::Ask, None)
            .unwrap();
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::DeleteFiles, "delete tmp", NOW),
            AuditOutcome::PendingConfirmation
        );
        s.set_agent_permission(AgentCapability::DeleteFiles, AgentDecision::AllowOnce, None)
            .unwrap();
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::DeleteFiles, "delete tmp", NOW),
            AuditOutcome::Allowed
        );
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::DeleteFiles, "delete tmp", NOW),
            AuditOutcome::Denied
        );
        // Sensor capability is gated by the global master switch
        // even with a standing allow.
        s.set_agent_permission(AgentCapability::UseCamera, AgentDecision::Allow, None)
            .unwrap();
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::UseCamera, "photo", NOW),
            AuditOutcome::Denied
        );
        s.set_global(PermissionKind::Camera, true);
        assert_eq!(
            s.authorize_agent("agent-a", AgentCapability::UseCamera, "photo", NOW),
            AuditOutcome::Allowed
        );
        // Expired grants deny.
        s.set_agent_permission(
            AgentCapability::NetworkAccess,
            AgentDecision::Allow,
            Some(NOW - 1),
        )
        .unwrap();
        assert_eq!(
            s.agent_decision(AgentCapability::NetworkAccess, NOW),
            AgentDecision::Deny
        );
        // Undo: one-shot, expiry-aware, audited.
        let id = s.record_agent_action(
            "agent-a",
            AgentCapability::WriteFiles,
            "renamed a.txt to b.txt password=hunter2",
            Some("rename b.txt back to a.txt"),
            true,
            NOW,
            Some(NOW + 3600),
        );
        assert_eq!(s.undoable(NOW).len(), 1);
        assert!(!s.undoable(NOW)[0].summary.contains("hunter2"));
        let undone = s.undo(id, NOW + 10).unwrap();
        assert!(undone.undone);
        assert_eq!(s.undo(id, NOW + 20), Err(UndoError::AlreadyUndone));
        assert_eq!(s.undo(999_999, NOW), Err(UndoError::NotFound));
        let id2 = s.record_agent_action(
            "agent-a",
            AgentCapability::WriteFiles,
            "moved c.txt",
            Some("move c.txt back"),
            true,
            NOW,
            Some(NOW + 60),
        );
        assert_eq!(s.undo(id2, NOW + 61), Err(UndoError::Expired));
        // Failed actions are audited but never undoable.
        s.record_agent_action(
            "agent-a",
            AgentCapability::WriteFiles,
            "write failed",
            Some("nothing"),
            false,
            NOW,
            None,
        );
        assert!(s.undoable(NOW + 61).is_empty());
        assert!(s
            .audit_log()
            .iter()
            .any(|e| e.outcome == AuditOutcome::Undone));
        // Sequence numbers are monotonic.
        assert!(s.audit_log().windows(2).all(|w| w[0].seq < w[1].seq));
    }

    #[test]
    fn protection_health_and_links() {
        let mut s = PrivacySecuritySettings::default();
        let (health, _) = s.protection_health(NOW);
        assert_eq!(health, Health::Unknown);
        s.protection.firewall = ServiceState::Off;
        assert_eq!(s.protection_health(NOW).0, Health::Critical);
        s.protection.firewall = ServiceState::On;
        s.protection.antivirus = ServiceState::On;
        s.protection.antivirus_name = "ClamAV".into();
        // On but never scanned: warning, not good.
        assert_eq!(s.protection_health(NOW).0, Health::Warning);
        s.protection.last_scan_unix = Some(NOW - 3600);
        s.protection.definitions_updated_unix = Some(NOW - 3600);
        s.encryption.disk = EncryptionState::Encrypted;
        s.encryption.algorithm = "LUKS2".into();
        // Encrypted without confirmed recovery backup: warning.
        assert_eq!(s.protection_health(NOW).0, Health::Warning);
        s.encryption.recovery_key_backed_up = true;
        assert_eq!(s.protection_health(NOW).0, Health::Good);
        assert!(s.encryption_summary().contains("LUKS2"));
        // Stale scan drops back to warning.
        s.protection.last_scan_unix = Some(NOW - SCAN_STALE_SECS - 1);
        assert_eq!(s.protection_health(NOW).0, Health::Warning);
        let links = s.security_links(NOW);
        assert_eq!(links.len(), 5);
        assert!(links.iter().all(|l| l.target.starts_with("@settings/")));
        assert!(links
            .iter()
            .any(|l| l.id == "security.firewall" && l.status == "On"));
        assert!(links
            .iter()
            .any(|l| l.id == "security.antivirus" && l.desc.contains("ClamAV")));
    }

    #[test]
    fn config_round_trip() {
        let mut s = PrivacySecuritySettings::default();
        s.camera = true;
        s.files = true;
        s.diagnostics.local_reports = true;
        s.activity.enabled = true;
        s.activity.retention_days = 90;
        s.auto_lock_minutes = 15;
        s.set_app_permission(
            "org.example.Files",
            PermissionKind::Files,
            Decision::Allow,
            Some(FileScope::Documents),
        )
        .unwrap();
        s.set_app_permission(
            "org.example.Cam",
            PermissionKind::Camera,
            Decision::Deny,
            None,
        )
        .unwrap();
        s.set_agent_permission(AgentCapability::ReadFiles, AgentDecision::Ask, None)
            .unwrap();
        s.set_agent_permission(
            AgentCapability::NetworkAccess,
            AgentDecision::Allow,
            Some(NOW + 86_400),
        )
        .unwrap();
        let (back, issues) = PrivacySecuritySettings::parse_config(&s.to_config_text(), NOW);
        assert!(
            issues.iter().all(|i| i.severity == Severity::Info),
            "unexpected issues: {issues:?}"
        );
        assert_eq!(back.to_config_text(), s.to_config_text());
        assert_eq!(back.app_grants(), s.app_grants());
        assert_eq!(back.agent_grants(), s.agent_grants());
    }

    #[test]
    fn config_validation_coerces_unsafe_input() {
        let text = "\
privacy.telemetry=true
privacy.camera=maybe
diagnostics.retention_days=9999
activity.retention_days=-3
activity.max_entries=2
security.auto_lock_minutes=99999
app_permission=../evil:camera:allow
app_permission=org.example.Files:files:allow
app_permission=org.example.Files:files:allow:full_disk
app_permission=org.example.Cam:camera:allow:home
app_permission=garbage
agent_permission=delete_files:allow
agent_permission=spend_money:allow_once
agent_permission=bogus:allow
unknown.key=1
not a config line
";
        let (s, issues) = PrivacySecuritySettings::parse_config(text, NOW);
        assert!(!s.telemetry && !s.effective_telemetry());
        assert!(!s.camera, "invalid bool keeps the off default");
        assert_eq!(s.diagnostics.retention_days, 90);
        assert_eq!(s.activity.retention_days, 1);
        assert_eq!(s.activity.max_entries, 10);
        assert_eq!(s.auto_lock_minutes, 240);
        // Invalid app dropped; duplicate grants merge
        // most-restrictively (proof12: appended full_disk
        // cannot widen the first grant); stray scope stripped.
        assert_eq!(s.app_grants().len(), 2);
        let files = s
            .app_grants()
            .iter()
            .find(|g| g.app_id == "org.example.Files")
            .unwrap();
        assert_eq!(files.scope, None);
        let cam = s
            .app_grants()
            .iter()
            .find(|g| g.app_id == "org.example.Cam")
            .unwrap();
        assert_eq!(cam.scope, None);
        // Critical standing allow downgraded to ask; persisted
        // allow_once refused (proof12), so spend asks.
        assert_eq!(
            s.agent_decision(AgentCapability::DeleteFiles, NOW),
            AgentDecision::Ask
        );
        assert_eq!(
            s.agent_decision(AgentCapability::SpendMoney, NOW),
            AgentDecision::Deny
        );
        for code in [
            "telemetry-locked",
            "config-invalid-bool",
            "invalid-app-id",
            "files-full-disk",
            "config-allow-once-not-persisted",
            "agent-standing-allow-forbidden",
            "config-unknown-key",
            "config-malformed-line",
        ] {
            assert!(
                issues.iter().any(|i| i.code == code),
                "missing issue {code}: {issues:?}"
            );
        }
    }

    #[test]
    fn rows_cover_every_area_and_toggles_apply() {
        let mut s = PrivacySecuritySettings::default();
        let rows = s.rows(NOW);
        for section in [
            "App permissions",
            "Telemetry & diagnostics",
            "Activity history",
            "Security status",
            "Agent permissions",
        ] {
            assert!(
                rows.iter().any(|r| r.section == section),
                "missing {section}"
            );
        }
        let telemetry = rows.iter().find(|r| r.id == "privacy.telemetry").unwrap();
        assert_eq!(
            telemetry.kind,
            RowKind::Toggle {
                on: false,
                locked: true
            }
        );
        assert_eq!(
            rows.iter()
                .filter(|r| r.section == "Agent permissions")
                .count(),
            AgentCapability::ALL.len()
        );
        assert!(rows
            .iter()
            .any(|r| matches!(&r.kind, RowKind::Link { target, .. } if *target == "@settings/privacy-security/firewall")));
        assert_eq!(s.apply_toggle("privacy.camera"), "Camera access on");
        assert!(s.camera);
        assert_eq!(s.apply_toggle("privacy.camera"), "Camera access off");
        assert_eq!(s.apply_toggle("activity.enabled"), "Activity history on");
        assert_eq!(s.apply_toggle("bogus.id"), "");
    }

    #[test]
    fn redaction_masks_secrets_and_truncates() {
        assert_eq!(
            redact_summary("login password=hunter2 ok"),
            "login password=[redacted]"
        );
        assert_eq!(
            redact_summary("Authorization: Bearer abc.def"),
            "Authorization: Bearer [redacted]"
        );
        // Plain tail after an assignment is eaten whole
        // (pinned fail-closed boundary); a comma delimiter
        // keeps the following field.
        assert_eq!(redact_summary("token: abc123 done"), "token: [redacted]");
        assert_eq!(
            redact_summary("token: abc123, done"),
            "token: [redacted], done"
        );
        assert!(!redact_summary(&"x ".repeat(200)).chars().count() > 160);
        assert_eq!(redact_summary("plain summary"), "plain summary");
    }

    // ----- Leap-9: default policies, temp grants, prompts, access log -----

    fn cam_on() -> PrivacySecuritySettings {
        let mut s = PrivacySecuritySettings::default();
        s.set_global(PermissionKind::Camera, true);
        s
    }

    #[test]
    fn default_policy_ask_then_deny_never_allow() {
        let mut s = cam_on();
        assert_eq!(s.default_policy(PermissionKind::Camera), DefaultPolicy::Ask);
        assert_eq!(
            s.check_app("org.example.App", PermissionKind::Camera, None),
            Access::AskFirst
        );
        s.set_default_policy(PermissionKind::Camera, DefaultPolicy::Deny);
        assert_eq!(
            s.check_app("org.example.App", PermissionKind::Camera, None),
            Access::DeniedByDefault
        );
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW),
            Access::DeniedByDefault
        );
        // "allow" is not a default policy, by key or by config.
        assert!(s
            .set_default_policy_key(PermissionKind::Camera, "allow")
            .is_err());
        assert_eq!(
            s.default_policy(PermissionKind::Camera),
            DefaultPolicy::Deny
        );
        let (parsed, issues) =
            PrivacySecuritySettings::parse_config("privacy.default_policy.camera=allow\n", NOW);
        assert_eq!(
            parsed.default_policy(PermissionKind::Camera),
            DefaultPolicy::Deny
        );
        assert!(issues
            .iter()
            .any(|i| i.code == "config-invalid-default-policy"));
        // A standing grant still wins over a deny default.
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW),
            Access::Allowed
        );
    }

    #[test]
    fn temporary_minutes_grant_expires_and_is_inert_when_global_off() {
        let mut s = cam_on();
        s.grant_temporary_minutes("org.example.App", PermissionKind::Camera, None, 15, NOW)
            .unwrap();
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW + 60),
            Access::Allowed
        );
        assert_eq!(
            s.check_app_at(
                "org.example.App",
                PermissionKind::Camera,
                None,
                NOW + 15 * 60
            ),
            Access::AskFirst
        );
        // Global off beats a live temporary grant.
        s.set_global(PermissionKind::Camera, false);
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW + 60),
            Access::DeniedGlobalOff
        );
        // Standing deny beats a live temporary grant.
        s.set_global(PermissionKind::Camera, true);
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Deny,
            None,
        )
        .unwrap();
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW + 60),
            Access::DeniedByUser
        );
        assert!(s.revoke_temporary("org.example.App", PermissionKind::Camera));
        assert!(!s.revoke_temporary("org.example.App", PermissionKind::Camera));
    }

    #[test]
    fn temporary_grant_bounds_are_clamped_and_validated() {
        let mut s = cam_on();
        s.grant_temporary_minutes(
            "org.example.App",
            PermissionKind::Camera,
            None,
            100_000,
            NOW,
        )
        .unwrap();
        assert_eq!(
            s.temp_grants()[0].seconds_left(NOW),
            Some(MAX_TEMP_GRANT_SECS)
        );
        assert!(s
            .grant_temporary_minutes("../evil", PermissionKind::Camera, None, 5, NOW)
            .is_err());
        assert!(s
            .grant_temporary_uses("org.example.App", PermissionKind::Files, None, 1, NOW)
            .is_err());
        assert!(s
            .grant_temporary_uses(
                "org.example.App",
                PermissionKind::Camera,
                Some(FileScope::Home),
                1,
                NOW
            )
            .is_err());
    }

    #[test]
    fn request_access_prompts_dedupes_and_logs() {
        let mut s = cam_on();
        let first = s.request_access("org.example.App", PermissionKind::Camera, None, NOW);
        let AccessRequest::Prompt(prompt) = first else {
            panic!("expected prompt, got {first:?}");
        };
        assert!(prompt.question().contains("camera"));
        // Same app asking again reuses the queued prompt.
        let again = s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 1);
        assert_eq!(again, AccessRequest::Prompt(prompt.clone()));
        assert_eq!(s.pending_prompts().len(), 1);
        assert_eq!(s.access_log().len(), 1);
        assert_eq!(s.access_log()[0].outcome, AccessOutcome::Prompted);
        // Deny once: prompt consumed, nothing stored, asks again.
        assert_eq!(
            s.resolve_prompt(prompt.id, PromptChoice::DenyOnce, None, NOW + 2)
                .unwrap(),
            Access::AskFirst
        );
        assert!(s.app_grants().is_empty() && s.temp_grants().is_empty());
        assert!(matches!(
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 3),
            AccessRequest::Prompt(_)
        ));
    }

    #[test]
    fn resolve_allow_once_consumes_exactly_one_use() {
        let mut s = cam_on();
        let AccessRequest::Prompt(prompt) =
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW)
        else {
            panic!("expected prompt");
        };
        assert_eq!(
            s.resolve_prompt(prompt.id, PromptChoice::AllowOnce, None, NOW + 1)
                .unwrap(),
            Access::Allowed
        );
        // Peeking does not burn the use.
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW + 2),
            Access::Allowed
        );
        assert_eq!(
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 3),
            AccessRequest::Allowed
        );
        // The one use is spent: back to prompting.
        assert!(matches!(
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 4),
            AccessRequest::Prompt(_)
        ));
        let outcomes: Vec<AccessOutcome> = s.access_log().iter().map(|e| e.outcome).collect();
        assert!(outcomes.contains(&AccessOutcome::AllowedTemporary));
    }

    #[test]
    fn resolve_always_writes_standing_grant_and_deny_always_sticks() {
        let mut s = cam_on();
        let AccessRequest::Prompt(p) =
            s.request_access("org.example.App", PermissionKind::Camera, None, NOW)
        else {
            panic!("expected prompt");
        };
        s.resolve_prompt(p.id, PromptChoice::AllowAlways, None, NOW)
            .unwrap();
        assert_eq!(
            s.app_decision("org.example.App", PermissionKind::Camera),
            Decision::Allow
        );
        let AccessRequest::Prompt(p) =
            s.request_access("org.other.App", PermissionKind::Camera, None, NOW)
        else {
            panic!("expected prompt");
        };
        s.resolve_prompt(p.id, PromptChoice::DenyAlways, None, NOW)
            .unwrap();
        assert_eq!(
            s.request_access("org.other.App", PermissionKind::Camera, None, NOW + 1),
            AccessRequest::Denied(Access::DeniedByUser)
        );
    }

    #[test]
    fn prompt_expiry_and_missing_scope_keep_prompt_answerable() {
        let mut s = PrivacySecuritySettings::default();
        s.set_global(PermissionKind::Files, true);
        let AccessRequest::Prompt(p) = s.request_access(
            "org.example.App",
            PermissionKind::Files,
            Some("documents"),
            NOW,
        ) else {
            panic!("expected prompt");
        };
        // Allowing files without a scope fails and keeps the prompt.
        assert!(s
            .resolve_prompt(p.id, PromptChoice::AllowAlways, None, NOW + 1)
            .is_err());
        assert_eq!(s.pending_prompts().len(), 1);
        assert_eq!(
            s.resolve_prompt(
                p.id,
                PromptChoice::AllowAlways,
                Some(FileScope::Documents),
                NOW + 2
            )
            .unwrap(),
            Access::Allowed
        );
        // Expired prompts cannot be answered.
        let AccessRequest::Prompt(p) =
            s.request_access("org.other.App", PermissionKind::Files, Some("home"), NOW)
        else {
            panic!("expected prompt");
        };
        let err = s
            .resolve_prompt(
                p.id,
                PromptChoice::AllowOnce,
                Some(FileScope::Home),
                NOW + PROMPT_TTL_SECS,
            )
            .unwrap_err();
        assert_eq!(err.code, "prompt-expired");
        assert!(s.pending_prompts().is_empty());
        assert_eq!(
            s.resolve_prompt(9999, PromptChoice::DenyOnce, None, NOW)
                .unwrap_err()
                .code,
            "prompt-not-found"
        );
    }

    #[test]
    fn prompt_flood_is_capped() {
        let mut s = cam_on();
        for i in 0..MAX_PENDING_PROMPTS {
            let app = format!("org.example.App{i}");
            assert!(matches!(
                s.request_access(&app, PermissionKind::Camera, None, NOW),
                AccessRequest::Prompt(_)
            ));
        }
        assert_eq!(
            s.request_access("org.example.OneMore", PermissionKind::Camera, None, NOW),
            AccessRequest::Denied(Access::AskFirst)
        );
        assert_eq!(s.pending_prompts().len(), MAX_PENDING_PROMPTS);
    }

    #[test]
    fn access_log_records_no_paths_and_respects_switch() {
        let mut s = cam_on();
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        assert_eq!(
            s.request_access(
                "org.example.App",
                PermissionKind::Camera,
                Some("/home/user/secret"),
                NOW
            ),
            AccessRequest::Allowed
        );
        assert_eq!(s.access_log()[0].area, None);
        s.access_log_enabled = false;
        s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 1);
        assert_eq!(s.access_log().len(), 1);
        assert_eq!(s.clear_access_log(), 1);
        assert!(s.access_log().is_empty());
    }

    #[test]
    fn access_log_prunes_by_retention_and_cap() {
        let mut s = cam_on();
        s.access_log_retention_days = 7;
        s.record_access(
            NOW - 8 * 86_400,
            "org.old.App",
            PermissionKind::Camera,
            AccessOutcome::Allowed,
            None,
        );
        assert_eq!(s.prune_access_log(NOW), 1);
        assert!(s.access_log().is_empty());
        for i in 0..(MAX_ACCESS_ENTRIES + 5) {
            s.record_access(
                NOW + i as i64,
                "org.example.App",
                PermissionKind::Camera,
                AccessOutcome::Allowed,
                None,
            );
        }
        assert_eq!(s.access_log().len(), MAX_ACCESS_ENTRIES);
    }

    #[test]
    fn recent_access_usage_and_overview_rollups() {
        let mut s = cam_on();
        s.set_global(PermissionKind::Microphone, true);
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        s.request_access("org.example.App", PermissionKind::Camera, None, NOW);
        s.request_access("org.example.App", PermissionKind::Camera, None, NOW + 10);
        s.request_access("org.other.App", PermissionKind::Microphone, None, NOW + 20);
        assert_eq!(
            s.apps_recently_using(PermissionKind::Camera, NOW),
            vec!["org.example.App"]
        );
        assert!(s
            .apps_recently_using(PermissionKind::Microphone, NOW)
            .is_empty());
        let usage = s.usage_summary(NOW);
        assert_eq!(usage[0].app_id, "org.example.App");
        assert_eq!(usage[0].allowed, 2);
        assert_eq!(usage[0].last_unix, NOW + 10);
        assert_eq!(s.recent_access(None, None, 1)[0].app_id, "org.other.App");
        assert_eq!(
            s.recent_access(Some(PermissionKind::Camera), None, 10)
                .len(),
            2
        );
        let overview = s.kind_overview(PermissionKind::Camera, NOW + 30);
        assert!(overview.global_on);
        assert_eq!(overview.allowed_apps, 1);
        assert_eq!(overview.last_access_unix, Some(NOW + 10));
        assert_eq!(s.permission_overview(NOW).len(), 4);
        let matrix = s.app_matrix("org.example.App", NOW + 30);
        assert_eq!(matrix.len(), 4);
        assert_eq!(matrix[0].decision, Decision::Allow);
        assert_eq!(s.known_app_ids(), vec!["org.example.App", "org.other.App"]);
    }

    #[test]
    fn config_round_trip_policies_and_access_log_not_transient_state() {
        let mut s = cam_on();
        s.set_default_policy(PermissionKind::Location, DefaultPolicy::Deny);
        s.access_log_enabled = false;
        s.access_log_retention_days = 30;
        s.grant_temporary_minutes("org.example.App", PermissionKind::Camera, None, 15, NOW)
            .unwrap();
        s.record_access(
            NOW,
            "org.example.App",
            PermissionKind::Camera,
            AccessOutcome::Allowed,
            None,
        );
        let text = s.to_config_text();
        assert!(text.contains("privacy.default_policy.location=deny"));
        assert!(text.contains("privacy.access_log.enabled=false"));
        // Temporary grants and the access log never persist.
        assert!(!text.contains("temporary"));
        let (parsed, issues) = PrivacySecuritySettings::parse_config(&text, NOW);
        assert!(
            issues.iter().all(|i| i.severity != Severity::Error),
            "{issues:?}"
        );
        assert_eq!(
            parsed.default_policy(PermissionKind::Location),
            DefaultPolicy::Deny
        );
        assert!(!parsed.access_log_enabled);
        assert_eq!(parsed.access_log_retention_days, 30);
        assert!(parsed.temp_grants().is_empty());
        assert!(parsed.access_log().is_empty());
        // Wrong-typed restrictive values fail closed.
        let (parsed, issues) = PrivacySecuritySettings::parse_config(
            "privacy.access_log.retention_days=banana\nprivacy.default_policy.files=maybe\n",
            NOW,
        );
        assert_eq!(parsed.access_log_retention_days, 1);
        assert_eq!(
            parsed.default_policy(PermissionKind::Files),
            DefaultPolicy::Deny
        );
        assert_eq!(
            issues
                .iter()
                .filter(|i| i.code.starts_with("config-"))
                .count(),
            2
        );
    }

    #[test]
    fn sanitize_drops_unbounded_and_expired_temp_grants() {
        let mut s = cam_on();
        s.temp_grants.push(TempGrant {
            app_id: "org.example.App".into(),
            kind: PermissionKind::Camera,
            scope: None,
            expires_unix: None,
            uses_left: None,
            granted_unix: NOW,
        });
        s.grant_temporary_minutes("org.other.App", PermissionKind::Camera, None, 5, NOW - 3600)
            .unwrap();
        let issues = s.sanitize(NOW);
        assert!(issues.iter().any(|i| i.code == "temp-grant-unbounded"));
        assert!(s.temp_grants().is_empty());
    }

    #[test]
    fn reset_app_permissions_restores_private_defaults() {
        let mut s = cam_on();
        s.set_default_policy(PermissionKind::Camera, DefaultPolicy::Deny);
        s.set_app_permission(
            "org.example.App",
            PermissionKind::Camera,
            Decision::Allow,
            None,
        )
        .unwrap();
        s.grant_temporary_minutes("org.other.App", PermissionKind::Camera, None, 5, NOW)
            .unwrap();
        assert_eq!(s.reset_app_permissions(), (1, 1));
        assert_eq!(s.default_policy(PermissionKind::Camera), DefaultPolicy::Ask);
        assert_eq!(
            s.check_app_at("org.example.App", PermissionKind::Camera, None, NOW),
            Access::AskFirst
        );
        // Global switch untouched by the reset.
        assert!(s.camera);
    }

    #[test]
    fn rows_and_toggles_cover_policies_and_access_log() {
        let mut s = cam_on();
        s.request_access("org.example.App", PermissionKind::Camera, None, NOW);
        let rows = s.rows(NOW);
        for id in [
            "privacy.default.camera",
            "privacy.default.files",
            "privacy.access_log.enabled",
            "privacy.access_log.clear",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing row {id}");
        }
        assert!(s
            .apply_toggle("privacy.default.camera")
            .contains("Deny new apps"));
        assert_eq!(
            s.default_policy(PermissionKind::Camera),
            DefaultPolicy::Deny
        );
        assert!(s
            .apply_toggle("privacy.default.camera")
            .contains("Ask each new app"));
        assert_eq!(
            s.apply_toggle("privacy.access_log.enabled"),
            "Recent permission access recording off"
        );
        assert!(!s.access_log_enabled);
        assert!(s
            .apply_toggle("privacy.access_log.clear")
            .contains("Cleared 1"));
        assert!(s.access_log().is_empty());
    }

    #[test]
    fn privacy_nav_search_keywords_match() {
        assert_eq!(matches_privacy_query("").len(), PRIVACY_NAV.len());
        let hits = matches_privacy_query("recent camera");
        assert!(hits.iter().any(|e| e.id == "privacy.recent-access"));
        assert!(matches_privacy_query("telemetry")
            .iter()
            .any(|e| e.id == "privacy.diagnostics"));
        assert!(matches_privacy_query("nonexistentterm").is_empty());
        let keywords = privacy_search_keywords();
        for word in ["camera", "microphone", "location", "revoke", "telemetry"] {
            assert!(keywords.contains(&word), "missing keyword {word}");
        }
        for entry in PRIVACY_NAV {
            assert!(entry.route.starts_with("@settings/"), "{}", entry.id);
        }
    }

    #[test]
    fn prompt_choice_keys_round_trip() {
        for choice in [
            PromptChoice::AllowOnce,
            PromptChoice::AllowAlways,
            PromptChoice::DenyOnce,
            PromptChoice::DenyAlways,
        ] {
            assert_eq!(PromptChoice::from_key(choice.key()), Some(choice));
        }
        assert_eq!(PromptChoice::from_key("sometimes"), None);
        assert!(PromptChoice::AllowOnce.allows());
        assert!(!PromptChoice::DenyAlways.allows());
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply privacy & security settings to the host
// ---------------------------------------------------------------------
//
// Linux: GNOME privacy/screensaver/session/location gsettings
// with read-back, including the locked-off telemetry leg
// (`send-software-usage-stats false` is really written).
// Windows: CapabilityAccessManager ConsentStore Allow/Deny for
// camera/microphone/location + screensaver lock values; diagnostics
// is HKLM and refused. macOS: screensaver lock defaults + recent
// documents limit; camera/mic/location are TCC-protected and are
// refused by name, never scripted around.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

/// Bounded, credential-redacted rendering of one executor argv
/// for Debug/log sinks. Benign argv is exact except that a
/// credential-named setting key (session schema,
/// askForPassword) may redact its following value element.
pub fn redact_argv_for_debug(argv: &[String]) -> Vec<String> {
    bounded_argv(argv)
}

pub fn apply_privacy_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &PrivacySecuritySettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    let auto_lock_minutes = s.auto_lock_minutes.min(240);
    let activity_retention_days = s.activity.retention_days.clamp(1, 365);
    let activity_max_entries = s.activity.max_entries.clamp(10, 5000);
    match os {
        OsKind::Linux => {
            let priv_ = "org.gnome.desktop.privacy";
            a.gsettings_bool(runner, "camera", priv_, "disable-camera", !s.camera);
            a.gsettings_bool(
                runner,
                "microphone",
                priv_,
                "disable-microphone",
                !s.microphone,
            );
            a.gsettings_bool(
                runner,
                "activity history",
                priv_,
                "remember-recent-files",
                s.activity.enabled,
            );
            a.gsettings(
                runner,
                "recent files max age",
                priv_,
                "recent-files-max-age",
                &activity_retention_days.to_string(),
            );
            a.gsettings_bool(
                runner,
                "technical problem reports",
                priv_,
                "report-technical-problems",
                s.diagnostics.local_reports,
            );
            // Telemetry is locked off in the model; write that fact
            // to the host too instead of merely claiming it.
            a.gsettings_bool(
                runner,
                "software usage stats (telemetry locked off)",
                priv_,
                "send-software-usage-stats",
                false,
            );
            a.gsettings_bool(
                runner,
                "location services",
                "org.gnome.system.location",
                "enabled",
                s.location,
            );
            let saver = "org.gnome.desktop.screensaver";
            a.gsettings_bool(
                runner,
                "screen lock",
                saver,
                "lock-enabled",
                auto_lock_minutes > 0,
            );
            a.gsettings_bool(
                runner,
                "idle activation",
                saver,
                "idle-activation-enabled",
                auto_lock_minutes > 0,
            );
            a.gsettings(
                runner,
                "idle delay",
                "org.gnome.desktop.session",
                "idle-delay",
                &(u32::from(auto_lock_minutes) * 60).to_string(),
            );
            a.leg_refused(
                "files permission",
                "GNOME has no global files kill-switch; per-app portals decide",
            );
            a.leg_refused(
                "require password on wake",
                "GNOME lock always requires the password when lock is enabled",
            );
        }
        OsKind::Windows => {
            let consent = r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
            for (label, sub, on) in [
                ("camera", "webcam", s.camera),
                ("microphone", "microphone", s.microphone),
                ("location", "location", s.location),
            ] {
                let key = format!(r"{consent}\{sub}");
                a.reg_string(
                    runner,
                    label,
                    &key,
                    "Value",
                    if on { "Allow" } else { "Deny" },
                );
            }
            let desk = r"HKCU\Control Panel\Desktop";
            a.reg_string(
                runner,
                "screensaver timeout",
                desk,
                "ScreenSaveTimeOut",
                &(u32::from(auto_lock_minutes) * 60).to_string(),
            );
            a.reg_string(
                runner,
                "require password on wake",
                desk,
                "ScreenSaverIsSecure",
                if s.require_password_on_wake { "1" } else { "0" },
            );
            a.reg_dword(
                runner,
                "activity history (track programs)",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                "Start_TrackProgs",
                u32::from(s.activity.enabled),
            );
            a.leg_refused(
                "diagnostics / telemetry level",
                "Windows diagnostic data level is HKLM/policy (administrator)",
            );
            a.leg_refused(
                "files permission",
                "Windows has no global files ConsentStore switch Crabby can verify",
            );
        }
        OsKind::MacOs => {
            let saver = "com.apple.screensaver";
            a.defaults(
                runner,
                "screensaver idle time",
                saver,
                "idleTime",
                "-int",
                &(u32::from(auto_lock_minutes) * 60).to_string(),
            );
            a.defaults_bool(
                runner,
                "require password on wake",
                saver,
                "askForPassword",
                s.require_password_on_wake,
            );
            a.defaults(
                runner,
                "password delay",
                saver,
                "askForPasswordDelay",
                "-int",
                "0",
            );
            a.defaults(
                runner,
                "recent documents limit",
                "NSGlobalDomain",
                "NSRecentDocumentsLimit",
                "-int",
                &if s.activity.enabled {
                    activity_max_entries.min(50).to_string()
                } else {
                    "0".to_string()
                },
            );
            a.leg_refused(
                "camera / microphone / location",
                "TCC-protected on macOS; only System Settings can change them",
            );
            a.leg_refused(
                "diagnostics / telemetry",
                "macOS analytics sharing is System-Settings controlled",
            );
            a.leg_refused(
                "files permission",
                "macOS files access is per-app TCC; no global switch",
            );
        }
        OsKind::Other => {
            a.leg_refused("privacy & security", "no host backend known for this OS");
        }
    }
    a.finish("Privacy & security")
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_privacy_writes_locked_off_telemetry() {
        let s = PrivacySecuritySettings::default();
        let probe = apply_privacy_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(probe.attempted.iter().any(|a| a
            == &vec![
                "gsettings",
                "set",
                "org.gnome.desktop.privacy",
                "send-software-usage-stats",
                "false"
            ]));
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_privacy_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 10, "{}", out.message);
    }

    #[test]
    fn windows_consent_store_and_mac_tcc_refusals() {
        let mut s = PrivacySecuritySettings::default();
        s.camera = true;
        let mock = MockRunner::new().on(
            &["reg", "add",
              r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam",
              "/v", "Value", "/t", "REG_SZ", "/d", "Allow", "/f"],
            CommandOutput::ok(""),
        );
        let out = apply_privacy_with(&mock, OsKind::Windows, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);
        assert!(out.message.contains("diagnostics"), "{}", out.message);

        let out = apply_privacy_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("TCC-protected"), "{}", out.message);

        let out = apply_privacy_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_duplicate_grants_most_restrictive_and_allow_once_not_persisted() {
        let text = "security.require_password_on_wake=true\nsecurity.require_password_on_wake=false\napp_permission=org.example.Cam:camera:deny\napp_permission=org.example.Cam:camera:allow\nagent_permission=network:deny\nagent_permission=network:allow\nagent_permission=spend_money:allow_once\n";
        let (s, _) = PrivacySecuritySettings::parse_config(text, 1_700_000_000);
        assert!(
            s.require_password_on_wake,
            "appended scalar weakened policy"
        );
        let cam = s
            .app_grants()
            .iter()
            .find(|g| g.app_id == "org.example.Cam")
            .unwrap();
        assert_eq!(cam.decision, Decision::Deny, "appended grant overrode deny");
        assert_eq!(
            s.agent_decision(AgentCapability::NetworkAccess, 1_700_000_000),
            AgentDecision::Deny
        );
        assert_ne!(
            s.agent_decision(AgentCapability::SpendMoney, 1_700_000_000),
            AgentDecision::AllowOnce,
            "persisted allow_once resurrected"
        );
    }
    #[test]
    fn proof12_redact_summary_spaced_json_option_forms() {
        for text in [
            "password = hunter2",
            "{\"password\":\"hunter2\"}",
            "--password=hunter2",
            "token: hunter2",
        ] {
            let out = redact_summary(text);
            assert!(!out.contains("hunter2"), "{text:?} leaked as {out:?}");
        }
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_scoped_files_grant_needs_an_area() {
        let mut s = PrivacySecuritySettings::default();
        s.set_global(PermissionKind::Files, true);
        s.set_app_permission(
            "org.example.Files",
            PermissionKind::Files,
            Decision::Allow,
            Some(FileScope::Documents),
        )
        .unwrap();
        assert_eq!(
            s.check_app(
                "org.example.Files",
                PermissionKind::Files,
                Some("documents")
            ),
            Access::Allowed
        );
        assert_ne!(
            s.check_app("org.example.Files", PermissionKind::Files, None),
            Access::Allowed,
            "Documents-scoped grant became an area-less allow"
        );
        assert_ne!(
            s.check_app_at("org.example.Files", PermissionKind::Files, None, 0),
            Access::Allowed
        );
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_validate_duplicate_grants() {
        let mut s = PrivacySecuritySettings::default();
        s.app_grants = (0..5000)
            .map(|i| AppGrant {
                app_id: format!("app{}", i % 10),
                kind: PermissionKind::Camera,
                decision: Decision::Ask,
                scope: None,
            })
            .collect();
        let issues = s.validate(0);
        assert!(issues.len() <= MAX_VALIDATION_ISSUES);
        assert!(
            issues.iter().any(|i| i.code == "duplicate-app-grant"),
            "duplicate flood not reported within the cap"
        );
    }
}

#[cfg(test)]
mod privacy_hardening_tests {
    use super::*;
    use crate::settings_backends::MockRunner;

    const NOW: i64 = 1_700_000_000;

    #[test]
    fn invisible_complete_and_identity_refusal() {
        for bad in [
            '\u{00ad}',
            '\u{0600}',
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
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{e0000}',
            '\u{e0fff}',
        ] {
            assert!(is_invisible_char(bad), "{bad:?}");
        }
        assert!(valid_app_id("org.example.App"));
        assert!(!valid_app_id("-foo"));
        assert!(!valid_app_id("_foo"));
        assert!(!valid_app_id("\u{3164}\u{ffa0}"));
        assert!(!valid_app_id(&"a".repeat(300)));
        // Invisible-only agent identity never authorizes.
        let mut s = PrivacySecuritySettings::default();
        s.set_agent_permission(AgentCapability::NetworkAccess, AgentDecision::Allow, None)
            .unwrap();
        assert_eq!(
            s.authorize_agent(
                "\u{200b}\u{2800}",
                AgentCapability::NetworkAccess,
                "fetch",
                NOW
            ),
            AuditOutcome::Denied
        );
        assert_eq!(s.audit_log()[0].agent, "unknown-agent");
        // Invisible-only activity category stores nothing.
        s.activity.enabled = true;
        assert!(!s.record_activity(NOW, "\u{3164}", "opened files"));
        assert!(s.record_activity(NOW, "files", "opened notes"));
        // Probe identities: invisible algorithm/name omitted.
        s.encryption.algorithm = "\u{200b}".into();
        assert!(!s.encryption_summary().contains('\u{200b}'));
        s.protection.antivirus_name = "\u{ffa0}".into();
        assert!(s
            .security_links(NOW)
            .iter()
            .any(|l| l.id == "security.antivirus" && l.desc.starts_with("Antivirus")));
        assert!(TESTING_BACKLOG_OWED.contains("privacy/security"));
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }

    #[test]
    fn bounded_render_and_debug_floods_benign_exact() {
        assert_eq!(bounded_render("org.example.Cam", 128), "org.example.Cam");
        let flood = "x".repeat(100_000);
        let rendered = bounded_render(&flood, 128);
        assert!(rendered.len() < 200, "{rendered}");
        assert!(rendered.contains("100000 bytes"));
        assert_ne!(
            bounded_render(&format!("{}a", "x".repeat(1000)), 128),
            bounded_render(&format!("{}b", "x".repeat(1000)), 128)
        );
        let benign = AppGrant {
            app_id: "org.example.Cam".into(),
            kind: PermissionKind::Camera,
            decision: Decision::Deny,
            scope: None,
        };
        assert!(format!("{benign:?}").contains("org.example.Cam"));
        let mut s = PrivacySecuritySettings::default();
        s.app_grants = (0..5000)
            .map(|i| AppGrant {
                app_id: format!("app{i}"),
                kind: PermissionKind::Camera,
                decision: Decision::Allow,
                scope: None,
            })
            .collect();
        s.audit.push(AuditEntry {
            seq: 1,
            at_unix: NOW,
            agent: "agent-a".into(),
            capability: AgentCapability::NetworkAccess,
            summary: "password=hunter2".into(),
            outcome: AuditOutcome::Denied,
        });
        let debug = format!("{s:?}");
        assert!(debug.len() < 4000, "{}", debug.len());
        assert!(debug.contains("5000 total"));
        assert!(!debug.contains("hunter2"), "{debug}");
        let forged = AuditEntry {
            seq: 2,
            at_unix: NOW,
            agent: "password=hunter2".into(),
            capability: AgentCapability::NetworkAccess,
            summary: "fetch".into(),
            outcome: AuditOutcome::Denied,
        };
        assert!(!format!("{forged:?}").contains("hunter2"));
    }

    #[test]
    fn config_folded_restrict_never_grant() {
        for text in [
            "PRIVACY-CAMERA=true\n",
            "privacy\u{200b}.camera=true\n",
            "\u{ff50}rivacy.camera=true\n",
            "privacy.camera=false\nPRIVACY.CAMERA=true\n",
            "privacy.camera=true\nprivacy.camera=false\n",
        ] {
            let (s, _) = PrivacySecuritySettings::parse_config(text, NOW);
            assert!(!s.camera, "{text:?} granted camera");
        }
        let (s, _) = PrivacySecuritySettings::parse_config("privacy.camera=true\n", NOW);
        assert!(s.camera, "exact benign twin must stay exact");
        let (s, _) = PrivacySecuritySettings::parse_config(
            "security.require_password_on_wake=false\nSECURITY.REQUIRE-PASSWORD-ON-WAKE=true\n",
            NOW,
        );
        assert!(s.require_password_on_wake);
        let (s, _) = PrivacySecuritySettings::parse_config(
            "privacy.default_policy.camera=allow\nprivacy.default_policy.files=ask\nPRIVACY.DEFAULT_POLICY.LOCATION=ask\ndiagnostics.retention_days=banana\ndiagnostics.retention_days=90\nactivity.retention_days=30\nactivity.retention_days=90\nsecurity.auto_lock_minutes=5\nsecurity.auto_lock_minutes=0\nprivacy.telemetry=true\n",
            NOW,
        );
        assert_eq!(
            s.default_policy(PermissionKind::Camera),
            DefaultPolicy::Deny
        );
        assert_eq!(s.default_policy(PermissionKind::Files), DefaultPolicy::Ask);
        assert_eq!(
            s.default_policy(PermissionKind::Location),
            DefaultPolicy::Deny
        );
        assert_eq!(s.diagnostics.retention_days, 1);
        assert_eq!(s.activity.retention_days, 30);
        assert_eq!(s.auto_lock_minutes, 5);
        assert!(!s.telemetry && !s.effective_telemetry());
        let (s, _) = PrivacySecuritySettings::parse_config(
            "APP-PERMISSION=org.example.Cam:camera:allow\nAGENT-PERMISSION=network:allow\napp_permission=org.example.Mic:microphone:banana\n",
            NOW,
        );
        assert_eq!(
            s.app_decision("org.example.Cam", PermissionKind::Camera),
            Decision::Ask
        );
        assert_eq!(
            s.agent_decision(AgentCapability::NetworkAccess, NOW),
            AgentDecision::Ask
        );
        assert_eq!(
            s.app_decision("org.example.Mic", PermissionKind::Microphone),
            Decision::Deny
        );
    }

    #[test]
    fn config_floods_and_budgets_fail_closed() {
        // Flooded value on a known restrictive key still judges.
        let text = format!("privacy.camera=true\nprivacy.camera={}\n", "x".repeat(9000));
        let (s, issues) = PrivacySecuritySettings::parse_config(&text, NOW);
        assert!(!s.camera);
        assert!(issues.len() <= MAX_VALIDATION_ISSUES);
        // Line budget exhaustion resets restrictive, so a later
        // restrictive key cannot be shielded by flood lines.
        let mut text = String::from("privacy.camera=true\n");
        for i in 0..(MAX_CONFIG_LINES + 1) {
            text.push_str(&format!("unknown{i}=1\n"));
        }
        let (s, issues) = PrivacySecuritySettings::parse_config(&text, NOW);
        assert!(!s.camera);
        assert_eq!(
            s.default_policy(PermissionKind::Camera),
            DefaultPolicy::Deny
        );
        assert!(issues.len() <= MAX_VALIDATION_ISSUES);
        // Duplicate grant flood merges most-restrictively.
        let mut text = String::new();
        for _ in 0..5000 {
            text.push_str("app_permission=org.example.Cam:camera:allow\n");
        }
        text.push_str("app_permission=org.example.Cam:camera:deny\n");
        let (s, _) = PrivacySecuritySettings::parse_config(&text, NOW);
        assert_eq!(s.app_grants().len(), 1);
        assert_eq!(
            s.app_decision("org.example.Cam", PermissionKind::Camera),
            Decision::Deny
        );
    }

    #[test]
    fn serializer_bounded_reparse_no_injection() {
        let mut s = PrivacySecuritySettings::default();
        s.camera = true;
        s.diagnostics.retention_days = u16::MAX;
        s.activity.max_entries = usize::MAX;
        s.auto_lock_minutes = u16::MAX;
        s.app_grants.push(AppGrant {
            app_id: "evil\nprivacy.camera=false".into(),
            kind: PermissionKind::Camera,
            decision: Decision::Allow,
            scope: None,
        });
        s.app_grants.push(AppGrant {
            app_id: "org.example.Cam".into(),
            kind: PermissionKind::Camera,
            decision: Decision::Allow,
            scope: None,
        });
        s.app_grants.push(AppGrant {
            app_id: "org.example.Cam".into(),
            kind: PermissionKind::Camera,
            decision: Decision::Deny,
            scope: None,
        });
        s.app_grants.push(AppGrant {
            app_id: "org.example.Files".into(),
            kind: PermissionKind::Files,
            decision: Decision::Allow,
            scope: None,
        });
        s.agent_grants.push(AgentGrant {
            capability: AgentCapability::DeleteFiles,
            decision: AgentDecision::Allow,
            expires_unix: None,
        });
        s.agent_grants.push(AgentGrant {
            capability: AgentCapability::SpendMoney,
            decision: AgentDecision::AllowOnce,
            expires_unix: None,
        });
        let text = s.to_config_text();
        assert_eq!(text.matches("privacy.camera=").count(), 1, "{text}");
        assert!(!text.contains("evil"));
        assert!(text.len() < 4096);
        let (back, _) = PrivacySecuritySettings::parse_config(&text, NOW);
        assert!(back.camera);
        assert_eq!(
            back.app_decision("org.example.Cam", PermissionKind::Camera),
            Decision::Deny
        );
        assert_eq!(
            back.app_decision("org.example.Files", PermissionKind::Files),
            Decision::Ask
        );
        assert_eq!(
            back.agent_decision(AgentCapability::DeleteFiles, NOW),
            AgentDecision::Ask
        );
        assert_eq!(
            back.agent_decision(AgentCapability::SpendMoney, NOW),
            AgentDecision::Deny
        );
        assert_eq!(back.diagnostics.retention_days, 90);
        assert_eq!(back.activity.max_entries, 5000);
        assert_eq!(back.auto_lock_minutes, 240);
        assert_eq!(back.to_config_text(), text, "serializer not idempotent");
    }

    #[test]
    fn redact_benign_exact_and_encoded_judged() {
        for benign in [
            "secretary=alice",
            "tokenizer=fast",
            "password-policy=enabled",
            "monkey=banana",
            "cookie-recipe=chocolate",
            "session-count=3",
            "plain summary",
        ] {
            assert_eq!(redact_summary(benign), benign);
        }
        for text in [
            "password%3Dhunter2",
            "pass%77ord=hunter2",
            "password&#61;hunter2",
            "Authorization: Basic hunter2",
            "https://user:hunter2@example.invalid/path",
            "api_key: hunter2, done",
        ] {
            let out = redact_summary(text);
            assert!(!out.contains("hunter2"), "{text:?} leaked as {out:?}");
        }
        assert!(redact_summary(&"word ".repeat(1000)).chars().count() <= 160);
    }

    #[test]
    fn forged_duplicates_and_caps_most_restrictive() {
        let mut s = PrivacySecuritySettings::default();
        s.set_global(PermissionKind::Camera, true);
        s.set_global(PermissionKind::Files, true);
        s.app_grants.push(AppGrant {
            app_id: "org.example.Cam".into(),
            kind: PermissionKind::Camera,
            decision: Decision::Allow,
            scope: None,
        });
        s.app_grants.push(AppGrant {
            app_id: "org.example.Cam".into(),
            kind: PermissionKind::Camera,
            decision: Decision::Deny,
            scope: None,
        });
        assert_eq!(
            s.check_app("org.example.Cam", PermissionKind::Camera, None),
            Access::DeniedByUser
        );
        s.agent_grants.push(AgentGrant {
            capability: AgentCapability::NetworkAccess,
            decision: AgentDecision::Allow,
            expires_unix: None,
        });
        s.agent_grants.push(AgentGrant {
            capability: AgentCapability::NetworkAccess,
            decision: AgentDecision::Allow,
            expires_unix: Some(NOW - 1),
        });
        assert_eq!(
            s.agent_decision(AgentCapability::NetworkAccess, NOW),
            AgentDecision::Deny
        );
        // Narrow duplicate temporary grant is never widened.
        s.temp_grants.push(TempGrant {
            app_id: "org.example.Files".into(),
            kind: PermissionKind::Files,
            scope: Some(FileScope::FullDisk),
            expires_unix: Some(NOW + 600),
            uses_left: None,
            granted_unix: NOW,
        });
        s.temp_grants.push(TempGrant {
            app_id: "org.example.Files".into(),
            kind: PermissionKind::Files,
            scope: Some(FileScope::Documents),
            expires_unix: Some(NOW + 600),
            uses_left: None,
            granted_unix: NOW,
        });
        assert_eq!(
            s.check_app_at(
                "org.example.Files",
                PermissionKind::Files,
                Some("downloads"),
                NOW
            ),
            Access::DeniedOutsideScope
        );
        assert_eq!(
            s.check_app_at(
                "org.example.Files",
                PermissionKind::Files,
                Some("documents"),
                NOW
            ),
            Access::Allowed
        );
        let issues = s.sanitize(NOW);
        assert!(issues.len() <= MAX_VALIDATION_ISSUES);
        assert_eq!(s.temp_grants().len(), 1);
        assert_eq!(s.temp_grants()[0].scope, Some(FileScope::Documents));
    }

    #[test]
    fn executor_argv_judged_and_clamped() {
        let mut s = PrivacySecuritySettings::default();
        s.telemetry = true;
        s.auto_lock_minutes = u16::MAX;
        s.activity.retention_days = u16::MAX;
        s.activity.max_entries = usize::MAX;
        s.activity.enabled = true;
        s.encryption.algorithm = "password=hunter2".into();
        for os in [OsKind::Linux, OsKind::Windows, OsKind::MacOs, OsKind::Other] {
            let out = apply_privacy_with(&MockRunner::new(), os, &s);
            for argv in &out.attempted {
                // Generic argv judgement may redact a
                // credential-named setting key (session schema,
                // askForPassword); it must never echo a secret
                // or alter any other element.
                for (judged, original) in bounded_argv(argv).iter().zip(argv) {
                    assert!(judged == original || judged == "[redacted]", "{argv:?}");
                }
                for arg in argv {
                    assert!(arg.len() <= 128, "{arg:?}");
                    assert!(!arg.chars().any(|c| c.is_control() || is_invisible_char(c)));
                    assert!(!arg.contains("hunter2"));
                }
            }
            let flat: Vec<&str> = out
                .attempted
                .iter()
                .flat_map(|a| a.iter().map(String::as_str))
                .collect();
            if os == OsKind::Linux {
                assert!(flat.contains(&"14400"), "{flat:?}");
                assert!(flat.contains(&"365"), "{flat:?}");
                assert!(flat.contains(&"send-software-usage-stats"));
            }
            if os == OsKind::MacOs {
                assert!(flat.contains(&"14400"), "{flat:?}");
                assert!(flat.contains(&"50"), "{flat:?}");
            }
        }
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
}
