//! Multitasking / window settings model: snap layouts, Alt-Tab,
//! workspaces (virtual desktops), tiling, titlebar shake, per-desktop
//! backgrounds, and agent window-action permissions with audit config.
//!
//! Pure std, no dependencies, no I/O: this is the model a settings
//! page renders and a compositor/shell backend consumes. Persistence
//! is a plain `key=value` text form ([`MultitaskingSettings::to_text`]
//! / [`MultitaskingSettings::parse`]) the caller stores wherever it
//! keeps shell config; unknown keys are ignored, folded key
//! variants restrict and never grant, wrong-typed values fail
//! closed, duplicates combine most-restrictive, and aggregate
//! budgets fail closed, so a hand-edited file can never produce
//! an unsafe or unusable configuration.
//!
//! Safety invariants enforced by [`MultitaskingSettings::sanitized`]
//! and reported by [`MultitaskingSettings::validate`]:
//! - an agent's `close window` / `change settings` permission is
//!   capped at `Ask` (never silently `Allow`);
//! - the agent default permission is capped at `Ask`;
//! - audit logging is forced on while any agent action is `Allow`;
//! - window titles are excluded from audit entries unless opted in.

use std::fmt;

/// Owed verification, named in every bundle report: real-hardware
/// multitasking smoke on Windows/macOS/Linux (snap layouts,
/// Alt-Tab, workspaces, tiling, shake, per-desktop backgrounds,
/// agent permissions/audit). Owner: chief/hardware. Not claimed
/// done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware multitasking smoke on Windows/macOS/Linux; owner chief/hardware";
pub const MAX_VALIDATION_ISSUES: usize = 64;
const MAX_CONFIG_LINES: usize = 65_536;
const MAX_CONFIG_LINE_BYTES: usize = 8192;
const MAX_CONFIG_EXCESS_SCAN_BYTES: usize = 256 * 1024;
const MAX_CONFIG_TOTAL_BYTES: usize = 768 * 1024;
const MAX_CONFIG_ENTRIES: usize = 8192;
const MAX_LIST_SCAN: usize = 256;
const MAX_AUDIT_EXPORT_ENTRIES: usize = 4096;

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

/// Identity judgement: at least one visible alphanumeric, judged
/// on a bounded prefix only (callers cap length first where the
/// identity has a tighter bound). Invisible-only or
/// punctuation-only identities are refused, never sanitized into
/// a different identity.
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
    // Hash only bounded head/tail material plus length is in the
    // rendered suffix, so distinct floods stay distinct.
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
/// control/invisible material is exact.
fn bounded_render(text: &str, max_chars: usize) -> String {
    if text.len() <= max_chars.saturating_mul(4).saturating_add(128)
        && text.chars().take(max_chars + 1).count() <= max_chars
        && !has_forbidden_text_char(text)
    {
        return text.to_string();
    }
    let head = sanitize(text, max_chars);
    format!("{head}...({} bytes, {:016x})", text.len(), tail_hash(text))
}

/// Bound a hostile string before echoing it in a message/Debug.
pub fn bounded_echo(text: &str) -> String {
    bounded_render(text, 32)
}

fn bounded_debug_items<T>(items: &[T], render: impl Fn(&T) -> String) -> Vec<String> {
    let mut out: Vec<String> = items.iter().take(8).map(|i| render(i)).collect();
    if items.len() > 8 {
        out.push(format!("...({} total)", items.len()));
    }
    out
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

/// Credential/path-safe bounded detail: redact first, then keep
/// head + true length + tail hash on overflow. Benign in-cap
/// detail is exact.
fn bounded_detail_render(text: &str, max_chars: usize, redact_path_tokens: bool) -> String {
    // Benign in-cap text with no credential/path material is
    // exact, punctuation and spacing included.
    let in_cap = text.len() <= max_chars.saturating_mul(4).saturating_add(128)
        && text.chars().take(max_chars + 1).count() <= max_chars;
    if in_cap && !has_forbidden_text_char(text) {
        let decoded = decode_encoded_joiners(text);
        let credential_free = redact_detail(&decoded) == decoded;
        let path_free = !redact_path_tokens
            || redact_paths(text) == text.split_whitespace().collect::<Vec<_>>().join(" ");
        if credential_free && path_free {
            return text.to_string();
        }
    }
    // Paths first, so a path segment named like a credential
    // (secret.txt) is judged as a path, then credentials, then
    // paths again for any token the credential pass exposed.
    let pre = if redact_path_tokens {
        redact_paths(text)
    } else {
        text.to_string()
    };
    let redacted = bounded_detail(&pre, max_chars);
    let redacted = if redact_path_tokens {
        redact_paths(&redacted)
    } else {
        redacted
    };
    let overflow = text.len() > max_chars.saturating_mul(4).saturating_add(128)
        || text.chars().take(max_chars + 1).count() > max_chars;
    if !overflow {
        return redacted.chars().take(max_chars).collect();
    }
    let suffix = format!("...({} bytes, {:016x})", text.len(), tail_hash(text));
    let keep = max_chars.saturating_sub(suffix.chars().count());
    let head: String = redacted.chars().take(keep).collect();
    format!("{head}{suffix}")
}

fn valid_workspace_name(name: &str) -> bool {
    name.len() <= 128
        && !name.is_empty()
        && name == name.trim()
        && name.chars().count() <= 32
        && has_visible_alphanumeric(name)
        && !has_forbidden_text_char(name)
        && !name.contains([',', ';', '=', '|'])
}

fn valid_agent_id(id: &str) -> bool {
    id.len() <= 64
        && !id.is_empty()
        && id == id.trim()
        && has_visible_alphanumeric(id)
        && !has_forbidden_text_char(id)
        && !id
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '=' | ':' | '"' | '\''))
}

// ------------------------------------------------------------------
// Geometry
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            x,
            y,
            w: w.max(0),
            h: h.max(0),
        }
    }
    pub fn right(self) -> i32 {
        self.x.saturating_add(self.w)
    }
    pub fn bottom(self) -> i32 {
        self.y.saturating_add(self.h)
    }
    /// Shrink by `px` on every side (never below zero size).
    pub fn inset(self, px: i32) -> Rect {
        let px = px.max(0);
        Rect::new(
            self.x.saturating_add(px),
            self.y.saturating_add(px),
            self.w.saturating_sub(px.saturating_mul(2)),
            self.h.saturating_sub(px.saturating_mul(2)),
        )
    }
    pub fn overlaps(self, other: Rect) -> bool {
        self.x < other.right()
            && other.x < self.right()
            && self.y < other.bottom()
            && other.y < self.bottom()
    }
    pub fn contains(self, other: Rect) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.right() <= self.right()
            && other.bottom() <= self.bottom()
    }
}

// ------------------------------------------------------------------
// Snap layouts
// ------------------------------------------------------------------

/// One zone of a snap layout, in permille (0..=1000) of the work area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneFrac {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

const fn zone(x: u16, y: u16, w: u16, h: u16) -> ZoneFrac {
    ZoneFrac { x, y, w, h }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapLayout {
    pub id: &'static str,
    pub label: &'static str,
    pub zones: &'static [ZoneFrac],
}

pub const SNAP_LAYOUTS: &[SnapLayout] = &[
    SnapLayout {
        id: "halves",
        label: "Halves",
        zones: &[zone(0, 0, 500, 1000), zone(500, 0, 500, 1000)],
    },
    SnapLayout {
        id: "thirds",
        label: "Thirds",
        zones: &[
            zone(0, 0, 334, 1000),
            zone(334, 0, 333, 1000),
            zone(667, 0, 333, 1000),
        ],
    },
    SnapLayout {
        id: "quarters",
        label: "Quarters",
        zones: &[
            zone(0, 0, 500, 500),
            zone(500, 0, 500, 500),
            zone(0, 500, 500, 500),
            zone(500, 500, 500, 500),
        ],
    },
    SnapLayout {
        id: "main-left",
        label: "Main + side",
        zones: &[zone(0, 0, 667, 1000), zone(667, 0, 333, 1000)],
    },
    SnapLayout {
        id: "main-right",
        label: "Side + main",
        zones: &[zone(0, 0, 333, 1000), zone(333, 0, 667, 1000)],
    },
    SnapLayout {
        id: "six-grid",
        label: "Six grid",
        zones: &[
            zone(0, 0, 334, 500),
            zone(334, 0, 333, 500),
            zone(667, 0, 333, 500),
            zone(0, 500, 334, 500),
            zone(334, 500, 333, 500),
            zone(667, 500, 333, 500),
        ],
    },
    SnapLayout {
        id: "stacked",
        label: "Stacked",
        zones: &[zone(0, 0, 1000, 500), zone(0, 500, 1000, 500)],
    },
];

pub fn snap_layout(id: &str) -> Option<&'static SnapLayout> {
    // Identity judged by length first; exact known ids only.
    if id.len() > 32 || !has_visible_alphanumeric(id) {
        return None;
    }
    SNAP_LAYOUTS.iter().find(|l| l.id == id)
}

/// A layout is well-formed when every zone is inside the work area,
/// non-empty, and no two zones overlap.
pub fn layout_is_valid(layout: &SnapLayout) -> bool {
    if layout.zones.is_empty() || layout.zones.len() > 64 {
        return false;
    }
    for (i, z) in layout.zones.iter().enumerate() {
        if z.w == 0 || z.h == 0 || z.x as u32 + z.w as u32 > 1000 || z.y as u32 + z.h as u32 > 1000
        {
            return false;
        }
        for o in &layout.zones[i + 1..] {
            let overlap = u32::from(z.x) < u32::from(o.x) + u32::from(o.w)
                && u32::from(o.x) < u32::from(z.x) + u32::from(z.w)
                && u32::from(z.y) < u32::from(o.y) + u32::from(o.h)
                && u32::from(o.y) < u32::from(z.y) + u32::from(z.h);
            if overlap {
                return false;
            }
        }
    }
    true
}

/// `origin + size * num / den` in i64, clamped to i32: a forged
/// work area (x near i32::MAX, w = i32::MAX) must saturate, never
/// panic on multiply/add overflow.
fn scaled_edge(origin: i32, size: i32, num: i64, den: i64) -> i32 {
    let v = i64::from(origin) + i64::from(size.max(0)) * num / den;
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// Pixel rects for a layout inside `work_area`, with `gap_px` between
/// neighbouring zones (each zone insets by half the gap).
pub fn snap_rects(layout_id: &str, work_area: Rect, gap_px: i32) -> Vec<Rect> {
    let Some(layout) = snap_layout(layout_id) else {
        return Vec::new();
    };
    let half = gap_px.clamp(0, 64) / 2;
    layout
        .zones
        .iter()
        .map(|z| {
            let x = scaled_edge(work_area.x, work_area.w, i64::from(z.x), 1000);
            let y = scaled_edge(work_area.y, work_area.h, i64::from(z.y), 1000);
            let r = scaled_edge(
                work_area.x,
                work_area.w,
                i64::from(z.x) + i64::from(z.w),
                1000,
            );
            let b = scaled_edge(
                work_area.y,
                work_area.h,
                i64::from(z.y) + i64::from(z.h),
                1000,
            );
            Rect::new(x, y, r.saturating_sub(x), b.saturating_sub(y)).inset(half)
        })
        .collect()
}

#[derive(Clone, PartialEq)]
pub struct SnapSettings {
    pub enabled: bool,
    /// After snapping one window, suggest windows for the free zones.
    pub snap_assist: bool,
    /// Show the layout picker when hovering the maximize button.
    pub show_layouts_on_hover: bool,
    pub hover_delay_ms: u32,
    pub drag_to_edge: bool,
    pub drag_to_corner: bool,
    pub keyboard_shortcuts: bool,
    pub gap_px: i32,
    /// Restore the pre-snap size when a snapped window is dragged away.
    pub remember_pre_snap_size: bool,
    /// Enabled layout ids, in picker order.
    pub layouts: Vec<String>,
}

impl Default for SnapSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            snap_assist: true,
            show_layouts_on_hover: true,
            hover_delay_ms: 400,
            drag_to_edge: true,
            drag_to_corner: true,
            keyboard_shortcuts: true,
            gap_px: 0,
            remember_pre_snap_size: true,
            layouts: ["halves", "thirds", "quarters", "main-left"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }
}

// ------------------------------------------------------------------
// Alt-Tab
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltTabScope {
    CurrentDesktop,
    AllDesktops,
    CurrentApp,
}

impl AltTabScope {
    pub const ALL: [AltTabScope; 3] = [
        AltTabScope::CurrentDesktop,
        AltTabScope::AllDesktops,
        AltTabScope::CurrentApp,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AltTabScope::CurrentDesktop => "Current desktop",
            AltTabScope::AllDesktops => "All desktops",
            AltTabScope::CurrentApp => "Current app",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AltTabScope::CurrentDesktop => "current-desktop",
            AltTabScope::AllDesktops => "all-desktops",
            AltTabScope::CurrentApp => "current-app",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AltTabOrder {
    /// Most recently used first (classic Alt-Tab).
    Mru,
    Alphabetical,
    /// Oldest window first.
    Creation,
}

impl AltTabOrder {
    pub const ALL: [AltTabOrder; 3] = [
        AltTabOrder::Mru,
        AltTabOrder::Alphabetical,
        AltTabOrder::Creation,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AltTabOrder::Mru => "Most recent",
            AltTabOrder::Alphabetical => "Alphabetical",
            AltTabOrder::Creation => "Oldest first",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AltTabOrder::Mru => "mru",
            AltTabOrder::Alphabetical => "alphabetical",
            AltTabOrder::Creation => "creation",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AltTabSettings {
    pub enabled: bool,
    pub scope: AltTabScope,
    pub order: AltTabOrder,
    pub show_thumbnails: bool,
    pub thumbnail_width_px: u32,
    /// Delay before the switcher appears (quick tap = previous window).
    pub delay_ms: u32,
    pub wrap_around: bool,
    pub include_minimized: bool,
    /// Only windows on the monitor where the switcher opened.
    pub per_monitor: bool,
}

impl Default for AltTabSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            scope: AltTabScope::AllDesktops,
            order: AltTabOrder::Mru,
            show_thumbnails: true,
            thumbnail_width_px: 220,
            delay_ms: 0,
            wrap_around: true,
            include_minimized: true,
            per_monitor: false,
        }
    }
}

/// Minimal window description the switcher ordering needs.
#[derive(Clone, PartialEq)]
pub struct WindowRef {
    pub id: u64,
    pub title: String,
    pub app: String,
    pub desktop: usize,
    pub minimized: bool,
    pub last_used_ms: i64,
    pub created_ms: i64,
}

/// Window ids in switcher order for the given settings/context.
pub fn order_windows(
    windows: &[WindowRef],
    s: &AltTabSettings,
    current_desktop: usize,
    current_app: Option<&str>,
) -> Vec<u64> {
    if !s.enabled {
        return Vec::new();
    }
    // Judge before scan/clone: at most 512 windows are ordered,
    // and a current-app identity must be visible-alphanumeric.
    let current_app = current_app
        .filter(|a| a.len() <= 128 && has_visible_alphanumeric(a) && !has_forbidden_text_char(a));
    let mut picked: Vec<&WindowRef> = windows
        .iter()
        .take(512)
        .filter(|w| s.include_minimized || !w.minimized)
        .filter(|w| match s.scope {
            AltTabScope::AllDesktops => true,
            AltTabScope::CurrentDesktop => w.desktop == current_desktop,
            AltTabScope::CurrentApp => {
                current_app.is_some_and(|a| w.app.len() <= 128 && a == w.app)
            }
        })
        .collect();
    match s.order {
        AltTabOrder::Mru => {
            picked.sort_by(|a, b| b.last_used_ms.cmp(&a.last_used_ms).then(a.id.cmp(&b.id)))
        }
        AltTabOrder::Creation => {
            picked.sort_by(|a, b| a.created_ms.cmp(&b.created_ms).then(a.id.cmp(&b.id)))
        }
        // Cached key (chief0941): fold app/title once per
        // window, not once per comparison.
        AltTabOrder::Alphabetical => picked.sort_by_cached_key(|w| {
            (
                bounded_render(&w.app, 64).to_lowercase(),
                bounded_render(&w.title, 128).to_lowercase(),
                w.id,
            )
        }),
    }
    picked.iter().map(|w| w.id).collect()
}

/// Next selection index in the switcher; `None` when there is nothing
/// to select or movement would leave the list without wrapping.
pub fn alt_tab_step(current: usize, delta: i32, len: usize, wrap: bool) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let next = current as i128 + delta as i128;
    if wrap {
        Some(next.rem_euclid(len as i128) as usize)
    } else if (0..len as i128).contains(&next) {
        Some(next as usize)
    } else {
        None
    }
}

// ------------------------------------------------------------------
// Workspaces / virtual desktops
// ------------------------------------------------------------------

pub const MAX_DESKTOPS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceMode {
    /// Desktops are created/removed on demand.
    Dynamic,
    Fixed,
}

impl WorkspaceMode {
    pub const ALL: [WorkspaceMode; 2] = [WorkspaceMode::Dynamic, WorkspaceMode::Fixed];
    pub fn label(self) -> &'static str {
        match self {
            WorkspaceMode::Dynamic => "Dynamic",
            WorkspaceMode::Fixed => "Fixed number",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            WorkspaceMode::Dynamic => "dynamic",
            WorkspaceMode::Fixed => "fixed",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskbarScope {
    CurrentDesktop,
    AllDesktops,
}

impl TaskbarScope {
    pub const ALL: [TaskbarScope; 2] = [TaskbarScope::CurrentDesktop, TaskbarScope::AllDesktops];
    pub fn label(self) -> &'static str {
        match self {
            TaskbarScope::CurrentDesktop => "Current desktop only",
            TaskbarScope::AllDesktops => "All desktops",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            TaskbarScope::CurrentDesktop => "current-desktop",
            TaskbarScope::AllDesktops => "all-desktops",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, PartialEq)]
pub struct WorkspaceSettings {
    pub mode: WorkspaceMode,
    /// Desktop count in fixed mode; upper bound in dynamic mode.
    pub count: usize,
    /// Optional names by index; missing entries fall back to
    /// "Desktop N".
    pub names: Vec<String>,
    pub wrap_navigation: bool,
    /// Each monitor has its own desktop set (vs one shared set).
    pub per_monitor: bool,
    pub switch_animation: bool,
    pub taskbar_scope: TaskbarScope,
    /// Pinned taskbar apps appear on every desktop.
    pub pinned_on_all_desktops: bool,
    /// Dynamic mode: drop a desktop when its last window closes
    /// (never the last remaining desktop).
    pub auto_remove_empty: bool,
    /// Remember and restore the last active desktop per monitor.
    pub remember_last_active: bool,
}

impl Default for WorkspaceSettings {
    fn default() -> Self {
        Self {
            mode: WorkspaceMode::Dynamic,
            count: 4,
            names: Vec::new(),
            wrap_navigation: true,
            per_monitor: false,
            switch_animation: true,
            taskbar_scope: TaskbarScope::CurrentDesktop,
            pinned_on_all_desktops: true,
            auto_remove_empty: true,
            remember_last_active: true,
        }
    }
}

impl WorkspaceSettings {
    pub fn name_for(&self, index: usize) -> String {
        match self.names.get(index) {
            // Identity refusal: invisible/punctuation-only or
            // over-long names fall back, never clone a flood.
            Some(n) if valid_workspace_name(n) => n.clone(),
            _ => format!("Desktop {}", index.saturating_add(1).min(MAX_DESKTOPS + 1)),
        }
    }
    /// Desktop reached by moving `delta` from `current`, honouring
    /// wrap; `None` when the move would leave the range.
    pub fn switch_target(&self, current: usize, delta: i32, live_count: usize) -> Option<usize> {
        let n = live_count.clamp(1, MAX_DESKTOPS);
        let next = current as i128 + delta as i128;
        if self.wrap_navigation {
            Some(next.rem_euclid(n as i128) as usize)
        } else if (0..n as i128).contains(&next) {
            Some(next as usize)
        } else {
            None
        }
    }
}

// ------------------------------------------------------------------
// Tiling
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TilingMode {
    Floating,
    Tiling,
    /// Tile by default; dialogs and opted-out windows float.
    Hybrid,
}

impl TilingMode {
    pub const ALL: [TilingMode; 3] = [TilingMode::Floating, TilingMode::Tiling, TilingMode::Hybrid];
    pub fn label(self) -> &'static str {
        match self {
            TilingMode::Floating => "Floating",
            TilingMode::Tiling => "Tiling",
            TilingMode::Hybrid => "Hybrid",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            TilingMode::Floating => "floating",
            TilingMode::Tiling => "tiling",
            TilingMode::Hybrid => "hybrid",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TilingAlgorithm {
    MasterStack,
    Columns,
    Grid,
    Bsp,
    Monocle,
}

impl TilingAlgorithm {
    pub const ALL: [TilingAlgorithm; 5] = [
        TilingAlgorithm::MasterStack,
        TilingAlgorithm::Columns,
        TilingAlgorithm::Grid,
        TilingAlgorithm::Bsp,
        TilingAlgorithm::Monocle,
    ];
    pub fn label(self) -> &'static str {
        match self {
            TilingAlgorithm::MasterStack => "Master + stack",
            TilingAlgorithm::Columns => "Columns",
            TilingAlgorithm::Grid => "Grid",
            TilingAlgorithm::Bsp => "Binary split",
            TilingAlgorithm::Monocle => "Monocle (full)",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            TilingAlgorithm::MasterStack => "master-stack",
            TilingAlgorithm::Columns => "columns",
            TilingAlgorithm::Grid => "grid",
            TilingAlgorithm::Bsp => "bsp",
            TilingAlgorithm::Monocle => "monocle",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewWindowPlacement {
    Master,
    StackEnd,
    AfterFocused,
}

impl NewWindowPlacement {
    pub const ALL: [NewWindowPlacement; 3] = [
        NewWindowPlacement::Master,
        NewWindowPlacement::StackEnd,
        NewWindowPlacement::AfterFocused,
    ];
    pub fn label(self) -> &'static str {
        match self {
            NewWindowPlacement::Master => "As master",
            NewWindowPlacement::StackEnd => "End of stack",
            NewWindowPlacement::AfterFocused => "After focused",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            NewWindowPlacement::Master => "master",
            NewWindowPlacement::StackEnd => "stack-end",
            NewWindowPlacement::AfterFocused => "after-focused",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TilingSettings {
    /// Mirrors `mode != Floating` after sanitizing/applying.
    pub enabled: bool,
    pub mode: TilingMode,
    pub algorithm: TilingAlgorithm,
    pub inner_gap_px: i32,
    pub outer_gap_px: i32,
    /// Master area share of the width, percent.
    pub master_ratio_pct: u8,
    pub master_count: usize,
    pub border_width_px: i32,
    pub focus_follows_mouse: bool,
    pub focus_delay_ms: u32,
    pub new_window: NewWindowPlacement,
    /// No outer gap when a single window is tiled.
    pub smart_gaps: bool,
    /// Dialogs/popups float even in tiling mode.
    pub float_dialogs: bool,
}

impl Default for TilingSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: TilingMode::Floating,
            algorithm: TilingAlgorithm::MasterStack,
            inner_gap_px: 8,
            outer_gap_px: 8,
            master_ratio_pct: 55,
            master_count: 1,
            border_width_px: 2,
            focus_follows_mouse: false,
            focus_delay_ms: 0,
            new_window: NewWindowPlacement::StackEnd,
            smart_gaps: true,
            float_dialogs: true,
        }
    }
}

fn split_columns(area: Rect, n: usize) -> Vec<Rect> {
    (0..n)
        .map(|i| {
            let x = scaled_edge(area.x, area.w, i as i64, n as i64);
            let r = scaled_edge(area.x, area.w, (i + 1) as i64, n as i64);
            Rect::new(x, area.y, r.saturating_sub(x), area.h)
        })
        .collect()
}

fn split_rows(area: Rect, n: usize) -> Vec<Rect> {
    (0..n)
        .map(|i| {
            let y = scaled_edge(area.y, area.h, i as i64, n as i64);
            let b = scaled_edge(area.y, area.h, (i + 1) as i64, n as i64);
            Rect::new(area.x, y, area.w, b.saturating_sub(y))
        })
        .collect()
}

fn bsp(area: Rect, n: usize, depth: usize, out: &mut Vec<Rect>) {
    if n == 0 {
        return;
    }
    if n == 1 {
        out.push(area);
        return;
    }
    // Split the longer side (ties alternate by depth) in half; the
    // first half takes the ceiling share of windows.
    let first = (n + 1) / 2;
    let vertical = area.w > area.h || (area.w == area.h && depth % 2 == 0);
    if vertical {
        let w = area.w / 2;
        bsp(Rect::new(area.x, area.y, w, area.h), first, depth + 1, out);
        bsp(
            Rect::new(
                area.x.saturating_add(w),
                area.y,
                area.w.saturating_sub(w),
                area.h,
            ),
            n - first,
            depth + 1,
            out,
        );
    } else {
        let h = area.h / 2;
        bsp(Rect::new(area.x, area.y, area.w, h), first, depth + 1, out);
        bsp(
            Rect::new(
                area.x,
                area.y.saturating_add(h),
                area.w,
                area.h.saturating_sub(h),
            ),
            n - first,
            depth + 1,
            out,
        );
    }
}

/// Tile rects for `n` windows in `work_area`. Monocle returns `n`
/// full-area rects (they intentionally overlap); every other
/// algorithm returns non-overlapping rects inside the work area.
pub fn tiling_rects(s: &TilingSettings, work_area: Rect, n: usize) -> Vec<Rect> {
    if n == 0 {
        return Vec::new();
    }
    // Same tile bound as the WM layout pass: a forged window
    // count must not force an unbounded rect allocation (or
    // BSP recursion) from one settings read.
    let n = n.min(512);
    let work_area = Rect::new(work_area.x, work_area.y, work_area.w, work_area.h);
    let outer = if s.smart_gaps && n == 1 {
        0
    } else {
        s.outer_gap_px.clamp(0, 64)
    };
    let area = work_area.inset(outer);
    let cells: Vec<Rect> = match s.algorithm {
        TilingAlgorithm::Monocle => vec![area; n],
        TilingAlgorithm::Columns => split_columns(area, n),
        TilingAlgorithm::Grid => {
            let cols = (n as f64).sqrt().ceil() as usize;
            let rows = n.div_ceil(cols);
            let mut v = Vec::with_capacity(n);
            for (r, row) in split_rows(area, rows).into_iter().enumerate() {
                let in_row = if r + 1 == rows { n - cols * r } else { cols };
                v.extend(split_columns(row, in_row));
            }
            v
        }
        TilingAlgorithm::Bsp => {
            let mut v = Vec::with_capacity(n);
            bsp(area, n, 0, &mut v);
            v
        }
        TilingAlgorithm::MasterStack => {
            let masters = s.master_count.clamp(1, 4).min(n);
            if masters == n {
                split_columns(area, n)
            } else {
                let mw = (i64::from(area.w.max(0)) * i64::from(s.master_ratio_pct.clamp(20, 80))
                    / 100) as i32;
                let mut v = split_rows(Rect::new(area.x, area.y, mw, area.h), masters);
                v.extend(split_rows(
                    Rect::new(
                        area.x.saturating_add(mw),
                        area.y,
                        area.w.saturating_sub(mw),
                        area.h,
                    ),
                    n - masters,
                ));
                v
            }
        }
    };
    if s.algorithm == TilingAlgorithm::Monocle {
        return cells;
    }
    let half = s.inner_gap_px.clamp(0, 64) / 2;
    cells.iter().map(|c| c.inset(half)).collect()
}

// ------------------------------------------------------------------
// Titlebar shake
// ------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct ShakeSettings {
    pub enabled: bool,
    /// Minimum horizontal travel (px) for a movement to count as one
    /// leg of the shake.
    pub threshold_px: i32,
    /// Direction reversals required to trigger.
    pub required_reversals: u32,
    /// All reversals must happen inside this window.
    pub window_ms: u32,
    /// Minimize every other window on the desktop when triggered.
    pub minimize_others: bool,
    /// Shaking again restores the minimized windows.
    pub restore_on_second_shake: bool,
    pub exclude_always_on_top: bool,
    pub exclude_pinned: bool,
}

impl Default for ShakeSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold_px: 40,
            required_reversals: 3,
            window_ms: 800,
            minimize_others: true,
            restore_on_second_shake: true,
            exclude_always_on_top: true,
            exclude_pinned: true,
        }
    }
}

/// Pure shake-gesture detector: feed titlebar x positions with
/// timestamps while dragging; returns true once per detected shake.
#[derive(Clone, Debug, Default)]
pub struct ShakeDetector {
    anchor_x: Option<i32>,
    last_dir: i32,
    reversals: u32,
    first_ms: i64,
}

impl ShakeDetector {
    pub fn reset(&mut self) {
        *self = ShakeDetector::default();
    }
    pub fn feed(&mut self, x: i32, now_ms: i64, s: &ShakeSettings) -> bool {
        if !s.enabled {
            self.reset();
            return false;
        }
        let Some(anchor) = self.anchor_x else {
            self.anchor_x = Some(x);
            self.first_ms = now_ms;
            return false;
        };
        let dx = x.saturating_sub(anchor);
        if dx.unsigned_abs() < s.threshold_px.clamp(8, 200) as u32 {
            return false;
        }
        let dir = dx.signum();
        // A stale partial shake restarts the count from this leg.
        if now_ms.saturating_sub(self.first_ms) > s.window_ms.clamp(300, 3000) as i64 {
            self.reversals = 0;
            self.last_dir = 0;
            self.first_ms = now_ms;
        }
        if self.last_dir != 0 && dir != self.last_dir {
            self.reversals = self.reversals.saturating_add(1);
            if self.reversals == 1 {
                self.first_ms = now_ms;
            }
        }
        self.last_dir = dir;
        self.anchor_x = Some(x);
        if self.reversals >= s.required_reversals.clamp(2, 8) {
            self.reset();
            return true;
        }
        false
    }
}

// ------------------------------------------------------------------
// Virtual-desktop backgrounds
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundMode {
    SameEverywhere,
    PerDesktop,
    Slideshow,
}

impl BackgroundMode {
    pub const ALL: [BackgroundMode; 3] = [
        BackgroundMode::SameEverywhere,
        BackgroundMode::PerDesktop,
        BackgroundMode::Slideshow,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BackgroundMode::SameEverywhere => "Same on all desktops",
            BackgroundMode::PerDesktop => "Different per desktop",
            BackgroundMode::Slideshow => "Slideshow",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            BackgroundMode::SameEverywhere => "same",
            BackgroundMode::PerDesktop => "per-desktop",
            BackgroundMode::Slideshow => "slideshow",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundFit {
    Fill,
    Fit,
    Stretch,
    Center,
    Tile,
}

impl BackgroundFit {
    pub const ALL: [BackgroundFit; 5] = [
        BackgroundFit::Fill,
        BackgroundFit::Fit,
        BackgroundFit::Stretch,
        BackgroundFit::Center,
        BackgroundFit::Tile,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BackgroundFit::Fill => "Fill",
            BackgroundFit::Fit => "Fit",
            BackgroundFit::Stretch => "Stretch",
            BackgroundFit::Center => "Center",
            BackgroundFit::Tile => "Tile",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            BackgroundFit::Fill => "fill",
            BackgroundFit::Fit => "fit",
            BackgroundFit::Stretch => "stretch",
            BackgroundFit::Center => "center",
            BackgroundFit::Tile => "tile",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackgroundTransition {
    None,
    Fade,
    Slide,
}

impl BackgroundTransition {
    pub const ALL: [BackgroundTransition; 3] = [
        BackgroundTransition::None,
        BackgroundTransition::Fade,
        BackgroundTransition::Slide,
    ];
    pub fn label(self) -> &'static str {
        match self {
            BackgroundTransition::None => "None",
            BackgroundTransition::Fade => "Fade",
            BackgroundTransition::Slide => "Slide",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            BackgroundTransition::None => "none",
            BackgroundTransition::Fade => "fade",
            BackgroundTransition::Slide => "slide",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

/// Wallpaper for one desktop. `wallpaper` is a built-in id (e.g.
/// "deep-sea") or a local path; it may not contain `;`, `|` or
/// whitespace so the text form stays unambiguous.
#[derive(Clone, PartialEq)]
pub struct DesktopBackground {
    pub desktop: usize,
    pub wallpaper: String,
    pub fit: BackgroundFit,
}

#[derive(Clone, PartialEq)]
pub struct BackgroundSettings {
    pub mode: BackgroundMode,
    pub default_wallpaper: String,
    pub fit: BackgroundFit,
    pub transition: BackgroundTransition,
    pub slideshow_interval_min: u32,
    pub slideshow_shuffle: bool,
    pub per_desktop: Vec<DesktopBackground>,
}

impl Default for BackgroundSettings {
    fn default() -> Self {
        Self {
            mode: BackgroundMode::SameEverywhere,
            default_wallpaper: "deep-sea".into(),
            fit: BackgroundFit::Fill,
            transition: BackgroundTransition::Fade,
            slideshow_interval_min: 30,
            slideshow_shuffle: false,
            per_desktop: Vec::new(),
        }
    }
}

impl BackgroundSettings {
    /// (wallpaper, fit) for a desktop, falling back to the default
    /// unless per-desktop mode has an entry for it.
    pub fn for_desktop(&self, desktop: usize) -> (String, BackgroundFit) {
        if self.mode == BackgroundMode::PerDesktop && desktop < MAX_DESKTOPS {
            if let Some(e) = self
                .per_desktop
                .iter()
                .take(64)
                .find(|e| e.desktop == desktop && valid_wallpaper(&e.wallpaper))
            {
                return (e.wallpaper.clone(), e.fit);
            }
        }
        if valid_wallpaper(&self.default_wallpaper) {
            (self.default_wallpaper.clone(), self.fit)
        } else {
            (BackgroundSettings::default().default_wallpaper, self.fit)
        }
    }
    pub fn set_for_desktop(&mut self, desktop: usize, wallpaper: &str, fit: BackgroundFit) {
        // Judge identity/length before clone; refuse, never
        // sanitize a forged wallpaper into a different one.
        if desktop >= MAX_DESKTOPS || !valid_wallpaper(wallpaper) {
            return;
        }
        if self.per_desktop.len() > 64 {
            self.per_desktop.truncate(64);
        }
        match self.per_desktop.iter_mut().find(|e| e.desktop == desktop) {
            Some(e) => {
                e.wallpaper = wallpaper.to_string();
                e.fit = fit;
            }
            None => self.per_desktop.push(DesktopBackground {
                desktop,
                wallpaper: wallpaper.to_string(),
                fit,
            }),
        }
        self.per_desktop.sort_by_key(|e| e.desktop);
    }
}

fn valid_wallpaper(s: &str) -> bool {
    s.len() <= 512
        && has_visible_alphanumeric(s)
        && !has_forbidden_text_char(s)
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c == ';' || c == '|' || c == '=')
}

// ------------------------------------------------------------------
// Agent actions, permissions, audit
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    FocusWindow,
    MoveWindow,
    ResizeWindow,
    SnapWindow,
    SwitchDesktop,
    MoveWindowToDesktop,
    MinimizeWindow,
    CloseWindow,
    LaunchApp,
    ChangeSettings,
    ReadWindowTitles,
    ScreenshotDesktop,
}

impl AgentAction {
    pub const ALL: [AgentAction; 12] = [
        AgentAction::FocusWindow,
        AgentAction::MoveWindow,
        AgentAction::ResizeWindow,
        AgentAction::SnapWindow,
        AgentAction::SwitchDesktop,
        AgentAction::MoveWindowToDesktop,
        AgentAction::MinimizeWindow,
        AgentAction::CloseWindow,
        AgentAction::LaunchApp,
        AgentAction::ChangeSettings,
        AgentAction::ReadWindowTitles,
        AgentAction::ScreenshotDesktop,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentAction::FocusWindow => "Focus window",
            AgentAction::MoveWindow => "Move window",
            AgentAction::ResizeWindow => "Resize window",
            AgentAction::SnapWindow => "Snap window",
            AgentAction::SwitchDesktop => "Switch desktop",
            AgentAction::MoveWindowToDesktop => "Move window to desktop",
            AgentAction::MinimizeWindow => "Minimize window",
            AgentAction::CloseWindow => "Close window",
            AgentAction::LaunchApp => "Launch app",
            AgentAction::ChangeSettings => "Change settings",
            AgentAction::ReadWindowTitles => "Read window titles",
            AgentAction::ScreenshotDesktop => "Screenshot desktop",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AgentAction::FocusWindow => "focus-window",
            AgentAction::MoveWindow => "move-window",
            AgentAction::ResizeWindow => "resize-window",
            AgentAction::SnapWindow => "snap-window",
            AgentAction::SwitchDesktop => "switch-desktop",
            AgentAction::MoveWindowToDesktop => "move-window-to-desktop",
            AgentAction::MinimizeWindow => "minimize-window",
            AgentAction::CloseWindow => "close-window",
            AgentAction::LaunchApp => "launch-app",
            AgentAction::ChangeSettings => "change-settings",
            AgentAction::ReadWindowTitles => "read-window-titles",
            AgentAction::ScreenshotDesktop => "screenshot-desktop",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
    /// Destructive / policy-changing actions may never be silently
    /// allowed; they cap at `Ask`.
    pub fn capped_at_ask(self) -> bool {
        matches!(self, AgentAction::CloseWindow | AgentAction::ChangeSettings)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}

impl Permission {
    pub const ALL: [Permission; 3] = [Permission::Deny, Permission::Ask, Permission::Allow];
    pub fn label(self) -> &'static str {
        match self {
            Permission::Deny => "Deny",
            Permission::Ask => "Ask first",
            Permission::Allow => "Allow",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Deny => "deny",
            Permission::Ask => "ask",
            Permission::Allow => "allow",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
    fn capped(self, cap: Permission) -> Permission {
        self.min(cap)
    }
}

/// How far an agent's window actions may reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentScope {
    /// Only windows the agent itself launched.
    OwnWindows,
    CurrentDesktop,
    AllDesktops,
}

impl AgentScope {
    pub const ALL: [AgentScope; 3] = [
        AgentScope::OwnWindows,
        AgentScope::CurrentDesktop,
        AgentScope::AllDesktops,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentScope::OwnWindows => "Its own windows",
            AgentScope::CurrentDesktop => "Current desktop",
            AgentScope::AllDesktops => "All desktops",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AgentScope::OwnWindows => "own-windows",
            AgentScope::CurrentDesktop => "current-desktop",
            AgentScope::AllDesktops => "all-desktops",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Ask => "ask",
            Decision::Deny => "deny",
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct AgentSettings {
    /// Master switch: no agent window actions at all when off.
    pub enabled: bool,
    pub scope: AgentScope,
    /// Permission for actions without an explicit entry (capped at Ask).
    pub default_permission: Permission,
    pub per_action: Vec<(AgentAction, Permission)>,
    /// Extra confirmation before closing even when granted in-session.
    pub confirm_close: bool,
    /// How long an "allow for this session" answer lasts; 0 = ask
    /// every time.
    pub session_grant_minutes: u32,
    /// Agent may act while its own window is not focused.
    pub allow_in_background: bool,
}

impl Default for AgentSettings {
    fn default() -> Self {
        use AgentAction as A;
        use Permission as P;
        Self {
            enabled: false,
            scope: AgentScope::CurrentDesktop,
            default_permission: P::Ask,
            per_action: vec![
                (A::FocusWindow, P::Ask),
                (A::MoveWindow, P::Ask),
                (A::ResizeWindow, P::Ask),
                (A::SnapWindow, P::Ask),
                (A::SwitchDesktop, P::Ask),
                (A::MoveWindowToDesktop, P::Ask),
                (A::MinimizeWindow, P::Ask),
                (A::CloseWindow, P::Ask),
                (A::LaunchApp, P::Ask),
                (A::ChangeSettings, P::Deny),
                (A::ReadWindowTitles, P::Ask),
                (A::ScreenshotDesktop, P::Deny),
            ],
            confirm_close: true,
            session_grant_minutes: 30,
            allow_in_background: false,
        }
    }
}

impl AgentSettings {
    pub fn permission_for(&self, action: AgentAction) -> Permission {
        // Judge flood by length before scanning: an over-long
        // list could hide a Deny twin past the scan budget, so
        // it fails closed.
        if self.per_action.len() > MAX_LIST_SCAN {
            return Permission::Deny;
        }
        // Forged duplicate entries resolve most-restrictive
        // (proof26): a later twin must never upgrade a Deny.
        // The default itself is capped at Ask even when forged.
        self.per_action
            .iter()
            .filter(|(a, _)| *a == action)
            .map(|(_, p)| *p)
            .min()
            .unwrap_or_else(|| self.default_permission.capped(Permission::Ask))
    }
    pub fn set_permission(&mut self, action: AgentAction, permission: Permission) {
        if self.per_action.len() > MAX_LIST_SCAN {
            // Collapse a flood fail-closed before the explicit
            // set: every other action denies.
            self.per_action = AgentAction::ALL
                .iter()
                .map(|a| (*a, Permission::Deny))
                .collect();
        }
        // Replace every twin, not just the first, so sanitized()
        // cannot resurrect a stale duplicate afterwards.
        self.per_action.retain(|(a, _)| *a != action);
        self.per_action.push((action, permission));
        self.per_action.sort_by_key(|(a, _)| *a);
    }
    pub fn any_allow(&self) -> bool {
        self.enabled
            && AgentAction::ALL
                .iter()
                .any(|a| self.permission_for(*a) == Permission::Allow)
    }
    /// Decide one attempted action. `target` is the scope the target
    /// window sits in relative to the agent; reaching beyond the
    /// configured scope is denied outright, and capped actions never
    /// resolve to a silent allow.
    pub fn decide(&self, action: AgentAction, target: AgentScope) -> Decision {
        if !self.enabled || target > self.scope {
            return Decision::Deny;
        }
        let mut p = self.permission_for(action);
        if action.capped_at_ask() {
            p = p.capped(Permission::Ask);
        }
        if action == AgentAction::CloseWindow && self.confirm_close {
            p = p.capped(Permission::Ask);
        }
        match p {
            Permission::Allow => Decision::Allow,
            Permission::Ask => Decision::Ask,
            Permission::Deny => Decision::Deny,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditExportFormat {
    Text,
    JsonLines,
}

impl AuditExportFormat {
    pub const ALL: [AuditExportFormat; 2] = [AuditExportFormat::Text, AuditExportFormat::JsonLines];
    pub fn label(self) -> &'static str {
        match self {
            AuditExportFormat::Text => "Text",
            AuditExportFormat::JsonLines => "JSON lines",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            AuditExportFormat::Text => "text",
            AuditExportFormat::JsonLines => "json-lines",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        if s.len() > 64 {
            return None;
        }
        Self::ALL.iter().copied().find(|v| v.as_str() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditSettings {
    pub enabled: bool,
    pub retention_days: u32,
    pub max_entries: usize,
    pub log_allowed: bool,
    pub log_asked: bool,
    pub log_denied: bool,
    /// Opt-in: window titles can contain document names, so they are
    /// excluded from audit entries by default.
    pub include_window_titles: bool,
    /// Replace filesystem paths in entry details with `[path]`.
    pub redact_paths: bool,
    pub export_format: AuditExportFormat,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 30,
            max_entries: 10_000,
            log_allowed: true,
            log_asked: true,
            log_denied: true,
            include_window_titles: false,
            redact_paths: true,
            export_format: AuditExportFormat::Text,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct AuditEntry {
    pub timestamp_ms: i64,
    pub agent_id: String,
    pub action: AgentAction,
    pub decision: Decision,
    pub window_title: Option<String>,
    pub detail: String,
}

/// Replace path-like tokens (`/home/...`, `~/...`) with `[path]`.
/// Prefixed forms count too (proof29): `path=/home/...`,
/// `file:///home/...`, `~user/...`, and drive paths like
/// `C:\Users\...` must not survive verbatim.
pub fn redact_paths(text: &str) -> String {
    fn is_path_token(core: &str) -> bool {
        let bytes = core.as_bytes();
        let drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\');
        (core.starts_with('/') && core.len() > 1)
            || core.starts_with('~') && core.contains('/')
            || drive
            || core.contains("=/")
            || core.contains("=~")
            || core.contains("file://")
            || core.contains(":~/")
            || (core.contains(":/") && !core.contains("://"))
    }
    // Bounded prefix only; callers that store/render add the
    // length+hash suffix for overflow. Invisible/control
    // material is a separator, so filler-joined paths judge
    // like their spaced twins.
    let separated: String = text
        .chars()
        .take(4096)
        .map(|c| {
            if c.is_control() || is_invisible_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    separated
        .split_whitespace()
        .take(512)
        .map(|tok| {
            let core = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ','));
            if is_path_token(core) {
                "[path]"
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// Record one decision per the audit config (redaction, which
    /// decisions are logged, retention + size caps). Returns whether
    /// an entry was stored.
    pub fn record(
        &mut self,
        s: &AuditSettings,
        timestamp_ms: i64,
        agent_id: &str,
        action: AgentAction,
        decision: Decision,
        window_title: Option<&str>,
        detail: &str,
    ) -> bool {
        if !s.enabled {
            return false;
        }
        let wanted = match decision {
            Decision::Allow => s.log_allowed,
            Decision::Ask => s.log_asked,
            Decision::Deny => s.log_denied,
        };
        if !wanted {
            return false;
        }
        // Judge/bound before clone: identity refusal for the
        // agent id, credential redaction always, path redaction
        // per config, head+length+tail-hash on overflow.
        let max = s.max_entries.clamp(1, 100_000);
        if self.entries.len() >= max {
            self.entries.drain(..self.entries.len() - max + 1);
        }
        self.entries.push(AuditEntry {
            timestamp_ms,
            agent_id: if valid_agent_id(agent_id) {
                agent_id.to_string()
            } else {
                "[agent]".to_string()
            },
            action,
            decision,
            window_title: if s.include_window_titles {
                window_title.map(|t| bounded_detail_render(t, 200, s.redact_paths))
            } else {
                None
            },
            detail: bounded_detail_render(detail, 512, s.redact_paths),
        });
        self.prune(s, timestamp_ms);
        true
    }
    pub fn prune(&mut self, s: &AuditSettings, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(i64::from(s.retention_days.clamp(1, 365)) * 86_400_000);
        self.entries.retain(|e| e.timestamp_ms >= cutoff);
        let max = s.max_entries.clamp(1, 100_000);
        if self.entries.len() > max {
            self.entries.drain(..self.entries.len() - max);
        }
    }
    /// One line per entry in the configured export format. Fields are
    /// escaped so a title/detail can never forge extra entries.
    pub fn export(&self, s: &AuditSettings) -> String {
        let esc = |v: &str| {
            // Bounded, injection-proof escaping: control and
            // invisible material can never forge a line/field.
            let mut out = String::new();
            for c in v.chars().take(512) {
                match c {
                    '\\' => out.push_str("\\\\"),
                    '"' => out.push_str("\\\""),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    c if c.is_control() || is_invisible_char(c) => {
                        out.push_str(&format!("\\u{{{:04x}}}", c as u32))
                    }
                    c => out.push(c),
                }
            }
            out
        };
        let mut out = String::new();
        for e in self.entries.iter().take(MAX_AUDIT_EXPORT_ENTRIES) {
            match s.export_format {
                AuditExportFormat::Text => out.push_str(&format!(
                    "{} {} {} {} {}\n",
                    e.timestamp_ms,
                    esc(&bounded_detail_render(&e.agent_id, 64, true)),
                    e.action.as_str(),
                    e.decision.as_str(),
                    esc(&bounded_detail_render(&e.detail, 512, true))
                )),
                AuditExportFormat::JsonLines => out.push_str(&format!(
                    "{{\"ts\":{},\"agent\":\"{}\",\"action\":\"{}\",\"decision\":\"{}\",\"title\":{},\"detail\":\"{}\"}}\n",
                    e.timestamp_ms,
                    esc(&bounded_detail_render(&e.agent_id, 64, true)),
                    e.action.as_str(),
                    e.decision.as_str(),
                    match &e.window_title {
                        Some(t) => format!("\"{}\"", esc(&bounded_detail_render(t, 200, true))),
                        None => "null".to_string(),
                    },
                    esc(&bounded_detail_render(&e.detail, 512, true))
                )),
            }
        }
        out
    }
}

// ------------------------------------------------------------------
// Whole settings, validation, text form
// ------------------------------------------------------------------

#[derive(Clone, Default, PartialEq)]
pub struct MultitaskingSettings {
    pub snap: SnapSettings,
    pub alt_tab: AltTabSettings,
    pub workspaces: WorkspaceSettings,
    pub tiling: TilingSettings,
    pub shake: ShakeSettings,
    pub backgrounds: BackgroundSettings,
    pub agent: AgentSettings,
    pub audit: AuditSettings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, PartialEq)]
pub struct ValidationIssue {
    pub field: &'static str,
    pub severity: Severity,
    pub message: String,
}

impl MultitaskingSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut v: Vec<ValidationIssue> = Vec::new();
        macro_rules! err {
            ($field:expr, $message:expr $(,)?) => {
                if v.len() < MAX_VALIDATION_ISSUES {
                    v.push(ValidationIssue {
                        field: $field,
                        severity: Severity::Error,
                        message: $message,
                    })
                }
            };
        }
        macro_rules! warn {
            ($field:expr, $message:expr $(,)?) => {
                if v.len() < MAX_VALIDATION_ISSUES {
                    v.push(ValidationIssue {
                        field: $field,
                        severity: Severity::Warning,
                        message: $message,
                    })
                }
            };
        }

        // Snap
        if self.snap.hover_delay_ms > 2000 {
            err!("snap.hover_delay_ms", "hover delay above 2000 ms".into());
        }
        if !(0..=32).contains(&self.snap.gap_px) {
            err!("snap.gap_px", "snap gap must be 0..=32 px".into());
        }
        if self.snap.enabled && self.snap.layouts.is_empty() {
            err!("snap.layouts", "snap is on but no layout is enabled".into());
        }
        if self.snap.layouts.len() > MAX_LIST_SCAN {
            err!("snap.layouts", "too many snap layouts".into());
        }
        for (i, id) in self.snap.layouts.iter().take(64).enumerate() {
            if snap_layout(id).is_none() {
                err!(
                    "snap.layouts",
                    format!("unknown snap layout '{}'", bounded_echo(id))
                );
            }
            if id.len() <= 32 && self.snap.layouts[..i].contains(id) {
                err!(
                    "snap.layouts",
                    format!("duplicate snap layout '{}'", bounded_echo(id))
                );
            }
        }

        // Alt-Tab
        if self.alt_tab.delay_ms > 1000 {
            err!("alt_tab.delay_ms", "switcher delay above 1000 ms".into());
        }
        if !(96..=480).contains(&self.alt_tab.thumbnail_width_px) {
            err!(
                "alt_tab.thumbnail_width_px",
                "thumbnail width must be 96..=480 px".into(),
            );
        }

        // Workspaces
        if self.workspaces.count == 0 || self.workspaces.count > MAX_DESKTOPS {
            err!(
                "workspaces.count",
                format!("desktop count must be 1..={MAX_DESKTOPS}"),
            );
        }
        if self.workspaces.names.len() > MAX_DESKTOPS {
            err!("workspaces.names", "too many desktop names".into());
        }
        for (i, name) in self.workspaces.names.iter().take(MAX_DESKTOPS).enumerate() {
            if !valid_workspace_name(name) {
                err!(
                    "workspaces.names",
                    format!(
                        "desktop {} name is empty, over 32 chars, reserved, or has no visible alphanumeric",
                        i + 1
                    ),
                );
            }
            if name.len() <= 128
                && self.workspaces.names[..i]
                    .iter()
                    .any(|n| n.len() <= 128 && n.eq_ignore_ascii_case(name))
            {
                err!(
                    "workspaces.names",
                    format!("duplicate desktop name '{}'", bounded_echo(name)),
                );
            }
        }

        // Tiling
        if self.tiling.enabled != (self.tiling.mode != TilingMode::Floating) {
            err!(
                "tiling.mode",
                "tiling enabled flag disagrees with tiling mode".into(),
            );
        }
        if !(0..=64).contains(&self.tiling.inner_gap_px)
            || !(0..=64).contains(&self.tiling.outer_gap_px)
        {
            err!("tiling.gaps", "tiling gaps must be 0..=64 px".into());
        }
        if !(20..=80).contains(&self.tiling.master_ratio_pct) {
            err!(
                "tiling.master_ratio_pct",
                "master ratio must be 20..=80%".into(),
            );
        }
        if !(1..=4).contains(&self.tiling.master_count) {
            err!("tiling.master_count", "master count must be 1..=4".into());
        }
        if !(0..=8).contains(&self.tiling.border_width_px) {
            err!("tiling.border_width_px", "border must be 0..=8 px".into());
        }
        if self.tiling.focus_delay_ms > 2000 {
            err!("tiling.focus_delay_ms", "focus delay above 2000 ms".into());
        }

        // Shake
        if !(8..=200).contains(&self.shake.threshold_px) {
            err!(
                "shake.threshold_px",
                "shake threshold must be 8..=200 px".into(),
            );
        }
        if !(2..=8).contains(&self.shake.required_reversals) {
            err!(
                "shake.required_reversals",
                "shake reversals must be 2..=8".into(),
            );
        }
        if !(300..=3000).contains(&self.shake.window_ms) {
            err!(
                "shake.window_ms",
                "shake window must be 300..=3000 ms".into(),
            );
        }
        if self.shake.enabled && !self.shake.minimize_others {
            warn!(
                "shake.minimize_others",
                "shake is on but does not minimize other windows".into(),
            );
        }

        // Backgrounds
        if !valid_wallpaper(&self.backgrounds.default_wallpaper) {
            err!(
                "backgrounds.default_wallpaper",
                "default wallpaper id/path is invalid".into(),
            );
        }
        if self.backgrounds.mode == BackgroundMode::Slideshow
            && !(1..=1440).contains(&self.backgrounds.slideshow_interval_min)
        {
            err!(
                "backgrounds.slideshow_interval_min",
                "slideshow interval must be 1..=1440 minutes".into(),
            );
        }
        if self.backgrounds.mode == BackgroundMode::PerDesktop
            && self.backgrounds.per_desktop.is_empty()
        {
            warn!(
                "backgrounds.per_desktop",
                "per-desktop backgrounds on but none set; default is used".into(),
            );
        }
        if self.backgrounds.per_desktop.len() > 64 {
            err!(
                "backgrounds.per_desktop",
                "too many per-desktop backgrounds".into()
            );
        }
        for (i, e) in self.backgrounds.per_desktop.iter().take(64).enumerate() {
            if e.desktop >= MAX_DESKTOPS {
                err!(
                    "backgrounds.per_desktop",
                    format!(
                        "background for desktop {} exceeds the maximum",
                        e.desktop.saturating_add(1)
                    ),
                );
            }
            if !valid_wallpaper(&e.wallpaper) {
                err!(
                    "backgrounds.per_desktop",
                    format!(
                        "wallpaper for desktop {} is invalid",
                        e.desktop.saturating_add(1)
                    ),
                );
            }
            if self.backgrounds.per_desktop[..i]
                .iter()
                .any(|o| o.desktop == e.desktop)
            {
                err!(
                    "backgrounds.per_desktop",
                    format!(
                        "duplicate background for desktop {}",
                        e.desktop.saturating_add(1)
                    ),
                );
            }
        }

        // Agent + audit
        if self.agent.default_permission == Permission::Allow {
            err!(
                "agent.default_permission",
                "agent default permission may not be Allow".into(),
            );
        }
        for action in AgentAction::ALL {
            if action.capped_at_ask() && self.agent.permission_for(action) == Permission::Allow {
                err!(
                    "agent.per_action",
                    format!("'{}' may not be silently allowed", action.label()),
                );
            }
        }
        if self.agent.per_action.len() > MAX_LIST_SCAN {
            err!("agent.per_action", "too many per-action permissions".into());
        }
        if self.agent.session_grant_minutes > 480 {
            err!(
                "agent.session_grant_minutes",
                "session grant above 480 minutes".into(),
            );
        }
        if self.agent.any_allow() && !self.audit.enabled {
            err!(
                "audit.enabled",
                "audit must stay on while an agent action is allowed".into(),
            );
        }
        if !(1..=365).contains(&self.audit.retention_days) {
            err!(
                "audit.retention_days",
                "retention must be 1..=365 days".into(),
            );
        }
        if !(100..=100_000).contains(&self.audit.max_entries) {
            err!(
                "audit.max_entries",
                "audit cap must be 100..=100000 entries".into(),
            );
        }
        if self.audit.enabled
            && !self.audit.log_allowed
            && !self.audit.log_asked
            && !self.audit.log_denied
        {
            warn!("audit.enabled", "audit is on but logs no decisions".into());
        }
        v
    }

    pub fn is_valid(&self) -> bool {
        !self
            .validate()
            .iter()
            .any(|i| i.severity == Severity::Error)
    }

    /// Clamp/drop/cap everything into a safe, usable configuration.
    /// Idempotent; the result always validates without errors.
    pub fn sanitized(mut self) -> Self {
        self.snap.hover_delay_ms = self.snap.hover_delay_ms.min(2000);
        self.snap.gap_px = self.snap.gap_px.clamp(0, 32);
        let mut layouts: Vec<String> = Vec::new();
        for id in self.snap.layouts.drain(..).take(MAX_LIST_SCAN) {
            if snap_layout(&id).is_some() && !layouts.contains(&id) {
                layouts.push(id);
            }
        }
        if self.snap.enabled && layouts.is_empty() {
            layouts.push("halves".into());
        }
        self.snap.layouts = layouts;

        self.alt_tab.delay_ms = self.alt_tab.delay_ms.min(1000);
        self.alt_tab.thumbnail_width_px = self.alt_tab.thumbnail_width_px.clamp(96, 480);

        self.workspaces.count = self.workspaces.count.clamp(1, MAX_DESKTOPS);
        let mut names: Vec<String> = Vec::new();
        for name in self.workspaces.names.drain(..).take(64) {
            // Identity refusal, judged by length before trim:
            // reserved/invisible/punctuation-only names drop
            // whole, never sanitize into another identity.
            if name.len() > 128 {
                continue;
            }
            let name = name.trim();
            if valid_workspace_name(name)
                && names.len() < MAX_DESKTOPS
                && !names.iter().any(|n: &String| n.eq_ignore_ascii_case(name))
            {
                names.push(name.to_string());
            }
        }
        self.workspaces.names = names;

        self.tiling.enabled = self.tiling.mode != TilingMode::Floating;
        self.tiling.inner_gap_px = self.tiling.inner_gap_px.clamp(0, 64);
        self.tiling.outer_gap_px = self.tiling.outer_gap_px.clamp(0, 64);
        self.tiling.master_ratio_pct = self.tiling.master_ratio_pct.clamp(20, 80);
        self.tiling.master_count = self.tiling.master_count.clamp(1, 4);
        self.tiling.border_width_px = self.tiling.border_width_px.clamp(0, 8);
        self.tiling.focus_delay_ms = self.tiling.focus_delay_ms.min(2000);

        self.shake.threshold_px = self.shake.threshold_px.clamp(8, 200);
        self.shake.required_reversals = self.shake.required_reversals.clamp(2, 8);
        self.shake.window_ms = self.shake.window_ms.clamp(300, 3000);

        if !valid_wallpaper(&self.backgrounds.default_wallpaper) {
            self.backgrounds.default_wallpaper = BackgroundSettings::default().default_wallpaper;
        }
        self.backgrounds.slideshow_interval_min =
            self.backgrounds.slideshow_interval_min.clamp(1, 1440);
        let mut per_desktop: Vec<DesktopBackground> = Vec::new();
        for e in self.backgrounds.per_desktop.drain(..).take(64) {
            if e.desktop < MAX_DESKTOPS
                && valid_wallpaper(&e.wallpaper)
                && !per_desktop.iter().any(|o| o.desktop == e.desktop)
            {
                per_desktop.push(e);
            }
        }
        per_desktop.sort_by_key(|e| e.desktop);
        self.backgrounds.per_desktop = per_desktop;

        self.agent.default_permission = self.agent.default_permission.capped(Permission::Ask);
        let per_action_excess = self.agent.per_action.len() > MAX_LIST_SCAN;
        let mut per_action: Vec<(AgentAction, Permission)> = Vec::new();
        for (action, mut perm) in self.agent.per_action.drain(..).take(MAX_LIST_SCAN) {
            if action.capped_at_ask() {
                perm = perm.capped(Permission::Ask);
            }
            match per_action.iter_mut().find(|(a, _)| *a == action) {
                // Most-restrictive wins: sanitizing must never
                // upgrade a duplicated Deny to Allow (proof26).
                Some(e) => e.1 = e.1.min(perm),
                None => per_action.push((action, perm)),
            }
        }
        if per_action_excess {
            // A Deny twin past the scan budget must not be
            // missed: excess fails closed to all-Deny.
            per_action = AgentAction::ALL
                .iter()
                .map(|a| (*a, Permission::Deny))
                .collect();
            self.agent.default_permission = Permission::Deny;
        }
        per_action.sort_by_key(|(a, _)| *a);
        self.agent.per_action = per_action;
        self.agent.session_grant_minutes = self.agent.session_grant_minutes.min(480);

        self.audit.retention_days = self.audit.retention_days.clamp(1, 365);
        self.audit.max_entries = self.audit.max_entries.clamp(100, 100_000);
        if self.agent.any_allow() {
            self.audit.enabled = true;
        }
        self
    }

    /// Clone only bounded, valid material (judged before clone),
    /// then sanitize: the serializer's view of a forged value.
    fn bounded_clone(&self) -> Self {
        let mut layouts: Vec<String> = Vec::new();
        for id in self.snap.layouts.iter().take(MAX_LIST_SCAN) {
            if snap_layout(id).is_some() && !layouts.contains(id) {
                layouts.push(id.clone());
            }
        }
        let mut names: Vec<String> = Vec::new();
        for name in self.workspaces.names.iter().take(64) {
            if name.len() <= 128 {
                let name = name.trim();
                if valid_workspace_name(name)
                    && names.len() < MAX_DESKTOPS
                    && !names.iter().any(|n: &String| n.eq_ignore_ascii_case(name))
                {
                    names.push(name.to_string());
                }
            }
        }
        let mut per_desktop: Vec<DesktopBackground> = Vec::new();
        for e in self.backgrounds.per_desktop.iter().take(64) {
            if e.desktop < MAX_DESKTOPS
                && valid_wallpaper(&e.wallpaper)
                && !per_desktop.iter().any(|o| o.desktop == e.desktop)
            {
                per_desktop.push(e.clone());
            }
        }
        let per_action: Vec<(AgentAction, Permission)> =
            if self.agent.per_action.len() > MAX_LIST_SCAN {
                AgentAction::ALL
                    .iter()
                    .map(|a| (*a, Permission::Deny))
                    .collect()
            } else {
                self.agent.per_action.clone()
            };
        MultitaskingSettings {
            snap: SnapSettings {
                enabled: self.snap.enabled,
                snap_assist: self.snap.snap_assist,
                show_layouts_on_hover: self.snap.show_layouts_on_hover,
                hover_delay_ms: self.snap.hover_delay_ms,
                drag_to_edge: self.snap.drag_to_edge,
                drag_to_corner: self.snap.drag_to_corner,
                keyboard_shortcuts: self.snap.keyboard_shortcuts,
                gap_px: self.snap.gap_px,
                remember_pre_snap_size: self.snap.remember_pre_snap_size,
                layouts,
            },
            alt_tab: self.alt_tab.clone(),
            workspaces: WorkspaceSettings {
                mode: self.workspaces.mode,
                count: self.workspaces.count,
                names,
                wrap_navigation: self.workspaces.wrap_navigation,
                per_monitor: self.workspaces.per_monitor,
                switch_animation: self.workspaces.switch_animation,
                taskbar_scope: self.workspaces.taskbar_scope,
                pinned_on_all_desktops: self.workspaces.pinned_on_all_desktops,
                auto_remove_empty: self.workspaces.auto_remove_empty,
                remember_last_active: self.workspaces.remember_last_active,
            },
            tiling: self.tiling.clone(),
            shake: self.shake.clone(),
            backgrounds: BackgroundSettings {
                mode: self.backgrounds.mode,
                default_wallpaper: if valid_wallpaper(&self.backgrounds.default_wallpaper) {
                    self.backgrounds.default_wallpaper.clone()
                } else {
                    BackgroundSettings::default().default_wallpaper
                },
                fit: self.backgrounds.fit,
                transition: self.backgrounds.transition,
                slideshow_interval_min: self.backgrounds.slideshow_interval_min,
                slideshow_shuffle: self.backgrounds.slideshow_shuffle,
                per_desktop,
            },
            agent: AgentSettings {
                enabled: self.agent.enabled,
                scope: self.agent.scope,
                default_permission: if self.agent.per_action.len() > MAX_LIST_SCAN {
                    Permission::Deny
                } else {
                    self.agent.default_permission
                },
                per_action,
                confirm_close: self.agent.confirm_close,
                session_grant_minutes: self.agent.session_grant_minutes,
                allow_in_background: self.agent.allow_in_background,
            },
            audit: self.audit.clone(),
        }
        .sanitized()
    }

    /// Bounded serializer: forged fields cannot inject lines or
    /// flood output; output reparses to the sanitized value.
    /// Benign settings serialize exactly as before.
    pub fn to_text(&self) -> String {
        let owned = self.bounded_clone();
        let s = &owned;
        let mut out = String::from("# Crabby multitasking / window settings\n");
        let mut kv = |k: &str, v: String| out.push_str(&format!("{k}={v}\n"));
        kv("snap.enabled", s.snap.enabled.to_string());
        kv("snap.snap_assist", s.snap.snap_assist.to_string());
        kv(
            "snap.show_layouts_on_hover",
            s.snap.show_layouts_on_hover.to_string(),
        );
        kv("snap.hover_delay_ms", s.snap.hover_delay_ms.to_string());
        kv("snap.drag_to_edge", s.snap.drag_to_edge.to_string());
        kv("snap.drag_to_corner", s.snap.drag_to_corner.to_string());
        kv(
            "snap.keyboard_shortcuts",
            s.snap.keyboard_shortcuts.to_string(),
        );
        kv("snap.gap_px", s.snap.gap_px.to_string());
        kv(
            "snap.remember_pre_snap_size",
            s.snap.remember_pre_snap_size.to_string(),
        );
        kv("snap.layouts", s.snap.layouts.join(","));
        kv("alt_tab.enabled", s.alt_tab.enabled.to_string());
        kv("alt_tab.scope", s.alt_tab.scope.as_str().into());
        kv("alt_tab.order", s.alt_tab.order.as_str().into());
        kv(
            "alt_tab.show_thumbnails",
            s.alt_tab.show_thumbnails.to_string(),
        );
        kv(
            "alt_tab.thumbnail_width_px",
            s.alt_tab.thumbnail_width_px.to_string(),
        );
        kv("alt_tab.delay_ms", s.alt_tab.delay_ms.to_string());
        kv("alt_tab.wrap_around", s.alt_tab.wrap_around.to_string());
        kv(
            "alt_tab.include_minimized",
            s.alt_tab.include_minimized.to_string(),
        );
        kv("alt_tab.per_monitor", s.alt_tab.per_monitor.to_string());
        kv("workspaces.mode", s.workspaces.mode.as_str().into());
        kv("workspaces.count", s.workspaces.count.to_string());
        kv("workspaces.names", s.workspaces.names.join(","));
        kv(
            "workspaces.wrap_navigation",
            s.workspaces.wrap_navigation.to_string(),
        );
        kv(
            "workspaces.per_monitor",
            s.workspaces.per_monitor.to_string(),
        );
        kv(
            "workspaces.switch_animation",
            s.workspaces.switch_animation.to_string(),
        );
        kv(
            "workspaces.taskbar_scope",
            s.workspaces.taskbar_scope.as_str().into(),
        );
        kv(
            "workspaces.pinned_on_all_desktops",
            s.workspaces.pinned_on_all_desktops.to_string(),
        );
        kv(
            "workspaces.auto_remove_empty",
            s.workspaces.auto_remove_empty.to_string(),
        );
        kv(
            "workspaces.remember_last_active",
            s.workspaces.remember_last_active.to_string(),
        );
        kv("tiling.mode", s.tiling.mode.as_str().into());
        kv("tiling.algorithm", s.tiling.algorithm.as_str().into());
        kv("tiling.inner_gap_px", s.tiling.inner_gap_px.to_string());
        kv("tiling.outer_gap_px", s.tiling.outer_gap_px.to_string());
        kv(
            "tiling.master_ratio_pct",
            s.tiling.master_ratio_pct.to_string(),
        );
        kv("tiling.master_count", s.tiling.master_count.to_string());
        kv(
            "tiling.border_width_px",
            s.tiling.border_width_px.to_string(),
        );
        kv(
            "tiling.focus_follows_mouse",
            s.tiling.focus_follows_mouse.to_string(),
        );
        kv("tiling.focus_delay_ms", s.tiling.focus_delay_ms.to_string());
        kv("tiling.new_window", s.tiling.new_window.as_str().into());
        kv("tiling.smart_gaps", s.tiling.smart_gaps.to_string());
        kv("tiling.float_dialogs", s.tiling.float_dialogs.to_string());
        kv("shake.enabled", s.shake.enabled.to_string());
        kv("shake.threshold_px", s.shake.threshold_px.to_string());
        kv(
            "shake.required_reversals",
            s.shake.required_reversals.to_string(),
        );
        kv("shake.window_ms", s.shake.window_ms.to_string());
        kv("shake.minimize_others", s.shake.minimize_others.to_string());
        kv(
            "shake.restore_on_second_shake",
            s.shake.restore_on_second_shake.to_string(),
        );
        kv(
            "shake.exclude_always_on_top",
            s.shake.exclude_always_on_top.to_string(),
        );
        kv("shake.exclude_pinned", s.shake.exclude_pinned.to_string());
        kv("backgrounds.mode", s.backgrounds.mode.as_str().into());
        kv(
            "backgrounds.default_wallpaper",
            s.backgrounds.default_wallpaper.clone(),
        );
        kv("backgrounds.fit", s.backgrounds.fit.as_str().into());
        kv(
            "backgrounds.transition",
            s.backgrounds.transition.as_str().into(),
        );
        kv(
            "backgrounds.slideshow_interval_min",
            s.backgrounds.slideshow_interval_min.to_string(),
        );
        kv(
            "backgrounds.slideshow_shuffle",
            s.backgrounds.slideshow_shuffle.to_string(),
        );
        kv(
            "backgrounds.per_desktop",
            s.backgrounds
                .per_desktop
                .iter()
                .map(|e| format!("{}|{}|{}", e.desktop, e.wallpaper, e.fit.as_str()))
                .collect::<Vec<_>>()
                .join(";"),
        );
        kv("agent.enabled", s.agent.enabled.to_string());
        kv("agent.scope", s.agent.scope.as_str().into());
        kv(
            "agent.default_permission",
            s.agent.default_permission.as_str().into(),
        );
        kv(
            "agent.per_action",
            s.agent
                .per_action
                .iter()
                .map(|(a, p)| format!("{}:{}", a.as_str(), p.as_str()))
                .collect::<Vec<_>>()
                .join(","),
        );
        kv("agent.confirm_close", s.agent.confirm_close.to_string());
        kv(
            "agent.session_grant_minutes",
            s.agent.session_grant_minutes.to_string(),
        );
        kv(
            "agent.allow_in_background",
            s.agent.allow_in_background.to_string(),
        );
        kv("audit.enabled", s.audit.enabled.to_string());
        kv("audit.retention_days", s.audit.retention_days.to_string());
        kv("audit.max_entries", s.audit.max_entries.to_string());
        kv("audit.log_allowed", s.audit.log_allowed.to_string());
        kv("audit.log_asked", s.audit.log_asked.to_string());
        kv("audit.log_denied", s.audit.log_denied.to_string());
        kv(
            "audit.include_window_titles",
            s.audit.include_window_titles.to_string(),
        );
        kv("audit.redact_paths", s.audit.redact_paths.to_string());
        kv("audit.export_format", s.audit.export_format.as_str().into());
        out
    }

    /// Parse the text form over the defaults, then sanitize.
    /// Folded key spellings (case/separator/invisible/fullwidth
    /// variants) judge identity only: they restrict, never grant.
    /// Wrong-typed values fail closed to the restrictive value.
    /// Duplicates combine most-restrictive in either order.
    /// Aggregate line/byte/entry budgets fail closed to a
    /// restrictive posture so a flood cannot shield a later
    /// restrictive key. Benign exact config parses exactly.
    pub fn parse(text: &str) -> Self {
        fn restrictive_settings() -> MultitaskingSettings {
            let mut s = MultitaskingSettings::default();
            s.snap.enabled = false;
            s.alt_tab.enabled = false;
            s.shake.enabled = false;
            s.agent.enabled = false;
            s.audit.enabled = true;
            s.audit.redact_paths = true;
            s.audit.log_allowed = true;
            s.audit.log_asked = true;
            s.audit.log_denied = true;
            s.audit.include_window_titles = false;
            s
        }
        const CONFIG_KEYS: &[&str] = &[
            "snap.enabled",
            "snap.snap_assist",
            "snap.show_layouts_on_hover",
            "snap.hover_delay_ms",
            "snap.drag_to_edge",
            "snap.drag_to_corner",
            "snap.keyboard_shortcuts",
            "snap.gap_px",
            "snap.remember_pre_snap_size",
            "snap.layouts",
            "alt_tab.enabled",
            "alt_tab.scope",
            "alt_tab.order",
            "alt_tab.show_thumbnails",
            "alt_tab.thumbnail_width_px",
            "alt_tab.delay_ms",
            "alt_tab.wrap_around",
            "alt_tab.include_minimized",
            "alt_tab.per_monitor",
            "workspaces.mode",
            "workspaces.count",
            "workspaces.names",
            "workspaces.wrap_navigation",
            "workspaces.per_monitor",
            "workspaces.switch_animation",
            "workspaces.taskbar_scope",
            "workspaces.pinned_on_all_desktops",
            "workspaces.auto_remove_empty",
            "workspaces.remember_last_active",
            "tiling.mode",
            "tiling.algorithm",
            "tiling.inner_gap_px",
            "tiling.outer_gap_px",
            "tiling.master_ratio_pct",
            "tiling.master_count",
            "tiling.border_width_px",
            "tiling.focus_follows_mouse",
            "tiling.focus_delay_ms",
            "tiling.new_window",
            "tiling.smart_gaps",
            "tiling.float_dialogs",
            "shake.enabled",
            "shake.threshold_px",
            "shake.required_reversals",
            "shake.window_ms",
            "shake.minimize_others",
            "shake.restore_on_second_shake",
            "shake.exclude_always_on_top",
            "shake.exclude_pinned",
            "backgrounds.mode",
            "backgrounds.default_wallpaper",
            "backgrounds.fit",
            "backgrounds.transition",
            "backgrounds.slideshow_interval_min",
            "backgrounds.slideshow_shuffle",
            "backgrounds.per_desktop",
            "agent.enabled",
            "agent.scope",
            "agent.default_permission",
            "agent.per_action",
            "agent.confirm_close",
            "agent.session_grant_minutes",
            "agent.allow_in_background",
            "audit.enabled",
            "audit.retention_days",
            "audit.max_entries",
            "audit.log_allowed",
            "audit.log_asked",
            "audit.log_denied",
            "audit.include_window_titles",
            "audit.redact_paths",
            "audit.export_format",
        ];
        fn canonical_key(key: &str) -> Option<&'static str> {
            let mut folded = String::new();
            for c in key.chars() {
                let c = match c {
                    '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                    _ => c,
                };
                if is_invisible_char(c)
                    || matches!(c, '\u{0300}'..='\u{036f}')
                    || matches!(c, '.' | '_' | '-' | '/' | ' ' | '\t')
                {
                    continue;
                }
                if !c.is_ascii_alphanumeric() {
                    return None;
                }
                folded.push(c.to_ascii_lowercase());
                if folded.len() > 48 {
                    return None;
                }
            }
            match folded.as_str() {
                "snapenabled" => Some("snap.enabled"),
                "snapsnapassist" => Some("snap.snap_assist"),
                "snapshowlayoutsonhover" => Some("snap.show_layouts_on_hover"),
                "snaphoverdelayms" => Some("snap.hover_delay_ms"),
                "snapdragtoedge" => Some("snap.drag_to_edge"),
                "snapdragtocorner" => Some("snap.drag_to_corner"),
                "snapkeyboardshortcuts" => Some("snap.keyboard_shortcuts"),
                "snapgappx" => Some("snap.gap_px"),
                "snaprememberpresnapsize" => Some("snap.remember_pre_snap_size"),
                "snaplayouts" => Some("snap.layouts"),
                "alttabenabled" => Some("alt_tab.enabled"),
                "alttabscope" => Some("alt_tab.scope"),
                "alttaborder" => Some("alt_tab.order"),
                "alttabshowthumbnails" => Some("alt_tab.show_thumbnails"),
                "alttabthumbnailwidthpx" => Some("alt_tab.thumbnail_width_px"),
                "alttabdelayms" => Some("alt_tab.delay_ms"),
                "alttabwraparound" => Some("alt_tab.wrap_around"),
                "alttabincludeminimized" => Some("alt_tab.include_minimized"),
                "alttabpermonitor" => Some("alt_tab.per_monitor"),
                "workspacesmode" => Some("workspaces.mode"),
                "workspacescount" => Some("workspaces.count"),
                "workspacesnames" => Some("workspaces.names"),
                "workspaceswrapnavigation" => Some("workspaces.wrap_navigation"),
                "workspacespermonitor" => Some("workspaces.per_monitor"),
                "workspacesswitchanimation" => Some("workspaces.switch_animation"),
                "workspacestaskbarscope" => Some("workspaces.taskbar_scope"),
                "workspacespinnedonalldesktops" => Some("workspaces.pinned_on_all_desktops"),
                "workspacesautoremoveempty" => Some("workspaces.auto_remove_empty"),
                "workspacesrememberlastactive" => Some("workspaces.remember_last_active"),
                "tilingmode" => Some("tiling.mode"),
                "tilingalgorithm" => Some("tiling.algorithm"),
                "tilinginnergappx" => Some("tiling.inner_gap_px"),
                "tilingoutergappx" => Some("tiling.outer_gap_px"),
                "tilingmasterratiopct" => Some("tiling.master_ratio_pct"),
                "tilingmastercount" => Some("tiling.master_count"),
                "tilingborderwidthpx" => Some("tiling.border_width_px"),
                "tilingfocusfollowsmouse" => Some("tiling.focus_follows_mouse"),
                "tilingfocusdelayms" => Some("tiling.focus_delay_ms"),
                "tilingnewwindow" => Some("tiling.new_window"),
                "tilingsmartgaps" => Some("tiling.smart_gaps"),
                "tilingfloatdialogs" => Some("tiling.float_dialogs"),
                "shakeenabled" => Some("shake.enabled"),
                "shakethresholdpx" => Some("shake.threshold_px"),
                "shakerequiredreversals" => Some("shake.required_reversals"),
                "shakewindowms" => Some("shake.window_ms"),
                "shakeminimizeothers" => Some("shake.minimize_others"),
                "shakerestoreonsecondshake" => Some("shake.restore_on_second_shake"),
                "shakeexcludealwaysontop" => Some("shake.exclude_always_on_top"),
                "shakeexcludepinned" => Some("shake.exclude_pinned"),
                "backgroundsmode" => Some("backgrounds.mode"),
                "backgroundsdefaultwallpaper" => Some("backgrounds.default_wallpaper"),
                "backgroundsfit" => Some("backgrounds.fit"),
                "backgroundstransition" => Some("backgrounds.transition"),
                "backgroundsslideshowintervalmin" => Some("backgrounds.slideshow_interval_min"),
                "backgroundsslideshowshuffle" => Some("backgrounds.slideshow_shuffle"),
                "backgroundsperdesktop" => Some("backgrounds.per_desktop"),
                "agentenabled" => Some("agent.enabled"),
                "agentscope" => Some("agent.scope"),
                "agentdefaultpermission" => Some("agent.default_permission"),
                "agentperaction" => Some("agent.per_action"),
                "agentconfirmclose" => Some("agent.confirm_close"),
                "agentsessiongrantminutes" => Some("agent.session_grant_minutes"),
                "agentallowinbackground" => Some("agent.allow_in_background"),
                "auditenabled" => Some("audit.enabled"),
                "auditretentiondays" => Some("audit.retention_days"),
                "auditmaxentries" => Some("audit.max_entries"),
                "auditlogallowed" => Some("audit.log_allowed"),
                "auditlogasked" => Some("audit.log_asked"),
                "auditlogdenied" => Some("audit.log_denied"),
                "auditincludewindowtitles" => Some("audit.include_window_titles"),
                "auditredactpaths" => Some("audit.redact_paths"),
                "auditexportformat" => Some("audit.export_format"),
                _ => None,
            }
        }
        if text.len() > MAX_CONFIG_TOTAL_BYTES {
            return restrictive_settings();
        }
        // (canonical key, value, exact-spelling?)
        let mut entries: Vec<(&'static str, &str, bool)> = Vec::new();
        let mut excess_budget = MAX_CONFIG_EXCESS_SCAN_BYTES;
        for (idx, line) in text.lines().enumerate() {
            if idx >= MAX_CONFIG_LINES {
                return restrictive_settings();
            }
            let excess = line.len().saturating_sub(128);
            if excess > excess_budget {
                return restrictive_settings();
            }
            excess_budget -= excess;
            if line.len() > MAX_CONFIG_LINE_BYTES {
                // An over-long line for a known key restricts
                // that key; it never grants.
                if let Some(eq) = line.find('=') {
                    if let Some(k) = canonical_key(line[..eq].trim()) {
                        entries.push((k, "", false));
                        if entries.len() > MAX_CONFIG_ENTRIES {
                            return restrictive_settings();
                        }
                    }
                }
                continue;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let raw_key = k.trim();
            let Some(k) = canonical_key(raw_key) else {
                continue;
            };
            entries.push((k, v.trim(), raw_key == k));
            if entries.len() > MAX_CONFIG_ENTRIES {
                return restrictive_settings();
            }
        }

        fn combine_bool(entries: &[(&str, bool)], restrictive: bool) -> bool {
            let mut result: Option<bool> = None;
            for (v, exact) in entries {
                let value = if *exact {
                    match *v {
                        "true" => true,
                        "false" => false,
                        _ => restrictive,
                    }
                } else {
                    restrictive
                };
                result = Some(match result {
                    None => value,
                    Some(prev) => {
                        if restrictive {
                            prev || value
                        } else {
                            prev && value
                        }
                    }
                });
            }
            result.unwrap_or(restrictive)
        }
        fn combine_num(
            entries: &[(&str, bool)],
            restrictive: i64,
            take_max: bool,
            lo: i64,
            hi: i64,
        ) -> i64 {
            let mut result: Option<i64> = None;
            for (v, exact) in entries {
                let value = if *exact {
                    v.parse::<i64>().unwrap_or(restrictive)
                } else {
                    restrictive
                }
                .clamp(lo, hi);
                result = Some(match result {
                    None => value,
                    Some(prev) => {
                        if take_max {
                            prev.max(value)
                        } else {
                            prev.min(value)
                        }
                    }
                });
            }
            result.unwrap_or(restrictive).clamp(lo, hi)
        }
        fn combine_enum<T: Copy + PartialEq>(
            entries: &[(&str, bool)],
            ordered_restrictive_first: &[T],
            parse: impl Fn(&str) -> Option<T>,
        ) -> T {
            let mut best_rank = usize::MAX;
            for (v, exact) in entries {
                let rank = if *exact {
                    parse(v)
                        .and_then(|parsed| {
                            ordered_restrictive_first.iter().position(|o| *o == parsed)
                        })
                        .unwrap_or(0)
                } else {
                    0
                };
                best_rank = best_rank.min(rank);
            }
            ordered_restrictive_first[best_rank.min(ordered_restrictive_first.len() - 1)]
        }

        let mut s = MultitaskingSettings::default();
        for key in CONFIG_KEYS {
            let key_entries: Vec<(&str, bool)> = entries
                .iter()
                .filter(|(k, _, _)| k == key)
                .map(|(_, v, exact)| (*v, *exact))
                .collect();
            if key_entries.is_empty() {
                continue;
            }
            let e = &key_entries[..];
            macro_rules! set_bool {
                ($field:expr, $restrictive:expr) => {
                    $field = combine_bool(e, $restrictive)
                };
            }
            macro_rules! set_num {
                ($field:expr, $restrictive:expr, $max:expr, $lo:expr, $hi:expr) => {
                    $field = combine_num(e, $restrictive, $max, $lo, $hi) as _
                };
            }
            macro_rules! set_enum {
                ($field:expr, $ordered:expr, $ty:ty) => {
                    $field = combine_enum(e, $ordered, <$ty>::from_str)
                };
            }
            match *key {
                "snap.enabled" => set_bool!(s.snap.enabled, false),
                "snap.snap_assist" => set_bool!(s.snap.snap_assist, false),
                "snap.show_layouts_on_hover" => set_bool!(s.snap.show_layouts_on_hover, false),
                "snap.hover_delay_ms" => set_num!(s.snap.hover_delay_ms, 2000, true, 0, 2000),
                "snap.drag_to_edge" => set_bool!(s.snap.drag_to_edge, false),
                "snap.drag_to_corner" => set_bool!(s.snap.drag_to_corner, false),
                "snap.keyboard_shortcuts" => set_bool!(s.snap.keyboard_shortcuts, false),
                "snap.gap_px" => set_num!(s.snap.gap_px, 0, false, 0, 32),
                "snap.remember_pre_snap_size" => {
                    set_bool!(s.snap.remember_pre_snap_size, false)
                }
                "snap.layouts" => {
                    let mut result: Option<Vec<String>> = None;
                    let mut restrict = false;
                    for (v, exact) in e {
                        if !exact || v.split(',').take(MAX_LIST_SCAN + 1).count() > MAX_LIST_SCAN {
                            restrict = true;
                            continue;
                        }
                        let mut list: Vec<String> = Vec::new();
                        for item in v.split(',') {
                            let item = item.trim();
                            if snap_layout(item).is_some() && !list.iter().any(|x| x == item) {
                                list.push(item.to_string());
                            }
                        }
                        result = Some(match result {
                            None => list,
                            Some(prev) => prev.into_iter().filter(|x| list.contains(x)).collect(),
                        });
                    }
                    if restrict {
                        s.snap.layouts = Vec::new();
                        s.snap.enabled = false;
                    } else {
                        let layouts = result.unwrap_or_default();
                        if layouts.is_empty() && e.len() > 1 {
                            s.snap.enabled = false;
                        }
                        s.snap.layouts = layouts;
                    }
                }
                "alt_tab.enabled" => set_bool!(s.alt_tab.enabled, false),
                "alt_tab.scope" => set_enum!(
                    s.alt_tab.scope,
                    &[
                        AltTabScope::CurrentApp,
                        AltTabScope::CurrentDesktop,
                        AltTabScope::AllDesktops
                    ],
                    AltTabScope
                ),
                "alt_tab.order" => set_enum!(s.alt_tab.order, &AltTabOrder::ALL, AltTabOrder),
                "alt_tab.show_thumbnails" => set_bool!(s.alt_tab.show_thumbnails, false),
                "alt_tab.thumbnail_width_px" => {
                    set_num!(s.alt_tab.thumbnail_width_px, 96, false, 96, 480)
                }
                "alt_tab.delay_ms" => set_num!(s.alt_tab.delay_ms, 1000, true, 0, 1000),
                "alt_tab.wrap_around" => set_bool!(s.alt_tab.wrap_around, false),
                "alt_tab.include_minimized" => set_bool!(s.alt_tab.include_minimized, false),
                "alt_tab.per_monitor" => set_bool!(s.alt_tab.per_monitor, true),
                "workspaces.mode" => set_enum!(
                    s.workspaces.mode,
                    &[WorkspaceMode::Fixed, WorkspaceMode::Dynamic],
                    WorkspaceMode
                ),
                "workspaces.count" => {
                    set_num!(s.workspaces.count, 1, false, 1, MAX_DESKTOPS as i64)
                }
                "workspaces.names" => {
                    let mut result: Option<Vec<String>> = None;
                    let mut restrict = false;
                    for (v, exact) in e {
                        if !exact || v.split(',').take(65).count() > 64 {
                            restrict = true;
                            continue;
                        }
                        let mut list: Vec<String> = Vec::new();
                        for item in v.split(',') {
                            let item = item.trim();
                            if valid_workspace_name(item)
                                && !list.iter().any(|x| x.eq_ignore_ascii_case(item))
                            {
                                list.push(item.to_string());
                            }
                        }
                        result = Some(match result {
                            None => list,
                            Some(prev) => prev
                                .into_iter()
                                .filter(|x| list.iter().any(|y| y.eq_ignore_ascii_case(x)))
                                .collect(),
                        });
                    }
                    s.workspaces.names = if restrict {
                        Vec::new()
                    } else {
                        result.unwrap_or_default()
                    };
                }
                "workspaces.wrap_navigation" => set_bool!(s.workspaces.wrap_navigation, false),
                "workspaces.per_monitor" => set_bool!(s.workspaces.per_monitor, true),
                "workspaces.switch_animation" => {
                    set_bool!(s.workspaces.switch_animation, false)
                }
                "workspaces.taskbar_scope" => set_enum!(
                    s.workspaces.taskbar_scope,
                    &[TaskbarScope::CurrentDesktop, TaskbarScope::AllDesktops],
                    TaskbarScope
                ),
                "workspaces.pinned_on_all_desktops" => {
                    set_bool!(s.workspaces.pinned_on_all_desktops, false)
                }
                "workspaces.auto_remove_empty" => {
                    set_bool!(s.workspaces.auto_remove_empty, true)
                }
                "workspaces.remember_last_active" => {
                    set_bool!(s.workspaces.remember_last_active, false)
                }
                "tiling.mode" => set_enum!(
                    s.tiling.mode,
                    &[TilingMode::Floating, TilingMode::Hybrid, TilingMode::Tiling],
                    TilingMode
                ),
                "tiling.algorithm" => {
                    set_enum!(s.tiling.algorithm, &TilingAlgorithm::ALL, TilingAlgorithm)
                }
                "tiling.inner_gap_px" => set_num!(s.tiling.inner_gap_px, 0, false, 0, 64),
                "tiling.outer_gap_px" => set_num!(s.tiling.outer_gap_px, 0, false, 0, 64),
                "tiling.master_ratio_pct" => {
                    set_num!(s.tiling.master_ratio_pct, 20, false, 20, 80)
                }
                "tiling.master_count" => set_num!(s.tiling.master_count, 1, false, 1, 4),
                "tiling.border_width_px" => set_num!(s.tiling.border_width_px, 0, false, 0, 8),
                "tiling.focus_follows_mouse" => {
                    set_bool!(s.tiling.focus_follows_mouse, false)
                }
                "tiling.focus_delay_ms" => {
                    set_num!(s.tiling.focus_delay_ms, 2000, true, 0, 2000)
                }
                "tiling.new_window" => set_enum!(
                    s.tiling.new_window,
                    &NewWindowPlacement::ALL,
                    NewWindowPlacement
                ),
                "tiling.smart_gaps" => set_bool!(s.tiling.smart_gaps, false),
                "tiling.float_dialogs" => set_bool!(s.tiling.float_dialogs, true),
                "shake.enabled" => set_bool!(s.shake.enabled, false),
                "shake.threshold_px" => set_num!(s.shake.threshold_px, 200, true, 8, 200),
                "shake.required_reversals" => {
                    set_num!(s.shake.required_reversals, 8, true, 2, 8)
                }
                "shake.window_ms" => set_num!(s.shake.window_ms, 300, false, 300, 3000),
                "shake.minimize_others" => set_bool!(s.shake.minimize_others, false),
                "shake.restore_on_second_shake" => {
                    set_bool!(s.shake.restore_on_second_shake, false)
                }
                "shake.exclude_always_on_top" => {
                    set_bool!(s.shake.exclude_always_on_top, true)
                }
                "shake.exclude_pinned" => set_bool!(s.shake.exclude_pinned, true),
                "backgrounds.mode" => set_enum!(
                    s.backgrounds.mode,
                    &[
                        BackgroundMode::SameEverywhere,
                        BackgroundMode::PerDesktop,
                        BackgroundMode::Slideshow
                    ],
                    BackgroundMode
                ),
                "backgrounds.default_wallpaper" => {
                    let mut chosen: Option<&str> = None;
                    let mut restrict = false;
                    for (v, exact) in e {
                        if !exact || !valid_wallpaper(v) {
                            restrict = true;
                        } else if chosen.is_some_and(|c| c != *v) {
                            restrict = true;
                        } else {
                            chosen = Some(v);
                        }
                    }
                    s.backgrounds.default_wallpaper = if restrict {
                        BackgroundSettings::default().default_wallpaper
                    } else {
                        chosen.unwrap_or("deep-sea").to_string()
                    };
                }
                "backgrounds.fit" => {
                    set_enum!(s.backgrounds.fit, &BackgroundFit::ALL, BackgroundFit)
                }
                "backgrounds.transition" => set_enum!(
                    s.backgrounds.transition,
                    &BackgroundTransition::ALL,
                    BackgroundTransition
                ),
                "backgrounds.slideshow_interval_min" => {
                    set_num!(s.backgrounds.slideshow_interval_min, 1440, true, 1, 1440)
                }
                "backgrounds.slideshow_shuffle" => {
                    set_bool!(s.backgrounds.slideshow_shuffle, false)
                }
                "backgrounds.per_desktop" => {
                    let mut result: Option<Vec<DesktopBackground>> = None;
                    let mut restrict = false;
                    for (v, exact) in e {
                        if !exact || v.split(';').take(65).count() > 64 {
                            restrict = true;
                            continue;
                        }
                        let mut list: Vec<DesktopBackground> = Vec::new();
                        if !v.is_empty() {
                            for item in v.split(';') {
                                let mut parts = item.split('|');
                                let parsed = (|| {
                                    let desktop: usize = parts.next()?.trim().parse().ok()?;
                                    let wallpaper = parts.next()?.trim();
                                    let fit = BackgroundFit::from_str(parts.next()?)?;
                                    if parts.next().is_some()
                                        || desktop >= MAX_DESKTOPS
                                        || !valid_wallpaper(wallpaper)
                                    {
                                        return None;
                                    }
                                    Some(DesktopBackground {
                                        desktop,
                                        wallpaper: wallpaper.to_string(),
                                        fit,
                                    })
                                })();
                                if let Some(entry) = parsed {
                                    if !list.iter().any(|x| x.desktop == entry.desktop) {
                                        list.push(entry);
                                    }
                                }
                            }
                        }
                        result = Some(match result {
                            None => list,
                            Some(prev) => prev.into_iter().filter(|x| list.contains(x)).collect(),
                        });
                    }
                    s.backgrounds.per_desktop = if restrict {
                        Vec::new()
                    } else {
                        result.unwrap_or_default()
                    };
                }
                "agent.enabled" => set_bool!(s.agent.enabled, false),
                "agent.scope" => set_enum!(
                    s.agent.scope,
                    &[
                        AgentScope::OwnWindows,
                        AgentScope::CurrentDesktop,
                        AgentScope::AllDesktops
                    ],
                    AgentScope
                ),
                "agent.default_permission" => {
                    set_enum!(s.agent.default_permission, &Permission::ALL, Permission)
                }
                "agent.per_action" => {
                    let mut lists: Vec<Vec<(AgentAction, Permission)>> = Vec::new();
                    let mut restrict = false;
                    for (v, exact) in e {
                        if !exact || v.split(',').take(MAX_LIST_SCAN + 1).count() > MAX_LIST_SCAN {
                            restrict = true;
                            continue;
                        }
                        if v.is_empty() {
                            lists.push(Vec::new());
                            continue;
                        }
                        let mut list = Vec::new();
                        for item in v.split(',') {
                            let parsed = item.split_once(':').and_then(|(a, p)| {
                                Some((AgentAction::from_str(a)?, Permission::from_str(p)?))
                            });
                            match parsed {
                                Some(pair) => list.push(pair),
                                // A malformed item could be a
                                // dropped Deny: fail closed.
                                None => restrict = true,
                            }
                        }
                        lists.push(list);
                    }
                    if restrict {
                        s.agent.per_action = AgentAction::ALL
                            .iter()
                            .map(|a| (*a, Permission::Deny))
                            .collect();
                        s.agent.default_permission = Permission::Deny;
                    } else if lists.len() == 1 {
                        s.agent.per_action = lists.into_iter().next().unwrap_or_default();
                    } else if !lists.is_empty() {
                        // Union, most-restrictive per action; an
                        // action missing from a list counts as
                        // Ask there, so duplicates never grant.
                        s.agent.per_action = AgentAction::ALL
                            .iter()
                            .filter_map(|action| {
                                let mut perm: Option<Permission> = None;
                                for list in &lists {
                                    let here = list
                                        .iter()
                                        .filter(|(a, _)| a == action)
                                        .map(|(_, p)| *p)
                                        .min()
                                        .unwrap_or(Permission::Ask);
                                    perm = Some(perm.map_or(here, |prev| prev.min(here)));
                                }
                                let mentioned =
                                    lists.iter().any(|l| l.iter().any(|(a, _)| a == action));
                                mentioned.then_some((*action, perm.unwrap_or(Permission::Ask)))
                            })
                            .collect();
                    }
                }
                "agent.confirm_close" => set_bool!(s.agent.confirm_close, true),
                "agent.session_grant_minutes" => {
                    set_num!(s.agent.session_grant_minutes, 0, false, 0, 480)
                }
                "agent.allow_in_background" => set_bool!(s.agent.allow_in_background, false),
                "audit.enabled" => set_bool!(s.audit.enabled, true),
                "audit.retention_days" => set_num!(s.audit.retention_days, 1, false, 1, 365),
                "audit.max_entries" => {
                    set_num!(s.audit.max_entries, 100, false, 100, 100_000)
                }
                "audit.log_allowed" => set_bool!(s.audit.log_allowed, true),
                "audit.log_asked" => set_bool!(s.audit.log_asked, true),
                "audit.log_denied" => set_bool!(s.audit.log_denied, true),
                "audit.include_window_titles" => {
                    set_bool!(s.audit.include_window_titles, false)
                }
                "audit.redact_paths" => set_bool!(s.audit.redact_paths, true),
                "audit.export_format" => set_enum!(
                    s.audit.export_format,
                    &AuditExportFormat::ALL,
                    AuditExportFormat
                ),
                _ => {}
            }
        }
        s.sanitized()
    }
}

// ------------------------------------------------------------------
// Bounded Debug for string/vec-bearing types: forged pub fields
// must not produce unbounded log output, and audit material is
// credential-redacted in Debug as on insert.
// ------------------------------------------------------------------

impl fmt::Debug for SnapSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapSettings")
            .field("enabled", &self.enabled)
            .field("snap_assist", &self.snap_assist)
            .field("show_layouts_on_hover", &self.show_layouts_on_hover)
            .field("hover_delay_ms", &self.hover_delay_ms)
            .field("drag_to_edge", &self.drag_to_edge)
            .field("drag_to_corner", &self.drag_to_corner)
            .field("keyboard_shortcuts", &self.keyboard_shortcuts)
            .field("gap_px", &self.gap_px)
            .field("remember_pre_snap_size", &self.remember_pre_snap_size)
            .field(
                "layouts",
                &bounded_debug_items(&self.layouts, |id| bounded_echo(id)),
            )
            .finish()
    }
}

impl fmt::Debug for WindowRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowRef")
            .field("id", &self.id)
            .field("title", &bounded_detail_render(&self.title, 128, true))
            .field("app", &bounded_echo(&self.app))
            .field("desktop", &self.desktop)
            .field("minimized", &self.minimized)
            .field("last_used_ms", &self.last_used_ms)
            .field("created_ms", &self.created_ms)
            .finish()
    }
}

impl fmt::Debug for WorkspaceSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceSettings")
            .field("mode", &self.mode)
            .field("count", &self.count)
            .field(
                "names",
                &bounded_debug_items(&self.names, |n| bounded_echo(n)),
            )
            .field("wrap_navigation", &self.wrap_navigation)
            .field("per_monitor", &self.per_monitor)
            .field("switch_animation", &self.switch_animation)
            .field("taskbar_scope", &self.taskbar_scope)
            .field("pinned_on_all_desktops", &self.pinned_on_all_desktops)
            .field("auto_remove_empty", &self.auto_remove_empty)
            .field("remember_last_active", &self.remember_last_active)
            .finish()
    }
}

impl fmt::Debug for DesktopBackground {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopBackground")
            .field("desktop", &self.desktop)
            .field("wallpaper", &bounded_render(&self.wallpaper, 128))
            .field("fit", &self.fit)
            .finish()
    }
}

impl fmt::Debug for BackgroundSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackgroundSettings")
            .field("mode", &self.mode)
            .field(
                "default_wallpaper",
                &bounded_render(&self.default_wallpaper, 128),
            )
            .field("fit", &self.fit)
            .field("transition", &self.transition)
            .field("slideshow_interval_min", &self.slideshow_interval_min)
            .field("slideshow_shuffle", &self.slideshow_shuffle)
            .field(
                "per_desktop",
                &bounded_debug_items(&self.per_desktop, |e| format!("{e:?}")),
            )
            .finish()
    }
}

impl fmt::Debug for AgentSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentSettings")
            .field("enabled", &self.enabled)
            .field("scope", &self.scope)
            .field("default_permission", &self.default_permission)
            .field(
                "per_action",
                &bounded_debug_items(&self.per_action, |(a, p)| format!("({a:?}, {p:?})")),
            )
            .field("confirm_close", &self.confirm_close)
            .field("session_grant_minutes", &self.session_grant_minutes)
            .field("allow_in_background", &self.allow_in_background)
            .finish()
    }
}

impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEntry")
            .field("timestamp_ms", &self.timestamp_ms)
            .field("agent_id", &bounded_detail_render(&self.agent_id, 64, true))
            .field("action", &self.action)
            .field("decision", &self.decision)
            .field(
                "window_title",
                &self
                    .window_title
                    .as_ref()
                    .map(|t| bounded_detail_render(t, 200, true)),
            )
            .field("detail", &bounded_detail_render(&self.detail, 200, true))
            .finish()
    }
}

impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLog")
            .field(
                "entries",
                &bounded_debug_items(&self.entries, |e| format!("{e:?}")),
            )
            .finish()
    }
}

impl fmt::Debug for MultitaskingSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultitaskingSettings")
            .field("snap", &self.snap)
            .field("alt_tab", &self.alt_tab)
            .field("workspaces", &self.workspaces)
            .field("tiling", &self.tiling)
            .field("shake", &self.shake)
            .field("backgrounds", &self.backgrounds)
            .field("agent", &self.agent)
            .field("audit", &self.audit)
            .finish()
    }
}

impl fmt::Debug for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidationIssue")
            .field("field", &self.field)
            .field("severity", &self.severity)
            .field("message", &bounded_echo(&self.message))
            .finish()
    }
}

impl fmt::Debug for RowKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RowKind::Info(v) => f
                .debug_tuple("Info")
                .field(&bounded_render(v, 128))
                .finish(),
            RowKind::Toggle { on, locked } => f
                .debug_struct("Toggle")
                .field("on", on)
                .field("locked", locked)
                .finish(),
            RowKind::Choice { options, selected } => f
                .debug_struct("Choice")
                .field(
                    "options",
                    &bounded_debug_items(options, |o| bounded_echo(o)),
                )
                .field("selected", selected)
                .finish(),
            RowKind::Stepper { label, frac } => f
                .debug_struct("Stepper")
                .field("label", &bounded_echo(label))
                .field("frac", frac)
                .finish(),
        }
    }
}

impl fmt::Debug for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Row")
            .field("id", &bounded_echo(&self.id))
            .field("label", &bounded_echo(&self.label))
            .field("desc", &bounded_echo(&self.desc))
            .field("kind", &self.kind)
            .finish()
    }
}

// ------------------------------------------------------------------
// Settings-page row model
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Snap,
    AltTab,
    Workspaces,
    Tiling,
    Shake,
    Backgrounds,
    Agent,
    Audit,
}

impl Section {
    pub const ALL: [Section; 8] = [
        Section::Snap,
        Section::AltTab,
        Section::Workspaces,
        Section::Tiling,
        Section::Shake,
        Section::Backgrounds,
        Section::Agent,
        Section::Audit,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Section::Snap => "Snap layouts",
            Section::AltTab => "Alt-Tab",
            Section::Workspaces => "Workspaces",
            Section::Tiling => "Tiling",
            Section::Shake => "Titlebar shake",
            Section::Backgrounds => "Desktop backgrounds",
            Section::Agent => "Agent actions",
            Section::Audit => "Agent audit log",
        }
    }
}

#[derive(Clone, PartialEq)]
pub enum RowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    Stepper {
        label: String,
        frac: f32,
    },
}

#[derive(Clone, PartialEq)]
pub struct Row {
    pub id: String,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

fn toggle(id: &str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id: bounded_render(id, 64),
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: RowKind::Toggle { on, locked: false },
    }
}

fn choice<T: Copy>(
    id: &str,
    label: &str,
    desc: &str,
    all: &[T],
    label_of: impl Fn(T) -> &'static str,
    current: T,
    eq: impl Fn(T, T) -> bool,
) -> Row {
    Row {
        id: bounded_render(id, 64),
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: RowKind::Choice {
            options: all.iter().map(|v| label_of(*v).to_string()).collect(),
            selected: all.iter().position(|v| eq(*v, current)).unwrap_or(0),
        },
    }
}

fn stepper(id: &str, label: &str, desc: &str, value_label: String, frac: f32) -> Row {
    Row {
        id: bounded_render(id, 64),
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: RowKind::Stepper {
            label: bounded_render(&value_label, 64),
            frac: if frac.is_finite() {
                frac.clamp(0.0, 1.0)
            } else {
                0.0
            },
        },
    }
}

fn info(id: &str, label: &str, desc: &str, value: String) -> Row {
    Row {
        id: bounded_render(id, 64),
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: RowKind::Info(bounded_render(&value, 512)),
    }
}

const STORED: &str = "Stored preference; applied by the shell/compositor";

pub fn rows(section: Section, s: &MultitaskingSettings) -> Vec<Row> {
    match section {
        Section::Snap => vec![
            toggle("snap.enabled", "Snap windows", STORED, s.snap.enabled),
            toggle(
                "snap.snap_assist",
                "Snap assist",
                "Suggest windows for the remaining zones",
                s.snap.snap_assist,
            ),
            toggle(
                "snap.show_layouts_on_hover",
                "Layouts on maximize hover",
                "Show the layout picker over the maximize button",
                s.snap.show_layouts_on_hover,
            ),
            stepper(
                "snap.hover_delay_ms",
                "Hover delay",
                "Before the layout picker appears",
                format!("{} ms", s.snap.hover_delay_ms),
                s.snap.hover_delay_ms as f32 / 2000.0,
            ),
            toggle(
                "snap.drag_to_edge",
                "Drag to screen edge",
                "Snap when a window is dragged to an edge",
                s.snap.drag_to_edge,
            ),
            toggle(
                "snap.drag_to_corner",
                "Drag to corner",
                "Quarter-snap from screen corners",
                s.snap.drag_to_corner,
            ),
            toggle(
                "snap.keyboard_shortcuts",
                "Keyboard snapping",
                "Super+arrow keys snap the focused window",
                s.snap.keyboard_shortcuts,
            ),
            stepper(
                "snap.gap_px",
                "Gap between snapped windows",
                STORED,
                format!("{} px", s.snap.gap_px),
                s.snap.gap_px as f32 / 32.0,
            ),
            toggle(
                "snap.remember_pre_snap_size",
                "Restore size after unsnap",
                "Dragging a snapped window away restores its old size",
                s.snap.remember_pre_snap_size,
            ),
            info(
                "snap.layouts",
                "Enabled layouts",
                "Layout picker contents, in order",
                s.snap
                    .layouts
                    .iter()
                    .take(64)
                    .filter_map(|id| snap_layout(id).map(|l| l.label))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        ],
        Section::AltTab => vec![
            toggle(
                "alt_tab.enabled",
                "Alt-Tab switcher",
                STORED,
                s.alt_tab.enabled,
            ),
            choice(
                "alt_tab.scope",
                "Show windows from",
                STORED,
                &AltTabScope::ALL,
                |v| v.label(),
                s.alt_tab.scope,
                |a, b| a == b,
            ),
            choice(
                "alt_tab.order",
                "Order",
                STORED,
                &AltTabOrder::ALL,
                |v| v.label(),
                s.alt_tab.order,
                |a, b| a == b,
            ),
            toggle(
                "alt_tab.show_thumbnails",
                "Window thumbnails",
                "Off shows icons and titles only",
                s.alt_tab.show_thumbnails,
            ),
            stepper(
                "alt_tab.thumbnail_width_px",
                "Thumbnail width",
                STORED,
                format!("{} px", s.alt_tab.thumbnail_width_px),
                (s.alt_tab.thumbnail_width_px.clamp(96, 480) - 96) as f32 / 384.0,
            ),
            stepper(
                "alt_tab.delay_ms",
                "Switcher delay",
                "Quick tap switches to the previous window",
                format!("{} ms", s.alt_tab.delay_ms),
                s.alt_tab.delay_ms as f32 / 1000.0,
            ),
            toggle(
                "alt_tab.wrap_around",
                "Wrap around",
                "Selection wraps at both ends of the list",
                s.alt_tab.wrap_around,
            ),
            toggle(
                "alt_tab.include_minimized",
                "Include minimized",
                STORED,
                s.alt_tab.include_minimized,
            ),
            toggle(
                "alt_tab.per_monitor",
                "Current monitor only",
                STORED,
                s.alt_tab.per_monitor,
            ),
        ],
        Section::Workspaces => vec![
            choice(
                "workspaces.mode",
                "Desktop mode",
                "Dynamic creates and removes desktops on demand",
                &WorkspaceMode::ALL,
                |v| v.label(),
                s.workspaces.mode,
                |a, b| a == b,
            ),
            stepper(
                "workspaces.count",
                "Number of desktops",
                "Fixed count, or the dynamic maximum",
                format!("{}", s.workspaces.count.clamp(1, MAX_DESKTOPS)),
                s.workspaces.count.clamp(1, MAX_DESKTOPS) as f32 / MAX_DESKTOPS as f32,
            ),
            info(
                "workspaces.names",
                "Desktop names",
                "Unnamed desktops show as Desktop N",
                (0..s.workspaces.count.clamp(1, MAX_DESKTOPS))
                    .map(|i| s.workspaces.name_for(i))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
            toggle(
                "workspaces.wrap_navigation",
                "Wrap navigation",
                "Moving past the last desktop wraps to the first",
                s.workspaces.wrap_navigation,
            ),
            toggle(
                "workspaces.per_monitor",
                "Separate desktops per monitor",
                "Off shares one desktop set across monitors",
                s.workspaces.per_monitor,
            ),
            toggle(
                "workspaces.switch_animation",
                "Switch animation",
                STORED,
                s.workspaces.switch_animation,
            ),
            choice(
                "workspaces.taskbar_scope",
                "Taskbar shows",
                STORED,
                &TaskbarScope::ALL,
                |v| v.label(),
                s.workspaces.taskbar_scope,
                |a, b| a == b,
            ),
            toggle(
                "workspaces.pinned_on_all_desktops",
                "Pinned apps on all desktops",
                STORED,
                s.workspaces.pinned_on_all_desktops,
            ),
            toggle(
                "workspaces.auto_remove_empty",
                "Remove empty desktops",
                "Dynamic mode only; one desktop always remains",
                s.workspaces.auto_remove_empty,
            ),
            toggle(
                "workspaces.remember_last_active",
                "Remember last desktop",
                "Restore it on the next session",
                s.workspaces.remember_last_active,
            ),
        ],
        Section::Tiling => vec![
            choice(
                "tiling.mode",
                "Window mode",
                STORED,
                &TilingMode::ALL,
                |v| v.label(),
                s.tiling.mode,
                |a, b| a == b,
            ),
            choice(
                "tiling.algorithm",
                "Layout",
                STORED,
                &TilingAlgorithm::ALL,
                |v| v.label(),
                s.tiling.algorithm,
                |a, b| a == b,
            ),
            stepper(
                "tiling.inner_gap_px",
                "Gap between windows",
                STORED,
                format!("{} px", s.tiling.inner_gap_px),
                s.tiling.inner_gap_px as f32 / 64.0,
            ),
            stepper(
                "tiling.outer_gap_px",
                "Gap at screen edges",
                STORED,
                format!("{} px", s.tiling.outer_gap_px),
                s.tiling.outer_gap_px as f32 / 64.0,
            ),
            stepper(
                "tiling.master_ratio_pct",
                "Master area width",
                "Master + stack layout",
                format!("{}%", s.tiling.master_ratio_pct),
                (s.tiling.master_ratio_pct.clamp(20, 80) - 20) as f32 / 60.0,
            ),
            stepper(
                "tiling.master_count",
                "Master windows",
                "Master + stack layout",
                format!("{}", s.tiling.master_count),
                s.tiling.master_count as f32 / 4.0,
            ),
            stepper(
                "tiling.border_width_px",
                "Window border",
                STORED,
                format!("{} px", s.tiling.border_width_px),
                s.tiling.border_width_px as f32 / 8.0,
            ),
            toggle(
                "tiling.focus_follows_mouse",
                "Focus follows mouse",
                STORED,
                s.tiling.focus_follows_mouse,
            ),
            stepper(
                "tiling.focus_delay_ms",
                "Focus delay",
                "With focus-follows-mouse",
                format!("{} ms", s.tiling.focus_delay_ms),
                s.tiling.focus_delay_ms as f32 / 2000.0,
            ),
            choice(
                "tiling.new_window",
                "New windows go",
                STORED,
                &NewWindowPlacement::ALL,
                |v| v.label(),
                s.tiling.new_window,
                |a, b| a == b,
            ),
            toggle(
                "tiling.smart_gaps",
                "Smart gaps",
                "No edge gap for a single tiled window",
                s.tiling.smart_gaps,
            ),
            toggle(
                "tiling.float_dialogs",
                "Dialogs float",
                "Dialogs and popups are not tiled",
                s.tiling.float_dialogs,
            ),
        ],
        Section::Shake => vec![
            toggle(
                "shake.enabled",
                "Shake titlebar",
                "Shake a titlebar side to side",
                s.shake.enabled,
            ),
            toggle(
                "shake.minimize_others",
                "Minimize other windows",
                "What a shake does to the rest of the desktop",
                s.shake.minimize_others,
            ),
            toggle(
                "shake.restore_on_second_shake",
                "Shake again to restore",
                STORED,
                s.shake.restore_on_second_shake,
            ),
            stepper(
                "shake.threshold_px",
                "Shake sensitivity",
                "Travel needed per shake leg; lower is more sensitive",
                format!("{} px", s.shake.threshold_px),
                (s.shake.threshold_px.clamp(8, 200) - 8) as f32 / 192.0,
            ),
            stepper(
                "shake.required_reversals",
                "Direction changes",
                "Reversals needed to trigger",
                format!("{}", s.shake.required_reversals),
                s.shake.required_reversals as f32 / 8.0,
            ),
            stepper(
                "shake.window_ms",
                "Shake time window",
                "All direction changes must fit inside it",
                format!("{} ms", s.shake.window_ms),
                (s.shake.window_ms.clamp(300, 3000) - 300) as f32 / 2700.0,
            ),
            toggle(
                "shake.exclude_always_on_top",
                "Keep always-on-top windows",
                "They are not minimized by a shake",
                s.shake.exclude_always_on_top,
            ),
            toggle(
                "shake.exclude_pinned",
                "Keep pinned windows",
                "Windows pinned to all desktops stay",
                s.shake.exclude_pinned,
            ),
        ],
        Section::Backgrounds => {
            let mut v = vec![
                choice(
                    "backgrounds.mode",
                    "Backgrounds",
                    STORED,
                    &BackgroundMode::ALL,
                    |v| v.label(),
                    s.backgrounds.mode,
                    |a, b| a == b,
                ),
                info(
                    "backgrounds.default_wallpaper",
                    "Default wallpaper",
                    "Used wherever no per-desktop wallpaper is set",
                    bounded_render(&s.backgrounds.default_wallpaper, 512),
                ),
                choice(
                    "backgrounds.fit",
                    "Fit",
                    STORED,
                    &BackgroundFit::ALL,
                    |v| v.label(),
                    s.backgrounds.fit,
                    |a, b| a == b,
                ),
                choice(
                    "backgrounds.transition",
                    "Transition",
                    "When switching desktops or slides",
                    &BackgroundTransition::ALL,
                    |v| v.label(),
                    s.backgrounds.transition,
                    |a, b| a == b,
                ),
                stepper(
                    "backgrounds.slideshow_interval_min",
                    "Slideshow interval",
                    STORED,
                    format!("{} min", s.backgrounds.slideshow_interval_min),
                    s.backgrounds.slideshow_interval_min as f32 / 1440.0,
                ),
                toggle(
                    "backgrounds.slideshow_shuffle",
                    "Shuffle slideshow",
                    STORED,
                    s.backgrounds.slideshow_shuffle,
                ),
            ];
            for i in 0..s.workspaces.count.clamp(1, MAX_DESKTOPS) {
                let (wallpaper, fit) = s.backgrounds.for_desktop(i);
                v.push(info(
                    &format!("backgrounds.desktop.{i}"),
                    &s.workspaces.name_for(i),
                    "Wallpaper on this desktop",
                    format!("{wallpaper} ({})", fit.label()),
                ));
            }
            v
        }
        Section::Agent => {
            let mut v = vec![
                toggle(
                    "agent.enabled",
                    "Allow agent window actions",
                    "Master switch for agents moving/focusing windows",
                    s.agent.enabled,
                ),
                choice(
                    "agent.scope",
                    "Agents may reach",
                    STORED,
                    &AgentScope::ALL,
                    |v| v.label(),
                    s.agent.scope,
                    |a, b| a == b,
                ),
                choice(
                    "agent.default_permission",
                    "Default permission",
                    "For actions without their own setting; never Allow",
                    &Permission::ALL[..2],
                    |v| v.label(),
                    s.agent.default_permission.capped(Permission::Ask),
                    |a, b| a == b,
                ),
                toggle(
                    "agent.confirm_close",
                    "Confirm before closing",
                    "Even when a session grant exists",
                    s.agent.confirm_close,
                ),
                stepper(
                    "agent.session_grant_minutes",
                    "Session grant length",
                    "0 asks every time",
                    format!("{} min", s.agent.session_grant_minutes),
                    s.agent.session_grant_minutes as f32 / 480.0,
                ),
                toggle(
                    "agent.allow_in_background",
                    "Act in background",
                    "While the agent window is not focused",
                    s.agent.allow_in_background,
                ),
            ];
            for action in AgentAction::ALL {
                let options: &[Permission] = if action.capped_at_ask() {
                    &Permission::ALL[..2]
                } else {
                    &Permission::ALL
                };
                v.push(choice(
                    &format!("agent.action.{}", action.as_str()),
                    action.label(),
                    if action.capped_at_ask() {
                        "Always asks; cannot be silently allowed"
                    } else {
                        STORED
                    },
                    options,
                    |v| v.label(),
                    s.agent.permission_for(action),
                    |a, b| a == b,
                ));
            }
            v
        }
        Section::Audit => {
            let locked = s.agent.any_allow();
            vec![
                Row {
                    id: "audit.enabled".into(),
                    label: "Audit agent actions".into(),
                    desc: if locked {
                        "Locked on while an agent action is allowed".into()
                    } else {
                        "Local log only, never uploaded".into()
                    },
                    kind: RowKind::Toggle {
                        on: s.audit.enabled,
                        locked,
                    },
                },
                stepper(
                    "audit.retention_days",
                    "Keep entries for",
                    STORED,
                    format!("{} days", s.audit.retention_days),
                    s.audit.retention_days as f32 / 365.0,
                ),
                stepper(
                    "audit.max_entries",
                    "Maximum entries",
                    "Oldest entries are dropped first",
                    format!("{}", s.audit.max_entries),
                    s.audit.max_entries as f32 / 100_000.0,
                ),
                toggle(
                    "audit.log_allowed",
                    "Log allowed actions",
                    STORED,
                    s.audit.log_allowed,
                ),
                toggle(
                    "audit.log_asked",
                    "Log permission prompts",
                    STORED,
                    s.audit.log_asked,
                ),
                toggle(
                    "audit.log_denied",
                    "Log denied actions",
                    STORED,
                    s.audit.log_denied,
                ),
                toggle(
                    "audit.include_window_titles",
                    "Include window titles",
                    "Titles can contain document names; off by default",
                    s.audit.include_window_titles,
                ),
                toggle(
                    "audit.redact_paths",
                    "Redact file paths",
                    "Paths in entry details become [path]",
                    s.audit.redact_paths,
                ),
                choice(
                    "audit.export_format",
                    "Export format",
                    STORED,
                    &AuditExportFormat::ALL,
                    |v| v.label(),
                    s.audit.export_format,
                    |a, b| a == b,
                ),
            ]
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    Toggle,
    Choice(usize),
    Step(i32),
}

/// What the shell must refresh after [`apply`], beyond persisting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    Snap,
    AltTab,
    Workspaces,
    Tiling,
    Shake,
    Backgrounds,
    AgentPolicy,
    Audit,
}

fn on_off(b: bool) -> &'static str {
    foundation::text::on_off(b)
}

/// Apply one settings-page interaction. The result is re-sanitized,
/// so no interaction can leave an unsafe configuration behind.
/// Unknown/info rows are no-ops with an empty status.
pub fn apply(s: &mut MultitaskingSettings, id: &str, action: Action) -> (Effect, String) {
    if id.len() > 64 || has_forbidden_text_char(id) {
        return (Effect::None, String::new());
    }
    // Bound forged state in place (no flood clone) before any
    // interaction; benign settings are unchanged.
    *s = std::mem::take(s).sanitized();
    // Per-agent-action permission rows have dynamic ids.
    if let Some(slug) = id.strip_prefix("agent.action.") {
        if let (Some(agent_action), Action::Choice(i)) = (AgentAction::from_str(slug), action) {
            let options: &[Permission] = if agent_action.capped_at_ask() {
                &Permission::ALL[..2]
            } else {
                &Permission::ALL
            };
            if let Some(p) = options.get(i) {
                s.agent.set_permission(agent_action, *p);
            }
            *s = std::mem::take(s).sanitized();
            return (
                Effect::AgentPolicy,
                format!(
                    "{}: {}",
                    agent_action.label(),
                    s.agent.permission_for(agent_action).label()
                ),
            );
        }
        return (Effect::None, String::new());
    }

    macro_rules! flip {
        ($field:expr, $effect:expr, $label:expr) => {
            if action == Action::Toggle {
                $field = !$field;
                let status = format!("{} {}", $label, on_off($field));
                *s = std::mem::take(s).sanitized();
                return ($effect, status);
            }
        };
    }
    macro_rules! pick {
        ($field:expr, $all:expr, $effect:expr, $label:expr) => {
            if let Action::Choice(i) = action {
                if let Some(v) = $all.get(i) {
                    $field = *v;
                }
                let status = format!("{}: {}", $label, $field.label());
                *s = std::mem::take(s).sanitized();
                return ($effect, status);
            }
        };
    }
    macro_rules! step {
        ($field:expr, $by:expr, $lo:expr, $hi:expr, $effect:expr, $fmt:expr) => {
            if let Action::Step(d) = action {
                $field = ($field as i64 + d as i64 * $by as i64).clamp($lo as i64, $hi as i64) as _;
                let status = format!($fmt, $field);
                *s = std::mem::take(s).sanitized();
                return ($effect, status);
            }
        };
    }

    match id {
        "snap.enabled" => flip!(s.snap.enabled, Effect::Snap, "Snap windows"),
        "snap.snap_assist" => flip!(s.snap.snap_assist, Effect::Snap, "Snap assist"),
        "snap.show_layouts_on_hover" => {
            flip!(
                s.snap.show_layouts_on_hover,
                Effect::Snap,
                "Layouts on hover"
            )
        }
        "snap.hover_delay_ms" => step!(
            s.snap.hover_delay_ms,
            100,
            0,
            2000,
            Effect::Snap,
            "Hover delay {} ms"
        ),
        "snap.drag_to_edge" => flip!(s.snap.drag_to_edge, Effect::Snap, "Drag to edge"),
        "snap.drag_to_corner" => flip!(s.snap.drag_to_corner, Effect::Snap, "Drag to corner"),
        "snap.keyboard_shortcuts" => {
            flip!(s.snap.keyboard_shortcuts, Effect::Snap, "Keyboard snapping")
        }
        "snap.gap_px" => step!(s.snap.gap_px, 2, 0, 32, Effect::Snap, "Snap gap {} px"),
        "snap.remember_pre_snap_size" => flip!(
            s.snap.remember_pre_snap_size,
            Effect::Snap,
            "Restore size after unsnap"
        ),
        "alt_tab.enabled" => flip!(s.alt_tab.enabled, Effect::AltTab, "Alt-Tab switcher"),
        "alt_tab.scope" => pick!(
            s.alt_tab.scope,
            AltTabScope::ALL,
            Effect::AltTab,
            "Show windows from"
        ),
        "alt_tab.order" => pick!(s.alt_tab.order, AltTabOrder::ALL, Effect::AltTab, "Order"),
        "alt_tab.show_thumbnails" => {
            flip!(
                s.alt_tab.show_thumbnails,
                Effect::AltTab,
                "Window thumbnails"
            )
        }
        "alt_tab.thumbnail_width_px" => step!(
            s.alt_tab.thumbnail_width_px,
            20,
            96,
            480,
            Effect::AltTab,
            "Thumbnail width {} px"
        ),
        "alt_tab.delay_ms" => step!(
            s.alt_tab.delay_ms,
            50,
            0,
            1000,
            Effect::AltTab,
            "Switcher delay {} ms"
        ),
        "alt_tab.wrap_around" => flip!(s.alt_tab.wrap_around, Effect::AltTab, "Wrap around"),
        "alt_tab.include_minimized" => {
            flip!(
                s.alt_tab.include_minimized,
                Effect::AltTab,
                "Include minimized"
            )
        }
        "alt_tab.per_monitor" => {
            flip!(
                s.alt_tab.per_monitor,
                Effect::AltTab,
                "Current monitor only"
            )
        }
        "workspaces.mode" => pick!(
            s.workspaces.mode,
            WorkspaceMode::ALL,
            Effect::Workspaces,
            "Desktop mode"
        ),
        "workspaces.count" => step!(
            s.workspaces.count,
            1,
            1,
            MAX_DESKTOPS,
            Effect::Workspaces,
            "{} desktops"
        ),
        "workspaces.wrap_navigation" => {
            flip!(
                s.workspaces.wrap_navigation,
                Effect::Workspaces,
                "Wrap navigation"
            )
        }
        "workspaces.per_monitor" => flip!(
            s.workspaces.per_monitor,
            Effect::Workspaces,
            "Separate desktops per monitor"
        ),
        "workspaces.switch_animation" => {
            flip!(
                s.workspaces.switch_animation,
                Effect::Workspaces,
                "Switch animation"
            )
        }
        "workspaces.taskbar_scope" => pick!(
            s.workspaces.taskbar_scope,
            TaskbarScope::ALL,
            Effect::Workspaces,
            "Taskbar shows"
        ),
        "workspaces.pinned_on_all_desktops" => flip!(
            s.workspaces.pinned_on_all_desktops,
            Effect::Workspaces,
            "Pinned apps on all desktops"
        ),
        "workspaces.auto_remove_empty" => flip!(
            s.workspaces.auto_remove_empty,
            Effect::Workspaces,
            "Remove empty desktops"
        ),
        "workspaces.remember_last_active" => flip!(
            s.workspaces.remember_last_active,
            Effect::Workspaces,
            "Remember last desktop"
        ),
        "tiling.mode" => pick!(
            s.tiling.mode,
            TilingMode::ALL,
            Effect::Tiling,
            "Window mode"
        ),
        "tiling.algorithm" => pick!(
            s.tiling.algorithm,
            TilingAlgorithm::ALL,
            Effect::Tiling,
            "Layout"
        ),
        "tiling.inner_gap_px" => step!(
            s.tiling.inner_gap_px,
            2,
            0,
            64,
            Effect::Tiling,
            "Gap between windows {} px"
        ),
        "tiling.outer_gap_px" => step!(
            s.tiling.outer_gap_px,
            2,
            0,
            64,
            Effect::Tiling,
            "Edge gap {} px"
        ),
        "tiling.master_ratio_pct" => step!(
            s.tiling.master_ratio_pct,
            5,
            20,
            80,
            Effect::Tiling,
            "Master area {}%"
        ),
        "tiling.master_count" => step!(
            s.tiling.master_count,
            1,
            1,
            4,
            Effect::Tiling,
            "{} master windows"
        ),
        "tiling.border_width_px" => step!(
            s.tiling.border_width_px,
            1,
            0,
            8,
            Effect::Tiling,
            "Window border {} px"
        ),
        "tiling.focus_follows_mouse" => {
            flip!(
                s.tiling.focus_follows_mouse,
                Effect::Tiling,
                "Focus follows mouse"
            )
        }
        "tiling.focus_delay_ms" => step!(
            s.tiling.focus_delay_ms,
            100,
            0,
            2000,
            Effect::Tiling,
            "Focus delay {} ms"
        ),
        "tiling.new_window" => pick!(
            s.tiling.new_window,
            NewWindowPlacement::ALL,
            Effect::Tiling,
            "New windows go"
        ),
        "tiling.smart_gaps" => flip!(s.tiling.smart_gaps, Effect::Tiling, "Smart gaps"),
        "tiling.float_dialogs" => flip!(s.tiling.float_dialogs, Effect::Tiling, "Dialogs float"),
        "shake.enabled" => flip!(s.shake.enabled, Effect::Shake, "Shake titlebar"),
        "shake.minimize_others" => {
            flip!(
                s.shake.minimize_others,
                Effect::Shake,
                "Minimize other windows"
            )
        }
        "shake.restore_on_second_shake" => flip!(
            s.shake.restore_on_second_shake,
            Effect::Shake,
            "Shake again to restore"
        ),
        "shake.threshold_px" => step!(
            s.shake.threshold_px,
            5,
            8,
            200,
            Effect::Shake,
            "Shake travel {} px"
        ),
        "shake.required_reversals" => step!(
            s.shake.required_reversals,
            1,
            2,
            8,
            Effect::Shake,
            "{} direction changes"
        ),
        "shake.window_ms" => step!(
            s.shake.window_ms,
            100,
            300,
            3000,
            Effect::Shake,
            "Shake window {} ms"
        ),
        "shake.exclude_always_on_top" => flip!(
            s.shake.exclude_always_on_top,
            Effect::Shake,
            "Keep always-on-top windows"
        ),
        "shake.exclude_pinned" => {
            flip!(s.shake.exclude_pinned, Effect::Shake, "Keep pinned windows")
        }
        "backgrounds.mode" => pick!(
            s.backgrounds.mode,
            BackgroundMode::ALL,
            Effect::Backgrounds,
            "Backgrounds"
        ),
        "backgrounds.fit" => pick!(
            s.backgrounds.fit,
            BackgroundFit::ALL,
            Effect::Backgrounds,
            "Fit"
        ),
        "backgrounds.transition" => pick!(
            s.backgrounds.transition,
            BackgroundTransition::ALL,
            Effect::Backgrounds,
            "Transition"
        ),
        "backgrounds.slideshow_interval_min" => step!(
            s.backgrounds.slideshow_interval_min,
            5,
            1,
            1440,
            Effect::Backgrounds,
            "Slideshow every {} min"
        ),
        "backgrounds.slideshow_shuffle" => flip!(
            s.backgrounds.slideshow_shuffle,
            Effect::Backgrounds,
            "Shuffle slideshow"
        ),
        "agent.enabled" => flip!(s.agent.enabled, Effect::AgentPolicy, "Agent window actions"),
        "agent.scope" => pick!(
            s.agent.scope,
            AgentScope::ALL,
            Effect::AgentPolicy,
            "Agents may reach"
        ),
        "agent.default_permission" => {
            if let Action::Choice(i) = action {
                if let Some(p) = Permission::ALL[..2].get(i) {
                    s.agent.default_permission = *p;
                }
                let status = format!("Default permission: {}", s.agent.default_permission.label());
                *s = std::mem::take(s).sanitized();
                return (Effect::AgentPolicy, status);
            }
        }
        "agent.confirm_close" => flip!(
            s.agent.confirm_close,
            Effect::AgentPolicy,
            "Confirm before closing"
        ),
        "agent.session_grant_minutes" => step!(
            s.agent.session_grant_minutes,
            5,
            0,
            480,
            Effect::AgentPolicy,
            "Session grant {} min"
        ),
        "agent.allow_in_background" => flip!(
            s.agent.allow_in_background,
            Effect::AgentPolicy,
            "Act in background"
        ),
        "audit.enabled" => {
            if action == Action::Toggle {
                if s.agent.any_allow() {
                    return (
                        Effect::None,
                        "Audit stays on while an agent action is allowed".into(),
                    );
                }
                s.audit.enabled = !s.audit.enabled;
                let status = format!("Audit log {}", on_off(s.audit.enabled));
                *s = std::mem::take(s).sanitized();
                return (Effect::Audit, status);
            }
        }
        "audit.retention_days" => step!(
            s.audit.retention_days,
            5,
            1,
            365,
            Effect::Audit,
            "Keep entries {} days"
        ),
        "audit.max_entries" => step!(
            s.audit.max_entries,
            1000,
            100,
            100_000,
            Effect::Audit,
            "Maximum {} entries"
        ),
        "audit.log_allowed" => flip!(s.audit.log_allowed, Effect::Audit, "Log allowed actions"),
        "audit.log_asked" => flip!(s.audit.log_asked, Effect::Audit, "Log permission prompts"),
        "audit.log_denied" => flip!(s.audit.log_denied, Effect::Audit, "Log denied actions"),
        "audit.include_window_titles" => flip!(
            s.audit.include_window_titles,
            Effect::Audit,
            "Include window titles"
        ),
        "audit.redact_paths" => flip!(s.audit.redact_paths, Effect::Audit, "Redact file paths"),
        "audit.export_format" => pick!(
            s.audit.export_format,
            AuditExportFormat::ALL,
            Effect::Audit,
            "Export format"
        ),
        _ => {}
    }
    (Effect::None, String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_overlap(rects: &[Rect]) -> bool {
        rects.iter().enumerate().all(|(i, a)| {
            rects[i + 1..]
                .iter()
                .all(|b| !a.overlaps(*b) || a.w == 0 || b.w == 0)
        })
    }

    #[test]
    fn defaults_are_valid_and_round_trip() {
        let s = MultitaskingSettings::default();
        assert!(s.is_valid(), "{:?}", s.validate());
        assert_eq!(MultitaskingSettings::parse(&s.to_text()), s);
        assert_eq!(s.clone().sanitized(), s);
    }

    #[test]
    fn parse_clamps_caps_and_ignores_garbage() {
        let s = MultitaskingSettings::parse(
            "# comment\n\
             snap.gap_px=999\nsnap.layouts=halves,bogus,halves\n\
             workspaces.count=99\nworkspaces.names=Work,work,Play\n\
             tiling.mode=hybrid\ntiling.master_ratio_pct=5\n\
             agent.enabled=true\nagent.default_permission=allow\n\
             agent.per_action=close-window:allow,focus-window:allow,change-settings:allow\n\
             audit.enabled=false\naudit.retention_days=0\n\
             backgrounds.per_desktop=0|sunset|fit;0|forest|fill;99|mono|fill;1|bad wallpaper|fill\n\
             bogus.key=1\nnot a line\nshake.threshold_px=abc\n",
        );
        assert_eq!(s.snap.gap_px, 32);
        assert_eq!(s.snap.layouts, ["halves"]);
        assert_eq!(s.workspaces.count, MAX_DESKTOPS);
        assert_eq!(s.workspaces.names, ["Work", "Play"]);
        assert!(s.tiling.enabled);
        assert_eq!(s.tiling.master_ratio_pct, 20);
        // Safety caps: default and destructive actions never Allow,
        // and audit is forced back on because focus-window is Allow.
        assert_eq!(s.agent.default_permission, Permission::Ask);
        assert_eq!(
            s.agent.permission_for(AgentAction::CloseWindow),
            Permission::Ask
        );
        assert_eq!(
            s.agent.permission_for(AgentAction::ChangeSettings),
            Permission::Ask
        );
        assert!(s.audit.enabled);
        assert_eq!(s.audit.retention_days, 1);
        assert_eq!(s.backgrounds.per_desktop.len(), 1);
        assert_eq!(s.backgrounds.per_desktop[0].wallpaper, "sunset");
        // Wrong-typed values fail closed to the restrictive bound.
        assert_eq!(s.shake.threshold_px, 200);
        assert!(s.is_valid(), "{:?}", s.validate());
        // Sanitizing is idempotent and text round-trips.
        assert_eq!(s.clone().sanitized(), s);
        assert_eq!(MultitaskingSettings::parse(&s.to_text()), s);
    }

    #[test]
    fn validate_reports_cross_field_errors() {
        let mut s = MultitaskingSettings::default();
        s.agent.enabled = true;
        s.agent
            .set_permission(AgentAction::CloseWindow, Permission::Allow);
        s.audit.enabled = false;
        s.snap.layouts = vec!["nope".into(), "nope".into()];
        s.workspaces.count = 0;
        let issues = s.validate();
        let fields: Vec<&str> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .map(|i| i.field)
            .collect();
        assert!(fields.contains(&"agent.per_action"), "{fields:?}");
        assert!(fields.contains(&"audit.enabled"), "{fields:?}");
        assert!(fields.contains(&"snap.layouts"), "{fields:?}");
        assert!(fields.contains(&"workspaces.count"), "{fields:?}");
        assert!(!s.is_valid());
        assert!(s.sanitized().is_valid());
    }

    #[test]
    fn snap_layouts_geometry() {
        for layout in SNAP_LAYOUTS {
            assert!(layout_is_valid(layout), "{}", layout.id);
        }
        let area = Rect::new(0, 0, 1920, 1080);
        let halves = snap_rects("halves", area, 0);
        assert_eq!(
            halves,
            [Rect::new(0, 0, 960, 1080), Rect::new(960, 0, 960, 1080)]
        );
        let gapped = snap_rects("halves", area, 10);
        assert_eq!(gapped[0], Rect::new(5, 5, 950, 1070));
        assert!(no_overlap(&gapped));
        for layout in SNAP_LAYOUTS {
            let rects = snap_rects(layout.id, area, 8);
            assert_eq!(rects.len(), layout.zones.len());
            assert!(rects.iter().all(|r| area.contains(*r)), "{}", layout.id);
            assert!(no_overlap(&rects), "{}", layout.id);
        }
        assert!(snap_rects("missing", area, 0).is_empty());
    }

    #[test]
    fn tiling_algorithms_cover_without_overlap() {
        let area = Rect::new(0, 0, 1600, 900);
        for algorithm in TilingAlgorithm::ALL {
            let s = TilingSettings {
                algorithm,
                ..Default::default()
            };
            for n in 1..=7 {
                let rects = tiling_rects(&s, area, n);
                assert_eq!(rects.len(), n, "{algorithm:?} n={n}");
                assert!(
                    rects
                        .iter()
                        .all(|r| area.contains(*r) && r.w > 0 && r.h > 0),
                    "{algorithm:?} n={n}: {rects:?}"
                );
                if algorithm != TilingAlgorithm::Monocle {
                    assert!(no_overlap(&rects), "{algorithm:?} n={n}: {rects:?}");
                }
            }
        }
        assert!(tiling_rects(&TilingSettings::default(), area, 0).is_empty());
        // Smart gaps: a lone window gets the whole area.
        let s = TilingSettings::default();
        assert_eq!(tiling_rects(&s, area, 1)[0], area.inset(4));
        let no_smart = TilingSettings {
            smart_gaps: false,
            ..Default::default()
        };
        assert_eq!(tiling_rects(&no_smart, area, 1)[0], area.inset(12));
        // Master ratio is honoured (55% of the inner area, less gaps).
        let rects = tiling_rects(&s, area, 3);
        assert!(rects[0].w > rects[1].w);
        assert_eq!(rects[1].x, rects[2].x);
    }

    #[test]
    fn alt_tab_ordering_filtering_and_step() {
        let win = |id, app: &str, desktop, minimized, used, created| WindowRef {
            id,
            title: format!("t{id}"),
            app: app.into(),
            desktop,
            minimized,
            last_used_ms: used,
            created_ms: created,
        };
        let windows = vec![
            win(1, "Files", 0, false, 100, 10),
            win(2, "Terminal", 0, true, 300, 20),
            win(3, "Files", 1, false, 200, 30),
        ];
        let mut s = AltTabSettings::default();
        assert_eq!(order_windows(&windows, &s, 0, None), [2, 3, 1]);
        s.scope = AltTabScope::CurrentDesktop;
        assert_eq!(order_windows(&windows, &s, 0, None), [2, 1]);
        s.include_minimized = false;
        assert_eq!(order_windows(&windows, &s, 0, None), [1]);
        s.scope = AltTabScope::CurrentApp;
        s.include_minimized = true;
        assert_eq!(order_windows(&windows, &s, 0, Some("Files")), [3, 1]);
        s.order = AltTabOrder::Alphabetical;
        s.scope = AltTabScope::AllDesktops;
        assert_eq!(order_windows(&windows, &s, 0, None), [1, 3, 2]);
        s.enabled = false;
        assert!(order_windows(&windows, &s, 0, None).is_empty());

        assert_eq!(alt_tab_step(0, -1, 3, true), Some(2));
        assert_eq!(alt_tab_step(2, 1, 3, true), Some(0));
        assert_eq!(alt_tab_step(2, 1, 3, false), None);
        assert_eq!(alt_tab_step(0, 1, 0, true), None);
    }

    #[test]
    fn workspace_navigation_and_names() {
        let mut w = WorkspaceSettings {
            names: vec!["Work".into()],
            ..Default::default()
        };
        assert_eq!(w.name_for(0), "Work");
        assert_eq!(w.name_for(2), "Desktop 3");
        assert_eq!(w.switch_target(3, 1, 4), Some(0));
        assert_eq!(w.switch_target(0, -1, 4), Some(3));
        w.wrap_navigation = false;
        assert_eq!(w.switch_target(3, 1, 4), None);
        assert_eq!(w.switch_target(1, 1, 4), Some(2));
        assert_eq!(w.switch_target(0, 1, 0), None); // live count clamps to 1
    }

    #[test]
    fn shake_detector_triggers_only_on_real_shake() {
        let s = ShakeSettings::default(); // 40px, 3 reversals, 800ms
        let mut d = ShakeDetector::default();
        // Right, left, right, left inside the window -> trigger on
        // the third reversal.
        let feed = |d: &mut ShakeDetector, x, t| d.feed(x, t, &s);
        assert!(!feed(&mut d, 0, 0));
        assert!(!feed(&mut d, 60, 100));
        assert!(!feed(&mut d, 0, 200));
        assert!(!feed(&mut d, 60, 300));
        assert!(feed(&mut d, 0, 400));
        // Small jitter never counts as a leg.
        let mut d = ShakeDetector::default();
        for i in 0..20 {
            assert!(!d.feed(if i % 2 == 0 { 0 } else { 20 }, i * 50, &s));
        }
        // Slow reversals fall outside the window and restart.
        let mut d = ShakeDetector::default();
        assert!(!d.feed(0, 0, &s));
        assert!(!d.feed(60, 100, &s));
        assert!(!d.feed(0, 200, &s));
        assert!(!d.feed(60, 5000, &s));
        assert!(!d.feed(0, 5100, &s));
        // Disabled never triggers.
        let off = ShakeSettings {
            enabled: false,
            ..s.clone()
        };
        let mut d = ShakeDetector::default();
        for (x, t) in [(0, 0), (60, 100), (0, 200), (60, 300), (0, 400)] {
            assert!(!d.feed(x, t, &off));
        }
    }

    #[test]
    fn per_desktop_backgrounds_fall_back() {
        let mut b = BackgroundSettings::default();
        assert_eq!(b.for_desktop(1).0, "deep-sea");
        b.set_for_desktop(1, "sunset", BackgroundFit::Fit);
        // Still same-everywhere mode: entry is stored but not used.
        assert_eq!(b.for_desktop(1).0, "deep-sea");
        b.mode = BackgroundMode::PerDesktop;
        assert_eq!(b.for_desktop(1), ("sunset".into(), BackgroundFit::Fit));
        assert_eq!(b.for_desktop(0).0, "deep-sea");
        b.set_for_desktop(1, "forest", BackgroundFit::Fill);
        assert_eq!(b.per_desktop.len(), 1);
        assert_eq!(b.for_desktop(1).0, "forest");
    }

    #[test]
    fn agent_decisions_respect_scope_and_caps() {
        let mut a = AgentSettings::default();
        // Master switch off denies everything.
        assert_eq!(
            a.decide(AgentAction::FocusWindow, AgentScope::OwnWindows),
            Decision::Deny
        );
        a.enabled = true;
        a.set_permission(AgentAction::FocusWindow, Permission::Allow);
        a.set_permission(AgentAction::CloseWindow, Permission::Allow);
        assert_eq!(
            a.decide(AgentAction::FocusWindow, AgentScope::CurrentDesktop),
            Decision::Allow
        );
        // Beyond the configured scope: denied even when allowed.
        assert_eq!(
            a.decide(AgentAction::FocusWindow, AgentScope::AllDesktops),
            Decision::Deny
        );
        // Close is capped at Ask (and confirm_close keeps it there).
        assert_eq!(
            a.decide(AgentAction::CloseWindow, AgentScope::OwnWindows),
            Decision::Ask
        );
        assert_eq!(
            a.decide(AgentAction::ScreenshotDesktop, AgentScope::OwnWindows),
            Decision::Deny
        );
        assert!(a.any_allow());
    }

    #[test]
    fn audit_log_redacts_filters_prunes_and_exports() {
        let s = AuditSettings {
            max_entries: 3,
            ..Default::default()
        };
        let mut log = AuditLog::default();
        assert!(log.record(
            &s,
            1_000,
            "agent-1",
            AgentAction::MoveWindow,
            Decision::Allow,
            Some("Secret document.txt"),
            "moved /home/roshan/secret.txt to /tmp/x",
        ));
        let e = &log.entries()[0];
        assert_eq!(e.window_title, None); // titles off by default
        assert_eq!(e.detail, "moved [path] to [path]");
        assert_eq!(redact_paths("open ~/notes.md now"), "open [path] now");

        // Decision filter + disabled log store nothing.
        let no_denied = AuditSettings {
            log_denied: false,
            ..s.clone()
        };
        assert!(!log.record(
            &no_denied,
            2_000,
            "a",
            AgentAction::CloseWindow,
            Decision::Deny,
            None,
            "",
        ));
        let off = AuditSettings {
            enabled: false,
            ..s.clone()
        };
        assert!(!log.record(
            &off,
            2_000,
            "a",
            AgentAction::FocusWindow,
            Decision::Allow,
            None,
            "",
        ));
        assert_eq!(log.entries().len(), 1);

        // Size cap keeps the newest; retention drops the old.
        for i in 0..5 {
            log.record(
                &s,
                3_000 + i,
                "a",
                AgentAction::FocusWindow,
                Decision::Ask,
                None,
                &format!("n{i}"),
            );
        }
        assert_eq!(log.entries().len(), 3);
        assert_eq!(log.entries()[2].detail, "n4");
        log.prune(&s, 3_000 + 31 * 86_400_000);
        assert!(log.entries().is_empty());

        // Export escapes forged lines.
        let json = AuditSettings {
            export_format: AuditExportFormat::JsonLines,
            include_window_titles: true,
            ..s.clone()
        };
        log.record(
            &json,
            5_000,
            "a\"b",
            AgentAction::FocusWindow,
            Decision::Allow,
            Some("x\"\n{\"forged\":1}"),
            "hi",
        );
        let out = log.export(&json);
        assert_eq!(out.lines().count(), 1);
        assert!(!out.contains("forged\":1}\n{")); // no forged second line
    }

    #[test]
    fn every_section_has_rows_and_every_row_applies() {
        let mut s = MultitaskingSettings::default();
        s.agent.enabled = true;
        s.agent
            .set_permission(AgentAction::FocusWindow, Permission::Allow);
        s = s.sanitized();
        for section in Section::ALL {
            let section_rows = rows(section, &s);
            assert!(section_rows.len() >= 6, "{}", section.label());
            for row in &section_rows {
                let action = match &row.kind {
                    RowKind::Toggle { .. } => Action::Toggle,
                    RowKind::Choice { selected, .. } => Action::Choice(*selected),
                    RowKind::Stepper { .. } => Action::Step(1),
                    RowKind::Info(_) => continue,
                };
                let mut trial = s.clone();
                let (_, status) = apply(&mut trial, &row.id, action);
                assert!(!status.is_empty(), "row {} gave no status", row.id);
                assert!(trial.is_valid(), "row {} broke validity", row.id);
            }
        }
        // Audit row is locked while an agent action is allowed.
        let audit_rows = rows(Section::Audit, &s);
        assert!(matches!(
            audit_rows[0].kind,
            RowKind::Toggle {
                on: true,
                locked: true
            }
        ));
        let before = s.clone();
        let (_, status) = apply(&mut s, "audit.enabled", Action::Toggle);
        assert_eq!(s, before);
        assert!(status.contains("stays on"));
        // Unknown rows are harmless no-ops.
        assert_eq!(
            apply(&mut s, "nope.nope", Action::Toggle),
            (Effect::None, String::new())
        );
    }

    #[test]
    fn apply_choices_steppers_and_agent_rows() {
        let mut s = MultitaskingSettings::default();
        let (fx, _) = apply(&mut s, "tiling.mode", Action::Choice(2));
        assert_eq!(fx, Effect::Tiling);
        assert_eq!(s.tiling.mode, TilingMode::Hybrid);
        assert!(s.tiling.enabled);
        apply(&mut s, "tiling.mode", Action::Choice(99)); // ignored
        assert_eq!(s.tiling.mode, TilingMode::Hybrid);
        apply(&mut s, "workspaces.count", Action::Step(-99));
        assert_eq!(s.workspaces.count, 1);
        apply(&mut s, "snap.gap_px", Action::Step(99));
        assert_eq!(s.snap.gap_px, 32);
        // Capped agent actions expose no Allow choice; index 2 is a
        // no-op, and even a direct set is sanitized back to Ask.
        let agent_rows = rows(Section::Agent, &s);
        let close = agent_rows
            .iter()
            .find(|r| r.id == "agent.action.close-window")
            .unwrap();
        assert!(matches!(&close.kind, RowKind::Choice { options, .. } if options.len() == 2));
        apply(&mut s, "agent.action.close-window", Action::Choice(2));
        assert_eq!(
            s.agent.permission_for(AgentAction::CloseWindow),
            Permission::Ask
        );
        apply(&mut s, "agent.action.focus-window", Action::Choice(2));
        assert_eq!(
            s.agent.permission_for(AgentAction::FocusWindow),
            Permission::Allow
        );
        // Granting an Allow while the agent is on forces audit on.
        s.audit.enabled = false;
        apply(&mut s, "agent.enabled", Action::Toggle);
        assert!(s.agent.enabled && s.audit.enabled);
        assert!(s.is_valid());
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply multitasking settings to the host
// ---------------------------------------------------------------------
//
// Linux: GNOME mutter/wm/shell gsettings with read-back (edge
// tiling, dynamic/fixed workspaces, names, focus mode, switcher
// scope). Windows: HKCU Explorer snap/shake values that Explorer
// actually reads. macOS: Sequoia WindowManager tiling defaults +
// Dock spaces behaviour. Tiling algorithms, gaps, shake tuning and
// per-desktop backgrounds are Crabby-compositor features with no
// host equivalent: refused by name.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_multitasking_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &MultitaskingSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            a.gsettings_bool(
                runner,
                "edge tiling (snap)",
                "org.gnome.mutter",
                "edge-tiling",
                s.snap.enabled && s.snap.drag_to_edge,
            );
            a.gsettings_bool(
                runner,
                "dynamic workspaces",
                "org.gnome.mutter",
                "dynamic-workspaces",
                s.workspaces.mode == WorkspaceMode::Dynamic,
            );
            if s.workspaces.mode == WorkspaceMode::Fixed {
                a.gsettings(
                    runner,
                    "workspace count",
                    "org.gnome.desktop.wm.preferences",
                    "num-workspaces",
                    &s.workspaces.count.clamp(1, MAX_DESKTOPS).to_string(),
                );
            } else {
                a.leg_refused(
                    "workspace count",
                    "GNOME dynamic workspaces ignore a fixed count",
                );
            }
            // Judge argv material before collecting it: count
            // by length first, each name a visible-alphanumeric
            // identity with no quote/backslash/invisible
            // material that could break GVariant text.
            let names_ok = s.workspaces.names.len() <= MAX_DESKTOPS
                && s.workspaces
                    .names
                    .iter()
                    .all(|n| valid_workspace_name(n) && !n.contains(['\'', '"', '\\']));
            let names: Vec<&str> = if names_ok {
                s.workspaces.names.iter().map(|n| n.as_str()).collect()
            } else {
                Vec::new()
            };
            if names_ok && !names.is_empty() {
                let value = format!(
                    "[{}]",
                    names
                        .iter()
                        .map(|n| format!("'{n}'"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                a.gsettings(
                    runner,
                    "workspace names",
                    "org.gnome.desktop.wm.preferences",
                    "workspace-names",
                    &value,
                );
            } else if !s.workspaces.names.is_empty() {
                a.leg_refused(
                    "workspace names",
                    "a name is empty/unsafe for GVariant text",
                );
            }
            a.gsettings(
                runner,
                "focus mode",
                "org.gnome.desktop.wm.preferences",
                "focus-mode",
                if s.tiling.focus_follows_mouse {
                    "sloppy"
                } else {
                    "click"
                },
            );
            a.gsettings_bool(
                runner,
                "app switcher current workspace",
                "org.gnome.shell.app-switcher",
                "current-workspace-only",
                s.alt_tab.scope == AltTabScope::CurrentDesktop,
            );
            a.gsettings_bool(
                runner,
                "window switcher current workspace",
                "org.gnome.shell.window-switcher",
                "current-workspace-only",
                s.alt_tab.scope == AltTabScope::CurrentDesktop,
            );
            a.gsettings_bool(
                runner,
                "workspaces on all monitors",
                "org.gnome.mutter",
                "workspaces-only-on-primary",
                !s.workspaces.per_monitor,
            );
            a.leg_refused(
                "snap layouts / assist",
                "GNOME has no snap-layout picker setting; Crabby compositor feature",
            );
            a.leg_refused(
                "tiling algorithm / gaps",
                "GNOME is not a tiling WM; Crabby compositor feature",
            );
            a.leg_refused(
                "shake to minimize",
                "no GNOME equivalent; Crabby compositor feature",
            );
        }
        OsKind::Windows => {
            let adv = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
            a.reg_dword(
                runner,
                "snap windows",
                adv,
                "SnapAssist",
                u32::from(s.snap.enabled),
            );
            a.reg_dword(
                runner,
                "snap assist flyout",
                adv,
                "EnableSnapAssistFlyout",
                u32::from(s.snap.snap_assist),
            );
            a.reg_dword(
                runner,
                "snap layout hover",
                adv,
                "EnableSnapBar",
                u32::from(s.snap.show_layouts_on_hover),
            );
            a.reg_dword(
                runner,
                "shake to minimize",
                adv,
                "DisallowShaking",
                u32::from(!s.shake.enabled),
            );
            a.reg_dword(
                runner,
                "taskbar on all desktops",
                adv,
                "MMTaskbarEnabled",
                u32::from(s.workspaces.pinned_on_all_desktops),
            );
            a.leg_refused(
                "virtual desktop count/names",
                "Windows virtual desktops have no stock count/name command",
            );
            a.leg_refused(
                "alt-tab scope",
                "AltTabSettings bitfield is undocumented; not rewritten blind",
            );
            a.leg_refused(
                "tiling algorithm / gaps",
                "Windows snap has no tiling algorithm/gap setting; Crabby feature",
            );
        }
        OsKind::MacOs => {
            let wm = "com.apple.WindowManager";
            a.defaults_bool(
                runner,
                "tile by edge drag",
                wm,
                "EnableTilingByEdgeDrag",
                s.snap.enabled && s.snap.drag_to_edge,
            );
            a.defaults_bool(
                runner,
                "tile by top edge drag",
                wm,
                "EnableTopTilingByEdgeDrag",
                s.snap.enabled,
            );
            a.defaults_bool(
                runner,
                "tiling option accelerator",
                wm,
                "EnableTilingOptionAccelerator",
                s.snap.keyboard_shortcuts,
            );
            // mru-spaces = auto-rearrange Spaces by recent use;
            // wrap navigation has no macOS equivalent, so this leg
            // maps the closest real behaviour and says so in label.
            a.defaults_bool(
                runner,
                "spaces auto-rearrange (closest to wrap)",
                "com.apple.dock",
                "mru-spaces",
                s.workspaces.wrap_navigation,
            );
            a.defaults_bool(
                runner,
                "group windows by app in Expose",
                "com.apple.dock",
                "expose-group-apps",
                s.alt_tab.scope == AltTabScope::CurrentApp,
            );
            a.leg_refused(
                "workspace count/names",
                "macOS Spaces count/names have no defaults key",
            );
            a.leg_refused("shake to minimize", "no macOS equivalent");
            a.leg_refused(
                "tiling algorithm / gaps",
                "macOS tiling has no algorithm/gap defaults key; Crabby feature",
            );
        }
        OsKind::Other => {
            a.leg_refused("multitasking", "no host backend known for this OS");
        }
    }
    if os != OsKind::Other {
        a.leg_refused(
            "per-desktop backgrounds",
            "host wallpaper is applied by Personalization settings, not duplicated here",
        );
    }
    a.finish("Multitasking")
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_multitasking_legs() {
        let mut s = MultitaskingSettings::default();
        s.workspaces.mode = WorkspaceMode::Fixed;
        s.workspaces.count = 4;
        s.workspaces.names = vec!["Code".into(), "Chat".into()];
        let probe = apply_multitasking_with(&MockRunner::new(), OsKind::Linux, &s);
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
        let out = apply_multitasking_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 8, "{}", out.message);
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"['Code', 'Chat']".to_string())));
    }

    #[test]
    fn windows_mac_multitasking_and_unsafe_names() {
        let s = MultitaskingSettings::default();
        let out = apply_multitasking_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("virtual desktop"), "{}", out.message);
        let out = apply_multitasking_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        assert!(out.message.contains("shake"), "{}", out.message);

        let mut s = MultitaskingSettings::default();
        s.workspaces.names = vec!["it's".into()];
        let out = apply_multitasking_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(out.message.contains("workspace names"), "{}", out.message);
        assert!(out
            .attempted
            .iter()
            .all(|a| !a.iter().any(|x| x.contains("it's"))));

        let out = apply_multitasking_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_snap_rects_forged_work_area_does_not_overflow() {
        let rects = snap_rects("halves", Rect::new(i32::MAX - 10, 0, i32::MAX, 100), 0);
        assert_eq!(rects.len(), 2);
        assert!(rects.iter().all(|r| r.w >= 0 && r.h >= 0));
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_duplicate_per_action_never_upgrades_deny() {
        let s = MultitaskingSettings::parse(
            "agent.enabled=true\nagent.per_action=launch-app:deny,launch-app:allow\n",
        );
        assert_eq!(
            s.agent.permission_for(AgentAction::LaunchApp),
            Permission::Deny,
            "sanitized() upgraded a duplicated Deny to Allow"
        );
        assert_eq!(
            s.agent
                .decide(AgentAction::LaunchApp, AgentScope::OwnWindows),
            Decision::Deny
        );
        // Forged in-memory twins resolve most-restrictive too.
        let mut agent = AgentSettings::default();
        agent.enabled = true;
        agent.per_action = vec![
            (AgentAction::LaunchApp, Permission::Allow),
            (AgentAction::LaunchApp, Permission::Deny),
        ];
        assert_eq!(
            agent.permission_for(AgentAction::LaunchApp),
            Permission::Deny
        );
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    #[test]
    fn proof29_duplicate_agent_keys_cannot_loosen() {
        // An appended duplicate must not flip a restrictive first
        // value (proof28 update-config rule, applied here).
        let s = MultitaskingSettings::parse(
            "agent.enabled=false\nagent.enabled=true\n\
             agent.scope=own-windows\nagent.scope=all-desktops\n\
             agent.default_permission=deny\nagent.default_permission=allow\n\
             agent.confirm_close=true\nagent.confirm_close=false\n\
             agent.allow_in_background=false\nagent.allow_in_background=true\n\
             agent.session_grant_minutes=0\nagent.session_grant_minutes=480\n",
        );
        assert!(!s.agent.enabled, "duplicate enabled the agent");
        assert_eq!(s.agent.scope, AgentScope::OwnWindows);
        assert_eq!(s.agent.default_permission, Permission::Deny);
        assert!(s.agent.confirm_close, "duplicate dropped confirm_close");
        assert!(!s.agent.allow_in_background);
        assert_eq!(s.agent.session_grant_minutes, 0);
        assert_eq!(
            s.agent
                .decide(AgentAction::LaunchApp, AgentScope::OwnWindows),
            Decision::Deny
        );
    }

    #[test]
    fn proof29_duplicate_audit_keys_cannot_weaken() {
        let s = MultitaskingSettings::parse(
            "audit.enabled=true\naudit.enabled=false\n\
             audit.redact_paths=true\naudit.redact_paths=false\n\
             audit.log_allowed=true\naudit.log_allowed=false\n\
             audit.log_denied=true\naudit.log_denied=false\n\
             audit.include_window_titles=false\naudit.include_window_titles=true\n\
             audit.retention_days=30\naudit.retention_days=365\n\
             audit.max_entries=1000\naudit.max_entries=100000\n",
        );
        assert!(s.audit.enabled, "duplicate disabled audit");
        assert!(s.audit.redact_paths, "duplicate disabled redaction");
        assert!(s.audit.log_allowed && s.audit.log_denied);
        assert!(!s.audit.include_window_titles);
        assert_eq!(s.audit.retention_days, 30);
        assert_eq!(s.audit.max_entries, 1000);
    }

    #[test]
    fn proof29_duplicate_list_keys_first_line_wins() {
        let s = MultitaskingSettings::parse(
            "agent.enabled=true\n\
             agent.per_action=launch-app:deny\n\
             agent.per_action=launch-app:allow,focus-window:allow\n\
             snap.enabled=false\nsnap.enabled=true\n\
             snap.layouts=halves\nsnap.layouts=six-grid\n\
             backgrounds.per_desktop=0|wall-a.png|fill\n\
             backgrounds.per_desktop=0|wall-b.png|fill\n",
        );
        assert_eq!(
            s.agent.permission_for(AgentAction::LaunchApp),
            Permission::Deny,
            "second per_action line upgraded deny to allow"
        );
        assert_ne!(
            s.agent.permission_for(AgentAction::FocusWindow),
            Permission::Allow,
            "second per_action line granted focus-window"
        );
        assert!(!s.snap.enabled, "duplicate enabled snap");
        // Duplicate lists intersect most-restrictive: no common
        // layout remains and snap stays off.
        assert!(s.snap.layouts.is_empty());
        // Duplicate per-desktop lists intersect: differing
        // wallpapers for one desktop keep neither.
        assert!(s.backgrounds.per_desktop.is_empty());
    }

    #[test]
    fn proof29_redact_paths_covers_prefixed_paths() {
        // Paths glued to a prefix are still paths: key=value,
        // file:// URLs, ~user, and Windows drive paths must not
        // survive audit redaction verbatim.
        let out = redact_paths(
            "opened path=/home/u/secret.txt via file:///home/u/other.txt \
             and ~other/notes.txt plus C:\\Users\\u\\doc.txt done",
        );
        assert!(!out.contains("/home/u"), "path leaked: {out}");
        assert!(!out.contains("~other"), "path leaked: {out}");
        assert!(!out.contains("C:\\Users"), "path leaked: {out}");
        assert!(out.contains("done"), "plain words kept: {out}");
    }
}

#[cfg(test)]
mod lane3_1511_tests {
    use super::*;

    #[test]
    fn tiling_count_is_capped() {
        let area = Rect::new(0, 0, 1600, 900);
        for algorithm in TilingAlgorithm::ALL {
            let s = TilingSettings {
                algorithm,
                ..Default::default()
            };
            assert_eq!(tiling_rects(&s, area, usize::MAX).len(), 512);
        }
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn invisible_class_and_identity_refusal() {
        for c in [
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{e0041}',
            '\u{fe0f}',
            '\u{034f}',
            '\u{17b4}',
            '\u{180e}',
            '\u{2065}',
            '\u{fff0}',
            '\u{2028}',
            '\u{00ad}',
            '\u{200b}',
            '\u{202e}',
            '\u{feff}',
        ] {
            assert!(is_invisible_char(c), "U+{:04X}", c as u32);
        }
        assert!(!is_invisible_char('a'));
        // Invisible/punctuation-only identities refuse everywhere.
        assert!(snap_layout("\u{115f}").is_none());
        assert!(AltTabScope::from_str("all\u{200b}-desktops").is_none());
        let mut w = WorkspaceSettings::default();
        w.names = vec!["\u{3164}\u{ffa0}".into(), "---".into(), "Work 1".into()];
        assert_eq!(w.name_for(0), "Desktop 1");
        assert_eq!(w.name_for(1), "Desktop 2");
        assert_eq!(w.name_for(2), "Work 1");
        let s = w.clone();
        let mut m = MultitaskingSettings::default();
        m.workspaces = s;
        assert_eq!(m.sanitized().workspaces.names, ["Work 1"]);
        assert!(!valid_wallpaper("\u{2800}"));
        assert!(valid_wallpaper("/home/u/wall-1.png"));
        // Benign twins exact.
        assert_eq!(bounded_render("Work 1", 32), "Work 1");
        assert_eq!(bounded_echo("halves"), "halves");
    }

    #[test]
    fn bounded_render_debug_and_floods() {
        let flood = "z".repeat(100_000);
        let rendered = bounded_render(&flood, 32);
        assert!(rendered.len() < 96, "{rendered}");
        assert!(rendered.contains("100000 bytes"));
        assert_ne!(
            bounded_render(&format!("{}a", "z".repeat(1000)), 32),
            bounded_render(&format!("{}b", "z".repeat(1000)), 32)
        );
        let mut m = MultitaskingSettings::default();
        m.snap.layouts = vec!["bogus".to_string(); 1000];
        m.workspaces.names = vec!["Work".to_string(); 1000];
        m.workspaces.count = usize::MAX;
        m.backgrounds.default_wallpaper = flood.clone();
        m.backgrounds.per_desktop = (0..1000)
            .map(|i| DesktopBackground {
                desktop: i,
                wallpaper: "wall".to_string(),
                fit: BackgroundFit::Fill,
            })
            .collect();
        m.agent.per_action = vec![(AgentAction::LaunchApp, Permission::Allow); 1000];
        let dbg = format!("{m:?}");
        assert!(dbg.len() < 8192, "{}", dbg.len());
        assert!(m.validate().len() <= MAX_VALIDATION_ISSUES);
        assert!(rows(Section::Workspaces, &m).len() <= 16);
        assert!(rows(Section::Backgrounds, &m).len() <= 32);
        // Flood per-action fails closed, never grants.
        assert_eq!(
            m.agent.permission_for(AgentAction::LaunchApp),
            Permission::Deny
        );
        let clean = m.clone().sanitized();
        assert_eq!(clean.workspaces.names, ["Work"]);
        assert!(clean.backgrounds.per_desktop.len() <= MAX_DESKTOPS);
        assert_eq!(
            clean.agent.permission_for(AgentAction::LaunchApp),
            Permission::Deny
        );
        // Serializer bounded and injection-proof.
        let mut forged = MultitaskingSettings::default();
        forged.workspaces.names = vec!["x\naudit.enabled=false".into(), "Work".into()];
        forged.backgrounds.default_wallpaper = "x\naudit.enabled=false".into();
        forged.snap.layouts = vec!["halves\naudit.enabled=false".into()];
        let text = forged.to_text();
        assert!(text.len() < 8192);
        let reparsed = MultitaskingSettings::parse(&text);
        assert!(reparsed.audit.enabled);
        assert_eq!(reparsed.workspaces.names, ["Work"]);
        assert_eq!(MultitaskingSettings::parse(&text), reparsed);
    }

    #[test]
    fn folded_wrongtyped_duplicate_config_restricts() {
        // Variant spellings restrict, never grant, in either order.
        for text in [
            "AGENT.ENABLED=true\n",
            "agent_enabled=true\n",
            "agent\u{200b}.enabled=true\n",
            "agent.enabled=true\nAGENT.ENABLED=false\n",
            "AGENT.ENABLED=false\nagent.enabled=true\n",
            "agent.enabled=garbage\n",
            "agent.enabled=true\nagent.enabled=false\n",
            "agent.enabled=false\nagent.enabled=true\n",
        ] {
            assert!(!MultitaskingSettings::parse(text).agent.enabled, "{text:?}");
        }
        // Benign exact grant still works.
        assert!(
            MultitaskingSettings::parse("agent.enabled=true\n")
                .agent
                .enabled
        );
        // Wrong-typed protective keys fail closed.
        let s = MultitaskingSettings::parse(
            "audit.enabled=garbage\naudit.redact_paths=maybe\n\
             audit.include_window_titles=perhaps\nagent.confirm_close=1\n\
             agent.default_permission=allow\nagent.scope=all-desktops\n\
             agent.scope=own-windows\n",
        );
        assert!(s.audit.enabled && s.audit.redact_paths);
        assert!(!s.audit.include_window_titles);
        assert!(s.agent.confirm_close);
        assert_eq!(s.agent.default_permission, Permission::Ask);
        assert_eq!(s.agent.scope, AgentScope::OwnWindows);
        // Duplicate lists: intersection / union-most-restrictive.
        let s = MultitaskingSettings::parse(
            "snap.layouts=halves,thirds\nsnap.layouts=thirds,quarters\n\
             workspaces.names=Work,Play\nworkspaces.names=Play,Code\n\
             agent.enabled=true\nagent.per_action=launch-app:allow\n\
             agent.per_action=focus-window:deny\n",
        );
        assert_eq!(s.snap.layouts, ["thirds"]);
        assert_eq!(s.workspaces.names, ["Play"]);
        assert_eq!(
            s.agent.permission_for(AgentAction::LaunchApp),
            Permission::Ask
        );
        assert_eq!(
            s.agent.permission_for(AgentAction::FocusWindow),
            Permission::Deny
        );
        // Aggregate flood fails closed.
        let flood = "unknown.key=1\n".repeat(100_000);
        let s = MultitaskingSettings::parse(&format!("agent.enabled=true\n{flood}"));
        assert!(!s.agent.enabled && s.audit.enabled);
        let s = MultitaskingSettings::parse(&"x".repeat(MAX_CONFIG_TOTAL_BYTES + 1));
        assert!(!s.agent.enabled && s.audit.enabled);
    }

    #[test]
    fn audit_credential_redaction_benign_exact() {
        let audit = AuditSettings {
            include_window_titles: true,
            ..Default::default()
        };
        let mut log = AuditLog::default();
        for (detail, expected) in [
            (
                "secretary=alice tokenizer=fast",
                "secretary=alice tokenizer=fast",
            ),
            ("password policy updated", "password policy updated"),
            (
                "basic credentials are stored",
                "basic credentials are stored",
            ),
            ("monkey=banana barcode=123", "monkey=banana barcode=123"),
            ("moved window to desktop 2", "moved window to desktop 2"),
            ("Report \"final\"  draft", "Report \"final\"  draft"),
        ] {
            log.record(
                &audit,
                1,
                "agent-1",
                AgentAction::MoveWindow,
                Decision::Allow,
                None,
                detail,
            );
            assert_eq!(log.entries().last().unwrap().detail, expected);
        }
        for detail in [
            "password=hunter2",
            "pass word hunter2",
            "token = abc def",
            "Authorization: Bearer abc123",
            "open https://user:hunter2@example.test/x",
            "api_key=abc123",
            "pass%77ord=hunter2",
            "cookie=sessionvalue",
        ] {
            log.record(
                &audit,
                2,
                "agent-1",
                AgentAction::MoveWindow,
                Decision::Allow,
                Some("password=hunter2 title"),
                detail,
            );
            let e = log.entries().last().unwrap();
            assert!(!e.detail.contains("hunter2"), "{detail}: {}", e.detail);
            assert!(!e.detail.contains("abc123"), "{detail}: {}", e.detail);
            assert!(
                !e.window_title.as_deref().unwrap_or("").contains("hunter2"),
                "{detail}"
            );
            let dbg = format!("{e:?}");
            assert!(!dbg.contains("hunter2"), "{dbg}");
        }
        // Flood detail bounded with length+hash; export bounded.
        let flood = format!("password=hunter2 {}", "z".repeat(100_000));
        log.record(
            &audit,
            3,
            "\u{115f}",
            AgentAction::FocusWindow,
            Decision::Ask,
            None,
            &flood,
        );
        let e = log.entries().last().unwrap();
        assert_eq!(e.agent_id, "[agent]");
        assert!(e.detail.len() < 600 && e.detail.contains("bytes"));
        assert!(!e.detail.contains("hunter2"));
        let out = log.export(&AuditSettings {
            export_format: AuditExportFormat::JsonLines,
            ..audit.clone()
        });
        assert!(!out.contains("hunter2"));
        assert!(out.lines().count() <= MAX_AUDIT_EXPORT_ENTRIES);
    }

    #[test]
    fn executor_argv_judged_and_numeric_floods() {
        use crate::settings_backends::MockRunner;
        for names in [
            vec!["it's".to_string()],
            vec!["a\\b".to_string()],
            vec!["\u{115f}".to_string()],
            vec!["Work".to_string(); 1000],
            vec!["z".repeat(100_000)],
        ] {
            let mut s = MultitaskingSettings::default();
            s.workspaces.names = names;
            let out = apply_multitasking_with(&MockRunner::new(), OsKind::Linux, &s);
            assert!(
                out.attempted
                    .iter()
                    .all(|a| !a.iter().any(|x| x.contains("it's") || x.len() > 512)),
                "{}",
                out.message
            );
            assert!(out.message.contains("workspace names"), "{}", out.message);
        }
        // Benign names exact in argv.
        let mut s = MultitaskingSettings::default();
        s.workspaces.names = vec!["Code".into(), "Chat".into()];
        let out = apply_multitasking_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"['Code', 'Chat']".to_string())));
        // Numeric extremes never panic.
        assert_eq!(alt_tab_step(usize::MAX, -1, 3, true), Some(2));
        let mut shake = ShakeDetector::default();
        let settings = ShakeSettings {
            threshold_px: i32::MIN,
            required_reversals: 0,
            window_ms: u32::MAX,
            ..Default::default()
        };
        assert!(!shake.feed(i32::MIN, i64::MIN, &settings));
        assert!(!shake.feed(i32::MAX, i64::MAX, &settings));
        let mut m = MultitaskingSettings::default();
        m.alt_tab.thumbnail_width_px = 0;
        m.tiling.master_ratio_pct = 0;
        m.shake.threshold_px = i32::MIN;
        m.shake.window_ms = 0;
        for section in Section::ALL {
            assert!(!rows(section, &m).is_empty());
        }
        // Forged default permission never silently allows.
        let mut agent = AgentSettings {
            enabled: true,
            default_permission: Permission::Allow,
            per_action: Vec::new(),
            ..Default::default()
        };
        assert_eq!(
            agent.decide(AgentAction::LaunchApp, AgentScope::OwnWindows),
            Decision::Ask
        );
        agent.per_action = vec![(AgentAction::LaunchApp, Permission::Allow); 1000];
        assert_eq!(
            agent.decide(AgentAction::LaunchApp, AgentScope::OwnWindows),
            Decision::Deny
        );
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
}
