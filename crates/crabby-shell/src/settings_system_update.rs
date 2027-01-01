//! Crabby Settings: System / Update model (About, Update, Recovery,
//! Remote Desktop, Clipboard, Multitasking, Agent).
//!
//! Pure `std`, no new dependencies, and deliberately not wired into
//! `lib.rs` yet: the shell integration is a separate, shared edit.
//! This module is the model the shell will render generically, in
//! the same spirit as `settings.rs`.
//!
//! Honesty rules, enforced by the types and tests below:
//! - About reads the real Linux system (`/etc/os-release`,
//!   `/proc/cpuinfo`, `/proc/meminfo`, DMI product strings). Serial
//!   numbers and machine UUIDs are never read or shown.
//! - There is no Crabby update server; the check backend at the
//!   bottom of this file queries the system package managers
//!   (apt/dnf/pacman/zypper + flatpak/snap, read-only) and only
//!   reports [`CheckOutcome::Checked`] when the system manager
//!   itself answered; auxiliary-only answers are
//!   [`CheckOutcome::Partial`]. The model-only entry
//!   point still reports Unavailable. It never fabricates
//!   "up to date" or an available version.
//! - Recovery produces a *plan* with confirmation gates; executing
//!   a system reset from this model is refused outright. Restore
//!   points and advanced startup are listed as unavailable with
//!   reasons, not as working buttons.
//! - Remote desktop has no server yet. The config is stored, the
//!   defaults are deny-by-default, and the only live readout is
//!   whether something already listens on the configured port
//!   (`/proc/net/tcp`), which is reported as exactly that.
//! - Clipboard sync has no backend; history policy (size, sensitive
//!   content, retention) is real model logic the shell can enforce.
//! - Agent permissions are guardrailed: spending money and deleting
//!   files can never be set to "allow without asking", destructive
//!   actions always escalate to asking, and audit logging cannot be
//!   turned off while the agent is enabled. Audit summaries are
//!   secret-redacted before they are stored.

use std::collections::BTreeMap;

/// Owed verification, named in every bundle report: real-hardware
/// system-update smoke on Windows/macOS/Linux (About readout,
/// package-manager check, restore point, firmware reboot, remote
/// desktop/clipboard/multitasking apply and read-back, agent
/// audit). Owner: chief/hardware. Not claimed done; offline
/// model tests only here.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware system-update smoke on Windows/macOS/Linux; owner chief/hardware";

/// Hostile-input caps: forged structs and parsed text are judged
/// by length/count before scanning, cloning, or allocating, so
/// no sink here is unbounded. Benign values sit far below caps.
pub const MAX_VALIDATION_ISSUES: usize = 64;
pub const MAX_ALLOWED_USERS: usize = 16;
pub const MAX_AUDIT_ENTRIES: usize = 100_000;
pub const MAX_PACKAGE_UPDATES: usize = 200;
pub const MAX_UPDATE_SOURCES: usize = 8;
const MAX_CONFIG_BYTES: usize = 768 * 1024;
const MAX_CONFIG_LINES: usize = 65_536;
const MAX_CONFIG_LINE_BYTES: usize = 8192;
const MAX_CONFIG_KEY_BYTES: usize = 4096;
const MAX_CONFIG_EXCESS_SCAN_BYTES: usize = 256 * 1024;
const MAX_SCAN_BYTES: usize = 1024 * 1024;
const MAX_LINE_BYTES: usize = 8192;
const MAX_FIELD_BYTES: usize = 4096;
const MAX_PATH_BYTES: usize = 4096;
const MAX_ARGV: usize = 16;
const MAX_ARG_BYTES: usize = 256;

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

/// A visible identity: bounded, no control/invisible spoofing,
/// and at least one visible alphanumeric character. Judged by
/// byte length before scanning.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.len() <= MAX_FIELD_BYTES
        && text
            .chars()
            .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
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

/// Identity display: an identity with no visible alphanumeric
/// character is refused as unknown, never rendered as filler.
fn bounded_identity(text: &str, max_chars: usize) -> String {
    if has_visible_alphanumeric(text) {
        bounded_render(text, max_chars)
    } else {
        "unknown".to_string()
    }
}

/// Bounded path rendering judged by byte length before any
/// lossy conversion clones it.
fn bounded_render_path(path: &std::path::Path, max_chars: usize) -> String {
    let len = path.as_os_str().len();
    if len > MAX_PATH_BYTES {
        #[cfg(unix)]
        let hash = {
            use std::os::unix::ffi::OsStrExt;
            tail_hash(path.as_os_str().as_bytes())
        };
        #[cfg(not(unix))]
        let hash = len as u64;
        return format!("...({len} bytes, {hash:016x})");
    }
    bounded_render(&path.to_string_lossy(), max_chars)
}

/// Last non-empty line of executor output, judged from a
/// bounded tail and credential-redacted. Benign detail exact.
fn bounded_last_line(text: &str) -> String {
    let tail = if text.len() > MAX_LINE_BYTES {
        let mut start = text.len() - MAX_LINE_BYTES;
        while start < text.len() && !text.is_char_boundary(start) {
            start += 1;
        }
        &text[start..]
    } else {
        text
    };
    let line = tail
        .trim()
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    bounded_detail(line.trim(), 256)
}

/// Blank judged without scanning a whitespace flood whole: an
/// over-long stream is not a clean empty answer.
fn is_blank_bounded(text: &str) -> bool {
    text.len() <= MAX_LINE_BYTES && text.trim().is_empty()
}

/// Enum/section key input judged by length and forbidden
/// characters before trimming or comparing.
fn key_input_ok(text: &str) -> bool {
    text.len() <= 64 && !has_forbidden_text_char(text)
}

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
                            || (matches!(folded(v_word).as_str(), "field" | "label" | "name")
                                && matches!(
                                    folded(&after_value[..after_word_end]).as_str(),
                                    "are" | "is" | "was" | "were" | "have" | "has" | "been"
                                ))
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

// ---------- /etc/passwd + /etc/group readout (read-only, safe) ----------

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

// ---------- bounded Debug for string/vec-bearing types ----------
// Forged pub fields must not produce unbounded log output, and
// audit/reason detail is credential-redacted in Debug as on
// insert. Benign values render exactly as derived Debug did,
// apart from the added length fields on vec-bearing types.
impl std::fmt::Debug for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidationError")
            .field("field", &self.field)
            .field("message", &bounded_render(&self.message, 256))
            .finish()
    }
}
impl std::fmt::Debug for DeviceSpecs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let opt = |v: &Option<String>| v.as_ref().map(|s| bounded_render(s, 256));
        f.debug_struct("DeviceSpecs")
            .field("hostname", &bounded_render(&self.hostname, 128))
            .field("os_name", &opt(&self.os_name))
            .field("os_id", &opt(&self.os_id))
            .field("os_version_id", &opt(&self.os_version_id))
            .field("kernel", &opt(&self.kernel))
            .field("arch", &bounded_render(&self.arch, 64))
            .field("cpu_model", &opt(&self.cpu_model))
            .field("cpu_cores", &self.cpu_cores)
            .field("mem_total_kb", &self.mem_total_kb)
            .field("mem_avail_kb", &self.mem_avail_kb)
            .field("vendor", &opt(&self.vendor))
            .field("product", &opt(&self.product))
            .field("bios_version", &opt(&self.bios_version))
            .field("uptime_secs", &self.uptime_secs)
            .finish()
    }
}
impl std::fmt::Debug for CheckOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckOutcome::Unavailable {
                reason,
                attempted_at,
            } => f
                .debug_struct("Unavailable")
                .field("reason", &bounded_detail(reason, 256))
                .field("attempted_at", attempted_at)
                .finish(),
            CheckOutcome::Partial {
                sources,
                total_updates,
                reason,
                attempted_at,
            } => f
                .debug_struct("Partial")
                .field("sources_len", &sources.len())
                .field(
                    "sources",
                    &sources.iter().take(MAX_UPDATE_SOURCES).collect::<Vec<_>>(),
                )
                .field("total_updates", total_updates)
                .field("reason", &bounded_detail(reason, 256))
                .field("attempted_at", attempted_at)
                .finish(),
            CheckOutcome::Checked {
                sources,
                total_updates,
                attempted_at,
            } => f
                .debug_struct("Checked")
                .field("sources_len", &sources.len())
                .field(
                    "sources",
                    &sources.iter().take(MAX_UPDATE_SOURCES).collect::<Vec<_>>(),
                )
                .field("total_updates", total_updates)
                .field("attempted_at", attempted_at)
                .finish(),
        }
    }
}
impl std::fmt::Debug for RecoveryOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryOptions")
            .field("backup_confirmed", &self.backup_confirmed)
            .field("backup_waived", &self.backup_waived)
            .field("confirm_phrase", &bounded_render(&self.confirm_phrase, 64))
            .field("plugged_in", &self.plugged_in)
            .finish()
    }
}
impl std::fmt::Debug for PlanStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanStep")
            .field("title", &bounded_render(&self.title, 128))
            .field("detail", &bounded_render(&self.detail, 256))
            .field("destructive", &self.destructive)
            .finish()
    }
}
impl std::fmt::Debug for RecoveryPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryPlan")
            .field("scope", &self.scope)
            .field("mode", &self.mode)
            .field("steps_len", &self.steps.len())
            .field("steps", &self.steps.iter().take(8).collect::<Vec<_>>())
            .field("warnings_len", &self.warnings.len())
            .field(
                "warnings",
                &self
                    .warnings
                    .iter()
                    .take(8)
                    .map(|w| bounded_render(w, 256))
                    .collect::<Vec<_>>(),
            )
            .field(
                "execution_blocker",
                &self
                    .execution_blocker
                    .as_ref()
                    .map(|b| bounded_render(b, 256)),
            )
            .finish()
    }
}
impl std::fmt::Debug for RemoteDesktopConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteDesktopConfig")
            .field("enabled", &self.enabled)
            .field("auth", &self.auth)
            .field("require_approval", &self.require_approval)
            .field("allow_clipboard", &self.allow_clipboard)
            .field("allow_file_transfer", &self.allow_file_transfer)
            .field("port", &self.port)
            .field("session_timeout_mins", &self.session_timeout_mins)
            .field("allowed_users_len", &self.allowed_users.len())
            .field(
                "allowed_users",
                &self
                    .allowed_users
                    .iter()
                    .take(MAX_ALLOWED_USERS)
                    .map(|u| bounded_render(u, 64))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("unix", &self.unix)
            .field("category", &self.category)
            .field("summary", &bounded_detail(&self.summary, 256))
            .field("decision", &self.decision)
            .field("outcome", &bounded_detail(&self.outcome, 256))
            .finish()
    }
}
impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("entries_len", &self.entries.len())
            .field("entries", &self.entries.iter().take(8).collect::<Vec<_>>())
            .finish()
    }
}
impl std::fmt::Debug for SystemUpdateSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemUpdateSettings")
            .field("update", &self.update)
            .field("remote", &self.remote)
            .field("clipboard", &self.clipboard)
            .field("multitasking", &self.multitasking)
            .field("agent", &self.agent)
            .finish()
    }
}
impl std::fmt::Debug for RowKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RowKind::Info(v) => f
                .debug_tuple("Info")
                .field(&bounded_render(v, 512))
                .finish(),
            RowKind::Toggle { on, locked } => f
                .debug_struct("Toggle")
                .field("on", on)
                .field("locked", locked)
                .finish(),
            RowKind::Choice { options, selected } => f
                .debug_struct("Choice")
                .field("options_len", &options.len())
                .field(
                    "options",
                    &options
                        .iter()
                        .take(16)
                        .map(|o| bounded_render(o, 128))
                        .collect::<Vec<_>>(),
                )
                .field("selected", selected)
                .finish(),
            RowKind::Action { label } => f
                .debug_struct("Action")
                .field("label", &bounded_render(label, 128))
                .finish(),
            RowKind::Link { target_section } => f
                .debug_struct("Link")
                .field("target_section", target_section)
                .finish(),
        }
    }
}
impl std::fmt::Debug for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Row")
            .field("id", &self.id)
            .field("label", &bounded_render(&self.label, 128))
            .field("desc", &bounded_render(&self.desc, 256))
            .field("kind", &self.kind)
            .finish()
    }
}
impl std::fmt::Debug for UpdateSourceResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateSourceResult")
            .field("source", &bounded_render(&self.source, 64))
            .field("updates_len", &self.updates.len())
            .field(
                "updates",
                &self
                    .updates
                    .iter()
                    .take(8)
                    .map(|u| bounded_render(u, 128))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

// ---------- sections ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    About,
    Update,
    Recovery,
    RemoteDesktop,
    Clipboard,
    Multitasking,
    Agent,
}

impl Section {
    pub const ALL: [Section; 7] = [
        Section::About,
        Section::Update,
        Section::Recovery,
        Section::RemoteDesktop,
        Section::Clipboard,
        Section::Multitasking,
        Section::Agent,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Section::About => "About",
            Section::Update => "Update",
            Section::Recovery => "Recovery",
            Section::RemoteDesktop => "Remote Desktop",
            Section::Clipboard => "Clipboard",
            Section::Multitasking => "Multitasking",
            Section::Agent => "Agent",
        }
    }
    pub fn from_name(name: &str) -> Option<Section> {
        if !key_input_ok(name) {
            return None;
        }
        Section::ALL
            .iter()
            .copied()
            .find(|s| s.label().eq_ignore_ascii_case(name.trim()))
    }
    pub fn index(self) -> usize {
        Section::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
    pub fn shifted(self, delta: i32) -> Section {
        let n = Section::ALL.len() as i32;
        Section::ALL[(self.index() as i32 + delta).rem_euclid(n) as usize]
    }
}

// ---------- validation ----------

#[derive(Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub field: &'static str,
    pub message: String,
}

impl ValidationError {
    fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

fn on_off(b: bool) -> &'static str {
    foundation::text::on_off(b)
}

// ---------- About: device specs (real Linux readout) ----------

#[derive(Clone, Default, PartialEq)]
pub struct DeviceSpecs {
    pub hostname: String,
    /// e.g. "Debian GNU/Linux 13 (trixie)" from /etc/os-release.
    pub os_name: Option<String>,
    pub os_id: Option<String>,
    pub os_version_id: Option<String>,
    pub kernel: Option<String>,
    pub arch: String,
    pub cpu_model: Option<String>,
    pub cpu_cores: usize,
    pub mem_total_kb: u64,
    pub mem_avail_kb: u64,
    /// DMI vendor / product (never serial or UUID).
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub bios_version: Option<String>,
    pub uptime_secs: u64,
}

/// Parse `/etc/os-release` `KEY=value` lines (values may be quoted).
pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    // Duplicate keys: first value wins (proof30), so an
    // appended ID/PRETTY_NAME cannot spoof the distro. An
    // empty or refused first value still claims its key.
    // Seen-set: unknown keys inserted too (quadratic Vec).
    // Floods are judged by total/line/key/value length before
    // trimming, unescaping, or cloning; identities must be
    // visible alphanumeric/underscore and values must carry a
    // visible alphanumeric with no control/invisible spoofing.
    if text.len() > MAX_SCAN_BYTES {
        return out;
    }
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (idx, raw_line) in text.lines().enumerate() {
        if idx >= MAX_CONFIG_LINES {
            break;
        }
        if raw_line.len() > MAX_LINE_BYTES {
            continue;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if k.is_empty()
            || k.len() > 128
            || !k
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || seen.contains(k)
        {
            continue;
        }
        seen.insert(k.to_string());
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(v);
        if v.is_empty() || v.len() > MAX_FIELD_BYTES || has_forbidden_text_char(v) {
            continue;
        }
        // os-release escapes \" \\ \$ \` inside double quotes.
        let v = if v.contains('\\') {
            v.replace("\\\"", "\"").replace("\\\\", "\\")
        } else {
            v.to_string()
        };
        if has_visible_alphanumeric(&v) {
            out.insert(k.to_string(), v);
        }
    }
    out
}

/// First CPU model string in `/proc/cpuinfo` (x86 and ARM spellings).
pub fn parse_cpu_model(text: &str) -> Option<String> {
    const KEYS: [&str; 4] = ["model name", "cpu model", "Hardware", "Model"];
    if text.len() > 16 * MAX_SCAN_BYTES {
        return None;
    }
    let mut found: [Option<String>; 4] = [None, None, None, None];
    let mut claimed = [false; 4];
    for (idx, line) in text.lines().enumerate() {
        if idx >= MAX_CONFIG_LINES {
            break;
        }
        if line.len() > MAX_LINE_BYTES {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let Some(slot) = KEYS.iter().position(|key| k.trim() == *key) else {
            continue;
        };
        if claimed[slot] {
            continue;
        }
        claimed[slot] = true;
        let v = v.trim();
        if !v.is_empty()
            && v.len() <= 256
            && !has_forbidden_text_char(v)
            && has_visible_alphanumeric(v)
        {
            found[slot] = Some(v.to_string());
        }
    }
    found.into_iter().flatten().next()
}

pub fn parse_cpu_cores(text: &str) -> usize {
    // Only canonical `processor : <index>` lines count
    // (proof31): a garbage value is not a core. Scan and
    // count are capped before any line is split.
    if text.len() > 16 * MAX_SCAN_BYTES {
        return 0;
    }
    let mut count = 0usize;
    for (idx, l) in text.lines().enumerate() {
        if idx >= MAX_CONFIG_LINES || count >= 8192 {
            break;
        }
        if l.len() > MAX_LINE_BYTES {
            continue;
        }
        if l.split_once(':').is_some_and(|(k, v)| {
            k.trim() == "processor"
                && !v.trim().is_empty()
                && v.trim().len() <= 10
                && v.trim().bytes().all(|b| b.is_ascii_digit())
        }) {
            count += 1;
        }
    }
    count
}

/// (MemTotal, MemAvailable) in KiB from `/proc/meminfo`.
pub fn parse_meminfo(text: &str) -> (u64, u64) {
    if text.len() > MAX_SCAN_BYTES {
        return (0, 0);
    }
    let get = |k: &str| {
        text.lines()
            .take(MAX_CONFIG_LINES)
            .filter(|l| l.len() <= MAX_LINE_BYTES)
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.split_whitespace().next())
            .filter(|v| v.len() <= 20 && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    let (total, avail) = (get("MemTotal:"), get("MemAvailable:"));
    // Available > total is contradictory (proof31): the
    // pair is unknown, not a ready reading.
    if avail > total {
        (0, 0)
    } else {
        (total, avail)
    }
}

/// First field of `/proc/uptime`, whole seconds.
pub fn parse_uptime_secs(text: &str) -> u64 {
    if text.len() > 128 {
        return 0;
    }
    // Canonical /proc decimal only (proof31): inf/huge
    // saturated to u64::MAX instead of reading unknown.
    let Some(first) = text.split_whitespace().next() else {
        return 0;
    };
    let (whole, frac) = match first.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (first, None),
    };
    let plain = !whole.is_empty()
        && whole.bytes().all(|b| b.is_ascii_digit())
        && !(whole.len() > 1 && whole.starts_with('0'))
        && frac.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
    if !plain {
        return 0;
    }
    match first.parse::<f64>() {
        Ok(v) if v.is_finite() && (0.0..=100.0 * 365.25 * 86_400.0).contains(&v) => v as u64,
        _ => 0,
    }
}

pub fn human_kib(kb: u64) -> String {
    if kb >= 1_048_576 {
        format!("{:.1} GiB", kb as f64 / 1_048_576.0)
    } else if kb >= 1024 {
        format!("{:.0} MiB", kb as f64 / 1024.0)
    } else if kb > 0 {
        format!("{kb} KiB")
    } else {
        "unknown".into()
    }
}

pub fn format_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3600, (secs % 3600) / 60);
    if d > 0 {
        format!("{d}d {h}h {m}m")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    let text = crate::read_text_capped(std::path::Path::new(path), 1024 * 1024)?;
    if text.len() > MAX_FIELD_BYTES {
        return None;
    }
    let trimmed = text.trim();
    if trimmed.is_empty() || has_forbidden_text_char(trimmed) || !has_visible_alphanumeric(trimmed)
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Read the real system. Every field degrades to `None`/"unknown"
/// on non-Linux or in containers; nothing is invented.
pub fn read_device_specs() -> DeviceSpecs {
    let os = crate::read_text_capped(std::path::Path::new("/etc/os-release"), 64 * 1024)
        .map(|t| parse_os_release(&t))
        .unwrap_or_default();
    let cpuinfo = crate::read_text_capped(std::path::Path::new("/proc/cpuinfo"), 16 * 1024 * 1024)
        .unwrap_or_default();
    let (mem_total_kb, mem_avail_kb) =
        crate::read_text_capped(std::path::Path::new("/proc/meminfo"), 256 * 1024)
            .map(|t| parse_meminfo(&t))
            .unwrap_or((0, 0));
    let cores = parse_cpu_cores(&cpuinfo);
    DeviceSpecs {
        hostname: read_trimmed("/proc/sys/kernel/hostname")
            .or_else(|| read_trimmed("/etc/hostname"))
            .unwrap_or_else(|| "unknown".into()),
        os_name: os
            .get("PRETTY_NAME")
            .cloned()
            .or_else(|| os.get("NAME").cloned()),
        os_id: os.get("ID").cloned(),
        os_version_id: os.get("VERSION_ID").cloned(),
        kernel: read_trimmed("/proc/sys/kernel/osrelease"),
        arch: std::env::consts::ARCH.to_string(),
        cpu_model: parse_cpu_model(&cpuinfo),
        cpu_cores: if cores > 0 {
            cores
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        },
        mem_total_kb,
        mem_avail_kb,
        vendor: read_trimmed("/sys/devices/virtual/dmi/id/sys_vendor"),
        product: read_trimmed("/sys/devices/virtual/dmi/id/product_name"),
        bios_version: read_trimmed("/sys/devices/virtual/dmi/id/bios_version"),
        uptime_secs: crate::read_text_capped(std::path::Path::new("/proc/uptime"), 64 * 1024)
            .map(|t| parse_uptime_secs(&t))
            .unwrap_or(0),
    }
}

impl DeviceSpecs {
    /// (label, value) lines for the About page, unknowns labelled.
    pub fn summary_lines(&self) -> Vec<(&'static str, String)> {
        let unknown = || "unknown".to_string();
        let opt = |v: &Option<String>, max: usize| match v {
            Some(s) if has_visible_alphanumeric(s) => bounded_render(s, max),
            _ => unknown(),
        };
        let device = match (&self.vendor, &self.product) {
            (Some(v), Some(p)) if has_visible_alphanumeric(v) && has_visible_alphanumeric(p) => {
                format!("{} {}", bounded_render(v, 128), bounded_render(p, 128))
            }
            (None, Some(p)) if has_visible_alphanumeric(p) => bounded_render(p, 128),
            (Some(v), None) if has_visible_alphanumeric(v) => bounded_render(v, 128),
            _ => unknown(),
        };
        vec![
            ("Device name", bounded_identity(&self.hostname, 128)),
            ("Device", device),
            (
                "Processor",
                match &self.cpu_model {
                    Some(m) if has_visible_alphanumeric(m) => {
                        format!("{} ({} cores)", bounded_render(m, 128), self.cpu_cores)
                    }
                    _ => format!("unknown ({} cores)", self.cpu_cores),
                },
            ),
            (
                "Installed RAM",
                if self.mem_total_kb > 0 {
                    format!(
                        "{} ({} available)",
                        human_kib(self.mem_total_kb),
                        human_kib(self.mem_avail_kb)
                    )
                } else {
                    unknown()
                },
            ),
            ("Operating system", opt(&self.os_name, 256)),
            ("Kernel", opt(&self.kernel, 128)),
            ("Architecture", bounded_identity(&self.arch, 64)),
            ("Firmware", opt(&self.bios_version, 128)),
            ("Uptime", format_uptime(self.uptime_secs)),
        ]
    }
}

// ---------- Update: channels, check (honest stub), restart ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UpdateChannel {
    Stable,
    Beta,
    Dev,
}

impl UpdateChannel {
    pub const ALL: [UpdateChannel; 3] = [
        UpdateChannel::Stable,
        UpdateChannel::Beta,
        UpdateChannel::Dev,
    ];
    pub fn label(self) -> &'static str {
        match self {
            UpdateChannel::Stable => "Stable",
            UpdateChannel::Beta => "Beta",
            UpdateChannel::Dev => "Dev",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            UpdateChannel::Stable => "stable",
            UpdateChannel::Beta => "beta",
            UpdateChannel::Dev => "dev",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        if !key_input_ok(s) {
            return None;
        }
        Self::ALL.iter().copied().find(|c| c.key() == s.trim())
    }
    pub fn description(self) -> &'static str {
        match self {
            UpdateChannel::Stable => "Tested releases only",
            UpdateChannel::Beta => "Pre-releases; expect rough edges",
            UpdateChannel::Dev => "Nightly builds; may break, for testing",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RestartPolicy {
    /// Never restart for updates without an explicit click.
    Manual,
    /// Notify, then restart at the scheduled time.
    Schedule,
    /// Notify only; the user restarts whenever.
    NotifyOnly,
}

impl RestartPolicy {
    pub const ALL: [RestartPolicy; 3] = [
        RestartPolicy::Manual,
        RestartPolicy::Schedule,
        RestartPolicy::NotifyOnly,
    ];
    pub fn label(self) -> &'static str {
        match self {
            RestartPolicy::Manual => "Manual",
            RestartPolicy::Schedule => "Scheduled",
            RestartPolicy::NotifyOnly => "Notify only",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            RestartPolicy::Manual => "manual",
            RestartPolicy::Schedule => "schedule",
            RestartPolicy::NotifyOnly => "notify_only",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        if !key_input_ok(s) {
            return None;
        }
        Self::ALL.iter().copied().find(|p| p.key() == s.trim())
    }
}

/// A check outcome. `Unavailable` is what the model-only entry
/// point produces, and what the real backend executor
/// (`check_for_updates_with`) produces when no source answered.
/// `Checked` only ever comes from that executor after the
/// *system* package manager actually answered. `Partial` is the
/// honest middle: only auxiliary sources (flatpak/snap) answered,
/// so their results are reported but the system itself was not
/// checked and `last_successful_check` is not stamped.
#[derive(Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    Unavailable {
        reason: String,
        attempted_at: i64,
    },
    Partial {
        sources: Vec<UpdateSourceResult>,
        total_updates: usize,
        /// Why the check is incomplete (which system manager(s)
        /// were tried and did not answer).
        reason: String,
        attempted_at: i64,
    },
    Checked {
        sources: Vec<UpdateSourceResult>,
        total_updates: usize,
        attempted_at: i64,
    },
}

pub const UPDATE_UNAVAILABLE_REASON: &str =
    "No update server or package-manager integration yet; nothing was checked";

#[derive(Clone, Debug, PartialEq)]
pub struct UpdateConfig {
    pub channel: UpdateChannel,
    /// Stored preferences until an update backend exists.
    pub auto_check: bool,
    pub auto_download: bool,
    pub check_interval_hours: u32,
    /// Local hours (0-23) during which no restart may happen.
    /// May wrap past midnight (e.g. 22 to 6).
    pub active_hours_start: u8,
    pub active_hours_end: u8,
    pub restart_policy: RestartPolicy,
    /// Unix seconds; only meaningful with `RestartPolicy::Schedule`.
    pub restart_at: Option<i64>,
    /// Unix seconds; checks/downloads paused until then.
    pub pause_until: Option<i64>,
    pub allow_on_metered: bool,
    pub last_check_attempt: Option<i64>,
    /// Never set by the stub: only a real backend may set this.
    pub last_successful_check: Option<i64>,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            channel: UpdateChannel::Stable,
            auto_check: true,
            auto_download: false,
            check_interval_hours: 24,
            active_hours_start: 8,
            active_hours_end: 22,
            restart_policy: RestartPolicy::NotifyOnly,
            restart_at: None,
            pause_until: None,
            allow_on_metered: false,
            last_check_attempt: None,
            last_successful_check: None,
        }
    }
}

impl UpdateConfig {
    pub fn active_hours_len(&self) -> u32 {
        (self.active_hours_end as i32 - self.active_hours_start as i32).rem_euclid(24) as u32
    }
    pub fn in_active_hours(&self, hour: u8) -> bool {
        let (s, e, h) = (
            self.active_hours_start % 24,
            self.active_hours_end % 24,
            hour % 24,
        );
        if s == e {
            false
        } else if s < e {
            (s..e).contains(&h)
        } else {
            h >= s || h < e
        }
    }
    pub fn validate(&self, now: i64) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        if self.active_hours_start > 23 || self.active_hours_end > 23 {
            errs.push(ValidationError::new(
                "update.active_hours",
                "active hours must be 0-23",
            ));
        } else if self.active_hours_len() == 0 || self.active_hours_len() > 18 {
            errs.push(ValidationError::new(
                "update.active_hours",
                "active hours must span 1-18 hours, leaving time to restart",
            ));
        }
        if !(1..=168).contains(&self.check_interval_hours) {
            errs.push(ValidationError::new(
                "update.check_interval_hours",
                "check interval must be 1-168 hours",
            ));
        }
        if self.auto_download && !self.auto_check {
            errs.push(ValidationError::new(
                "update.auto_download",
                "automatic download requires automatic checking",
            ));
        }
        if let Some(at) = self.restart_at {
            if self.restart_policy != RestartPolicy::Schedule {
                errs.push(ValidationError::new(
                    "update.restart_at",
                    "a restart time is set but the policy is not Scheduled",
                ));
            }
            if at <= now {
                errs.push(ValidationError::new(
                    "update.restart_at",
                    "scheduled restart must be in the future",
                ));
            } else if at > now.saturating_add(7 * 86_400) {
                errs.push(ValidationError::new(
                    "update.restart_at",
                    "scheduled restart must be within 7 days",
                ));
            }
        }
        if let Some(until) = self.pause_until {
            if until > now.saturating_add(35 * 86_400) {
                errs.push(ValidationError::new(
                    "update.pause_until",
                    "updates can be paused for at most 35 days",
                ));
            }
        }
        errs
    }

    /// Honest stub: records the attempt, reports unavailable, and
    /// never claims the system is up to date.
    pub fn check_for_updates(&mut self, now: i64) -> CheckOutcome {
        self.last_check_attempt = Some(now);
        CheckOutcome::Unavailable {
            reason: UPDATE_UNAVAILABLE_REASON.into(),
            attempted_at: now,
        }
    }
    pub fn status_line(&self) -> String {
        match (self.last_successful_check, self.last_check_attempt) {
            (Some(_), _) => {
                "Last check completed via the system package manager(s); see the check result for counts.".into()
            }
            (None, None) => "Never checked yet. Check now queries the system package manager(s).".into(),
            (None, Some(_)) => {
                format!("Last check attempt: {UPDATE_UNAVAILABLE_REASON}.")
            }
        }
    }
    pub fn pause_active(&self, now: i64) -> bool {
        self.pause_until.is_some_and(|u| u > now)
    }
    pub fn pause_updates(&mut self, now: i64, days: u32) -> Result<(), String> {
        if days == 0 || days > 35 {
            return Err("pause must be 1-35 days".into());
        }
        self.pause_until = Some(now.saturating_add(days as i64 * 86_400));
        Ok(())
    }
    pub fn resume_updates(&mut self) {
        self.pause_until = None;
    }
    pub fn schedule_restart(&mut self, now: i64, at: i64) -> Result<(), String> {
        if at <= now {
            return Err("restart time must be in the future".into());
        }
        if at > now.saturating_add(7 * 86_400) {
            return Err("restart must be scheduled within 7 days".into());
        }
        self.restart_policy = RestartPolicy::Schedule;
        self.restart_at = Some(at);
        Ok(())
    }
    pub fn cancel_restart(&mut self) {
        self.restart_at = None;
        if self.restart_policy == RestartPolicy::Schedule {
            self.restart_policy = RestartPolicy::NotifyOnly;
        }
    }
    pub fn restart_due(&self, now: i64) -> bool {
        self.restart_policy == RestartPolicy::Schedule
            && self.restart_at.is_some_and(|at| at <= now)
    }
    /// When the next automatic check would be due, if enabled and
    /// not paused. `None` means "not scheduled", not "checked".
    pub fn next_auto_check_due(&self, now: i64) -> Option<i64> {
        if !self.auto_check || self.pause_active(now) {
            return None;
        }
        let interval = self.check_interval_hours.clamp(1, 168) as i64 * 3600;
        Some(match self.last_check_attempt {
            None => now,
            Some(last) => last.saturating_add(interval).max(now),
        })
    }
}

// ---------- Recovery / reset plan ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResetScope {
    /// Only Crabby settings/config; the shell can apply this.
    CrabbySettings,
    /// Whole-system reset; no backend, plan only.
    System,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResetMode {
    KeepFiles,
    RemoveEverything,
}

#[derive(Clone, Default, PartialEq)]
pub struct RecoveryOptions {
    pub backup_confirmed: bool,
    /// Explicit "I accept losing data" instead of a backup.
    pub backup_waived: bool,
    /// Must be exactly `RESET` for RemoveEverything.
    pub confirm_phrase: String,
    pub plugged_in: bool,
}

#[derive(Clone, PartialEq)]
pub struct PlanStep {
    pub title: String,
    pub detail: String,
    pub destructive: bool,
}

#[derive(Clone, PartialEq)]
pub struct RecoveryPlan {
    pub scope: ResetScope,
    pub mode: ResetMode,
    pub steps: Vec<PlanStep>,
    pub warnings: Vec<String>,
    /// Why this plan cannot simply be run from the model, if so.
    pub execution_blocker: Option<String>,
}

fn step(title: &str, detail: &str, destructive: bool) -> PlanStep {
    PlanStep {
        title: title.into(),
        detail: detail.into(),
        destructive,
    }
}

/// Build a gated reset plan. Fails with every unmet gate listed;
/// never performs anything.
pub fn build_recovery_plan(
    scope: ResetScope,
    mode: ResetMode,
    opts: &RecoveryOptions,
) -> Result<RecoveryPlan, Vec<String>> {
    let mut gates = Vec::new();
    if scope == ResetScope::System {
        if !opts.backup_confirmed && !opts.backup_waived {
            gates.push(
                "confirm a backup exists, or explicitly waive it and accept data loss".into(),
            );
        }
        if !opts.plugged_in {
            gates.push("plug in power before a system reset".into());
        }
        if mode == ResetMode::RemoveEverything
            && !(opts.confirm_phrase.len() <= 64 && opts.confirm_phrase == "RESET")
        {
            gates.push("type RESET to confirm removing everything".into());
        }
    }
    if !gates.is_empty() {
        return Err(gates);
    }
    let (steps, warnings, blocker) = match (scope, mode) {
        (ResetScope::CrabbySettings, _) => (
            vec![
                step(
                    "Back up Crabby settings",
                    "Copy ~/.config/crabby aside with a timestamp",
                    false,
                ),
                step(
                    "Reset Crabby settings",
                    "Remove settings files; defaults return on next start",
                    true,
                ),
                step("Restart the shell", "Pick up the default settings", false),
            ],
            vec!["Only Crabby settings are affected; files and apps stay.".into()],
            None,
        ),
        (ResetScope::System, ResetMode::KeepFiles) => (
            vec![
                step("Verify backup", "Check the backup can be read", false),
                step(
                    "Reinstall the system",
                    "Fresh system image; user files are kept",
                    true,
                ),
                step(
                    "Reinstall apps",
                    "Apps and their settings do not survive",
                    true,
                ),
                step(
                    "Restore settings",
                    "Sign in and re-apply preferences",
                    false,
                ),
            ],
            vec![
                "Keeping files does not keep apps or app settings.".into(),
                "Encrypted home folders need their passphrase after reinstall.".into(),
            ],
            Some("No system reinstall backend yet; this is a plan, not an action".into()),
        ),
        (ResetScope::System, ResetMode::RemoveEverything) => (
            vec![
                step("Verify backup", "Check the backup can be read", false),
                step(
                    "Erase the disk",
                    "All files, apps and accounts are removed",
                    true,
                ),
                step("Reinstall the system", "Fresh system image", true),
                step(
                    "First-run setup",
                    "Create an account as on a new device",
                    false,
                ),
            ],
            vec![
                "This cannot be undone. Anything not backed up is gone.".into(),
                "Sign out of accounts first if the device changes hands.".into(),
            ],
            Some("No system reinstall backend yet; this is a plan, not an action".into()),
        ),
    };
    Ok(RecoveryPlan {
        scope,
        mode,
        steps,
        warnings,
        execution_blocker: blocker,
    })
}

impl RecoveryPlan {
    /// The model never wipes anything. Even the settings-only plan
    /// is handed back to the shell, which owns the files.
    pub fn execute(&self) -> Result<(), String> {
        Err(match &self.execution_blocker {
            Some(b) => bounded_render(b, 256),
            None => "Settings reset is applied by the shell, not the model".into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StartupOption {
    pub id: &'static str,
    pub label: &'static str,
    pub available: bool,
    pub reason: &'static str,
}

pub fn advanced_startup_options() -> Vec<StartupOption> {
    vec![
        StartupOption {
            id: "recovery.uefi",
            label: "UEFI firmware settings",
            available: false,
            reason: "Needs a privileged reboot helper; not wired yet",
        },
        StartupOption {
            id: "recovery.safe_mode",
            label: "Safe mode",
            available: false,
            reason: "No minimal-session boot target yet",
        },
        StartupOption {
            id: "recovery.restore_point",
            label: "System restore point",
            available: false,
            reason: "No snapshot backend yet; nothing is being snapshotted",
        },
    ]
}

/// Model-only entry point (no runner). The real backend is
/// `create_restore_point_with` (snapper/timeshift).
pub fn create_restore_point(_name: &str) -> Result<(), String> {
    Err("No snapshot backend in the model; no restore point was created".into())
}

// ---------- Remote desktop ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RemoteAuth {
    /// A person at the device must approve each session.
    Approval,
    Password,
    KeyOnly,
}

impl RemoteAuth {
    pub const ALL: [RemoteAuth; 3] = [
        RemoteAuth::Approval,
        RemoteAuth::Password,
        RemoteAuth::KeyOnly,
    ];
    pub fn label(self) -> &'static str {
        match self {
            RemoteAuth::Approval => "Ask me first",
            RemoteAuth::Password => "Password",
            RemoteAuth::KeyOnly => "Key only",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            RemoteAuth::Approval => "approval",
            RemoteAuth::Password => "password",
            RemoteAuth::KeyOnly => "key_only",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        if !key_input_ok(s) {
            return None;
        }
        Self::ALL.iter().copied().find(|a| a.key() == s.trim())
    }
}

#[derive(Clone, PartialEq)]
pub struct RemoteDesktopConfig {
    /// Stored preference only: no remote desktop server exists yet.
    pub enabled: bool,
    pub auth: RemoteAuth,
    pub require_approval: bool,
    pub allow_clipboard: bool,
    pub allow_file_transfer: bool,
    pub port: u16,
    pub session_timeout_mins: u32,
    pub allowed_users: Vec<String>,
}

impl Default for RemoteDesktopConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auth: RemoteAuth::Approval,
            require_approval: true,
            allow_clipboard: false,
            allow_file_transfer: false,
            port: 3389,
            session_timeout_mins: 30,
            allowed_users: Vec::new(),
        }
    }
}

pub fn valid_username(name: &str) -> bool {
    if name.is_empty() || name.len() > 32 {
        return false;
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

impl RemoteDesktopConfig {
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        if self.port < 1024 {
            errs.push(ValidationError::new(
                "remote.port",
                "port must be 1024-65535 (privileged ports are not allowed)",
            ));
        }
        if !(1..=480).contains(&self.session_timeout_mins) {
            errs.push(ValidationError::new(
                "remote.session_timeout_mins",
                "session timeout must be 1-480 minutes",
            ));
        }
        if self.enabled && self.allowed_users.is_empty() {
            errs.push(ValidationError::new(
                "remote.allowed_users",
                "name at least one allowed user before enabling remote desktop",
            ));
        }
        if self.enabled && !self.require_approval && self.allow_file_transfer {
            errs.push(ValidationError::new(
                "remote.allow_file_transfer",
                "unattended sessions may not transfer files; require approval first",
            ));
        }
        if self.auth == RemoteAuth::Approval && !self.require_approval {
            errs.push(ValidationError::new(
                "remote.require_approval",
                "\"Ask me first\" authentication requires approval to stay on",
            ));
        }
        for user in self.allowed_users.iter().take(MAX_ALLOWED_USERS) {
            if !valid_username(user) {
                errs.push(ValidationError::new(
                    "remote.allowed_users",
                    format!("invalid username: {}", bounded_render(user, 64)),
                ));
            }
        }
        if self.allowed_users.len() > MAX_ALLOWED_USERS {
            errs.push(ValidationError::new(
                "remote.allowed_users",
                "at most 16 allowed users",
            ));
        }
        errs
    }
    pub fn status_line(&self, something_listening: bool) -> String {
        if something_listening {
            format!(
                "Something already listens on port {} (not Crabby: no server yet)",
                self.port
            )
        } else if self.enabled {
            "Preference stored; no remote desktop server yet, so nothing is reachable".into()
        } else {
            "Off".into()
        }
    }
}

/// Is `port` in LISTEN state (0A) in `/proc/net/tcp{,6}` text?
pub fn parse_tcp_listening(text: &str, port: u16) -> bool {
    if text.len() > 16 * MAX_SCAN_BYTES {
        return false;
    }
    let want = format!(":{port:04X}");
    text.lines().skip(1).take(MAX_CONFIG_LINES).any(|line| {
        if line.len() > MAX_LINE_BYTES {
            return false;
        }
        let mut f = line.split_whitespace();
        let _sl = f.next();
        let local = f.next();
        let _rem = f.next();
        let state = f.next();
        local.is_some_and(|l| l.ends_with(&want)) && state == Some("0A")
    })
}

pub fn port_listening(port: u16) -> bool {
    ["/proc/net/tcp", "/proc/net/tcp6"].iter().any(|p| {
        crate::read_text_capped(std::path::Path::new(*p), 16 * 1024 * 1024)
            .is_some_and(|t| parse_tcp_listening(&t, port))
    })
}

// ---------- Clipboard ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClipboardSync {
    Off,
    Manual,
    Automatic,
}

impl ClipboardSync {
    pub const ALL: [ClipboardSync; 3] = [
        ClipboardSync::Off,
        ClipboardSync::Manual,
        ClipboardSync::Automatic,
    ];
    pub fn label(self) -> &'static str {
        match self {
            ClipboardSync::Off => "Off",
            ClipboardSync::Manual => "Manual",
            ClipboardSync::Automatic => "Automatic",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            ClipboardSync::Off => "off",
            ClipboardSync::Manual => "manual",
            ClipboardSync::Automatic => "automatic",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        if !key_input_ok(s) {
            return None;
        }
        Self::ALL.iter().copied().find(|m| m.key() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClipboardConfig {
    pub history_enabled: bool,
    /// Stored preference: no sync backend exists yet.
    pub sync: ClipboardSync,
    pub max_items: usize,
    pub max_item_kb: usize,
    /// 0 = keep until the item cap evicts; otherwise days.
    pub retention_days: u32,
    pub clear_on_lock: bool,
    /// Heuristic filter; see `looks_sensitive`. Not a guarantee.
    pub exclude_sensitive: bool,
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            history_enabled: true,
            sync: ClipboardSync::Off,
            max_items: 30,
            max_item_kb: 64,
            retention_days: 0,
            clear_on_lock: false,
            exclude_sensitive: true,
        }
    }
}

/// Conservative heuristic for content that should not sit in a
/// clipboard history. Deliberately narrow (private keys, bearer
/// tokens, password assignments) to avoid eating normal text.
pub fn looks_sensitive(text: &str) -> bool {
    // Judged by length before any lowercasing/cloning; an
    // over-long clipboard payload fails closed.
    if text.len() > MAX_SCAN_BYTES {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("-----begin") && lower.contains("private key-----") {
        return true;
    }
    // Same credential judgement as the audit sink (encoded,
    // invisible-joined, split-word, bearer/basic, and URL
    // userinfo shapes judge like their literal twins), while
    // benign prose naming the topic stays exact. The scan is
    // chunked so a secret past the first bounded window of a
    // large benign payload is still judged.
    let mut start = 0usize;
    while start < text.len() {
        let mut end = (start + 4096).min(text.len());
        while end < text.len() && !text.is_char_boundary(end) {
            end += 1;
        }
        // Overlap windows so a key split across a boundary
        // still judges in the next window.
        let window = &text[start..end];
        if bounded_detail(window, 4096).contains("[redacted]") {
            return true;
        }
        if end >= text.len() {
            break;
        }
        start = end.saturating_sub(512);
        while start < text.len() && !text.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreDecision {
    Store,
    Reject(&'static str),
}

impl ClipboardConfig {
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        if !(1..=200).contains(&self.max_items) {
            errs.push(ValidationError::new(
                "clipboard.max_items",
                "history must keep 1-200 items",
            ));
        }
        if !(1..=1024).contains(&self.max_item_kb) {
            errs.push(ValidationError::new(
                "clipboard.max_item_kb",
                "item size cap must be 1-1024 KiB",
            ));
        }
        if self.retention_days > 365 {
            errs.push(ValidationError::new(
                "clipboard.retention_days",
                "retention must be 0 (until evicted) to 365 days",
            ));
        }
        if !self.history_enabled && self.sync == ClipboardSync::Automatic {
            errs.push(ValidationError::new(
                "clipboard.sync",
                "automatic sync needs clipboard history on",
            ));
        }
        errs
    }
    pub fn should_store(&self, text: &str) -> StoreDecision {
        if !self.history_enabled {
            return StoreDecision::Reject("history is off");
        }
        // Length judged before trimming/scanning; a forged
        // item cap cannot overflow or widen the bound.
        let cap = self.max_item_kb.clamp(1, 1024) * 1024;
        if text.len() > cap {
            return StoreDecision::Reject("larger than the item size cap");
        }
        if text.trim().is_empty() {
            return StoreDecision::Reject("empty");
        }
        if self.exclude_sensitive && looks_sensitive(text) {
            return StoreDecision::Reject("looks like a secret");
        }
        StoreDecision::Store
    }
}

// ---------- Multitasking ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AltTabScope {
    AllDesktops,
    CurrentDesktop,
}

impl AltTabScope {
    pub const ALL: [AltTabScope; 2] = [AltTabScope::AllDesktops, AltTabScope::CurrentDesktop];
    pub fn label(self) -> &'static str {
        match self {
            AltTabScope::AllDesktops => "All desktops",
            AltTabScope::CurrentDesktop => "Current desktop",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            AltTabScope::AllDesktops => "all",
            AltTabScope::CurrentDesktop => "current",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        if !key_input_ok(s) {
            return None;
        }
        Self::ALL.iter().copied().find(|a| a.key() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MultitaskingConfig {
    /// Stored preferences until the compositor applies them.
    pub snap_windows: bool,
    pub snap_assist: bool,
    pub alt_tab_scope: AltTabScope,
    pub virtual_desktops: u32,
    pub show_task_view: bool,
    pub titlebar_shake_minimize: bool,
}

impl Default for MultitaskingConfig {
    fn default() -> Self {
        Self {
            snap_windows: true,
            snap_assist: true,
            alt_tab_scope: AltTabScope::AllDesktops,
            virtual_desktops: 4,
            show_task_view: true,
            titlebar_shake_minimize: false,
        }
    }
}

impl MultitaskingConfig {
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        if !(1..=16).contains(&self.virtual_desktops) {
            errs.push(ValidationError::new(
                "multitasking.virtual_desktops",
                "virtual desktops must be 1-16",
            ));
        }
        if self.snap_assist && !self.snap_windows {
            errs.push(ValidationError::new(
                "multitasking.snap_assist",
                "snap assist needs window snapping on",
            ));
        }
        errs
    }
}

/// Cross-links from Multitasking to the pages that own the rest of
/// the behaviour. Ids match the existing settings row ids where
/// they exist, so the shell can navigate without a mapping table.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SettingsLink {
    pub id: &'static str,
    pub label: &'static str,
    pub desc: &'static str,
    pub target_section: &'static str,
}

pub fn multitasking_links() -> Vec<SettingsLink> {
    vec![
        SettingsLink {
            id: "multitasking.link.display",
            label: "Display scaling and resolution",
            desc: "Snap layouts follow the display scale",
            target_section: "Display",
        },
        SettingsLink {
            id: "multitasking.link.notifications",
            label: "Notifications",
            desc: "Banners while you switch between windows",
            target_section: "Notifications",
        },
        SettingsLink {
            id: "multitasking.link.focus",
            label: "Focus",
            desc: "Quiet hours across virtual desktops",
            target_section: "Focus",
        },
        SettingsLink {
            id: "multitasking.link.accessibility",
            label: "Accessibility",
            desc: "Keyboard alternatives to drag-to-snap",
            target_section: "Accessibility",
        },
    ]
}

// ---------- Agent actions, permissions, audit ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActionCategory {
    ReadFiles,
    WriteFiles,
    DeleteFiles,
    RunCommands,
    Network,
    SendMessages,
    SpendMoney,
    ChangeSettings,
    InstallSoftware,
}

impl ActionCategory {
    pub const ALL: [ActionCategory; 9] = [
        ActionCategory::ReadFiles,
        ActionCategory::WriteFiles,
        ActionCategory::DeleteFiles,
        ActionCategory::RunCommands,
        ActionCategory::Network,
        ActionCategory::SendMessages,
        ActionCategory::SpendMoney,
        ActionCategory::ChangeSettings,
        ActionCategory::InstallSoftware,
    ];
    pub fn label(self) -> &'static str {
        match self {
            ActionCategory::ReadFiles => "Read files",
            ActionCategory::WriteFiles => "Write files",
            ActionCategory::DeleteFiles => "Delete files",
            ActionCategory::RunCommands => "Run commands",
            ActionCategory::Network => "Network access",
            ActionCategory::SendMessages => "Send messages",
            ActionCategory::SpendMoney => "Spend money",
            ActionCategory::ChangeSettings => "Change settings",
            ActionCategory::InstallSoftware => "Install software",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            ActionCategory::ReadFiles => "read_files",
            ActionCategory::WriteFiles => "write_files",
            ActionCategory::DeleteFiles => "delete_files",
            ActionCategory::RunCommands => "run_commands",
            ActionCategory::Network => "network",
            ActionCategory::SendMessages => "send_messages",
            ActionCategory::SpendMoney => "spend_money",
            ActionCategory::ChangeSettings => "change_settings",
            ActionCategory::InstallSoftware => "install_software",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        if !key_input_ok(s) {
            return None;
        }
        Self::ALL.iter().copied().find(|c| c.key() == s.trim())
    }
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }
    /// Categories that may never run without asking, whatever the
    /// stored config says.
    pub fn always_ask(self) -> bool {
        matches!(
            self,
            ActionCategory::SpendMoney | ActionCategory::DeleteFiles
        )
    }
    fn default_permission(self) -> Permission {
        match self {
            ActionCategory::ReadFiles => Permission::Allow,
            ActionCategory::Network => Permission::Ask,
            _ => Permission::Ask,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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
    pub fn key(self) -> &'static str {
        match self {
            Permission::Deny => "deny",
            Permission::Ask => "ask",
            Permission::Allow => "allow",
        }
    }
    pub fn from_key(s: &str) -> Option<Self> {
        if !key_input_ok(s) {
            return None;
        }
        Self::ALL.iter().copied().find(|p| p.key() == s.trim())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AgentConfig {
    pub enabled: bool,
    permissions: [Permission; 9],
}

impl Default for AgentConfig {
    fn default() -> Self {
        let mut permissions = [Permission::Ask; 9];
        for cat in ActionCategory::ALL {
            permissions[cat.index()] = cat.default_permission();
        }
        Self {
            enabled: false,
            permissions,
        }
    }
}

impl AgentConfig {
    pub fn permission(&self, cat: ActionCategory) -> Permission {
        self.permissions[cat.index()]
    }
    /// Guardrail: always-ask categories refuse `Allow`.
    pub fn set_permission(&mut self, cat: ActionCategory, perm: Permission) -> Result<(), String> {
        if perm == Permission::Allow && cat.always_ask() {
            return Err(format!(
                "{} always asks first; it cannot be set to Allow",
                cat.label()
            ));
        }
        self.permissions[cat.index()] = perm;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditConfig {
    pub enabled: bool,
    pub retention_days: u32,
    pub max_entries: usize,
    /// Locked on: audit text is secret-redacted before storage.
    pub redact_secrets: bool,
    /// Prompt text is more sensitive than action summaries; off by
    /// default and never required for the audit trail to work.
    pub log_prompts: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 90,
            max_entries: 10_000,
            redact_secrets: true,
            log_prompts: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentSettings {
    pub agent: AgentConfig,
    pub audit: AuditConfig,
}

impl AgentSettings {
    pub fn validate(&self) -> Vec<ValidationError> {
        let mut errs = Vec::new();
        for cat in ActionCategory::ALL {
            if cat.always_ask() && self.agent.permission(cat) == Permission::Allow {
                errs.push(ValidationError::new(
                    "agent.permissions",
                    format!("{} cannot be Allow; it always asks first", cat.label()),
                ));
            }
        }
        if self.agent.enabled && !self.audit.enabled {
            errs.push(ValidationError::new(
                "audit.enabled",
                "audit logging cannot be off while the agent is enabled",
            ));
        }
        if !self.audit.redact_secrets {
            errs.push(ValidationError::new(
                "audit.redact_secrets",
                "secret redaction is always on",
            ));
        }
        if !(7..=3650).contains(&self.audit.retention_days) {
            errs.push(ValidationError::new(
                "audit.retention_days",
                "audit retention must be 7-3650 days",
            ));
        }
        if !(100..=1_000_000).contains(&self.audit.max_entries) {
            errs.push(ValidationError::new(
                "audit.max_entries",
                "audit log must keep 100-1000000 entries",
            ));
        }
        if self.agent.permission(ActionCategory::RunCommands) == Permission::Allow
            && !self.audit.enabled
        {
            errs.push(ValidationError::new(
                "agent.permissions",
                "unattended command execution requires audit logging",
            ));
        }
        errs
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Allow,
    AskUser,
    Deny,
}

/// The one place permission policy is decided. Master switch off
/// denies everything; destructive actions escalate Allow to Ask;
/// always-ask categories ask even if config was hand-edited.
pub fn decide(settings: &AgentSettings, cat: ActionCategory, destructive: bool) -> Decision {
    if !settings.agent.enabled {
        return Decision::Deny;
    }
    // Fail closed on the audit invariants validate() reports
    // (proof28, mirroring settings_apps::AgentPolicy::decide):
    // a forged struct must not Allow with no audit trail, no
    // redaction, or an audit log configured to retain nothing.
    if !settings.audit.enabled
        || !settings.audit.redact_secrets
        || !(7..=3650).contains(&settings.audit.retention_days)
        || !(100..=1_000_000).contains(&settings.audit.max_entries)
    {
        return Decision::Deny;
    }
    match settings.agent.permission(cat) {
        Permission::Deny => Decision::Deny,
        Permission::Ask => Decision::AskUser,
        Permission::Allow => {
            if destructive || cat.always_ask() {
                Decision::AskUser
            } else {
                Decision::Allow
            }
        }
    }
}

/// Mask credential-looking values in free text before it is stored
/// or shown: `key=value`, `key: value`, and `Bearer <token>`.
pub fn redact_secrets(text: &str) -> String {
    // One credential judgement class with the audit sink:
    // assignments (glued, spaced, split-word, encoded,
    // invisible-joined), bearer/basic markers, and URL
    // userinfo redact whole; benign prose naming the topic
    // (password policy, token count, secretary assignments)
    // stays exact. Floods render as a bounded redacted head
    // with true length and tail hash, judged before cloning.
    if text.len() > MAX_FIELD_BYTES {
        let head = bounded_detail(text, 512);
        return format!(
            "{head}...({} bytes, {:016x})",
            text.len(),
            tail_hash(text.as_bytes())
        );
    }
    bounded_detail(text, MAX_FIELD_BYTES)
}

#[derive(Clone, PartialEq)]
pub struct AuditEntry {
    pub unix: i64,
    pub category: ActionCategory,
    pub summary: String,
    pub decision: Decision,
    pub outcome: String,
}

#[derive(Clone, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    /// Record an action. Summary and outcome are credential-
    /// redacted and bounded unconditionally at the gate, so no
    /// later sink (text, Debug) can flood or leak; the log is
    /// capped oldest-first at `max_entries`, itself clamped so
    /// a forged cap cannot widen retention without bound.
    pub fn record(
        &mut self,
        unix: i64,
        category: ActionCategory,
        summary: &str,
        decision: Decision,
        outcome: &str,
        max_entries: usize,
    ) {
        self.entries.push(AuditEntry {
            unix,
            category,
            summary: bounded_detail(summary, 256),
            decision,
            outcome: bounded_detail(outcome, 256),
        });
        let cap = max_entries.clamp(1, MAX_AUDIT_ENTRIES);
        if self.entries.len() > cap {
            let drop = self.entries.len() - cap;
            self.entries.drain(..drop);
        }
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// Drop entries older than the retention window. Returns count.
    pub fn prune(&mut self, now: i64, retention_days: u32) -> usize {
        let cutoff = now.saturating_sub(i64::from(retention_days).saturating_mul(86_400));
        let before = self.entries.len();
        self.entries.retain(|e| e.unix >= cutoff);
        before - self.entries.len()
    }
    pub fn to_text(&self) -> String {
        // Bounded render: at most the newest capped window,
        // each field re-judged so a forged entry cannot flood
        // or leak through text either.
        let skip = self.entries.len().saturating_sub(MAX_AUDIT_ENTRIES);
        let mut lines: Vec<String> = self
            .entries
            .iter()
            .skip(skip)
            .map(|e| {
                format!(
                    "{} {:?} {:?} {} -> {}",
                    e.unix,
                    e.category,
                    e.decision,
                    bounded_detail(&e.summary, 256),
                    bounded_detail(&e.outcome, 256)
                )
            })
            .collect();
        if skip > 0 {
            lines.insert(0, format!("...({skip} older entries omitted)"));
        }
        lines.join("\n")
    }
}

// ---------- aggregate settings + config text ----------

#[derive(Clone, Default, PartialEq)]
pub struct SystemUpdateSettings {
    pub update: UpdateConfig,
    pub remote: RemoteDesktopConfig,
    pub clipboard: ClipboardConfig,
    pub multitasking: MultitaskingConfig,
    pub agent: AgentSettings,
}

impl SystemUpdateSettings {
    pub fn validate(&self, now: i64) -> Vec<ValidationError> {
        let mut errs = self.update.validate(now);
        errs.extend(self.remote.validate());
        errs.extend(self.clipboard.validate());
        errs.extend(self.multitasking.validate());
        errs.extend(self.agent.validate());
        errs.truncate(MAX_VALIDATION_ISSUES);
        errs
    }

    /// Repair hand-edited values into a safe state (used on load):
    /// clamp ranges, dedupe users, force the guardrails back on.
    /// A forged user list is judged by count before scanning or
    /// sorting it.
    pub fn sanitized(mut self) -> Self {
        self.update.active_hours_start %= 24;
        self.update.active_hours_end %= 24;
        if self.update.active_hours_len() == 0 || self.update.active_hours_len() > 18 {
            self.update.active_hours_start = 8;
            self.update.active_hours_end = 22;
        }
        self.update.check_interval_hours = self.update.check_interval_hours.clamp(1, 168);
        if !self.update.auto_check {
            self.update.auto_download = false;
        }
        self.remote.port = self.remote.port.max(1024);
        self.remote.session_timeout_mins = self.remote.session_timeout_mins.clamp(1, 480);
        self.remote.allowed_users.truncate(4096);
        self.remote.allowed_users.retain(|u| valid_username(u));
        self.remote.allowed_users.sort();
        self.remote.allowed_users.dedup();
        self.remote.allowed_users.truncate(MAX_ALLOWED_USERS);
        if self.remote.allowed_users.is_empty() {
            self.remote.enabled = false;
        }
        if self.remote.auth == RemoteAuth::Approval {
            self.remote.require_approval = true;
        }
        if !self.remote.require_approval {
            self.remote.allow_file_transfer = false;
        }
        self.clipboard.max_items = self.clipboard.max_items.clamp(1, 200);
        self.clipboard.max_item_kb = self.clipboard.max_item_kb.clamp(1, 1024);
        self.clipboard.retention_days = self.clipboard.retention_days.min(365);
        if !self.clipboard.history_enabled && self.clipboard.sync == ClipboardSync::Automatic {
            self.clipboard.sync = ClipboardSync::Manual;
        }
        self.multitasking.virtual_desktops = self.multitasking.virtual_desktops.clamp(1, 16);
        if !self.multitasking.snap_windows {
            self.multitasking.snap_assist = false;
        }
        for cat in ActionCategory::ALL {
            if cat.always_ask() && self.agent.agent.permission(cat) == Permission::Allow {
                let _ = self.agent.agent.set_permission(cat, Permission::Ask);
            }
        }
        if self.agent.agent.enabled {
            self.agent.audit.enabled = true;
        }
        self.agent.audit.redact_secrets = true;
        self.agent.audit.retention_days = self.agent.audit.retention_days.clamp(7, 3650);
        self.agent.audit.max_entries = self.agent.audit.max_entries.clamp(100, 1_000_000);
        self
    }

    /// Serializer output is bounded and reparses to the
    /// sanitized persisted settings (runtime scheduling state
    /// is intentionally not persisted): forged fields are
    /// clamped/downgraded
    /// exactly as `sanitized()` would, and only valid usernames
    /// are emitted, so no forged value can inject a second
    /// config line or grant what the struct itself could not.
    pub fn to_config_text(&self) -> String {
        let u = &self.update;
        let r = &self.remote;
        let c = &self.clipboard;
        let m = &self.multitasking;
        let mut users: Vec<&str> = Vec::new();
        for user in r.allowed_users.iter().take(4096) {
            if valid_username(user) && !users.contains(&user.as_str()) {
                users.push(user.as_str());
                if users.len() >= MAX_ALLOWED_USERS {
                    break;
                }
            }
        }
        users.sort_unstable();
        let (active_start, active_end) = {
            let (s, e) = (u.active_hours_start % 24, u.active_hours_end % 24);
            let len = (e as i32 - s as i32).rem_euclid(24);
            if len == 0 || len > 18 {
                (8, 22)
            } else {
                (s, e)
            }
        };
        let require_approval = r.require_approval || r.auth == RemoteAuth::Approval;
        let sync = if !c.history_enabled && c.sync == ClipboardSync::Automatic {
            ClipboardSync::Manual
        } else {
            c.sync
        };
        let mut s = format!(
            "# Crabby System/Update settings (stored preferences; see module docs)\n\
             update.channel={}\nupdate.auto_check={}\nupdate.auto_download={}\n\
             update.check_interval_hours={}\nupdate.active_hours_start={}\n\
             update.active_hours_end={}\nupdate.restart_policy={}\n\
             update.allow_on_metered={}\n\
             remote.enabled={}\nremote.auth={}\nremote.require_approval={}\n\
             remote.allow_clipboard={}\nremote.allow_file_transfer={}\n\
             remote.port={}\nremote.session_timeout_mins={}\nremote.allowed_users={}\n\
             clipboard.history_enabled={}\nclipboard.sync={}\nclipboard.max_items={}\n\
             clipboard.max_item_kb={}\nclipboard.retention_days={}\n\
             clipboard.clear_on_lock={}\nclipboard.exclude_sensitive={}\n\
             multitasking.snap_windows={}\nmultitasking.snap_assist={}\n\
             multitasking.alt_tab_scope={}\nmultitasking.virtual_desktops={}\n\
             multitasking.show_task_view={}\nmultitasking.titlebar_shake_minimize={}\n\
             agent.enabled={}\naudit.enabled={}\naudit.retention_days={}\n\
             audit.max_entries={}\naudit.log_prompts={}\n",
            u.channel.key(),
            u.auto_check,
            u.auto_download && u.auto_check,
            u.check_interval_hours.clamp(1, 168),
            active_start,
            active_end,
            u.restart_policy.key(),
            u.allow_on_metered,
            r.enabled && !users.is_empty(),
            r.auth.key(),
            require_approval,
            r.allow_clipboard,
            r.allow_file_transfer && require_approval,
            r.port.max(1024),
            r.session_timeout_mins.clamp(1, 480),
            users.join(","),
            c.history_enabled,
            sync.key(),
            c.max_items.clamp(1, 200),
            c.max_item_kb.clamp(1, 1024),
            c.retention_days.min(365),
            c.clear_on_lock,
            c.exclude_sensitive,
            m.snap_windows,
            m.snap_assist && m.snap_windows,
            m.alt_tab_scope.key(),
            m.virtual_desktops.clamp(1, 16),
            m.show_task_view,
            m.titlebar_shake_minimize,
            self.agent.agent.enabled,
            self.agent.audit.enabled || self.agent.agent.enabled,
            self.agent.audit.retention_days.clamp(7, 3650),
            self.agent.audit.max_entries.clamp(100, 1_000_000),
            self.agent.audit.log_prompts,
        );
        // Runtime scheduling state (restart_at / pause_until /
        // last checks) is intentionally not persisted here.
        for cat in ActionCategory::ALL {
            let perm = self.agent.agent.permission(cat);
            let perm = if cat.always_ask() && perm == Permission::Allow {
                Permission::Ask
            } else {
                perm
            };
            s.push_str(&format!("agent.perm.{}={}\n", cat.key(), perm.key()));
        }
        s
    }

    /// Parse config text. Restrictive keys judge by folded
    /// identity (case/separator/fullwidth/combining/invisible/
    /// confusable respellings are the same key): a respelled
    /// key can restrict but never grant, a wrong-typed
    /// restrictive value fails closed, and duplicate keys merge
    /// most-restrictive, so an appended duplicate can never
    /// widen agent, remote, clipboard, or update access.
    /// Floods are judged by total/line/key length and an
    /// aggregate excess-scan budget before folding or cloning;
    /// exhausting a budget resets to the restrictive posture
    /// rather than shielding a later key. Warnings are bounded
    /// in count and echo. The result is sanitized.
    pub fn from_config_text(text: &str) -> (Self, Vec<String>) {
        let mut s = Self::default();
        let mut warnings: Vec<String> = Vec::new();
        if text.len() > MAX_CONFIG_BYTES {
            restrictive_reset(&mut s);
            push_warning(
                &mut warnings,
                "config too large; restrictive defaults applied".into(),
            );
            return (s.sanitized(), warnings);
        }
        let mut seen: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
        let mut excess_budget = MAX_CONFIG_EXCESS_SCAN_BYTES;
        for (idx, line) in text.lines().enumerate() {
            if idx >= MAX_CONFIG_LINES {
                restrictive_reset(&mut s);
                push_warning(
                    &mut warnings,
                    "too many config lines; restrictive defaults applied".into(),
                );
                break;
            }
            let excess = line.len().saturating_sub(128);
            if excess > excess_budget {
                restrictive_reset(&mut s);
                push_warning(
                    &mut warnings,
                    "config scan budget exhausted; restrictive defaults applied".into(),
                );
                break;
            }
            excess_budget -= excess;
            if line.len() > MAX_CONFIG_LINE_BYTES {
                // A known key with a flooded value still judges
                // fail-closed; anything else is inert. The key
                // candidate is bounded before folding.
                let mut head_end = MAX_CONFIG_KEY_BYTES.min(line.len());
                while head_end > 0 && !line.is_char_boundary(head_end) {
                    head_end -= 1;
                }
                let head = &line[..head_end];
                if head.trim_start().starts_with('#') {
                    continue;
                }
                if let Some(eq) = head.find('=') {
                    let raw_key = head[..eq].trim();
                    if raw_key.len() <= MAX_CONFIG_KEY_BYTES {
                        if let Some(canon) = canonical_system_update_key(raw_key) {
                            apply_system_update_key(
                                &mut s,
                                &mut seen,
                                canon,
                                raw_key == canon,
                                None,
                                &mut warnings,
                                idx + 1,
                            );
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
                push_warning(
                    &mut warnings,
                    format!(
                        "line {}: not key=value: {}",
                        idx + 1,
                        bounded_render(line, 128)
                    ),
                );
                continue;
            };
            let (raw_key, value) = (raw_key.trim(), raw_value.trim());
            if raw_key.len() > MAX_CONFIG_KEY_BYTES {
                // Identity cannot be judged within bound: reset
                // restrictive rather than let dropped material
                // shield or smuggle a restrictive key.
                restrictive_reset(&mut s);
                push_warning(
                    &mut warnings,
                    format!(
                        "line {}: key too long; restrictive defaults applied",
                        idx + 1
                    ),
                );
                break;
            }
            let Some(canon) = canonical_system_update_key(raw_key) else {
                push_warning(
                    &mut warnings,
                    format!(
                        "line {}: unknown key {}",
                        idx + 1,
                        bounded_render(raw_key, 128)
                    ),
                );
                continue;
            };
            let value = (value.len() <= MAX_FIELD_BYTES).then_some(value);
            apply_system_update_key(
                &mut s,
                &mut seen,
                canon,
                raw_key == canon,
                value,
                &mut warnings,
                idx + 1,
            );
        }
        (s.sanitized(), warnings)
    }
}

fn push_warning(warnings: &mut Vec<String>, message: String) {
    if warnings.len() < MAX_VALIDATION_ISSUES - 1 {
        warnings.push(message);
    } else if warnings.len() == MAX_VALIDATION_ISSUES - 1 {
        warnings.push("further config warnings omitted".into());
    }
}

/// Whole-state restrictive posture for flood resets: nothing
/// permissive parsed before the flood stays standing.
fn restrictive_reset(s: &mut SystemUpdateSettings) {
    *s = SystemUpdateSettings::default();
    s.update.channel = UpdateChannel::Stable;
    s.update.auto_check = false;
    s.update.auto_download = false;
    s.update.restart_policy = RestartPolicy::Manual;
    s.update.allow_on_metered = false;
    s.remote.enabled = false;
    s.remote.auth = RemoteAuth::Approval;
    s.remote.require_approval = true;
    s.remote.allow_clipboard = false;
    s.remote.allow_file_transfer = false;
    s.remote.allowed_users.clear();
    s.clipboard.history_enabled = false;
    s.clipboard.sync = ClipboardSync::Off;
    s.clipboard.clear_on_lock = true;
    s.clipboard.exclude_sensitive = true;
    s.multitasking.snap_windows = false;
    s.multitasking.snap_assist = false;
    s.multitasking.alt_tab_scope = AltTabScope::CurrentDesktop;
    s.multitasking.show_task_view = false;
    s.multitasking.titlebar_shake_minimize = false;
    s.agent.agent.enabled = false;
    for cat in ActionCategory::ALL {
        let _ = s.agent.agent.set_permission(cat, Permission::Deny);
    }
    s.agent.audit.enabled = true;
    s.agent.audit.redact_secrets = true;
    s.agent.audit.log_prompts = false;
}

/// Folded identity -> canonical key. Caller bounds the raw key
/// length before folding.
fn canonical_system_update_key(raw_key: &str) -> Option<&'static str> {
    let folded = fold_config_key(raw_key);
    if folded.len() > 40 {
        return None;
    }
    Some(match folded.as_str() {
        "updatechannel" => "update.channel",
        "updateautocheck" => "update.auto_check",
        "updateautodownload" => "update.auto_download",
        "updatecheckintervalhours" => "update.check_interval_hours",
        "updateactivehoursstart" => "update.active_hours_start",
        "updateactivehoursend" => "update.active_hours_end",
        "updaterestartpolicy" => "update.restart_policy",
        "updateallowonmetered" => "update.allow_on_metered",
        "remoteenabled" => "remote.enabled",
        "remoteauth" => "remote.auth",
        "remoterequireapproval" => "remote.require_approval",
        "remoteallowclipboard" => "remote.allow_clipboard",
        "remoteallowfiletransfer" => "remote.allow_file_transfer",
        "remoteport" => "remote.port",
        "remotesessiontimeoutmins" => "remote.session_timeout_mins",
        "remoteallowedusers" => "remote.allowed_users",
        "clipboardhistoryenabled" => "clipboard.history_enabled",
        "clipboardsync" => "clipboard.sync",
        "clipboardmaxitems" => "clipboard.max_items",
        "clipboardmaxitemkb" => "clipboard.max_item_kb",
        "clipboardretentiondays" => "clipboard.retention_days",
        "clipboardclearonlock" => "clipboard.clear_on_lock",
        "clipboardexcludesensitive" => "clipboard.exclude_sensitive",
        "multitaskingsnapwindows" => "multitasking.snap_windows",
        "multitaskingsnapassist" => "multitasking.snap_assist",
        "multitaskingalttabscope" => "multitasking.alt_tab_scope",
        "multitaskingvirtualdesktops" => "multitasking.virtual_desktops",
        "multitaskingshowtaskview" => "multitasking.show_task_view",
        "multitaskingtitlebarshakeminimize" => "multitasking.titlebar_shake_minimize",
        "agentenabled" => "agent.enabled",
        "auditenabled" => "audit.enabled",
        "auditretentiondays" => "audit.retention_days",
        "auditmaxentries" => "audit.max_entries",
        "auditlogprompts" => "audit.log_prompts",
        "agentpermreadfiles" => "agent.perm.read_files",
        "agentpermwritefiles" => "agent.perm.write_files",
        "agentpermdeletefiles" => "agent.perm.delete_files",
        "agentpermruncommands" => "agent.perm.run_commands",
        "agentpermnetwork" => "agent.perm.network",
        "agentpermsendmessages" => "agent.perm.send_messages",
        "agentpermspendmoney" => "agent.perm.spend_money",
        "agentpermchangesettings" => "agent.perm.change_settings",
        "agentperminstallsoftware" => "agent.perm.install_software",
        _ => return None,
    })
}

/// Apply one judged config key. `exact` is the canonical
/// spelling; a respelled key or a wrong-typed/flooded value
/// (`value: None`) yields the restrictive candidate.
/// Duplicates merge most-restrictive; ordinary preferences
/// (active hours, port) keep the first judged value, so a
/// variant or wrong-typed first line cannot be flipped back.
fn apply_system_update_key(
    s: &mut SystemUpdateSettings,
    seen: &mut std::collections::HashSet<&'static str>,
    canon: &'static str,
    exact: bool,
    value: Option<&str>,
    warnings: &mut Vec<String>,
    lineno: usize,
) {
    let first = seen.insert(canon);
    if !exact {
        push_warning(
            warnings,
            format!("line {lineno}: variant key judged as {canon}; restrictive value applied"),
        );
    }
    if !first {
        push_warning(
            warnings,
            format!("line {lineno}: duplicate key {canon}; most-restrictive value kept"),
        );
    }
    let mut bad = false;
    let bool_of = |v: Option<&str>| -> Option<bool> {
        let v = v?;
        if v.len() > 16 {
            return None;
        }
        match v {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    };
    let uint_of = |v: Option<&str>| -> Option<u64> {
        let v = v?;
        if v.is_empty() || v.len() > 20 || !v.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        v.parse::<u64>().ok()
    };
    // Boolean keys: restrictive value + merge direction.
    macro_rules! bool_key {
        ($field:expr, $restrictive:expr) => {{
            let parsed = if exact { bool_of(value) } else { None };
            if exact && parsed.is_none() {
                bad = true;
            }
            let candidate = parsed.unwrap_or($restrictive);
            $field = if first {
                candidate
            } else if $restrictive {
                $field || candidate
            } else {
                $field && candidate
            };
        }};
    }
    // Numeric keys merging toward the restrictive extreme.
    macro_rules! num_key {
        ($field:expr, $ty:ty, $restrictive:expr, $merge:expr) => {{
            let parsed = if exact {
                uint_of(value).and_then(|n| <$ty>::try_from(n).ok())
            } else {
                None
            };
            if exact && parsed.is_none() {
                bad = true;
            }
            let candidate: $ty = parsed.unwrap_or($restrictive);
            $field = if first {
                candidate
            } else {
                let merge: fn($ty, $ty) -> $ty = $merge;
                merge($field, candidate)
            };
        }};
    }
    match canon {
        "update.auto_check" => bool_key!(s.update.auto_check, false),
        "update.auto_download" => bool_key!(s.update.auto_download, false),
        "update.allow_on_metered" => bool_key!(s.update.allow_on_metered, false),
        "remote.enabled" => bool_key!(s.remote.enabled, false),
        "remote.require_approval" => bool_key!(s.remote.require_approval, true),
        "remote.allow_clipboard" => bool_key!(s.remote.allow_clipboard, false),
        "remote.allow_file_transfer" => bool_key!(s.remote.allow_file_transfer, false),
        "clipboard.history_enabled" => bool_key!(s.clipboard.history_enabled, false),
        "clipboard.clear_on_lock" => bool_key!(s.clipboard.clear_on_lock, true),
        "clipboard.exclude_sensitive" => bool_key!(s.clipboard.exclude_sensitive, true),
        "multitasking.snap_windows" => bool_key!(s.multitasking.snap_windows, false),
        "multitasking.snap_assist" => bool_key!(s.multitasking.snap_assist, false),
        "multitasking.show_task_view" => bool_key!(s.multitasking.show_task_view, false),
        "multitasking.titlebar_shake_minimize" => {
            bool_key!(s.multitasking.titlebar_shake_minimize, false)
        }
        "agent.enabled" => bool_key!(s.agent.agent.enabled, false),
        "audit.enabled" => bool_key!(s.agent.audit.enabled, true),
        "audit.log_prompts" => bool_key!(s.agent.audit.log_prompts, false),
        "update.check_interval_hours" => {
            num_key!(s.update.check_interval_hours, u32, 168, |a, b| a.max(b))
        }
        "remote.session_timeout_mins" => {
            num_key!(s.remote.session_timeout_mins, u32, 1, |a, b| a.min(b))
        }
        "clipboard.max_items" => num_key!(s.clipboard.max_items, usize, 1, |a, b| a.min(b)),
        "clipboard.max_item_kb" => {
            num_key!(s.clipboard.max_item_kb, usize, 1, |a, b| a.min(b))
        }
        "multitasking.virtual_desktops" => {
            num_key!(s.multitasking.virtual_desktops, u32, 1, |a, b| a.min(b))
        }
        "audit.retention_days" => {
            num_key!(s.agent.audit.retention_days, u32, 3650, |a, b| a.max(b))
        }
        "audit.max_entries" => {
            num_key!(s.agent.audit.max_entries, usize, 1_000_000, |a, b| a.max(b))
        }
        "clipboard.retention_days" => {
            // 0 means keep until evicted (unbounded), so it
            // merges as infinity; wrong-typed fails to 1 day.
            let parsed = if exact {
                uint_of(value).and_then(|n| u32::try_from(n).ok())
            } else {
                None
            };
            if exact && parsed.is_none() {
                bad = true;
            }
            let candidate = parsed.unwrap_or(1);
            let effective = |n: u32| if n == 0 { u32::MAX } else { n };
            let merged = if first {
                candidate
            } else {
                let m = effective(s.clipboard.retention_days).min(effective(candidate));
                if m == u32::MAX {
                    0
                } else {
                    m
                }
            };
            s.clipboard.retention_days = merged;
        }
        "update.active_hours_start" | "update.active_hours_end" | "remote.port" => {
            let default: u64 = match canon {
                "update.active_hours_start" => 8,
                "update.active_hours_end" => 22,
                _ => 3389,
            };
            let parsed = if exact { uint_of(value) } else { None };
            if exact && parsed.is_none() {
                bad = true;
            }
            if first {
                let candidate = parsed.unwrap_or(default);
                match canon {
                    "update.active_hours_start" => {
                        s.update.active_hours_start = u8::try_from(candidate).unwrap_or(8);
                    }
                    "update.active_hours_end" => {
                        s.update.active_hours_end = u8::try_from(candidate).unwrap_or(22);
                    }
                    _ => {
                        s.remote.port = u16::try_from(candidate).unwrap_or(3389);
                    }
                }
            }
        }
        "update.channel" => {
            let rank = |c: UpdateChannel| match c {
                UpdateChannel::Stable => 0,
                UpdateChannel::Beta => 1,
                UpdateChannel::Dev => 2,
            };
            let parsed = if exact {
                value.and_then(UpdateChannel::from_key)
            } else {
                None
            };
            if exact && parsed.is_none() {
                bad = true;
            }
            let candidate = parsed.unwrap_or(UpdateChannel::Stable);
            if first || rank(candidate) < rank(s.update.channel) {
                s.update.channel = candidate;
            }
        }
        "update.restart_policy" => {
            let rank = |r: RestartPolicy| match r {
                RestartPolicy::Manual => 0,
                RestartPolicy::NotifyOnly => 1,
                RestartPolicy::Schedule => 2,
            };
            let parsed = if exact {
                value.and_then(RestartPolicy::from_key)
            } else {
                None
            };
            if exact && parsed.is_none() {
                bad = true;
            }
            let candidate = parsed.unwrap_or(RestartPolicy::Manual);
            if first || rank(candidate) < rank(s.update.restart_policy) {
                s.update.restart_policy = candidate;
            }
        }
        "remote.auth" => {
            let rank = |a: RemoteAuth| match a {
                RemoteAuth::Password => 0,
                RemoteAuth::Approval => 1,
                RemoteAuth::KeyOnly => 2,
            };
            let parsed = if exact {
                value.and_then(RemoteAuth::from_key)
            } else {
                None
            };
            if exact && parsed.is_none() {
                bad = true;
            }
            let candidate = parsed.unwrap_or(RemoteAuth::Approval);
            if first || rank(candidate) > rank(s.remote.auth) {
                s.remote.auth = candidate;
            }
        }
        "clipboard.sync" => {
            let rank = |m: ClipboardSync| match m {
                ClipboardSync::Off => 0,
                ClipboardSync::Manual => 1,
                ClipboardSync::Automatic => 2,
            };
            let parsed = if exact {
                value.and_then(ClipboardSync::from_key)
            } else {
                None
            };
            if exact && parsed.is_none() {
                bad = true;
            }
            let candidate = parsed.unwrap_or(ClipboardSync::Off);
            if first || rank(candidate) < rank(s.clipboard.sync) {
                s.clipboard.sync = candidate;
            }
        }
        "multitasking.alt_tab_scope" => {
            let parsed = if exact {
                value.and_then(AltTabScope::from_key)
            } else {
                None
            };
            if exact && parsed.is_none() {
                bad = true;
            }
            let candidate = parsed.unwrap_or(AltTabScope::CurrentDesktop);
            if first || candidate == AltTabScope::CurrentDesktop {
                s.multitasking.alt_tab_scope = candidate;
            }
        }
        "remote.allowed_users" => {
            let mut candidate: Vec<String> = Vec::new();
            if exact {
                match value {
                    Some(v) => {
                        for user in v.split(',').take(4096) {
                            let user = user.trim();
                            if valid_username(user) && !candidate.iter().any(|u| u == user) {
                                candidate.push(user.to_string());
                                if candidate.len() >= MAX_ALLOWED_USERS {
                                    break;
                                }
                            }
                        }
                    }
                    None => bad = true,
                }
            }
            if first {
                s.remote.allowed_users = candidate;
            } else {
                // Duplicates intersect: a second list can only
                // narrow who may connect.
                s.remote
                    .allowed_users
                    .retain(|u| candidate.iter().any(|c| c == u));
            }
        }
        _ if canon.starts_with("agent.perm.") => {
            if let Some(cat) = ActionCategory::from_key(&canon["agent.perm.".len()..]) {
                let rank = |p: Permission| match p {
                    Permission::Deny => 0,
                    Permission::Ask => 1,
                    Permission::Allow => 2,
                };
                let parsed = value.and_then(Permission::from_key);
                if exact && parsed.is_none() {
                    bad = true;
                }
                let mut candidate = if exact {
                    parsed.unwrap_or(Permission::Deny)
                } else {
                    // Respelled permission keys can restrict but
                    // never grant unattended allow.
                    match parsed {
                        Some(Permission::Allow) => Permission::Ask,
                        Some(p) => p,
                        None => Permission::Deny,
                    }
                };
                if cat.always_ask() && candidate == Permission::Allow {
                    candidate = Permission::Ask;
                    push_warning(
                        warnings,
                        format!(
                            "line {lineno}: {} always asks first; it cannot be set to Allow",
                            cat.label()
                        ),
                    );
                }
                let current = s.agent.agent.permission(cat);
                if first || rank(candidate) < rank(current) {
                    let _ = s.agent.agent.set_permission(cat, candidate);
                }
            }
        }
        _ => {}
    }
    if bad {
        push_warning(
            warnings,
            format!(
                "line {lineno}: bad value for {canon}: {}; restrictive value applied",
                bounded_render(value.unwrap_or(""), 128)
            ),
        );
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
    Choice {
        options: Vec<String>,
        selected: usize,
    },
    /// A button; `label` is its caption.
    Action {
        label: String,
    },
    Link {
        target_section: &'static str,
    },
}

#[derive(Clone, PartialEq)]
pub struct Row {
    pub id: &'static str,
    pub label: String,
    pub desc: String,
    pub kind: RowKind,
}

fn info(id: &'static str, label: &str, desc: &str, value: String) -> Row {
    Row {
        id,
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: RowKind::Info(bounded_render(&value, 512)),
    }
}
fn toggle(id: &'static str, label: &str, desc: &str, on: bool) -> Row {
    Row {
        id,
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: RowKind::Toggle { on, locked: false },
    }
}
fn choice(id: &'static str, label: &str, desc: &str, options: &[&str], selected: usize) -> Row {
    let bounded_options: Vec<String> = options
        .iter()
        .take(16)
        .map(|s| bounded_render(s, 128))
        .collect();
    Row {
        id,
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: RowKind::Choice {
            selected: selected.min(bounded_options.len().saturating_sub(1)),
            options: bounded_options,
        },
    }
}

pub fn rows(section: Section, s: &SystemUpdateSettings, specs: &DeviceSpecs) -> Vec<Row> {
    match section {
        Section::About => specs
            .summary_lines()
            .into_iter()
            .map(|(label, value)| {
                info(
                    "about.spec",
                    label,
                    "Read from this device; serial numbers are never shown",
                    value,
                )
            })
            .collect(),
        Section::Update => vec![
            info(
                "update.status",
                "Update status",
                "Status from the last real package-manager check",
                s.update.status_line(),
            ),
            Row {
                id: "update.check",
                label: "Check for updates".into(),
                desc: "Queries apt/dnf/pacman/zypper + flatpak/snap (read-only)".into(),
                kind: RowKind::Action {
                    label: "Check now".into(),
                },
            },
            choice(
                "update.channel",
                "Update channel",
                s.update.channel.description(),
                &["Stable", "Beta", "Dev"],
                UpdateChannel::ALL
                    .iter()
                    .position(|c| *c == s.update.channel)
                    .unwrap_or(0),
            ),
            toggle(
                "update.auto_check",
                "Check automatically",
                "Stored; automatic checks use the package-manager backend",
                s.update.auto_check,
            ),
            toggle(
                "update.auto_download",
                "Download automatically",
                "Stored; needs automatic checking",
                s.update.auto_download,
            ),
            info(
                "update.active_hours",
                "Active hours",
                "No restart during these hours (stored)",
                format!(
                    "{:02}:00 to {:02}:00",
                    s.update.active_hours_start, s.update.active_hours_end
                ),
            ),
            choice(
                "update.restart_policy",
                "Restart for updates",
                "Stored preference",
                &["Manual", "Scheduled", "Notify only"],
                RestartPolicy::ALL
                    .iter()
                    .position(|p| *p == s.update.restart_policy)
                    .unwrap_or(0),
            ),
            toggle(
                "update.allow_on_metered",
                "Download on metered connections",
                "Stored preference",
                s.update.allow_on_metered,
            ),
        ],
        Section::Recovery => {
            let mut v = vec![
                Row {
                    id: "recovery.reset_settings",
                    label: "Reset Crabby settings".into(),
                    desc: "Settings only; files and apps stay".into(),
                    kind: RowKind::Action {
                        label: "Plan reset".into(),
                    },
                },
                Row {
                    id: "recovery.reset_system",
                    label: "Reset this device".into(),
                    desc: "Plan only; no reinstall backend yet".into(),
                    kind: RowKind::Action {
                        label: "Plan reset".into(),
                    },
                },
            ];
            for opt in advanced_startup_options() {
                v.push(info(opt.id, opt.label, opt.reason, "Unavailable".into()));
            }
            v
        }
        Section::RemoteDesktop => vec![
            info(
                "remote.status",
                "Status",
                "No remote desktop server yet",
                s.remote.status_line(port_listening(s.remote.port)),
            ),
            toggle(
                "remote.enabled",
                "Remote desktop",
                "Stored; nothing becomes reachable until a server exists",
                s.remote.enabled,
            ),
            choice(
                "remote.auth",
                "Sign-in",
                "How a remote session proves itself",
                &["Ask me first", "Password", "Key only"],
                RemoteAuth::ALL
                    .iter()
                    .position(|a| *a == s.remote.auth)
                    .unwrap_or(0),
            ),
            toggle(
                "remote.require_approval",
                "Require my approval",
                "Approve each session at this device",
                s.remote.require_approval,
            ),
            toggle(
                "remote.allow_clipboard",
                "Share clipboard",
                "Stored preference",
                s.remote.allow_clipboard,
            ),
            toggle(
                "remote.allow_file_transfer",
                "Allow file transfer",
                "Needs approval to stay on",
                s.remote.allow_file_transfer,
            ),
            info(
                "remote.allowed_users",
                "Allowed users",
                "Only these accounts may connect",
                if s.remote.allowed_users.is_empty() {
                    "None named yet".into()
                } else {
                    let shown: Vec<String> = s
                        .remote
                        .allowed_users
                        .iter()
                        .take(MAX_ALLOWED_USERS)
                        .map(|u| bounded_render(u, 64))
                        .collect();
                    if s.remote.allowed_users.len() > MAX_ALLOWED_USERS {
                        format!(
                            "{} (+{} more)",
                            shown.join(", "),
                            s.remote.allowed_users.len() - MAX_ALLOWED_USERS
                        )
                    } else {
                        shown.join(", ")
                    }
                },
            ),
        ],
        Section::Clipboard => vec![
            toggle(
                "clipboard.history_enabled",
                "Clipboard history",
                "Keep recent copies on this device",
                s.clipboard.history_enabled,
            ),
            choice(
                "clipboard.sync",
                "Sync across devices",
                "Stored; no sync backend yet",
                &["Off", "Manual", "Automatic"],
                ClipboardSync::ALL
                    .iter()
                    .position(|m| *m == s.clipboard.sync)
                    .unwrap_or(0),
            ),
            toggle(
                "clipboard.exclude_sensitive",
                "Skip secrets",
                "Heuristic: keys and tokens stay out of history",
                s.clipboard.exclude_sensitive,
            ),
            toggle(
                "clipboard.clear_on_lock",
                "Clear on lock",
                "Empty history when the screen locks",
                s.clipboard.clear_on_lock,
            ),
            info(
                "clipboard.limits",
                "History limits",
                "Item cap and size cap",
                format!(
                    "{} items, {} KiB each",
                    s.clipboard.max_items, s.clipboard.max_item_kb
                ),
            ),
        ],
        Section::Multitasking => {
            let mut v = vec![
                toggle(
                    "multitasking.snap_windows",
                    "Snap windows",
                    "Stored; compositor applies it as it lands",
                    s.multitasking.snap_windows,
                ),
                toggle(
                    "multitasking.snap_assist",
                    "Snap assist",
                    "Suggest windows for the empty half",
                    s.multitasking.snap_assist,
                ),
                choice(
                    "multitasking.alt_tab_scope",
                    "Alt+Tab shows",
                    "Stored preference",
                    &["All desktops", "Current desktop"],
                    AltTabScope::ALL
                        .iter()
                        .position(|a| *a == s.multitasking.alt_tab_scope)
                        .unwrap_or(0),
                ),
                info(
                    "multitasking.virtual_desktops",
                    "Virtual desktops",
                    "Stored preference",
                    s.multitasking.virtual_desktops.to_string(),
                ),
                toggle(
                    "multitasking.show_task_view",
                    "Task view button",
                    "Stored preference",
                    s.multitasking.show_task_view,
                ),
            ];
            for link in multitasking_links() {
                v.push(Row {
                    id: link.id,
                    label: link.label.into(),
                    desc: link.desc.into(),
                    kind: RowKind::Link {
                        target_section: link.target_section,
                    },
                });
            }
            v
        }
        Section::Agent => {
            let mut v = vec![
                toggle(
                    "agent.enabled",
                    "Agent actions",
                    "Off denies every agent action below",
                    s.agent.agent.enabled,
                ),
                Row {
                    id: "audit.enabled",
                    label: "Audit log".into(),
                    desc: "Cannot be off while the agent is enabled".into(),
                    kind: RowKind::Toggle {
                        on: s.agent.audit.enabled,
                        locked: s.agent.agent.enabled,
                    },
                },
                Row {
                    id: "audit.redact_secrets",
                    label: "Redact secrets in audit log".into(),
                    desc: "Always on".into(),
                    kind: RowKind::Toggle {
                        on: true,
                        locked: true,
                    },
                },
                toggle(
                    "audit.log_prompts",
                    "Log prompt text",
                    "Off keeps only action summaries",
                    s.agent.audit.log_prompts,
                ),
                info(
                    "audit.retention",
                    "Audit retention",
                    "Older entries are pruned",
                    format!("{} days", s.agent.audit.retention_days),
                ),
            ];
            for cat in ActionCategory::ALL {
                let perm = s.agent.agent.permission(cat);
                v.push(choice(
                    match cat {
                        ActionCategory::ReadFiles => "agent.perm.read_files",
                        ActionCategory::WriteFiles => "agent.perm.write_files",
                        ActionCategory::DeleteFiles => "agent.perm.delete_files",
                        ActionCategory::RunCommands => "agent.perm.run_commands",
                        ActionCategory::Network => "agent.perm.network",
                        ActionCategory::SendMessages => "agent.perm.send_messages",
                        ActionCategory::SpendMoney => "agent.perm.spend_money",
                        ActionCategory::ChangeSettings => "agent.perm.change_settings",
                        ActionCategory::InstallSoftware => "agent.perm.install_software",
                    },
                    cat.label(),
                    if cat.always_ask() {
                        "Always asks first; Allow is not available"
                    } else {
                        "What the agent may do without asking"
                    },
                    &["Deny", "Ask first", "Allow"],
                    Permission::ALL.iter().position(|p| *p == perm).unwrap_or(1),
                ));
            }
            v
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    Toggle,
    /// Advance a choice row to its next option (wrapping).
    CycleChoice,
    Activate,
}

/// Side effect the shell must perform after `apply` (beyond saving).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Effect {
    None,
    /// Preference saved; no backend applies it yet.
    StoredOnly,
    OpenLink(&'static str),
    /// The thing asked for does not exist yet; status explains.
    Unavailable,
}

/// Apply one interaction. Returns the effect + a status line.
/// Locked and unavailable rows never pretend to have worked.
pub fn apply(s: &mut SystemUpdateSettings, id: &str, action: Action, now: i64) -> (Effect, String) {
    if id.len() > 128 || has_forbidden_text_char(id) {
        return (Effect::None, String::new());
    }
    match (id, action) {
        ("update.check", Action::Activate) => {
            // Model-only path (no runner): the shell registry
            // intercepts this button and runs the real backend.
            let outcome = s.update.check_for_updates(now);
            (Effect::Unavailable, outcome.summary())
        }
        ("update.channel", Action::CycleChoice) => {
            let i = UpdateChannel::ALL
                .iter()
                .position(|c| *c == s.update.channel)
                .unwrap_or(0);
            s.update.channel = UpdateChannel::ALL[(i + 1) % UpdateChannel::ALL.len()];
            (
                Effect::StoredOnly,
                format!("Update channel: {} (stored)", s.update.channel.label()),
            )
        }
        ("update.auto_check", Action::Toggle) => {
            s.update.auto_check = !s.update.auto_check;
            if !s.update.auto_check {
                s.update.auto_download = false;
            }
            (
                Effect::StoredOnly,
                format!(
                    "Automatic checking {} (stored)",
                    on_off(s.update.auto_check)
                ),
            )
        }
        ("update.auto_download", Action::Toggle) => {
            if !s.update.auto_check && !s.update.auto_download {
                return (
                    Effect::None,
                    "Turn on automatic checking before automatic download".into(),
                );
            }
            s.update.auto_download = !s.update.auto_download;
            (
                Effect::StoredOnly,
                format!(
                    "Automatic download {} (stored)",
                    on_off(s.update.auto_download)
                ),
            )
        }
        ("update.restart_policy", Action::CycleChoice) => {
            let i = RestartPolicy::ALL
                .iter()
                .position(|p| *p == s.update.restart_policy)
                .unwrap_or(0);
            s.update.restart_policy = RestartPolicy::ALL[(i + 1) % RestartPolicy::ALL.len()];
            if s.update.restart_policy != RestartPolicy::Schedule {
                s.update.restart_at = None;
            }
            (
                Effect::StoredOnly,
                format!(
                    "Restart policy: {} (stored)",
                    s.update.restart_policy.label()
                ),
            )
        }
        ("update.allow_on_metered", Action::Toggle) => {
            s.update.allow_on_metered = !s.update.allow_on_metered;
            (
                Effect::StoredOnly,
                format!(
                    "Metered downloads {} (stored)",
                    on_off(s.update.allow_on_metered)
                ),
            )
        }
        ("recovery.reset_settings", Action::Activate) => (
            Effect::None,
            "Settings reset plan ready; the shell applies it after confirmation".into(),
        ),
        ("recovery.reset_system", Action::Activate) => (
            Effect::Unavailable,
            "No system reinstall backend yet; a gated plan is as far as this goes".into(),
        ),
        ("remote.enabled", Action::Toggle) => {
            if !s.remote.enabled
                && !s
                    .remote
                    .allowed_users
                    .iter()
                    .take(4096)
                    .any(|u| valid_username(u))
            {
                return (
                    Effect::None,
                    "Name at least one allowed user before enabling remote desktop".into(),
                );
            }
            s.remote.enabled = !s.remote.enabled;
            (
                Effect::StoredOnly,
                format!(
                    "Remote desktop {} (stored; no server yet)",
                    on_off(s.remote.enabled)
                ),
            )
        }
        ("remote.auth", Action::CycleChoice) => {
            let i = RemoteAuth::ALL
                .iter()
                .position(|a| *a == s.remote.auth)
                .unwrap_or(0);
            s.remote.auth = RemoteAuth::ALL[(i + 1) % RemoteAuth::ALL.len()];
            if s.remote.auth == RemoteAuth::Approval {
                s.remote.require_approval = true;
            }
            (
                Effect::StoredOnly,
                format!("Remote sign-in: {} (stored)", s.remote.auth.label()),
            )
        }
        ("remote.require_approval", Action::Toggle) => {
            if s.remote.require_approval && s.remote.auth == RemoteAuth::Approval {
                return (
                    Effect::None,
                    "\"Ask me first\" sign-in needs approval to stay on".into(),
                );
            }
            s.remote.require_approval = !s.remote.require_approval;
            if !s.remote.require_approval {
                s.remote.allow_file_transfer = false;
            }
            (
                Effect::StoredOnly,
                format!(
                    "Session approval {} (stored)",
                    on_off(s.remote.require_approval)
                ),
            )
        }
        ("remote.allow_clipboard", Action::Toggle) => {
            s.remote.allow_clipboard = !s.remote.allow_clipboard;
            (
                Effect::StoredOnly,
                format!(
                    "Remote clipboard {} (stored)",
                    on_off(s.remote.allow_clipboard)
                ),
            )
        }
        ("remote.allow_file_transfer", Action::Toggle) => {
            if !s.remote.allow_file_transfer && !s.remote.require_approval {
                return (
                    Effect::None,
                    "File transfer needs session approval to stay on".into(),
                );
            }
            s.remote.allow_file_transfer = !s.remote.allow_file_transfer;
            (
                Effect::StoredOnly,
                format!(
                    "Remote file transfer {} (stored)",
                    on_off(s.remote.allow_file_transfer)
                ),
            )
        }
        ("clipboard.history_enabled", Action::Toggle) => {
            s.clipboard.history_enabled = !s.clipboard.history_enabled;
            if !s.clipboard.history_enabled && s.clipboard.sync == ClipboardSync::Automatic {
                s.clipboard.sync = ClipboardSync::Manual;
            }
            (
                Effect::None,
                format!("Clipboard history {}", on_off(s.clipboard.history_enabled)),
            )
        }
        ("clipboard.sync", Action::CycleChoice) => {
            let i = ClipboardSync::ALL
                .iter()
                .position(|m| *m == s.clipboard.sync)
                .unwrap_or(0);
            let next = ClipboardSync::ALL[(i + 1) % ClipboardSync::ALL.len()];
            if next == ClipboardSync::Automatic && !s.clipboard.history_enabled {
                return (
                    Effect::None,
                    "Automatic sync needs clipboard history on".into(),
                );
            }
            s.clipboard.sync = next;
            (
                Effect::StoredOnly,
                format!(
                    "Clipboard sync: {} (stored; no sync backend yet)",
                    next.label()
                ),
            )
        }
        ("clipboard.exclude_sensitive", Action::Toggle) => {
            s.clipboard.exclude_sensitive = !s.clipboard.exclude_sensitive;
            (
                Effect::None,
                format!("Skip secrets {}", on_off(s.clipboard.exclude_sensitive)),
            )
        }
        ("clipboard.clear_on_lock", Action::Toggle) => {
            s.clipboard.clear_on_lock = !s.clipboard.clear_on_lock;
            (
                Effect::None,
                format!("Clear on lock {}", on_off(s.clipboard.clear_on_lock)),
            )
        }
        ("multitasking.snap_windows", Action::Toggle) => {
            s.multitasking.snap_windows = !s.multitasking.snap_windows;
            if !s.multitasking.snap_windows {
                s.multitasking.snap_assist = false;
            }
            (
                Effect::StoredOnly,
                format!(
                    "Snap windows {} (stored)",
                    on_off(s.multitasking.snap_windows)
                ),
            )
        }
        ("multitasking.snap_assist", Action::Toggle) => {
            if !s.multitasking.snap_assist && !s.multitasking.snap_windows {
                return (Effect::None, "Snap assist needs window snapping on".into());
            }
            s.multitasking.snap_assist = !s.multitasking.snap_assist;
            (
                Effect::StoredOnly,
                format!(
                    "Snap assist {} (stored)",
                    on_off(s.multitasking.snap_assist)
                ),
            )
        }
        ("multitasking.alt_tab_scope", Action::CycleChoice) => {
            let i = AltTabScope::ALL
                .iter()
                .position(|a| *a == s.multitasking.alt_tab_scope)
                .unwrap_or(0);
            s.multitasking.alt_tab_scope = AltTabScope::ALL[(i + 1) % AltTabScope::ALL.len()];
            (
                Effect::StoredOnly,
                format!(
                    "Alt+Tab shows: {} (stored)",
                    s.multitasking.alt_tab_scope.label()
                ),
            )
        }
        ("multitasking.show_task_view", Action::Toggle) => {
            s.multitasking.show_task_view = !s.multitasking.show_task_view;
            (
                Effect::StoredOnly,
                format!(
                    "Task view button {} (stored)",
                    on_off(s.multitasking.show_task_view)
                ),
            )
        }
        ("agent.enabled", Action::Toggle) => {
            s.agent.agent.enabled = !s.agent.agent.enabled;
            if s.agent.agent.enabled {
                s.agent.audit.enabled = true;
            }
            (
                Effect::None,
                if s.agent.agent.enabled {
                    "Agent actions on; audit log on".into()
                } else {
                    "Agent actions off; everything is denied".into()
                },
            )
        }
        ("audit.enabled", Action::Toggle) => {
            if s.agent.agent.enabled {
                return (
                    Effect::None,
                    "Audit log cannot be off while the agent is enabled".into(),
                );
            }
            s.agent.audit.enabled = !s.agent.audit.enabled;
            (
                Effect::None,
                format!("Audit log {}", on_off(s.agent.audit.enabled)),
            )
        }
        ("audit.redact_secrets", _) => (Effect::None, "Secret redaction is always on".into()),
        ("audit.log_prompts", Action::Toggle) => {
            s.agent.audit.log_prompts = !s.agent.audit.log_prompts;
            (
                Effect::None,
                format!("Log prompt text {}", on_off(s.agent.audit.log_prompts)),
            )
        }
        _ => {
            if let Some(cat_key) = id.strip_prefix("agent.perm.") {
                if action == Action::CycleChoice {
                    if let Some(cat) = ActionCategory::from_key(cat_key) {
                        let cur = s.agent.agent.permission(cat);
                        let i = Permission::ALL.iter().position(|p| *p == cur).unwrap_or(1);
                        // Cycle, skipping Allow where the guardrail
                        // forbids it instead of landing on an error.
                        for step in 1..=Permission::ALL.len() {
                            let next = Permission::ALL[(i + step) % Permission::ALL.len()];
                            if s.agent.agent.set_permission(cat, next).is_ok() {
                                return (
                                    Effect::None,
                                    format!("{}: {}", cat.label(), next.label()),
                                );
                            }
                        }
                    }
                }
            }
            if action == Action::Activate {
                if let Some(link) = multitasking_links().into_iter().find(|l| l.id == id) {
                    return (
                        Effect::OpenLink(link.target_section),
                        format!("Open {}", link.target_section),
                    );
                }
            }
            (Effect::None, String::new())
        }
    }
}

// ---------------------------------------------------------------------
// Real backend executor. The model check (`check_for_updates`)
// still reports Unavailable without a runner; `check_for_updates_with`
// here queries the actual package managers present (apt / dnf /
// pacman / zypper for the system, flatpak / snap alongside),
// read-only: it never installs, never refreshes metadata with
// privileges, and only sets `last_successful_check` when the
// system package manager answered (auxiliary-only answers are
// `Partial` and never stamp it). Restore points go through
// snapper/timeshift when present (their privilege failure is
// reported, never
// sudo'd around), Crabby-settings reset backs up then removes
// the settings files for real, and UEFI setup reboot is the one
// advanced-startup option systemd can actually do.
// ---------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub struct UpdateSourceResult {
    pub source: String,
    pub updates: Vec<String>,
}

/// `source: count (first few names)` per source that found
/// updates, `; `-joined. Shared by `Checked` and `Partial`
/// summaries so found updates are never dropped from either.
fn updates_detail(sources: &[UpdateSourceResult]) -> String {
    sources
        .iter()
        .take(MAX_UPDATE_SOURCES)
        .filter(|s| !s.updates.is_empty())
        .map(|s| {
            format!(
                "{}: {} ({})",
                bounded_identity(&s.source, 64),
                s.updates.len(),
                s.updates
                    .iter()
                    .take(5)
                    .map(|u| bounded_render(u, 64))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

impl CheckOutcome {
    pub fn summary(&self) -> String {
        // Totals are recomputed from the sources actually
        // present and every name/reason is bounded, so a forged
        // outcome cannot claim updates (or an all-clear) that
        // its sources do not support, or flood the status line.
        let actual_total = |sources: &[UpdateSourceResult]| {
            sources
                .iter()
                .fold(0usize, |acc, s| acc.saturating_add(s.updates.len()))
        };
        let source_names = |sources: &[UpdateSourceResult]| {
            sources
                .iter()
                .take(MAX_UPDATE_SOURCES)
                .map(|s| bounded_identity(&s.source, 64))
                .collect::<Vec<_>>()
                .join(", ")
        };
        match self {
            CheckOutcome::Unavailable { reason, .. } => bounded_detail(reason, 256),
            CheckOutcome::Partial {
                sources, reason, ..
            } => {
                // Never "everything is up to date": the system
                // manager never answered, whatever the auxiliary
                // sources reported.
                let total = actual_total(sources);
                let reason = bounded_detail(reason, 256);
                if sources.is_empty() {
                    format!("Partial check only: {reason}; no source answered")
                } else if total == 0 {
                    format!(
                        "Partial check only: {reason}; {} reported no updates",
                        source_names(sources)
                    )
                } else {
                    format!(
                        "Partial check only: {reason}; {total} update(s) \
                         found — {}",
                        updates_detail(sources)
                    )
                }
            }
            CheckOutcome::Checked { sources, .. } => {
                let total = actual_total(sources);
                if sources.is_empty() {
                    "No package manager answered; nothing was checked".into()
                } else if total == 0 {
                    format!(
                        "Checked {}: everything is up to date",
                        source_names(sources)
                    )
                } else {
                    format!("{total} update(s) available — {}", updates_detail(sources))
                }
            }
        }
    }
}

pub const UPDATE_BACKEND_PROGRAMS: &[&str] = &[
    "apt",
    "dnf",
    "pacman",
    "zypper",
    "flatpak",
    "snap",
    "snapper",
    "timeshift",
    "systemctl",
];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    // Executor argv is judged before cloning or running: an
    // allowlisted program, bounded count/length, no control or
    // invisible spoofing, and no credential-shaped argument.
    // The attempted log stores the redacted argv, and runner
    // errors are bounded/redacted at this boundary.
    let judged = !argv.is_empty()
        && argv.len() <= MAX_ARGV
        && UPDATE_BACKEND_PROGRAMS.contains(&argv[0])
        && argv.iter().all(|arg| {
            !arg.is_empty()
                && arg.len() <= MAX_ARG_BYTES
                && !has_forbidden_text_char(arg)
                && has_visible_alphanumeric(arg)
                && !bounded_detail(arg, 128).contains("[redacted]")
        });
    if !judged {
        return Err("refused to run unjudged argv; nothing was executed".into());
    }
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(bounded_argv(&owned));
    runner.run(&owned).map_err(|e| bounded_detail(&e, 256))
}

/// Package/app identity from manager output: visible
/// alphanumeric start, then alphanumerics and `._-+:` with no
/// empty or parent segments. Judged by length before scanning.
fn valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b':'))
        && !name.contains("..")
        && !name.ends_with(['.', ':', '-'])
}

/// Distro family from /etc/os-release text (ID + ID_LIKE).
pub fn distro_family(os_release: &str) -> &'static str {
    // First ID/ID_LIKE wins and matching is whole-token
    // (proof32, mirroring parse_os_release): "research" is
    // not arch, "notdebian" is not debian, and an appended
    // duplicate ID cannot spoof the family. Flood lines claim
    // their key without being scanned or cloned whole.
    if os_release.len() > MAX_SCAN_BYTES {
        return "unknown";
    }
    let mut tokens: Vec<String> = Vec::new();
    let (mut seen_id, mut seen_like) = (false, false);
    for (idx, line) in os_release.lines().enumerate() {
        if idx >= MAX_CONFIG_LINES {
            break;
        }
        if let Some(v) = line.strip_prefix("ID=") {
            if !seen_id {
                seen_id = true;
                let v = v.trim().trim_matches('"');
                if v.len() <= 64 && valid_package_name(v) {
                    tokens.push(v.to_ascii_lowercase());
                }
            }
        } else if let Some(v) = line.strip_prefix("ID_LIKE=") {
            if !seen_like {
                seen_like = true;
                let v = v.trim().trim_matches('"');
                if v.len() <= 256 {
                    tokens.extend(
                        v.split_whitespace()
                            .take(16)
                            .filter(|tok| tok.len() <= 64 && valid_package_name(tok))
                            .map(|tok| tok.to_ascii_lowercase()),
                    );
                }
            }
        }
    }
    let has = |names: &[&str]| tokens.iter().any(|t| names.contains(&t.as_str()));
    if has(&["debian", "ubuntu"]) {
        "debian"
    } else if has(&["fedora", "rhel", "centos"]) {
        "fedora"
    } else if has(&["arch", "manjaro"]) {
        "arch"
    } else if has(&[
        "suse",
        "opensuse",
        "opensuse-leap",
        "opensuse-tumbleweed",
        "sles",
    ]) {
        "suse"
    } else {
        "unknown"
    }
}

/// `apt list --upgradable`: `name/suite version arch [upgradable from: x]`.
pub fn parse_apt_upgradable(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut scanned = 0usize;
    for line in stdout.lines() {
        scanned = scanned.saturating_add(line.len());
        if scanned > MAX_SCAN_BYTES || out.len() >= MAX_PACKAGE_UPDATES {
            break;
        }
        if line.len() > MAX_LINE_BYTES || !line.contains("[upgradable from:") {
            continue;
        }
        if let Some(name) = line.split('/').next().map(|s| s.trim()) {
            if valid_package_name(name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

/// `dnf check-update`: package lines `name.arch  version  repo`
/// after any metadata chatter; exit 100 means updates exist.
pub fn parse_dnf_check_update(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut scanned = 0usize;
    for l in stdout.lines() {
        scanned = scanned.saturating_add(l.len());
        if scanned > MAX_SCAN_BYTES || out.len() >= MAX_PACKAGE_UPDATES {
            break;
        }
        if l.len() > MAX_LINE_BYTES {
            continue;
        }
        let mut parts = l.split_whitespace();
        let (Some(name), Some(_version), Some(_repo), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        // Package names carry an arch suffix or are plain
        // lowercase; reject metadata sentences.
        let base = name.rsplit_once('.').map(|(b, _)| b).unwrap_or(name);
        if valid_package_name(base)
            && base.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'-' | b'_' | b'+' | b'.')
            })
        {
            out.push(base.to_string());
        }
    }
    out
}

/// `pacman -Qu`: `name old -> new`.
pub fn parse_pacman_qu(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut scanned = 0usize;
    for l in stdout.lines() {
        scanned = scanned.saturating_add(l.len());
        if scanned > MAX_SCAN_BYTES || out.len() >= MAX_PACKAGE_UPDATES {
            break;
        }
        if l.len() > MAX_LINE_BYTES || !l.contains("->") {
            continue;
        }
        let mut parts = l.split_whitespace();
        if let (Some(name), Some(_old)) = (parts.next(), parts.next()) {
            if valid_package_name(name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

/// `zypper --non-interactive list-updates`: table rows after the
/// `---+---` separator; name is the 3rd `|` column.
pub fn parse_zypper_updates(stdout: &str) -> Vec<String> {
    let mut seen_separator = false;
    let mut out = Vec::new();
    let mut scanned = 0usize;
    for line in stdout.lines() {
        scanned = scanned.saturating_add(line.len());
        if scanned > MAX_SCAN_BYTES || out.len() >= MAX_PACKAGE_UPDATES {
            break;
        }
        if line.len() > MAX_LINE_BYTES {
            continue;
        }
        if line.contains("---+") {
            seen_separator = true;
            continue;
        }
        if seen_separator && line.contains('|') {
            if let Some(name) = line.split('|').nth(2).map(|c| c.trim()) {
                if valid_package_name(name) {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

/// `flatpak remote-ls --updates --columns=application`: one app
/// id per line.
pub fn parse_flatpak_updates(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut scanned = 0usize;
    for l in stdout.lines() {
        scanned = scanned.saturating_add(l.len());
        if scanned > MAX_SCAN_BYTES || out.len() >= MAX_PACKAGE_UPDATES {
            break;
        }
        if l.len() > MAX_LINE_BYTES {
            continue;
        }
        let name = l.trim().split_whitespace().next().unwrap_or("");
        if name.contains('.')
            && !name.starts_with('-')
            && valid_package_name(name)
            && name.split('.').all(|seg| !seg.is_empty())
        {
            out.push(name.to_string());
        }
    }
    out
}

/// `snap refresh --list`: table with a Name header, or
/// "All snaps up to date.".
pub fn parse_snap_updates(stdout: &str) -> Vec<String> {
    // Only the exact all-clear line means empty (proof28): a
    // table plus a "not up to date" warning must not suppress
    // the listed updates.
    let mut out = Vec::new();
    let mut seen_header = false;
    let mut scanned = 0usize;
    for l in stdout.lines() {
        scanned = scanned.saturating_add(l.len());
        if scanned > MAX_SCAN_BYTES || out.len() >= MAX_PACKAGE_UPDATES {
            break;
        }
        if l.len() > MAX_LINE_BYTES {
            continue;
        }
        if l.trim() == "All snaps up to date." {
            return Vec::new();
        }
        if !seen_header {
            if l.trim_start().starts_with("Name") {
                seen_header = true;
            }
            continue;
        }
        if let Some(name) = l.split_whitespace().next() {
            // Warning/error chatter lines are not snaps
            // (proof28): snap names never contain a colon.
            if !name.contains(':') && valid_package_name(name) {
                out.push(name.to_string());
            }
        }
    }
    out
}

impl UpdateConfig {
    /// Real check. System manager is chosen by distro family
    /// (falling back to probing each), flatpak/snap are checked
    /// alongside when present. A source that is absent is skipped.
    /// `Checked` (and stamping `last_successful_check`) requires
    /// the system manager itself to have answered; if only
    /// auxiliary sources answered, the outcome is `Partial` with
    /// their results and no stamp; if *no* source answered, the
    /// outcome is `Unavailable` and the stamp stays untouched.
    pub fn check_for_updates_with(
        &mut self,
        now: i64,
        runner: Runner<'_>,
        os_release: &str,
    ) -> CheckOutcome {
        self.last_check_attempt = Some(now);
        let mut attempted: Vec<Vec<String>> = Vec::new();
        let family = distro_family(os_release);
        let system: Vec<(&str, Vec<&str>, fn(&str) -> Vec<String>)> = match family {
            "debian" => vec![(
                "apt",
                vec!["apt", "list", "--upgradable"],
                parse_apt_upgradable,
            )],
            "fedora" => vec![("dnf", vec!["dnf", "check-update"], parse_dnf_check_update)],
            "arch" => vec![("pacman", vec!["pacman", "-Qu"], parse_pacman_qu)],
            "suse" => vec![(
                "zypper",
                vec!["zypper", "--non-interactive", "list-updates"],
                parse_zypper_updates,
            )],
            _ => vec![
                (
                    "apt",
                    vec!["apt", "list", "--upgradable"],
                    parse_apt_upgradable,
                ),
                ("dnf", vec!["dnf", "check-update"], parse_dnf_check_update),
                ("pacman", vec!["pacman", "-Qu"], parse_pacman_qu),
                (
                    "zypper",
                    vec!["zypper", "--non-interactive", "list-updates"],
                    parse_zypper_updates,
                ),
            ],
        };
        let mut sources: Vec<UpdateSourceResult> = Vec::new();
        let mut system_answered = false;
        for (name, argv, parse) in &system {
            match run_argv(runner, &mut attempted, argv) {
                Ok(out) => {
                    // dnf exits 100 when updates exist; pacman -Qu
                    // exits 1 when none. Output shape decides.
                    let updates = parse(&out.stdout);
                    // Non-success shapes that still answered
                    // (proof28): dnf exit-100 lists updates on
                    // stdout with a clean stderr; pacman -Qu
                    // exits 1 with both streams empty when
                    // nothing is pending. A failure with an
                    // error on stderr, metadata chatter alone,
                    // or an apt/zypper failure beside a parseable
                    // line is not an answered check.
                    let answered = out.success
                        || (*name == "dnf" && !updates.is_empty() && is_blank_bounded(&out.stderr))
                        || (*name == "pacman"
                            && is_blank_bounded(&out.stdout)
                            && is_blank_bounded(&out.stderr));
                    if answered {
                        system_answered = true;
                        sources.push(UpdateSourceResult {
                            source: (*name).to_string(),
                            updates,
                        });
                        break;
                    }
                }
                Err(_) => continue,
            }
        }
        let mut auxiliary_failed: Vec<&str> = Vec::new();
        for (name, argv, parse) in [
            (
                "flatpak",
                vec!["flatpak", "remote-ls", "--updates", "--columns=application"],
                parse_flatpak_updates as fn(&str) -> Vec<String>,
            ),
            (
                "snap",
                vec!["snap", "refresh", "--list"],
                parse_snap_updates as fn(&str) -> Vec<String>,
            ),
        ] {
            match run_argv(runner, &mut attempted, &argv) {
                Ok(out) if out.success => {
                    sources.push(UpdateSourceResult {
                        source: name.to_string(),
                        updates: parse(&out.stdout),
                    });
                }
                // Present but failed (proof28): not the same as
                // absent. Recorded so a clean system check
                // cannot claim everything is up to date.
                Ok(_) => auxiliary_failed.push(name),
                Err(_) => {}
            }
        }
        if sources.is_empty() {
            return CheckOutcome::Unavailable {
                reason: format!(
                    "No package manager answered (tried {}); nothing was checked",
                    attempted
                        .iter()
                        .take(MAX_UPDATE_SOURCES)
                        .filter_map(|a| a.first())
                        .map(|name| bounded_render(name, 64))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                attempted_at: now,
            };
        }
        let total = sources
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.updates.len()));
        if system_answered && !auxiliary_failed.is_empty() {
            // System answered, an installed auxiliary did not:
            // partial, never "everything is up to date", and
            // last_successful_check is not stamped.
            return CheckOutcome::Partial {
                sources,
                total_updates: total,
                reason: format!(
                    "{} did not answer, so those updates were not checked",
                    auxiliary_failed.join(", ")
                ),
                attempted_at: now,
            };
        }
        if !system_answered {
            // Auxiliary-only: report what flatpak/snap found, but
            // this was not a system check — no stamp, no Checked.
            return CheckOutcome::Partial {
                sources,
                total_updates: total,
                reason: format!(
                    "the system package manager did not answer (tried {}), so the system itself was not checked",
                    system
                        .iter()
                        .map(|(name, _, _)| *name)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                attempted_at: now,
            };
        }
        self.last_successful_check = Some(now);
        CheckOutcome::Checked {
            sources,
            total_updates: total,
            attempted_at: now,
        }
    }
}

/// Real restore point via snapper, then timeshift. Name is
/// validated; privilege failures are reported verbatim (these
/// tools usually need admin — Crabby never sudo's).
pub fn create_restore_point_with(name: &str, runner: Runner<'_>) -> Result<String, String> {
    // Identity judged by length first: a visible alphanumeric
    // name with no control/invisible spoofing, no leading dash
    // (option injection), and no credential shape.
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || has_forbidden_text_char(name)
        || !has_visible_alphanumeric(name)
        || bounded_detail(name, 128).contains("[redacted]")
    {
        return Err("restore point name failed validation; nothing created".into());
    }
    let mut attempted: Vec<Vec<String>> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for argv in [
        vec![
            "snapper",
            "-c",
            "root",
            "create",
            "--type",
            "single",
            "--description",
            name,
        ],
        vec!["timeshift", "--create", "--comments", name, "--tags", "O"],
    ] {
        match run_argv(runner, &mut attempted, &argv) {
            Ok(out) if out.success => {
                let detail = bounded_last_line(&out.stdout);
                let detail = if detail.is_empty() {
                    "created".to_string()
                } else {
                    detail
                };
                return Ok(format!(
                    "Restore point {:?} created via {} ({detail})",
                    bounded_render(name, 64),
                    argv[0]
                ));
            }
            Ok(out) => {
                let detail = bounded_last_line(&out.stderr);
                let detail = if detail.is_empty() {
                    bounded_last_line(&out.stdout)
                } else {
                    detail
                };
                failures.push(format!(
                    "{}: {}",
                    argv[0],
                    if detail.is_empty() {
                        "failed".to_string()
                    } else {
                        detail
                    }
                ));
            }
            Err(e) => failures.push(format!("{}: {}", argv[0], bounded_detail(&e, 256))),
        }
    }
    Err(format!(
        "No restore point created ({})",
        failures.join("; ")
    ))
}

/// Execute the Crabby-settings reset plan for real: copy
/// `config_dir` (must be a `.../crabby` directory) to a
/// timestamped sibling backup, then remove its top-level
/// `*.toml` settings files and verify they are gone. Files and
/// apps outside the config dir are untouched.
pub fn reset_crabby_settings(
    config_dir: &std::path::Path,
    now_unix: i64,
) -> Result<String, String> {
    if config_dir.as_os_str().len() > MAX_PATH_BYTES {
        return Err(format!(
            "refusing to reset {}: path too long",
            bounded_render_path(config_dir, 256)
        ));
    }
    if config_dir
        .file_name()
        .map(|n| n != "crabby")
        .unwrap_or(true)
    {
        return Err(format!(
            "refusing to reset {}: not a crabby config directory",
            bounded_render_path(config_dir, 256)
        ));
    }
    // Never follow a symlinked config dir (proof28): the
    // name check alone would delete a victim's settings.toml
    // through the link and report a Crabby reset.
    if std::fs::symlink_metadata(config_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "refusing to reset {}: config directory is a symlink",
            bounded_render_path(config_dir, 256)
        ));
    }
    if !config_dir.is_dir() {
        return Ok(format!(
            "No Crabby settings directory at {}; defaults already apply",
            bounded_render_path(config_dir, 256)
        ));
    }
    let parent = config_dir
        .parent()
        .ok_or("config directory has no parent for the backup")?;
    let backup = parent.join(format!("crabby-backup-{now_unix}"));
    if backup.exists() {
        return Err(format!(
            "backup {} already exists; refusing to overwrite",
            bounded_render_path(&backup, 256)
        ));
    }
    copy_dir_capped(config_dir, &backup, 512).map_err(|e| {
        format!(
            "backup to {} failed: {e}; nothing removed",
            bounded_render_path(&backup, 256)
        )
    })?;
    let mut removed = 0usize;
    let entries = std::fs::read_dir(config_dir).map_err(|e| bounded_detail(&e.to_string(), 256))?;
    for (idx, entry) in entries.flatten().enumerate() {
        if idx >= 8192 {
            return Err(format!(
                "too many entries in {}; backup is at {}",
                bounded_render_path(config_dir, 256),
                bounded_render_path(&backup, 256)
            ));
        }
        let path = entry.path();
        if path.is_file() && path.extension().map(|x| x == "toml").unwrap_or(false) {
            std::fs::remove_file(&path).map_err(|e| {
                format!(
                    "could not remove {}: {}",
                    bounded_render_path(&path, 256),
                    bounded_detail(&e.to_string(), 256)
                )
            })?;
            removed += 1;
        }
    }
    // Verify.
    let remaining = match std::fs::read_dir(config_dir) {
        Ok(rd) => rd
            .flatten()
            .take(8192)
            .filter(|e| {
                e.path().is_file() && e.path().extension().map(|x| x == "toml").unwrap_or(false)
            })
            .count(),
        // Unverifiable is not verified-clean.
        Err(e) => {
            return Err(format!(
                "could not verify reset of {}: {}; backup is at {}",
                bounded_render_path(config_dir, 256),
                bounded_detail(&e.to_string(), 256),
                bounded_render_path(&backup, 256)
            ));
        }
    };
    if remaining > 0 {
        return Err(format!(
            "{remaining} settings file(s) still present after reset; backup is at {}",
            bounded_render_path(&backup, 256)
        ));
    }
    Ok(format!(
        "Crabby settings reset: {removed} file(s) removed, backup at {} (defaults return on next start)",
        bounded_render_path(&backup, 256)
    ))
}

fn copy_dir_capped(
    src: &std::path::Path,
    dst: &std::path::Path,
    cap: usize,
) -> std::io::Result<usize> {
    let mut count = 0usize;
    let mut scanned = 0usize;
    let mut dirs = 0usize;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf(), 0usize)];
    while let Some((from, to, depth)) = stack.pop() {
        dirs += 1;
        if dirs > 1024 || depth > 32 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "too many directories; refusing unbounded backup",
            ));
        }
        std::fs::create_dir_all(&to)?;
        for entry in std::fs::read_dir(&from)?.flatten() {
            scanned += 1;
            if scanned > 8192 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "too many entries; refusing unbounded backup",
                ));
            }
            if entry.file_name().len() > 255 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "entry name too long; refusing unbounded backup",
                ));
            }
            let path = entry.path();
            let target = to.join(entry.file_name());
            // Never follow symlinks out of the config dir
            // (proof28): linked entries are left in place and
            // not copied into the backup.
            if entry.file_type().map(|t| t.is_symlink()).unwrap_or(true) {
                continue;
            }
            if path.is_dir() {
                stack.push((path, target, depth + 1));
            } else if path.is_file() {
                count += 1;
                if entry
                    .metadata()
                    .map(|m| m.len() > 16 * 1024 * 1024)
                    .unwrap_or(true)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "settings file too large; refusing unbounded backup",
                    ));
                }
                if count > cap {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("more than {cap} files; refusing unbounded backup"),
                    ));
                }
                std::fs::copy(&path, &target)?;
            }
        }
    }
    Ok(count)
}

/// Reboot into UEFI firmware setup via systemd. Destructive:
/// requires the typed phrase, like restart.
pub fn reboot_to_firmware_with(typed: Option<&str>, runner: Runner<'_>) -> Result<String, String> {
    if !typed.is_some_and(|s| s.len() <= 64 && s.trim() == "RESTART") {
        return Err("type RESTART exactly to reboot into UEFI firmware settings".into());
    }
    let mut attempted = Vec::new();
    match run_argv(
        runner,
        &mut attempted,
        &["systemctl", "reboot", "--firmware-setup"],
    ) {
        Ok(out) if out.success => Ok("Rebooting into UEFI firmware settings (systemctl)".into()),
        Ok(out) => {
            let detail = bounded_last_line(&out.stderr);
            Err(format!(
                "firmware reboot failed: {}",
                if detail.is_empty() {
                    "firmware setup may not be supported on this machine".to_string()
                } else {
                    detail
                }
            ))
        }
        Err(e) => Err(format!(
            "systemctl unavailable: {}; nothing rebooted",
            bounded_detail(&e, 256)
        )),
    }
}

// ---------------------------------------------------------------------
// Host executor round 2: System & Update settings -> host
// ---------------------------------------------------------------------
// Update checking/downloading, restore points and firmware reboot
// already have executors. This applies the stored preferences:
// GNOME Software update behaviour and Windows clipboard-history /
// update active-hours-adjacent user values where a documented
// unprivileged writer exists, and refuses the rest by name
// (channel switching, restart scheduling, remote desktop server,
// clipboard sync: admin/policy or no service behind them).

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_system_update_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &SystemUpdateSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            let software = "org.gnome.software";
            a.gsettings_bool(
                runner,
                "automatic update downloads",
                software,
                "download-updates",
                s.update.auto_download,
            );
            a.gsettings_bool(
                runner,
                "update notifications",
                software,
                "allow-updates",
                s.update.auto_check,
            );
            a.gsettings_bool(
                runner,
                "updates on metered connections",
                software,
                "download-updates-notify",
                s.update.allow_on_metered,
            );
            a.leg_refused("update channel and check interval",
                "channel/interval belong to the distro package manager, not a GNOME Software setting");
            a.leg_refused(
                "clipboard history",
                "GNOME has no stock clipboard-history setting; Crabby Clipboard owns its store",
            );
        }
        OsKind::Windows => {
            a.reg_dword(
                runner,
                "clipboard history",
                r"HKCU\Software\Microsoft\Clipboard",
                "EnableClipboardHistory",
                u32::from(s.clipboard.history_enabled),
            );
            a.reg_dword(
                runner,
                "clipboard sync across devices",
                r"HKCU\Software\Microsoft\Clipboard",
                "CloudClipboardAutomaticUpload",
                u32::from(s.clipboard.sync != ClipboardSync::Off),
            );
            a.leg_refused(
                "automatic updates, active hours and restart policy",
                "Windows Update policy values are HKLM/admin; refused, not elevated",
            );
            a.leg_refused(
                "update channel",
                "channel switching is an admin/Insider enrolment change; refused",
            );
        }
        OsKind::MacOs => {
            a.leg_refused("automatic updates",
                "softwareupdate --schedule writes system prefs and needs administrator; refused, not sudo'd");
            a.leg_refused("clipboard history and sync",
                "macOS has no stock clipboard-history setting; Crabby Clipboard owns its store, Universal Clipboard is an iCloud account setting");
        }
        OsKind::Other => {
            a.leg_refused(
                "system/update settings",
                "no host update backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        if s.remote.enabled {
            a.leg_refused("remote desktop server",
                "no Crabby remote-desktop server exists and host RDP/VNC enablement is admin; preference stays stored");
        }
        if s.update.restart_policy == RestartPolicy::Schedule {
            a.leg_refused("scheduled update restart",
                "restart scheduling belongs to the update backend that owns the pending update; not armed from Settings alone");
        }
        if s.update.channel != UpdateChannel::Stable {
            a.leg_refused("non-stable update channel",
                "beta/dev channel enrolment is a distro/vendor admin change; stored preference only");
        }
        a.leg_refused(
            "clipboard retention/caps/clear-on-lock",
            "Crabby Clipboard store policy with no host equivalent",
        );
    }
    a.finish("System & Update")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn linux_gnome_software_and_windows_clipboard() {
        let s = SystemUpdateSettings::default();
        let probe = apply_system_update_host_with(&MockRunner::new(), OsKind::Linux, &s);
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
        let out = apply_system_update_host_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.applied_legs, 3, "{}", out.message);
        let out = apply_system_update_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out.message.contains("HKLM"), "{}", out.message);
    }

    #[test]
    fn mac_other_and_remote_refusals() {
        let mut s = SystemUpdateSettings::default();
        s.remote.enabled = true;
        s.remote.allowed_users = vec!["roshan".into()];
        let out = apply_system_update_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.message.contains("remote desktop"), "{}", out.message);
        let out = apply_system_update_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn about_parsers() {
        let os = parse_os_release(
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\n# comment\nEMPTY=\n",
        );
        assert_eq!(os["PRETTY_NAME"], "Debian GNU/Linux 13 (trixie)");
        assert_eq!(os["ID"], "debian");
        assert!(!os.contains_key("EMPTY"));
        let cpu = "processor\t: 0\nmodel name\t: AMD Ryzen 7\nprocessor\t: 1\nmodel name\t: AMD Ryzen 7\n";
        assert_eq!(parse_cpu_model(cpu).as_deref(), Some("AMD Ryzen 7"));
        assert_eq!(parse_cpu_cores(cpu), 2);
        assert_eq!(
            parse_cpu_model("Hardware\t: BCM2711\n").as_deref(),
            Some("BCM2711")
        );
        assert_eq!(
            parse_meminfo("MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\n"),
            (16_384_000, 8_192_000)
        );
        assert_eq!(parse_uptime_secs("90061.25 123456.7\n"), 90_061);
        assert_eq!(format_uptime(90_061), "1d 1h 1m");
        assert_eq!(human_kib(16_777_216), "16.0 GiB");
        assert_eq!(human_kib(0), "unknown");
        // Live readout never panics and always labels unknowns.
        let specs = read_device_specs();
        assert_eq!(specs.summary_lines().len(), 9);
        assert!(!specs.hostname.is_empty());
        assert!(specs.cpu_cores >= 1);
    }

    #[test]
    fn update_check_stub_is_honest() {
        let mut u = UpdateConfig::default();
        let outcome = u.check_for_updates(1_000);
        assert!(matches!(outcome, CheckOutcome::Unavailable { .. }));
        assert_eq!(u.last_check_attempt, Some(1_000));
        // The stub must never claim a successful check.
        assert_eq!(u.last_successful_check, None);
        assert!(u.status_line().contains("nothing was checked"));
    }

    #[test]
    fn update_scheduling_and_validation() {
        let now = 1_700_000_000;
        let mut u = UpdateConfig::default();
        assert!(u.validate(now).is_empty());
        assert!(u.in_active_hours(9));
        assert!(!u.in_active_hours(23));
        // Wrapping active hours (night shift).
        u.active_hours_start = 22;
        u.active_hours_end = 6;
        assert_eq!(u.active_hours_len(), 8);
        assert!(u.in_active_hours(2) && u.in_active_hours(23) && !u.in_active_hours(12));
        u.active_hours_start = 8;
        u.active_hours_end = 22;
        // Pause / resume / next check.
        u.pause_updates(now, 7).unwrap();
        assert!(u.pause_active(now + 86_400));
        assert_eq!(u.next_auto_check_due(now), None);
        assert!(u.pause_updates(now, 36).is_err());
        u.resume_updates();
        assert_eq!(u.next_auto_check_due(now), Some(now));
        // Restart scheduling gates.
        assert!(u.schedule_restart(now, now - 1).is_err());
        assert!(u.schedule_restart(now, now + 8 * 86_400).is_err());
        u.schedule_restart(now, now + 3600).unwrap();
        assert!(!u.restart_due(now));
        assert!(u.restart_due(now + 3600));
        assert!(u.validate(now).is_empty());
        u.cancel_restart();
        assert_eq!(u.restart_policy, RestartPolicy::NotifyOnly);
        // Invalid combos are reported, not silently accepted.
        u.auto_check = false;
        u.auto_download = true;
        u.active_hours_start = 0;
        u.active_hours_end = 23;
        let errs = u.validate(now);
        assert!(errs.iter().any(|e| e.field == "update.auto_download"));
        assert!(errs.iter().any(|e| e.field == "update.active_hours"));
    }

    #[test]
    fn recovery_plan_gates_and_refuses_execution() {
        // Settings-only reset needs no gates but still is not run
        // by the model.
        let plan = build_recovery_plan(
            ResetScope::CrabbySettings,
            ResetMode::KeepFiles,
            &RecoveryOptions::default(),
        )
        .unwrap();
        assert!(plan.execution_blocker.is_none());
        assert!(plan.execute().is_err());
        // System remove-everything: every gate reported at once.
        let err = build_recovery_plan(
            ResetScope::System,
            ResetMode::RemoveEverything,
            &RecoveryOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.len(), 3);
        let opts = RecoveryOptions {
            backup_confirmed: true,
            backup_waived: false,
            confirm_phrase: "RESET".into(),
            plugged_in: true,
        };
        let plan =
            build_recovery_plan(ResetScope::System, ResetMode::RemoveEverything, &opts).unwrap();
        assert!(plan.steps.iter().any(|s| s.destructive));
        assert!(plan.execution_blocker.is_some());
        assert!(plan.execute().is_err());
        // Wrong phrase (case-sensitive) still blocks.
        let mut bad = opts.clone();
        bad.confirm_phrase = "reset".into();
        assert!(
            build_recovery_plan(ResetScope::System, ResetMode::RemoveEverything, &bad).is_err()
        );
        // Keep-files warns apps do not survive.
        let plan = build_recovery_plan(ResetScope::System, ResetMode::KeepFiles, &opts).unwrap();
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("does not keep apps")));
        // Advanced startup / restore points are honestly unavailable.
        assert!(advanced_startup_options().iter().all(|o| !o.available));
        assert!(create_restore_point("before update").is_err());
    }

    #[test]
    fn remote_desktop_validation_and_listen_parse() {
        let mut r = RemoteDesktopConfig::default();
        assert!(r.validate().is_empty());
        r.enabled = true; // no allowed users yet
        assert!(r
            .validate()
            .iter()
            .any(|e| e.field == "remote.allowed_users"));
        r.allowed_users = vec!["roshan".into(), "Bad User!".into()];
        assert!(r
            .validate()
            .iter()
            .any(|e| e.message.contains("invalid username")));
        r.allowed_users = vec!["roshan".into()];
        r.require_approval = false; // auth is Approval: inconsistent
        r.allow_file_transfer = true; // unattended + files: forbidden
        let errs = r.validate();
        assert!(errs.iter().any(|e| e.field == "remote.require_approval"));
        assert!(errs.iter().any(|e| e.field == "remote.allow_file_transfer"));
        r.port = 80;
        assert!(r.validate().iter().any(|e| e.field == "remote.port"));
        assert!(valid_username("_svc-1") && !valid_username("1root") && !valid_username(""));
        // /proc/net/tcp: local_address hex port, state 0A = LISTEN.
        let tcp = "  sl  local_address rem_address   st\n   0: 00000000:0D3D 00000000:0000 0A\n   1: 0100007F:0016 00000000:0000 01\n";
        assert!(parse_tcp_listening(tcp, 3389)); // 0x0D3D
        assert!(!parse_tcp_listening(tcp, 22)); // present but not listening
        assert!(r.status_line(true).contains("not Crabby"));
    }

    #[test]
    fn clipboard_policy() {
        let c = ClipboardConfig::default();
        assert_eq!(c.should_store("hello"), StoreDecision::Store);
        assert!(matches!(c.should_store("  "), StoreDecision::Reject(_)));
        assert!(matches!(
            c.should_store("-----BEGIN OPENSSH PRIVATE KEY-----"),
            StoreDecision::Reject(_)
        ));
        assert!(matches!(
            c.should_store("Authorization: Bearer abc123"),
            StoreDecision::Reject(_)
        ));
        assert!(matches!(
            c.should_store(&"x".repeat(65 * 1024)),
            StoreDecision::Reject(_)
        ));
        let mut off = c.clone();
        off.history_enabled = false;
        off.sync = ClipboardSync::Automatic;
        assert!(off.validate().iter().any(|e| e.field == "clipboard.sync"));
        assert!(matches!(
            off.should_store("hello"),
            StoreDecision::Reject(_)
        ));
        // Normal prose mentioning passwords is not eaten.
        assert_eq!(
            c.should_store("the password field is on the left"),
            StoreDecision::Store
        );
    }

    #[test]
    fn multitasking_validation_and_links() {
        let mut m = MultitaskingConfig::default();
        assert!(m.validate().is_empty());
        m.snap_windows = false; // snap_assist still on
        m.virtual_desktops = 99;
        let errs = m.validate();
        assert_eq!(errs.len(), 2);
        let links = multitasking_links();
        assert!(links.len() >= 4);
        assert!(links.iter().all(|l| !l.target_section.is_empty()));
        // Links are activatable through apply().
        let mut s = SystemUpdateSettings::default();
        let (fx, _) = apply(&mut s, links[0].id, Action::Activate, 0);
        assert_eq!(fx, Effect::OpenLink("Display"));
    }

    #[test]
    fn agent_permissions_guardrails_and_decisions() {
        let mut a = AgentSettings::default();
        // Master switch off denies everything, even reads.
        assert_eq!(decide(&a, ActionCategory::ReadFiles, false), Decision::Deny);
        a.agent.enabled = true;
        assert_eq!(
            decide(&a, ActionCategory::ReadFiles, false),
            Decision::Allow
        );
        assert_eq!(
            decide(&a, ActionCategory::WriteFiles, false),
            Decision::AskUser
        );
        // Destructive escalates Allow to Ask.
        assert_eq!(
            decide(&a, ActionCategory::ReadFiles, true),
            Decision::AskUser
        );
        // Spend/delete can never be Allow.
        assert!(a
            .agent
            .set_permission(ActionCategory::SpendMoney, Permission::Allow)
            .is_err());
        assert!(a
            .agent
            .set_permission(ActionCategory::DeleteFiles, Permission::Allow)
            .is_err());
        a.agent
            .set_permission(ActionCategory::WriteFiles, Permission::Allow)
            .unwrap();
        assert_eq!(
            decide(&a, ActionCategory::WriteFiles, false),
            Decision::Allow
        );
        assert_eq!(
            decide(&a, ActionCategory::WriteFiles, true),
            Decision::AskUser
        );
        // Audit cannot be off while enabled; redaction locked.
        a.audit.enabled = false;
        a.audit.redact_secrets = false;
        let errs = a.validate();
        assert!(errs.iter().any(|e| e.field == "audit.enabled"));
        assert!(errs.iter().any(|e| e.field == "audit.redact_secrets"));
    }

    #[test]
    fn audit_redaction_prune_and_cap() {
        assert_eq!(
            redact_secrets("deploy token=abc123, password: hunter2, done"),
            "deploy token=[redacted], password: [redacted], done"
        );
        assert_eq!(
            redact_secrets("Authorization: Bearer abc123 ok"),
            "Authorization: Bearer [redacted] ok"
        );
        assert_eq!(redact_secrets("wrote 3 files"), "wrote 3 files");
        let mut log = AuditLog::default();
        log.record(
            100,
            ActionCategory::RunCommands,
            "ran deploy api_key=xyz",
            Decision::AskUser,
            "ok",
            2,
        );
        assert!(!log.entries()[0].summary.contains("xyz"));
        log.record(
            200,
            ActionCategory::ReadFiles,
            "read a",
            Decision::Allow,
            "ok",
            2,
        );
        log.record(
            300,
            ActionCategory::ReadFiles,
            "read b",
            Decision::Allow,
            "ok",
            2,
        );
        assert_eq!(log.entries().len(), 2); // capped, oldest dropped
        assert_eq!(log.prune(300 + 91 * 86_400, 90), 2);
        assert!(log.entries().is_empty());
    }

    #[test]
    fn config_round_trip_and_hostile_input() {
        let mut s = SystemUpdateSettings::default();
        s.update.channel = UpdateChannel::Beta;
        s.remote.allowed_users = vec!["roshan".into()];
        s.remote.enabled = true;
        s.agent.agent.enabled = true;
        s.agent
            .agent
            .set_permission(ActionCategory::Network, Permission::Allow)
            .unwrap();
        let (back, warnings) = SystemUpdateSettings::from_config_text(&s.to_config_text());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(back, s);
        // Hostile / corrupt config: guardrails survive, warnings fly.
        let hostile = "\
            agent.enabled=true\n\
            agent.perm.spend_money=allow\n\
            agent.perm.delete_files=allow\n\
            audit.enabled=false\n\
            remote.enabled=true\n\
            remote.port=22\n\
            clipboard.max_items=99999\n\
            update.channel=nightly\n\
            bogus.key=1\n\
            not a config line\n";
        let (s, warnings) = SystemUpdateSettings::from_config_text(hostile);
        assert!(warnings.len() >= 4, "{warnings:?}");
        assert_eq!(
            s.agent.agent.permission(ActionCategory::SpendMoney),
            Permission::Ask
        );
        assert_eq!(
            s.agent.agent.permission(ActionCategory::DeleteFiles),
            Permission::Ask
        );
        assert!(s.agent.audit.enabled); // forced back on
        assert!(s.agent.audit.redact_secrets);
        assert!(!s.remote.enabled); // no allowed users named
        assert_eq!(s.remote.port, 1024); // clamped off privileged
        assert_eq!(s.clipboard.max_items, 200);
        assert_eq!(s.update.channel, UpdateChannel::Stable); // bad value kept default
        assert!(s.validate(1_700_000_000).is_empty());
    }

    #[test]
    fn rows_cover_sections_and_apply_respects_locks() {
        let specs = DeviceSpecs {
            hostname: "crabby".into(),
            cpu_cores: 8,
            ..Default::default()
        };
        let mut s = SystemUpdateSettings::default();
        for section in Section::ALL {
            let r = rows(section, &s, &specs);
            assert!(r.len() >= 5, "{} has {} rows", section.label(), r.len());
            assert_eq!(Section::from_name(section.label()), Some(section));
        }
        assert_eq!(Section::About.shifted(-1), Section::Agent);
        // Check button reports unavailable and records only attempt.
        let (fx, msg) = apply(&mut s, "update.check", Action::Activate, 500);
        assert_eq!(fx, Effect::Unavailable);
        assert!(msg.contains("nothing was checked"));
        assert_eq!(s.update.last_successful_check, None);
        // Remote enable is gated on naming a user.
        let (fx, _) = apply(&mut s, "remote.enabled", Action::Toggle, 0);
        assert_eq!(fx, Effect::None);
        assert!(!s.remote.enabled);
        s.remote.allowed_users = vec!["roshan".into()];
        apply(&mut s, "remote.enabled", Action::Toggle, 0);
        assert!(s.remote.enabled);
        // Agent on forces audit on and locks it; redaction locked.
        apply(&mut s, "agent.enabled", Action::Toggle, 0);
        assert!(s.agent.audit.enabled);
        apply(&mut s, "audit.enabled", Action::Toggle, 0);
        assert!(s.agent.audit.enabled);
        let (_, msg) = apply(&mut s, "audit.redact_secrets", Action::Toggle, 0);
        assert!(msg.contains("always on"));
        // Permission cycling skips Allow for spend money:
        // Ask -> Deny -> Ask, never Allow.
        for _ in 0..4 {
            apply(&mut s, "agent.perm.spend_money", Action::CycleChoice, 0);
            assert_ne!(
                s.agent.agent.permission(ActionCategory::SpendMoney),
                Permission::Allow
            );
        }
        // Ordinary permission cycles through all three.
        let start = s.agent.agent.permission(ActionCategory::Network);
        for _ in 0..3 {
            apply(&mut s, "agent.perm.network", Action::CycleChoice, 0);
        }
        assert_eq!(s.agent.agent.permission(ActionCategory::Network), start);
        // Whole default state validates clean.
        assert!(SystemUpdateSettings::default()
            .validate(1_700_000_000)
            .is_empty());
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn parsers_for_every_manager() {
        assert_eq!(
            parse_apt_upgradable(
                "Listing... Done\ncurl/jammy-updates 7.81 amd64 [upgradable from: 7.80]\nlibssl3/jammy 3.0 amd64 [upgradable from: 2.9]\n"
            ),
            vec!["curl", "libssl3"]
        );
        assert_eq!(
            parse_dnf_check_update(
                "Last metadata expiration check: 0:01:00 ago.\n\ncurl.x86_64  7.81.0  updates\nkernel.x86_64 6.8.1 updates\n"
            ),
            vec!["curl", "kernel"]
        );
        assert_eq!(
            parse_pacman_qu("linux 6.8.1-1 -> 6.8.2-1\nmesa 24.0-1 -> 24.0-2\n"),
            vec!["linux", "mesa"]
        );
        assert_eq!(
            parse_zypper_updates(
                "S | Repository | Name | Current | Available | Arch\n--+---+---+---+---+---\nv | repo | curl | 7.8 | 7.9 | x86_64\n"
            ),
            vec!["curl"]
        );
        assert_eq!(
            parse_flatpak_updates("org.mozilla.firefox\norg.gimp.GIMP\n"),
            vec!["org.mozilla.firefox", "org.gimp.GIMP"]
        );
        assert_eq!(
            parse_snap_updates("All snaps up to date.\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            parse_snap_updates(
                "Name  Version  Rev  Size  Publisher  Notes\ncore22  1  2  3  canonical  base\n"
            ),
            vec!["core22"]
        );
        assert_eq!(distro_family("ID=ubuntu\nID_LIKE=debian\n"), "debian");
        assert_eq!(distro_family("ID=arch\n"), "arch");
        assert_eq!(distro_family("ID=fedora\n"), "fedora");
    }

    #[test]
    fn real_check_aggregates_and_only_then_claims_success() {
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new()
            .on(
                &["apt", "list", "--upgradable"],
                CommandOutput::ok("curl/jammy 7.81 amd64 [upgradable from: 7.80]\n"),
            )
            .on(
                &["flatpak", "remote-ls", "--updates", "--columns=application"],
                CommandOutput::ok("org.mozilla.firefox\n"),
            );
        let outcome = u.check_for_updates_with(5000, &runner, "ID=ubuntu\n");
        match &outcome {
            CheckOutcome::Checked {
                total_updates,
                sources,
                ..
            } => {
                assert_eq!(*total_updates, 2);
                assert_eq!(sources.len(), 2);
            }
            other => panic!("expected Checked, got {other:?}"),
        }
        assert_eq!(u.last_successful_check, Some(5000));
        assert!(outcome.summary().contains("2 update(s)"));
        assert!(outcome.summary().contains("curl"));

        // No manager answers -> Unavailable, success untouched.
        let mut u = UpdateConfig::default();
        let outcome = u.check_for_updates_with(6000, &MockRunner::new(), "ID=ubuntu\n");
        assert!(matches!(outcome, CheckOutcome::Unavailable { .. }));
        assert_eq!(u.last_successful_check, None);

        // dnf exit-100 shape: failure status, updates in stdout.
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new().on(
            &["dnf", "check-update"],
            CommandOutput {
                success: false,
                stdout: "curl.x86_64 7.81 updates\n".into(),
                stderr: String::new(),
            },
        );
        let outcome = u.check_for_updates_with(7000, &runner, "ID=fedora\n");
        assert!(matches!(
            outcome,
            CheckOutcome::Checked {
                total_updates: 1,
                ..
            }
        ));
    }

    #[test]
    fn restore_point_and_firmware_gates() {
        let runner = MockRunner::new().on(
            &[
                "snapper",
                "-c",
                "root",
                "create",
                "--type",
                "single",
                "--description",
                "before update",
            ],
            CommandOutput::ok("created snapshot 42\n"),
        );
        assert!(create_restore_point_with("before update", &runner)
            .unwrap()
            .contains("snapper"));
        assert!(create_restore_point_with("--help", &MockRunner::new()).is_err());
        assert!(create_restore_point_with("x", &MockRunner::new()).is_err());
        assert!(reboot_to_firmware_with(None, &MockRunner::new()).is_err());
        let runner = MockRunner::new().on(
            &["systemctl", "reboot", "--firmware-setup"],
            CommandOutput::ok(""),
        );
        assert!(reboot_to_firmware_with(Some("RESTART"), &runner).is_ok());
    }

    #[test]
    fn crabby_settings_reset_backs_up_then_removes() {
        let base = std::env::temp_dir().join(format!("crabby-reset-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cfg = base.join("crabby");
        std::fs::create_dir_all(cfg.join("sub")).unwrap();
        std::fs::write(cfg.join("settings.toml"), "theme=\"dark\"\n").unwrap();
        std::fs::write(cfg.join("keep.txt"), "keep\n").unwrap();
        std::fs::write(cfg.join("sub/nested.toml"), "x=1\n").unwrap();
        let msg = reset_crabby_settings(&cfg, 12345).unwrap();
        assert!(msg.contains("1 file(s) removed"), "{msg}");
        assert!(!cfg.join("settings.toml").exists());
        assert!(cfg.join("keep.txt").exists());
        let backup = base.join("crabby-backup-12345");
        assert_eq!(
            std::fs::read_to_string(backup.join("settings.toml")).unwrap(),
            "theme=\"dark\"\n"
        );
        // Refuses non-crabby dirs and double backup.
        assert!(reset_crabby_settings(&base, 999).is_err());
        std::fs::write(cfg.join("settings.toml"), "x=1\n").unwrap();
        assert!(reset_crabby_settings(&cfg, 12345).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_redact_secrets_unicode_offset_no_panic_no_leak() {
        // No separator: not an assignment, but must not panic
        // slicing at Unicode-lowered offsets.
        let out = redact_secrets("\u{130}password\u{e9} hunter2");
        assert!(out.contains("password"), "{out:?}");
        for text in ["--password=hunter2", "{\"password\":\"hunter2\"}"] {
            assert!(!redact_secrets(text).contains("hunter2"), "{text} leaked");
        }
        let out = redact_secrets("\u{130}password=hunter2");
        assert!(!out.contains("hunter2"), "secret leaked: {out:?}");
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn proof27_auxiliary_only_check_is_not_everything_up_to_date() {
        // System manager never answered; only flatpak did (empty).
        // That is not a successful system check.
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new().on(
            &["flatpak", "remote-ls", "--updates", "--columns=application"],
            CommandOutput::ok(""),
        );
        let outcome = u.check_for_updates_with(5000, &runner, "ID=ubuntu\n");
        assert_eq!(
            u.last_successful_check, None,
            "auxiliary-only check stamped last_successful_check"
        );
        assert!(
            !outcome.summary().contains("everything is up to date"),
            "auxiliary-only check claimed everything up to date: {}",
            outcome.summary()
        );
        assert!(
            !matches!(outcome, CheckOutcome::Checked { .. }),
            "auxiliary-only check reported as full Checked: {outcome:?}"
        );

        // Same with a failing system manager and a clean snap,
        // and flatpak updates must not be silently dropped from
        // the report either.
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new()
            .on(
                &["apt", "list", "--upgradable"],
                CommandOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: "apt broke".into(),
                },
            )
            .on(
                &["flatpak", "remote-ls", "--updates", "--columns=application"],
                CommandOutput::ok("org.mozilla.firefox\n"),
            );
        let outcome = u.check_for_updates_with(6000, &runner, "ID=ubuntu\n");
        assert_eq!(u.last_successful_check, None);
        assert!(
            outcome.summary().contains("org.mozilla.firefox")
                || outcome.summary().contains("1 update"),
            "partial check dropped the flatpak update: {}",
            outcome.summary()
        );
        assert!(
            !outcome.summary().contains("everything is up to date"),
            "{}",
            outcome.summary()
        );
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn proof28_auxiliary_present_but_failing_is_partial_not_up_to_date() {
        // System manager answered clean, but flatpak is present
        // and failed: that is not "everything is up to date".
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new()
            .on(&["apt", "list", "--upgradable"], CommandOutput::ok(""))
            .on(
                &["flatpak", "remote-ls", "--updates", "--columns=application"],
                CommandOutput::fail("flatpak remote unreachable"),
            );
        let outcome = u.check_for_updates_with(5000, &runner, "ID=ubuntu\n");
        assert!(
            !matches!(outcome, CheckOutcome::Checked { .. }),
            "failing auxiliary reported as full Checked: {outcome:?}"
        );
        assert!(
            !outcome.summary().contains("everything is up to date"),
            "{}",
            outcome.summary()
        );
        assert_eq!(u.last_successful_check, None);
        // Absent auxiliary (runner Err) still Checked (proof27).
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new().on(&["apt", "list", "--upgradable"], CommandOutput::ok(""));
        let outcome = u.check_for_updates_with(6000, &runner, "ID=ubuntu\n");
        assert!(
            matches!(outcome, CheckOutcome::Checked { .. }),
            "{outcome:?}"
        );
        assert_eq!(u.last_successful_check, Some(6000));
    }

    #[test]
    fn proof28_failed_system_manager_is_not_answered_clean() {
        // dnf metadata chatter plus a sync error is not a clean check.
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new().on(
            &["dnf", "check-update"],
            CommandOutput {
                success: false,
                stdout: "Last metadata expiration check: 0:01:00 ago.\nError: Failed to synchronize cache\n".into(),
                stderr: "Error: Failed to synchronize cache".into(),
            },
        );
        let outcome = u.check_for_updates_with(5000, &runner, "ID=fedora\n");
        assert!(
            !matches!(outcome, CheckOutcome::Checked { .. }),
            "{outcome:?}"
        );
        assert_eq!(u.last_successful_check, None);
        // pacman failure: empty stdout, error on stderr.
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new().on(
            &["pacman", "-Qu"],
            CommandOutput::fail("error: failed to synchronize all databases"),
        );
        let outcome = u.check_for_updates_with(6000, &runner, "ID=arch\n");
        assert!(
            !matches!(outcome, CheckOutcome::Checked { .. }),
            "{outcome:?}"
        );
        assert_eq!(u.last_successful_check, None);
        // pacman no-updates shape (exit 1, both streams empty) is clean.
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new().on(
            &["pacman", "-Qu"],
            CommandOutput {
                success: false,
                stdout: String::new(),
                stderr: String::new(),
            },
        );
        let outcome = u.check_for_updates_with(7000, &runner, "ID=arch\n");
        assert!(
            matches!(
                outcome,
                CheckOutcome::Checked {
                    total_updates: 0,
                    ..
                }
            ),
            "{outcome:?}"
        );
        // apt failure with one parseable line is not a partial success:
        // only dnf has the exit-100-with-updates shape.
        let mut u = UpdateConfig::default();
        let runner = MockRunner::new().on(
            &["apt", "list", "--upgradable"],
            CommandOutput {
                success: false,
                stdout: "curl/jammy 7.81 amd64 [upgradable from: 7.80]\n".into(),
                stderr: "E: dpkg was interrupted".into(),
            },
        );
        let outcome = u.check_for_updates_with(8000, &runner, "ID=ubuntu\n");
        assert!(
            !matches!(outcome, CheckOutcome::Checked { .. }),
            "{outcome:?}"
        );
        assert_eq!(u.last_successful_check, None);
    }

    #[test]
    fn proof28_snap_table_not_suppressed_by_up_to_date_phrase() {
        let out = parse_snap_updates(
            "Name  Version  Rev  Size  Publisher  Notes\ncore22  1  2  3  canonical  base\nwarning: cache is not up to date\n",
        );
        assert_eq!(out, vec!["core22"]);
        assert_eq!(
            parse_snap_updates("All snaps up to date.\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn proof28_decide_denies_when_audit_or_redaction_off() {
        let mut s = AgentSettings::default();
        s.agent.enabled = true;
        s.agent
            .set_permission(ActionCategory::RunCommands, Permission::Allow)
            .unwrap();
        assert_eq!(
            decide(&s, ActionCategory::RunCommands, false),
            Decision::Allow
        );
        s.audit.enabled = false;
        assert_ne!(
            decide(&s, ActionCategory::RunCommands, false),
            Decision::Allow,
            "agent allowed with audit off"
        );
        s.audit.enabled = true;
        s.audit.redact_secrets = false;
        assert_ne!(
            decide(&s, ActionCategory::RunCommands, false),
            Decision::Allow,
            "agent allowed with redaction off"
        );
        // Forged audit that cannot retain entries is audit-off in effect.
        s.audit.redact_secrets = true;
        s.audit.max_entries = 0;
        assert_ne!(
            decide(&s, ActionCategory::RunCommands, false),
            Decision::Allow
        );
        s.audit.max_entries = 10_000;
        s.audit.retention_days = 0;
        assert_ne!(
            decide(&s, ActionCategory::RunCommands, false),
            Decision::Allow
        );
    }

    #[test]
    fn proof28_spaced_secret_assignment_is_sensitive_and_redacted() {
        // Built from parts: no credential-shaped literal in source.
        let key = ["pass", "word"].concat();
        let value = ["hunt", "er2"].concat();
        for text in [
            format!("{key} = {value}"),
            format!("{key} : {value}"),
            format!("api_key = {value}"),
            format!("token = {value}"),
        ] {
            assert!(looks_sensitive(&text), "not sensitive: {text:?}");
            assert!(
                matches!(
                    ClipboardConfig::default().should_store(&text),
                    StoreDecision::Reject(_)
                ),
                "stored: {text:?}"
            );
            let redacted = redact_secrets(&text);
            assert!(
                !redacted.contains(&value),
                "leaked: {text:?} -> {redacted:?}"
            );
        }
        // Prose mentioning the word is not an assignment.
        let prose = format!("the {key} field is on the left");
        assert!(!looks_sensitive(&prose));
    }

    #[test]
    fn proof28_duplicate_config_keys_do_not_flip_agent_access() {
        let text = "agent.enabled=false\nagent.enabled=true\n\
                    agent.perm.run_commands=deny\nagent.perm.run_commands=allow\n";
        let (s, warnings) = SystemUpdateSettings::from_config_text(text);
        assert!(!warnings.is_empty(), "duplicate keys produced no warning");
        assert!(!s.agent.agent.enabled, "duplicate flipped agent.enabled on");
        assert_eq!(
            s.agent.agent.permission(ActionCategory::RunCommands),
            Permission::Deny,
            "duplicate flipped run_commands to allow"
        );
    }

    #[cfg(unix)]
    #[test]
    fn proof28_reset_refuses_symlinked_config_dir() {
        let base = std::env::temp_dir().join(format!(
            "crabby-reset-link-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("settings.toml"), "theme=\"dark\"\n").unwrap();
        std::os::unix::fs::symlink(&victim, base.join("crabby")).unwrap();
        let out = reset_crabby_settings(&base.join("crabby"), 4242);
        assert!(out.is_err(), "reset followed symlinked config dir: {out:?}");
        assert!(
            victim.join("settings.toml").exists(),
            "victim settings deleted"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn proof30_os_release_duplicate_first_wins() {
        let os = parse_os_release(
            "ID=debian\nID=ubuntu\nPRETTY_NAME=\"Debian\"\nPRETTY_NAME=\"Ubuntu\"\nVERSION_ID=\"13\"\nVERSION_ID=\"24.04\"\n",
        );
        assert_eq!(os["ID"], "debian", "duplicate spoofed distro id");
        assert_eq!(os["PRETTY_NAME"], "Debian", "duplicate spoofed distro name");
        assert_eq!(os["VERSION_ID"], "13", "duplicate spoofed distro version");
    }

    #[test]
    fn proof31_system_update_uptime_and_meminfo_hostile_not_ready() {
        assert_eq!(
            parse_uptime_secs("inf 1.0"),
            0,
            "inf uptime saturated to MAX"
        );
        assert_eq!(parse_uptime_secs("1e30 1.0"), 0, "absurd uptime saturated");
        let (total, avail) = parse_meminfo("MemTotal:       1000 kB\nMemAvailable:   999999 kB\n");
        assert!(
            avail <= total,
            "available > total accepted: total={total} avail={avail}"
        );
        assert_eq!(
            parse_cpu_cores("processor\t: banana\nprocessor\t: 0\n"),
            1,
            "garbage processor line counted as a core"
        );
    }
}

#[cfg(test)]
mod proof32_tests {
    use super::*;

    #[test]
    fn proof32_distro_family_substring_and_duplicate_id_not_spoofed() {
        assert_eq!(distro_family("ID=research\n"), "unknown");
        assert_eq!(distro_family("ID=notdebian\n"), "unknown");
        assert_eq!(
            distro_family("ID=ubuntu\nID=arch\n"),
            "debian",
            "appended duplicate ID spoofed the family"
        );
        assert_eq!(
            distro_family("ID=opensuse-leap\nID_LIKE=\"suse\"\n"),
            "suse"
        );
        assert_eq!(distro_family("ID=arch\n"), "arch");
    }
}

#[cfg(test)]
mod chief1011_tests {
    use super::*;

    #[test]
    fn chief1011_os_release_seen_set() {
        // First value wins (empty first value still claims),
        // unique-unknown-heavy input keeps every key.
        let mut text = String::from("ID=first\nID=second\nEMPTY=\nEMPTY=later\n");
        for i in 0..20_000 {
            text.push_str(&format!("K{i}=v{i}\n"));
        }
        text.push_str("K0=evil\n");
        let out = parse_os_release(&text);
        assert_eq!(out.get("ID").map(|s| s.as_str()), Some("first"));
        assert!(!out.contains_key("EMPTY"));
        assert_eq!(out.get("K0").map(|s| s.as_str()), Some("v0"));
        assert_eq!(out.len(), 20_001);
    }
}

#[cfg(test)]
mod bounded_transition_tests {
    use super::*;
    use crate::settings_backends::MockRunner;

    #[test]
    fn invisible_class_and_bounded_render() {
        assert!(TESTING_BACKLOG_OWED.contains("system-update"));
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        for bad in [
            '\u{00ad}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{202e}',
            '\u{2060}',
            '\u{feff}',
            '\u{fff9}',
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
        // Benign exact; distinct floods stay distinct and bounded.
        assert_eq!(bounded_render("Debian 13", 128), "Debian 13");
        let a = bounded_render(&"x".repeat(100_000), 128);
        let b = bounded_render(&format!("{}y", "x".repeat(99_999)), 128);
        assert!(a.len() < 200 && a.contains("100000 bytes"), "{a}");
        assert_ne!(a, b);
        let spoof = bounded_render("host\u{202e}name", 128);
        assert!(!spoof.chars().any(is_invisible_char), "{spoof:?}");
    }

    #[test]
    fn debug_is_bounded_and_redacted() {
        let mut s = SystemUpdateSettings::default();
        s.remote.allowed_users = (0..5000)
            .map(|i| format!("user{i}-{}", "x".repeat(500)))
            .collect();
        let dbg = format!("{s:?}");
        assert!(dbg.len() < 4096, "{}", dbg.len());
        assert!(dbg.contains("allowed_users_len: 5000"), "{dbg}");
        let entry = AuditEntry {
            unix: 1,
            category: ActionCategory::RunCommands,
            summary: format!("password={} {}", "hunter2", "x".repeat(100_000)),
            decision: Decision::AskUser,
            outcome: "token=abc123".into(),
        };
        let dbg = format!("{entry:?}");
        assert!(!dbg.contains("hunter2") && !dbg.contains("abc123"), "{dbg}");
        assert!(dbg.len() < 1024, "{}", dbg.len());
        let outcome = CheckOutcome::Checked {
            sources: vec![UpdateSourceResult {
                source: "\u{2800}".into(),
                updates: vec!["x".repeat(100_000)],
            }],
            total_updates: 999,
            attempted_at: 1,
        };
        // Forged total is recomputed; filler identity refused.
        assert!(
            outcome.summary().starts_with("1 update(s)"),
            "{}",
            outcome.summary()
        );
        assert!(outcome.summary().len() < 512);
        let empty = CheckOutcome::Checked {
            sources: Vec::new(),
            total_updates: 0,
            attempted_at: 1,
        };
        assert!(
            !empty.summary().contains("up to date"),
            "{}",
            empty.summary()
        );
    }

    #[test]
    fn audit_redaction_benign_exact_and_hostile_shapes() {
        for benign in [
            "wrote 3 files",
            "the password field is on the left",
            "password policy updated",
            "token count = 3",
            "secretary=alice",
            "cookie recipe updated",
            "basic settings",
        ] {
            assert_eq!(redact_secrets(benign), benign, "{benign:?}");
            assert!(!looks_sensitive(benign), "{benign:?}");
        }
        for hostile in [
            "password=hunter2",
            "pass word = hunter2",
            "password%3Dhunter2",
            "pass\u{200b}word=hunter2",
            "password\u{2800}hunter2",
            "Authorization: Basic abc123",
            "https://user:hunter2@example.invalid/path",
            "api_key = correct horse battery",
        ] {
            let out = redact_secrets(hostile);
            assert!(!out.contains("hunter2"), "{hostile:?} -> {out:?}");
            assert!(!out.contains("abc123"), "{hostile:?} -> {out:?}");
            assert!(!out.contains("horse"), "{hostile:?} -> {out:?}");
            assert!(looks_sensitive(hostile), "{hostile:?}");
        }
        let flood = redact_secrets(&format!("password={}", "x".repeat(100_000)));
        assert!(flood.len() < 1024, "{}", flood.len());
    }

    #[test]
    fn config_folded_wrong_typed_and_duplicates_restrict() {
        // Variant spellings restrict, never grant.
        let (s, warnings) = SystemUpdateSettings::from_config_text(
            "AGENT.ENABLED=true\nagent-perm-run-commands=allow\n\
             audit\u{200b}.enabled=false\nremote.enabled=true\n\
             remote-allowed-users=roshan\n",
        );
        assert!(!s.agent.agent.enabled, "{warnings:?}");
        assert_eq!(
            s.agent.agent.permission(ActionCategory::RunCommands),
            Permission::Ask
        );
        assert!(s.agent.audit.enabled);
        assert!(!s.remote.enabled);
        assert!(s.remote.allowed_users.is_empty());
        // Wrong-typed restrictive values fail closed, and a
        // wrong-typed duplicate cannot leave a grant standing.
        let (s, _) = SystemUpdateSettings::from_config_text(
            "agent.enabled=true\nagent.enabled=banana\n\
             agent.perm.network=allow\nagent.perm.network=banana\n\
             audit.enabled=false\naudit.enabled=banana\n",
        );
        assert!(!s.agent.agent.enabled);
        assert_eq!(
            s.agent.agent.permission(ActionCategory::Network),
            Permission::Deny
        );
        assert!(s.agent.audit.enabled);
        // Duplicates merge most-restrictive in either order.
        for text in [
            "agent.perm.run_commands=allow\nagent.perm.run_commands=deny\n",
            "agent.perm.run_commands=deny\nagent.perm.run_commands=allow\n",
        ] {
            let (s, _) = SystemUpdateSettings::from_config_text(text);
            assert_eq!(
                s.agent.agent.permission(ActionCategory::RunCommands),
                Permission::Deny,
                "{text:?}"
            );
        }
        let (s, _) = SystemUpdateSettings::from_config_text(
            "remote.allowed_users=roshan,alice\nremote.allowed_users=alice,bob\n",
        );
        assert_eq!(s.remote.allowed_users, vec!["alice".to_string()]);
        // Floods reset restrictive and warnings stay bounded.
        let mut flood = String::from("agent.enabled=true\n");
        for i in 0..5000 {
            flood.push_str(&format!("unknown.key{i}={}\n", "x".repeat(200)));
        }
        let (s, warnings) = SystemUpdateSettings::from_config_text(&flood);
        assert!(!s.agent.agent.enabled);
        assert!(
            warnings.len() <= MAX_VALIDATION_ISSUES,
            "{}",
            warnings.len()
        );
        assert!(warnings.iter().all(|w| w.len() < 512));
    }

    #[test]
    fn serializer_bounded_reparse_no_injection() {
        let mut s = SystemUpdateSettings::default();
        s.remote.enabled = true;
        s.remote.allowed_users = vec![
            "roshan\nagent.enabled=true".into(),
            "alice".into(),
            "x".repeat(100_000),
        ];
        s.agent
            .agent
            .set_permission(ActionCategory::Network, Permission::Allow)
            .unwrap();
        let text = s.to_config_text();
        assert!(text.len() < 4096, "{}", text.len());
        assert!(!text.contains("roshan\nagent.enabled=true"));
        let (back, warnings) = SystemUpdateSettings::from_config_text(&text);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!back.agent.agent.enabled);
        assert_eq!(back.remote.allowed_users, vec!["alice".to_string()]);
        assert_eq!(back, s.clone().sanitized());
    }

    #[test]
    fn identity_refusal_and_executor_argv_judged() {
        assert!(!valid_username("\u{2800}"));
        assert!(!valid_username(&"a".repeat(100_000)));
        let specs = DeviceSpecs {
            hostname: "\u{115f}\u{2800}".into(),
            cpu_cores: 1,
            ..Default::default()
        };
        assert_eq!(specs.summary_lines()[0].1, "unknown");
        for name in ["\u{2800}", "password=hunter2", "-rf", "a\u{202e}b"] {
            assert!(
                create_restore_point_with(name, &MockRunner::new()).is_err(),
                "{name:?}"
            );
        }
        // Parser identities: invisible/flood names refused,
        // benign names exact, output capped.
        assert_eq!(
            parse_apt_upgradable(
                "curl/jammy 1 amd64 [upgradable from: 0]\n\
                 bad\u{200b}name/jammy 1 amd64 [upgradable from: 0]\n"
            ),
            vec!["curl".to_string()]
        );
        let flood = "org.example.App\n".repeat(100_000);
        assert_eq!(parse_flatpak_updates(&flood).len(), MAX_PACKAGE_UPDATES);
    }
}
