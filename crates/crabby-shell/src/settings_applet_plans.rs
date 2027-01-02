//! Round-4 guarded planning models for the Storage Spaces,
//! Optimize Drives, and Color Management applets.
//!
//! The earlier applet modules model stored state; this module
//! answers the next question — "what would happen if the user
//! asked for this?" — without doing any of it. Every planner
//! here is pure: it performs no I/O, spawns no helper, touches
//! no disk, filesystem, display, or daemon, and returns either
//! a plan describing the steps an integrator *would* take or
//! the full list of reasons the request is refused. Facts the
//! planner cannot check itself (whether a disk is really the
//! boot disk, whether an ICC header is really valid) are
//! supplied by the caller and documented as caller-supplied;
//! a plan is only as trustworthy as those inputs.
//!
//! Honesty rules carried over from the state modules:
//!
//! * Storage Spaces: system/boot disks are never pool members,
//!   and members holding data are refused unless the caller
//!   passes an explicit erasure acknowledgement. Capacity
//!   figures are conservative estimates (see
//!   [`plan_storage_pool`]), never promises about a real layout.
//! * Optimize: SSD/NVMe media get TRIM and never defrag, and
//!   only on filesystems this planner allowlists; spinning
//!   disks are merely *defrag-eligible* on the filesystems
//!   where defragmentation is a meaningful operation — the
//!   planner does not know fragmentation and does not claim
//!   defrag is needed. Unknown media is skipped with the
//!   reason stated rather than guessed at.
//! * Color: assignment steps name the colord-style device id
//!   an integrator would use, but colord is not driven from
//!   here and no profile file is read; the header-validity
//!   flag is the caller's word.

pub const MAX_POOL_MEMBERS: usize = 64;
pub const MAX_OPTIMIZE_DRIVES: usize = 64;
pub const MAX_DISPLAYS: usize = 64;
pub const MAX_ICC_PROFILES: usize = 256;
pub const MAX_COLOR_ASSIGNMENTS: usize = 64;
pub const MAX_PLAN_ID_LEN: usize = 128;
pub const MAX_PLAN_NAME_LEN: usize = 128;
pub const MAX_MOUNT_LEN: usize = 512;
pub const MAX_FILESYSTEM_LEN: usize = 32;
pub const MAX_PROFILE_PATH_LEN: usize = 4096;
/// Largest ICC profile this planner accepts (16 MiB). Real
/// display profiles are far smaller; anything bigger is a
/// caller bug or a hostile file, not a profile to assign.
pub const MAX_ICC_PROFILE_BYTES: u64 = 16 * 1024 * 1024;
/// Free-space floor (percent of size) below which an optimize
/// step carries a low-free-space warning. Exactly at the floor
/// does not warn.
pub const LOW_FREE_SPACE_PERCENT: u64 = 5;

// ------------------------------------------------------------ shared judgement

/// Owed verification, named in every bundle report:
/// real-hardware applet-plans smoke on Windows/macOS/Linux
/// (Storage Spaces pool creation, TRIM/defrag execution, and
/// colord ICC assignment against real disks, filesystems, and
/// displays); owner chief/hardware. Not claimed done. The
/// full shell suite uncontended is likewise still owed.
/// This module has no config parser, serializer, audit sink,
/// or executor surface: the echo surfaces judged here are the
/// planners' refusals, warnings, steps, and Debug/Display
/// rendering, and no helper is ever spawned.
pub const TESTING_BACKLOG_OWED: &str = "real-hardware applet-plans smoke on \
    Windows/macOS/Linux; owner chief/hardware; full shell suite uncontended owed";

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
/// selectors, tags (whole U+E0000..=U+E0FFF block),
/// alphanumeric fillers (U+115F/U+1160/U+3164/U+FFA0), Braille
/// blank U+2800, Khmer inherent, grapheme joiner, unassigned
/// Specials, and Zl/Zp separators (U+2028/U+2029). One shared
/// judgement across identity, filesystem, mount/path, name,
/// lookup, and every render sink in this file.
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

fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

/// Identity judgement: at least one visible alphanumeric.
/// Invisible-only (the fillers are alphanumeric by category,
/// so they must be excluded explicitly) or punctuation-only
/// identities are refused, never sanitized into a different
/// identity. Callers cap length before scanning.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
        .take(1024)
        .any(|c| c.is_alphanumeric() && !is_invisible_char(c) && !is_combining_mark(c))
}

/// One folded character, or `None` for a scan drop:
/// invisible/control material, combining marks, and every
/// separator/punctuation spelling. Fullwidth, circled,
/// mathematical, Cyrillic/Greek lookalike, and accented forms
/// fold to their ASCII base, so a respelling judges like its
/// literal twin for duplicate/lookup/credential judgement.
/// The stored spelling is never rewritten.
fn fold_char(c: char) -> Option<char> {
    if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
        return None;
    }
    let mapped = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{24b6}'..='\u{24cf}' => char::from_u32(c as u32 - 0x24b6 + u32::from(b'a')).unwrap_or(c),
        '\u{24d0}'..='\u{24e9}' => char::from_u32(c as u32 - 0x24d0 + u32::from(b'a')).unwrap_or(c),
        '\u{24ea}' => '0',
        '\u{2460}'..='\u{2468}' => char::from_u32(c as u32 - 0x2460 + u32::from(b'1')).unwrap_or(c),
        // Mathematical alphanumeric blocks (52 letters each:
        // capitals then smalls, holes fold to a neighbour and
        // only ever make judgement stricter).
        '\u{1d400}'..='\u{1d6a3}' => {
            let offset = (c as u32 - 0x1d400) % 52;
            char::from_u32(u32::from(b'a') + offset % 26).unwrap_or(c)
        }
        // Cyrillic / Greek lookalikes of Latin letters.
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
        // Armenian / IPA / small-capital lookalikes.
        '\u{0585}' | '\u{0578}' => 'o',
        '\u{057d}' => 'u',
        '\u{0251}' | '\u{1d00}' => 'a',
        '\u{0261}' | '\u{0262}' => 'g',
        '\u{029f}' => 'l',
        '\u{1d18}' => 'p',
        '\u{a731}' => 's',
        '\u{1d1b}' => 't',
        '\u{1d07}' => 'e',
        '\u{026a}' => 'i',
        '\u{0274}' => 'n',
        '\u{0280}' => 'r',
        // Accented Latin folds to its base letter.
        '\u{00e0}'..='\u{00e5}'
        | '\u{00c0}'..='\u{00c5}'
        | '\u{0101}'
        | '\u{0103}'
        | '\u{0105}'
        | '\u{00e6}'
        | '\u{00c6}' => 'a',
        '\u{00e8}'..='\u{00eb}'
        | '\u{00c8}'..='\u{00cb}'
        | '\u{0113}'
        | '\u{0115}'
        | '\u{0117}'
        | '\u{0119}'
        | '\u{011b}' => 'e',
        '\u{00ec}'..='\u{00ef}'
        | '\u{00cc}'..='\u{00cf}'
        | '\u{0129}'
        | '\u{012b}'
        | '\u{012d}'
        | '\u{012f}'
        | '\u{0131}' => 'i',
        '\u{00f2}'..='\u{00f6}'
        | '\u{00d2}'..='\u{00d6}'
        | '\u{014d}'
        | '\u{014f}'
        | '\u{0151}'
        | '\u{00f8}'
        | '\u{00d8}' => 'o',
        '\u{00f9}'..='\u{00fc}'
        | '\u{00d9}'..='\u{00dc}'
        | '\u{0169}'
        | '\u{016b}'
        | '\u{016d}'
        | '\u{016f}'
        | '\u{0171}'
        | '\u{0173}' => 'u',
        '\u{00fd}' | '\u{00ff}' | '\u{00dd}' | '\u{0177}' => 'y',
        '\u{00f1}' | '\u{00d1}' | '\u{0144}' | '\u{0146}' | '\u{0148}' => 'n',
        '\u{00e7}' | '\u{00c7}' | '\u{0107}' | '\u{0109}' | '\u{010b}' | '\u{010d}' => 'c',
        '\u{010f}' | '\u{0111}' | '\u{00f0}' | '\u{00d0}' => 'd',
        '\u{011d}' | '\u{011f}' | '\u{0121}' | '\u{0123}' => 'g',
        '\u{0125}' | '\u{0127}' => 'h',
        '\u{0135}' => 'j',
        '\u{0137}' => 'k',
        '\u{013a}' | '\u{013c}' | '\u{013e}' | '\u{0140}' | '\u{0142}' => 'l',
        '\u{0155}' | '\u{0157}' | '\u{0159}' => 'r',
        '\u{015b}' | '\u{015d}' | '\u{015f}' | '\u{0161}' | '\u{00df}' => 's',
        '\u{0163}' | '\u{0165}' | '\u{0167}' | '\u{00fe}' | '\u{00de}' => 't',
        '\u{017a}' | '\u{017c}' | '\u{017e}' => 'z',
        _ => c,
    };
    if mapped.is_ascii_alphanumeric() {
        Some(mapped.to_ascii_lowercase())
    } else {
        None
    }
}

/// Fold with a cap on the folded output only. Scan drops
/// (invisible padding, separators, combining marks) never
/// count toward the cap, so padding cannot shield a
/// respelling from judgement; callers bound the raw length
/// first so the scan itself stays bounded.
fn fold_key_bounded(key: &str, max_out: usize) -> Option<String> {
    let mut out = String::new();
    for c in key.chars() {
        if let Some(mapped) = fold_char(c) {
            if out.len() >= max_out {
                return None;
            }
            out.push(mapped);
        }
    }
    Some(out)
}

/// Folded identity key for duplicate judgement, or `None`
/// when the raw identity is over its cap (judged invalid on
/// length alone; a flood is never folded or cloned).
fn folded_identity_key(id: &str) -> Option<String> {
    if id.len() > MAX_PLAN_ID_LEN {
        return None;
    }
    fold_key_bounded(id, MAX_PLAN_ID_LEN)
}

fn sanitize_render(text: &str, max_chars: usize) -> String {
    text.chars()
        .take(max_chars.saturating_mul(4).saturating_add(256))
        .filter(|c| !c.is_control() && !is_invisible_char(*c))
        .take(max_chars)
        .collect()
}

/// Render at most `max_chars` clean chars for any echo sink
/// (Display, Debug, refusal/warning text, plan description).
/// Benign in-cap text with no control/invisible/credential
/// material is exact. Anything else keeps a sanitized,
/// credential-redacted head, the true byte length, and a
/// hash of the redacted head/tail windows, so distinct
/// floods stay distinct without unbounded output and a
/// truncated or sanitized spelling never collides silently
/// with a benign one. Only bounded prefix/tail windows are
/// scanned, however large the forged input. A prefix window
/// that ends inside an authority (no terminator seen, text
/// continues) fails closed: the whole possibly-unterminated
/// authority segment is redacted, so no part of a userinfo
/// value straddling the window is ever emitted, however
/// long that value is.
fn bounded_render(text: &str, max_chars: usize) -> String {
    // Joiner padding never counts toward the scan window:
    // a flood of invisible material cannot push a
    // credential shape past the judged prefix. Total scan
    // stays bounded however large the padding flood is.
    let window = max_chars.saturating_mul(4).saturating_add(256);
    let mut prefix = String::new();
    let mut counted = 0usize;
    for c in text.chars().take(window.saturating_add(8192)) {
        if counted > window {
            break;
        }
        if !is_joiner_char(c) {
            counted += 1;
        }
        prefix.push(c);
    }
    let (redacted, authority_straddle) =
        redact_credentials_window(&prefix, prefix.len() < text.len());
    let clean = sanitize_render(&redacted, max_chars);
    if prefix.len() == text.len()
        && text.chars().take(max_chars + 1).count() <= max_chars
        && clean == text
    {
        return text.to_string();
    }
    // Tail window at a char boundary, redacted before hashing
    // so the hash never covers raw credential material.
    let mut tail_start = text.len().saturating_sub(512);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let tail_redacted = redact_credentials(&text[tail_start..]);
    // When the head window ended inside an authority, the
    // tail window may start inside that same userinfo value:
    // hash only from its first terminator/@ onward, never
    // the possibly-secret fragment before it.
    let tail_source: &str = if authority_straddle {
        match tail_redacted.find(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '@' | '/'
                        | '\\'
                        | '?'
                        | '#'
                        | ','
                        | ';'
                        | ')'
                        | ']'
                        | '}'
                        | '"'
                        | '\''
                        | '<'
                        | '>'
                )
        }) {
            Some(pos) => &tail_redacted[pos..],
            None => "",
        }
    } else {
        &tail_redacted
    };
    let tail_full = sanitize_render(tail_source, 512);
    let tail_clean: String = tail_full
        .chars()
        .skip(tail_full.chars().count().saturating_sub(256))
        .collect();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in clean.bytes().chain(tail_clean.bytes()) {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{clean}...({} bytes, {hash:016x})", text.len())
}

/// Bound a hostile string before echoing it in a message.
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

/// Bounded comma join for warning/refusal id lists: at most
/// eight bounded entries plus the true total, however large
/// a forged vec is.
fn bounded_join(items: &[String]) -> String {
    let mut parts: Vec<String> = items
        .iter()
        .take(8)
        .map(|item| bounded_render(item, 64))
        .collect();
    if items.len() > 8 {
        parts.push(format!("...({} total)", items.len()));
    }
    parts.join(", ")
}

// ------------------------------------------------------------ credential echo

/// Credential-name judgement as one category: segment-exact
/// short keys (pin/pass/pwd/auth/otp/mfa/2fa/key/basic) plus
/// compound endings (password, passphrase, passcode, passkey,
/// secret/access/private/api/auth key, verification/reset/
/// backup code, seed phrase, cookie, session, credential,
/// authorization, token, secret, mnemonic) and glued
/// key/code/phrase compounds over a credential stem. Plural,
/// digit-suffixed, leet, case, separator, fullwidth, circled,
/// combining, invisible, confusable, and accented spellings
/// judge like their base. Benign bearers stand exact:
/// keyboard, author, tokenizer, secretary, passage, monkey,
/// barcode, zipcode, catchphrase, session timeout, cookie
/// banner/recipe, token count, password policy, and boolean
/// policy flags (require-password true).
fn credential_key(token: &str) -> bool {
    const NEEDLES: [&str; 31] = [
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
    ];
    const WEAK: [&str; 9] = [
        "pass", "cookie", "session", "otp", "pin", "pwd", "auth", "key", "basic",
    ];
    const TOPIC: [&str; 24] = [
        "policy", "policies", "rules", "count", "menu", "status", "settings", "recipe", "recipes",
        "guide", "help", "info", "page", "expiry", "timeout", "limit", "banner", "through",
        "feature", "drop", "location", "ring", "required", "require",
    ];
    const MATERIAL: [&str; 20] = [
        "hash", "value", "key", "code", "token", "secret", "id", "data", "field", "header",
        "digest", "salt", "cookie", "session", "entry", "material", "store", "pair", "ring",
        "file",
    ];
    fn base_form(k: &str) -> &str {
        let no_digits = k.trim_end_matches(|c: char| c.is_ascii_digit());
        let base = if no_digits.len() < k.len() {
            no_digits
        } else {
            k
        };
        if base.len() > 1 && base.ends_with('s') && !base.ends_with("ss") {
            &base[..base.len() - 1]
        } else {
            base
        }
    }
    fn leet(k: &str) -> String {
        k.chars()
            .map(|c| match c {
                '4' => 'a',
                '3' => 'e',
                '0' => 'o',
                '1' => 'i',
                '5' => 's',
                '7' => 't',
                '8' => 'b',
                '@' => 'a',
                '$' => 's',
                other => other,
            })
            .collect()
    }
    fn core(k: &str) -> bool {
        NEEDLES.iter().any(|needle| {
            k == *needle || (needle.len() >= 5 && k.len() > needle.len() && k.ends_with(needle))
        }) || ["pwd", "otp", "auth", "mfa", "2fa", "basic"]
            .iter()
            .any(|ending| k.len() > ending.len() && k.ends_with(ending))
            || NEEDLES.iter().any(|needle| {
                k.strip_prefix(needle)
                    .is_some_and(|rest| MATERIAL.contains(&rest) || NEEDLES.contains(&rest))
            })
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
                .is_some_and(|stem| stem.len() >= 3 && !matches!(stem, "catch" | "para"))
    }
    fn credential_folded(k: &str) -> bool {
        core(k)
            || core(&leet(k))
            || core(base_form(k))
            || core(&leet(base_form(k)))
            || core(base_form(&leet(k)))
    }
    // Segments split on separators and camel humps; each
    // segment folds through the shared fold (invisible,
    // combining, confusable, fullwidth, circled, accented
    // drops/maps) with leet symbols kept as letters.
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in token.chars() {
        if c == '@' || c == '$' {
            cur.push(c);
            prev_lower = true;
            continue;
        }
        match fold_char(c) {
            Some(mapped) => {
                if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                    segments.push(std::mem::take(&mut cur));
                }
                prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
                cur.push(mapped);
            }
            None => {
                if !cur.is_empty() && !is_invisible_char(c) && !is_combining_mark(c) {
                    segments.push(std::mem::take(&mut cur));
                }
                prev_lower = false;
            }
        }
    }
    if !cur.is_empty() {
        segments.push(cur);
    }
    if segments.is_empty() {
        return false;
    }
    let joined = segments.concat();
    if segments.len() <= 1 {
        return credential_folded(&joined);
    }
    // A joined compound judges (api-key, pass-word,
    // session-cookie) unless a topic segment makes it a
    // policy/topic label (session-timeout, cookie-banner,
    // password-policy, token-count).
    if credential_folded(&joined) && !segments.iter().any(|seg| TOPIC.contains(&seg.as_str())) {
        return true;
    }
    // Multi-segment label: a needle as the last segment
    // judges (user-password); a strong needle judges unless
    // a topic segment follows (password-hash, not
    // password-policy); a weak/context needle judges only
    // before a material segment (cookie-value, session-id,
    // not cookie-recipe, session-count, pass-through).
    segments.iter().enumerate().any(|(i, seg)| {
        if !credential_folded(seg) {
            return false;
        }
        match segments.get(i + 1) {
            None => true,
            Some(next) if TOPIC.contains(&next.as_str()) => false,
            Some(next)
                if WEAK.contains(&seg.as_str())
                    || WEAK.contains(&base_form(seg))
                    || WEAK.contains(&leet(seg).as_str()) =>
            {
                MATERIAL.contains(&next.as_str()) || credential_folded(next)
            }
            Some(_) => true,
        }
    })
}

fn folded_word(word: &str) -> String {
    word.chars().filter_map(fold_char).collect()
}

/// Encoded spellings of authority/value terminators (and
/// `@`/`&`) decode to private-use sentinels, not the literal
/// character: an encoded terminator inside a userinfo or
/// credential value is data, not a boundary
/// (`https://hunter%2Fsecret@host` is one userinfo), while
/// the same sentinel still counts as an authority
/// introducer slash/backslash or a glued separator in
/// those positions. Sentinels are mapped back to the
/// literal character in any redacted output and never
/// emitted; unredacted text returns byte-exact original.
const ENCODED_SPACE: char = '\u{f0020}';
const ENCODED_SLASH: char = '\u{f002f}';
const ENCODED_AT: char = '\u{f0040}';
const ENCODED_BACKSLASH: char = '\u{f005c}';
/// Joiner material (invisible/format/control, tab/LF/CR
/// class included) in the judgement copy: a separator
/// between a key/marker and its value, but never an
/// authority terminator, so a joiner inside userinfo
/// cannot shield the secret after it. Literal, percent,
/// entity, and backslash-escape spellings all judge alike.
const JOINER_SENTINEL: char = '\u{f0009}';

fn is_joiner_char(c: char) -> bool {
    // Non-ASCII whitespace (NBSP, U+1680, U+2000..=U+200A,
    // U+202F, U+205F, U+3000) is joiner material, never an
    // authority terminator: it renders as a space but is
    // not one, so it cannot shield userinfo. Plain space
    // stays the prose/authority terminator.
    c.is_control() || is_invisible_char(c) || (c.is_whitespace() && c != ' ')
}

fn encoded_sentinel(c: char) -> char {
    match c {
        ' ' | '"' | '#' | '&' | '\'' | ')' | ',' | '/' | ';' | '<' | '>' | '?' | '@' | '\\'
        | ']' | '}' => char::from_u32(0xf0000 + c as u32).unwrap_or(c),
        _ => c,
    }
}

fn sentinel_original(c: char) -> Option<char> {
    match c {
        '\u{f0020}' => Some(' '),
        '\u{f0022}' => Some('"'),
        '\u{f0023}' => Some('#'),
        '\u{f0026}' => Some('&'),
        '\u{f0027}' => Some('\''),
        '\u{f0029}' => Some(')'),
        '\u{f002c}' => Some(','),
        '\u{f002f}' => Some('/'),
        '\u{f003b}' => Some(';'),
        '\u{f003c}' => Some('<'),
        '\u{f003e}' => Some('>'),
        '\u{f003f}' => Some('?'),
        '\u{f0040}' => Some('@'),
        '\u{f005c}' => Some('\\'),
        '\u{f005d}' => Some(']'),
        '\u{f007d}' => Some('}'),
        '\u{f0009}' => Some('\u{200b}'),
        _ => None,
    }
}

fn is_encoded_sentinel(c: char) -> bool {
    sentinel_original(c).is_some()
}

/// Decode encoded joiners for credential judgement, bounded:
/// repeated passes over an already-bounded input, each pass
/// no longer than its input, so double-encoded shapes
/// (password%253Dhunter2) judge like literal twins. Percent
/// escapes, numeric/named entities, and backslash u/x
/// escapes decode when they spell printable ASCII; a
/// malformed escape in credential position fails closed as
/// an assignment separator, elsewhere it stays exact.
/// Fullwidth/confusable/accented letters map to ASCII and
/// invisible/control joiner material becomes a separator
/// sentinel (never an authority terminator) and combining
/// material drops in the judgement copy;
/// callers return the original text untouched when nothing
/// credential-shaped is found, so benign text stays exact.
fn decode_judgement(text: &str) -> String {
    // An encoded separator in credential position fails
    // closed whatever character it decodes to: decoding a
    // named/numeric entity (or percent/backslash/fullwidth
    // spelling) to a punctuation mark outside the glued
    // set (`password&#42;hunter`, `password&hyphen;hunter`)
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
        !before.is_empty()
            && (credential_key(&before)
                || matches!(folded_word(&before).as_str(), "bearer" | "basic"))
    }
    fn judged_char(out: &str, c: char) -> char {
        if c.is_alphanumeric()
            || matches!(
                c,
                ' ' | '='
                    | ':'
                    | '+'
                    | '@'
                    | '#'
                    | '|'
                    | '~'
                    | '\\'
                    | '$'
                    | '!'
                    | '&'
                    | '%'
                    | '"'
                    | '\''
                    | ')'
                    | ','
                    | '/'
                    | ';'
                    | '<'
                    | '>'
                    | '?'
                    | ']'
                    | '}'
            )
            || !credential_position(out)
        {
            encoded_sentinel(c)
        } else {
            '~'
        }
    }
    fn decode_pass(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < text.len() {
            let rest = &text[i..];
            let c = rest.chars().next().unwrap_or('\0');
            // Percent escape.
            if c == '%' {
                let hex = rest.get(1..3).unwrap_or("");
                if hex.len() == 2 && hex.chars().all(|h| h.is_ascii_hexdigit()) {
                    let byte = u8::from_str_radix(hex, 16).unwrap_or(0);
                    if is_joiner_char(byte as char) {
                        out.push(JOINER_SENTINEL);
                        i += 3;
                        continue;
                    }
                    if (0x20..0x7f).contains(&byte) {
                        out.push(judged_char(&out, byte as char));
                        i += 3;
                        continue;
                    }
                }
                // Malformed escape after a credential key
                // fails closed as a separator.
                if credential_position(&out) {
                    out.push('~');
                } else {
                    out.push('%');
                }
                i += 1;
                continue;
            }
            // Numeric / named entity. An encoded ampersand
            // sentinel from a prior pass (`password&amp;ast;`)
            // still introduces the entity it spells, so a
            // double-encoded separator judges like its
            // literal twin instead of shielding the value.
            if c == '&' || c == '\u{f0026}' {
                let amp_len = c.len_utf8();
                // Bounded entity scan: an unbounded `find`
                // over a `&` flood is quadratic.
                let semi = rest
                    .char_indices()
                    .take(14)
                    .find(|(_, ch)| *ch == ';')
                    .map(|(pos, _)| pos);
                if let Some(semi) = semi {
                    let entity = &rest[amp_len..semi];
                    let decoded = if let Some(hex) = entity
                        .strip_prefix("#x")
                        .or_else(|| entity.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                    } else if let Some(dec) = entity.strip_prefix('#') {
                        dec.parse::<u32>().ok().and_then(char::from_u32)
                    } else {
                        match entity.to_ascii_lowercase().as_str() {
                            "equals" => Some('='),
                            "colon" => Some(':'),
                            "amp" => Some('&'),
                            "quot" => Some('"'),
                            "apos" => Some('\''),
                            "lt" => Some('<'),
                            "gt" => Some('>'),
                            "nbsp" => Some('\u{00a0}'),
                            "tab" | "newline" => Some('\t'),
                            "sol" => Some('/'),
                            "bsol" => Some('\\'),
                            "commat" => Some('@'),
                            "dollar" => Some('$'),
                            "excl" => Some('!'),
                            "num" => Some('#'),
                            "percnt" => Some('%'),
                            "plus" => Some('+'),
                            "vert" | "verbar" => Some('|'),
                            "tilde" => Some('~'),
                            "hyphen" | "dash" => Some('-'),
                            "lowbar" => Some('_'),
                            _ => None,
                        }
                    };
                    if let Some(decoded) = decoded {
                        if is_joiner_char(decoded) {
                            out.push(JOINER_SENTINEL);
                        } else {
                            out.push(judged_char(&out, decoded));
                        }
                        i += semi + 1;
                        continue;
                    }
                    // An unknown/malformed entity in
                    // credential position fails closed as an
                    // assignment separator, whatever its name:
                    // `password&foo;hunter` judges like the
                    // glued twin, never a shield.
                    if entity.starts_with('#')
                        || (!entity.is_empty()
                            && entity.chars().all(|ch| ch.is_ascii_alphanumeric()))
                    {
                        if credential_position(&out) {
                            out.push('~');
                            i += semi + 1;
                            continue;
                        }
                    }
                }
                out.push(c);
                i += amp_len;
                continue;
            }
            // Backslash u/x escape.
            if c == '\\' && rest.len() > 2 {
                let (digits, width) = if rest.starts_with("\\u") {
                    (rest.get(2..6).unwrap_or(""), 6)
                } else if rest.starts_with("\\x") {
                    (rest.get(2..4).unwrap_or(""), 4)
                } else {
                    ("", 0)
                };
                if width > 0
                    && digits.len() == width - 2
                    && digits.chars().all(|h| h.is_ascii_hexdigit())
                {
                    if let Some(decoded) = u32::from_str_radix(digits, 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        if is_joiner_char(decoded) {
                            out.push(JOINER_SENTINEL);
                            i += width;
                            continue;
                        }
                        if !is_combining_mark(decoded) {
                            out.push(judged_char(&out, decoded));
                            i += width;
                            continue;
                        }
                    }
                }
            }
            if is_joiner_char(c) {
                out.push(JOINER_SENTINEL);
                i += c.len_utf8();
                continue;
            }
            if is_combining_mark(c) {
                i += c.len_utf8();
                continue;
            }
            if !c.is_ascii() {
                if let Some(mapped) = fold_char(c) {
                    out.push(mapped);
                    i += c.len_utf8();
                    continue;
                }
                if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
                    let folded = char::from_u32(c as u32 - 0xfee0).unwrap_or(c);
                    out.push(judged_char(&out, folded));
                    i += c.len_utf8();
                    continue;
                }
            }
            out.push(c);
            i += c.len_utf8();
        }
        out
    }
    // Chained encodings decode level by level
    // (`password&amp;amp;ast;hunter`); bounded passes over
    // bounded input stay linear, and a stable pass ends it.
    let mut current = text.to_string();
    for _ in 0..16 {
        let next = decode_pass(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

/// Redact credential material in an echo string: credential
/// assignments (glued, spaced, split across words, encoded,
/// leet/confusable/invisible respelled), bearer/basic
/// markers, and URL userinfo. Benign twins (keyboard, author,
/// tokenizer, secretary, passage=west, session timeout,
/// cookie banner, require-password true, password policy)
/// stay byte-exact. Input is bounded by callers.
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
    redact_credentials_window(text, false).0
}

/// As [`redact_credentials`], for a scan window cut from a
/// longer text (`window_truncated`): an authority segment
/// that reaches the window end with no terminator may be a
/// userinfo value whose `@host` lies beyond the window, so
/// it is redacted whole (fail closed) instead of judged
/// benign for lack of a visible `@`. Returns the redacted
/// text and whether such a straddling authority was cut.
/// Authority introducers judge as one category: a scheme
/// colon followed by any run of slashes/backslashes
/// (`https://`, `https:\`, `https:\\`, `https:\/`), or a
/// leading run of two or more slashes/backslashes
/// (`//host`, `\\host`, `\/host`) — encoded spellings reach
/// here already decoded by [`decode_judgement`].
fn redact_credentials_window(text: &str, window_truncated: bool) -> (String, bool) {
    const TOPIC_VALUES: [&str; 28] = [
        "policy", "policies", "banner", "timeout", "count", "recipe", "recipes", "settings",
        "status", "menu", "guide", "help", "info", "page", "expiry", "limit", "feature", "drop",
        "location", "ring", "changed", "updated", "expired", "required", "through", "are", "is",
        "was",
    ];
    const FLAG_VALUES: [&str; 16] = [
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "enabled",
        "disabled",
        "required",
        "optional",
        "none",
        "null",
        "unset",
        "redacted",
        "[redacted]",
        "<redacted>",
    ];
    let copy = generative_credential_shield(&decode_judgement(text));
    let is_delim = |c: char| {
        c.is_whitespace()
            || is_encoded_sentinel(c)
            || matches!(
                c,
                ',' | ';'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
                    | '/'
                    | '\\'
                    | '?'
                    | '&'
                    | '#'
                    | '|'
                    | '+'
                    | '='
                    | ':'
            )
    };
    let word_end = |s: &str| s.find(is_delim).unwrap_or(s.len());
    let value_end = |s: &str| {
        if let Some(quote) = s.chars().next().filter(|q| matches!(q, '"' | '\'')) {
            let mut escaped = false;
            for (idx, c) in s.char_indices().skip(1) {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == quote {
                    return idx + c.len_utf8();
                }
            }
            return s.len();
        }
        s.find(|c: char| {
            c.is_whitespace()
                || c == JOINER_SENTINEL
                || matches!(c, ',' | ';' | ')' | ']' | '}' | '/' | '&' | '?' | '#')
        })
        .unwrap_or(s.len())
    };
    // Assignment passphrase extent: following words are eaten
    // until a real delimiter, a next assignment field, a
    // credential key, or a marker (fail-closed boundary).
    let passphrase_end = |value: &str, first_end: usize| {
        let mut end = first_end;
        loop {
            let tail = &value[end..];
            let gap_len = tail.len() - tail.trim_start_matches([' ', '\t', JOINER_SENTINEL]).len();
            if gap_len == 0 || end + gap_len >= value.len() {
                return end;
            }
            let next = &value[end + gap_len..];
            let next_end = word_end(next);
            let next_word = &next[..next_end];
            if next_word.is_empty()
                || matches!(folded_word(next_word).as_str(), "bearer" | "basic")
                || credential_key(next_word)
                || next[next_end..].starts_with(|c: char| matches!(c, '=' | ':'))
            {
                return end;
            }
            end += gap_len + value_end(next);
        }
    };
    let mut out = String::with_capacity(copy.len());
    let mut rest = copy.as_str();
    let mut authority_straddle = false;
    while !rest.is_empty() {
        // A joiner run copies whole: per-char handling
        // rescans the run in the authority checks below
        // and a pure joiner flood goes quadratic.
        if rest.starts_with(JOINER_SENTINEL) {
            let run = rest
                .chars()
                .take_while(|c| *c == JOINER_SENTINEL)
                .map(char::len_utf8)
                .sum::<usize>();
            out.push_str(&rest[..run]);
            rest = &rest[run..];
            continue;
        }
        // URL userinfo authority introducer, as one category:
        // scheme colon + any slash/backslash run (https://,
        // https:\, https:\\, https:\/, :\token@host), or a
        // leading run of 2+ slashes/backslashes (//, \\, \/).
        // (char count, byte length) of a slash/backslash run,
        // literal or encoded-sentinel spelling.
        // Slash/backslash run, joiner sentinels between or
        // around the separators included in the byte span
        // but not counted as separators.
        let slash_run = |s: &str| {
            let mut count = 0usize;
            let mut bytes = 0usize;
            for c in s.chars() {
                if matches!(c, '/' | '\\' | ENCODED_SLASH | ENCODED_BACKSLASH) {
                    count += 1;
                    bytes += c.len_utf8();
                } else if c == JOINER_SENTINEL {
                    bytes += c.len_utf8();
                } else {
                    break;
                }
            }
            (count, bytes)
        };
        let skip_joiners = |s: &str| {
            s.chars()
                .take_while(|c| *c == JOINER_SENTINEL)
                .map(char::len_utf8)
                .sum::<usize>()
        };
        let lead_skip = skip_joiners(rest);
        let (leading_count, leading_bytes) = slash_run(&rest[lead_skip..]);
        let first_word_end = word_end(rest);
        let colon_at = first_word_end + skip_joiners(&rest[first_word_end..]);
        let authority = if leading_count >= 2 {
            Some(lead_skip + leading_bytes)
        } else if rest[colon_at..].starts_with(':') {
            let after_colon = colon_at + 1 + skip_joiners(&rest[colon_at + 1..]);
            let (count, bytes) = slash_run(&rest[after_colon..]);
            (count >= 1).then_some(after_colon + bytes)
        } else {
            None
        };
        if let Some(start) = authority {
            let after = &rest[start..];
            // Authority ends only at whitespace, slash or
            // backslash, `?`, `#`, or a quote/angle prose
            // delimiter. Comma, semicolon, closing
            // paren/bracket/brace, and apostrophe are valid
            // inside userinfo, so they never terminate it:
            // a secret containing one is still userinfo,
            // and a literal marker's closing bracket cannot
            // shield the fragment after it.
            let authority_end = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '"' | '<' | '>')
                })
                .unwrap_or(after.len());
            if window_truncated && authority_end == after.len() {
                // Window ends inside the authority with text
                // beyond it: the segment may be (or contain)
                // a userinfo value whose `@` — or a further
                // `@` making the visible tail userinfo too —
                // lies past the window. Redact it whole.
                out.push_str(&rest[..start]);
                out.push_str("[redacted]");
                authority_straddle = true;
                rest = "";
                continue;
            }
            if let Some(at) = after[..authority_end]
                .rfind(|c: char| c == '@' || c == ENCODED_AT)
                .filter(|at| *at > 0)
            {
                out.push_str(&rest[..start]);
                out.push_str("[redacted]");
                rest = &after[at..];
                continue;
            }
        }
        let first_end = word_end(rest);
        let first = &rest[..first_end];
        if first.is_empty() {
            let c = rest.chars().next().unwrap_or('\0');
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let marker = matches!(folded_word(first).as_str(), "bearer" | "basic");
        // Glued-separator spelling (one shared category:
        // @ # | ~ \ $ ! & % +): the separator is an
        // assignment joiner when the prefix alone is a
        // credential key/marker. A leet key stays whole:
        // p@ssword / pa$$word judge as the key itself, so
        // a @/$ split only counts when the whole token is
        // not itself a credential key.
        // Bounded prefix scan: rejudging every prefix of a
        // separator flood (`@` repeated) is quadratic, and a
        // credential key/marker prefix is short; separators
        // past the bound cannot complete a key judgement.
        let at_key_end = first
            .char_indices()
            .take_while(|(pos, _)| *pos <= 1024)
            .find_map(|(pos, c)| {
                (pos > 0
                    && pos + c.len_utf8() < first.len()
                    && matches!(
                        c,
                        '@' | '#' | '|' | '~' | '\\' | '$' | '!' | '&' | '%' | '+' | '*'
                    )
                    && (credential_key(&first[..pos])
                        || matches!(folded_word(&first[..pos]).as_str(), "bearer" | "basic"))
                    && !(matches!(c, '@' | '$') && credential_key(first)))
                .then_some(pos)
            });
        // Split-word key (api key, seed phrase, pass word,
        // seed\phrase): join one following word across a
        // space or backslash gap when the joined form is a
        // credential key and the following word is material
        // or completes an exact needle.
        let mut key_end = at_key_end.unwrap_or(first_end);
        let marker = marker
            || at_key_end.is_some_and(|pos| {
                matches!(folded_word(&first[..pos]).as_str(), "bearer" | "basic")
            });
        let mut is_key = at_key_end.is_some() || credential_key(first);
        if !marker && at_key_end.is_none() {
            let after = &rest[first_end..];
            let gap_len = after.len()
                - after
                    .trim_start_matches(|c: char| {
                        matches!(
                            c,
                            ' ' | '\t' | '\\' | ENCODED_SPACE | ENCODED_BACKSLASH | JOINER_SENTINEL
                        )
                    })
                    .len();
            if gap_len > 0 && first_end + gap_len < rest.len() {
                let next = &rest[first_end + gap_len..];
                // Only the segment before a glued separator
                // can complete the split key/marker; the rest
                // is its glued value (`bea<ZWSP>rer~hunter`).
                let next_end = word_end(next).min(
                    next.find(|c: char| {
                        matches!(
                            c,
                            '@' | '#' | '|' | '~' | '\\' | '$' | '!' | '&' | '%' | '+' | '*'
                        )
                    })
                    .unwrap_or(usize::MAX),
                );
                let next_word = &next[..next_end];
                let joined = format!("{}{}", folded_word(first), folded_word(next_word));
                // A marker/key split by joiner material
                // alone (bea<ZWSP>rer, bea<TAB>rer,
                // bea<NBSP>rer, pa<ZWSP>ssword) joins: the
                // gap is not prose spacing, so the joined
                // form is the marker/key it spells.
                let joiner_gap = rest[first_end..first_end + gap_len]
                    .chars()
                    .all(|c| c == JOINER_SENTINEL);
                let joined_marker = matches!(joined.as_str(), "bearer" | "basic");
                if !next_word.is_empty()
                    && (credential_key(&joined) || joined_marker)
                    && (is_key
                        || joined_marker && joiner_gap
                        || credential_key(&joined) && joiner_gap
                        || matches!(
                            folded_word(next_word).as_str(),
                            "key" | "code" | "phrase" | "word"
                        ))
                    && !TOPIC_VALUES.contains(&folded_word(next_word).as_str())
                {
                    key_end = first_end + gap_len + next_end;
                    is_key = true;
                }
            }
        }
        if (is_key || marker) && key_end < rest.len() {
            let after_key = &rest[key_end..];
            let sep_len = after_key.len()
                - after_key
                    .trim_start_matches(|c: char| {
                        c.is_whitespace()
                            || is_encoded_sentinel(c)
                            || matches!(
                                c,
                                '=' | ':'
                                    | '+'
                                    | '|'
                                    | '#'
                                    | '@'
                                    | '~'
                                    | '\\'
                                    | '$'
                                    | '!'
                                    | '&'
                                    | '%'
                                    | '*'
                            )
                    })
                    .len();
            let sep = &after_key[..sep_len];
            let has_assignment_sep = sep.chars().any(|c| matches!(c, '=' | ':'));
            let glued_sep = sep_len > 0
                && !sep.chars().any(|c| c.is_whitespace())
                && sep.chars().any(|c| {
                    (is_encoded_sentinel(c) && c != JOINER_SENTINEL)
                        || matches!(
                            c,
                            '+' | '|' | '#' | '@' | '~' | '\\' | '$' | '!' | '&' | '%' | '*'
                        )
                });
            let value = &after_key[sep_len..];
            if sep_len > 0 && !value.is_empty() && !value.starts_with(is_delim) {
                let v_end = value_end(value);
                let v_word = &value[..v_end];
                let v_folded = folded_word(v_word.trim_matches(|c| matches!(c, '"' | '\'')));
                let after_value = value[v_end..].trim_start();
                let weak_key = !marker
                    && key_end == first_end
                    && matches!(
                        folded_word(first).as_str(),
                        "cookie" | "session" | "otp" | "auth" | "pin" | "key" | "pass" | "basic"
                    );
                let flag_value = FLAG_VALUES.contains(&v_folded.as_str())
                    || FLAG_VALUES.contains(&v_word.to_ascii_lowercase().as_str());
                // Prose guards: topic values, copula prose,
                // and weak-context alphabetic phrases stay
                // exact (cookie banner shown, session timeout
                // = 30, password policy updated, basic
                // settings, basic credentials are stored).
                let topic_value = TOPIC_VALUES.contains(&v_folded.as_str());
                let copula_prose = matches!(v_folded.as_str(), "are" | "is" | "was" | "were")
                    || (credential_key(v_word)
                        && after_value.split_whitespace().next().is_some_and(|w| {
                            matches!(folded_word(w).as_str(), "are" | "is" | "was" | "were")
                        }));
                let weak_prose = weak_key
                    && !has_assignment_sep
                    && !glued_sep
                    && v_word.chars().all(|c| c.is_ascii_alphabetic())
                    && !after_value.is_empty()
                    && !credential_key(v_word);
                let scheme_marker = is_key
                    && matches!(v_folded.as_str(), "bearer" | "basic")
                    && !v_word.starts_with(['"', '\'']);
                let exempt = flag_value
                    || scheme_marker
                    || copula_prose
                    || weak_prose
                    || (topic_value && (weak_key || marker || glued_sep || !has_assignment_sep));
                if !exempt {
                    let extent = if is_key && !v_word.starts_with(['"', '\'']) {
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
        // Copy one word; its separator is handled next round.
        out.push_str(first);
        rest = &rest[first_end..];
    }
    if !out.contains("[redacted]") && !authority_straddle {
        // Nothing credential-shaped: the original spelling,
        // encoding, and unicode stay byte-exact.
        (text.to_string(), false)
    } else {
        // Encoded-terminator sentinels in the surviving text
        // map back to their literal character; they are a
        // judgement device, never an output spelling.
        let out: String = out
            .chars()
            .map(|c| sentinel_original(c).unwrap_or(c))
            .collect();
        (out, authority_straddle)
    }
}

/// Whether a validated field carries credential material
/// that must never enter a plan step or echo sink.
fn contains_credential_material(text: &str) -> bool {
    redact_credentials(text) != text
}

// ------------------------------------------------------------ shared media

/// Physical media kind of a pool member or optimize target, as
/// reported by the caller's inventory. `Unknown` is a real
/// answer, not a gap to paper over: planners refuse or skip
/// rather than guess.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberMedia {
    Hdd,
    Ssd,
    Nvme,
    Unknown,
}

impl MemberMedia {
    pub fn slug(self) -> &'static str {
        match self {
            MemberMedia::Hdd => "hdd",
            MemberMedia::Ssd => "ssd",
            MemberMedia::Nvme => "nvme",
            MemberMedia::Unknown => "unknown",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            MemberMedia::Hdd => "Hard disk drive",
            MemberMedia::Ssd => "Solid state drive",
            MemberMedia::Nvme => "NVMe drive",
            MemberMedia::Unknown => "Unknown media",
        }
    }
    pub fn from_slug(s: &str) -> Option<MemberMedia> {
        match s {
            "hdd" => Some(MemberMedia::Hdd),
            "ssd" => Some(MemberMedia::Ssd),
            "nvme" => Some(MemberMedia::Nvme),
            "unknown" => Some(MemberMedia::Unknown),
            _ => None,
        }
    }
    /// Flash media that takes TRIM and must never be defragged.
    pub fn is_flash(self) -> bool {
        matches!(self, MemberMedia::Ssd | MemberMedia::Nvme)
    }
}

fn valid_id(id: &str) -> bool {
    // Length judged before any scan/clone/fold. Whitespace,
    // invisible/confusable, or option-like spellings are not
    // identities and are refused outright, never sanitized
    // into a different valid identity; at least one visible
    // alphanumeric is required, so punctuation-only spellings
    // ("___", "_-_") are not identities either. Folded
    // duplicates are judged by callers via
    // `folded_identity_key`.
    !id.is_empty()
        && id.len() <= MAX_PLAN_ID_LEN
        && !id.starts_with(['.', '-'])
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && has_visible_alphanumeric(id)
}

// ------------------------------------------------------------ storage spaces

/// Resiliency requested for a planned pool. Mirrors
/// `settings_storage_spaces::Resiliency`; kept separate so this
/// planning module stays dependency-free within the crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolResiliency {
    /// Striped, no redundancy: full capacity, zero fault tolerance.
    Simple,
    /// Two-way mirror: survives one disk loss.
    Mirror,
    /// Single parity: survives one disk loss.
    Parity,
}

impl PoolResiliency {
    pub fn slug(self) -> &'static str {
        match self {
            PoolResiliency::Simple => "simple",
            PoolResiliency::Mirror => "mirror",
            PoolResiliency::Parity => "parity",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PoolResiliency::Simple => "Simple (no resiliency)",
            PoolResiliency::Mirror => "Two-way mirror",
            PoolResiliency::Parity => "Parity",
        }
    }
    pub fn from_slug(s: &str) -> Option<PoolResiliency> {
        match s {
            "simple" => Some(PoolResiliency::Simple),
            "mirror" => Some(PoolResiliency::Mirror),
            "parity" => Some(PoolResiliency::Parity),
            _ => None,
        }
    }
    /// Minimum members before this resiliency can be created.
    pub fn min_members(self) -> usize {
        match self {
            PoolResiliency::Simple => 1,
            PoolResiliency::Mirror => 2,
            PoolResiliency::Parity => 3,
        }
    }
    /// Member failures the planned pool survives without data loss.
    pub fn fault_tolerance(self) -> usize {
        match self {
            PoolResiliency::Simple => 0,
            PoolResiliency::Mirror | PoolResiliency::Parity => 1,
        }
    }
}

/// One candidate pool member, as inventoried by the caller.
/// `is_system` / `is_boot` / `has_data` are caller-supplied
/// facts; the planner trusts them and refuses on them, but
/// cannot verify them without touching hardware, which it
/// never does.
#[derive(Clone, PartialEq, Eq)]
pub struct PoolMember {
    pub id: String,
    pub size_bytes: u64,
    pub media: MemberMedia,
    /// Holds the running system; never a pool member.
    pub is_system: bool,
    /// Holds boot files; never a pool member.
    pub is_boot: bool,
    /// Holds existing data that pooling would erase.
    pub has_data: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PoolPlanRequest {
    pub members: Vec<PoolMember>,
    pub resiliency: PoolResiliency,
    /// Explicit acknowledgement that members with `has_data`
    /// will be erased. Without it such members refuse the plan.
    pub acknowledge_data_erasure: bool,
}

/// A non-blocking concern attached to an accepted pool plan.
/// Warnings are for the confirmation UI to show, not fine
/// print to hide.
#[derive(Clone, PartialEq, Eq)]
pub enum PoolWarning {
    /// Known media kinds differ across members; the pool will
    /// run at the slowest member's character.
    MixedMedia,
    /// These members' media kind is unknown, so performance
    /// and suitability cannot be assessed.
    UnknownMedia { member_ids: Vec<String> },
    /// Member sizes differ; under the smallest-member capacity
    /// rule the excess on larger members is not usable by
    /// this resiliency layout.
    UnevenMemberSizes {
        smallest_bytes: u64,
        largest_bytes: u64,
    },
    /// Odd member count for a two-way mirror: one member
    /// cannot form a pair under the conservative capacity rule.
    OddMemberCountForMirror { member_count: usize },
    /// These members hold data and will be erased; present
    /// only when the caller acknowledged erasure.
    DataErasureAcknowledged { member_ids: Vec<String> },
}

impl std::fmt::Display for PoolWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolWarning::MixedMedia => {
                write!(f, "pool mixes media kinds; expect slowest-member behaviour")
            }
            PoolWarning::UnknownMedia { member_ids } => {
                write!(f, "media kind unknown for: {}", bounded_join(member_ids))
            }
            PoolWarning::UnevenMemberSizes {
                smallest_bytes,
                largest_bytes,
            } => write!(
                f,
                "member sizes differ ({smallest_bytes} to {largest_bytes} bytes); \
                 capacity follows the smallest member"
            ),
            PoolWarning::OddMemberCountForMirror { member_count } => write!(
                f,
                "{member_count} members cannot all pair up for a two-way mirror"
            ),
            PoolWarning::DataErasureAcknowledged { member_ids } => write!(
                f,
                "existing data will be erased on: {}",
                bounded_join(member_ids)
            ),
        }
    }
}

/// Why a pool plan was refused. Planners collect every refusal
/// that applies instead of stopping at the first, so the UI can
/// show the whole list at once.
#[derive(Clone, PartialEq, Eq)]
pub enum PoolRefusal {
    TooFewMembers {
        resiliency: PoolResiliency,
        have: usize,
        need: usize,
    },
    TooManyMembers {
        have: usize,
        max: usize,
    },
    InvalidMemberId {
        id: String,
    },
    DuplicateMemberId {
        id: String,
    },
    ZeroSizeMember {
        id: String,
    },
    SystemMember {
        id: String,
    },
    BootMember {
        id: String,
    },
    /// Members hold data and the caller did not acknowledge
    /// that pooling erases them.
    DataErasureNotAcknowledged {
        member_ids: Vec<String>,
    },
    /// Member sizes sum past `u64`; the inventory is not
    /// credible and no capacity figure would be honest.
    CapacityOverflow,
}

impl std::fmt::Display for PoolRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolRefusal::TooFewMembers {
                resiliency,
                have,
                need,
            } => write!(
                f,
                "{} needs at least {need} members, request has {have}",
                resiliency.label()
            ),
            PoolRefusal::TooManyMembers { have, max } => {
                write!(f, "request has {have} members (max {max})")
            }
            PoolRefusal::InvalidMemberId { id } => {
                write!(f, "invalid member id: {:?}", bounded_render(id, 128))
            }
            PoolRefusal::DuplicateMemberId { id } => {
                write!(
                    f,
                    "member {} appears more than once",
                    bounded_render(id, 128)
                )
            }
            PoolRefusal::ZeroSizeMember { id } => {
                write!(f, "member {} reports zero size", bounded_render(id, 128))
            }
            PoolRefusal::SystemMember { id } => {
                write!(
                    f,
                    "member {} holds the running system and cannot be pooled",
                    bounded_render(id, 128)
                )
            }
            PoolRefusal::BootMember { id } => {
                write!(
                    f,
                    "member {} holds boot files and cannot be pooled",
                    bounded_render(id, 128)
                )
            }
            PoolRefusal::DataErasureNotAcknowledged { member_ids } => write!(
                f,
                "members hold data that pooling would erase ({}); \
                 explicit acknowledgement required",
                bounded_join(member_ids)
            ),
            PoolRefusal::CapacityOverflow => {
                write!(f, "member sizes overflow capacity arithmetic")
            }
        }
    }
}
impl std::error::Error for PoolRefusal {}

/// An accepted Storage Spaces pool plan. Planning only:
/// nothing here creates a pool, and `usable_bytes` is a
/// conservative estimate for the confirmation UI, not a
/// guarantee about any real layout engine.
#[derive(Clone, PartialEq, Eq)]
pub struct StoragePoolPlan {
    pub resiliency: PoolResiliency,
    /// Member ids in request order.
    pub member_ids: Vec<String>,
    /// Sum of member sizes.
    pub raw_bytes: u64,
    /// Estimated usable capacity under the rules documented on
    /// [`plan_storage_pool`].
    pub usable_bytes: u64,
    /// `raw_bytes - usable_bytes`: redundancy plus capacity
    /// stranded by the smallest-member rule.
    pub wasted_bytes: u64,
    pub fault_tolerance: usize,
    pub warnings: Vec<PoolWarning>,
}

/// Plan a Storage Spaces pool, or refuse with every reason.
///
/// Validation: at least the resiliency's minimum members
/// (Simple 1, Mirror 2, Parity 3), at most
/// [`MAX_POOL_MEMBERS`], ids valid and unique, no zero-size
/// members, no system or boot members, and members holding
/// data only with `acknowledge_data_erasure` set.
///
/// Capacity rules (deliberately conservative — a real layout
/// may do better with uneven members, never worse than this
/// estimate promises):
///
/// * Simple: sum of member sizes.
/// * Mirror: smallest member × floor(members / 2) pairs.
/// * Parity: smallest member × (members − 1).
pub fn plan_storage_pool(request: &PoolPlanRequest) -> Result<StoragePoolPlan, Vec<PoolRefusal>> {
    let members = &request.members;
    let mut refusals: Vec<PoolRefusal> = Vec::new();

    if members.len() < request.resiliency.min_members() {
        refusals.push(PoolRefusal::TooFewMembers {
            resiliency: request.resiliency,
            have: members.len(),
            need: request.resiliency.min_members(),
        });
    }
    if members.len() > MAX_POOL_MEMBERS {
        refusals.push(PoolRefusal::TooManyMembers {
            have: members.len(),
            max: MAX_POOL_MEMBERS,
        });
        // Bounded refusal (proof18): validating a hostile
        // inventory member-by-member is quadratic work and
        // unbounded refusal allocation — exactly what the
        // cap exists to prevent.
        return Err(refusals);
    }

    // Folded duplicates judged both orders: case, separator,
    // and padded/invisible respellings of one identity are
    // one member, never two. Refusal ids are stored bounded
    // and redacted; a flood id is never cloned whole.
    let mut seen: Vec<String> = Vec::new();
    for member in members {
        if !valid_id(&member.id) {
            refusals.push(PoolRefusal::InvalidMemberId {
                id: bounded_render(&member.id, 128),
            });
        }
        if let Some(key) = folded_identity_key(&member.id) {
            if seen.contains(&key) {
                let refusal = PoolRefusal::DuplicateMemberId {
                    id: bounded_render(&member.id, 128),
                };
                if !refusals.contains(&refusal) {
                    refusals.push(refusal);
                }
            } else {
                seen.push(key);
            }
        }
        if member.size_bytes == 0 {
            refusals.push(PoolRefusal::ZeroSizeMember {
                id: bounded_render(&member.id, 128),
            });
        }
        if member.is_system {
            refusals.push(PoolRefusal::SystemMember {
                id: bounded_render(&member.id, 128),
            });
        }
        if member.is_boot {
            refusals.push(PoolRefusal::BootMember {
                id: bounded_render(&member.id, 128),
            });
        }
    }

    let with_data: Vec<String> = members
        .iter()
        .filter(|m| m.has_data)
        .map(|m| bounded_render(&m.id, 128))
        .collect();
    if !with_data.is_empty() && !request.acknowledge_data_erasure {
        refusals.push(PoolRefusal::DataErasureNotAcknowledged {
            member_ids: with_data.clone(),
        });
    }

    let mut raw_bytes: u64 = 0;
    for member in members {
        match raw_bytes.checked_add(member.size_bytes) {
            Some(sum) => raw_bytes = sum,
            None => {
                refusals.push(PoolRefusal::CapacityOverflow);
                break;
            }
        }
    }

    if !refusals.is_empty() {
        return Err(refusals);
    }

    // Accepted plans always have at least one member (every
    // resiliency minimum is >= 1), so min/max exist; the
    // fallbacks keep this panic-free regardless.
    let smallest = members.iter().map(|m| m.size_bytes).min().unwrap_or(0);
    let largest = members.iter().map(|m| m.size_bytes).max().unwrap_or(0);
    let count = members.len() as u64;
    let usable_bytes = match request.resiliency {
        PoolResiliency::Simple => raw_bytes,
        PoolResiliency::Mirror => smallest.saturating_mul(count / 2),
        PoolResiliency::Parity => smallest.saturating_mul(count.saturating_sub(1)),
    };

    let mut warnings: Vec<PoolWarning> = Vec::new();
    let mut known_kinds: Vec<MemberMedia> = Vec::new();
    for member in members {
        if member.media != MemberMedia::Unknown && !known_kinds.contains(&member.media) {
            known_kinds.push(member.media);
        }
    }
    if known_kinds.len() > 1 {
        warnings.push(PoolWarning::MixedMedia);
    }
    let unknown: Vec<String> = members
        .iter()
        .filter(|m| m.media == MemberMedia::Unknown)
        .map(|m| m.id.clone())
        .collect();
    if !unknown.is_empty() {
        warnings.push(PoolWarning::UnknownMedia {
            member_ids: unknown,
        });
    }
    if smallest != largest && request.resiliency != PoolResiliency::Simple {
        warnings.push(PoolWarning::UnevenMemberSizes {
            smallest_bytes: smallest,
            largest_bytes: largest,
        });
    }
    if request.resiliency == PoolResiliency::Mirror && members.len() % 2 == 1 {
        warnings.push(PoolWarning::OddMemberCountForMirror {
            member_count: members.len(),
        });
    }
    if !with_data.is_empty() {
        // Reaching here means erasure was acknowledged.
        warnings.push(PoolWarning::DataErasureAcknowledged {
            member_ids: with_data,
        });
    }

    Ok(StoragePoolPlan {
        resiliency: request.resiliency,
        member_ids: members.iter().map(|m| m.id.clone()).collect(),
        raw_bytes,
        usable_bytes,
        wasted_bytes: raw_bytes.saturating_sub(usable_bytes),
        fault_tolerance: request.resiliency.fault_tolerance(),
        warnings,
    })
}

// ------------------------------------------------------------ optimize

/// Filesystems this planner allowlists for TRIM on flash
/// media. Other filesystems may support discard through a
/// helper, but the planner only plans what it can state
/// plainly; anything else is a skip with the reason shown.
pub const TRIM_FILESYSTEMS: [&str; 4] = ["ext4", "btrfs", "xfs", "f2fs"];
/// Filesystems where defragmenting a spinning disk is a
/// meaningful, supported operation for this planner.
pub const DEFRAG_FILESYSTEMS: [&str; 3] = ["ntfs", "vfat", "exfat"];

/// One drive considered for optimization, as inventoried by
/// the caller. Sizes are caller-supplied; nothing is stat'ed.
#[derive(Clone, PartialEq, Eq)]
pub struct OptimizeDriveInput {
    /// Mount point (or stable volume path) identifying the drive.
    pub mount: String,
    /// Filesystem name as reported by the inventory, e.g.
    /// `ext4`. Matched case-insensitively after trimming.
    pub filesystem: String,
    pub media: MemberMedia,
    pub size_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptimizeStepKind {
    /// Flash media on a TRIM-allowlisted filesystem.
    Trim,
    /// Spinning disk on a defrag-meaningful filesystem.
    /// "Eligible" only: the planner does not measure
    /// fragmentation and does not claim defrag is needed.
    DefragEligible,
    /// No action planned; the step's reason says why.
    Skip,
}

impl OptimizeStepKind {
    pub fn slug(self) -> &'static str {
        match self {
            OptimizeStepKind::Trim => "trim",
            OptimizeStepKind::DefragEligible => "defrag-eligible",
            OptimizeStepKind::Skip => "skip",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            OptimizeStepKind::Trim => "Trim",
            OptimizeStepKind::DefragEligible => "Defragment (eligible)",
            OptimizeStepKind::Skip => "Skip",
        }
    }
    /// Execution order rank: trims first (quick, frees blocks),
    /// then defrag-eligible drives, then skips for display.
    fn rank(self) -> u8 {
        match self {
            OptimizeStepKind::Trim => 0,
            OptimizeStepKind::DefragEligible => 1,
            OptimizeStepKind::Skip => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptimizeWarning {
    /// Free space below [`LOW_FREE_SPACE_PERCENT`] of size;
    /// optimization has little room to work and the drive
    /// needs attention beyond this plan.
    LowFreeSpace { free_bytes: u64, size_bytes: u64 },
}

impl std::fmt::Display for OptimizeWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OptimizeWarning::LowFreeSpace {
                free_bytes,
                size_bytes,
            } => {
                let pct: u128 = if *size_bytes == 0 {
                    0
                } else {
                    u128::from(*free_bytes) * 100 / u128::from(*size_bytes)
                };
                write!(f, "only {pct}% free ({free_bytes} of {size_bytes} bytes)")
            }
        }
    }
}

/// One ordered step of an optimize plan. Planning only: the
/// integrator's privileged helper would run trim/defrag and
/// report results; this module runs neither.
#[derive(Clone, PartialEq, Eq)]
pub struct OptimizeStep {
    pub mount: String,
    /// Normalized (trimmed, lowercased) filesystem name.
    pub filesystem: String,
    pub media: MemberMedia,
    pub kind: OptimizeStepKind,
    /// User-visible reason this step is what it is.
    pub reason: String,
    pub warnings: Vec<OptimizeWarning>,
}

/// Structural reasons an optimize request cannot be planned
/// at all. Per-drive ineligibility is not a refusal; it is a
/// [`OptimizeStepKind::Skip`] step with its reason.
#[derive(Clone, PartialEq, Eq)]
pub enum OptimizeRefusal {
    NoDrives,
    TooManyDrives {
        have: usize,
        max: usize,
    },
    InvalidMount {
        mount: String,
    },
    DuplicateMount {
        mount: String,
    },
    InvalidFilesystem {
        mount: String,
        filesystem: String,
    },
    ZeroSizeDrive {
        mount: String,
    },
    FreeExceedsSize {
        mount: String,
        free_bytes: u64,
        size_bytes: u64,
    },
}

impl std::fmt::Display for OptimizeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OptimizeRefusal::NoDrives => write!(f, "no drives supplied to plan for"),
            OptimizeRefusal::TooManyDrives { have, max } => {
                write!(f, "request has {have} drives (max {max})")
            }
            OptimizeRefusal::InvalidMount { mount } => {
                write!(f, "invalid mount point: {:?}", bounded_render(mount, 256))
            }
            OptimizeRefusal::DuplicateMount { mount } => {
                write!(
                    f,
                    "mount {} appears more than once",
                    bounded_render(mount, 256)
                )
            }
            OptimizeRefusal::InvalidFilesystem { mount, filesystem } => {
                write!(
                    f,
                    "drive {} reports invalid filesystem {:?}",
                    bounded_render(mount, 256),
                    bounded_render(filesystem, 64)
                )
            }
            OptimizeRefusal::ZeroSizeDrive { mount } => {
                write!(f, "drive {} reports zero size", bounded_render(mount, 256))
            }
            OptimizeRefusal::FreeExceedsSize {
                mount,
                free_bytes,
                size_bytes,
            } => write!(
                f,
                "drive {} reports {free_bytes} free of {size_bytes} bytes",
                bounded_render(mount, 256)
            ),
        }
    }
}
impl std::error::Error for OptimizeRefusal {}

/// An accepted optimize plan: every supplied drive appears
/// exactly once, ordered trims first, then defrag-eligible,
/// then skips, preserving request order within each group.
#[derive(Clone, PartialEq, Eq)]
pub struct OptimizePlan {
    pub steps: Vec<OptimizeStep>,
}

impl OptimizePlan {
    /// Bounded-window scan: a real plan holds at most
    /// [`MAX_OPTIMIZE_DRIVES`] steps, so counts are exact for
    /// every plan this module produces; a forged over-window
    /// vec is never scanned whole and the count is a lower
    /// bound, never an all-ok claim over budget.
    pub fn count(&self, kind: OptimizeStepKind) -> usize {
        self.steps
            .iter()
            .take(4096)
            .filter(|s| s.kind == kind)
            .count()
    }
    /// Steps that would actually do work if an integrator ran
    /// the plan (trims and defrag-eligible drives).
    pub fn actionable(&self) -> usize {
        self.steps
            .iter()
            .take(4096)
            .filter(|s| s.kind != OptimizeStepKind::Skip)
            .count()
    }
}

/// Normalized path component for parent/separator judgement:
/// fullwidth and encoded spellings judge like literal ones.
fn normalized_component(component: &str) -> String {
    // Encoded-separator sentinels judge as their literal
    // character here: an encoded slash/backslash inside a
    // path component is a separator spelling, refused.
    decode_judgement(component)
        .chars()
        .map(|c| sentinel_original(c).unwrap_or(c))
        .collect::<String>()
        .to_ascii_lowercase()
}

/// A mount this planner will name as a TRIM/defrag target:
/// absolute, bounded (raw padding judged before any trim
/// scan), no control/invisible material, no backslash or
/// encoded separator spelling, no `..` component in any
/// spelling, no credential material, and a visible
/// alphanumeric identity (the root mount excepted). Refused
/// outright, never sanitized into a different target.
fn valid_mount(mount: &str) -> Option<&str> {
    if mount.len() > MAX_MOUNT_LEN + 32 {
        return None;
    }
    let mount = mount.trim();
    if mount.is_empty()
        || mount.len() > MAX_MOUNT_LEN
        || has_forbidden_text_char(mount)
        || mount.contains('\\')
        || !mount.starts_with('/')
        || contains_credential_material(mount)
        || (mount != "/" && !has_visible_alphanumeric(mount))
    {
        return None;
    }
    for component in mount.split('/') {
        let normalized = normalized_component(component);
        if normalized == ".."
            || normalized.contains('/')
            || normalized.contains('\\')
            || (!component.is_empty() && component.chars().all(is_combining_mark))
        {
            return None;
        }
    }
    Some(mount)
}

/// Folded canonical mount identity for duplicate judgement:
/// component boundaries kept, case/separator/invisible/
/// confusable respellings within a component judged one
/// mount, `.` and empty components dropped.
fn canonical_mount_key(mount: &str) -> String {
    let parts: Vec<String> = mount
        .split('/')
        .filter(|c| !c.is_empty() && normalized_component(c) != ".")
        .map(|c| fold_key_bounded(c, MAX_MOUNT_LEN).unwrap_or_default())
        .collect();
    format!("/{}", parts.join("/"))
}

/// A filesystem token this planner will echo and judge
/// against the allowlists: bounded ASCII token with a
/// visible alphanumeric. Case variants normalize (the
/// established benign spelling); invisible, confusable,
/// fullwidth, separator, or credential spellings are
/// invalid and never grant TRIM/defrag eligibility.
fn valid_filesystem(filesystem: &str) -> Option<String> {
    if filesystem.len() > MAX_FILESYSTEM_LEN + 32 {
        return None;
    }
    let filesystem = filesystem.trim();
    if filesystem.is_empty()
        || filesystem.len() > MAX_FILESYSTEM_LEN
        || !filesystem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
        || filesystem.starts_with(['-', '_', '.', '+'])
        || filesystem.ends_with(['-', '_', '.', '+'])
        || !has_visible_alphanumeric(filesystem)
    {
        return None;
    }
    Some(filesystem.to_ascii_lowercase())
}

/// Plan optimization for the supplied drives, or refuse with
/// every structural reason. Eligibility per drive:
///
/// * SSD/NVMe + ext4/btrfs/xfs/f2fs → [`OptimizeStepKind::Trim`]
/// * SSD/NVMe + any other filesystem → skip (TRIM not
///   allowlisted there by this planner; flash is never
///   defragged as a fallback)
/// * HDD + ntfs/vfat/exfat → [`OptimizeStepKind::DefragEligible`]
/// * HDD + any other filesystem → skip
/// * Unknown media → skip, refusing to guess trim vs defrag
///
/// Drives under [`LOW_FREE_SPACE_PERCENT`] free carry a
/// warning whatever their step kind.
pub fn plan_optimize(drives: &[OptimizeDriveInput]) -> Result<OptimizePlan, Vec<OptimizeRefusal>> {
    let mut refusals: Vec<OptimizeRefusal> = Vec::new();
    if drives.is_empty() {
        refusals.push(OptimizeRefusal::NoDrives);
    }
    if drives.len() > MAX_OPTIMIZE_DRIVES {
        refusals.push(OptimizeRefusal::TooManyDrives {
            have: drives.len(),
            max: MAX_OPTIMIZE_DRIVES,
        });
        // Bounded refusal (proof27, mirroring the pool
        // planner's proof18 cap): past the cap, per-drive
        // validation is quadratic duplicate scanning and
        // unbounded refusal allocation — exactly what the
        // cap exists to prevent. The cap refusal alone is
        // the answer for an oversize inventory.
        return Err(refusals);
    }

    let mut seen_mounts: Vec<String> = Vec::new();
    for drive in drives {
        // Judge raw length before trim/canonical work: a
        // flood mount is refused bounded, never cloned,
        // canonicalized, or duplicate-scanned whole.
        let mount = valid_mount(&drive.mount);
        if mount.is_none() {
            refusals.push(OptimizeRefusal::InvalidMount {
                mount: bounded_render(&drive.mount, 256),
            });
        }
        if drive.mount.len() <= MAX_MOUNT_LEN + 32 {
            let canonical_mount = canonical_mount_key(drive.mount.trim());
            if seen_mounts.contains(&canonical_mount) {
                let refusal = OptimizeRefusal::DuplicateMount {
                    mount: bounded_render(drive.mount.trim(), 256),
                };
                if !refusals.contains(&refusal) {
                    refusals.push(refusal);
                }
            } else {
                seen_mounts.push(canonical_mount);
            }
        }
        let mount_label = mount.unwrap_or("");
        if valid_filesystem(&drive.filesystem).is_none() {
            refusals.push(OptimizeRefusal::InvalidFilesystem {
                mount: bounded_render(mount_label, 256),
                filesystem: bounded_render(&drive.filesystem, 64),
            });
        }
        if drive.size_bytes == 0 {
            refusals.push(OptimizeRefusal::ZeroSizeDrive {
                mount: bounded_render(mount_label, 256),
            });
        } else if drive.free_bytes > drive.size_bytes {
            refusals.push(OptimizeRefusal::FreeExceedsSize {
                mount: bounded_render(mount_label, 256),
                free_bytes: drive.free_bytes,
                size_bytes: drive.size_bytes,
            });
        }
    }

    if !refusals.is_empty() {
        return Err(refusals);
    }

    let mut steps: Vec<OptimizeStep> = drives
        .iter()
        .map(|drive| {
            // Both validated above; fallbacks keep construction
            // panic-free and never echo an unjudged spelling.
            let filesystem = valid_filesystem(&drive.filesystem).unwrap_or_default();
            let (kind, reason) = match drive.media {
                MemberMedia::Ssd | MemberMedia::Nvme => {
                    if TRIM_FILESYSTEMS.contains(&filesystem.as_str()) {
                        (
                            OptimizeStepKind::Trim,
                            format!(
                                "{} on {filesystem}: trim unused blocks; flash is never defragmented",
                                drive.media.label()
                            ),
                        )
                    } else {
                        (
                            OptimizeStepKind::Skip,
                            format!(
                                "{} on {filesystem}: trim is only planned for {}; \
                                 flash is never defragmented as a fallback",
                                drive.media.label(),
                                TRIM_FILESYSTEMS.join("/")
                            ),
                        )
                    }
                }
                MemberMedia::Hdd => {
                    if DEFRAG_FILESYSTEMS.contains(&filesystem.as_str()) {
                        (
                            OptimizeStepKind::DefragEligible,
                            format!(
                                "hard disk on {filesystem}: eligible for defragmentation; \
                                 fragmentation not measured by this planner"
                            ),
                        )
                    } else {
                        (
                            OptimizeStepKind::Skip,
                            format!(
                                "hard disk on {filesystem}: defragmentation is only planned for {}",
                                DEFRAG_FILESYSTEMS.join("/")
                            ),
                        )
                    }
                }
                MemberMedia::Unknown => (
                    OptimizeStepKind::Skip,
                    "media kind unknown; refusing to guess trim vs defrag".to_string(),
                ),
            };
            let mut warnings = Vec::new();
            // u128 math: free/size are caller-supplied u64s and
            // the percentage comparison must not overflow.
            if u128::from(drive.free_bytes) * 100
                < u128::from(drive.size_bytes) * u128::from(LOW_FREE_SPACE_PERCENT)
            {
                warnings.push(OptimizeWarning::LowFreeSpace {
                    free_bytes: drive.free_bytes,
                    size_bytes: drive.size_bytes,
                });
            }
            OptimizeStep {
                mount: valid_mount(&drive.mount).unwrap_or_default().to_string(),
                filesystem,
                media: drive.media,
                kind,
                reason,
                warnings,
            }
        })
        .collect();
    // Stable sort: request order survives within each group.
    steps.sort_by_key(|step| step.kind.rank());
    Ok(OptimizePlan { steps })
}

// ------------------------------------------------------------ color

/// One display an ICC profile could be assigned to. `id` is
/// the connector-style identifier (e.g. `DP-1`, `eDP-1`) the
/// colord device id is built from, so it is restricted to
/// characters that survive that embedding.
#[derive(Clone, PartialEq, Eq)]
pub struct DisplayInput {
    pub id: String,
    pub name: String,
}

/// One ICC profile in the caller's inventory. The planner
/// reads no file: `size_bytes` and `valid_header` are
/// caller-supplied facts, checked for plausibility only.
#[derive(Clone, PartialEq, Eq)]
pub struct IccProfileInput {
    pub id: String,
    pub path: String,
    pub size_bytes: u64,
    /// Caller's word that the profile header parsed as ICC.
    pub valid_header: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ColorAssignmentInput {
    pub display_id: String,
    pub profile_id: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ColorPlanRequest {
    pub displays: Vec<DisplayInput>,
    pub profiles: Vec<IccProfileInput>,
    pub assignments: Vec<ColorAssignmentInput>,
}

/// One planned profile assignment. Planning only: the
/// `colord_device_id` names the device an integrator would
/// address through colord, but colord is not driven by this
/// module and nothing is assigned by producing this step.
#[derive(Clone, PartialEq, Eq)]
pub struct ColorAssignmentStep {
    pub display_id: String,
    pub display_name: String,
    pub profile_id: String,
    pub profile_path: String,
    /// Colord-style device id, `xrandr-<display id>`.
    pub colord_device_id: String,
    /// User-visible description, stating the planning limit.
    pub description: String,
}

#[derive(Clone, PartialEq, Eq)]
pub enum ColorRefusal {
    NoAssignments,
    TooManyDisplays { have: usize, max: usize },
    TooManyProfiles { have: usize, max: usize },
    TooManyAssignments { have: usize, max: usize },
    InvalidDisplayId { id: String },
    DuplicateDisplayId { id: String },
    InvalidDisplayName { id: String },
    InvalidProfileId { id: String },
    DuplicateProfileId { id: String },
    UnknownDisplayId { id: String },
    UnknownProfileId { id: String },
    DuplicateDisplayAssignment { display_id: String },
    ProfilePathNotAbsolute { profile_id: String, path: String },
    ProfilePathHasParentComponent { profile_id: String, path: String },
    ProfilePathInvalid { profile_id: String, path: String },
    ProfileSizeOutOfRange { profile_id: String, size_bytes: u64 },
    InvalidProfileHeader { profile_id: String },
}

impl std::fmt::Display for ColorRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ColorRefusal::NoAssignments => write!(f, "no assignments supplied to plan"),
            ColorRefusal::TooManyDisplays { have, max } => {
                write!(f, "request has {have} displays (max {max})")
            }
            ColorRefusal::TooManyProfiles { have, max } => {
                write!(f, "request has {have} profiles (max {max})")
            }
            ColorRefusal::TooManyAssignments { have, max } => {
                write!(f, "request has {have} assignments (max {max})")
            }
            ColorRefusal::InvalidDisplayId { id } => {
                write!(f, "invalid display id: {:?}", bounded_render(id, 128))
            }
            ColorRefusal::DuplicateDisplayId { id } => {
                write!(
                    f,
                    "display {} appears more than once",
                    bounded_render(id, 128)
                )
            }
            ColorRefusal::InvalidDisplayName { id } => {
                write!(
                    f,
                    "display {} has an empty or invalid name",
                    bounded_render(id, 128)
                )
            }
            ColorRefusal::InvalidProfileId { id } => {
                write!(f, "invalid profile id: {:?}", bounded_render(id, 128))
            }
            ColorRefusal::DuplicateProfileId { id } => {
                write!(
                    f,
                    "profile {} appears more than once",
                    bounded_render(id, 128)
                )
            }
            ColorRefusal::UnknownDisplayId { id } => {
                write!(
                    f,
                    "assignment names unknown display {}",
                    bounded_render(id, 128)
                )
            }
            ColorRefusal::UnknownProfileId { id } => {
                write!(
                    f,
                    "assignment names unknown profile {}",
                    bounded_render(id, 128)
                )
            }
            ColorRefusal::DuplicateDisplayAssignment { display_id } => {
                write!(
                    f,
                    "display {} is assigned more than one profile",
                    bounded_render(display_id, 128)
                )
            }
            ColorRefusal::ProfilePathNotAbsolute { profile_id, path } => {
                write!(
                    f,
                    "profile {} path is not absolute: {:?}",
                    bounded_render(profile_id, 128),
                    bounded_render(path, 256)
                )
            }
            ColorRefusal::ProfilePathHasParentComponent { profile_id, path } => {
                write!(
                    f,
                    "profile {} path contains '..': {:?}",
                    bounded_render(profile_id, 128),
                    bounded_render(path, 256)
                )
            }
            ColorRefusal::ProfilePathInvalid { profile_id, path } => {
                write!(
                    f,
                    "profile {} path is invalid: {:?}",
                    bounded_render(profile_id, 128),
                    bounded_render(path, 256)
                )
            }
            ColorRefusal::ProfileSizeOutOfRange {
                profile_id,
                size_bytes,
            } => write!(
                f,
                "profile {} is {size_bytes} bytes \
                 (accepted 1..={MAX_ICC_PROFILE_BYTES})",
                bounded_render(profile_id, 128)
            ),
            ColorRefusal::InvalidProfileHeader { profile_id } => {
                write!(
                    f,
                    "profile {} header did not validate as ICC",
                    bounded_render(profile_id, 128)
                )
            }
        }
    }
}
impl std::error::Error for ColorRefusal {}

/// An accepted color assignment plan, steps in request order.
#[derive(Clone, PartialEq, Eq)]
pub struct ColorPlan {
    pub steps: Vec<ColorAssignmentStep>,
}

fn valid_display_id(id: &str) -> bool {
    // Same identity judgement as pool/profile ids.
    valid_id(id)
}

/// A display name this planner will echo in a step: bounded
/// (raw padding judged before trim), visible-alphanumeric,
/// no control/invisible material, no leading or post-space
/// combining mark, and no credential material. Benign names
/// (including accented and combining spellings) stay exact.
fn valid_display_name(name: &str) -> Option<&str> {
    if name.len() > MAX_PLAN_NAME_LEN + 32 {
        return None;
    }
    let name = name.trim();
    if name.is_empty()
        || name.len() > MAX_PLAN_NAME_LEN
        || has_forbidden_text_char(name)
        || !has_visible_alphanumeric(name)
        || contains_credential_material(name)
    {
        return None;
    }
    let mut prev_space = true;
    for c in name.chars() {
        if prev_space && is_combining_mark(c) {
            return None;
        }
        prev_space = c == ' ';
    }
    Some(name)
}

/// Plan ICC profile assignments to displays, or refuse with
/// every reason. Validation: bounded inventory sizes, display
/// and profile ids valid and unique (duplicates refuse even
/// if unassigned, since lookup would be ambiguous), every
/// assignment names a known display and profile, no display
/// assigned twice, and each *assigned* profile has an
/// absolute path with no `..` component, a size within
/// `1..=`[`MAX_ICC_PROFILE_BYTES`], and a caller-validated
/// header. Unassigned profiles are inventory, not part of the
/// plan, and are not path/size/header checked.
pub fn plan_color_assignments(request: &ColorPlanRequest) -> Result<ColorPlan, Vec<ColorRefusal>> {
    let mut refusals: Vec<ColorRefusal> = Vec::new();
    if request.assignments.is_empty() {
        refusals.push(ColorRefusal::NoAssignments);
    }
    if request.displays.len() > MAX_DISPLAYS {
        refusals.push(ColorRefusal::TooManyDisplays {
            have: request.displays.len(),
            max: MAX_DISPLAYS,
        });
    }
    if request.profiles.len() > MAX_ICC_PROFILES {
        refusals.push(ColorRefusal::TooManyProfiles {
            have: request.profiles.len(),
            max: MAX_ICC_PROFILES,
        });
    }
    if request.assignments.len() > MAX_COLOR_ASSIGNMENTS {
        refusals.push(ColorRefusal::TooManyAssignments {
            have: request.assignments.len(),
            max: MAX_COLOR_ASSIGNMENTS,
        });
    }
    if refusals.iter().any(|r| {
        matches!(
            r,
            ColorRefusal::TooManyDisplays { .. }
                | ColorRefusal::TooManyProfiles { .. }
                | ColorRefusal::TooManyAssignments { .. }
        )
    }) {
        // Bounded refusal (proof27, mirroring the pool
        // planner's proof18 cap): any oversize dimension
        // stops per-item validation, whose duplicate and
        // lookup scans are quadratic in a hostile inventory
        // and whose refusals would be unbounded. Only the
        // cap refusals (plus NoAssignments) are reported;
        // in-cap requests keep every per-item refusal below.
        return Err(refusals);
    }

    // Folded duplicates judged both orders for displays and
    // profiles; refusal ids stored bounded/redacted.
    let mut seen_displays: Vec<String> = Vec::new();
    for display in &request.displays {
        if !valid_display_id(&display.id) {
            refusals.push(ColorRefusal::InvalidDisplayId {
                id: bounded_render(&display.id, 128),
            });
        }
        if let Some(key) = folded_identity_key(&display.id) {
            if seen_displays.contains(&key) {
                let refusal = ColorRefusal::DuplicateDisplayId {
                    id: bounded_render(&display.id, 128),
                };
                if !refusals.contains(&refusal) {
                    refusals.push(refusal);
                }
            } else {
                seen_displays.push(key);
            }
        }
        if valid_display_name(&display.name).is_none() {
            refusals.push(ColorRefusal::InvalidDisplayName {
                id: bounded_render(&display.id, 128),
            });
        }
    }

    let mut seen_profiles: Vec<String> = Vec::new();
    for profile in &request.profiles {
        if !valid_id(&profile.id) {
            refusals.push(ColorRefusal::InvalidProfileId {
                id: bounded_render(&profile.id, 128),
            });
        }
        if let Some(key) = folded_identity_key(&profile.id) {
            if seen_profiles.contains(&key) {
                let refusal = ColorRefusal::DuplicateProfileId {
                    id: bounded_render(&profile.id, 128),
                };
                if !refusals.contains(&refusal) {
                    refusals.push(refusal);
                }
            } else {
                seen_profiles.push(key);
            }
        }
    }

    // Lookup is exact-spelling only: a case, separator,
    // invisible, or confusable respelling never matches a
    // display/profile identity, it is unknown. Duplicate
    // assignment is folded, so two respellings of one
    // display cannot each take a profile.
    let mut assigned_displays: Vec<String> = Vec::new();
    let mut checked_profiles: Vec<&str> = Vec::new();
    for assignment in &request.assignments {
        let display = request
            .displays
            .iter()
            .find(|d| d.id == assignment.display_id);
        if display.is_none() {
            let refusal = ColorRefusal::UnknownDisplayId {
                id: bounded_render(&assignment.display_id, 128),
            };
            if !refusals.contains(&refusal) {
                refusals.push(refusal);
            }
        }
        if let Some(key) = folded_identity_key(&assignment.display_id) {
            if assigned_displays.contains(&key) {
                let refusal = ColorRefusal::DuplicateDisplayAssignment {
                    display_id: bounded_render(&assignment.display_id, 128),
                };
                if !refusals.contains(&refusal) {
                    refusals.push(refusal);
                }
            } else {
                assigned_displays.push(key);
            }
        }

        let profile = request
            .profiles
            .iter()
            .find(|p| p.id == assignment.profile_id);
        match profile {
            None => {
                let refusal = ColorRefusal::UnknownProfileId {
                    id: bounded_render(&assignment.profile_id, 128),
                };
                if !refusals.contains(&refusal) {
                    refusals.push(refusal);
                }
            }
            Some(profile) => {
                // One check per profile even if several displays
                // share it, so refusals are not repeated.
                if checked_profiles.contains(&profile.id.as_str()) {
                    continue;
                }
                checked_profiles.push(profile.id.as_str());
                check_assigned_profile(profile, &mut refusals);
            }
        }
    }

    if !refusals.is_empty() {
        return Err(refusals);
    }

    let mut steps = Vec::new();
    for assignment in &request.assignments {
        // Both lookups succeeded during validation; the
        // `if let` keeps construction panic-free regardless.
        let display = request
            .displays
            .iter()
            .find(|d| d.id == assignment.display_id);
        let profile = request
            .profiles
            .iter()
            .find(|p| p.id == assignment.profile_id);
        if let (Some(display), Some(profile)) = (display, profile) {
            let colord_device_id = format!("xrandr-{}", display.id);
            steps.push(ColorAssignmentStep {
                display_id: display.id.clone(),
                display_name: valid_display_name(&display.name)
                    .unwrap_or_default()
                    .to_string(),
                profile_id: profile.id.clone(),
                profile_path: profile.path.clone(),
                description: format!(
                    "Planning only: would assign profile {} ({}) to colord device {}; \
                     colord is not driven by this module",
                    bounded_render(&profile.id, 128),
                    bounded_render(&profile.path, 256),
                    bounded_render(&colord_device_id, 128)
                ),
                colord_device_id,
            });
        }
    }
    Ok(ColorPlan { steps })
}

fn check_assigned_profile(profile: &IccProfileInput, refusals: &mut Vec<ColorRefusal>) {
    let path = &profile.path;
    // Length judged before any scan/clone; refusal paths are
    // stored bounded/redacted, never cloned whole. Invisible,
    // backslash, encoded-separator, credential, and
    // punctuation-only paths are invalid; a `..` component
    // in any spelling (fullwidth, encoded) is a parent
    // component. Refused outright, never sanitized into a
    // different profile path.
    let parent_component = path.len() <= MAX_PROFILE_PATH_LEN
        && path
            .split('/')
            .any(|component| normalized_component(component) == "..");
    let encoded_separator = path.len() <= MAX_PROFILE_PATH_LEN
        && path.split('/').any(|component| {
            let normalized = normalized_component(component);
            normalized.contains('/') || normalized.contains('\\')
        });
    if path.is_empty()
        || path.len() > MAX_PROFILE_PATH_LEN
        || has_forbidden_text_char(path)
        || path.contains('\\')
        || encoded_separator
        || path == "/"
        || contains_credential_material(path)
    {
        refusals.push(ColorRefusal::ProfilePathInvalid {
            profile_id: bounded_render(&profile.id, 128),
            path: bounded_render(path, 256),
        });
    } else if !path.starts_with('/') {
        refusals.push(ColorRefusal::ProfilePathNotAbsolute {
            profile_id: bounded_render(&profile.id, 128),
            path: bounded_render(path, 256),
        });
    } else if parent_component {
        refusals.push(ColorRefusal::ProfilePathHasParentComponent {
            profile_id: bounded_render(&profile.id, 128),
            path: bounded_render(path, 256),
        });
    } else if !has_visible_alphanumeric(path) {
        refusals.push(ColorRefusal::ProfilePathInvalid {
            profile_id: bounded_render(&profile.id, 128),
            path: bounded_render(path, 256),
        });
    }
    if profile.size_bytes == 0 || profile.size_bytes > MAX_ICC_PROFILE_BYTES {
        refusals.push(ColorRefusal::ProfileSizeOutOfRange {
            profile_id: bounded_render(&profile.id, 128),
            size_bytes: profile.size_bytes,
        });
    }
    if !profile.valid_header {
        refusals.push(ColorRefusal::InvalidProfileHeader {
            profile_id: bounded_render(&profile.id, 128),
        });
    }
}

// ------------------------------------------------------------ bounded Debug
//
// Every string/vec-bearing type renders Debug through the
// same bounded, sanitized, credential-redacted judgement as
// Display: forged pub-field floods and credential-shaped
// spellings never echo whole, and vecs render a bounded
// window plus the true total. Benign in-cap values render
// exact, in the derived shape consumers already see.

impl std::fmt::Debug for PoolMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolMember")
            .field("id", &bounded_render(&self.id, 128))
            .field("size_bytes", &self.size_bytes)
            .field("media", &self.media)
            .field("is_system", &self.is_system)
            .field("is_boot", &self.is_boot)
            .field("has_data", &self.has_data)
            .finish()
    }
}

impl std::fmt::Debug for PoolPlanRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolPlanRequest")
            .field(
                "members",
                &bounded_debug_items(&self.members, |m| format!("{m:?}")),
            )
            .field("resiliency", &self.resiliency)
            .field("acknowledge_data_erasure", &self.acknowledge_data_erasure)
            .finish()
    }
}

impl std::fmt::Debug for PoolWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolWarning::MixedMedia => write!(f, "MixedMedia"),
            PoolWarning::UnknownMedia { member_ids } => f
                .debug_struct("UnknownMedia")
                .field(
                    "member_ids",
                    &bounded_debug_items(member_ids, |id| bounded_render(id, 128)),
                )
                .finish(),
            PoolWarning::UnevenMemberSizes {
                smallest_bytes,
                largest_bytes,
            } => f
                .debug_struct("UnevenMemberSizes")
                .field("smallest_bytes", smallest_bytes)
                .field("largest_bytes", largest_bytes)
                .finish(),
            PoolWarning::OddMemberCountForMirror { member_count } => f
                .debug_struct("OddMemberCountForMirror")
                .field("member_count", member_count)
                .finish(),
            PoolWarning::DataErasureAcknowledged { member_ids } => f
                .debug_struct("DataErasureAcknowledged")
                .field(
                    "member_ids",
                    &bounded_debug_items(member_ids, |id| bounded_render(id, 128)),
                )
                .finish(),
        }
    }
}

impl std::fmt::Debug for PoolRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolRefusal::TooFewMembers {
                resiliency,
                have,
                need,
            } => f
                .debug_struct("TooFewMembers")
                .field("resiliency", resiliency)
                .field("have", have)
                .field("need", need)
                .finish(),
            PoolRefusal::TooManyMembers { have, max } => f
                .debug_struct("TooManyMembers")
                .field("have", have)
                .field("max", max)
                .finish(),
            PoolRefusal::InvalidMemberId { id } => f
                .debug_struct("InvalidMemberId")
                .field("id", &bounded_render(id, 128))
                .finish(),
            PoolRefusal::DuplicateMemberId { id } => f
                .debug_struct("DuplicateMemberId")
                .field("id", &bounded_render(id, 128))
                .finish(),
            PoolRefusal::ZeroSizeMember { id } => f
                .debug_struct("ZeroSizeMember")
                .field("id", &bounded_render(id, 128))
                .finish(),
            PoolRefusal::SystemMember { id } => f
                .debug_struct("SystemMember")
                .field("id", &bounded_render(id, 128))
                .finish(),
            PoolRefusal::BootMember { id } => f
                .debug_struct("BootMember")
                .field("id", &bounded_render(id, 128))
                .finish(),
            PoolRefusal::DataErasureNotAcknowledged { member_ids } => f
                .debug_struct("DataErasureNotAcknowledged")
                .field(
                    "member_ids",
                    &bounded_debug_items(member_ids, |id| bounded_render(id, 128)),
                )
                .finish(),
            PoolRefusal::CapacityOverflow => write!(f, "CapacityOverflow"),
        }
    }
}

impl std::fmt::Debug for StoragePoolPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoragePoolPlan")
            .field("resiliency", &self.resiliency)
            .field(
                "member_ids",
                &bounded_debug_items(&self.member_ids, |id| bounded_render(id, 128)),
            )
            .field("raw_bytes", &self.raw_bytes)
            .field("usable_bytes", &self.usable_bytes)
            .field("wasted_bytes", &self.wasted_bytes)
            .field("fault_tolerance", &self.fault_tolerance)
            .field(
                "warnings",
                &bounded_debug_items(&self.warnings, |w| format!("{w:?}")),
            )
            .finish()
    }
}

impl std::fmt::Debug for OptimizeDriveInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OptimizeDriveInput")
            .field("mount", &bounded_render(&self.mount, 256))
            .field("filesystem", &bounded_render(&self.filesystem, 64))
            .field("media", &self.media)
            .field("size_bytes", &self.size_bytes)
            .field("free_bytes", &self.free_bytes)
            .finish()
    }
}

impl std::fmt::Debug for OptimizeStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OptimizeStep")
            .field("mount", &bounded_render(&self.mount, 256))
            .field("filesystem", &bounded_render(&self.filesystem, 64))
            .field("media", &self.media)
            .field("kind", &self.kind)
            .field("reason", &bounded_render(&self.reason, 256))
            .field(
                "warnings",
                &bounded_debug_items(&self.warnings, |w| format!("{w:?}")),
            )
            .finish()
    }
}

impl std::fmt::Debug for OptimizeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OptimizeRefusal::NoDrives => write!(f, "NoDrives"),
            OptimizeRefusal::TooManyDrives { have, max } => f
                .debug_struct("TooManyDrives")
                .field("have", have)
                .field("max", max)
                .finish(),
            OptimizeRefusal::InvalidMount { mount } => f
                .debug_struct("InvalidMount")
                .field("mount", &bounded_render(mount, 256))
                .finish(),
            OptimizeRefusal::DuplicateMount { mount } => f
                .debug_struct("DuplicateMount")
                .field("mount", &bounded_render(mount, 256))
                .finish(),
            OptimizeRefusal::InvalidFilesystem { mount, filesystem } => f
                .debug_struct("InvalidFilesystem")
                .field("mount", &bounded_render(mount, 256))
                .field("filesystem", &bounded_render(filesystem, 64))
                .finish(),
            OptimizeRefusal::ZeroSizeDrive { mount } => f
                .debug_struct("ZeroSizeDrive")
                .field("mount", &bounded_render(mount, 256))
                .finish(),
            OptimizeRefusal::FreeExceedsSize {
                mount,
                free_bytes,
                size_bytes,
            } => f
                .debug_struct("FreeExceedsSize")
                .field("mount", &bounded_render(mount, 256))
                .field("free_bytes", free_bytes)
                .field("size_bytes", size_bytes)
                .finish(),
        }
    }
}

impl std::fmt::Debug for OptimizePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OptimizePlan")
            .field(
                "steps",
                &bounded_debug_items(&self.steps, |step| format!("{step:?}")),
            )
            .finish()
    }
}

impl std::fmt::Debug for DisplayInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisplayInput")
            .field("id", &bounded_render(&self.id, 128))
            .field("name", &bounded_render(&self.name, 128))
            .finish()
    }
}

impl std::fmt::Debug for IccProfileInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IccProfileInput")
            .field("id", &bounded_render(&self.id, 128))
            .field("path", &bounded_render(&self.path, 256))
            .field("size_bytes", &self.size_bytes)
            .field("valid_header", &self.valid_header)
            .finish()
    }
}

impl std::fmt::Debug for ColorAssignmentInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColorAssignmentInput")
            .field("display_id", &bounded_render(&self.display_id, 128))
            .field("profile_id", &bounded_render(&self.profile_id, 128))
            .finish()
    }
}

impl std::fmt::Debug for ColorPlanRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColorPlanRequest")
            .field(
                "displays",
                &bounded_debug_items(&self.displays, |d| format!("{d:?}")),
            )
            .field(
                "profiles",
                &bounded_debug_items(&self.profiles, |profile| format!("{profile:?}")),
            )
            .field(
                "assignments",
                &bounded_debug_items(&self.assignments, |a| format!("{a:?}")),
            )
            .finish()
    }
}

impl std::fmt::Debug for ColorAssignmentStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColorAssignmentStep")
            .field("display_id", &bounded_render(&self.display_id, 128))
            .field("display_name", &bounded_render(&self.display_name, 128))
            .field("profile_id", &bounded_render(&self.profile_id, 128))
            .field("profile_path", &bounded_render(&self.profile_path, 256))
            .field(
                "colord_device_id",
                &bounded_render(&self.colord_device_id, 128),
            )
            .field("description", &bounded_render(&self.description, 256))
            .finish()
    }
}

impl std::fmt::Debug for ColorRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ColorRefusal::NoAssignments => write!(f, "NoAssignments"),
            ColorRefusal::TooManyDisplays { have, max } => f
                .debug_struct("TooManyDisplays")
                .field("have", have)
                .field("max", max)
                .finish(),
            ColorRefusal::TooManyProfiles { have, max } => f
                .debug_struct("TooManyProfiles")
                .field("have", have)
                .field("max", max)
                .finish(),
            ColorRefusal::TooManyAssignments { have, max } => f
                .debug_struct("TooManyAssignments")
                .field("have", have)
                .field("max", max)
                .finish(),
            ColorRefusal::InvalidDisplayId { id } => f
                .debug_struct("InvalidDisplayId")
                .field("id", &bounded_render(id, 128))
                .finish(),
            ColorRefusal::DuplicateDisplayId { id } => f
                .debug_struct("DuplicateDisplayId")
                .field("id", &bounded_render(id, 128))
                .finish(),
            ColorRefusal::InvalidDisplayName { id } => f
                .debug_struct("InvalidDisplayName")
                .field("id", &bounded_render(id, 128))
                .finish(),
            ColorRefusal::InvalidProfileId { id } => f
                .debug_struct("InvalidProfileId")
                .field("id", &bounded_render(id, 128))
                .finish(),
            ColorRefusal::DuplicateProfileId { id } => f
                .debug_struct("DuplicateProfileId")
                .field("id", &bounded_render(id, 128))
                .finish(),
            ColorRefusal::UnknownDisplayId { id } => f
                .debug_struct("UnknownDisplayId")
                .field("id", &bounded_render(id, 128))
                .finish(),
            ColorRefusal::UnknownProfileId { id } => f
                .debug_struct("UnknownProfileId")
                .field("id", &bounded_render(id, 128))
                .finish(),
            ColorRefusal::DuplicateDisplayAssignment { display_id } => f
                .debug_struct("DuplicateDisplayAssignment")
                .field("display_id", &bounded_render(display_id, 128))
                .finish(),
            ColorRefusal::ProfilePathNotAbsolute { profile_id, path } => f
                .debug_struct("ProfilePathNotAbsolute")
                .field("profile_id", &bounded_render(profile_id, 128))
                .field("path", &bounded_render(path, 256))
                .finish(),
            ColorRefusal::ProfilePathHasParentComponent { profile_id, path } => f
                .debug_struct("ProfilePathHasParentComponent")
                .field("profile_id", &bounded_render(profile_id, 128))
                .field("path", &bounded_render(path, 256))
                .finish(),
            ColorRefusal::ProfilePathInvalid { profile_id, path } => f
                .debug_struct("ProfilePathInvalid")
                .field("profile_id", &bounded_render(profile_id, 128))
                .field("path", &bounded_render(path, 256))
                .finish(),
            ColorRefusal::ProfileSizeOutOfRange {
                profile_id,
                size_bytes,
            } => f
                .debug_struct("ProfileSizeOutOfRange")
                .field("profile_id", &bounded_render(profile_id, 128))
                .field("size_bytes", size_bytes)
                .finish(),
            ColorRefusal::InvalidProfileHeader { profile_id } => f
                .debug_struct("InvalidProfileHeader")
                .field("profile_id", &bounded_render(profile_id, 128))
                .finish(),
        }
    }
}

impl std::fmt::Debug for ColorPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColorPlan")
            .field(
                "steps",
                &bounded_debug_items(&self.steps, |step| format!("{step:?}")),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn member(id: &str, gib: u64, media: MemberMedia) -> PoolMember {
        PoolMember {
            id: id.into(),
            size_bytes: gib * GIB,
            media,
            is_system: false,
            is_boot: false,
            has_data: false,
        }
    }

    fn pool_request(members: Vec<PoolMember>, resiliency: PoolResiliency) -> PoolPlanRequest {
        PoolPlanRequest {
            members,
            resiliency,
            acknowledge_data_erasure: false,
        }
    }

    #[test]
    fn slugs_round_trip() {
        for media in [
            MemberMedia::Hdd,
            MemberMedia::Ssd,
            MemberMedia::Nvme,
            MemberMedia::Unknown,
        ] {
            assert_eq!(MemberMedia::from_slug(media.slug()), Some(media));
        }
        for resiliency in [
            PoolResiliency::Simple,
            PoolResiliency::Mirror,
            PoolResiliency::Parity,
        ] {
            assert_eq!(
                PoolResiliency::from_slug(resiliency.slug()),
                Some(resiliency)
            );
        }
        assert_eq!(MemberMedia::from_slug("tape"), None);
        assert_eq!(PoolResiliency::from_slug("raidz"), None);
        assert!(MemberMedia::Nvme.is_flash());
        assert!(!MemberMedia::Hdd.is_flash());
    }

    #[test]
    fn simple_pool_capacity_is_the_sum() {
        let plan = plan_storage_pool(&pool_request(
            vec![
                member("a", 100, MemberMedia::Ssd),
                member("b", 50, MemberMedia::Ssd),
            ],
            PoolResiliency::Simple,
        ))
        .unwrap();
        assert_eq!(plan.raw_bytes, 150 * GIB);
        assert_eq!(plan.usable_bytes, 150 * GIB);
        assert_eq!(plan.wasted_bytes, 0);
        assert_eq!(plan.fault_tolerance, 0);
        assert_eq!(plan.member_ids, vec!["a".to_string(), "b".to_string()]);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn mirror_capacity_uses_smallest_member_pairs() {
        let plan = plan_storage_pool(&pool_request(
            vec![
                member("a", 100, MemberMedia::Hdd),
                member("b", 100, MemberMedia::Hdd),
                member("c", 50, MemberMedia::Hdd),
                member("d", 50, MemberMedia::Hdd),
            ],
            PoolResiliency::Mirror,
        ))
        .unwrap();
        // Conservative rule: 50 GiB smallest x 2 pairs.
        assert_eq!(plan.usable_bytes, 100 * GIB);
        assert_eq!(plan.raw_bytes, 300 * GIB);
        assert_eq!(plan.wasted_bytes, 200 * GIB);
        assert_eq!(plan.fault_tolerance, 1);
        assert!(plan
            .warnings
            .iter()
            .any(|w| matches!(w, PoolWarning::UnevenMemberSizes { .. })));
    }

    #[test]
    fn parity_capacity_is_n_minus_one_smallest() {
        let plan = plan_storage_pool(&pool_request(
            vec![
                member("a", 100, MemberMedia::Ssd),
                member("b", 100, MemberMedia::Ssd),
                member("c", 100, MemberMedia::Ssd),
            ],
            PoolResiliency::Parity,
        ))
        .unwrap();
        assert_eq!(plan.usable_bytes, 200 * GIB);
        assert_eq!(plan.wasted_bytes, 100 * GIB);
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn minimum_members_per_resiliency() {
        for (resiliency, have) in [
            (PoolResiliency::Simple, 0),
            (PoolResiliency::Mirror, 1),
            (PoolResiliency::Parity, 2),
        ] {
            let members: Vec<PoolMember> = (0..have)
                .map(|i| member(&format!("d{i}"), 10, MemberMedia::Ssd))
                .collect();
            let refusals = plan_storage_pool(&pool_request(members, resiliency)).unwrap_err();
            assert!(refusals.iter().any(|r| matches!(
                r,
                PoolRefusal::TooFewMembers { need, .. } if *need == resiliency.min_members()
            )));
        }
    }

    #[test]
    fn system_boot_duplicate_zero_and_invalid_members_refused_together() {
        let mut system = member("sys", 100, MemberMedia::Nvme);
        system.is_system = true;
        system.is_boot = true;
        let mut zero = member("zero", 0, MemberMedia::Ssd);
        zero.size_bytes = 0;
        let refusals = plan_storage_pool(&pool_request(
            vec![
                system,
                member("dup", 10, MemberMedia::Ssd),
                member("dup", 10, MemberMedia::Ssd),
                zero,
                member("", 10, MemberMedia::Ssd),
            ],
            PoolResiliency::Simple,
        ))
        .unwrap_err();
        for expected in [
            PoolRefusal::SystemMember { id: "sys".into() },
            PoolRefusal::BootMember { id: "sys".into() },
            PoolRefusal::DuplicateMemberId { id: "dup".into() },
            PoolRefusal::ZeroSizeMember { id: "zero".into() },
            PoolRefusal::InvalidMemberId { id: "".into() },
        ] {
            assert!(refusals.contains(&expected), "missing {expected:?}");
        }
    }

    #[test]
    fn data_members_need_explicit_acknowledgement() {
        let mut with_data = member("old", 100, MemberMedia::Hdd);
        with_data.has_data = true;
        let members = vec![with_data, member("new", 100, MemberMedia::Hdd)];
        let refusals =
            plan_storage_pool(&pool_request(members.clone(), PoolResiliency::Mirror)).unwrap_err();
        assert!(refusals.contains(&PoolRefusal::DataErasureNotAcknowledged {
            member_ids: vec!["old".to_string()],
        }));
        let mut request = pool_request(members, PoolResiliency::Mirror);
        request.acknowledge_data_erasure = true;
        let plan = plan_storage_pool(&request).unwrap();
        assert!(plan
            .warnings
            .contains(&PoolWarning::DataErasureAcknowledged {
                member_ids: vec!["old".to_string()],
            }));
    }

    #[test]
    fn mixed_unknown_and_odd_mirror_warnings() {
        let plan = plan_storage_pool(&pool_request(
            vec![
                member("a", 100, MemberMedia::Ssd),
                member("b", 100, MemberMedia::Hdd),
                member("c", 100, MemberMedia::Unknown),
            ],
            PoolResiliency::Mirror,
        ))
        .unwrap();
        assert_eq!(plan.usable_bytes, 100 * GIB);
        assert!(plan.warnings.contains(&PoolWarning::MixedMedia));
        assert!(plan.warnings.contains(&PoolWarning::UnknownMedia {
            member_ids: vec!["c".to_string()],
        }));
        assert!(plan
            .warnings
            .contains(&PoolWarning::OddMemberCountForMirror { member_count: 3 }));
    }

    #[test]
    fn pool_bounds_and_overflow_refused() {
        let many: Vec<PoolMember> = (0..=MAX_POOL_MEMBERS)
            .map(|i| member(&format!("d{i}"), 1, MemberMedia::Ssd))
            .collect();
        let refusals = plan_storage_pool(&pool_request(many, PoolResiliency::Simple)).unwrap_err();
        assert!(refusals
            .iter()
            .any(|r| matches!(r, PoolRefusal::TooManyMembers { .. })));
        let mut huge_a = member("a", 1, MemberMedia::Ssd);
        huge_a.size_bytes = u64::MAX;
        let mut huge_b = member("b", 1, MemberMedia::Ssd);
        huge_b.size_bytes = 1;
        let refusals =
            plan_storage_pool(&pool_request(vec![huge_a, huge_b], PoolResiliency::Simple))
                .unwrap_err();
        assert!(refusals.contains(&PoolRefusal::CapacityOverflow));
    }

    // ---------------------------------------------------------- optimize

    fn drive(
        mount: &str,
        filesystem: &str,
        media: MemberMedia,
        size_gib: u64,
        free_gib: u64,
    ) -> OptimizeDriveInput {
        OptimizeDriveInput {
            mount: mount.into(),
            filesystem: filesystem.into(),
            media,
            size_bytes: size_gib * GIB,
            free_bytes: free_gib * GIB,
        }
    }

    #[test]
    fn trim_allowlist_for_flash() {
        for fs in TRIM_FILESYSTEMS {
            let plan = plan_optimize(&[drive("/", fs, MemberMedia::Nvme, 100, 50)]).unwrap();
            assert_eq!(plan.steps[0].kind, OptimizeStepKind::Trim, "fs {fs}");
        }
        // Case and surrounding whitespace normalize.
        let plan = plan_optimize(&[drive("/", " EXT4 ", MemberMedia::Ssd, 100, 50)]).unwrap();
        assert_eq!(plan.steps[0].kind, OptimizeStepKind::Trim);
        assert_eq!(plan.steps[0].filesystem, "ext4");
    }

    #[test]
    fn flash_on_unlisted_filesystem_skips_never_defrags() {
        for fs in ["ntfs", "vfat", "exfat", "tmpfs"] {
            let plan = plan_optimize(&[drive("/mnt/x", fs, MemberMedia::Ssd, 100, 50)]).unwrap();
            assert_eq!(plan.steps[0].kind, OptimizeStepKind::Skip, "fs {fs}");
            assert!(plan.steps[0].reason.contains("never defragmented"));
        }
    }

    #[test]
    fn defrag_eligibility_for_hdd() {
        for fs in DEFRAG_FILESYSTEMS {
            let plan = plan_optimize(&[drive("/data", fs, MemberMedia::Hdd, 100, 50)]).unwrap();
            assert_eq!(
                plan.steps[0].kind,
                OptimizeStepKind::DefragEligible,
                "fs {fs}"
            );
            assert!(plan.steps[0].reason.contains("not measured"));
        }
        for fs in ["ext4", "btrfs", "xfs"] {
            let plan = plan_optimize(&[drive("/data", fs, MemberMedia::Hdd, 100, 50)]).unwrap();
            assert_eq!(plan.steps[0].kind, OptimizeStepKind::Skip, "fs {fs}");
        }
    }

    #[test]
    fn unknown_media_skips_with_reason() {
        let plan =
            plan_optimize(&[drive("/mystery", "ext4", MemberMedia::Unknown, 100, 50)]).unwrap();
        assert_eq!(plan.steps[0].kind, OptimizeStepKind::Skip);
        assert!(plan.steps[0].reason.contains("refusing to guess"));
        assert_eq!(plan.actionable(), 0);
    }

    #[test]
    fn steps_ordered_trim_defrag_skip_stable_within_group() {
        let plan = plan_optimize(&[
            drive("/skip1", "ext4", MemberMedia::Unknown, 100, 50),
            drive("/hdd", "ntfs", MemberMedia::Hdd, 100, 50),
            drive("/trim2", "xfs", MemberMedia::Ssd, 100, 50),
            drive("/trim1", "ext4", MemberMedia::Nvme, 100, 50),
            drive("/skip2", "ntfs", MemberMedia::Ssd, 100, 50),
        ])
        .unwrap();
        let mounts: Vec<&str> = plan.steps.iter().map(|s| s.mount.as_str()).collect();
        assert_eq!(mounts, vec!["/trim2", "/trim1", "/hdd", "/skip1", "/skip2"]);
        assert_eq!(plan.count(OptimizeStepKind::Trim), 2);
        assert_eq!(plan.count(OptimizeStepKind::DefragEligible), 1);
        assert_eq!(plan.count(OptimizeStepKind::Skip), 2);
        assert_eq!(plan.actionable(), 3);
    }

    #[test]
    fn low_free_space_warns_below_five_percent_only() {
        // 4% free warns; exactly 5% does not.
        let plan = plan_optimize(&[
            drive("/low", "ext4", MemberMedia::Ssd, 100, 4),
            drive("/edge", "ext4", MemberMedia::Ssd, 100, 5),
        ])
        .unwrap();
        let low = plan.steps.iter().find(|s| s.mount == "/low").unwrap();
        assert_eq!(low.warnings.len(), 1);
        assert!(matches!(
            low.warnings[0],
            OptimizeWarning::LowFreeSpace { .. }
        ));
        let edge = plan.steps.iter().find(|s| s.mount == "/edge").unwrap();
        assert!(edge.warnings.is_empty());
        // Warning attaches to skips too.
        let plan = plan_optimize(&[drive("/full", "ext4", MemberMedia::Unknown, 100, 1)]).unwrap();
        assert_eq!(plan.steps[0].warnings.len(), 1);
    }

    #[test]
    fn optimize_structural_refusals() {
        assert_eq!(
            plan_optimize(&[]).unwrap_err(),
            vec![OptimizeRefusal::NoDrives]
        );
        let refusals = plan_optimize(&[
            drive("/dup", "ext4", MemberMedia::Ssd, 100, 50),
            drive("/dup", "ext4", MemberMedia::Ssd, 100, 50),
            drive("", "ext4", MemberMedia::Ssd, 100, 50),
            drive("/badfs", " ", MemberMedia::Ssd, 100, 50),
            drive("/zero", "ext4", MemberMedia::Ssd, 0, 0),
            drive("/over", "ext4", MemberMedia::Ssd, 10, 11),
        ])
        .unwrap_err();
        for expected in [
            OptimizeRefusal::DuplicateMount {
                mount: "/dup".into(),
            },
            OptimizeRefusal::InvalidMount { mount: "".into() },
            OptimizeRefusal::InvalidFilesystem {
                mount: "/badfs".into(),
                filesystem: " ".into(),
            },
            OptimizeRefusal::ZeroSizeDrive {
                mount: "/zero".into(),
            },
            OptimizeRefusal::FreeExceedsSize {
                mount: "/over".into(),
                free_bytes: 11 * GIB,
                size_bytes: 10 * GIB,
            },
        ] {
            assert!(refusals.contains(&expected), "missing {expected:?}");
        }
        let many: Vec<OptimizeDriveInput> = (0..=MAX_OPTIMIZE_DRIVES)
            .map(|i| drive(&format!("/m{i}"), "ext4", MemberMedia::Ssd, 10, 5))
            .collect();
        assert!(plan_optimize(&many)
            .unwrap_err()
            .iter()
            .any(|r| matches!(r, OptimizeRefusal::TooManyDrives { .. })));
    }

    // ---------------------------------------------------------- color

    fn display(id: &str, name: &str) -> DisplayInput {
        DisplayInput {
            id: id.into(),
            name: name.into(),
        }
    }

    fn profile(id: &str, path: &str) -> IccProfileInput {
        IccProfileInput {
            id: id.into(),
            path: path.into(),
            size_bytes: 4096,
            valid_header: true,
        }
    }

    fn color_request() -> ColorPlanRequest {
        ColorPlanRequest {
            displays: vec![
                display("eDP-1", "Built-in Display"),
                display("DP-1", "External Monitor"),
            ],
            profiles: vec![
                profile("srgb", "/usr/share/color/icc/sRGB.icc"),
                profile("wide", "/home/user/.local/share/icc/wide.icc"),
            ],
            assignments: vec![
                ColorAssignmentInput {
                    display_id: "eDP-1".into(),
                    profile_id: "srgb".into(),
                },
                ColorAssignmentInput {
                    display_id: "DP-1".into(),
                    profile_id: "wide".into(),
                },
            ],
        }
    }

    #[test]
    fn color_plan_steps_name_colord_device_planning_only() {
        let plan = plan_color_assignments(&color_request()).unwrap();
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(plan.steps[0].colord_device_id, "xrandr-eDP-1");
        assert_eq!(plan.steps[1].colord_device_id, "xrandr-DP-1");
        assert_eq!(plan.steps[0].profile_path, "/usr/share/color/icc/sRGB.icc");
        assert!(plan.steps[0].description.contains("Planning only"));
        assert!(plan.steps[0].description.contains("colord is not driven"));
    }

    #[test]
    fn color_unknown_and_duplicate_assignment_refused() {
        let mut request = color_request();
        request.assignments = vec![
            ColorAssignmentInput {
                display_id: "HDMI-9".into(),
                profile_id: "srgb".into(),
            },
            ColorAssignmentInput {
                display_id: "eDP-1".into(),
                profile_id: "nope".into(),
            },
            ColorAssignmentInput {
                display_id: "DP-1".into(),
                profile_id: "srgb".into(),
            },
            ColorAssignmentInput {
                display_id: "DP-1".into(),
                profile_id: "wide".into(),
            },
        ];
        let refusals = plan_color_assignments(&request).unwrap_err();
        for expected in [
            ColorRefusal::UnknownDisplayId {
                id: "HDMI-9".into(),
            },
            ColorRefusal::UnknownProfileId { id: "nope".into() },
            ColorRefusal::DuplicateDisplayAssignment {
                display_id: "DP-1".into(),
            },
        ] {
            assert!(refusals.contains(&expected), "missing {expected:?}");
        }
    }

    #[test]
    fn color_inventory_duplicates_and_invalid_ids_refused() {
        let mut request = color_request();
        request.displays.push(display("DP-1", "Clone"));
        request.displays.push(display("bad id!", "Broken"));
        request.displays.push(display("HDMI-1", "  "));
        request.profiles.push(profile("srgb", "/other.icc"));
        request.profiles.push(profile("", "/empty-id.icc"));
        let refusals = plan_color_assignments(&request).unwrap_err();
        for expected in [
            ColorRefusal::DuplicateDisplayId { id: "DP-1".into() },
            ColorRefusal::InvalidDisplayId {
                id: "bad id!".into(),
            },
            ColorRefusal::InvalidDisplayName {
                id: "HDMI-1".into(),
            },
            ColorRefusal::DuplicateProfileId { id: "srgb".into() },
            ColorRefusal::InvalidProfileId { id: "".into() },
        ] {
            assert!(refusals.contains(&expected), "missing {expected:?}");
        }
    }

    #[test]
    fn color_profile_path_rules() {
        for (path, refusal) in [
            (
                "relative/sRGB.icc",
                ColorRefusal::ProfilePathNotAbsolute {
                    profile_id: "srgb".into(),
                    path: "relative/sRGB.icc".into(),
                },
            ),
            (
                "/usr/share/../etc/sRGB.icc",
                ColorRefusal::ProfilePathHasParentComponent {
                    profile_id: "srgb".into(),
                    path: "/usr/share/../etc/sRGB.icc".into(),
                },
            ),
            (
                "/..",
                ColorRefusal::ProfilePathHasParentComponent {
                    profile_id: "srgb".into(),
                    path: "/..".into(),
                },
            ),
            (
                "/",
                ColorRefusal::ProfilePathInvalid {
                    profile_id: "srgb".into(),
                    path: "/".into(),
                },
            ),
            (
                "",
                ColorRefusal::ProfilePathInvalid {
                    profile_id: "srgb".into(),
                    path: "".into(),
                },
            ),
        ] {
            let mut request = color_request();
            request.profiles[0].path = path.into();
            request.assignments.truncate(1);
            let refusals = plan_color_assignments(&request).unwrap_err();
            assert!(refusals.contains(&refusal), "path {path:?}: {refusals:?}");
        }
        // A filename merely containing dots is not a parent
        // component.
        let mut request = color_request();
        request.profiles[0].path = "/usr/share/color/icc/my..profile.icc".into();
        request.assignments.truncate(1);
        assert!(plan_color_assignments(&request).is_ok());
    }

    #[test]
    fn color_profile_size_and_header_rules() {
        for size in [0, MAX_ICC_PROFILE_BYTES + 1] {
            let mut request = color_request();
            request.profiles[0].size_bytes = size;
            request.assignments.truncate(1);
            let refusals = plan_color_assignments(&request).unwrap_err();
            assert!(refusals.contains(&ColorRefusal::ProfileSizeOutOfRange {
                profile_id: "srgb".into(),
                size_bytes: size,
            }));
        }
        // Boundary sizes are accepted.
        for size in [1, MAX_ICC_PROFILE_BYTES] {
            let mut request = color_request();
            request.profiles[0].size_bytes = size;
            request.assignments.truncate(1);
            assert!(plan_color_assignments(&request).is_ok(), "size {size}");
        }
        let mut request = color_request();
        request.profiles[0].valid_header = false;
        request.assignments.truncate(1);
        assert!(plan_color_assignments(&request).unwrap_err().contains(
            &ColorRefusal::InvalidProfileHeader {
                profile_id: "srgb".into(),
            }
        ));
    }

    #[test]
    fn color_unassigned_profile_not_checked_and_empty_refused() {
        // A broken profile nobody assigns is inventory, not a
        // plan step, and does not block valid assignments.
        let mut request = color_request();
        let mut broken = profile("broken", "relative.icc");
        broken.size_bytes = 0;
        broken.valid_header = false;
        request.profiles.push(broken);
        assert!(plan_color_assignments(&request).is_ok());

        let mut request = color_request();
        request.assignments.clear();
        assert_eq!(
            plan_color_assignments(&request).unwrap_err(),
            vec![ColorRefusal::NoAssignments]
        );
    }

    #[test]
    fn color_bounds_refused() {
        let mut request = color_request();
        request.displays = (0..=MAX_DISPLAYS)
            .map(|i| display(&format!("DP-{i}"), "Monitor"))
            .collect();
        assert!(plan_color_assignments(&request)
            .unwrap_err()
            .iter()
            .any(|r| matches!(r, ColorRefusal::TooManyDisplays { .. })));

        let mut request = color_request();
        request.profiles = (0..=MAX_ICC_PROFILES)
            .map(|i| profile(&format!("p{i}"), "/x.icc"))
            .collect();
        assert!(plan_color_assignments(&request)
            .unwrap_err()
            .iter()
            .any(|r| matches!(r, ColorRefusal::TooManyProfiles { .. })));

        let mut request = color_request();
        request.assignments = (0..=MAX_COLOR_ASSIGNMENTS)
            .map(|_| ColorAssignmentInput {
                display_id: "eDP-1".into(),
                profile_id: "srgb".into(),
            })
            .collect();
        assert!(plan_color_assignments(&request)
            .unwrap_err()
            .iter()
            .any(|r| matches!(r, ColorRefusal::TooManyAssignments { .. })));
    }

    #[test]
    fn refusal_and_warning_display_text() {
        // Display impls are the UI surface; keep them non-empty
        // and specific.
        let refusal = PoolRefusal::SystemMember { id: "sys".into() };
        assert!(refusal.to_string().contains("sys"));
        let warning = PoolWarning::DataErasureAcknowledged {
            member_ids: vec!["old".into()],
        };
        assert!(warning.to_string().contains("erased"));
        let refusal = OptimizeRefusal::NoDrives;
        assert!(!refusal.to_string().is_empty());
        let warning = OptimizeWarning::LowFreeSpace {
            free_bytes: 4 * GIB,
            size_bytes: 100 * GIB,
        };
        assert!(warning.to_string().contains("4% free"));
        let refusal = ColorRefusal::InvalidProfileHeader {
            profile_id: "srgb".into(),
        };
        assert!(refusal.to_string().contains("srgb"));
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_pool_plan_refusals_bounded_for_hostile_inventory() {
        let members: Vec<PoolMember> = (0..10_000)
            .map(|i| PoolMember {
                id: format!("disk{i}"),
                size_bytes: 1_000_000,
                media: MemberMedia::Ssd,
                is_system: true,
                is_boot: false,
                has_data: false,
            })
            .collect();
        let request = PoolPlanRequest {
            members,
            resiliency: PoolResiliency::Simple,
            acknowledge_data_erasure: true,
        };
        let refusals = plan_storage_pool(&request).unwrap_err();
        assert!(
            refusals.len() <= MAX_POOL_MEMBERS + 1,
            "{} refusals for hostile inventory",
            refusals.len()
        );
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;

    #[test]
    fn proof27_oversize_optimize_inventory_refusals_bounded() {
        // Past the cap, per-drive processing must stop: a hostile
        // inventory must not manufacture unbounded refusals (or
        // quadratic duplicate scans).
        let drives: Vec<OptimizeDriveInput> = (0..10_000)
            .map(|_| OptimizeDriveInput {
                mount: String::new(),
                filesystem: " ".into(),
                media: MemberMedia::Ssd,
                size_bytes: 0,
                free_bytes: 0,
            })
            .collect();
        let refusals = plan_optimize(&drives).unwrap_err();
        assert_eq!(
            refusals.len(),
            1,
            "{} refusals for hostile inventory",
            refusals.len()
        );
        assert!(matches!(refusals[0], OptimizeRefusal::TooManyDrives { .. }));
    }

    #[test]
    fn proof27_oversize_color_inventory_refusals_bounded() {
        // Each dimension oversize on its own: only the cap
        // refusals (plus NoAssignments) may be reported.
        let displays: Vec<DisplayInput> = (0..10_000)
            .map(|_| DisplayInput {
                id: String::new(),
                name: String::new(),
            })
            .collect();
        let refusals = plan_color_assignments(&ColorPlanRequest {
            displays,
            profiles: Vec::new(),
            assignments: Vec::new(),
        })
        .unwrap_err();
        assert!(
            refusals.len() <= 4,
            "{} refusals for hostile displays",
            refusals.len()
        );

        let profiles: Vec<IccProfileInput> = (0..10_000)
            .map(|_| IccProfileInput {
                id: String::new(),
                path: "/x.icc".into(),
                size_bytes: 4096,
                valid_header: true,
            })
            .collect();
        let refusals = plan_color_assignments(&ColorPlanRequest {
            displays: Vec::new(),
            profiles,
            assignments: Vec::new(),
        })
        .unwrap_err();
        assert!(
            refusals.len() <= 4,
            "{} refusals for hostile profiles",
            refusals.len()
        );

        let assignments: Vec<ColorAssignmentInput> = (0..10_000)
            .map(|i| ColorAssignmentInput {
                display_id: format!("DP-{i}"),
                profile_id: "srgb".into(),
            })
            .collect();
        let refusals = plan_color_assignments(&ColorPlanRequest {
            displays: Vec::new(),
            profiles: Vec::new(),
            assignments,
        })
        .unwrap_err();
        assert!(
            refusals.len() <= 4,
            "{} refusals for hostile assignments",
            refusals.len()
        );
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    fn drive(mount: &str) -> OptimizeDriveInput {
        OptimizeDriveInput {
            mount: mount.into(),
            filesystem: "ext4".into(),
            media: MemberMedia::Ssd,
            size_bytes: 100,
            free_bytes: 50,
        }
    }

    #[test]
    fn proof28_optimize_refuses_relative_or_parent_mounts_and_canonical_duplicates() {
        for mount in ["--recursive", "relative/path", "../etc", "/mnt/../etc"] {
            let out = plan_optimize(&[drive(mount)]);
            assert!(out.is_err(), "mount {mount:?} planned actionable: {out:?}");
        }
        // Canonically identical mounts are duplicates.
        for pair in [("/", "//"), ("/mnt/a", "/mnt/a/")] {
            let out = plan_optimize(&[drive(pair.0), drive(pair.1)]);
            assert!(out.is_err(), "duplicate mounts {pair:?} planned: {out:?}");
        }
        assert!(plan_optimize(&[drive("/mnt/a")]).is_ok());
    }

    #[test]
    fn proof28_pool_and_profile_ids_refuse_whitespace_and_option_like() {
        let member = |id: &str| PoolMember {
            id: id.into(),
            size_bytes: 1 << 30,
            media: MemberMedia::Ssd,
            is_system: false,
            is_boot: false,
            has_data: false,
        };
        for id in ["   ", "--force", "disk a", " disk-a "] {
            let out = plan_storage_pool(&PoolPlanRequest {
                members: vec![member(id)],
                resiliency: PoolResiliency::Simple,
                acknowledge_data_erasure: false,
            });
            assert!(out.is_err(), "pool member id {id:?} accepted: {out:?}");
        }
        // Whitespace-padded twin is a duplicate, not a second disk.
        let out = plan_storage_pool(&PoolPlanRequest {
            members: vec![member("disk-a"), member(" disk-a ")],
            resiliency: PoolResiliency::Simple,
            acknowledge_data_erasure: false,
        });
        assert!(out.is_err(), "padded duplicate member accepted: {out:?}");
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn member(id: &str) -> PoolMember {
        PoolMember {
            id: id.into(),
            size_bytes: 1 << 30,
            media: MemberMedia::Ssd,
            is_system: false,
            is_boot: false,
            has_data: false,
        }
    }
    fn pool(ids: &[&str]) -> Result<StoragePoolPlan, Vec<PoolRefusal>> {
        plan_storage_pool(&PoolPlanRequest {
            members: ids.iter().map(|id| member(id)).collect(),
            resiliency: PoolResiliency::Simple,
            acknowledge_data_erasure: false,
        })
    }
    fn drive(mount: &str, filesystem: &str) -> OptimizeDriveInput {
        OptimizeDriveInput {
            mount: mount.into(),
            filesystem: filesystem.into(),
            media: MemberMedia::Ssd,
            size_bytes: 100,
            free_bytes: 50,
        }
    }
    fn color(
        displays: Vec<DisplayInput>,
        profiles: Vec<IccProfileInput>,
        assignments: Vec<ColorAssignmentInput>,
    ) -> Result<ColorPlan, Vec<ColorRefusal>> {
        plan_color_assignments(&ColorPlanRequest {
            displays,
            profiles,
            assignments,
        })
    }
    fn display(id: &str, name: &str) -> DisplayInput {
        DisplayInput {
            id: id.into(),
            name: name.into(),
        }
    }
    fn profile(id: &str, path: &str) -> IccProfileInput {
        IccProfileInput {
            id: id.into(),
            path: path.into(),
            size_bytes: 4096,
            valid_header: true,
        }
    }
    fn assign(display_id: &str, profile_id: &str) -> ColorAssignmentInput {
        ColorAssignmentInput {
            display_id: display_id.into(),
            profile_id: profile_id.into(),
        }
    }
    const INVISIBLE: [char; 18] = [
        '\u{00ad}',
        '\u{061c}',
        '\u{115f}',
        '\u{1160}',
        '\u{17b4}',
        '\u{180e}',
        '\u{200b}',
        '\u{2028}',
        '\u{2029}',
        '\u{202e}',
        '\u{2065}',
        '\u{2800}',
        '\u{3164}',
        '\u{fe0f}',
        '\u{feff}',
        '\u{ffa0}',
        '\u{e0001}',
        '\u{e0041}',
    ];

    #[test]
    fn invisible_class_refused_everywhere_benign_exact() {
        for c in INVISIBLE {
            assert!(is_invisible_char(c), "U+{:04X}", c as u32);
            // Identity sinks: pool/display/profile ids.
            assert!(
                pool(&[&format!("disk{c}a")]).is_err(),
                "pool id U+{:04X}",
                c as u32
            );
            assert!(pool(&[&c.to_string()]).is_err());
            // Mount, filesystem, display name, profile path.
            assert!(
                plan_optimize(&[drive(&format!("/mnt/da{c}ta"), "ext4")]).is_err(),
                "mount U+{:04X}",
                c as u32
            );
            assert!(plan_optimize(&[drive("/mnt/x", &format!("ext{c}4"))]).is_err());
            assert!(color(
                vec![display("DP-1", &format!("Mon{c}itor"))],
                vec![profile("srgb", "/x.icc")],
                vec![assign("DP-1", "srgb")],
            )
            .is_err());
            assert!(color(
                vec![display("DP-1", "Monitor")],
                vec![profile("srgb", &format!("/x/pro{c}file.icc"))],
                vec![assign("DP-1", "srgb")],
            )
            .is_err());
            // Slug lookup never matches an invisible spelling.
            assert_eq!(MemberMedia::from_slug(&format!("ss{c}d")), None);
            assert_eq!(PoolResiliency::from_slug(&format!("mir{c}ror")), None);
        }
        // Whole Tags block, not only assigned tag characters.
        for c in ['\u{e0000}', '\u{e0020}', '\u{e007f}', '\u{e0fff}'] {
            assert!(is_invisible_char(c));
            assert!(pool(&[&format!("disk{c}")]).is_err());
        }
        // Benign twins stay exact.
        let plan = pool(&["disk-a", "disk_b", "DP-1"]).unwrap();
        assert_eq!(plan.member_ids, vec!["disk-a", "disk_b", "DP-1"]);
        let plan = plan_optimize(&[drive("/mnt/café", "EXT4")]).unwrap();
        assert_eq!(plan.steps[0].mount, "/mnt/café");
        assert_eq!(plan.steps[0].filesystem, "ext4");
        assert_eq!(plan.steps[0].kind, OptimizeStepKind::Trim);
        let plan = color(
            vec![display("eDP-1", "Café Monitor")],
            vec![profile("srgb", "/usr/share/color/icc/sRGB.icc")],
            vec![assign("eDP-1", "srgb")],
        )
        .unwrap();
        assert_eq!(plan.steps[0].display_name, "Café Monitor");
        assert_eq!(plan.steps[0].colord_device_id, "xrandr-eDP-1");
    }

    #[test]
    fn punctuation_only_and_folded_duplicate_identities_both_orders() {
        for id in ["___", "_-_", "...", "-", "_", ".a", "-a"] {
            assert!(pool(&[id]).is_err(), "id {id:?}");
        }
        for pair in [
            ("Disk-A", "disk_a"),
            ("disk.a", "DISK-A"),
            (" disk-a ", "disk-a"),
            ("disk-a", "disk\u{200b}-a"),
        ] {
            for ids in [[pair.0, pair.1], [pair.1, pair.0]] {
                let refusals = pool(&ids).unwrap_err();
                assert!(
                    refusals
                        .iter()
                        .any(|r| matches!(r, PoolRefusal::DuplicateMemberId { .. })),
                    "{ids:?}: {refusals:?}"
                );
            }
        }
        // Folded display/profile duplicates, both orders.
        for pair in [("DP-1", "dp_1"), ("dp.1", "DP-1")] {
            for ids in [[pair.0, pair.1], [pair.1, pair.0]] {
                assert!(color(
                    ids.iter().map(|id| display(id, "Monitor")).collect(),
                    vec![profile("srgb", "/x.icc")],
                    vec![assign(ids[0], "srgb")],
                )
                .is_err());
                assert!(color(
                    vec![display("DP-1", "Monitor")],
                    ids.iter().map(|id| profile(id, "/x.icc")).collect(),
                    vec![assign("DP-1", ids[0])],
                )
                .is_err());
            }
        }
        // Folded mount duplicates, both orders.
        for pair in [
            ("/mnt/Data", "/mnt/data"),
            ("/mnt/data-1", "/mnt/data_1"),
            ("/mnt/café", "/mnt/cafe"),
            ("/mnt/a", "/mnt/\u{2800}a"),
            ("/", "//"),
        ] {
            for mounts in [[pair.0, pair.1], [pair.1, pair.0]] {
                assert!(
                    plan_optimize(&[drive(mounts[0], "ext4"), drive(mounts[1], "ext4")]).is_err(),
                    "{mounts:?}"
                );
            }
        }
    }

    #[test]
    fn lookup_exact_only_and_folded_assignment_duplicate() {
        // Case/separator/invisible/confusable assignment
        // spellings are unknown, never a match.
        for spelling in ["dp-1", "DP_1", "DP\u{200b}-1", "DP-\u{ff11}", "DP-\u{2460}"] {
            let refusals = color(
                vec![display("DP-1", "Monitor")],
                vec![profile("srgb", "/x.icc")],
                vec![assign(spelling, "srgb")],
            )
            .unwrap_err();
            assert!(
                refusals
                    .iter()
                    .any(|r| matches!(r, ColorRefusal::UnknownDisplayId { .. })),
                "{spelling:?}"
            );
        }
        for spelling in ["SRGB", "s_rgb", "srgb\u{2800}", "\u{0455}rgb"] {
            assert!(color(
                vec![display("DP-1", "Monitor")],
                vec![profile("srgb", "/x.icc")],
                vec![assign("DP-1", spelling)],
            )
            .is_err());
        }
        // Two respellings of one display cannot each take a
        // profile, either order.
        for ids in [["DP-1", "dp_1"], ["dp_1", "DP-1"]] {
            let refusals = color(
                vec![display("DP-1", "Monitor"), display("HDMI-1", "Other")],
                vec![profile("srgb", "/x.icc"), profile("wide", "/y.icc")],
                vec![assign(ids[0], "srgb"), assign(ids[1], "wide")],
            )
            .unwrap_err();
            assert!(refusals
                .iter()
                .any(|r| matches!(r, ColorRefusal::DuplicateDisplayAssignment { .. })));
        }
        // Slug parsers exact only.
        for slug in ["SSD", " ssd", "ssd ", "s-s-d", "\u{ff53}sd", "\u{0455}sd"] {
            assert_eq!(MemberMedia::from_slug(slug), None, "{slug:?}");
        }
        assert_eq!(MemberMedia::from_slug("ssd"), Some(MemberMedia::Ssd));
    }

    #[test]
    fn filesystem_folded_variants_never_grant_trim_or_defrag() {
        // Separator respellings are valid tokens but skip:
        // folded judgement restricts, never grants.
        for fs in ["ext-4", "ext_4", "btr-fs", "nt-fs"] {
            let plan = plan_optimize(&[drive("/mnt/x", fs)]).unwrap();
            assert_eq!(plan.steps[0].kind, OptimizeStepKind::Skip, "{fs}");
            let mut hdd = drive("/mnt/x", fs);
            hdd.media = MemberMedia::Hdd;
            let plan = plan_optimize(&[hdd]).unwrap();
            assert_eq!(plan.steps[0].kind, OptimizeStepKind::Skip, "{fs}");
        }
        // Invisible/confusable/fullwidth/credential spellings
        // are invalid outright.
        for fs in [
            "\u{0435}xt4",
            "\u{ff45}xt4",
            "ext4\u{200b}",
            "password=hunter2",
            "ext4/x",
            "ext 4",
            "___",
        ] {
            assert!(plan_optimize(&[drive("/mnt/x", fs)]).is_err(), "{fs:?}");
        }
        // Benign case spelling still grants exactly as before.
        let plan = plan_optimize(&[drive("/mnt/x", " BtrFs ")]).unwrap();
        assert_eq!(plan.steps[0].kind, OptimizeStepKind::Trim);
        assert_eq!(plan.steps[0].filesystem, "btrfs");
    }

    #[test]
    fn mount_and_path_separator_spellings_refused() {
        for mount in [
            "/mnt\\..\\etc",
            "/mnt/%2e%2e/etc",
            "/mnt/\u{ff0e}\u{ff0e}/etc",
            "/mnt/%2fetc",
            "/mnt/\u{0301}",
            "/---",
            "/mnt/password=hunter2",
            "/mnt/token%3Dabc123",
            "//user:pass@host/share",
        ] {
            assert!(plan_optimize(&[drive(mount, "ext4")]).is_err(), "{mount:?}");
        }
        for path in [
            "/x\\..\\etc.icc",
            "/x/%2e%2e/etc.icc",
            "/x/\u{ff0e}\u{ff0e}/etc.icc",
            "/x/%2fetc.icc",
            "/x/password=hunter2.icc",
            "/x/token%3Dabc123.icc",
            "/---",
            "https://user:pass@host/x.icc",
        ] {
            assert!(
                color(
                    vec![display("DP-1", "Monitor")],
                    vec![profile("srgb", path)],
                    vec![assign("DP-1", "srgb")],
                )
                .is_err(),
                "{path:?}"
            );
        }
        // Benign twins accepted exact.
        for mount in [
            "/",
            "/mnt/passage=west",
            "/mnt/cookie-banner",
            "/mnt/keyboard",
        ] {
            let plan = plan_optimize(&[drive(mount, "ext4")]).unwrap();
            assert_eq!(plan.steps[0].mount, mount);
        }
        for path in [
            "/x/cookie-banner.icc",
            "/x/keyboard.icc",
            "/x/author.icc",
            "/x/my..profile.icc",
            "/x/passage=west.icc",
        ] {
            let plan = color(
                vec![display("DP-1", "Monitor")],
                vec![profile("srgb", path)],
                vec![assign("DP-1", "srgb")],
            )
            .unwrap();
            assert_eq!(plan.steps[0].profile_path, path);
        }
    }

    #[test]
    fn credential_echo_redacted_benign_twins_exact() {
        for (input, secret) in [
            ("password=hunter2", "hunter2"),
            ("pass=hunter2", "hunter2"),
            ("pwd2=hunter2", "hunter2"),
            ("pin=1234", "1234"),
            ("otp=123456", "123456"),
            ("session-id=hunter2", "hunter2"),
            ("cookies=value123", "value123"),
            ("api key hunter2", "hunter2"),
            ("seed phrase correct horse", "correct"),
            ("basic-auth=hunter2", "hunter2"),
            ("Authorization: Basic abc123", "abc123"),
            ("Bearer abc123", "abc123"),
            ("https://user:pass@host/x", "pass@"),
            ("p4ssw0rd=hunter2", "hunter2"),
            ("t0ken=abc123", "abc123"),
            ("password%3Dhunter2", "hunter2"),
            ("pass%77ord=hunter2", "hunter2"),
            ("password%253Dhunter2", "hunter2"),
            ("password&#61;hunter2", "hunter2"),
            ("password\u{ff1d}hunter2", "hunter2"),
            ("pass\u{200b}word=hunter2", "hunter2"),
            ("pa\u{0301}ssword=hunter2", "hunter2"),
            ("p\u{0430}ssword=hunter2", "hunter2"),
            ("\u{24df}assword=hunter2", "hunter2"),
            ("pässword=hunter2", "hunter2"),
            ("password hunter2", "hunter2"),
            ("password = correct horse battery", "correct"),
            ("p@ssword=hunter2", "hunter2"),
            ("pa$$word=hunter2", "hunter2"),
            ("$ecret=hunter2", "hunter2"),
            ("password@hunter2", "hunter2"),
            ("passw\u{0585}rd=hunter2", "hunter2"),
        ] {
            let rendered = redact_credentials(input);
            assert!(!rendered.contains(secret), "{input:?} -> {rendered:?}");
            assert!(rendered.contains("[redacted]"), "{input:?} -> {rendered:?}");
            assert!(contains_credential_material(input), "{input:?}");
        }
        for benign in [
            "keyboard=us",
            "author=alice",
            "tokenizer=fast",
            "secretary=alice",
            "passage=west",
            "session timeout = 30",
            "cookie banner shown",
            "cookie-recipe=chocolate",
            "session-count=3",
            "token count = 3",
            "password policy updated",
            "password-policy=strict",
            "require-password true",
            "require-password=true",
            "basic settings",
            "monkey=banana",
            "zipcode=12345",
            "catchphrase=hello",
            "Monitor",
            "Session Timeout",
            "Cookie Banner",
        ] {
            assert_eq!(redact_credentials(benign), benign, "{benign:?}");
            assert!(!contains_credential_material(benign), "{benign:?}");
        }
    }

    #[test]
    fn credential_fields_refused_and_never_echoed() {
        // Planner sinks refuse credential-shaped fields; the
        // refusal echo is redacted.
        let refusals = plan_optimize(&[drive("/mnt/password=hunter2", "ext4")]).unwrap_err();
        let text = format!("{refusals:?} {}", refusals[0]);
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("[redacted]"), "{text}");
        let refusals = color(
            vec![display("DP-1", "password=hunter2")],
            vec![profile("srgb", "/x.icc")],
            vec![assign("DP-1", "srgb")],
        )
        .unwrap_err();
        assert!(!format!("{refusals:?}").contains("hunter2"));
        let refusals = color(
            vec![display("DP-1", "Monitor")],
            vec![profile("srgb", "/x/password=hunter2.icc")],
            vec![assign("DP-1", "srgb")],
        )
        .unwrap_err();
        let text = format!("{refusals:?} {}", refusals[0]);
        assert!(!text.contains("hunter2"), "{text}");
        // Benign name twins accepted exact.
        for name in [
            "Keyboard Monitor",
            "Author Display",
            "Session Timeout",
            "Cookie Banner",
            "require-password true",
            "Tokenizer",
            "Secretary",
        ] {
            let plan = color(
                vec![display("DP-1", name)],
                vec![profile("srgb", "/x.icc")],
                vec![assign("DP-1", "srgb")],
            )
            .unwrap();
            assert_eq!(plan.steps[0].display_name, name);
        }
    }

    #[test]
    fn forged_debug_display_bounded_redacted_every_sink() {
        let secret = "password=hunter2";
        let flood = "x".repeat(100_000);
        let sinks: Vec<String> = vec![
            format!("{:?}", member(&format!("{secret}{flood}"))),
            format!(
                "{:?}",
                PoolPlanRequest {
                    members: vec![member(secret); 100],
                    resiliency: PoolResiliency::Simple,
                    acknowledge_data_erasure: false,
                }
            ),
            format!(
                "{} {:?}",
                PoolWarning::UnknownMedia {
                    member_ids: vec![secret.into(); 100]
                },
                PoolWarning::DataErasureAcknowledged {
                    member_ids: vec![flood.clone(); 100]
                }
            ),
            format!(
                "{} {:?}",
                PoolRefusal::InvalidMemberId { id: secret.into() },
                PoolRefusal::DataErasureNotAcknowledged {
                    member_ids: vec![secret.into(); 100]
                }
            ),
            format!(
                "{:?}",
                StoragePoolPlan {
                    resiliency: PoolResiliency::Simple,
                    member_ids: vec![secret.into(); 100],
                    raw_bytes: 0,
                    usable_bytes: 0,
                    wasted_bytes: 0,
                    fault_tolerance: 0,
                    warnings: vec![PoolWarning::UnknownMedia {
                        member_ids: vec![secret.into(); 100]
                    }],
                }
            ),
            format!("{:?}", drive(secret, secret)),
            format!(
                "{:?}",
                OptimizeStep {
                    mount: secret.into(),
                    filesystem: secret.into(),
                    media: MemberMedia::Ssd,
                    kind: OptimizeStepKind::Trim,
                    reason: secret.into(),
                    warnings: vec![],
                }
            ),
            format!(
                "{} {:?}",
                OptimizeRefusal::InvalidMount {
                    mount: secret.into()
                },
                OptimizeRefusal::InvalidFilesystem {
                    mount: secret.into(),
                    filesystem: secret.into(),
                }
            ),
            format!(
                "{:?}",
                OptimizePlan {
                    steps: vec![
                        OptimizeStep {
                            mount: secret.into(),
                            filesystem: "ext4".into(),
                            media: MemberMedia::Ssd,
                            kind: OptimizeStepKind::Trim,
                            reason: flood.clone(),
                            warnings: vec![],
                        };
                        100
                    ],
                }
            ),
            format!("{:?}", display(secret, secret)),
            format!("{:?}", profile(secret, secret)),
            format!("{:?}", assign(secret, secret)),
            format!(
                "{:?}",
                ColorPlanRequest {
                    displays: vec![display(secret, secret); 100],
                    profiles: vec![profile(secret, secret); 100],
                    assignments: vec![assign(secret, secret); 100],
                }
            ),
            format!(
                "{:?}",
                ColorAssignmentStep {
                    display_id: secret.into(),
                    display_name: secret.into(),
                    profile_id: secret.into(),
                    profile_path: secret.into(),
                    colord_device_id: secret.into(),
                    description: secret.into(),
                }
            ),
            format!(
                "{} {:?}",
                ColorRefusal::ProfilePathInvalid {
                    profile_id: secret.into(),
                    path: secret.into(),
                },
                ColorPlan {
                    steps: vec![
                        ColorAssignmentStep {
                            display_id: secret.into(),
                            display_name: secret.into(),
                            profile_id: secret.into(),
                            profile_path: flood.clone(),
                            colord_device_id: secret.into(),
                            description: secret.into(),
                        };
                        100
                    ],
                }
            ),
        ];
        for sink in sinks {
            assert!(!sink.contains("hunter2"), "leak: {sink:.200}");
            assert!(sink.len() < 8192, "unbounded sink: {} bytes", sink.len());
        }
        // Benign forged values render exact.
        assert!(format!("{:?}", member("disk-a")).contains("\"disk-a\""));
        assert!(format!("{:?}", display("DP-1", "Session Timeout")).contains("\"Session Timeout\""));
    }

    #[test]
    fn flood_refusals_stored_bounded_and_counts_windowed() {
        let flood = "é".repeat(50_000);
        let refusals = pool(&[&flood]).unwrap_err();
        match &refusals[0] {
            PoolRefusal::InvalidMemberId { id } => assert!(id.len() < 320, "{}", id.len()),
            other => panic!("{other:?}"),
        }
        assert!(refusals[0].to_string().len() < 512);
        // Distinct floods stay distinct in render (head+len+hash).
        let a = bounded_render(&format!("{}a", "x".repeat(500)), 32);
        let b = bounded_render(&format!("{}b", "x".repeat(500)), 32);
        assert_ne!(a, b);
        assert!(a.contains("501 bytes"));
        // Multibyte boundary floods never panic.
        for text in [
            "é".repeat(1000),
            "\u{1f600}".repeat(1000),
            "\u{e0041}".repeat(1000),
        ] {
            assert!(bounded_render(&text, 32).len() < 256);
            assert!(bounded_echo(&text).len() < 256);
        }
        let refusals = plan_optimize(&[drive(&format!("/{flood}"), "ext4")]).unwrap_err();
        assert!(format!("{refusals:?}").len() < 1024);
        let refusals = color(
            vec![display("DP-1", "Monitor")],
            vec![profile("srgb", &format!("/{flood}.icc"))],
            vec![assign("DP-1", "srgb")],
        )
        .unwrap_err();
        assert!(format!("{refusals:?}").len() < 1024);
        // Forged plan counts scan a bounded window only.
        let plan = OptimizePlan {
            steps: vec![
                OptimizeStep {
                    mount: "/mnt/x".into(),
                    filesystem: "ext4".into(),
                    media: MemberMedia::Ssd,
                    kind: OptimizeStepKind::Trim,
                    reason: "trim".into(),
                    warnings: vec![],
                };
                10_000
            ],
        };
        assert_eq!(plan.count(OptimizeStepKind::Trim), 4096);
        assert_eq!(plan.actionable(), 4096);
        // Aggregate refusal count bounded by inventory caps.
        let members: Vec<PoolMember> = (0..MAX_POOL_MEMBERS)
            .map(|_| {
                let mut m = member(&flood);
                m.size_bytes = 0;
                m.is_system = true;
                m.is_boot = true;
                m
            })
            .collect();
        let refusals = plan_storage_pool(&PoolPlanRequest {
            members,
            resiliency: PoolResiliency::Simple,
            acknowledge_data_erasure: false,
        })
        .unwrap_err();
        assert!(refusals.len() <= MAX_POOL_MEMBERS * 5 + 1);
        // Aggregate render is linear in the inventory cap:
        // at most 5 bounded refusals per capped member.
        assert!(format!("{refusals:?}").len() < 128 * 1024);
    }

    #[test]
    fn authority_cap_straddle_and_backslash_spellings_fail_closed() {
        // Long token-only userinfo straddling the scan window:
        // the `@host` lies past the 4*max+256 prefix, so the
        // authority segment must redact whole at every cap,
        // in every introducer spelling, either order around
        // benign text. No secret fragment may be emitted.
        let secret = "hunter2zz".repeat(80);
        for max in [0usize, 1, 8, 32, 64, 128, 256] {
            for input in [
                format!("https://{secret}@host.example"),
                format!("https:\\{secret}@host.example"),
                format!("https:\\\\{secret}@host.example"),
                format!("https:\\/{secret}@host.example"),
                format!("https:/\\{secret}@host.example"),
                format!("//{secret}@host.example"),
                format!("\\\\{secret}@host.example"),
                format!("\\/{secret}@host.example"),
                format!("https%3A%2F%2F{secret}@host.example"),
                format!("https%3A%5C{secret}@host.example"),
                format!("%2F%2F{secret}@host.example"),
                format!("%5C%5C{secret}@host.example"),
                // A visible `@` does not save the tail: a
                // further `@` past the window would make the
                // visible segment userinfo too.
                format!("https://user@{secret}@host.example"),
                // Encoded terminator inside the userinfo is
                // data, not an authority boundary.
                format!("https://{secret}%2Fmore@host.example"),
                format!("keyboard author https://{secret}@host.example"),
                format!("https://{secret}@host.example keyboard author"),
            ] {
                let rendered = bounded_render(&input, max);
                assert!(!rendered.contains("hunter"), "max={max} -> {rendered}");
                if max >= 32 {
                    assert!(rendered.contains("[redact"), "max={max} -> {rendered}");
                }
            }
        }
        // Boundary lengths around the bounded_echo window
        // (384 chars: `@` just inside, at, and past the cut).
        for token_len in [100usize, 300, 375, 376, 377, 500, 2000] {
            let token: String = "hunter2zz".chars().cycle().take(token_len).collect();
            let rendered = bounded_echo(&format!("https://{token}@host.example"));
            assert!(
                !rendered.contains("hunter"),
                "len={token_len} -> {rendered}"
            );
            assert!(
                rendered.contains("[redacted]"),
                "len={token_len} -> {rendered}"
            );
        }
        // Two long userinfos differing only in the secret
        // render identically: secret distinctness is not
        // preserved through the head or the tail hash.
        let a = bounded_echo(&format!("https://{}@host.example", "hunter2zz".repeat(60)));
        let b = bounded_echo(&format!(
            "https://{}hunter2zy@host.example",
            "hunter2zz".repeat(59)
        ));
        assert_eq!(a, b);
        // Short backslash/encoded authority spellings and
        // glued-backslash assignments redact and refuse.
        for input in [
            "https:\\hunter2zz@host.example",
            "https:\\\\hunter2zz@host.example",
            "https:\\/hunter2zz@host.example",
            "https:/\\hunter2zz@host.example",
            "https:/hunter2zz@host.example",
            "\\\\hunter2zz@host.example",
            "\\/hunter2zz@host.example",
            "/\\hunter2zz@host.example",
            "//hunter2zz@host.example",
            "https%3A%2F%2Fhunter2zz@host.example",
            "https%3A%5Chunter2zz@host.example",
            "%5C%5Chunter2zz@host.example",
            "https://hunter2zz%2Fmore@host.example",
            "https://hunter2zz%20more@host.example",
            "https://hunter2zz%3Fmore@host.example",
            "password\\hunter2zz",
            "password\\\\hunter2zz",
            "seed\\phrase\\hunter2zz",
            "api\\key\\hunter2zz",
            "bearer\\hunter2zz",
            "password=hunter2zz%2Fmore",
            "password=%22hunter2zz%22",
            "HTTPS:\\hunter2zz@host.example",
            "https\u{ff1a}\u{ff3c}hunter2zz@host.example",
            "https:\u{200b}\\hunter2zz@host.example",
            "https:&bsol;hunter2zz@host.example",
            "https&#58;&#92;hunter2zz@host.example",
            "https%253A%255Chunter2zz@host.example",
            "keyboardhttps:\\hunter2zz@host.example",
            "(https:\\hunter2zz@host.example)",
            "https://hunter%40host.example",
            "https://user%3Ahunter2zz@host.example",
            "https://hunter2zz%252Fmore@host.example",
            "password \\ hunter2zz",
            "password\\ hunter2zz",
            "password \\hunter2zz",
            "auth\\hunter2zz",
            "cookie\\hunter2zz",
            "session\\hunter2zz",
        ] {
            for shaped in [
                input.to_string(),
                format!("keyboard author {input}"),
                format!("{input} keyboard author"),
            ] {
                let rendered = redact_credentials(&shaped);
                assert!(!rendered.contains("hunter"), "{shaped:?} -> {rendered:?}");
                assert!(
                    rendered.contains("[redacted]"),
                    "{shaped:?} -> {rendered:?}"
                );
                assert!(contains_credential_material(&shaped), "{shaped:?}");
            }
        }
        for name in [
            "https:\\hunter2zz@host.example",
            "//hunter2zz@host.example",
            "https%3A%2F%2Fhunter2zz@host.example",
            "password\\hunter2zz",
        ] {
            assert!(
                color(
                    vec![display("DP-1", name)],
                    vec![profile("srgb", "/x.icc")],
                    vec![assign("DP-1", "srgb")],
                )
                .is_err(),
                "{name:?}"
            );
            assert!(plan_optimize(&[drive(name, "ext4")]).is_err(), "{name:?}");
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
                for shown in [
                    redact_credentials(&shape),
                    bounded_echo(&shape),
                    bounded_render(&shape, 32),
                ] {
                    assert!(!shown.contains("hunter"), "{shape:.60} -> {shown}");
                    assert!(!shown.contains("xxxxxxxx"), "{shape:.60} -> {shown}");
                }
                assert!(contains_credential_material(&shape), "{shape:.60}");
            }
        }
        for shape in [
            "https://u@[redacted]hunter2zz@host.example/",
            "https://[redacted][redacted]hunter2zz@host.example/",
            "https://[redacted]hunter2zz@host.example/",
        ] {
            assert!(!redact_credentials(shape).contains("hunter"), "{shape}");
            assert!(!bounded_echo(shape).contains("hunter"), "{shape}");
            assert!(contains_credential_material(shape), "{shape}");
        }
        assert_eq!(
            redact_credentials("https://user:hunter,2zz@host.example/path"),
            "https://[redacted]@host.example/path"
        );
        // Benign twins stay byte-exact, including benign
        // URLs/paths without userinfo and email-like text.
        for benign in [
            "keyboard",
            "author",
            "tokenizer",
            "secretary",
            "passage=west",
            "session timeout",
            "cookie banner",
            "require-password true",
            "password policy",
            "https://host.example/path",
            "https://host.example",
            "https:/host.example/path",
            "//host.example/path",
            "https://host.example/@alice",
            "alice@example.com",
            "author@host.example",
            "keyboard@host.example",
            "\\\\server\\share",
            "C:\\Users\\alice",
            "session\\timeout",
            "cookie\\banner",
            "password\\policy",
            "require-password\\true",
            "seed\\phrase",
            "api\\key",
            "12:30",
            "note:/path",
            "https://host.example:8080/path",
            "(https://host.example)",
            "https://host.example, keyboard",
            "https://[::1]/path",
            "https://[::1]",
            "\\\\server\\share@alice",
            "C:\\Users\\alice@host\\file",
        ] {
            assert_eq!(redact_credentials(benign), benign, "{benign:?}");
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!contains_credential_material(benign), "{benign:?}");
        }
        for benign in ["https%3A%2F%2Fhost.example%2Fpath", "keyboard%20author"] {
            assert_eq!(redact_credentials(benign), benign, "{benign:?}");
        }
        // Long credential values and invisible padding that
        // pulls a straddling authority into the clean head
        // redact at bounded_echo too.
        for input in [
            format!("password={secret}"),
            format!("password\\{secret}"),
            format!("bearer {secret}"),
            format!("api key {secret}"),
            format!("https://user:{secret}@host.example"),
            format!("{}https://{secret}@host.example", "\u{200b}".repeat(300)),
            format!("{}password={secret}", "\u{200b}".repeat(300)),
        ] {
            let rendered = bounded_echo(&input);
            assert!(!rendered.contains("hunter"), "{rendered}");
            assert!(rendered.contains("[redacted]"), "{rendered}");
        }
        // Benign long text keeps head and tail distinctness
        // when the authority terminates inside the window.
        let a = bounded_render(&format!("https://host.example/{}a", "x".repeat(500)), 32);
        let b = bounded_render(&format!("https://host.example/{}b", "x".repeat(500)), 32);
        assert_ne!(a, b);
        assert!(a.contains("https://host.example/"), "{a}");
        assert!(!a.contains("[redacted]"), "{a}");
        let a = bounded_render(&format!("keyboard {}a", "x".repeat(500)), 32);
        let b = bounded_render(&format!("keyboard {}b", "x".repeat(500)), 32);
        assert_ne!(a, b);
        // A benign host alone straddling the window also
        // fails closed: past the cut it could still gain an
        // `@` and become userinfo.
        let rendered = bounded_echo(&format!("https://{}.example/path", "a".repeat(500)));
        assert!(rendered.contains("[redacted]"), "{rendered}");
        assert!(!rendered.contains("aaaa"), "{rendered}");
    }

    #[test]
    fn joiner_userinfo_and_glued_separators_share_one_judgement() {
        // Joiner material inside userinfo never terminates
        // the authority, literal or encoded, short or
        // cap-straddling; display and contains agree.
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
                for shown in [
                    redact_credentials(&shape),
                    bounded_echo(&shape),
                    bounded_render(&shape, 64),
                ] {
                    assert!(!shown.contains("hunter"), "{shape:.60} -> {shown}");
                    assert!(!shown.contains("xxxxxxxx"), "{shape:.60} -> {shown}");
                }
                assert!(contains_credential_material(&shape), "{shape:.60}");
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
            assert!(contains_credential_material(shape), "{shape}");
        }
        // One shared glued-separator category.
        for sep in ['@', '#', '|', '~', '\\', '$', '!', '&', '%', '+'] {
            let shape = format!("password{sep}hunter2zz");
            assert!(!bounded_echo(&shape).contains("hunter"), "{shape}");
            assert!(contains_credential_material(&shape), "{shape}");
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
            "bearer\tpolicy",
        ] {
            assert!(!contains_credential_material(benign), "{benign:?}");
        }
        assert!(!bounded_echo("bearer\thunter2zz").contains("hunter"));
        assert!(!bounded_echo("password\u{200b}hunter2zz").contains("hunter"));
        // Named/unknown entities judge like their literal
        // glued twins in credential position; benign
        // bearers stay exact.
        for shape in [
            "password&excl;hunter2zz",
            "password&num;hunter2zz",
            "password&percnt;hunter2zz",
            "password&plus;hunter2zz",
            "password&vert;hunter2zz",
            "password&verbar;hunter2zz",
            "password&dollar;hunter2zz",
            "password&ast;hunter2zz",
            "password&quest;hunter2zz",
            "password&Hat;hunter2zz",
            "password&grave;hunter2zz",
            "password&tilde;hunter2zz",
            "password&unknown;hunter2zz",
            "bearer&TAB;hunter2zz",
            "bearer&unknown;hunter2zz",
            "password\u{180f}hunter2zz",
            "bearer\u{fffc}hunter2zz",
            "pass\u{180f}word=hunter2zz",
        ] {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape}");
            assert!(contains_credential_material(shape), "{shape}");
        }
        assert_eq!(bounded_echo("passage&excl;west"), "passage&excl;west");
        assert!(!contains_credential_material("passage&excl;west"));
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
                assert!(!bounded_echo(&shape).contains("hunter"), "{shape:.60}");
                assert!(contains_credential_material(&shape), "{shape:.60}");
            }
        }
        let long_joiner = format!("token\u{200b}hunter2zz{}", "x".repeat(2000));
        assert!(!bounded_echo(&long_joiner).contains("hunter"));
        assert!(contains_credential_material(&long_joiner));
        for benign in [
            "passage&ast;west",
            "keyboard&sol;layout",
            "password&ast;policy",
            "require-password&ast;true",
        ] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!contains_credential_material(benign), "{benign:?}");
        }
        // A marker/key split by joiner material alone joins.
        for shape in [
            "bea\u{200b}rer hunter2zz",
            "bea\trer hunter2zz",
            "bea\u{00a0}rer hunter2zz",
            "pa\u{200b}ssword=hunter2zz",
        ] {
            assert!(!bounded_echo(shape).contains("hunter"), "{shape:?}");
            assert!(contains_credential_material(shape), "{shape:?}");
        }
        // Unicode-space prose twins stay exact.
        for benign in ["keyboard\u{00a0}author", "password\u{00a0}policy"] {
            assert_eq!(bounded_echo(benign), benign, "{benign:?}");
            assert!(!contains_credential_material(benign), "{benign:?}");
        }
        // Pure joiner floods render bounded and linear.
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
            assert!(contains_credential_material(&shape), "{shape:.60}");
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
            assert!(!contains_credential_material(benign), "{benign:?}");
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
            assert!(
                !bounded_render(&shape, 64).contains("hunter"),
                "{shape:.60}"
            );
            assert!(contains_credential_material(&shape), "{shape:.60}");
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
            assert!(!bounded_render(shape, 64).contains("hunter"), "{shape:.60}");
            assert!(contains_credential_material(shape), "{shape:.60}");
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
            assert!(contains_credential_material(shape), "{shape:.60}");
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
            assert!(!contains_credential_material(benign), "{benign:?}");
        }
        // Entity flood contains judgement is linear at
        // caller-max size.
        let entity_flood = "&ast;".repeat(4000);
        assert!(!contains_credential_material(&entity_flood));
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
            assert!(!contains_credential_material(benign), "{benign:?}");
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
            assert!(!contains_credential_material(benign), "{benign:?}");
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
            assert!(!contains_credential_material(benign), "{benign:?}");
        }
        // At-sign flood contains judgement stays linear at
        // caller-max size and renders bounded.
        let at_flood = "@".repeat(4096);
        assert!(!contains_credential_material(&at_flood));
        assert!(bounded_echo(&"@".repeat(100_000)).len() < 128);
        for flood in ["\u{200b}".repeat(9000), "\t".repeat(9000)] {
            assert!(bounded_echo(&flood).len() < 128);
        }
        let flood = "\u{200b}".repeat(50_000);
        assert_eq!(redact_credentials(&flood), flood);
        assert!(!contains_credential_material(&flood));
    }

    #[test]
    fn backlog_owed_named_not_claimed_done() {
        assert!(TESTING_BACKLOG_OWED.contains("real-hardware applet-plans smoke"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("full shell suite uncontended owed"));
    }
}
