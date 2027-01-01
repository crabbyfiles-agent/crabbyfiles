//! Settings complete-OS depth: Remote — remote desktop and
//! remote assistance model.
//!
//! The classic Remote tab (System Properties, `sysdm.cpl`)
//! toggles Remote Assistance invitations and Remote Desktop
//! connections, names who may connect, and sets session limits.
//! This module is the pure model an editor page drives: the
//! desktop/assistance settings, their validation, an exposure
//! summary, and bounded text serialization. It performs no I/O
//! and never probes the network or opens a listener — applying
//! these settings (firewall, service, accounts) is the settings
//! backend's job, and nothing here claims a connection is live.
//! Defaults are the safe ones: both features off, network-level
//! authentication required, and no user allowed until named.

pub const MAX_ALLOWED_USERS: usize = 64;
pub const MAX_USER_LEN: usize = 64;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
pub const DEFAULT_PORT: u16 = 3389;
/// Longest session/idle limit the model accepts: one week.
pub const MAX_LIMIT_MINS: u32 = 7 * 24 * 60;
pub const MIN_INVITATION_EXPIRY_HOURS: u32 = 1;
pub const MAX_INVITATION_EXPIRY_HOURS: u32 = 72;

/// Owed verification, named in every bundle report: real-hardware
/// remote smoke on Windows/macOS/Linux (Remote Desktop and Remote
/// Assistance enable/disable, allowed-user enforcement, NLA,
/// clipboard/drive redirection, session/idle limits, invitation
/// expiry and password legs). Owner: chief/hardware. Not claimed
/// done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware remote smoke on Windows/macOS/Linux; owner chief/hardware";
const MAX_CONFIG_LINES: usize = 8192;
const MAX_CONFIG_LINE_BYTES: usize = 2048;
const MAX_CONFIG_ENTRIES: usize = 8192;
const MAX_LIST_SCAN: usize = 256;
/// A stored valid user is at most `MAX_USER_LEN` bytes; case
/// folding contracts by at most ~3x and expands by at most ~1.5x,
/// so a query past this bound can never fold-match one. Judged
/// by length before any scan or clone.
const MAX_FOLDED_QUERY_BYTES: usize = MAX_USER_LEN * 6;

use std::fmt;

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

/// Judge before clone: benign bounded text clones exactly;
/// hostile/flood text is stored only as its bounded render.
fn bounded_owned(text: &str) -> String {
    bounded_render(text, 64)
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
    const EXACT_MARKERS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "credential",
        "credentials",
        "bearer",
        "otp",
        "privatekey",
        "accesskey",
    ];
    const ASSIGNMENT_MARKERS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "apikey",
        "credential",
        "secret",
        "privatekey",
        "accesskey",
    ];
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
        // (`api-key`, `user_password`).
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
            } else {
                break;
            }
        }
        let word = &text[byte_at(word_start)..byte_at(j)];
        let components: Vec<String> = word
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
        let exact_marker = components
            .iter()
            .any(|part| EXACT_MARKERS.contains(&part.as_str()));
        let joined: String = components.concat();
        let assignment_marker = exact_marker
            || ASSIGNMENT_MARKERS
                .iter()
                .any(|marker| joined.contains(marker));
        // Look ahead for `=value`, `: value`, `%3Dvalue`, or a
        // space-separated value.
        let mut k = j;
        while k < chars.len() && chars[k].1 == ' ' {
            k += 1;
        }
        let had_space = k > j;
        let mut assignment = false;
        let mut value_at = k;
        if k < chars.len() && matches!(chars[k].1, '=' | ':' | '\u{ff1d}' | '\u{ff1a}') {
            assignment = true;
            value_at = k + 1;
        } else if text[byte_at(k)..].len() >= 3
            && text[byte_at(k)..].as_bytes()[0] == b'%'
            && (text[byte_at(k)..].as_bytes()[1..3].eq_ignore_ascii_case(b"3d")
                || text[byte_at(k)..].as_bytes()[1..3].eq_ignore_ascii_case(b"3a"))
        {
            assignment = true;
            value_at = k + 3;
        }
        if assignment {
            while value_at < chars.len() && chars[value_at].1 == ' ' {
                value_at += 1;
            }
        }
        let marker = if assignment {
            assignment_marker
        } else {
            had_space && exact_marker
        };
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
        let mut end = value_at;
        while end < chars.len() {
            let vc = chars[end].1;
            let stop = match quote {
                Some(q) => vc == q,
                None => {
                    vc.is_whitespace()
                        || matches!(vc, ',' | ';' | ')' | ']' | '}' | '>' | '&' | '"' | '\'')
                }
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

/// Case-folded equality without cloning either side; judged by
/// length first so a flood identity is never scanned.
fn folded_eq(a: &str, b: &str) -> bool {
    if a.len() > MAX_FOLDED_QUERY_BYTES || b.len() > MAX_FOLDED_QUERY_BYTES {
        return false;
    }
    let mut ai = a.chars().flat_map(char::to_lowercase);
    let mut bi = b.chars().flat_map(char::to_lowercase);
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x == y => {}
            _ => return false,
        }
    }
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

/// Fold a key/identity to at most `max_folded` identity
/// characters; dropped padding/marks/separators do not count
/// toward the bound. `None` once the folded identity exceeds
/// the bound (it can then match no known key or stored
/// profile). The scan is linear in the input, which callers
/// have already bounded in total.
fn fold_identity_key(text: &str, max_folded: usize) -> Option<String> {
    let mut folded = String::new();
    for c in text.chars() {
        if let Some(mapped) = fold_key_char(c) {
            folded.push(mapped);
            if folded.len() > max_folded {
                return None;
            }
        }
    }
    Some(folded)
}

/// Fold a profile name for duplicate judgement: mapped
/// spellings fold as in `fold_key_char`, unmapped alphanumeric
/// characters (a name in another script) keep their lowercase
/// identity, and padding/marks/separators drop without counting
/// toward the bound. Used only to decide whether a folded or
/// malformed duplicate restricts a clean grant of the same
/// identity; stored names are never rewritten.
fn fold_profile_identity(text: &str, max_folded: usize) -> Option<String> {
    let mut folded = String::new();
    for c in text.chars() {
        if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
            continue;
        }
        if let Some(mapped) = fold_key_char(c) {
            folded.push(mapped);
        } else if c.is_alphanumeric() {
            folded.extend(c.to_lowercase());
        } else {
            continue;
        }
        if folded.len() > max_folded {
            return None;
        }
    }
    Some(folded)
}

/// Folded identity of an allowed user, for duplicate and
/// tombstone judgement: case, separators, invisible/combining
/// padding, fullwidth/circled forms, Cyrillic/Greek
/// confusables, and accented Latin fold to the identity they
/// imitate; unmapped alphanumeric characters keep their
/// lowercase identity. Judged by length before any scan, so a
/// flood identity never scans. This judges collisions only;
/// a stored user is never rewritten to the folded spelling.
fn identity_key(text: &str) -> Option<String> {
    if text.len() > MAX_FOLDED_QUERY_BYTES {
        return None;
    }
    fold_profile_identity(text, MAX_USER_LEN * 2).filter(|id| !id.is_empty())
}

/// Two spellings name the same allowed-user identity when they
/// agree case-insensitively or fold to the same identity.
fn identity_eq(a: &str, b: &str) -> bool {
    if a.len() > MAX_FOLDED_QUERY_BYTES || b.len() > MAX_FOLDED_QUERY_BYTES {
        return false;
    }
    a.eq_ignore_ascii_case(b)
        || folded_eq(a, b)
        || matches!((identity_key(a), identity_key(b)), (Some(x), Some(y)) if x == y)
}

/// What the combined settings expose, derived — never stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteExposure {
    None,
    AssistanceOnly,
    DesktopOnly,
    DesktopAndAssistance,
}

impl RemoteExposure {
    pub fn slug(self) -> &'static str {
        match self {
            RemoteExposure::None => "none",
            RemoteExposure::AssistanceOnly => "assistance-only",
            RemoteExposure::DesktopOnly => "desktop-only",
            RemoteExposure::DesktopAndAssistance => "desktop-and-assistance",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RemoteExposure::None => "No remote access",
            RemoteExposure::AssistanceOnly => "Remote Assistance only",
            RemoteExposure::DesktopOnly => "Remote Desktop only",
            RemoteExposure::DesktopAndAssistance => "Remote Desktop and Assistance",
        }
    }
    pub fn from_slug(s: &str) -> Option<RemoteExposure> {
        // Exact slugs only, judged by length before matching:
        // a respelled or padded slug names no exposure.
        if s.len() > 24 {
            return None;
        }
        match s {
            "none" => Some(RemoteExposure::None),
            "assistance-only" => Some(RemoteExposure::AssistanceOnly),
            "desktop-only" => Some(RemoteExposure::DesktopOnly),
            "desktop-and-assistance" => Some(RemoteExposure::DesktopAndAssistance),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum RemoteError {
    InvalidPort(u16),
    InvalidUser(String),
    DuplicateUser(String),
    TooManyUsers,
    DesktopWithoutUsers,
    InvalidLimit { field: &'static str, mins: u32 },
    IdleExceedsSession { idle: u32, session: u32 },
    InvalidExpiryHours(u32),
    AssistanceWithoutPassword,
    TextTooLong(usize),
    DuplicateKey(String),
}

impl fmt::Debug for RemoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RemoteError::InvalidPort(p) => f.debug_tuple("InvalidPort").field(p).finish(),
            RemoteError::InvalidUser(u) => f
                .debug_tuple("InvalidUser")
                .field(&bounded_render(u, 64))
                .finish(),
            RemoteError::DuplicateUser(u) => f
                .debug_tuple("DuplicateUser")
                .field(&bounded_render(u, 64))
                .finish(),
            RemoteError::TooManyUsers => write!(f, "TooManyUsers"),
            RemoteError::DesktopWithoutUsers => write!(f, "DesktopWithoutUsers"),
            RemoteError::InvalidLimit { field, mins } => f
                .debug_struct("InvalidLimit")
                .field("field", &bounded_render(field, 32))
                .field("mins", mins)
                .finish(),
            RemoteError::IdleExceedsSession { idle, session } => f
                .debug_struct("IdleExceedsSession")
                .field("idle", idle)
                .field("session", session)
                .finish(),
            RemoteError::InvalidExpiryHours(h) => {
                f.debug_tuple("InvalidExpiryHours").field(h).finish()
            }
            RemoteError::AssistanceWithoutPassword => {
                write!(f, "AssistanceWithoutPassword")
            }
            RemoteError::TextTooLong(n) => f.debug_tuple("TextTooLong").field(n).finish(),
            RemoteError::DuplicateKey(k) => f
                .debug_tuple("DuplicateKey")
                .field(&bounded_render(k, 64))
                .finish(),
        }
    }
}

impl std::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RemoteError::InvalidPort(p) => write!(f, "invalid remote desktop port: {p}"),
            RemoteError::InvalidUser(u) => {
                write!(f, "invalid allowed user: {:?}", bounded_render(u, 64))
            }
            RemoteError::DuplicateUser(u) => {
                write!(f, "user {} is already allowed", bounded_render(u, 64))
            }
            RemoteError::TooManyUsers => {
                write!(f, "at most {MAX_ALLOWED_USERS} users may be allowed")
            }
            RemoteError::DesktopWithoutUsers => {
                write!(f, "remote desktop needs at least one allowed user")
            }
            RemoteError::InvalidLimit { field, mins } => {
                write!(
                    f,
                    "invalid {} limit: {mins} minutes",
                    bounded_render(field, 32)
                )
            }
            RemoteError::IdleExceedsSession { idle, session } => write!(
                f,
                "idle disconnect ({idle} min) exceeds the session limit ({session} min)"
            ),
            RemoteError::InvalidExpiryHours(h) => write!(
                f,
                "invitation expiry must be {MIN_INVITATION_EXPIRY_HOURS}..={MAX_INVITATION_EXPIRY_HOURS} hours, not {h}"
            ),
            RemoteError::AssistanceWithoutPassword => {
                write!(f, "remote assistance invitations must require a password")
            }
            RemoteError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
            RemoteError::DuplicateKey(k) => {
                write!(f, "duplicate remote settings key: {}", bounded_render(k, 64))
            }
        }
    }
}
impl std::error::Error for RemoteError {}

/// An allowed-user identity: bounded, at least one visible
/// alphanumeric, no control or invisible/default-ignorable
/// material (the whole Cf class, variation selectors, the
/// whole Tags block, the alphanumeric fillers
/// U+115F/U+1160/U+3164/U+FFA0, Braille blank U+2800), no
/// `=`/`:` field separators, and no surrounding or non-ASCII
/// whitespace. Judged by length first; a refused identity is
/// never sanitized into a different one. An interior ASCII
/// space stays valid, as before (`guest helper`).
fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= MAX_USER_LEN
        && !has_forbidden_text_char(user)
        && !user.contains(['=', ':'])
        && !user.starts_with(' ')
        && !user.ends_with(' ')
        && user.chars().all(|c| !c.is_whitespace() || c == ' ')
        && has_visible_alphanumeric(user)
}

fn valid_limit(field: &'static str, mins: Option<u32>) -> Result<(), RemoteError> {
    match mins {
        Some(m) if m == 0 || m > MAX_LIMIT_MINS => {
            Err(RemoteError::InvalidLimit { field, mins: m })
        }
        _ => Ok(()),
    }
}

/// Remote Desktop half of the Remote tab.
#[derive(Clone, PartialEq, Eq)]
pub struct RemoteDesktopSettings {
    pub enabled: bool,
    /// Require Network Level Authentication before a session
    /// is created. On by default; turning it off is a warning,
    /// not a validation error, matching the classic applet.
    pub require_network_level_auth: bool,
    pub port: u16,
    /// Accounts allowed to connect. Empty while disabled is
    /// fine; empty while enabled is refused by validation.
    pub allowed_users: Vec<String>,
    pub clipboard_redirection: bool,
    pub drive_redirection: bool,
    /// Hard cap on one session, `None` for no cap.
    pub session_time_limit_mins: Option<u32>,
    /// Disconnect after this much inactivity, `None` for never.
    pub idle_disconnect_mins: Option<u32>,
}

impl fmt::Debug for RemoteDesktopSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteDesktopSettings")
            .field("enabled", &self.enabled)
            .field(
                "require_network_level_auth",
                &self.require_network_level_auth,
            )
            .field("port", &self.port)
            .field(
                "allowed_users",
                &bounded_debug_items(&self.allowed_users, |u| bounded_render(u, 64)),
            )
            .field("clipboard_redirection", &self.clipboard_redirection)
            .field("drive_redirection", &self.drive_redirection)
            .field("session_time_limit_mins", &self.session_time_limit_mins)
            .field("idle_disconnect_mins", &self.idle_disconnect_mins)
            .finish()
    }
}

impl Default for RemoteDesktopSettings {
    fn default() -> Self {
        RemoteDesktopSettings {
            enabled: false,
            require_network_level_auth: true,
            port: DEFAULT_PORT,
            allowed_users: Vec::new(),
            clipboard_redirection: false,
            drive_redirection: false,
            session_time_limit_mins: None,
            idle_disconnect_mins: Some(30),
        }
    }
}

impl RemoteDesktopSettings {
    pub fn add_allowed_user(&mut self, user: &str) -> Result<(), RemoteError> {
        // Judge before clone or scan: a flood or invisible
        // identity is refused from its length/shape and stored
        // in the error only as its bounded redacted render.
        if !valid_user(user) {
            return Err(RemoteError::InvalidUser(bounded_owned(user)));
        }
        // A forged flood list is judged by length before any
        // scan; a merely over-cap list still reports a
        // duplicate first, as before.
        if self.allowed_users.len() > MAX_LIST_SCAN {
            return Err(RemoteError::TooManyUsers);
        }
        // Duplicates judge folded identity, not just ASCII
        // case: a confusable, accented, separator, or
        // combining-mark respelling of an allowed user is the
        // same identity and never a second grant.
        if self.allowed_users.iter().any(|u| identity_eq(u, user)) {
            return Err(RemoteError::DuplicateUser(bounded_owned(user)));
        }
        if self.allowed_users.len() >= MAX_ALLOWED_USERS {
            return Err(RemoteError::TooManyUsers);
        }
        self.allowed_users.push(user.to_string());
        self.allowed_users.sort();
        Ok(())
    }

    pub fn remove_allowed_user(&mut self, user: &str) -> Result<(), RemoteError> {
        // A forged over-cap list is truncated to the bounded
        // scan every other reader uses before any search or
        // retain, so removal never scans an unbounded vector.
        // Benign lists (at most MAX_ALLOWED_USERS) are
        // untouched.
        if self.allowed_users.len() > MAX_LIST_SCAN {
            self.allowed_users.truncate(MAX_LIST_SCAN);
        }
        // Removing the last user while enabled would break
        // validate()'s invariant and leave a false-ready
        // exposure (proof18): refuse, state unchanged.
        // Forged duplicates too (proof20): refuse whenever
        // removal would leave an enabled desktop userless.
        // Matching judges folded identity, so a respelled
        // query consumes every twin of the identity.
        if self.enabled
            && self.allowed_users.iter().any(|u| identity_eq(u, user))
            && self.allowed_users.iter().all(|u| identity_eq(u, user))
        {
            return Err(RemoteError::DesktopWithoutUsers);
        }
        let before = self.allowed_users.len();
        self.allowed_users.retain(|u| !identity_eq(u, user));
        if self.allowed_users.len() == before {
            return Err(RemoteError::InvalidUser(bounded_owned(user)));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), RemoteError> {
        // `port` is a u16, so the 1..=65535 range is `!= 0`.
        if self.port == 0 {
            return Err(RemoteError::InvalidPort(self.port));
        }
        // Over-cap judged by length before scanning any user.
        if self.allowed_users.len() > MAX_ALLOWED_USERS {
            return Err(RemoteError::TooManyUsers);
        }
        // Single pass with a folded-identity set: same first
        // duplicate reported, no quadratic re-folding.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for user in &self.allowed_users {
            if !valid_user(user) {
                return Err(RemoteError::InvalidUser(bounded_owned(user)));
            }
            if let Some(id) = identity_key(user) {
                if !seen.insert(id) {
                    return Err(RemoteError::DuplicateUser(bounded_owned(user)));
                }
            }
        }
        valid_limit("session", self.session_time_limit_mins)?;
        valid_limit("idle disconnect", self.idle_disconnect_mins)?;
        if let (Some(idle), Some(session)) =
            (self.idle_disconnect_mins, self.session_time_limit_mins)
        {
            if idle > session {
                return Err(RemoteError::IdleExceedsSession { idle, session });
            }
        }
        if self.enabled && self.allowed_users.is_empty() {
            return Err(RemoteError::DesktopWithoutUsers);
        }
        Ok(())
    }

    /// Validate-clean allowed users with forged duplicates
    /// merged to one grant per folded identity, bounded scan,
    /// at most `MAX_ALLOWED_USERS`, in the sorted order
    /// `add_allowed_user` maintains. Invalid or flood entries
    /// are dropped, never cloned: each candidate is judged by
    /// length/shape before any clone. Benign duplicate-free
    /// settings are exact.
    fn merged_users(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for user in self.allowed_users.iter().take(MAX_LIST_SCAN) {
            if !valid_user(user) {
                continue;
            }
            if let Some(id) = identity_key(user) {
                if !seen.insert(id) {
                    continue;
                }
            }
            if out.len() >= MAX_ALLOWED_USERS {
                break;
            }
            out.push(user.clone());
        }
        out.sort();
        out
    }

    /// The port the serializer and rows report: a forged zero
    /// port repairs to the default rather than serializing an
    /// invalid listener, and never enables (see below).
    fn effective_port(&self) -> u16 {
        if self.port == 0 {
            DEFAULT_PORT
        } else {
            self.port
        }
    }

    /// A limit resolved most-restrictively for serialization:
    /// a valid cap or `None` is exact; an invalid forged cap
    /// (zero or past a week) resolves to one minute, never to
    /// unlimited.
    fn effective_limit(mins: Option<u32>) -> Option<u32> {
        match mins {
            Some(m) if m == 0 || m > MAX_LIMIT_MINS => Some(1),
            other => other,
        }
    }

    fn effective_session_limit(&self) -> Option<u32> {
        Self::effective_limit(self.session_time_limit_mins)
    }

    fn effective_idle_limit(&self) -> Option<u32> {
        // Idle never exceeds the session cap in the resolved
        // form: the idle cap clamps down to it.
        match (
            Self::effective_limit(self.idle_disconnect_mins),
            self.effective_session_limit(),
        ) {
            (Some(idle), Some(session)) => Some(idle.min(session)),
            (idle, _) => idle,
        }
    }

    /// Effective enabled: a forged enabled flag grants only
    /// with a valid port, at least one validate-clean allowed
    /// user, and valid session/idle limits in order. Anything
    /// else serializes and renders as off.
    fn effective_enabled(&self, merged: &[String]) -> bool {
        self.enabled
            && self.port != 0
            && !merged.is_empty()
            && valid_limit("session", self.session_time_limit_mins).is_ok()
            && valid_limit("idle disconnect", self.idle_disconnect_mins).is_ok()
            && match (self.idle_disconnect_mins, self.session_time_limit_mins) {
                (Some(idle), Some(session)) => idle <= session,
                _ => true,
            }
    }
}

/// Remote Assistance half of the Remote tab: one-off,
/// invitation-based help sessions.
#[derive(Clone, PartialEq, Eq)]
pub struct RemoteAssistance {
    pub enabled: bool,
    /// How long an invitation stays usable, 1..=72 hours.
    pub invitation_expiry_hours: u32,
    pub require_password: bool,
}

impl fmt::Debug for RemoteAssistance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteAssistance")
            .field("enabled", &self.enabled)
            .field("invitation_expiry_hours", &self.invitation_expiry_hours)
            .field("require_password", &self.require_password)
            .finish()
    }
}

impl Default for RemoteAssistance {
    fn default() -> Self {
        RemoteAssistance {
            enabled: false,
            invitation_expiry_hours: 6,
            require_password: true,
        }
    }
}

impl RemoteAssistance {
    pub fn validate(&self) -> Result<(), RemoteError> {
        if !(MIN_INVITATION_EXPIRY_HOURS..=MAX_INVITATION_EXPIRY_HOURS)
            .contains(&self.invitation_expiry_hours)
        {
            return Err(RemoteError::InvalidExpiryHours(
                self.invitation_expiry_hours,
            ));
        }
        if self.enabled && !self.require_password {
            return Err(RemoteError::AssistanceWithoutPassword);
        }
        Ok(())
    }
}

impl RemoteAssistance {
    /// Expiry resolved most-restrictively for serialization
    /// and rows: an in-range value is exact; an invalid forged
    /// value resolves to the minimum, never to a longer
    /// invitation window.
    fn effective_expiry_hours(&self) -> u32 {
        if (MIN_INVITATION_EXPIRY_HOURS..=MAX_INVITATION_EXPIRY_HOURS)
            .contains(&self.invitation_expiry_hours)
        {
            self.invitation_expiry_hours
        } else {
            MIN_INVITATION_EXPIRY_HOURS
        }
    }

    /// Effective enabled: assistance grants only with a valid
    /// expiry and a required password.
    fn effective_enabled(&self) -> bool {
        self.enabled && self.validate().is_ok()
    }
}

/// Page preferences rendered as the Remote rows.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RemoteSettings {
    pub desktop: RemoteDesktopSettings,
    pub assistance: RemoteAssistance,
}

impl fmt::Debug for RemoteSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteSettings")
            .field("desktop", &self.desktop)
            .field("assistance", &self.assistance)
            .finish()
    }
}

impl RemoteSettings {
    pub fn validate(&self) -> Result<(), RemoteError> {
        self.desktop.validate()?;
        self.assistance.validate()
    }

    pub fn exposure(&self) -> RemoteExposure {
        // Only a valid enabled half exposes (proof24): an
        // invalid configuration will not be applied, so it
        // must not report exposure either.
        let desktop = self.desktop.enabled && self.desktop.validate().is_ok();
        let assistance = self.assistance.enabled && self.assistance.validate().is_ok();
        match (desktop, assistance) {
            (false, false) => RemoteExposure::None,
            (false, true) => RemoteExposure::AssistanceOnly,
            (true, false) => RemoteExposure::DesktopOnly,
            (true, true) => RemoteExposure::DesktopAndAssistance,
        }
    }

    /// Non-fatal concerns worth surfacing next to the rows.
    /// Every string is a fixed bounded label; no user identity
    /// or credential-shaped material is echoed.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        // Invalid forged state never reports clean
        // (proof22).
        if self.validate().is_err() {
            out.push("Remote settings are invalid and will not be applied".into());
        }
        if self.desktop.enabled && !self.desktop.require_network_level_auth {
            out.push(
                "Network Level Authentication is off; anyone who can reach the port \
                 gets a sign-in screen"
                    .into(),
            );
        }
        if self.desktop.enabled && self.desktop.drive_redirection {
            out.push("Drive redirection lets a remote session read local drives".into());
        }
        if self.desktop.enabled && self.desktop.effective_idle_limit().is_none() {
            out.push("Idle sessions are never disconnected".into());
        }
        let merged = self.desktop.merged_users();
        if self.desktop.effective_enabled(&merged) && self.desktop.port < 1024 {
            out.push("Remote desktop is on a privileged port below 1024".into());
        }
        out
    }

    /// Bounded, injection-proof serializer: only the
    /// effective state is written — merged validate-clean
    /// allowed users (escaped, sorted, at most
    /// `MAX_ALLOWED_USERS`), enabled only where it effectively
    /// holds, a valid port, and limits/expiry resolved
    /// most-restrictively. A forged user carrying a newline or
    /// a second settings line is dropped by validation before
    /// any clone, never escaped into a grant. Benign valid
    /// settings serialize exactly and reparse exactly.
    pub fn to_text(&self) -> String {
        let d = &self.desktop;
        let merged = d.merged_users();
        let mut lines = vec![
            format!("remote.desktop.enabled={}", d.effective_enabled(&merged)),
            format!(
                "remote.desktop.require_network_level_auth={}",
                d.require_network_level_auth
            ),
            format!("remote.desktop.port={}", d.effective_port()),
            format!(
                "remote.desktop.clipboard_redirection={}",
                d.clipboard_redirection
            ),
            format!("remote.desktop.drive_redirection={}", d.drive_redirection),
            format!(
                "remote.desktop.session_time_limit_mins={}",
                opt_mins(d.effective_session_limit())
            ),
            format!(
                "remote.desktop.idle_disconnect_mins={}",
                opt_mins(d.effective_idle_limit())
            ),
        ];
        for user in &merged {
            lines.push(format!("remote.desktop.allowed_user={}", esc(user)));
        }
        lines.push(format!(
            "remote.assistance.enabled={}",
            self.assistance.effective_enabled()
        ));
        lines.push(format!(
            "remote.assistance.invitation_expiry_hours={}",
            self.assistance.effective_expiry_hours()
        ));
        lines.push(format!(
            "remote.assistance.require_password={}",
            self.assistance.require_password
        ));
        bounded(lines)
    }

    /// Parse the text form. Folded key spellings (case,
    /// separator, invisible, combining, fullwidth/circled,
    /// Cyrillic/Greek confusable, and accented-Latin variants)
    /// judge identity only: they restrict, never grant.
    /// Wrong-typed values fail closed to the restrictive
    /// value (desktop/assistance off, NLA and assistance
    /// password on, redirection off, a one-minute limit, a
    /// one-hour expiry, a tombstoned port or user identity).
    /// Duplicates combine most-restrictively in either order.
    /// Invisible/combining padding is dropped without counting
    /// toward any bound, so it cannot shield a restrictive key
    /// behind the line-length check. Aggregate line/entry
    /// budgets fail closed to the restrictive default so a
    /// flood cannot shield a later restrictive key. Benign
    /// exact config parses exactly; skipped counts every line
    /// not cleanly applied. Only over-long text is an error.
    pub fn from_text(text: &str) -> Result<(RemoteSettings, usize), RemoteError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(RemoteError::TextTooLong(text.len()));
        }
        fn known_key(folded: &str) -> Option<&'static str> {
            match folded {
                "remotedesktopenabled" => Some("remote.desktop.enabled"),
                "remotedesktoprequirenetworklevelauth" => {
                    Some("remote.desktop.require_network_level_auth")
                }
                "remotedesktopport" => Some("remote.desktop.port"),
                "remotedesktopclipboardredirection" => Some("remote.desktop.clipboard_redirection"),
                "remotedesktopdriveredirection" => Some("remote.desktop.drive_redirection"),
                "remotedesktopsessiontimelimitmins" => {
                    Some("remote.desktop.session_time_limit_mins")
                }
                "remotedesktopidledisconnectmins" => Some("remote.desktop.idle_disconnect_mins"),
                "remotedesktopalloweduser" => Some("remote.desktop.allowed_user"),
                "remoteassistanceenabled" => Some("remote.assistance.enabled"),
                "remoteassistanceinvitationexpiryhours" => {
                    Some("remote.assistance.invitation_expiry_hours")
                }
                "remoteassistancerequirepassword" => Some("remote.assistance.require_password"),
                _ => None,
            }
        }
        fn canonical_key(key: &str) -> Option<&'static str> {
            // Dropped padding does not count toward the folded
            // bound; the longest known folded key is 37 chars.
            known_key(&fold_identity_key(key, 40)?)
        }
        /// Identity of a folded/malformed allowed-user record,
        /// for tombstoning a clean grant of the same user:
        /// invisible/combining padding and separators drop
        /// without counting toward the bound (however much of
        /// it shields the record) and percent escapes decode
        /// once. Bounded by meaningful characters; the scan is
        /// linear in the already-bounded text.
        fn tombstone_identity(value: &str) -> Option<String> {
            let mut segment = String::new();
            let mut meaningful = 0usize;
            for c in value.chars() {
                if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
                    continue;
                }
                if c != '%' && fold_key_char(c).is_none() && !c.is_alphanumeric() {
                    continue;
                }
                meaningful += 1;
                if meaningful > MAX_USER_LEN * 4 {
                    return None;
                }
                segment.push(c);
            }
            let mut decoded = String::new();
            let mut rest = segment.as_str();
            while let Some(c) = rest.chars().next() {
                let bytes = rest.as_bytes();
                if c == '%'
                    && bytes.len() >= 3
                    && bytes[1].is_ascii_hexdigit()
                    && bytes[2].is_ascii_hexdigit()
                {
                    if let Ok(byte) = u8::from_str_radix(&rest[1..3], 16) {
                        if byte.is_ascii() {
                            decoded.push(byte as char);
                            rest = &rest[3..];
                            continue;
                        }
                    }
                }
                decoded.push(c);
                rest = &rest[c.len_utf8()..];
            }
            identity_key(&decoded)
        }
        /// Strict allowed-user field decoding: only the exact
        /// escapes the serializer emits (`%25`, `%3A`, `%3D`,
        /// `%0A`) decode; any other percent sequence is
        /// malformed. Judged by length before any clone.
        fn decode_user(value: &str) -> Option<String> {
            if value.len() > MAX_USER_LEN * 3 {
                return None;
            }
            let mut out = String::new();
            let mut rest = value;
            while let Some(c) = rest.chars().next() {
                if c == '%' {
                    let decoded = match rest.get(..3) {
                        Some("%25") => '%',
                        Some("%3A") => ':',
                        Some("%3D") => '=',
                        Some("%0A") => '\n',
                        _ => return None,
                    };
                    out.push(decoded);
                    rest = &rest[3..];
                } else {
                    out.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
            Some(out)
        }
        /// Canonical unsigned spelling only: no sign, no
        /// leading zeros, no padding, bounded digits judged
        /// before parsing. Overflow is malformed, never
        /// clamped into a grant.
        fn canonical_u32(value: &str, max_digits: usize) -> Option<u32> {
            if value.is_empty()
                || value.len() > max_digits
                || !value.bytes().all(|b| b.is_ascii_digit())
                || (value.len() > 1 && value.starts_with('0'))
            {
                return None;
            }
            value.parse().ok()
        }

        // (canonical key, value, exact-spelling?)
        let mut entries: Vec<(&'static str, &str, bool)> = Vec::new();
        let mut skipped = 0usize;
        for (idx, raw_line) in text.lines().enumerate() {
            if idx >= MAX_CONFIG_LINES {
                return Ok((RemoteSettings::default(), skipped + 1));
            }
            // An over-long line never grants: it is counted
            // here and any known key in it is entered folded,
            // so it restricts wherever the padding sits.
            let overlong = raw_line.len() > MAX_CONFIG_LINE_BYTES;
            if overlong {
                skipped += 1;
            }
            let line = raw_line.trim();
            let first_meaningful = line
                .chars()
                .find(|c| !c.is_control() && !is_invisible_char(*c) && !is_combining_mark(*c));
            match first_meaningful {
                None | Some('#') => continue,
                _ => {}
            }
            // Split at the first separator (equals, its
            // fullwidth respelling, or a colon respelling)
            // whose folded prefix is a known key. A colon
            // inside a respelled key folds away and scanning
            // continues; an equals under an unknown key makes
            // the whole line unknown.
            let mut folded = String::new();
            let mut split: Option<(usize, char, &'static str)> = None;
            for (i, c) in line.char_indices() {
                if matches!(c, '=' | '\u{ff1d}' | ':' | '\u{ff1a}') {
                    if known_key(&folded).is_some() {
                        if let Some(k) = canonical_key(&line[..i]) {
                            split = Some((i, c, k));
                        }
                        break;
                    }
                    if c == '=' || c == '\u{ff1d}' {
                        break;
                    }
                    continue;
                }
                if let Some(mapped) = fold_key_char(c) {
                    folded.push(mapped);
                    if folded.len() > 40 {
                        break;
                    }
                }
            }
            let Some((eq, separator, k)) = split else {
                if !overlong {
                    skipped += 1;
                }
                continue;
            };
            let raw_key = &line[..eq];
            let value = &line[eq + separator.len_utf8()..];
            let exact = !overlong && separator == '=' && raw_key == k;
            entries.push((k, value, exact));
            if entries.len() > MAX_CONFIG_ENTRIES {
                return Ok((RemoteSettings::default(), skipped + 1));
            }
        }

        // Scalar bool candidates combine most-restrictively;
        // folded or wrong-typed occurrences contribute the
        // restrictive value, in either order.
        fn combine_bool(
            entries: &[(&str, &str, bool)],
            key: &str,
            restrictive: bool,
            skipped: &mut usize,
        ) -> bool {
            let mut result: Option<bool> = None;
            for (_, v, exact) in entries.iter().filter(|(k, _, _)| *k == key) {
                let value = if *exact {
                    match parse_bool(v) {
                        Some(parsed) => parsed,
                        None => {
                            *skipped += 1;
                            restrictive
                        }
                    }
                } else {
                    *skipped += 1;
                    restrictive
                };
                result = Some(match result {
                    None => value,
                    Some(prev) => {
                        *skipped += 1;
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
        // Session/idle limits combine to the smallest cap;
        // `none` is unlimited and loses to any cap. A folded,
        // wrong-typed, or out-of-range occurrence contributes
        // a one-minute cap. Absent keeps the default.
        fn combine_limit(
            entries: &[(&str, &str, bool)],
            key: &str,
            default: Option<u32>,
            skipped: &mut usize,
        ) -> Option<u32> {
            let mut result: Option<Option<u32>> = None;
            for (_, v, exact) in entries.iter().filter(|(k, _, _)| *k == key) {
                let candidate = if *exact && *v == "none" {
                    None
                } else if *exact {
                    match canonical_u32(v, 5) {
                        Some(m) if (1..=MAX_LIMIT_MINS).contains(&m) => Some(m),
                        _ => {
                            *skipped += 1;
                            Some(1)
                        }
                    }
                } else {
                    *skipped += 1;
                    Some(1)
                };
                result = Some(match result {
                    None => candidate,
                    Some(prev) => {
                        *skipped += 1;
                        if candidate.unwrap_or(u32::MAX) < prev.unwrap_or(u32::MAX) {
                            candidate
                        } else {
                            prev
                        }
                    }
                });
            }
            result.unwrap_or(default)
        }

        let mut settings = RemoteSettings::default();
        let mut desktop_enabled =
            combine_bool(&entries, "remote.desktop.enabled", false, &mut skipped);
        settings.desktop.require_network_level_auth = combine_bool(
            &entries,
            "remote.desktop.require_network_level_auth",
            true,
            &mut skipped,
        );
        settings.desktop.clipboard_redirection = combine_bool(
            &entries,
            "remote.desktop.clipboard_redirection",
            false,
            &mut skipped,
        );
        settings.desktop.drive_redirection = combine_bool(
            &entries,
            "remote.desktop.drive_redirection",
            false,
            &mut skipped,
        );
        let mut assistance_enabled =
            combine_bool(&entries, "remote.assistance.enabled", false, &mut skipped);
        settings.assistance.require_password = combine_bool(
            &entries,
            "remote.assistance.require_password",
            true,
            &mut skipped,
        );
        settings.desktop.session_time_limit_mins = combine_limit(
            &entries,
            "remote.desktop.session_time_limit_mins",
            None,
            &mut skipped,
        );
        settings.desktop.idle_disconnect_mins = combine_limit(
            &entries,
            "remote.desktop.idle_disconnect_mins",
            Some(30),
            &mut skipped,
        );

        // Port: exact canonical duplicates must agree. A
        // folded, wrong-typed, out-of-range, or conflicting
        // port tombstones the desktop grant (the listener
        // identity is ambiguous) and repairs to the default
        // port, in either order.
        let mut port: Option<u16> = None;
        let mut port_tombstoned = false;
        for (_, v, exact) in entries
            .iter()
            .filter(|(k, _, _)| *k == "remote.desktop.port")
        {
            let candidate = if *exact {
                canonical_u32(v, 5)
                    .filter(|n| (1..=65535).contains(n))
                    .map(|n| n as u16)
            } else {
                None
            };
            match candidate {
                Some(n) => match port {
                    None => port = Some(n),
                    Some(prev) => {
                        skipped += 1;
                        if prev != n {
                            port_tombstoned = true;
                        }
                    }
                },
                None => {
                    skipped += 1;
                    if port.is_some() {
                        skipped += 1;
                    }
                    port_tombstoned = true;
                }
            }
        }
        settings.desktop.port = if port_tombstoned {
            DEFAULT_PORT
        } else {
            port.unwrap_or(DEFAULT_PORT)
        };

        // Invitation expiry combines to the shortest window;
        // a folded, wrong-typed, or out-of-range occurrence
        // contributes the one-hour minimum. Absent keeps the
        // default.
        let mut expiry: Option<u32> = None;
        for (_, v, exact) in entries
            .iter()
            .filter(|(k, _, _)| *k == "remote.assistance.invitation_expiry_hours")
        {
            let candidate = if *exact {
                match canonical_u32(v, 2) {
                    Some(h)
                        if (MIN_INVITATION_EXPIRY_HOURS..=MAX_INVITATION_EXPIRY_HOURS)
                            .contains(&h) =>
                    {
                        h
                    }
                    _ => {
                        skipped += 1;
                        MIN_INVITATION_EXPIRY_HOURS
                    }
                }
            } else {
                skipped += 1;
                MIN_INVITATION_EXPIRY_HOURS
            };
            expiry = Some(match expiry {
                None => candidate,
                Some(prev) => {
                    skipped += 1;
                    prev.min(candidate)
                }
            });
        }
        if let Some(h) = expiry {
            settings.assistance.invitation_expiry_hours = h;
        }

        // Allowed users: exact spelling and strict field
        // decoding only. A folded or malformed record
        // tombstones the grant of the same identity in either
        // order; a folded-identity collision that is not a
        // clean case-variant duplicate tombstones it too. A
        // clean duplicate keeps the first spelling.
        let mut users: Vec<String> = Vec::new();
        let mut user_ids: Vec<String> = Vec::new();
        let mut tombstones: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (_, value, exact) in entries
            .iter()
            .filter(|(k, _, _)| *k == "remote.desktop.allowed_user")
        {
            let decoded = if *exact { decode_user(value) } else { None };
            let Some(user) = decoded.filter(|u| valid_user(u)) else {
                skipped += 1;
                if let Some(id) = tombstone_identity(value) {
                    tombstones.insert(id);
                }
                continue;
            };
            let Some(id) = identity_key(&user) else {
                skipped += 1;
                continue;
            };
            if let Some(pos) = user_ids.iter().position(|existing| existing == &id) {
                skipped += 1;
                if !users[pos].eq_ignore_ascii_case(&user) && !folded_eq(&users[pos], &user) {
                    tombstones.insert(id);
                }
                continue;
            }
            if users.len() >= MAX_ALLOWED_USERS {
                skipped += 1;
                continue;
            }
            users.push(user);
            user_ids.push(id);
        }
        if !tombstones.is_empty() {
            let kept: Vec<String> = users
                .into_iter()
                .zip(user_ids)
                .filter(|(_, id)| !tombstones.contains(id))
                .map(|(user, _)| user)
                .collect();
            users = kept;
        }
        users.sort();
        settings.desktop.allowed_users = users;

        // Cross-field invariants resolve restrictively rather
        // than erroring: an ambiguous port or a userless
        // desktop never enables, idle clamps down to the
        // session cap, and assistance without a password
        // never enables.
        if port_tombstoned {
            desktop_enabled = false;
        }
        if desktop_enabled && settings.desktop.allowed_users.is_empty() {
            desktop_enabled = false;
            skipped += 1;
        }
        if let (Some(idle), Some(session)) = (
            settings.desktop.idle_disconnect_mins,
            settings.desktop.session_time_limit_mins,
        ) {
            if idle > session {
                settings.desktop.idle_disconnect_mins = Some(session);
                skipped += 1;
            }
        }
        if assistance_enabled && !settings.assistance.require_password {
            assistance_enabled = false;
            skipped += 1;
        }
        settings.desktop.enabled = desktop_enabled;
        settings.assistance.enabled = assistance_enabled;
        debug_assert!(settings.validate().is_ok());
        Ok((settings, skipped))
    }
}

fn opt_mins(mins: Option<u32>) -> String {
    match mins {
        Some(m) => m.to_string(),
        None => "none".into(),
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    foundation::text::parse_bool(s)
}

/// Join lines without exceeding `MAX_TEXT_BYTES`; whole lines
/// are dropped rather than cut mid-line.
fn bounded(lines: Vec<String>) -> String {
    foundation::text::bounded_join(lines, MAX_TEXT_BYTES)
}

fn esc(s: &str) -> String {
    foundation::text::escape_colon_equals_field(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe_and_valid() {
        let s = RemoteSettings::default();
        assert!(!s.desktop.enabled);
        assert!(s.desktop.require_network_level_auth);
        assert_eq!(s.desktop.port, DEFAULT_PORT);
        assert!(s.desktop.allowed_users.is_empty());
        assert!(!s.assistance.enabled);
        assert!(s.assistance.require_password);
        assert_eq!(s.exposure(), RemoteExposure::None);
        assert!(s.validate().is_ok());
        assert!(s.warnings().is_empty());
    }

    #[test]
    fn validation_refusals() {
        let mut s = RemoteSettings::default();
        s.desktop.enabled = true;
        assert_eq!(s.validate(), Err(RemoteError::DesktopWithoutUsers));
        s.desktop.add_allowed_user("roshan").unwrap();
        assert!(s.validate().is_ok());
        assert!(matches!(
            s.desktop.add_allowed_user("roshan"),
            Err(RemoteError::DuplicateUser(_))
        ));
        assert!(s.desktop.add_allowed_user("bad:name").is_err());
        s.desktop.port = 0;
        assert_eq!(s.validate(), Err(RemoteError::InvalidPort(0)));
        s.desktop.port = DEFAULT_PORT;
        s.desktop.session_time_limit_mins = Some(60);
        s.desktop.idle_disconnect_mins = Some(90);
        assert!(matches!(
            s.validate(),
            Err(RemoteError::IdleExceedsSession { .. })
        ));
        s.desktop.idle_disconnect_mins = Some(30);
        s.assistance.enabled = true;
        s.assistance.require_password = false;
        assert_eq!(s.validate(), Err(RemoteError::AssistanceWithoutPassword));
        s.assistance.require_password = true;
        s.assistance.invitation_expiry_hours = MAX_INVITATION_EXPIRY_HOURS + 1;
        assert!(matches!(
            s.validate(),
            Err(RemoteError::InvalidExpiryHours(_))
        ));
    }

    #[test]
    fn text_round_trip_exposure_and_bounds() {
        let mut s = RemoteSettings::default();
        s.desktop.add_allowed_user("roshan").unwrap();
        s.desktop.add_allowed_user("guest helper").unwrap();
        s.desktop.enabled = true;
        s.desktop.clipboard_redirection = true;
        s.desktop.session_time_limit_mins = Some(480);
        s.assistance.enabled = true;
        assert_eq!(s.exposure(), RemoteExposure::DesktopAndAssistance);
        assert_eq!(
            RemoteExposure::from_slug(s.exposure().slug()),
            Some(s.exposure())
        );
        let (parsed, skipped) = RemoteSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(parsed, s);
        assert_eq!(skipped, 0);
        let (_, skipped) = RemoteSettings::from_text("remote.desktop.port=3390\ngarbage").unwrap();
        assert_eq!(skipped, 1);
        assert!(RemoteSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        assert!(s.to_text().len() <= MAX_TEXT_BYTES);
    }
}

// ------------------------------------------------------------ native rows

impl RemoteSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys. Remote desktop is off by default and enabling
    /// it with no allowed users is refused by validation — the
    /// rows say so instead of implying a live server.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let d = &self.desktop;
        let a = &self.assistance;
        // Rows render the effective state only: a forged
        // enabled flag that cannot grant shows off, the user
        // count is the merged validate-clean count, and
        // numeric rows show the resolved bounded values. No
        // user identity is echoed into a row.
        let merged = d.merged_users();
        vec![
            row_toggle(
                "remote.desktop.enabled",
                "Remote desktop",
                "Allow remote connections to this device; off by default, stored preference until a backend serves it",
                d.effective_enabled(&merged),
            ),
            row_toggle(
                "remote.desktop.require_network_level_auth",
                "Network Level Authentication",
                "Require authentication before a session is created; turning this off is not recommended",
                d.require_network_level_auth,
            ),
            row_info(
                "remote.desktop.port",
                "Port",
                "Port the remote desktop backend would listen on",
                d.effective_port().to_string(),
            ),
            row_info(
                "remote.desktop.allowed_users",
                "Allowed users",
                "Accounts allowed to connect; enabling remote desktop with none is refused",
                format!("{} accounts", merged.len()),
            ),
            row_toggle(
                "remote.desktop.clipboard_redirection",
                "Clipboard redirection",
                "Share the clipboard with the remote session; stored preference",
                d.clipboard_redirection,
            ),
            row_toggle(
                "remote.desktop.drive_redirection",
                "Drive redirection",
                "Share local drives with the remote session; stored preference",
                d.drive_redirection,
            ),
            row_info(
                "remote.desktop.session_time_limit_mins",
                "Session time limit",
                "Hard cap on one session",
                d.effective_session_limit()
                    .map(|m| format!("{m} minutes"))
                    .unwrap_or_else(|| "No cap".into()),
            ),
            row_info(
                "remote.desktop.idle_disconnect_mins",
                "Idle disconnect",
                "Disconnect after this much inactivity",
                d.effective_idle_limit()
                    .map(|m| format!("{m} minutes"))
                    .unwrap_or_else(|| "Never".into()),
            ),
            row_toggle(
                "remote.assistance.enabled",
                "Remote assistance",
                "Allow invitation-based assistance sessions; stored preference",
                a.effective_enabled(),
            ),
            row_toggle(
                "remote.assistance.require_password",
                "Assistance password",
                "Require a password on assistance invitations",
                a.require_password,
            ),
            row_info(
                "remote.assistance.invitation_expiry_hours",
                "Invitation expiry",
                "How long an assistance invitation stays usable",
                format!("{} hours", a.effective_expiry_hours()),
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_keys_and_default_off() {
        let rows = RemoteSettings::default().rows();
        for id in [
            "remote.desktop.enabled",
            "remote.desktop.require_network_level_auth",
            "remote.assistance.enabled",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing {id}");
        }
        let enabled = rows
            .iter()
            .find(|r| r.id == "remote.desktop.enabled")
            .unwrap();
        assert!(matches!(
            enabled.kind,
            crate::settings::RowKind::Toggle { on: false, .. }
        ));
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_duplicate_security_keys_refused() {
        // Duplicates now combine most-restrictively in either
        // order (the bundle pattern supersedes the earlier
        // duplicate-key error): an appended duplicate still
        // cannot flip the remote security posture.
        for text in [
            "remote.desktop.enabled=false\nremote.desktop.enabled=true\nremote.desktop.require_network_level_auth=true\nremote.desktop.require_network_level_auth=false\nremote.desktop.allowed_user=mallory\n",
            "remote.desktop.enabled=true\nremote.desktop.enabled=false\nremote.desktop.require_network_level_auth=false\nremote.desktop.require_network_level_auth=true\nremote.desktop.allowed_user=mallory\n",
        ] {
            let (s, skipped) = RemoteSettings::from_text(text).unwrap();
            assert!(!s.desktop.enabled, "duplicate enabled remote desktop");
            assert!(
                s.desktop.require_network_level_auth,
                "duplicate dropped NLA"
            );
            assert!(skipped >= 2, "duplicates not counted: {skipped}");
        }
        for text in [
            "remote.assistance.enabled=false\nremote.assistance.enabled=true\n",
            "remote.assistance.enabled=true\nremote.assistance.enabled=false\n",
        ] {
            let (s, _) = RemoteSettings::from_text(text).unwrap();
            assert!(!s.assistance.enabled);
        }
        // Repeatable allowed_user still works.
        let ok = "remote.desktop.allowed_user=alice\nremote.desktop.allowed_user=bob\n";
        assert!(RemoteSettings::from_text(ok).is_ok());
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_remove_last_user_while_enabled_refused() {
        let mut s = RemoteDesktopSettings::default();
        s.add_allowed_user("alice").unwrap();
        s.enabled = true;
        assert!(s.remove_allowed_user("alice").is_err());
        assert_eq!(s.allowed_users, vec!["alice".to_string()]);
        assert!(s.validate().is_ok());
        // Disabled: removal is fine.
        s.enabled = false;
        assert!(s.remove_allowed_user("alice").is_ok());
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_remote_duplicate_users_cannot_empty_enabled_desktop() {
        let mut s = RemoteDesktopSettings::default();
        s.enabled = true;
        s.allowed_users = vec!["alice".into(), "alice".into()];
        assert!(
            s.remove_allowed_user("alice").is_err(),
            "enabled desktop emptied"
        );
        assert_eq!(s.allowed_users.len(), 2, "state mutated on refusal");
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_invalid_remote_state_warns_not_clean() {
        let mut s = RemoteSettings::default();
        s.desktop.enabled = true;
        s.desktop.port = 0;
        s.assistance.enabled = true;
        s.assistance.require_password = false;
        assert!(s.validate().is_err());
        assert!(
            !s.warnings().is_empty(),
            "invalid state reported no concerns"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_exposure_invalid_and_case_variant_users() {
        let mut s = RemoteSettings::default();
        s.desktop.enabled = true;
        s.desktop.port = 0;
        s.assistance.enabled = true;
        s.assistance.require_password = false;
        assert_eq!(
            s.exposure(),
            RemoteExposure::None,
            "invalid remote claimed exposure"
        );
        let mut d = RemoteDesktopSettings::default();
        d.add_allowed_user("Alice").unwrap();
        assert!(
            d.add_allowed_user("alice").is_err(),
            "case-variant duplicate user"
        );
        d.remove_allowed_user("ALICE").unwrap();
        assert!(
            d.allowed_users.is_empty(),
            "case-variant removal left user allowed"
        );
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn parse(text: &str) -> (RemoteSettings, usize) {
        RemoteSettings::from_text(text).unwrap()
    }

    #[test]
    fn invisible_class_and_identity_refusal() {
        for c in [
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{e0041}',
            '\u{e0001}',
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
            '\u{2060}',
            '\u{180b}',
        ] {
            assert!(is_invisible_char(c), "U+{:04X}", c as u32);
            let mut d = RemoteDesktopSettings::default();
            assert!(
                d.add_allowed_user(&format!("alice{c}")).is_err(),
                "U+{:04X} identity granted",
                c as u32
            );
            assert!(d.allowed_users.is_empty());
        }
        assert!(!is_invisible_char('a'));
        // Invisible/punctuation-only and non-ASCII-whitespace
        // identities refuse, never sanitize into another user.
        for user in [
            "\u{115f}",
            "\u{3164}\u{ffa0}",
            "---",
            "...",
            "alice\u{a0}bob",
            "alice\u{3000}bob",
            " alice",
            "alice ",
        ] {
            let mut d = RemoteDesktopSettings::default();
            assert!(d.add_allowed_user(user).is_err(), "{user:?}");
        }
        // Benign twins exact.
        let mut d = RemoteDesktopSettings::default();
        d.add_allowed_user("guest helper").unwrap();
        d.add_allowed_user("Alice-2").unwrap();
        assert_eq!(bounded_render("guest helper", 32), "guest helper");
        assert_eq!(bounded_echo("alice"), "alice");
        // Folded-identity duplicates refuse; a respelled
        // removal consumes the identity.
        let mut d = RemoteDesktopSettings::default();
        d.add_allowed_user("alice").unwrap();
        for twin in [
            "ALICE",
            "\u{430}lice",
            "\u{e1}l\u{ef}ce",
            "a-lice",
            "alice\u{301}",
        ] {
            assert!(
                matches!(d.add_allowed_user(twin), Err(RemoteError::DuplicateUser(_))),
                "twin {twin:?} granted"
            );
        }
        d.remove_allowed_user("\u{430}lice").unwrap();
        assert!(d.allowed_users.is_empty());
        // Flood identities judge by length, echo bounded.
        let flood = "a".repeat(100_000);
        let err = d.add_allowed_user(&flood).unwrap_err();
        assert!(format!("{err}").len() < 200);
        assert!(format!("{err:?}").len() < 200);
        assert!(d.remove_allowed_user(&flood).is_err());
    }

    #[test]
    fn bounded_debug_display_rows_and_redaction() {
        // Credential-shaped material never echoes; benign
        // twins are exact.
        assert_eq!(
            bounded_render("password=hunter2", 64),
            "password=[redacted]"
        );
        assert_eq!(bounded_render("token abc123", 64), "token [redacted]");
        assert_eq!(bounded_render("api-key: abc123", 64), "api-key: [redacted]");
        assert_eq!(
            bounded_render("https://alice:hunter2@example.invalid", 64),
            "https://alice:[redacted]@example.invalid"
        );
        assert_eq!(bounded_render("tokenizer", 64), "tokenizer");
        assert_eq!(bounded_render("password", 64), "password");
        assert_eq!(bounded_render("secretary general", 64), "secretary general");
        let mut d = RemoteDesktopSettings::default();
        let err = d.add_allowed_user("password=hunter2").unwrap_err();
        assert!(!format!("{err}").contains("hunter2"));
        assert!(!format!("{err:?}").contains("hunter2"));
        // Forged flood state renders bounded everywhere.
        let mut s = RemoteSettings::default();
        s.desktop.enabled = true;
        s.desktop.allowed_users = (0..100)
            .map(|i| format!("user{i}-{}", "x".repeat(1000)))
            .collect();
        s.desktop.allowed_users.push("password=hunter2".into());
        let dbg = format!("{s:?}");
        assert!(dbg.len() < 2000, "debug flood: {}", dbg.len());
        assert!(dbg.contains("(101 total)"), "{dbg}");
        assert!(!dbg.contains("hunter2"));
        let rows = s.rows();
        assert_eq!(rows.len(), 11);
        for row in &rows {
            assert!(row.id.len() < 128 && row.label.len() < 128 && row.desc.len() < 256);
            if let crate::settings::RowKind::Info(value) = &row.kind {
                assert!(value.len() < 128, "row {} value flood", row.id);
            }
        }
        // Effective rows: forged grants that cannot hold show
        // off, numeric rows show resolved values.
        let mut forged = RemoteSettings::default();
        forged.desktop.enabled = true;
        forged.desktop.port = 0;
        forged.desktop.session_time_limit_mins = Some(u32::MAX);
        forged.assistance.enabled = true;
        forged.assistance.require_password = false;
        forged.assistance.invitation_expiry_hours = u32::MAX;
        let rows = forged.rows();
        let toggle = |id: &str| {
            rows.iter()
                .find(|r| r.id == id)
                .map(|r| matches!(r.kind, crate::settings::RowKind::Toggle { on: true, .. }))
                .unwrap()
        };
        assert!(!toggle("remote.desktop.enabled"));
        assert!(!toggle("remote.assistance.enabled"));
        let info = |id: &str| match &rows.iter().find(|r| r.id == id).unwrap().kind {
            crate::settings::RowKind::Info(value) => value.clone(),
            _ => panic!("{id} is not an info row"),
        };
        assert_eq!(info("remote.desktop.port"), "3389");
        assert_eq!(info("remote.desktop.session_time_limit_mins"), "1 minutes");
        assert_eq!(info("remote.assistance.invitation_expiry_hours"), "1 hours");
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        assert!(TESTING_BACKLOG_OWED.contains("real-hardware remote smoke"));
    }

    #[test]
    fn folded_keys_restrict_never_grant_both_orders() {
        let folded_enabled_keys = [
            "REMOTE.DESKTOP.ENABLED",
            "remote-desktop-enabled",
            "remote_desktop_enabled",
            "\u{ff52}\u{ff45}\u{ff4d}\u{ff4f}\u{ff54}\u{ff45}\u{ff0e}\u{ff44}\u{ff45}\u{ff53}\u{ff4b}\u{ff54}\u{ff4f}\u{ff50}\u{ff0e}\u{ff45}\u{ff4e}\u{ff41}\u{ff42}\u{ff4c}\u{ff45}\u{ff44}",
            "\u{24e1}\u{24d4}\u{24dc}\u{24de}\u{24e3}\u{24d4}.desktop.enabled",
            "r\u{435}mote.desktop.enabled",
            "r\u{e9}mote.desktop.enabled",
            "remote.\u{200b}desktop.enabled",
            "remote.desktop.enable\u{301}d",
            "remote:desktop:enabled",
        ];
        for key in folded_enabled_keys {
            // Alone, a folded spelling never grants.
            let (s, _) = parse(&format!("{key}=true\nremote.desktop.allowed_user=alice\n"));
            assert!(!s.desktop.enabled, "folded key {key:?} granted");
            // Against an exact grant, it restricts in either
            // order.
            for text in [
                format!(
                    "remote.desktop.enabled=true\nremote.desktop.allowed_user=alice\n{key}=false\n"
                ),
                format!(
                    "{key}=false\nremote.desktop.enabled=true\nremote.desktop.allowed_user=alice\n"
                ),
            ] {
                let (s, _) = parse(&text);
                assert!(!s.desktop.enabled, "folded key {key:?} did not restrict");
            }
        }
        // Fullwidth separator respelling restricts too.
        let (s, _) = parse(
            "remote.desktop.enabled=true\nremote.desktop.allowed_user=alice\nremote.desktop.enabled\u{ff1d}false\n",
        );
        assert!(!s.desktop.enabled);
        // Padding between key and separator is a respelling,
        // not exact.
        let (s, _) = parse(
            "remote.desktop.enabled=true\nremote.desktop.allowed_user=alice\nremote.desktop.enabled =false\n",
        );
        assert!(!s.desktop.enabled);
        // Protective switches: a folded weakening restricts
        // to the protective value in either order.
        for text in [
            "remote.desktop.require_network_level_auth=false\nREMOTE.DESKTOP.REQUIRE_NETWORK_LEVEL_AUTH=false\n",
            "REMOTE.DESKTOP.REQUIRE_NETWORK_LEVEL_AUTH=false\nremote.desktop.require_network_level_auth=false\n",
        ] {
            let (s, _) = parse(text);
            assert!(s.desktop.require_network_level_auth);
        }
        for text in [
            "remote.assistance.enabled=true\nremote.assistance.require_password=false\nremote-assistance-require-password=false\n",
            "remote-assistance-require-password=false\nremote.assistance.require_password=false\nremote.assistance.enabled=true\n",
        ] {
            let (s, _) = parse(text);
            assert!(s.assistance.require_password);
            assert!(s.assistance.enabled);
        }
        // Redirection grants never come from folded keys and
        // restrict exact grants in either order.
        for text in [
            "remote.desktop.clipboard_redirection=true\nREMOTE.DESKTOP.CLIPBOARD_REDIRECTION=true\n",
            "REMOTE.DESKTOP.CLIPBOARD_REDIRECTION=true\nremote.desktop.clipboard_redirection=true\n",
            "remote.desktop.drive_redirection=true\nremote-desktop-drive-redirection=true\n",
            "remote-desktop-drive-redirection=true\nremote.desktop.drive_redirection=true\n",
        ] {
            let (s, _) = parse(text);
            assert!(!s.desktop.clipboard_redirection);
            assert!(!s.desktop.drive_redirection);
        }
    }

    #[test]
    fn wrong_typed_duplicates_and_numeric_extremes() {
        for value in ["True", "1", "yes", " true", "true\u{200b}"] {
            let (s, _) = parse(&format!(
                "remote.desktop.enabled={value}\nremote.desktop.allowed_user=alice\n"
            ));
            assert!(!s.desktop.enabled, "wrong-typed {value:?} granted");
        }
        for text in [
            "remote.desktop.require_network_level_auth=false\nremote.desktop.require_network_level_auth=junk\n",
            "remote.desktop.require_network_level_auth=junk\nremote.desktop.require_network_level_auth=false\n",
        ] {
            assert!(parse(text).0.desktop.require_network_level_auth);
        }
        // Limits combine to the smallest cap; wrong-typed is
        // one minute; `none` loses to any cap, either order.
        for text in [
            "remote.desktop.session_time_limit_mins=none\nremote.desktop.session_time_limit_mins=60\n",
            "remote.desktop.session_time_limit_mins=60\nremote.desktop.session_time_limit_mins=none\n",
            "remote.desktop.session_time_limit_mins=480\nremote.desktop.session_time_limit_mins=60\n",
        ] {
            assert_eq!(parse(text).0.desktop.session_time_limit_mins, Some(60));
        }
        for text in [
            "remote.desktop.session_time_limit_mins=none\nremote.desktop.session_time_limit_mins=junk\n",
            "remote.desktop.session_time_limit_mins=junk\nremote.desktop.session_time_limit_mins=none\n",
            "remote.desktop.session_time_limit_mins=0\n",
            "remote.desktop.session_time_limit_mins=10081\n",
            "remote.desktop.session_time_limit_mins=99999999999999999999\n",
            "remote.desktop.session_time_limit_mins=+60\n",
            "remote.desktop.session_time_limit_mins=060\n",
        ] {
            assert_eq!(parse(text).0.desktop.session_time_limit_mins, Some(1), "{text}");
        }
        assert_eq!(
            parse("remote.desktop.idle_disconnect_mins=none\nremote.desktop.idle_disconnect_mins=45\n")
                .0
                .desktop
                .idle_disconnect_mins,
            Some(45)
        );
        // Idle clamps down to the session cap.
        let (s, _) = parse(
            "remote.desktop.enabled=true\nremote.desktop.allowed_user=alice\nremote.desktop.session_time_limit_mins=60\nremote.desktop.idle_disconnect_mins=90\n",
        );
        assert!(s.desktop.enabled);
        assert_eq!(s.desktop.idle_disconnect_mins, Some(60));
        // Expiry combines to the shortest window.
        for (text, want) in [
            ("remote.assistance.invitation_expiry_hours=72\nremote.assistance.invitation_expiry_hours=6\n", 6),
            ("remote.assistance.invitation_expiry_hours=6\nremote.assistance.invitation_expiry_hours=72\n", 6),
            ("remote.assistance.invitation_expiry_hours=72\nremote.assistance.invitation_expiry_hours=junk\n", 1),
            ("remote.assistance.invitation_expiry_hours=0\n", 1),
            ("remote.assistance.invitation_expiry_hours=73\n", 1),
            ("remote.assistance.invitation_expiry_hours=99999999999999999999\n", 1),
            ("remote.assistance.invitation_expiry_hours=+6\n", 1),
            ("remote.assistance.invitation_expiry_hours=06\n", 1),
            ("remote.assistance.invitation_expiry_hours=72\n", 72),
            ("remote.assistance.invitation_expiry_hours=1\n", 1),
        ] {
            assert_eq!(parse(text).0.assistance.invitation_expiry_hours, want, "{text}");
        }
        // Port: exact agreement grants; conflict, folded, or
        // wrong-typed tombstones the desktop grant either
        // order and repairs to the default port.
        let grant = "remote.desktop.enabled=true\nremote.desktop.allowed_user=alice\n";
        let (s, _) = parse(&format!(
            "{grant}remote.desktop.port=3390\nremote.desktop.port=3390\n"
        ));
        assert!(s.desktop.enabled && s.desktop.port == 3390);
        for text in [
            format!("{grant}remote.desktop.port=3390\nremote.desktop.port=3389\n"),
            format!("{grant}remote.desktop.port=3389\nremote.desktop.port=3390\n"),
            format!("{grant}remote.desktop.port=3390\nREMOTE.DESKTOP.PORT=3390\n"),
            format!("{grant}REMOTE.DESKTOP.PORT=3390\nremote.desktop.port=3390\n"),
            format!("{grant}remote.desktop.port=junk\n"),
            format!("{grant}remote.desktop.port=0\n"),
            format!("{grant}remote.desktop.port=65536\n"),
            format!("{grant}remote.desktop.port=+3390\n"),
            format!("{grant}remote.desktop.port=03390\n"),
            format!("{grant}remote.desktop.port=99999999999999999999\n"),
        ] {
            let (s, _) = parse(&text);
            assert!(!s.desktop.enabled, "port case granted: {text}");
            assert_eq!(s.desktop.port, DEFAULT_PORT);
        }
        for port in [1u16, 65535] {
            let (s, skipped) = parse(&format!("{grant}remote.desktop.port={port}\n"));
            assert!(s.desktop.enabled && s.desktop.port == port && skipped == 0);
        }
        // Cross-field: userless desktop and passwordless
        // assistance resolve off, never error.
        let (s, skipped) = parse("remote.desktop.enabled=true\n");
        assert!(!s.desktop.enabled && skipped >= 1);
        let (s, _) =
            parse("remote.assistance.enabled=true\nremote.assistance.require_password=false\n");
        assert!(!s.assistance.enabled && !s.assistance.require_password);
        let (back, skipped) = parse(&s.to_text());
        assert_eq!(back, s);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn allowed_user_tombstones_both_orders() {
        let grant = "remote.desktop.enabled=true\nremote.desktop.allowed_user=alice\n";
        for restrictive in [
            "REMOTE.DESKTOP.ALLOWED_USER=alice\n".to_string(),
            "remote.desktop.allowed_user=alice\u{200b}\n".to_string(),
            "remote.desktop.allowed_user=\u{430}lice\n".to_string(),
            "remote.desktop.allowed_user=a-lice\n".to_string(),
            "remote.desktop.allowed_user=alice\u{301}\n".to_string(),
            format!(
                "remote.desktop.allowed_user={}alice\n",
                "\u{200b}".repeat(3000)
            ),
        ] {
            for text in [
                format!("{grant}{restrictive}"),
                format!("{restrictive}{grant}"),
            ] {
                let (s, _) = parse(&text);
                assert!(
                    s.desktop.allowed_users.is_empty(),
                    "tombstone failed: {text:?}"
                );
                assert!(!s.desktop.enabled);
            }
        }
        // A malformed record for another identity restricts
        // nothing else; a clean duplicate keeps one grant.
        let (s, _) = parse(&format!("{grant}remote.desktop.allowed_user=bob\u{200b}\n"));
        assert_eq!(s.desktop.allowed_users, vec!["alice".to_string()]);
        assert!(s.desktop.enabled);
        for text in [
            "remote.desktop.allowed_user=Alice\nremote.desktop.allowed_user=alice\n",
            "remote.desktop.allowed_user=alice\nremote.desktop.allowed_user=Alice\n",
        ] {
            let (s, skipped) = parse(text);
            assert_eq!(s.desktop.allowed_users.len(), 1);
            assert_eq!(skipped, 1);
        }
        // Strict field decoding: serializer escapes decode,
        // other percent sequences are malformed and tombstone
        // the identity they imitate.
        let (s, skipped) = parse("remote.desktop.allowed_user=guest%25helper\n");
        assert_eq!(s.desktop.allowed_users, vec!["guest%helper".to_string()]);
        assert_eq!(skipped, 0);
        for text in [
            "remote.desktop.allowed_user=alicebob\nremote.desktop.allowed_user=alice%2Fbob\n",
            "remote.desktop.allowed_user=alice%2Fbob\nremote.desktop.allowed_user=alicebob\n",
        ] {
            assert!(parse(text).0.desktop.allowed_users.is_empty(), "{text}");
        }
        // Over-long padded restrictive key restricts an exact
        // grant in either order; padding cannot shield it.
        let padded = format!("remote{}.desktop.enabled=true\n", "\u{200b}".repeat(3000));
        for text in [format!("{grant}{padded}"), format!("{padded}{grant}")] {
            assert!(!parse(&text).0.desktop.enabled);
        }
        // Aggregate flood fails closed to the restrictive
        // default whichever side of the grant it sits.
        for text in [
            format!("{grant}{}", "x\n".repeat(9000)),
            format!("{}{grant}", "x\n".repeat(9000)),
        ] {
            let (s, _) = parse(&text);
            assert_eq!(s, RemoteSettings::default());
        }
        // User cap is exact.
        let mut text = String::new();
        for i in 0..65 {
            text.push_str(&format!("remote.desktop.allowed_user=user{i:02}\n"));
        }
        let (s, skipped) = parse(&text);
        assert_eq!(s.desktop.allowed_users.len(), MAX_ALLOWED_USERS);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn serializer_injection_benign_exact_and_forged() {
        // Benign exact round-trip, escapes included.
        let mut s = RemoteSettings::default();
        s.desktop.add_allowed_user("guest helper").unwrap();
        s.desktop.add_allowed_user("100% sure").unwrap();
        s.desktop.add_allowed_user("Zo\u{eb}").unwrap();
        s.desktop.enabled = true;
        s.desktop.port = 3390;
        s.desktop.session_time_limit_mins = Some(480);
        s.assistance.enabled = true;
        let text = s.to_text();
        assert!(text.contains("allowed_user=100%25 sure"), "{text}");
        let (back, skipped) = parse(&text);
        assert_eq!(back, s);
        assert_eq!(skipped, 0);
        // Forged injection users drop; the one clean user
        // grants exactly once and no second enabled line is
        // injected.
        let mut forged = RemoteSettings::default();
        forged.desktop.enabled = true;
        forged.desktop.allowed_users = vec![
            "alice\nremote.desktop.enabled=true".into(),
            "bob".into(),
            "bob".into(),
            "\u{202e}mallory".into(),
        ];
        let text = forged.to_text();
        assert_eq!(text.matches("remote.desktop.enabled=").count(), 1);
        let (back, _) = parse(&text);
        assert!(back.desktop.enabled);
        assert_eq!(back.desktop.allowed_users, vec!["bob".to_string()]);
        // Forged enabled with no clean user serializes off.
        let mut forged = RemoteSettings::default();
        forged.desktop.enabled = true;
        forged.desktop.allowed_users = vec!["---".into(), "\u{3164}".into()];
        let text = forged.to_text();
        assert!(text.contains("remote.desktop.enabled=false"), "{text}");
        assert!(!text.contains("allowed_user="), "{text}");
        assert!(!parse(&text).0.desktop.enabled);
        // Forged duplicates merge sorted to one grant each.
        let mut forged = RemoteSettings::default();
        forged.desktop.enabled = true;
        forged.desktop.allowed_users = vec!["bob".into(), "alice".into(), "ALICE".into()];
        let (back, skipped) = parse(&forged.to_text());
        assert_eq!(
            back.desktop.allowed_users,
            vec!["alice".to_string(), "bob".to_string()]
        );
        assert!(back.desktop.enabled && skipped == 0);
        // Flood serializer output stays bounded and grants
        // nothing.
        let mut forged = RemoteSettings::default();
        forged.desktop.enabled = true;
        forged.desktop.allowed_users = (0..1000).map(|_| "x".repeat(1000)).collect();
        let text = forged.to_text();
        assert!(text.len() <= MAX_TEXT_BYTES);
        assert!(!text.contains("allowed_user="));
        assert!(text.contains("remote.desktop.enabled=false"));
        // Invalid numeric extremes resolve restrictively and
        // the resolved form reparses exactly.
        let mut forged = RemoteSettings::default();
        forged.desktop.enabled = true;
        forged.desktop.port = 0;
        forged.desktop.allowed_users = vec!["alice".into()];
        forged.desktop.session_time_limit_mins = Some(u32::MAX);
        forged.assistance.enabled = true;
        forged.assistance.invitation_expiry_hours = u32::MAX;
        assert!(forged.validate().is_err());
        assert_eq!(forged.exposure(), RemoteExposure::None);
        assert!(!forged.warnings().is_empty());
        let (back, skipped) = parse(&forged.to_text());
        assert_eq!(skipped, 0);
        assert!(back.validate().is_ok());
        assert!(!back.desktop.enabled && !back.assistance.enabled);
        assert_eq!(back.desktop.session_time_limit_mins, Some(1));
        assert_eq!(back.assistance.invitation_expiry_hours, 1);
        assert_eq!(back.to_text(), forged.to_text());
        // Slug respellings name no exposure; benign exact.
        assert_eq!(
            RemoteExposure::from_slug("desktop-only"),
            Some(RemoteExposure::DesktopOnly)
        );
        assert_eq!(RemoteExposure::from_slug("Desktop-Only"), None);
        assert_eq!(RemoteExposure::from_slug(" desktop-only"), None);
        assert_eq!(RemoteExposure::from_slug(&"x".repeat(100_000)), None);
    }

    #[test]
    fn forged_list_bounds_and_remove_twins() {
        // At the cap a duplicate still reports first; past
        // the scan bound the list is judged by length.
        let mut d = RemoteDesktopSettings::default();
        for i in 0..MAX_ALLOWED_USERS {
            d.add_allowed_user(&format!("user{i:02}")).unwrap();
        }
        assert!(matches!(
            d.add_allowed_user("user00"),
            Err(RemoteError::DuplicateUser(_))
        ));
        assert_eq!(
            d.add_allowed_user("newcomer"),
            Err(RemoteError::TooManyUsers)
        );
        d.allowed_users = (0..10_000).map(|i| format!("flood{i}")).collect();
        assert_eq!(
            d.add_allowed_user("newcomer"),
            Err(RemoteError::TooManyUsers)
        );
        assert_eq!(d.validate(), Err(RemoteError::TooManyUsers));
        // Enabled removal refuses while every entry is a twin
        // of the identity; disabled removal consumes all
        // twins.
        let mut d = RemoteDesktopSettings::default();
        d.enabled = true;
        d.allowed_users = vec!["alice".into(), "\u{430}lice".into()];
        assert!(d.remove_allowed_user("alice").is_err());
        assert_eq!(d.allowed_users.len(), 2);
        d.enabled = false;
        d.remove_allowed_user("alice").unwrap();
        assert!(d.allowed_users.is_empty());
        // Over-long text is the one parse error, exact.
        assert_eq!(
            RemoteSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)),
            Err(RemoteError::TextTooLong(MAX_TEXT_BYTES + 1))
        );
    }
}
