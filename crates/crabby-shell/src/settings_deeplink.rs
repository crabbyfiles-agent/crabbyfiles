//! Settings deep links: `crabby-settings://<page>` (optionally
//! `crabby-settings://<page>/<row-id>` to focus one row), and
//! the registry/agent-search spelling
//! `settings://<category>/<row-id>` for the same target.
//!
//! This is the contract Crabby Search's settings catalog emits
//! (its `settings:<slug>` items carry the link in preview
//! metadata) and the shell resolves on launch
//! (`--open-settings=<link>` / `--settings-page=<slug>`).
//! Resolution is pure and total: unknown pages, hostile
//! characters, over-long input and extra path segments are
//! rejected with a reason, never guessed. Aliases cover the
//! search catalog slugs (`appearance`, `accounts`, `keyboard`,
//! `search`, `about`, `wallpaper`, `notifications`) beside the
//! sixteen real settings categories, extension-module slugs
//! (`notifications`, `search`, `multitasking`, ...), and core
//! page ids (`system.display`), so every catalog entry lands
//! on a real page — the category the registry actually hosts
//! the module under. A row id is carried through for the
//! settings UI to focus; it is validated as an identifier and
//! never executed or used as a path.
//!
//! Hardening: only exact ASCII spellings grant (ASCII case is
//! the one documented fold for scheme/page heads). Padded,
//! invisible-padded, folded (fullwidth/circled/confusable/
//! accented/combining/separator-respelled), decorated, and
//! credential-shaped identities refuse rather than resolve to
//! the page or row they imitate, and are never sanitized into
//! another identity. Length is judged before any scan or
//! clone, errors/`Debug` echo only bounded redacted renders
//! (head + true length + tail hash), and the serializer
//! (`to_uri`/`Display`) mints only URIs that re-parse to the
//! same category and row, dropping a forged row instead.
//! Benign spellings in circulation round-trip byte-exactly.

use std::fmt;

use crate::settings::Category;
use crate::{settings_core, settings_registry};

/// Longest accepted link; anything longer is not a deep link.
pub const MAX_DEEPLINK_CHARS: usize = 256;
/// Longest accepted row id.
pub const MAX_ROW_ID_CHARS: usize = 96;

/// Owed verification, named in every bundle report: real-hardware
/// deep-link smoke on Windows/macOS/Linux (shell launch via
/// `--open-settings` / `--settings-page`, search-catalog and
/// registry spellings landing on the named page/row, hostile
/// links refused). Owner: chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware deep-link smoke on Windows/macOS/Linux; owner chief/hardware";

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
        && text.chars().take(max_chars.saturating_add(1)).count() <= max_chars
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
                match crate::settings_change_history::credential_escape_at(&text[byte_at(j)..]) {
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
                    _ => match crate::settings_change_history::credential_escape_shield_len(
                        &text[byte_at(j)..],
                    ) {
                        Some((_, char_len)) => j += char_len,
                        None => break,
                    },
                }
            } else {
                break;
            }
        }
        let word = &text[byte_at(word_start)..byte_at(j)];
        let decoded_word = crate::settings_change_history::decode_credential_escapes(word);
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
        let marker_name = crate::settings_change_history::credential_name_judgement(&components);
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
            if let Some((len, decoded)) =
                crate::settings_change_history::credential_escape_at(&text[byte_at(k)..])
            {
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
            && !crate::settings_change_history::credential_benign_value(&value_word, assignment);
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

#[derive(Clone, PartialEq, Eq)]
pub struct SettingsDeepLink {
    pub category: Category,
    /// Canonical slug (round-trips through [`Self::to_uri`]).
    pub slug: &'static str,
    /// Optional settings row to focus on open.
    pub row: Option<String>,
}

/// Manual bounded `Debug`: pub fields let a forged link carry a
/// flood or credential-shaped slug/row, and derived `Debug`
/// would echo both unbounded. Benign links render exactly as
/// the derived form did; hostile text is head + true length +
/// tail hash, credential values redacted.
impl fmt::Debug for SettingsDeepLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsDeepLink")
            .field("category", &self.category)
            .field("slug", &bounded_render(self.slug, 32))
            .field(
                "row",
                &self.row.as_deref().map(|row| bounded_render(row, 64)),
            )
            .finish()
    }
}

/// `Display` is the canonical serializer ([`SettingsDeepLink::to_uri`]):
/// bounded, injection-proof, and re-parsing to this link's
/// category (and row, when the row is a valid exact row for it).
impl fmt::Display for SettingsDeepLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri())
    }
}

/// Canonical slug per category (stable public contract).
pub fn category_slug(category: Category) -> &'static str {
    match category {
        Category::Display => "display",
        Category::Sound => "sound",
        Category::Network => "network",
        Category::Power => "power",
        Category::Storage => "storage",
        Category::Bluetooth => "bluetooth",
        Category::Printers => "printers",
        Category::DefaultApps => "default-apps",
        Category::Startup => "startup",
        Category::Personalization => "personalization",
        Category::Gaming => "gaming",
        Category::Users => "users",
        Category::TimeLanguage => "time-language",
        Category::Update => "update",
        Category::Privacy => "privacy",
        Category::Accessibility => "accessibility",
    }
}

/// Every accepted page slug/alias and where it lands. Search
/// catalog slugs are included so no catalog entry is a dead end.
const PAGE_ALIASES: &[(&str, Category)] = &[
    ("display", Category::Display),
    ("sound", Category::Sound),
    ("audio", Category::Sound),
    ("network", Category::Network),
    ("wifi", Category::Network),
    ("wi-fi", Category::Network),
    ("power", Category::Power),
    ("battery", Category::Power),
    ("storage", Category::Storage),
    ("disk", Category::Storage),
    ("bluetooth", Category::Bluetooth),
    ("devices", Category::Bluetooth),
    ("printers", Category::Printers),
    ("printer", Category::Printers),
    ("default-apps", Category::DefaultApps),
    ("apps", Category::DefaultApps),
    ("startup", Category::Startup),
    ("autostart", Category::Startup),
    ("personalization", Category::Personalization),
    ("appearance", Category::Personalization),
    ("wallpaper", Category::Personalization),
    ("theme", Category::Personalization),
    ("gaming", Category::Gaming),
    ("users", Category::Users),
    ("accounts", Category::Users),
    ("account", Category::Users),
    ("time-language", Category::TimeLanguage),
    ("time", Category::TimeLanguage),
    ("language", Category::TimeLanguage),
    ("keyboard", Category::TimeLanguage),
    ("update", Category::Update),
    ("updates", Category::Update),
    ("privacy", Category::Privacy),
    ("security", Category::Privacy),
    ("accessibility", Category::Accessibility),
    // Catalog pages without a dedicated category land where
    // the registry hosts their extension module
    // (notifications under Sound, search under Startup), so a
    // deep link and the panel agree; the module header row is
    // focused by the parser below.
    ("notifications", Category::Sound),
    ("search", Category::Startup),
    ("about", Category::Update),
];

/// Legacy exact spellings `Category::from_name` used to grant
/// by stripping every non-alphanumeric character. They stay
/// benign-exact aliases; the stripping itself is gone, so a
/// decorated or folded respelling (`d.i.s.p.l.a.y`,
/// `disp\u{200b}lay`, fullwidth/circled/confusable/accented
/// letters, separator variants such as `default_apps`) refuses
/// rather than grants. ASCII case remains the one documented
/// fold (URI heads are case-insensitive); padding refuses.
const LEGACY_PAGE_ALIASES: &[(&str, Category)] = &[
    ("user", Category::Users),
    ("defaultapp", Category::DefaultApps),
    ("defaultapps", Category::DefaultApps),
    ("defaults", Category::DefaultApps),
    ("timelanguage", Category::TimeLanguage),
    ("datetime", Category::TimeLanguage),
    ("region", Category::TimeLanguage),
    ("windowsupdate", Category::Update),
    ("systemupdate", Category::Update),
    ("loginitems", Category::Startup),
    ("disks", Category::Storage),
];

/// Resolve a bare page slug/alias (search catalog form).
/// Judged by byte length before any scan or clone: the longest
/// accepted spelling is well under the bound, so a flood slug
/// refuses without being walked. Exact ASCII spelling only
/// (case-insensitive); padded, decorated, invisible-padded, or
/// folded spellings never resolve to the page they imitate.
pub fn category_for_slug(slug: &str) -> Option<Category> {
    if slug.is_empty() || slug.len() > 32 || !has_visible_alphanumeric(slug) {
        return None;
    }
    if !slug.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    PAGE_ALIASES
        .iter()
        .chain(LEGACY_PAGE_ALIASES.iter())
        .find(|(name, _)| name.eq_ignore_ascii_case(slug))
        .map(|(_, cat)| *cat)
}

/// A row id that is credential-shaped (`password:<value>`,
/// `api-key:<value>`, `session-id:<value>`, any judged
/// credential name before the colon) is refused, never
/// carried, echoed, or serialized: a row id is an identifier,
/// and `marker:value` in an identifier slot is a secret
/// looking for a log. The name judgement is the shared one.
/// Benign twins stay exact: `password` alone,
/// `accounts.signin.password`,
/// `accounts.require_password_on_wake`, `tokenizer`,
/// `session.timeout`, and the colon form
/// `startup.entry:foo.desktop` (no judged name before the
/// colon) all remain valid rows.
fn credential_shaped_row(row: &str) -> bool {
    let Some((before, value)) = row.split_once(':') else {
        return false;
    };
    if value.is_empty() {
        return false;
    }
    let decoded = crate::settings_change_history::decode_credential_escapes(before);
    let components: Vec<String> = decoded
        .split(['-', '_', '.'])
        .map(|part| part.to_ascii_lowercase())
        .collect();
    crate::settings_change_history::credential_name_judgement(&components)
}

fn valid_row_id(row: &str) -> bool {
    // Byte length judged first: a valid row is pure ASCII, so
    // a flood row refuses without being scanned or cloned.
    !row.is_empty()
        && row.len() <= MAX_ROW_ID_CHARS
        && has_visible_alphanumeric(row)
        && row
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        && !row.starts_with(['.', ':'])
        && !row.ends_with(['.', ':'])
        && !row.contains("..")
        && !row.contains("::")
        && !credential_shaped_row(row)
}

impl SettingsDeepLink {
    /// Canonical serializer: bounded, injection-proof, and
    /// re-parsing. The slug is re-derived from the category
    /// (proof21: pub fields let a forged link mint a URI with
    /// extra segments/lines), and a row is carried only when
    /// the minted URI re-parses to exactly this category and
    /// row — a forged cross-category, case-variant,
    /// credential-shaped, or normalization-shifting row
    /// (`ext.display`, which would re-parse as its header) is
    /// dropped to the category URI rather than minted into a
    /// link that lands somewhere else. Benign links round-trip
    /// byte-exactly.
    pub fn to_uri(&self) -> String {
        let slug = category_slug(self.category);
        if let Some(row) = &self.row {
            if valid_row_id(row) {
                let uri = format!("crabby-settings://{slug}/{row}");
                let exact = parse_settings_deeplink(&uri).is_ok_and(|back| {
                    back.category == self.category && back.row.as_deref() == Some(row.as_str())
                });
                if exact {
                    return uri;
                }
            }
        }
        format!("crabby-settings://{slug}")
    }
}

/// Resolve a page head that is not a category slug/alias: an
/// extension-module slug or a core page id. Returns the host
/// category and the row to focus when the link names no row
/// (the module header, or the page id itself for sibling /
/// locked pages with no extension section).
fn resolve_module_or_core_page(head: &str) -> Option<(Category, Option<String>)> {
    if let Some(page) = settings_core::page_by_id(head) {
        let row = match page.ext_module {
            Some(module) => format!("ext.{module}.__header"),
            None => page.id.to_string(),
        };
        return Some((page.category, Some(row)));
    }
    if let Some(page) = settings_registry::page_for_module(head) {
        return Some((page.category, Some(format!("ext.{}.__header", page.module))));
    }
    None
}

/// Whether a non-ASCII/decorated head folds (case, separator,
/// fullwidth, circled, combining, invisible, confusable, or
/// accented spelling) to a known page/module/core identity.
/// Judgement only: a folded imitation is refused by name, it
/// never grants the page it imitates. The head is already
/// bounded by the link cap; the tables are static.
fn folded_known_page(page_raw: &str) -> bool {
    let Some(folded) = fold_identity_key(page_raw, 32) else {
        return false;
    };
    if folded.is_empty() {
        return false;
    }
    PAGE_ALIASES
        .iter()
        .map(|(name, _)| *name)
        .chain(LEGACY_PAGE_ALIASES.iter().map(|(name, _)| *name))
        .chain(settings_registry::PAGES.iter().map(|p| p.module))
        .chain(settings_core::CORE_PAGES.iter().map(|p| p.id))
        .any(|known| fold_identity_key(known, 32).as_deref() == Some(folded.as_str()))
}

/// Parse a settings deep link in any spelling the shell,
/// registry, or agent search emits:
///
/// - `crabby-settings://<page>[/<row>]` (canonical)
/// - `settings://<category>/<row>` (registry / agent search)
/// - `settings:<slug>` (search item id) and bare slugs
/// - extension-module slugs (`notifications`, `search`,
///   `multitasking`, `config_editor`, ...) with or without a
///   row (`settings://notifications/notifications.dnd`)
/// - core page ids (`system.display`, also as
///   `settings://system.display`)
/// - row ids containing `:` (`startup.entry:foo.desktop`)
pub fn parse_settings_deeplink(raw: &str) -> Result<SettingsDeepLink, String> {
    // Judge before scan/clone: a valid link is at most
    // MAX_DEEPLINK_CHARS chars (4 bytes each at most), so a
    // longer byte string refuses by length alone and a flood
    // is never walked, trimmed, or lower-cased into a clone.
    if raw.is_empty() {
        return Err("empty settings link".into());
    }
    if raw.len() > MAX_DEEPLINK_CHARS.saturating_mul(4)
        || raw.chars().take(MAX_DEEPLINK_CHARS + 1).count() > MAX_DEEPLINK_CHARS
    {
        return Err(format!(
            "settings link longer than {MAX_DEEPLINK_CHARS} chars"
        ));
    }
    // No trimming grant: padded, whitespace/control-bearing, or
    // invisible-padded links refuse rather than resolve to the
    // page they imitate. The whole Cf/default-ignorable class
    // (incl. U+115F/U+1160/U+3164/U+FFA0, Braille blank, and
    // the whole Tags block) is judged here, in either position,
    // so invisible padding cannot shield a folded spelling.
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_invisible_char(c))
    {
        return Err("settings link contains whitespace or control characters".into());
    }
    let text = raw;
    // Scheme is case-insensitive (URI rule) and both spellings
    // in circulation resolve: `crabby-settings://` (search
    // catalog / CLI) and `settings://` (the registry's
    // `deep_link` form the shell status line and agent verbs
    // emit), plus the bare `settings:<slug>` item id. Without
    // this a link the shell itself printed was rejected by
    // `--open-settings`. The match is exact ASCII (folded,
    // fullwidth, circled, confusable, or combining-mark scheme
    // spellings refuse below as unknown pages) and clone-free.
    let rest = ["crabby-settings://", "settings://", "settings:"]
        .iter()
        .find(|scheme| {
            text.get(..scheme.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
        })
        .map(|scheme| &text[scheme.len()..])
        .unwrap_or(text);
    // Query/fragment/userinfo/percent-encoding/assignment
    // material is never part of a deep link; refusing it here
    // also keeps credential-shaped values out of every error.
    if rest.contains(['?', '#', '\\', '@', '%', '=', '&', ';']) {
        return Err("settings link must be crabby-settings://<page>[/<row>]".into());
    }
    let mut parts = rest.split('/');
    let page_raw = parts.next().unwrap_or("");
    let row = parts.next();
    if parts.next().is_some() {
        return Err("settings link has too many path segments".into());
    }
    if page_raw.is_empty() {
        return Err("settings link names no page".into());
    }
    // Page heads are identifiers, not display text, and only
    // exact ASCII spellings grant: a folded/decorated head
    // (fullwidth, circled, confusable, accented, combining-mark,
    // or separator-respelled) refuses rather than resolving to
    // the page it imitates, even when its folded identity is a
    // known page. The refusal echoes only a bounded, redacted
    // render, never the raw head.
    if !has_visible_alphanumeric(page_raw)
        || !page_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        if folded_known_page(page_raw) {
            return Err(format!(
                "folded settings page spelling refused '{}'",
                bounded_echo(page_raw)
            ));
        }
        return Err(format!(
            "unknown settings page '{}'",
            bounded_echo(page_raw)
        ));
    }
    // Module slugs and core page ids are lower-case, so
    // `SETTINGS://Display`, `Multitasking` and `System.Display`
    // must land where their lower-case spellings do instead of
    // resolving the category (via the alias table) but losing
    // the module-header focus, or failing outright for
    // module/core heads. ASCII case is the one documented fold
    // for heads. Row ids keep their case: they can carry file
    // names. The clone is of an already-bounded ASCII head.
    let page_owned = page_raw.to_ascii_lowercase();
    let page = page_owned.as_str();
    // A bare extension row id (`ext.<module>.<row>`, the form
    // search hits carry) resolves through its module. The
    // prefix and module segment must be exact lower-case and
    // the row remainder keeps its exact case: a case variant
    // (`EXT.notifications.dnd`, `ext.notifications.DND`) is
    // not that row and refuses, exactly as the row-segment
    // form does, instead of being lower-cased into a grant.
    if row.is_none() && page.starts_with("ext.") {
        if let Some(category) = settings_registry::category_for_ext_id(page) {
            let module_exact = page_raw.strip_prefix("ext.").is_some_and(|rest| {
                rest.split('.').next().is_some_and(|module| {
                    !module.is_empty()
                        && module
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
            });
            if !module_exact
                || !valid_row_id(page_raw)
                || case_variant_known_row(page_raw, category)
            {
                return Err("invalid settings row id in link".into());
            }
            // `ext.<module>` alone means the module header.
            let row_id = if page_raw.matches('.').count() == 1 {
                format!("{page_raw}.__header")
            } else {
                page_raw.to_string()
            };
            if !valid_row_id(&row_id) {
                return Err("invalid settings row id in link".into());
            }
            return Ok(SettingsDeepLink {
                category,
                slug: category_slug(category),
                row: Some(row_id),
            });
        }
    }
    let (category, default_row) = match category_for_slug(page) {
        // Canonical category slugs name the category alone;
        // alias/module slugs that are also extension modules
        // (notifications, search, apps, accounts, devices...)
        // focus that module's header so the link lands on the
        // section it named, not the top of the category.
        Some(category) => {
            let default_row = if category_slug(category) == page {
                None
            } else {
                settings_registry::page_for_module(page)
                    .filter(|p| p.category == category)
                    .map(|p| format!("ext.{}.__header", p.module))
            };
            (category, default_row)
        }
        None => resolve_module_or_core_page(page).ok_or_else(|| {
            if folded_known_page(page_raw) {
                format!(
                    "folded settings page spelling refused '{}'",
                    bounded_echo(page_raw)
                )
            } else {
                format!("unknown settings page '{}'", bounded_echo(page_raw))
            }
        })?,
    };
    let row = match row {
        None => default_row,
        Some(r) if valid_row_id(r) => {
            // `settings://<module>/<native-row>` and the
            // pages-listing form `settings://<cat>/ext.<module>`
            // normalize to the full registry row id.
            // A case variant of the ext. prefix is not a
            // native row either (proof19).
            if r.split('.')
                .next()
                .is_some_and(|seg| seg.eq_ignore_ascii_case("ext") && seg != "ext")
            {
                return Err("settings row belongs to a different category".into());
            }
            // A case variant of a known module/core row is
            // not that row (proof25): the UI row id is the
            // exact spelling, so focus would silently miss.
            if case_variant_known_row(r, category) {
                return Err("settings row belongs to a different category".into());
            }
            if let Some(module) = r.strip_prefix("ext.") {
                // An ext row must name a known module hosted in
                // this link's category (proof14: a display link
                // carrying ext.notifications.* landed on the
                // wrong category, and ext.unknownmodule was
                // accepted as a row).
                let module = module.split('.').next().unwrap_or("");
                // Hosted = registry page in this category, or a
                // core page in this category naming the module
                // (apps.startup hosts ext.apps under Startup).
                let hosted = settings_registry::PAGES
                    .iter()
                    .any(|p| p.module == module && p.category == category)
                    || settings_core::CORE_PAGES
                        .iter()
                        .any(|p| p.ext_module == Some(module) && p.category == category);
                match hosted.then_some(()) {
                    Some(()) => {
                        if r.matches('.').count() == 1 {
                            Some(format!("ext.{module}.__header"))
                        } else {
                            Some(r.to_string())
                        }
                    }
                    _ => return Err("settings row belongs to a different category".into()),
                }
            } else if native_row_crosses_category(r, category) {
                // Bare native row (`notifications.dnd`) naming a
                // module hosted in another category: refuse,
                // exactly as the `ext.*` form does, instead of
                // landing the row on the wrong page (or, under a
                // module head, re-homing it under that module).
                // Unknown prefixes stay plausible rows and parse.
                return Err("settings row belongs to a different category".into());
            } else if settings_registry::page_for_module(page).is_some()
                && category_slug(category) != page
                && !r.starts_with("ext.")
            {
                Some(format!("ext.{page}.{r}"))
            } else {
                Some(r.to_string())
            }
        }
        Some(_) => return Err("invalid settings row id in link".into()),
    };
    // Normalization can lengthen a row (`notifications/<row>`
    // becomes `ext.notifications.<row>`). Re-validate the final
    // form so every accepted link round-trips through `to_uri`:
    // previously a 96-char row under a module head produced a
    // canonical URI that this same parser then rejected.
    if let Some(r) = &row {
        if !valid_row_id(r) {
            return Err("invalid settings row id in link".into());
        }
    }
    Ok(SettingsDeepLink {
        category,
        slug: category_slug(category),
        row,
    })
}

/// Whether `row` is a case variant (not the exact spelling)
/// of a known module prefix or core page id (proof25).
fn case_variant_known_row(row: &str, category: Category) -> bool {
    // Known setting ids in this category, bare or ext.-prefixed.
    let bare = row.strip_prefix("ext.").unwrap_or(row);
    if crate::settings::category_setting_ids(category)
        .iter()
        .any(|id| id.eq_ignore_ascii_case(bare) && *id != bare)
    {
        return true;
    }
    if settings_core::CORE_PAGES
        .iter()
        .any(|p| p.id.eq_ignore_ascii_case(row) && p.id != row)
    {
        return true;
    }
    let Some((prefix, _)) = row.split_once('.') else {
        return false;
    };
    // ext.<module>.<row>: the module segment must be exact.
    let module_seg = if prefix == "ext" {
        row.split('.').nth(1).unwrap_or("")
    } else {
        prefix
    };
    settings_registry::PAGES
        .iter()
        .any(|p| p.module.eq_ignore_ascii_case(module_seg) && p.module != module_seg)
        || settings_core::CORE_PAGES.iter().any(|p| {
            p.ext_module
                .is_some_and(|m| m.eq_ignore_ascii_case(module_seg) && m != module_seg)
        })
}

/// Whether a bare native row id (`<module>.<row>`) names a
/// known module that is not hosted in `category`. Hosted =
/// a registry page in this category, or a core page in this
/// category naming the module as its extension (the same
/// rule the `ext.*` branch applies). A prefix that names no
/// known module is an unknown-but-plausible row, not a
/// cross-category one.
fn native_row_crosses_category(row: &str, category: Category) -> bool {
    // An exact core page id is hosted by that page's category
    // even when its prefix names a module hosted elsewhere
    // (`devices.printers` is the Printers page; the devices
    // module lives under Bluetooth).
    if let Some(page) = settings_core::CORE_PAGES
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(row))
    {
        return page.category != category;
    }
    let Some((prefix, _)) = row.split_once('.') else {
        return false;
    };
    let known = settings_registry::PAGES
        .iter()
        .any(|p| p.module.eq_ignore_ascii_case(prefix))
        || settings_core::CORE_PAGES
            .iter()
            .any(|p| p.ext_module.is_some_and(|m| m.eq_ignore_ascii_case(prefix)));
    if !known {
        return false;
    }
    let hosted = settings_registry::PAGES
        .iter()
        .any(|p| p.module.eq_ignore_ascii_case(prefix) && p.category == category)
        || settings_core::CORE_PAGES.iter().any(|p| {
            p.ext_module.is_some_and(|m| m.eq_ignore_ascii_case(prefix)) && p.category == category
        });
    !hosted
}

/// All canonical links, for help text and catalog checks.
pub fn all_deeplinks() -> Vec<String> {
    Category::ALL
        .iter()
        .map(|c| format!("crabby-settings://{}", category_slug(*c)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_links_round_trip() {
        assert_eq!(all_deeplinks().len(), 16);
        for cat in Category::ALL {
            let link =
                parse_settings_deeplink(&format!("crabby-settings://{}", category_slug(cat)))
                    .unwrap();
            assert_eq!(link.category, cat);
            assert_eq!(
                link.to_uri(),
                format!("crabby-settings://{}", category_slug(cat))
            );
        }
    }

    #[test]
    fn search_catalog_slugs_all_resolve() {
        // Every slug Crabby Search's settings catalog emits.
        for slug in [
            "appearance",
            "wallpaper",
            "display",
            "network",
            "bluetooth",
            "sound",
            "notifications",
            "privacy",
            "accounts",
            "accessibility",
            "keyboard",
            "search",
            "about",
            "power",
            "storage",
            "printers",
            "default-apps",
            "startup",
            "gaming",
            "time-language",
            "update",
        ] {
            let link = parse_settings_deeplink(&format!("settings:{slug}"))
                .unwrap_or_else(|e| panic!("{slug}: {e}"));
            assert!(link.to_uri().starts_with("crabby-settings://"));
        }
        assert_eq!(
            parse_settings_deeplink("crabby-settings://appearance")
                .unwrap()
                .category,
            Category::Personalization
        );
        assert_eq!(
            parse_settings_deeplink("wifi").unwrap().category,
            Category::Network
        );
    }

    #[test]
    fn row_focus_and_hostile_input() {
        let link = parse_settings_deeplink("crabby-settings://display/night-light").unwrap();
        assert_eq!(link.row.as_deref(), Some("night-light"));
        assert_eq!(link.to_uri(), "crabby-settings://display/night-light");
        for bad in [
            "",
            "crabby-settings://",
            "crabby-settings://nope",
            "crabby-settings://display/a/b",
            "crabby-settings://display/../etc",
            "crabby-settings://display?x=1",
            "crabby-settings://display#frag",
            "crabby-settings://dis play",
            "https://example.com/display",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad:?} must fail");
        }
        assert!(parse_settings_deeplink(&"x".repeat(300)).is_err());
    }

    #[test]
    fn registry_and_uppercase_schemes_resolve() {
        // The registry's deep_link form and URI case-insensitive
        // schemes must land on the same page as the canonical
        // crabby-settings:// form.
        for link in [
            "settings://display/display.brightness",
            "SETTINGS://Display/display.brightness",
            "Crabby-Settings://display/display.brightness",
            "settings:display",
        ] {
            let parsed = parse_settings_deeplink(link).unwrap_or_else(|e| panic!("{link}: {e}"));
            assert_eq!(parsed.category, Category::Display, "{link}");
        }
        assert_eq!(
            parse_settings_deeplink("settings://display/display.brightness")
                .unwrap()
                .row
                .as_deref(),
            Some("display.brightness")
        );
        for bad in [
            "settings://display/.hidden",
            "settings://display/trail.",
            "settings://display/a..b",
            "settings://display/%2e%2e",
            "crabby-settings://display\\brightness",
            "crabby-settings://display@evil",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad:?} must fail");
        }
    }

    #[test]
    fn chunk3_registry_and_agent_spellings_round_trip() {
        // settings://<category>/<row> as the registry and agent
        // search emit it, including colon row ids.
        let link = parse_settings_deeplink("settings://display/display.brightness").unwrap();
        assert_eq!(link.category, Category::Display);
        assert_eq!(link.row.as_deref(), Some("display.brightness"));
        let link = parse_settings_deeplink("settings://startup/startup.entry:foo.desktop").unwrap();
        assert_eq!(link.category, Category::Startup);
        assert_eq!(link.row.as_deref(), Some("startup.entry:foo.desktop"));
        // Round-trip: canonical URI parses back to the same link.
        for raw in [
            "settings://display/ext.display.__header",
            "crabby-settings://sound/ext.notifications.__header",
            "settings://startup/startup.entry:foo.desktop",
        ] {
            let link = parse_settings_deeplink(raw).unwrap();
            assert_eq!(
                parse_settings_deeplink(&link.to_uri()).unwrap(),
                link,
                "{raw}"
            );
        }
        // Every registry deep link parses and lands on its own
        // category (the unification invariant).
        for page in settings_registry::PAGES {
            let raw = settings_registry::deep_link(
                page.category,
                &format!("ext.{}.__header", page.module),
            );
            let link = parse_settings_deeplink(&raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            assert_eq!(link.category, page.category, "{raw}");
            assert_eq!(
                link.row.as_deref(),
                Some(format!("ext.{}.__header", page.module).as_str()),
                "{raw}"
            );
        }
        // Every core page deep link parses to its host category.
        for page in settings_core::CORE_PAGES {
            let raw = settings_core::deep_link(page);
            let link = parse_settings_deeplink(&raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            assert_eq!(link.category, page.category, "{raw}");
        }
    }

    #[test]
    fn chunk3_module_slugs_core_ids_and_alias_agreement() {
        // Aliases agree with registry hosting.
        let n = parse_settings_deeplink("notifications").unwrap();
        assert_eq!(n.category, Category::Sound);
        assert_eq!(n.row.as_deref(), Some("ext.notifications.__header"));
        let s = parse_settings_deeplink("settings://search").unwrap();
        assert_eq!(s.category, Category::Startup);
        assert_eq!(s.row.as_deref(), Some("ext.search.__header"));
        // Extension-module slugs, bare and with a native row.
        let m = parse_settings_deeplink("multitasking").unwrap();
        assert_eq!(m.category, Category::Personalization);
        assert_eq!(m.row.as_deref(), Some("ext.multitasking.__header"));
        let m = parse_settings_deeplink("settings://notifications/notifications.dnd").unwrap();
        assert_eq!(m.category, Category::Sound);
        assert_eq!(
            m.row.as_deref(),
            Some("ext.notifications.notifications.dnd")
        );
        let c = parse_settings_deeplink("config_editor").unwrap();
        assert_eq!(c.category, Category::Update);
        // Core page ids, bare and in URI form.
        for raw in [
            "system.display",
            "settings://system.display",
            "crabby-settings://system.display",
        ] {
            let link = parse_settings_deeplink(raw).unwrap();
            assert_eq!(link.category, Category::Display, "{raw}");
            assert_eq!(link.row.as_deref(), Some("ext.display.__header"), "{raw}");
        }
        let sib = parse_settings_deeplink("devices.device-manager").unwrap();
        assert_eq!(sib.category, Category::Bluetooth);
        assert_eq!(sib.row.as_deref(), Some("devices.device-manager"));
        // Bare ext row id and module-only ext form.
        let e = parse_settings_deeplink("ext.privacy_security.privacy.location").unwrap();
        assert_eq!(e.category, Category::Privacy);
        let e = parse_settings_deeplink("settings://display/ext.display").unwrap();
        assert_eq!(e.row.as_deref(), Some("ext.display.__header"));
        // Hostile row ids still refused.
        for bad in [
            "settings://display/:evil",
            "settings://display/evil:",
            "settings://display/a::b",
            "settings://display/..",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn case_insensitive_heads_and_round_trip_row_bound() {
        // Module/core heads resolve in any case, with focus.
        let m = parse_settings_deeplink("MULTITASKING").unwrap();
        assert_eq!(m.row.as_deref(), Some("ext.multitasking.__header"));
        let c = parse_settings_deeplink("settings://System.Display").unwrap();
        assert_eq!(c.category, Category::Display);
        let d = parse_settings_deeplink("SETTINGS://DISPLAY").unwrap();
        assert_eq!(d.category, Category::Display);
        assert_eq!(d.row, None);
        // A row that only exceeds the bound after module
        // normalization is rejected up front, so every accepted
        // link round-trips through to_uri.
        let long_row = "a".repeat(MAX_ROW_ID_CHARS);
        assert!(parse_settings_deeplink(&format!("settings://notifications/{long_row}")).is_err());
        let ok_row = "a".repeat(MAX_ROW_ID_CHARS - "ext.notifications.".len());
        let link = parse_settings_deeplink(&format!("settings://notifications/{ok_row}")).unwrap();
        assert_eq!(parse_settings_deeplink(&link.to_uri()).unwrap(), link);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_ext_row_must_belong_to_link_category() {
        for link in [
            "crabby-settings://display/ext.notifications.dnd",
            "crabby-settings://display/ext.unknownmodule.dnd",
            "crabby-settings://display/ext.unknownmodule",
        ] {
            assert!(
                parse_settings_deeplink(link).is_err(),
                "{link} accepted: {:?}",
                parse_settings_deeplink(link)
            );
        }
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_cross_category_native_rows_refused() {
        // Positive control: notifications is hosted under Sound
        // in the registry, so its native row resolves there.
        let ok = parse_settings_deeplink("settings://sound/notifications.dnd")
            .expect("hosted native row must parse");
        assert_eq!(ok.category, Category::Sound);
        // Native rows naming a module hosted in another
        // category must not land on the wrong page (the ext.*
        // form already refuses this; the bare form must too).
        for link in [
            "crabby-settings://display/notifications.dnd",
            "settings://notifications/display.brightness",
        ] {
            assert!(
                parse_settings_deeplink(link).is_err(),
                "{link} accepted: {:?}",
                parse_settings_deeplink(link)
            );
        }
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_deeplink_ext_case_variant_does_not_cross_category() {
        // Lowercase ext.notifications.* on Display is
        // refused; the EXT. case variant landed the row on
        // the wrong category.
        assert!(
            parse_settings_deeplink("settings://display/EXT.notifications.dnd").is_err(),
            "EXT. row crossed category"
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_forged_link_to_uri_cannot_inject_segments() {
        let forged = SettingsDeepLink {
            category: Category::Display,
            slug: "display/../../privacy",
            row: Some("x\nsettings://privacy".into()),
        };
        let uri = forged.to_uri();
        let back = parse_settings_deeplink(&uri);
        assert!(
            back.is_err() || back.unwrap().category == Category::Display,
            "forged link URI re-parsed to another page: {uri:?}"
        );
        assert!(!uri.contains('\n'), "forged row injected a line: {uri:?}");
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_case_variant_known_row_refused() {
        assert!(parse_settings_deeplink("settings://sound/Notifications.DND").is_err());
        assert!(parse_settings_deeplink("crabby-settings://sound/ext.notifications.DND").is_err());
        assert!(parse_settings_deeplink("settings://notifications/Notifications.DND").is_err());
        // Exact spellings still parse.
        assert!(
            parse_settings_deeplink("settings://sound/notifications.dnd").is_ok()
                || parse_settings_deeplink("settings://notifications/notifications.dnd").is_ok()
        );
    }
}

#[cfg(test)]
mod hardened_tests {
    use super::*;

    #[test]
    fn invisible_class_is_complete() {
        // Whole Cf class, default-ignorables, alphanumeric
        // fillers, Braille blank, and the whole Tags block.
        for c in [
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
            '\u{1bca3}',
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
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            assert!(is_invisible_char(c), "U+{:04X} must be invisible", c as u32);
        }
        assert!(!is_invisible_char('a'));
        assert!(!is_invisible_char('-'));
        // Identity judgement: invisible-only and
        // punctuation-only are not identities.
        assert!(!has_visible_alphanumeric("\u{200b}\u{115f}\u{2800}"));
        assert!(!has_visible_alphanumeric("---___..."));
        assert!(has_visible_alphanumeric("---a"));
    }

    #[test]
    fn padded_invisible_and_folded_heads_refuse_both_orders() {
        // Padding in either position, around slug or scheme.
        for bad in [
            " display",
            "display ",
            "\tdisplay",
            "display\n",
            " settings://display",
            "settings://display ",
            "settings:// display",
            "settings://display/ night-light",
            "settings://display/night-light ",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad:?} granted");
            assert_eq!(category_for_slug(bad), None, "{bad:?}");
        }
        // Invisible padding at head, tail, and middle, for a
        // sample of every invisible subclass: it cannot shield
        // or respell the page it decorates.
        for c in [
            '\u{200b}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{e0041}',
            '\u{fe0f}',
            '\u{00ad}',
            '\u{2060}',
            '\u{180e}',
        ] {
            for bad in [
                format!("{c}display"),
                format!("display{c}"),
                format!("disp{c}lay"),
                format!("settings://{c}display"),
                format!("settings{c}://display"),
                format!("settings://display/night{c}-light"),
            ] {
                assert!(parse_settings_deeplink(&bad).is_err(), "{bad:?} granted");
            }
            assert_eq!(category_for_slug(&format!("{c}display")), None);
            assert_eq!(category_for_slug(&format!("display{c}")), None);
        }
        // Folded spellings of known pages refuse rather than
        // grant: fullwidth, circled, confusable, accented,
        // combining-mark, separator-respelled, decorated.
        for bad in [
            "\u{ff44}\u{ff49}\u{ff53}\u{ff50}\u{ff4c}\u{ff41}\u{ff59}",
            "\u{24b9}\u{24be}\u{24c8}\u{24c5}\u{24c1}\u{24b6}\u{24ce}",
            "displ\u{0430}y",
            "d\u{00ed}splay",
            "di\u{0301}splay",
            "default_apps",
            "wi_fi",
            "config-editor",
            "d.i.s.p.l.a.y",
            "display!",
            "display.",
            "-display",
            "display-",
            "settings://default_apps",
            "\u{ff53}ettings://display",
            "settings\u{ff1a}//display",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad:?} granted");
        }
        // Benign exact twins: documented ASCII case fold, exact
        // aliases (incl. legacy exact spellings), module slug
        // with its exact underscore, core page id.
        assert_eq!(category_for_slug("Display"), Some(Category::Display));
        assert_eq!(category_for_slug("DISPLAY"), Some(Category::Display));
        assert_eq!(category_for_slug("wi-fi"), Some(Category::Network));
        assert_eq!(category_for_slug("windowsupdate"), Some(Category::Update));
        assert_eq!(
            parse_settings_deeplink("config_editor").unwrap().category,
            Category::Update
        );
        assert_eq!(
            parse_settings_deeplink("system.display").unwrap().category,
            Category::Display
        );
        assert_eq!(
            parse_settings_deeplink("time_language").unwrap().category,
            Category::TimeLanguage
        );
    }

    #[test]
    fn credential_shaped_rows_and_errors_never_echo() {
        for bad in [
            "settings://display/password:hunter2",
            "settings://display/token:abc123",
            "settings://display/api-key:abc123",
            "settings://display/api_key:abc123",
            "settings://users/accounts.password:hunter2",
            "settings://display/Password:Hunter2",
            "password:hunter2",
            "settings://display/password=hunter2",
            "settings://display/password%3Dhunter2",
            "settings://display?password=hunter2",
            "settings://user:hunter2@display",
            "password=hunter2",
            "settings://display/pin:hunter2",
            "settings://display/pass:hunter2",
            "settings://display/pwd:hunter2",
            "settings://display/auth:hunter2",
            "settings://display/session:hunter2",
            "settings://display/session-id:hunter2",
            "settings://display/sessionid:hunter2",
            "settings://display/cookie:hunter2",
            "settings://display/passwords:hunter2",
            "settings://display/pass2:hunter2",
            "settings://display/verification-code:hunter2",
            "settings://display/seed-phrase:hunter2",
            "settings://display/mnemonic:hunter2",
            "settings://display/2fa:hunter2",
            "settings://display/ssh-key:hunter2",
            "settings://display/key-store:hunter2",
            "settings://display/userpwd:hunter2",
            "settings://display/basic:hunter2",
        ] {
            let err = parse_settings_deeplink(bad).unwrap_err();
            assert!(!err.contains("hunter2"), "{bad:?} leaked: {err}");
            assert!(!err.contains("abc123"), "{bad:?} leaked: {err}");
        }
        // The bare credential head is refused with the value
        // redacted in the bounded echo, not dropped silently.
        let err = parse_settings_deeplink("password:hunter2").unwrap_err();
        assert!(err.contains("[redacted]"), "{err}");
        // Benign twins stay exact.
        for (link, row) in [
            ("settings://users/password", "password"),
            (
                "settings://users/accounts.signin.password",
                "accounts.signin.password",
            ),
            (
                "settings://users/accounts.require_password_on_wake",
                "accounts.require_password_on_wake",
            ),
            ("settings://display/tokenizer", "tokenizer"),
            ("settings://display/secretary", "secretary"),
            (
                "settings://startup/startup.entry:foo.desktop",
                "startup.entry:foo.desktop",
            ),
            ("settings://display/keyboard.layout", "keyboard.layout"),
            ("settings://display/author.name", "author.name"),
            ("settings://display/session.timeout", "session.timeout"),
            ("settings://display/cookie.banner", "cookie.banner"),
            ("settings://display/auth.settings", "auth.settings"),
            ("settings://display/key.feature", "key.feature"),
            ("settings://display/pass.through", "pass.through"),
            ("settings://display/pin.drop", "pin.drop"),
        ] {
            let parsed = parse_settings_deeplink(link).unwrap();
            assert_eq!(parsed.row.as_deref(), Some(row), "{link}");
            assert_eq!(parse_settings_deeplink(&parsed.to_uri()).unwrap(), parsed);
        }
    }

    #[test]
    fn bounded_render_debug_display_and_flood_errors() {
        // Benign bounded text is exact; credential values redact
        // in every spelling, invisible-shielded in both orders.
        assert_eq!(bounded_echo("guest helper"), "guest helper");
        assert_eq!(bounded_echo("tokenizer"), "tokenizer");
        assert_eq!(bounded_echo("password"), "password");
        assert_eq!(bounded_echo("password=hunter2"), "password=[redacted]");
        assert_eq!(bounded_echo("token abc123"), "token [redacted]");
        for name in [
            "pin",
            "pass",
            "pwd",
            "auth",
            "session",
            "session-id",
            "cookie",
        ] {
            for echo in [format!("{name}=hunter2"), format!("{name} hunter2")] {
                let rendered = bounded_echo(&echo);
                assert!(
                    !rendered.contains("hunter2") && rendered.contains("[redacted]"),
                    "{echo:?} echoed: {rendered}"
                );
            }
        }
        for benign in [
            "keyboard.layout",
            "author.name",
            "secretary",
            "session timeout",
            "cookie banner",
            "auth settings",
            "key feature",
            "pass through",
            "pin drop",
            "require-password true",
        ] {
            assert_eq!(bounded_echo(benign), benign);
        }
        assert_eq!(
            bounded_render("https://alice:hunter2@example.invalid", 64),
            "https://alice:[redacted]@example.invalid"
        );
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
        // Malformed multibyte entity shield in rows and echo:
        // char-boundary judgement, never a panic; the row
        // refuses without echoing the value and the benign
        // shield twin echoes exact.
        for bad in [
            "settings://display/pass&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}:hunter2secret",
            "pass&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}:hunter2secret",
            "settings://display/pa&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}ss:hunter2secret",
        ] {
            let err = parse_settings_deeplink(bad).unwrap_err();
            assert!(!err.contains("hunter2secret"), "{bad:?} leaked: {err}");
        }
        for echo in [
            "pass&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=hunter2secret",
            "pa&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}ss hunter2secret",
        ] {
            let rendered = bounded_echo(echo);
            assert!(
                !rendered.contains("hunter2secret") && rendered.contains("[redacted]"),
                "{echo:?} echoed: {rendered}"
            );
        }
        assert_eq!(
            bounded_echo("passage&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=west"),
            "passage&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=west"
        );
        for shielded in [
            "pass\u{200b}word=hunter2",
            "password\u{200b}=hunter2",
            "\u{200b}password=hunter2",
            "password=hunter2\u{200b}",
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}hunter2",
        ] {
            let rendered = bounded_echo(shielded);
            assert!(!rendered.contains("hunter2"), "{shielded:?}: {rendered}");
        }
        // Flood renders head + true length + tail hash, bounded.
        let flood = "a".repeat(100_000);
        let rendered = bounded_echo(&flood);
        assert!(rendered.len() < 80, "{rendered}");
        assert!(rendered.contains("100000 bytes"), "{rendered}");
        // Flood link refuses by length; the error is bounded
        // and echoes none of the flood. An in-cap unknown page
        // echoes only its bounded render.
        let err = parse_settings_deeplink(&flood).unwrap_err();
        assert!(err.len() < 80 && !err.contains("aaaa"), "{err}");
        let err = parse_settings_deeplink(&"b".repeat(200)).unwrap_err();
        assert!(err.len() < 110, "{err}");
        assert!(err.contains("200 bytes"), "{err}");
        // Forged flood/credential state: Debug bounded and
        // redacted, Display/to_uri drop to the category URI.
        let forged = SettingsDeepLink {
            category: Category::Display,
            slug: Box::leak(format!("password=hunter2{}", "x".repeat(10_000)).into_boxed_str()),
            row: Some(format!("password:hunter2{}", "y".repeat(10_000))),
        };
        let debug = format!("{forged:?}");
        assert!(debug.len() < 260, "{debug}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert_eq!(forged.to_uri(), "crabby-settings://display");
        assert_eq!(forged.to_string(), "crabby-settings://display");
        // Benign Debug keeps the derived shape exactly.
        let benign = parse_settings_deeplink("settings://display/display.brightness").unwrap();
        assert_eq!(
            format!("{benign:?}"),
            "SettingsDeepLink { category: Display, slug: \"display\", \
             row: Some(\"display.brightness\") }"
        );
        assert_eq!(
            benign.to_string(),
            "crabby-settings://display/display.brightness"
        );
    }

    #[test]
    fn serializer_reparses_exactly_or_drops_the_row() {
        // Benign links round-trip byte-exactly, both spellings.
        for raw in [
            "crabby-settings://display",
            "crabby-settings://display/night-light",
            "settings://sound/ext.notifications.__header",
            "settings://startup/startup.entry:foo.desktop",
            "settings://users/accounts.signin.password",
        ] {
            let link = parse_settings_deeplink(raw).unwrap();
            let uri = link.to_uri();
            assert_eq!(parse_settings_deeplink(&uri).unwrap(), link, "{raw}");
        }
        // Forged rows that would re-parse elsewhere, to a
        // different row, or not at all are dropped, never
        // minted: cross-category in both orders, case variant,
        // normalization-shifting, credential-shaped, injected.
        for row in [
            "ext.notifications.dnd",
            "notifications.dnd",
            "EXT.display.brightness",
            "ext.display",
            "password:hunter2",
            "x\nsettings://privacy",
            "a/b",
            "---",
            "",
        ] {
            let forged = SettingsDeepLink {
                category: Category::Display,
                slug: "privacy",
                row: Some(row.to_string()),
            };
            assert_eq!(
                forged.to_uri(),
                "crabby-settings://display",
                "row {row:?} minted"
            );
        }
        let forged = SettingsDeepLink {
            category: Category::Sound,
            slug: "display",
            row: Some("ext.display.brightness".into()),
        };
        assert_eq!(forged.to_uri(), "crabby-settings://sound");
    }

    #[test]
    fn bare_ext_case_variants_and_duplicate_segments_refuse() {
        // Exact bare ext forms grant; case variants in any
        // segment refuse instead of lower-casing into a grant.
        let ok = parse_settings_deeplink("ext.notifications.dnd").unwrap();
        assert_eq!(ok.category, Category::Sound);
        assert_eq!(ok.row.as_deref(), Some("ext.notifications.dnd"));
        let ok = parse_settings_deeplink("ext.notifications").unwrap();
        assert_eq!(ok.row.as_deref(), Some("ext.notifications.__header"));
        for bad in [
            "EXT.notifications.dnd",
            "ext.Notifications.dnd",
            "ext.notifications.DND",
            "Ext.notifications.__header",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad} granted");
        }
        // Row case is preserved for benign file-name rows.
        let ok = parse_settings_deeplink("settings://startup/startup.entry:Foo.desktop").unwrap();
        assert_eq!(ok.row.as_deref(), Some("startup.entry:Foo.desktop"));
        // Duplicate/conflicting structure in both orders.
        for bad in [
            "settings://display/night-light/extra",
            "settings://settings://display",
            "crabby-settings://settings:display",
            "settings:settings:display",
            "settings://display//night-light",
            "settings:///display",
            "settings://display/",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad} granted");
        }
        // Punctuation-only identities refuse in page and row.
        for bad in [
            "---",
            "settings://---",
            "settings://display/---",
            "settings://display/___",
            "settings://display/...",
        ] {
            assert!(parse_settings_deeplink(bad).is_err(), "{bad} granted");
        }
    }

    #[test]
    fn numeric_extremes_and_backlog_are_pinned() {
        assert_eq!(bounded_render("abc", usize::MAX), "abc");
        let rendered = bounded_render("abcdef", 0);
        assert!(rendered.contains("6 bytes"), "{rendered}");
        assert_eq!(MAX_DEEPLINK_CHARS, 256);
        assert_eq!(MAX_ROW_ID_CHARS, 96);
        assert!(parse_settings_deeplink(&"a".repeat(MAX_DEEPLINK_CHARS + 1)).is_err());
        assert!(TESTING_BACKLOG_OWED.contains("real-hardware deep-link smoke"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
}

/// Additive deep-link batch digest, diff, and navigation
/// planners.
///
/// These planners resolve a batch of raw link spellings
/// through [`parse_settings_deeplink`] and only ever emit
/// counts, category slugs, and canonical URIs minted by
/// [`SettingsDeepLink::to_uri`]. A refused link contributes
/// a count and nothing else: its raw text — which may be
/// credential-shaped, invisible-padded, or a flood — is
/// never echoed, cloned into output, or sanitized into a
/// different identity. The input slice is truncated to
/// [`deeplink_digest_planners::MAX_SCANNED_LINKS`] entries
/// before any entry is parsed, each parse length-judges
/// before it scans, canonical forms are bounded by the
/// link cap, and membership judgement is hash-based, so
/// hostile input cannot force quadratic work.
pub mod deeplink_digest_planners {
    use std::collections::HashSet;

    use super::{category_slug, parse_settings_deeplink, Category, SettingsDeepLink};

    /// Most raw links scanned from any one batch.
    pub const MAX_SCANNED_LINKS: usize = 256;
    /// Most canonical URIs kept in any one diff sample.
    pub const MAX_DIFF_URIS: usize = 32;
    /// Most navigation steps ever planned.
    pub const MAX_NAVIGATION_STEPS: usize = 32;
    /// Most announcement lines ever planned.
    pub const MAX_ANNOUNCEMENT_LINES: usize = 8;

    fn capped<'a>(links: &'a [&'a str]) -> &'a [&'a str] {
        &links[..links.len().min(MAX_SCANNED_LINKS)]
    }

    fn category_index(category: Category) -> usize {
        Category::ALL
            .iter()
            .position(|known| *known == category)
            .unwrap_or(0)
    }

    /// Accepted links in input order, canonicalized. The
    /// refused count travels with them so callers never
    /// need the raw refused text.
    fn resolve_batch(links: &[&str]) -> (Vec<SettingsDeepLink>, usize) {
        let mut accepted = Vec::new();
        let mut refused = 0usize;
        for raw in capped(links) {
            match parse_settings_deeplink(raw) {
                Ok(link) => accepted.push(link),
                Err(_) => refused += 1,
            }
        }
        (accepted, refused)
    }

    /// Counts-only digest of one link batch. `distinct`
    /// counts distinct canonical URIs, so alias spellings
    /// of one target collapse; `truncated` records that
    /// the batch exceeded the scan cap, so the counts are
    /// a bounded prefix rather than the whole input.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct DeepLinkDigest {
        pub scanned: usize,
        pub accepted: usize,
        pub refused: usize,
        pub with_row: usize,
        pub distinct: usize,
        pub duplicate_targets: usize,
        pub categories_present: usize,
        pub category_counts: [usize; 16],
        pub truncated: bool,
    }

    impl DeepLinkDigest {
        /// Accepted count for one category.
        pub fn category_count(&self, category: Category) -> usize {
            self.category_counts[category_index(category)]
        }

        /// One counts-only line; no raw link is echoed.
        pub fn summary_line(&self) -> String {
            format!(
                "deeplinks scanned={} accepted={} refused={} \
                 with-row={} distinct={} duplicate-targets={} \
                 categories={} truncated={}",
                self.scanned,
                self.accepted,
                self.refused,
                self.with_row,
                self.distinct,
                self.duplicate_targets,
                self.categories_present,
                u8::from(self.truncated),
            )
        }
    }

    /// Digest a batch under the caps above.
    pub fn digest_deeplinks(links: &[&str]) -> DeepLinkDigest {
        let (accepted, refused) = resolve_batch(links);
        let mut digest = DeepLinkDigest {
            scanned: capped(links).len(),
            accepted: accepted.len(),
            refused,
            truncated: links.len() > MAX_SCANNED_LINKS,
            ..DeepLinkDigest::default()
        };
        let mut seen: HashSet<String> = HashSet::new();
        for link in &accepted {
            if link.row.is_some() {
                digest.with_row += 1;
            }
            digest.category_counts[category_index(link.category)] += 1;
            if !seen.insert(link.to_uri()) {
                digest.duplicate_targets += 1;
            }
        }
        digest.distinct = seen.len();
        digest.categories_present = digest
            .category_counts
            .iter()
            .filter(|count| **count > 0)
            .count();
        digest
    }

    /// One planned navigation step: canonical URI, category
    /// slug, and whether a row is focused. Nothing from
    /// the raw spelling survives into the plan.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct NavigationStep {
        pub uri: String,
        pub category: &'static str,
        pub focuses_row: bool,
    }

    /// A bounded navigation plan over one batch.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct NavigationPlan {
        pub steps: Vec<NavigationStep>,
        pub refused: usize,
        pub duplicates_skipped: usize,
        pub truncated: bool,
    }

    /// Plan navigation through a batch: accepted targets in
    /// first-seen order with duplicate canonical targets
    /// skipped and counted, refused links counted only.
    /// The step limit is capped before the plan is built,
    /// so a flood batch cannot materialize a flood plan.
    pub fn plan_navigation(links: &[&str], limit: usize) -> NavigationPlan {
        let limit = limit.min(MAX_NAVIGATION_STEPS);
        let (accepted, refused) = resolve_batch(links);
        let mut plan = NavigationPlan {
            refused,
            truncated: links.len() > MAX_SCANNED_LINKS,
            ..NavigationPlan::default()
        };
        let mut seen: HashSet<String> = HashSet::new();
        for link in &accepted {
            let uri = link.to_uri();
            if !seen.insert(uri.clone()) {
                plan.duplicates_skipped += 1;
                continue;
            }
            if plan.steps.len() >= limit {
                plan.truncated = true;
                continue;
            }
            plan.steps.push(NavigationStep {
                uri,
                category: category_slug(link.category),
                focuses_row: link.row.is_some(),
            });
        }
        plan
    }

    /// Canonical-target diff of two batches. Sample lists
    /// hold canonical URIs only, sorted and capped; the
    /// totals are exact within the scan caps. Refused
    /// links take no part beyond their counts, so a
    /// credential-shaped spelling can never appear in a
    /// sample.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct DeepLinkDiff {
        pub added: Vec<String>,
        pub removed: Vec<String>,
        pub added_total: usize,
        pub removed_total: usize,
        pub unchanged: usize,
        pub refused_before: usize,
        pub refused_after: usize,
    }

    impl DeepLinkDiff {
        pub fn is_empty(&self) -> bool {
            self.added_total == 0 && self.removed_total == 0
        }
    }

    fn canonical_set(links: &[&str]) -> (HashSet<String>, usize) {
        let (accepted, refused) = resolve_batch(links);
        (accepted.iter().map(|link| link.to_uri()).collect(), refused)
    }

    fn sample(uris: &HashSet<String>, other: &HashSet<String>) -> Vec<String> {
        let mut only: Vec<&String> = uris.difference(other).collect();
        only.sort();
        only.into_iter().take(MAX_DIFF_URIS).cloned().collect()
    }

    /// Diff the canonical targets of two batches.
    pub fn diff_deeplinks(before: &[&str], after: &[&str]) -> DeepLinkDiff {
        let (before_set, refused_before) = canonical_set(before);
        let (after_set, refused_after) = canonical_set(after);
        DeepLinkDiff {
            added_total: after_set.difference(&before_set).count(),
            removed_total: before_set.difference(&after_set).count(),
            unchanged: before_set.intersection(&after_set).count(),
            added: sample(&after_set, &before_set),
            removed: sample(&before_set, &after_set),
            refused_before,
            refused_after,
        }
    }

    /// Bounded announcement lines for a digest: the summary
    /// plus one line per condition a reviewer should see.
    /// Counts and fixed labels only.
    pub fn announcement_lines(digest: &DeepLinkDigest) -> Vec<String> {
        let mut lines = vec![digest.summary_line()];
        if digest.refused > 0 {
            lines.push(format!(
                "{} links were refused and not followed",
                digest.refused
            ));
        }
        if digest.duplicate_targets > 0 {
            lines.push(format!(
                "{} links repeated an earlier target",
                digest.duplicate_targets
            ));
        }
        if digest.truncated {
            lines.push("counts cover a bounded prefix of the input".into());
        }
        lines.truncate(MAX_ANNOUNCEMENT_LINES);
        lines
    }

    #[cfg(test)]
    mod tests {
        use super::super::Category;
        use super::*;

        #[test]
        fn digest_collapses_alias_spellings_to_canonical_targets() {
            let links = [
                "crabby-settings://display",
                "settings://display",
                "display",
                "settings://sound/notifications.dnd",
                "settings://display/password:hunter2",
                "not-a-page",
            ];
            let digest = digest_deeplinks(&links);
            assert_eq!(digest.scanned, 6);
            assert_eq!(digest.accepted, 4);
            assert_eq!(digest.refused, 2);
            assert_eq!(digest.with_row, 1);
            assert_eq!(digest.distinct, 2);
            assert_eq!(digest.duplicate_targets, 2);
            assert_eq!(digest.categories_present, 2);
            assert_eq!(digest.category_count(Category::Display), 3);
            assert_eq!(digest.category_count(Category::Sound), 1);
            assert!(!digest.truncated);
            let lines = announcement_lines(&digest);
            assert!(lines.len() <= MAX_ANNOUNCEMENT_LINES);
            assert!(!format!("{lines:?}").contains("hunter2"));
        }

        #[test]
        fn navigation_plan_and_diff_use_canonical_targets_only() {
            let before = [
                "crabby-settings://display",
                "settings://sound/notifications.dnd",
                "settings://privacy",
            ];
            let plan = plan_navigation(&before, usize::MAX);
            assert_eq!(plan.steps.len(), 3);
            assert_eq!(plan.steps[0].uri, "crabby-settings://display");
            assert_eq!(plan.steps[0].category, "display");
            assert!(!plan.steps[0].focuses_row);
            assert!(plan.steps[1].focuses_row);
            assert_eq!(plan.refused, 0);
            assert_eq!(plan_navigation(&before, 1).steps.len(), 1);
            assert!(plan_navigation(&before, 1).truncated);
            let after = [
                "display",
                "settings://users",
                "settings://display/token:abc123",
            ];
            let diff = diff_deeplinks(&before, &after);
            assert_eq!(diff.added, vec!["crabby-settings://users".to_string()]);
            assert_eq!(diff.removed_total, 2);
            assert_eq!(diff.unchanged, 1);
            assert_eq!(diff.refused_before, 0);
            assert_eq!(diff.refused_after, 1);
            assert!(!diff.is_empty());
            assert!(!format!("{diff:?}").contains("abc123"));
            assert!(diff_deeplinks(&before, &before).is_empty());
        }

        #[test]
        fn flood_batch_is_capped_and_refusals_never_echo() {
            let flood = "a".repeat(100_000);
            let mut links: Vec<&str> = vec![
                "crabby-settings://display",
                "settings://display/password:hunter2",
                flood.as_str(),
            ];
            for _ in 0..20_000 {
                links.push("crabby-settings://display");
            }
            let digest = digest_deeplinks(&links);
            assert_eq!(digest.scanned, MAX_SCANNED_LINKS);
            assert!(digest.truncated);
            assert_eq!(digest.accepted, MAX_SCANNED_LINKS - 2);
            assert_eq!(digest.refused, 2);
            assert_eq!(digest.distinct, 1);
            assert_eq!(digest.duplicate_targets, MAX_SCANNED_LINKS - 3);
            let summary = digest.summary_line();
            assert!(summary.len() < 200, "{summary}");
            assert!(!summary.contains("hunter2"));
            assert!(!format!("{:?}", announcement_lines(&digest)).contains("hunter2"));
            let plan = plan_navigation(&links, usize::MAX);
            assert_eq!(plan.steps.len(), 1);
            assert_eq!(plan.refused, 2);
            assert!(plan.truncated);
        }
    }
}
