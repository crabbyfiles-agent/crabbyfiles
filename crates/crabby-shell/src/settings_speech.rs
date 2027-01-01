//! Settings complete-OS depth: Speech Recognition —
//! profile model with no bundled engine.
//!
//! The classic Speech Recognition applet manages recognizer
//! profiles per language and microphone, microphone
//! calibration, and voice training, and toggles dictation
//! and voice commands. This module is the pure model:
//! profiles, calibration state as reported by the backend,
//! training progress, validation, and bounded text
//! serialization. It performs no I/O and contains no
//! recognition engine — the engine is supplied by the
//! backend and is absent by default, the microphone is
//! never probed here, and calibration or training state is
//! only ever what the backend reported, never invented.

pub const MAX_PROFILES: usize = 16;
pub const MAX_NAME_LEN: usize = 64;
/// Simple language tags only: `xx` or `xx-XX`.
pub const MAX_LANGUAGE_TAG_LEN: usize = 5;
pub const MAX_MICROPHONE_NAME_LEN: usize = 128;
pub const MAX_TRAINING_SESSIONS: u32 = 10_000;
pub const MAX_TRAINING_PROGRESS_PCT: u8 = 100;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;

/// Owed verification, named in every bundle report: real-hardware
/// speech smoke on Windows/macOS/Linux (recognizer profiles,
/// microphone calibration, dictation/voice commands, screen-reader
/// host legs). Owner: chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware speech smoke on Windows/macOS/Linux; owner chief/hardware";
const MAX_CONFIG_LINES: usize = 8192;
const MAX_CONFIG_LINE_BYTES: usize = 2048;
const MAX_CONFIG_ENTRIES: usize = 8192;
const MAX_LIST_SCAN: usize = 256;
/// A stored valid name is at most `MAX_NAME_LEN` bytes; case
/// folding contracts by at most ~3x and expands by at most ~1.5x,
/// so a query past this bound can never fold-match one. Judged
/// by length before any scan or clone.
const MAX_FOLDED_QUERY_BYTES: usize = MAX_NAME_LEN * 6;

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

/// Judge before clone: benign bounded text clones exactly;
/// hostile/flood text is stored only as its bounded render.
fn bounded_owned(text: &str) -> String {
    bounded_render(text, 64)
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalibrationState {
    NotCalibrated,
    Calibrated,
    NeedsRecalibration,
}

impl CalibrationState {
    pub fn slug(self) -> &'static str {
        match self {
            CalibrationState::NotCalibrated => "not-calibrated",
            CalibrationState::Calibrated => "calibrated",
            CalibrationState::NeedsRecalibration => "needs-recalibration",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            CalibrationState::NotCalibrated => "Not calibrated",
            CalibrationState::Calibrated => "Calibrated",
            CalibrationState::NeedsRecalibration => "Needs recalibration",
        }
    }
    pub fn from_slug(s: &str) -> Option<CalibrationState> {
        match s {
            "not-calibrated" => Some(CalibrationState::NotCalibrated),
            "calibrated" => Some(CalibrationState::Calibrated),
            "needs-recalibration" => Some(CalibrationState::NeedsRecalibration),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum SpeechError {
    InvalidName(String),
    InvalidLanguageTag(String),
    InvalidMicrophoneName(String),
    CalibrationWithoutMicrophone(String),
    InvalidTrainingProgress(u8),
    TooManyTrainingSessions(u32),
    DuplicateProfile(String),
    UnknownProfile(String),
    ProfilesFull,
    NoActiveProfile,
    ActiveProfileNotCalibrated(String),
    TextTooLong(usize),
}

impl fmt::Debug for SpeechError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpeechError::InvalidName(n) => f
                .debug_tuple("InvalidName")
                .field(&bounded_render(n, 64))
                .finish(),
            SpeechError::InvalidLanguageTag(t) => f
                .debug_tuple("InvalidLanguageTag")
                .field(&bounded_render(t, 64))
                .finish(),
            SpeechError::InvalidMicrophoneName(n) => f
                .debug_tuple("InvalidMicrophoneName")
                .field(&bounded_render(n, 64))
                .finish(),
            SpeechError::CalibrationWithoutMicrophone(n) => f
                .debug_tuple("CalibrationWithoutMicrophone")
                .field(&bounded_render(n, 64))
                .finish(),
            SpeechError::InvalidTrainingProgress(v) => {
                f.debug_tuple("InvalidTrainingProgress").field(v).finish()
            }
            SpeechError::TooManyTrainingSessions(v) => {
                f.debug_tuple("TooManyTrainingSessions").field(v).finish()
            }
            SpeechError::DuplicateProfile(n) => f
                .debug_tuple("DuplicateProfile")
                .field(&bounded_render(n, 64))
                .finish(),
            SpeechError::UnknownProfile(n) => f
                .debug_tuple("UnknownProfile")
                .field(&bounded_render(n, 64))
                .finish(),
            SpeechError::ProfilesFull => write!(f, "ProfilesFull"),
            SpeechError::NoActiveProfile => write!(f, "NoActiveProfile"),
            SpeechError::ActiveProfileNotCalibrated(n) => f
                .debug_tuple("ActiveProfileNotCalibrated")
                .field(&bounded_render(n, 64))
                .finish(),
            SpeechError::TextTooLong(n) => f.debug_tuple("TextTooLong").field(n).finish(),
        }
    }
}

impl std::fmt::Display for SpeechError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpeechError::InvalidName(n) => write!(
                f,
                "invalid speech profile name: {:?}",
                bounded_render(n, 64)
            ),
            SpeechError::InvalidLanguageTag(t) => {
                write!(
                    f,
                    "invalid language tag: {:?} (expected xx or xx-XX)",
                    bounded_render(t, 64)
                )
            }
            SpeechError::InvalidMicrophoneName(n) => {
                write!(f, "invalid microphone name: {:?}", bounded_render(n, 64))
            }
            SpeechError::CalibrationWithoutMicrophone(n) => {
                write!(
                    f,
                    "profile {} claims calibration without a microphone",
                    bounded_render(n, 64)
                )
            }
            SpeechError::InvalidTrainingProgress(p) => {
                write!(f, "invalid training progress: {p}% (0..=100)")
            }
            SpeechError::TooManyTrainingSessions(n) => {
                write!(f, "training sessions {n} exceed the model cap")
            }
            SpeechError::DuplicateProfile(n) => write!(
                f,
                "speech profile already exists: {}",
                bounded_render(n, 64)
            ),
            SpeechError::UnknownProfile(n) => {
                write!(f, "no such speech profile: {}", bounded_render(n, 64))
            }
            SpeechError::ProfilesFull => {
                write!(f, "speech settings hold at most {MAX_PROFILES} profiles")
            }
            SpeechError::NoActiveProfile => {
                write!(
                    f,
                    "speech recognition needs an active profile before it can be enabled"
                )
            }
            SpeechError::ActiveProfileNotCalibrated(n) => {
                write!(
                    f,
                    "active profile {} has no calibrated microphone",
                    bounded_render(n, 64)
                )
            }
            SpeechError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for SpeechError {}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !has_forbidden_text_char(name)
        && !name.contains(['=', ':'])
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && has_visible_alphanumeric(name)
}

/// Simple `xx` or `xx-XX` shape: a lowercase two-letter
/// language, optionally followed by an uppercase two-letter
/// region. The backend normalizes richer tags before
/// supplying them; the model does not guess at them.
fn valid_language_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    let language_ok =
        bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1].is_ascii_lowercase();
    match bytes.len() {
        2 => language_ok,
        5 => {
            language_ok
                && bytes[2] == b'-'
                && bytes[3].is_ascii_uppercase()
                && bytes[4].is_ascii_uppercase()
        }
        _ => false,
    }
}

fn valid_microphone_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MICROPHONE_NAME_LEN
        && !has_forbidden_text_char(name)
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && has_visible_alphanumeric(name)
}

#[derive(Clone, PartialEq, Eq)]
pub struct SpeechProfile {
    pub name: String,
    /// Simple language tag, `xx` or `xx-XX` (e.g. `en`,
    /// `en-US`).
    pub language_tag: String,
    /// Microphone the backend assigned to this profile;
    /// `None` until one is chosen.
    pub microphone_name: Option<String>,
    pub calibration: CalibrationState,
    pub training_sessions_completed: u32,
    /// 0..=100, as reported by the backend's training flow.
    pub training_progress_pct: u8,
}

impl fmt::Debug for SpeechProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpeechProfile")
            .field("name", &bounded_render(&self.name, 64))
            .field("language_tag", &bounded_render(&self.language_tag, 16))
            .field(
                "microphone_name",
                &self
                    .microphone_name
                    .as_deref()
                    .map(|m| bounded_render(m, 128)),
            )
            .field("calibration", &self.calibration)
            .field(
                "training_sessions_completed",
                &self.training_sessions_completed,
            )
            .field("training_progress_pct", &self.training_progress_pct)
            .finish()
    }
}

impl SpeechProfile {
    /// A new profile with no microphone, no calibration, and
    /// no training — the honest starting state.
    pub fn new(name: &str, language_tag: &str) -> Result<SpeechProfile, SpeechError> {
        // Judge before clone: a flood identity is refused from
        // its length/shape, never cloned into the model.
        if !valid_name(name) {
            return Err(SpeechError::InvalidName(bounded_owned(name)));
        }
        if language_tag.len() > MAX_LANGUAGE_TAG_LEN || !valid_language_tag(language_tag) {
            return Err(SpeechError::InvalidLanguageTag(bounded_owned(language_tag)));
        }
        let profile = SpeechProfile {
            name: name.to_string(),
            language_tag: language_tag.to_string(),
            microphone_name: None,
            calibration: CalibrationState::NotCalibrated,
            training_sessions_completed: 0,
            training_progress_pct: 0,
        };
        profile.validate()?;
        Ok(profile)
    }

    pub fn validate(&self) -> Result<(), SpeechError> {
        if !valid_name(&self.name) {
            return Err(SpeechError::InvalidName(bounded_owned(&self.name)));
        }
        if self.language_tag.len() > MAX_LANGUAGE_TAG_LEN || !valid_language_tag(&self.language_tag)
        {
            return Err(SpeechError::InvalidLanguageTag(bounded_owned(
                &self.language_tag,
            )));
        }
        if let Some(mic) = &self.microphone_name {
            if !valid_microphone_name(mic) {
                return Err(SpeechError::InvalidMicrophoneName(bounded_owned(mic)));
            }
        }
        // Calibration is a property of a real microphone the
        // backend measured; it cannot exist without one.
        if self.calibration != CalibrationState::NotCalibrated && self.microphone_name.is_none() {
            return Err(SpeechError::CalibrationWithoutMicrophone(bounded_owned(
                &self.name,
            )));
        }
        if self.training_sessions_completed > MAX_TRAINING_SESSIONS {
            return Err(SpeechError::TooManyTrainingSessions(
                self.training_sessions_completed,
            ));
        }
        if self.training_progress_pct > MAX_TRAINING_PROGRESS_PCT {
            return Err(SpeechError::InvalidTrainingProgress(
                self.training_progress_pct,
            ));
        }
        Ok(())
    }

    /// Whether this profile could drive recognition if the
    /// backend supplies an engine: a chosen microphone that
    /// the backend reports as calibrated.
    pub fn has_calibrated_microphone(&self) -> bool {
        // An empty/invalid microphone name (forged pub-field
        // state) is not a calibrated microphone, however the
        // calibration is labelled.
        // The whole profile must validate (proof25): a
        // calibrated label on an invalid profile is not ready.
        self.validate().is_ok()
            && self
                .microphone_name
                .as_deref()
                .is_some_and(valid_microphone_name)
            && self.calibration == CalibrationState::Calibrated
    }
}

/// Page preferences rendered as the Speech Recognition rows.
/// Dictation and voice commands are preferences that only
/// take effect while recognition is enabled and the backend
/// supplies an engine; both default off.
#[derive(Clone, PartialEq, Eq)]
pub struct SpeechSettings {
    pub enabled: bool,
    pub profiles: Vec<SpeechProfile>,
    pub active_profile: Option<String>,
    pub dictation_enabled: bool,
    pub voice_commands_enabled: bool,
    pub start_on_login: bool,
    pub push_to_talk: bool,
}

impl fmt::Debug for SpeechSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpeechSettings")
            .field("enabled", &self.enabled)
            .field(
                "profiles",
                &bounded_debug_items(&self.profiles, |p| format!("{p:?}")),
            )
            .field(
                "active_profile",
                &self
                    .active_profile
                    .as_deref()
                    .map(|a| bounded_render(a, 64)),
            )
            .field("dictation_enabled", &self.dictation_enabled)
            .field("voice_commands_enabled", &self.voice_commands_enabled)
            .field("start_on_login", &self.start_on_login)
            .field("push_to_talk", &self.push_to_talk)
            .finish()
    }
}

impl Default for SpeechSettings {
    fn default() -> Self {
        SpeechSettings {
            enabled: false,
            profiles: Vec::new(),
            active_profile: None,
            dictation_enabled: false,
            voice_commands_enabled: false,
            start_on_login: false,
            push_to_talk: true,
        }
    }
}

impl SpeechSettings {
    pub fn validate(&self) -> Result<(), SpeechError> {
        if self.profiles.len() > MAX_PROFILES {
            return Err(SpeechError::ProfilesFull);
        }
        // Single pass with a folded-name set (chief0211),
        // as in FamilySettings::validate: same validation
        // order, same first duplicate reported, no
        // O(profiles^2) re-folding.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for profile in &self.profiles {
            profile.validate()?;
            if !seen.insert(profile.name.to_lowercase()) {
                return Err(SpeechError::DuplicateProfile(profile.name.clone()));
            }
        }
        if let Some(active) = &self.active_profile {
            let profile = self
                .profile(active)
                .ok_or_else(|| SpeechError::UnknownProfile(bounded_owned(active)))?;
            if self.enabled && !profile.has_calibrated_microphone() {
                return Err(SpeechError::ActiveProfileNotCalibrated(bounded_owned(
                    active,
                )));
            }
        } else if self.enabled {
            return Err(SpeechError::NoActiveProfile);
        }
        Ok(())
    }

    /// Profile names are unique case-insensitively.
    pub fn add_profile(&mut self, profile: SpeechProfile) -> Result<(), SpeechError> {
        profile.validate()?;
        // Forged over-cap list judged before any scan; at
        // exactly the cap a duplicate still reports first.
        if self.profiles.len() > MAX_PROFILES {
            return Err(SpeechError::ProfilesFull);
        }
        if self
            .profiles
            .iter()
            .any(|p| folded_eq(&p.name, &profile.name))
        {
            return Err(SpeechError::DuplicateProfile(profile.name));
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(SpeechError::ProfilesFull);
        }
        self.profiles.push(profile);
        Ok(())
    }

    /// Removing the active profile clears the selection and
    /// disables recognition, so the settings never claim to
    /// be enabled with nothing to recognize through.
    pub fn remove_profile(&mut self, name: &str) -> Result<SpeechProfile, SpeechError> {
        // A forged over-cap list is truncated to the same
        // bounded scan every other reader uses before any
        // search or retain, so removal never scans or retains
        // an unbounded forged vector. Benign lists (at most
        // MAX_PROFILES) are untouched.
        if self.profiles.len() > MAX_LIST_SCAN {
            self.profiles.truncate(MAX_LIST_SCAN);
        }
        // Lookup matches uniqueness (case-insensitive), as in
        // `profile` below.
        let idx = self
            .profiles
            .iter()
            .position(|p| folded_eq(&p.name, name))
            .ok_or_else(|| SpeechError::UnknownProfile(bounded_owned(name)))?;
        let removed = self.profiles.remove(idx);
        // Consume forged case-insensitive twins (proof23),
        // clone-free: folded_eq judges length before scanning.
        self.profiles.retain(|p| !folded_eq(&p.name, &removed.name));
        if self
            .active_profile
            .as_deref()
            .is_some_and(|a| folded_eq(a, &removed.name))
        {
            self.active_profile = None;
            self.enabled = false;
        }
        Ok(removed)
    }

    pub fn profile(&self, name: &str) -> Option<&SpeechProfile> {
        // Names are unique case-insensitively, so lookup is
        // too: "sam" must find the profile stored as "Sam".
        if name.len() > MAX_FOLDED_QUERY_BYTES {
            return None;
        }
        self.profiles
            .iter()
            .take(MAX_LIST_SCAN)
            .find(|p| folded_eq(&p.name, name))
    }

    pub fn active(&self) -> Option<&SpeechProfile> {
        self.active_profile
            .as_deref()
            .and_then(|name| self.profile(name))
    }

    /// Choose the active profile. While recognition is
    /// enabled, switching to a profile without a calibrated
    /// microphone (or to none) is refused rather than
    /// silently breaking the enabled state.
    pub fn set_active_profile(&mut self, name: Option<&str>) -> Result<(), SpeechError> {
        // Store the canonical spelling of the profile that
        // actually exists, not the caller's case variant.
        let canonical = match name {
            Some(name) => {
                let profile = self
                    .profile(name)
                    .ok_or_else(|| SpeechError::UnknownProfile(bounded_owned(name)))?;
                if self.enabled && !profile.has_calibrated_microphone() {
                    return Err(SpeechError::ActiveProfileNotCalibrated(bounded_owned(name)));
                }
                Some(profile.name.clone())
            }
            None => {
                if self.enabled {
                    return Err(SpeechError::NoActiveProfile);
                }
                None
            }
        };
        self.active_profile = canonical;
        Ok(())
    }

    /// Enabling requires an active profile with a calibrated
    /// microphone; disabling always succeeds. Even enabled,
    /// recognition only runs if the backend supplies an
    /// engine — this model has none.
    pub fn set_enabled(&mut self, enabled: bool) -> Result<(), SpeechError> {
        if enabled {
            // Borrow, never clone, the (possibly flood)
            // active identity before judging it.
            let active = self
                .active_profile
                .as_deref()
                .ok_or(SpeechError::NoActiveProfile)?;
            let profile = self
                .profile(active)
                .ok_or_else(|| SpeechError::UnknownProfile(bounded_owned(active)))?;
            if !profile.has_calibrated_microphone() {
                return Err(SpeechError::ActiveProfileNotCalibrated(bounded_owned(
                    active,
                )));
            }
        }
        self.enabled = enabled;
        Ok(())
    }

    /// Validate-clean profiles with forged duplicates merged
    /// most-restrictively (calibration/training take the
    /// minimum; a microphone or language conflict drops
    /// calibration), bounded scan, at most `MAX_PROFILES`.
    /// Benign duplicate-free settings are exact.
    fn merged_profiles(&self) -> Vec<SpeechProfile> {
        fn calibration_rank(c: CalibrationState) -> u8 {
            match c {
                CalibrationState::NotCalibrated => 0,
                CalibrationState::NeedsRecalibration => 1,
                CalibrationState::Calibrated => 2,
            }
        }
        let mut out: Vec<SpeechProfile> = Vec::new();
        for profile in self.profiles.iter().take(MAX_LIST_SCAN) {
            if profile.validate().is_err() {
                continue;
            }
            if let Some(existing) = out.iter_mut().find(|p| folded_eq(&p.name, &profile.name)) {
                if existing.microphone_name != profile.microphone_name
                    || existing.language_tag != profile.language_tag
                {
                    existing.calibration = CalibrationState::NotCalibrated;
                    if existing.microphone_name != profile.microphone_name {
                        existing.microphone_name = None;
                    }
                } else if calibration_rank(profile.calibration)
                    < calibration_rank(existing.calibration)
                {
                    existing.calibration = profile.calibration;
                }
                existing.training_sessions_completed = existing
                    .training_sessions_completed
                    .min(profile.training_sessions_completed);
                existing.training_progress_pct = existing
                    .training_progress_pct
                    .min(profile.training_progress_pct);
            } else if out.len() < MAX_PROFILES {
                out.push(profile.clone());
            }
        }
        out
    }

    /// Effective enabled: a forged enabled flag with no
    /// calibrated active profile never grants, in the
    /// serializer or the host executor.
    fn effective_enabled(&self, merged: &[SpeechProfile]) -> bool {
        self.enabled
            && self.active_profile.as_deref().is_some_and(|active| {
                merged
                    .iter()
                    .find(|p| folded_eq(&p.name, active))
                    .is_some_and(|p| p.has_calibrated_microphone())
            })
    }

    /// Bounded, injection-proof serializer: only merged
    /// validate-clean profiles are written (proof23: a forged
    /// language tag must not inject a second profile line),
    /// the active profile only if it names a written profile,
    /// and enabled only if it effectively holds. Benign valid
    /// settings serialize exactly and reparse exactly.
    pub fn to_text(&self) -> String {
        let merged = self.merged_profiles();
        let active = self.active_profile.as_deref().and_then(|active| {
            merged
                .iter()
                .find(|p| folded_eq(&p.name, active))
                .map(|p| p.name.as_str())
        });
        let mut lines = vec![
            "# speech recognition engine: supplied by backend; absent by default".to_string(),
            format!("speech.enabled={}", self.effective_enabled(&merged)),
            format!("speech.dictation_enabled={}", self.dictation_enabled),
            format!(
                "speech.voice_commands_enabled={}",
                self.voice_commands_enabled
            ),
            format!("speech.start_on_login={}", self.start_on_login),
            format!("speech.push_to_talk={}", self.push_to_talk),
            format!(
                "speech.active_profile={}",
                active.map(esc).unwrap_or_default()
            ),
        ];
        for profile in &merged {
            lines.push(format!(
                "speech.profile={}:{}:{}:{}:{}:{}",
                esc(&profile.name),
                profile.language_tag,
                profile
                    .microphone_name
                    .as_deref()
                    .map(esc)
                    .unwrap_or_default(),
                profile.calibration.slug(),
                profile.training_sessions_completed,
                profile.training_progress_pct
            ));
        }
        lines.join("\n")
    }

    /// Parse the text form. Folded key spellings (case,
    /// separator, invisible, combining, fullwidth/circled,
    /// Cyrillic/Greek confusable, and accented-Latin variants)
    /// judge identity only: they restrict, never grant.
    /// Wrong-typed values fail closed to the restrictive
    /// value. Duplicates combine most-restrictively in either
    /// order (duplicate profiles merge most-restrictively, a
    /// folded or malformed profile duplicate tombstones the
    /// same identity's grant, and conflicting active
    /// selections clear). Invisible/combining padding is
    /// dropped without counting toward any bound, so it cannot
    /// shield a restrictive key behind the line-length check.
    /// Aggregate line/entry budgets fail closed to a
    /// restrictive posture so a flood cannot shield a later
    /// restrictive key. Benign exact config parses exactly;
    /// skipped counts every line not cleanly applied.
    pub fn from_text(text: &str) -> Result<(SpeechSettings, usize), SpeechError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(SpeechError::TextTooLong(text.len()));
        }
        fn restrictive_settings() -> SpeechSettings {
            // Default is already restrictive: everything off,
            // push-to-talk on, no profiles, no active profile.
            SpeechSettings::default()
        }
        fn known_key(folded: &str) -> Option<&'static str> {
            match folded {
                "speechenabled" => Some("speech.enabled"),
                "speechdictationenabled" => Some("speech.dictation_enabled"),
                "speechvoicecommandsenabled" => Some("speech.voice_commands_enabled"),
                "speechstartonlogin" => Some("speech.start_on_login"),
                "speechpushtotalk" => Some("speech.push_to_talk"),
                "speechactiveprofile" => Some("speech.active_profile"),
                "speechprofile" => Some("speech.profile"),
                _ => None,
            }
        }
        fn canonical_key(key: &str) -> Option<&'static str> {
            // Same folding as the color/fonts key fold: case,
            // separators, invisible padding, combining marks,
            // fullwidth/circled forms, Cyrillic/Greek
            // confusables, and accented Latin all judge as the
            // key they respell, inside the fold rather than
            // returning None for a non-ASCII spelling. Dropped
            // padding does not count toward the folded bound.
            known_key(&fold_identity_key(key, 32)?)
        }
        // Identity of a folded/malformed profile record, for
        // tombstoning a clean grant of the same profile: the
        // first field, with invisible/combining padding dropped
        // (padding does not count toward the bound, however
        // much of it shields the record) and percent escapes
        // decoded once. Bounded by meaningful characters; the
        // scan itself is linear in the already-bounded text.
        fn tombstone_identity(value: &str) -> Option<String> {
            let mut segment = String::new();
            let mut meaningful = 0usize;
            for c in value.chars() {
                if c == ':' || c == '\u{ff1a}' {
                    break;
                }
                if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
                    continue;
                }
                meaningful += 1;
                if meaningful > MAX_NAME_LEN * 4 {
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
            fold_profile_identity(&decoded, MAX_NAME_LEN * 2).filter(|id| !id.is_empty())
        }
        // (canonical key, value, exact-spelling?)
        let mut entries: Vec<(&'static str, &str, bool)> = Vec::new();
        let mut skipped = 0usize;
        for (idx, raw_line) in text.lines().enumerate() {
            if idx >= MAX_CONFIG_LINES {
                return Ok((restrictive_settings(), skipped + 1));
            }
            // An over-long line never grants: it is counted
            // here and any known key in it is entered folded,
            // so it restricts. The key scan below drops
            // invisible/combining padding without counting it
            // toward any bound, so padding cannot shield a
            // restrictive key behind the line-length head
            // check, wherever the padding sits. The scan is
            // one pass over the line and stops once the folded
            // key can match nothing known.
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
                        // Canonical judgement of the whole key
                        // prefix, padding included; one linear
                        // rescan of the already-bounded line.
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
                    if folded.len() > 32 {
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
            let raw_key = line[..eq].trim();
            let value = &line[eq + separator.len_utf8()..];
            let exact = !overlong && separator == '=' && raw_key == k;
            entries.push((k, value, exact));
            if entries.len() > MAX_CONFIG_ENTRIES {
                return Ok((restrictive_settings(), skipped + 1));
            }
        }

        let mut settings = SpeechSettings::default();
        // Scalar bool candidates combine most-restrictively;
        // folded or wrong-typed occurrences contribute the
        // restrictive value. Duplicate occurrences past the
        // first count as skipped, as do folded/wrong-typed.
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
        let pending_enabled = combine_bool(&entries, "speech.enabled", false, &mut skipped);
        settings.dictation_enabled =
            combine_bool(&entries, "speech.dictation_enabled", false, &mut skipped);
        settings.voice_commands_enabled = combine_bool(
            &entries,
            "speech.voice_commands_enabled",
            false,
            &mut skipped,
        );
        settings.start_on_login =
            combine_bool(&entries, "speech.start_on_login", false, &mut skipped);
        settings.push_to_talk = combine_bool(&entries, "speech.push_to_talk", true, &mut skipped);

        // Profiles: exact spelling only; a folded profile line
        // never grants a profile. Each field is judged by
        // length before any unescape/parse/clone. A folded or
        // wrong-typed duplicate that cannot parse cleanly —
        // respelled key, respelled/upper-case calibration
        // slug, junk session/progress counts, an extra or
        // missing field, an invalid field — tombstones the
        // grant of the same profile identity in either order:
        // it is not merely skipped while a calibrated twin
        // stands. A clean duplicate still merges
        // most-restrictively below, and a malformed record for
        // a different identity restricts nothing else.
        let mut tombstones: Vec<String> = Vec::new();
        macro_rules! tombstone {
            ($value:expr) => {
                if let Some(id) = tombstone_identity($value) {
                    if !tombstones.contains(&id) {
                        tombstones.push(id);
                    }
                }
            };
        }
        for (_, value, exact) in entries.iter().filter(|(k, _, _)| *k == "speech.profile") {
            if !exact {
                skipped += 1;
                tombstone!(value);
                continue;
            }
            let mut parts = value.split(':');
            let fields: Vec<&str> = parts.by_ref().take(7).collect();
            if fields.len() != 6
                || fields[0].len() > MAX_NAME_LEN * 3
                || fields[1].len() > MAX_LANGUAGE_TAG_LEN
                || fields[2].len() > MAX_MICROPHONE_NAME_LEN * 3
                || fields[3].len() > 21
                || fields[4].len() > 10
                || fields[5].len() > 3
            {
                skipped += 1;
                tombstone!(value);
                continue;
            }
            let Some(calibration) = CalibrationState::from_slug(fields[3]) else {
                skipped += 1;
                tombstone!(value);
                continue;
            };
            let (Ok(sessions), Ok(progress)) = (fields[4].parse::<u32>(), fields[5].parse::<u8>())
            else {
                skipped += 1;
                tombstone!(value);
                continue;
            };
            let profile = SpeechProfile {
                name: unesc(fields[0]),
                language_tag: fields[1].to_string(),
                microphone_name: if fields[2].is_empty() {
                    None
                } else {
                    Some(unesc(fields[2]))
                },
                calibration,
                training_sessions_completed: sessions,
                training_progress_pct: progress,
            };
            if profile.validate().is_err() {
                skipped += 1;
                tombstone!(value);
                continue;
            }
            if settings
                .profiles
                .iter()
                .any(|p| folded_eq(&p.name, &profile.name))
            {
                // Duplicate profile merges most-restrictively
                // via the serializer's merge judgement.
                skipped += 1;
                settings.profiles.push(profile);
                settings.profiles = settings.merged_profiles();
            } else if settings.add_profile(profile).is_err() {
                skipped += 1;
                tombstone!(value);
            }
        }
        // Tombstones apply after every profile line, so a
        // restrictive duplicate restricts whether it came
        // before or after the clean grant. The profile stays
        // listed with its identity, downgraded to
        // not-calibrated with no training, exactly as a clean
        // downgrade duplicate leaves it; enabled then fails
        // closed on the uncalibrated active profile.
        if !tombstones.is_empty() {
            for profile in &mut settings.profiles {
                if fold_profile_identity(&profile.name, MAX_NAME_LEN * 2)
                    .is_some_and(|id| tombstones.contains(&id))
                {
                    profile.calibration = CalibrationState::NotCalibrated;
                    profile.training_sessions_completed = 0;
                    profile.training_progress_pct = 0;
                }
            }
        }

        // Active profile: exact selections must agree; a
        // folded occurrence or a conflict clears the selection
        // (most-restrictive), never grants one.
        let mut pending_active: Option<Option<String>> = None;
        for (_, value, exact) in entries
            .iter()
            .filter(|(k, _, _)| *k == "speech.active_profile")
        {
            if !exact || value.len() > MAX_NAME_LEN * 3 {
                skipped += 1;
                pending_active = Some(None);
                continue;
            }
            let candidate = if value.is_empty() {
                None
            } else {
                Some(unesc(value))
            };
            match &pending_active {
                None => pending_active = Some(candidate),
                Some(prev) => {
                    skipped += 1;
                    let agree = match (prev, &candidate) {
                        (None, None) => true,
                        (Some(a), Some(b)) => folded_eq(a, b),
                        _ => false,
                    };
                    if !agree {
                        pending_active = Some(None);
                    }
                }
            }
        }
        if let Some(Some(active)) = pending_active {
            if settings.set_active_profile(Some(&active)).is_err() {
                skipped += 1;
            }
        }
        // An enabled flag with no calibrated active profile
        // is not honoured: recognition stays off rather than
        // claiming to run.
        if pending_enabled && settings.set_enabled(true).is_err() {
            skipped += 1;
        }
        Ok((settings, skipped))
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    foundation::text::parse_bool(s)
}

fn esc(s: &str) -> String {
    foundation::text::escape_colon_equals_field(s)
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%3A", ":")
        .replace("%25", "%")
}

// ---------------------------------------------------------------------
// Host executor round 2: Speech settings -> host
// ---------------------------------------------------------------------
// Dictation/voice-command profiles are Crabby speech-engine state
// with no host writer. The real host legs are the platform screen
// reader switches: GNOME a11y applications schema (read back) and
// macOS VoiceOver defaults. Windows Narrator auto-start values are
// undocumented binary/identity-keyed state and are refused rather
// than guessed.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_speech_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &SpeechSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    // A forged enabled flag with no calibrated active profile
    // never grants a host leg.
    let merged = s.merged_profiles();
    let enabled = s.effective_enabled(&merged);
    match os {
        OsKind::Linux => {
            a.gsettings_bool(
                runner,
                "screen reader",
                "org.gnome.desktop.a11y.applications",
                "screen-reader-enabled",
                enabled,
            );
            if s.start_on_login != enabled {
                a.leg_refused("screen reader start-on-login split",
                    "GNOME screen-reader-enabled is both the switch and its autostart; no separate leg exists");
            }
        }
        OsKind::MacOs => {
            a.defaults_bool(
                runner,
                "VoiceOver",
                "com.apple.universalaccess",
                "voiceOverOnOffKey",
                enabled,
            );
        }
        OsKind::Windows => {
            a.leg_refused("Narrator",
                "Narrator auto-start state is undocumented identity-keyed registry data; not guessing it");
        }
        OsKind::Other => {
            a.leg_refused(
                "speech settings",
                "no host speech backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        if s.dictation_enabled {
            a.leg_refused("dictation",
                "dictation is the Crabby speech engine; host dictation has no stock settings writer");
        }
        if s.voice_commands_enabled {
            a.leg_refused(
                "voice commands",
                "voice commands are Crabby-shell policy with no host equivalent",
            );
        }
        if !s.profiles.is_empty() {
            a.leg_refused(
                "speech profiles and calibration",
                "profiles belong to the Crabby speech engine; no host profile store is written",
            );
        }
        if s.push_to_talk {
            a.leg_refused(
                "push-to-talk",
                "Crabby-shell input policy with no host setting",
            );
        }
    }
    a.finish("Speech")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn speech_screen_reader_legs_and_refusals() {
        let mut s = SpeechSettings::default();
        s.enabled = true;
        s.dictation_enabled = true;
        let probe = apply_speech_host_with(&MockRunner::new(), OsKind::Linux, &s);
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
        let out = apply_speech_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 1, "{}", out.message);
        assert!(out.message.contains("dictation"), "{}", out.message);
        let out = apply_speech_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert_eq!(out.status, HostStatus::Refused);
        let out = apply_speech_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calibrated_profile() -> SpeechProfile {
        let mut profile = SpeechProfile::new("Sam", "en-US").unwrap();
        profile.microphone_name = Some("Headset Mic".into());
        profile.calibration = CalibrationState::Calibrated;
        profile.training_sessions_completed = 3;
        profile.training_progress_pct = 60;
        profile
    }

    #[test]
    fn defaults_disabled_and_no_engine() {
        let settings = SpeechSettings::default();
        assert!(!settings.enabled);
        assert!(settings.profiles.is_empty());
        assert_eq!(settings.active_profile, None);
        assert!(!settings.dictation_enabled);
        assert!(!settings.voice_commands_enabled);
        assert!(!settings.start_on_login);
        assert!(settings.push_to_talk);
        assert!(settings.to_text().contains("absent by default"));
        let profile = SpeechProfile::new("Sam", "en").unwrap();
        assert_eq!(profile.microphone_name, None);
        assert_eq!(profile.calibration, CalibrationState::NotCalibrated);
        assert!(!profile.has_calibrated_microphone());
    }

    #[test]
    fn validation_refusals() {
        for tag in ["", "e", "eng", "EN", "en-us", "en_US", "e1", "en-USA"] {
            assert!(
                matches!(
                    SpeechProfile::new("Sam", tag),
                    Err(SpeechError::InvalidLanguageTag(_))
                ),
                "tag {tag:?} must be refused"
            );
        }
        assert!(SpeechProfile::new("Sam", "fr").is_ok());
        assert!(SpeechProfile::new("Sam", "fr-FR").is_ok());
        assert!(matches!(
            SpeechProfile::new("", "en"),
            Err(SpeechError::InvalidName(_))
        ));
        let mut settings = SpeechSettings::default();
        let mut no_mic = SpeechProfile::new("Sam", "en").unwrap();
        no_mic.calibration = CalibrationState::Calibrated;
        assert!(matches!(
            settings.add_profile(no_mic),
            Err(SpeechError::CalibrationWithoutMicrophone(_))
        ));
        let mut over = calibrated_profile();
        over.training_progress_pct = 101;
        assert!(matches!(
            settings.add_profile(over),
            Err(SpeechError::InvalidTrainingProgress(101))
        ));
        settings.add_profile(calibrated_profile()).unwrap();
        assert!(matches!(
            settings.add_profile(SpeechProfile::new("sam", "en").unwrap()),
            Err(SpeechError::DuplicateProfile(_))
        ));
        assert!(matches!(
            settings.remove_profile("Jo"),
            Err(SpeechError::UnknownProfile(_))
        ));
    }

    #[test]
    fn enabling_requires_calibrated_active_profile() {
        let mut settings = SpeechSettings::default();
        assert!(matches!(
            settings.set_enabled(true),
            Err(SpeechError::NoActiveProfile)
        ));
        settings
            .add_profile(SpeechProfile::new("Sam", "en-US").unwrap())
            .unwrap();
        settings.set_active_profile(Some("Sam")).unwrap();
        assert!(matches!(
            settings.set_enabled(true),
            Err(SpeechError::ActiveProfileNotCalibrated(_))
        ));
        assert!(!settings.enabled);
        settings.remove_profile("Sam").unwrap();
        settings.add_profile(calibrated_profile()).unwrap();
        settings.set_active_profile(Some("Sam")).unwrap();
        settings.set_enabled(true).unwrap();
        assert!(settings.enabled);
        // While enabled, the active profile cannot be
        // dropped out from under recognition.
        assert!(settings.set_active_profile(None).is_err());
        settings
            .add_profile(SpeechProfile::new("Jo", "en").unwrap())
            .unwrap();
        assert!(settings.set_active_profile(Some("Jo")).is_err());
        // Removing the active profile disables recognition.
        settings.remove_profile("Sam").unwrap();
        assert!(!settings.enabled);
        assert_eq!(settings.active_profile, None);
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut settings = SpeechSettings::default();
        settings.add_profile(calibrated_profile()).unwrap();
        settings.set_active_profile(Some("Sam")).unwrap();
        settings.set_enabled(true).unwrap();
        settings.dictation_enabled = true;
        let (parsed, skipped) = SpeechSettings::from_text(&settings.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(parsed, settings);
        // Enabled in text but nothing calibrated: stays off.
        let (parsed, skipped) = SpeechSettings::from_text("speech.enabled=true\ngarbage").unwrap();
        assert!(!parsed.enabled);
        assert_eq!(skipped, 2);
        assert!(SpeechSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl SpeechSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys. The recognition engine is honestly absent:
    /// profiles and calibration state exist, dictation does not
    /// run until a backend provides it.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let merged = self.merged_profiles();
        let active = self.active_profile.as_deref().and_then(|active| {
            merged
                .iter()
                .find(|p| folded_eq(&p.name, active))
                .map(|p| p.name.as_str())
        });
        let mut rows = vec![
            row_toggle(
                "speech.enabled",
                "Speech recognition",
                "Master switch; stored preference — no recognition engine is bundled yet",
                self.effective_enabled(&merged),
            ),
            row_toggle(
                "speech.dictation_enabled",
                "Dictation",
                "Type by speaking; needs a recognition backend",
                self.dictation_enabled,
            ),
            row_toggle(
                "speech.voice_commands_enabled",
                "Voice commands",
                "Control the shell by voice; needs a recognition backend",
                self.voice_commands_enabled,
            ),
            row_toggle(
                "speech.start_on_login",
                "Start on login",
                "Start speech services at sign-in; stored preference",
                self.start_on_login,
            ),
            row_toggle(
                "speech.push_to_talk",
                "Push to talk",
                "Only listen while the talk key is held; stored preference",
                self.push_to_talk,
            ),
            row_info(
                "speech.active_profile",
                "Active profile",
                "Speaker profile used for recognition",
                active
                    .map(|a| bounded_render(a, 64))
                    .unwrap_or_else(|| "None".into()),
            ),
            row_info(
                "speech.profile_count",
                "Speaker profiles",
                "Profiles with language and calibration state",
                format!("{} profiles", merged.len()),
            ),
        ];
        for profile in &merged {
            rows.push(row_info(
                &format!("speech.profile.{}", bounded_render(&profile.name, 64)),
                &bounded_render(&profile.name, 64),
                &bounded_render(&profile.language_tag, 16),
                if active == Some(profile.name.as_str()) {
                    "Active".into()
                } else {
                    "Inactive".into()
                },
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_keys() {
        let rows = SpeechSettings::default().rows();
        for id in [
            "speech.enabled",
            "speech.dictation_enabled",
            "speech.active_profile",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing {id}");
        }
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_duplicate_scalars_cannot_weaken_mic_privacy() {
        let (s, skipped) = SpeechSettings::from_text("speech.push_to_talk=true\nspeech.dictation_enabled=false\nspeech.push_to_talk=false\nspeech.dictation_enabled=true\nspeech.voice_commands_enabled=true\nspeech.voice_commands_enabled=false\n").unwrap();
        // Duplicates combine most-restrictively in either
        // order, superseding the earlier first-claims pin for
        // voice commands: true then false stays off.
        assert!(
            s.push_to_talk && !s.dictation_enabled && !s.voice_commands_enabled,
            "{s:?}"
        );
        assert!(skipped >= 3, "duplicates not counted: {skipped}");
    }

    #[test]
    fn proof15_invalid_first_scalar_still_claims_key() {
        // Fail-safe pin: a malformed first value claims the
        // key, so the later well-formed duplicate that would
        // drop push-to-talk is still refused and the
        // protective default stands.
        let (s, skipped) =
            SpeechSettings::from_text("speech.push_to_talk=junk\nspeech.push_to_talk=false\n")
                .unwrap();
        assert!(s.push_to_talk, "{s:?}");
        assert!(skipped >= 2, "both lines not counted: {skipped}");
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_profile_lookup_case_insensitive_and_empty_mic_not_calibrated() {
        // Profile names are unique case-insensitively, so
        // lookup/selection must be too, storing the canonical
        // spelling of the profile that actually exists.
        let mut sam = SpeechProfile::new("Sam", "en-US").unwrap();
        sam.microphone_name = Some("Desk Mic".into());
        sam.calibration = CalibrationState::Calibrated;
        let mut s = SpeechSettings::default();
        s.add_profile(sam).unwrap();
        assert!(s.profile("sam").is_some(), "profile lookup missed on case");
        s.set_active_profile(Some("SAM"))
            .expect("set_active_profile missed on case");
        assert_eq!(
            s.active_profile.as_deref(),
            Some("Sam"),
            "active profile not stored canonically"
        );
        // Forged pub-field state: an empty microphone name is
        // not a calibrated microphone, however calibration is
        // labelled.
        let mut forged = SpeechProfile::new("Jo", "en-US").unwrap();
        forged.microphone_name = Some(String::new());
        forged.calibration = CalibrationState::Calibrated;
        assert!(
            !forged.has_calibrated_microphone(),
            "empty microphone counted as calibrated"
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_speech_bidi_name_and_microphone_refused() {
        assert!(SpeechProfile::new("Sam\u{202e}evil", "en").is_err());
        let mut p = SpeechProfile::new("Sam", "en").unwrap();
        p.microphone_name = Some("Mic\u{200b}Spoof".into());
        p.calibration = CalibrationState::Calibrated;
        assert!(p.validate().is_err(), "bidi microphone validated");
        assert!(
            !p.has_calibrated_microphone(),
            "bidi microphone claimed calibrated"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_remove_consumes_twin_and_tag_cannot_inject() {
        let mut s = SpeechSettings::default();
        s.profiles = vec![
            SpeechProfile::new("Sam", "en").unwrap(),
            SpeechProfile::new("sam", "en").unwrap(),
        ];
        s.remove_profile("sam").unwrap();
        assert!(s.profile("sam").is_none(), "duplicate profile resurrected");
        let mut forged = SpeechProfile::new("Eve", "en").unwrap();
        forged.language_tag = "en\nspeech.profile=Evil:en:mic:calibrated:0:100".into();
        let mut s = SpeechSettings::default();
        s.profiles = vec![forged];
        let (back, _) = SpeechSettings::from_text(&s.to_text()).unwrap();
        assert!(
            back.profiles.iter().all(|p| p.name != "Evil"),
            "language tag injected a profile: {:?}",
            back.profiles
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_enable_requires_valid_profile_and_invalid_first_scalar_claims() {
        let profile = SpeechProfile {
            name: "Sam".into(),
            language_tag: "EN".into(),
            microphone_name: Some("Mic".into()),
            calibration: CalibrationState::Calibrated,
            training_sessions_completed: 0,
            training_progress_pct: 0,
        };
        assert!(profile.validate().is_err());
        assert!(
            !profile.has_calibrated_microphone(),
            "invalid profile is not ready"
        );
        let mut s = SpeechSettings::default();
        s.profiles.push(profile);
        s.active_profile = Some("Sam".into());
        assert!(s.set_enabled(true).is_err());
        assert!(!s.enabled);
        // Landing chief-call: main's proof14/15 fail-safe
        // supersedes proof25 first-valid-wins — an invalid
        // first scalar still claims the key, so the later
        // duplicate cannot drop push-to-talk and the
        // protective default stands.
        let (parsed, skipped) =
            SpeechSettings::from_text("speech.push_to_talk=banana\nspeech.push_to_talk=false\n")
                .unwrap();
        assert!(parsed.push_to_talk);
        assert_eq!(skipped, 2);
    }

    #[test]
    fn chief0211_speech_folded_name_semantics() {
        let mut s = SpeechSettings::default();
        s.profiles.push(SpeechProfile::new("Sam", "en-US").unwrap());
        s.profiles.push(SpeechProfile::new("sam", "en-US").unwrap());
        assert_eq!(
            s.validate(),
            Err(SpeechError::DuplicateProfile("sam".into()))
        );
        // Removal consumes case-variant twins and clears a
        // case-variant active selection.
        s.profiles.push(SpeechProfile::new("Jo", "en-US").unwrap());
        s.active_profile = Some("SAM".into());
        s.enabled = true;
        assert_eq!(s.remove_profile("sAm").unwrap().name, "Sam");
        assert_eq!(s.profiles.len(), 1);
        assert_eq!(s.profiles[0].name, "Jo");
        assert!(s.active_profile.is_none() && !s.enabled);
        assert_eq!(s.profile("JO").map(|p| p.name.as_str()), Some("Jo"));
        assert!(matches!(
            s.add_profile(SpeechProfile::new("jo", "en-US").unwrap()),
            Err(SpeechError::DuplicateProfile(_))
        ));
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
            assert!(SpeechProfile::new(&format!("Sam{c}"), "en").is_err());
        }
        assert!(!is_invisible_char('a'));
        // Invisible/punctuation-only identities refuse.
        for name in ["\u{115f}", "\u{3164}\u{ffa0}", "---", "..."] {
            assert!(SpeechProfile::new(name, "en").is_err(), "{name:?}");
        }
        let mut p = SpeechProfile::new("Sam", "en").unwrap();
        p.microphone_name = Some("\u{2800}".into());
        assert!(p.validate().is_err());
        p.microphone_name = Some("---".into());
        assert!(p.validate().is_err());
        // Benign twins exact.
        assert_eq!(bounded_render("Headset Mic", 32), "Headset Mic");
        assert_eq!(bounded_echo("Sam"), "Sam");
        assert!(SpeechProfile::new("Sam-2", "en-US").is_ok());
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
        let mut s = SpeechSettings::default();
        s.profiles = vec![SpeechProfile::new("Sam", "en").unwrap(); 1000];
        s.active_profile = Some(flood.clone());
        let dbg = format!("{s:?}");
        assert!(dbg.len() < 8192, "{}", dbg.len());
        assert!(!dbg.chars().any(is_invisible_char));
        // Flood identities judged by length, never cloned/scanned.
        assert!(s.profile(&flood).is_none());
        assert!(matches!(
            SpeechProfile::new(&flood, "en"),
            Err(SpeechError::InvalidName(ref n)) if n.len() < 128
        ));
        assert!(matches!(
            s.remove_profile(&flood),
            Err(SpeechError::UnknownProfile(ref n)) if n.len() < 128
        ));
        // Serializer bounded and injection-proof.
        let mut forged = SpeechSettings::default();
        forged.enabled = true;
        forged.active_profile = Some("Sam\nspeech.enabled=true".into());
        let mut evil = SpeechProfile::new("Eve", "en").unwrap();
        evil.microphone_name = Some("Mic\nspeech.dictation_enabled=true".into());
        evil.calibration = CalibrationState::Calibrated;
        forged.profiles = vec![evil; 1000];
        let text = forged.to_text();
        assert!(text.len() < 8192, "{}", text.len());
        let (back, _) = SpeechSettings::from_text(&text).unwrap();
        assert!(!back.enabled && !back.dictation_enabled);
        assert!(back.profiles.is_empty());
        assert!(forged.rows().len() <= 8);
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
    }

    #[test]
    fn folded_wrongtyped_duplicate_config_restricts() {
        for text in [
            "SPEECH.ENABLED=true\n",
            "speech_enabled=true\n",
            "speech\u{200b}.enabled=true\n",
            "speech.enabled=true\nSPEECH.ENABLED=false\n",
            "SPEECH.ENABLED=false\nspeech.enabled=true\n",
            "speech.enabled=garbage\n",
            "speech.enabled=TRUE\n",
            "speech.dictation_enabled=true\nspeech.dictation_enabled=false\n",
            "speech.dictation_enabled=false\nspeech.dictation_enabled=true\n",
            "speech.push_to_talk=false\nspeech.push_to_talk=junk\n",
            "SPEECH.PUSH_TO_TALK=false\n",
        ] {
            let (s, _) = SpeechSettings::from_text(text).unwrap();
            assert!(
                !s.enabled && !s.dictation_enabled && s.push_to_talk,
                "{text:?} -> {s:?}"
            );
        }
        // Folded profile/active lines never grant.
        let (s, _) = SpeechSettings::from_text(
            "SPEECH.PROFILE=Sam:en:Mic:calibrated:0:100\nspeech.active_profile=Sam\nspeech.enabled=true\n",
        )
        .unwrap();
        assert!(s.profiles.is_empty() && !s.enabled);
        // Conflicting active selections clear; duplicate
        // profiles merge most-restrictively.
        let (s, _) = SpeechSettings::from_text(
            "speech.profile=Sam:en:Mic:calibrated:3:60\nspeech.profile=sam:en:Mic:not-calibrated:1:10\nspeech.active_profile=Sam\nspeech.active_profile=Jo\nspeech.enabled=true\n",
        )
        .unwrap();
        assert_eq!(s.profiles.len(), 1);
        assert_eq!(s.profiles[0].calibration, CalibrationState::NotCalibrated);
        assert_eq!(s.profiles[0].training_sessions_completed, 1);
        assert!(s.active_profile.is_none() && !s.enabled);
        // Numeric fields strict and capped: no grant on junk.
        for line in [
            "speech.profile=Sam:en:Mic:calibrated:-1:60\n",
            "speech.profile=Sam:en:Mic:calibrated:99999999999:60\n",
            "speech.profile=Sam:en:Mic:calibrated:3:101\n",
            "speech.profile=Sam:en:Mic:calibrated:3:60.5\n",
        ] {
            let (s, skipped) = SpeechSettings::from_text(line).unwrap();
            assert!(s.profiles.is_empty() && skipped >= 1, "{line:?}");
        }
        // Aggregate flood fails closed to restrictive posture.
        let flood = "x=y\n".repeat(MAX_CONFIG_LINES + 1);
        let (s, _) = SpeechSettings::from_text(&flood).unwrap();
        assert!(!s.enabled && s.push_to_talk && s.profiles.is_empty());
        // Benign exact config still parses exactly.
        let mut benign = SpeechSettings::default();
        let mut sam = SpeechProfile::new("Sam", "en-US").unwrap();
        sam.microphone_name = Some("Headset Mic: USB".into());
        sam.calibration = CalibrationState::Calibrated;
        sam.training_sessions_completed = 3;
        sam.training_progress_pct = 60;
        benign.add_profile(sam).unwrap();
        benign.set_active_profile(Some("Sam")).unwrap();
        benign.set_enabled(true).unwrap();
        benign.dictation_enabled = true;
        let (back, skipped) = SpeechSettings::from_text(&benign.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(back, benign);
    }
}

#[cfg(test)]
mod remy3261_tests {
    use super::*;

    fn grant() -> &'static str {
        "speech.profile=Sam:en-US:Headset Mic:calibrated:3:60\n\
         speech.active_profile=Sam\n\
         speech.enabled=true\n\
         speech.start_on_login=true\n\
         speech.dictation_enabled=true\n"
    }

    fn both_orders(restrictive: &str) -> [SpeechSettings; 2] {
        let (after, _) = SpeechSettings::from_text(&format!("{}{restrictive}\n", grant())).unwrap();
        let (before, _) =
            SpeechSettings::from_text(&format!("{restrictive}\n{}", grant())).unwrap();
        [after, before]
    }

    #[test]
    fn remy3261_confusable_accented_circled_keys_restrict_both_orders() {
        // Benign exact twin still grants, alone and duplicated.
        let (s, skipped) = SpeechSettings::from_text(grant()).unwrap();
        assert_eq!(skipped, 0);
        assert!(
            s.enabled && s.start_on_login && s.dictation_enabled,
            "{s:?}"
        );
        for s in both_orders("speech.enabled=true") {
            assert!(s.enabled, "exact duplicate must still grant: {s:?}");
        }
        // Respelled restrictive enabled twins: Cyrillic ie,
        // accented e, circled s, Greek epsilon, fullwidth and
        // mathematical s, Latin Extended e, and combining
        // marks from several ranges on a visible base.
        for line in [
            "speech.enabl\u{0435}d=false",
            "speech.\u{0435}nabled=false",
            "speech.enabl\u{00e9}d=false",
            "speech.enabl\u{0113}d=false",
            "\u{24e2}peech.enabled=false",
            "\u{24c8}PEECH.ENABLED=false",
            "sp\u{03b5}ech.enabled=false",
            "\u{ff53}peech.enabled=false",
            "\u{1d42c}peech.enabled=false",
            "speech.e\u{20d0}nabled=false",
            "speech.e\u{1dc0}nabled=false",
            "speech.e\u{fe20}nabled=false",
            "speech.e\u{0483}nabled=false",
            "speech.enabl\u{0247}d=false",
            "speech.enabled\u{ff1d}false",
            "speech.enabled:false",
        ] {
            for s in both_orders(line) {
                assert!(!s.enabled, "{line:?} must restrict enabled: {s:?}");
                assert_eq!(
                    s.profiles[0].calibration,
                    CalibrationState::Calibrated,
                    "{line:?} scalar twin must not downgrade the profile"
                );
            }
        }
        // A respelled permissive spelling alone never grants.
        let (s, _) = SpeechSettings::from_text(
            "speech.profile=Sam:en-US:Headset Mic:calibrated:3:60\n\
             speech.active_profile=Sam\n\
             speech.enabl\u{0435}d=true\n",
        )
        .unwrap();
        assert!(!s.enabled, "folded spelling granted: {s:?}");
        // Respelled restrictive start-on-login twins: Cyrillic
        // dotted i, accented i, circled l, accented/Cyrillic a,
        // Greek omicron.
        for line in [
            "speech.start_on_log\u{0456}n=false",
            "speech.start_on_log\u{00ed}n=false",
            "speech.start_on_\u{24db}ogin=false",
            "speech.st\u{00e1}rt_on_login=false",
            "speech.st\u{0430}rt_on_login=false",
            "speech.start_on_l\u{03bf}gin=false",
            "speech.start_on_login\u{ff1d}false",
            "speech.start_on_log\u{0268}n=false",
        ] {
            for s in both_orders(line) {
                assert!(
                    !s.start_on_login,
                    "{line:?} must restrict start_on_login: {s:?}"
                );
                assert!(s.enabled, "{line:?} must not disable enabled: {s:?}");
            }
        }
    }

    #[test]
    fn remy3261_folded_or_malformed_profile_duplicate_tombstones_both_orders() {
        for line in [
            // Folded key carrying a downgrade, and a folded key
            // carrying a calibrated-looking record.
            "SPEECH.PROFILE=Sam:en-US:Headset Mic:not-calibrated:0:0",
            "SPEECH.PROFILE=Sam:en-US:Headset Mic:calibrated:3:60",
            "speech.profil\u{0435}=Sam:en-US:Headset Mic:not-calibrated:0:0",
            // Exact key, wrong-typed fields.
            "speech.profile=Sam:en-US:Headset Mic:CALIBRATED:3:60",
            "speech.profile=Sam:en-US:Headset Mic:NOT-CALIBRATED:3:60",
            "speech.profile=Sam:en-US:Headset Mic:not_calibrated:3:60",
            "speech.profile=Sam:en-US:Headset Mic:calibrated:junk:60",
            "speech.profile=Sam:en-US:Headset Mic:calibrated:3:junk",
            "speech.profile=Sam:en-US:Headset Mic:calibrated:3:101",
            "speech.profile=Sam:en-US:Headset Mic:calibrated:3:60:extra",
            "speech.profile=Sam:en-US:Headset Mic:calibrated:3",
            "speech.profile=Sam:EN:Headset Mic:calibrated:3:60",
            "speech.profile=sam:en-US:Headset Mic:calibrated:junk:60",
            "speech.profile=S\u{0430}m:en-US:Headset Mic:calibrated:junk:60",
            "speech.profile=Sam\u{200b}:en-US:Headset Mic:calibrated:3:60",
        ] {
            for s in both_orders(line) {
                assert!(!s.enabled, "{line:?} must tombstone the grant: {s:?}");
                assert_eq!(s.profiles.len(), 1, "{line:?}: {s:?}");
                assert_eq!(
                    s.profiles[0].calibration,
                    CalibrationState::NotCalibrated,
                    "{line:?}: {s:?}"
                );
                assert_eq!(s.profiles[0].training_sessions_completed, 0, "{line:?}");
                assert_eq!(s.profiles[0].training_progress_pct, 0, "{line:?}");
            }
        }
        // Benign exact duplicate profile still grants; a
        // malformed record for another identity restricts
        // nothing; a folded profile alone grants nothing.
        for s in both_orders("speech.profile=Sam:en-US:Headset Mic:calibrated:3:60") {
            assert!(s.enabled, "clean identical duplicate broke grant: {s:?}");
            assert_eq!(s.profiles[0].calibration, CalibrationState::Calibrated);
            assert_eq!(s.profiles[0].training_sessions_completed, 3);
        }
        for s in both_orders("speech.profile=Jo:en-US:Mic:calibrated:junk:60") {
            assert!(s.enabled, "other identity tombstoned Sam: {s:?}");
            assert_eq!(s.profiles[0].calibration, CalibrationState::Calibrated);
        }
        let (s, _) = SpeechSettings::from_text(
            "SPEECH.PROFILE=Sam:en-US:Headset Mic:calibrated:3:60\n\
             speech.active_profile=Sam\nspeech.enabled=true\n",
        )
        .unwrap();
        assert!(s.profiles.is_empty() && !s.enabled, "{s:?}");
    }

    #[test]
    fn remy3261_invisible_padding_cannot_shield_restrictive_keys() {
        let pad = "\u{200b}".repeat(3000);
        let mixed = "\u{feff}\u{034f}\u{2060}".repeat(1500);
        let combining = "\u{0301}".repeat(3000);
        // Dictation: padding before, inside, and after the
        // key, and combining padding before the separator.
        // Dropped padding does not count toward the bound.
        for line in [
            format!("{pad}speech.dictation_enabled=false"),
            format!("speech.dictation_enabled{pad}=false"),
            format!("speech{pad}.dictation_enabled=false"),
            format!("sp{mixed}eech.dictation_enabled=false"),
            format!("speech.dictation_enabled{combining}=false"),
            format!("{pad}speech.enabl\u{0435}d=false"),
        ] {
            for s in both_orders(&line) {
                assert!(
                    !s.dictation_enabled || !s.enabled,
                    "padded restrictive line was shielded: {s:?}"
                );
            }
        }
        for line in [
            format!("{pad}speech.dictation_enabled=false"),
            format!("speech.dictation_enabled{pad}=false"),
        ] {
            for s in both_orders(&line) {
                assert!(!s.dictation_enabled, "padded dictation twin: {s:?}");
                assert!(s.enabled, "padded dictation twin hit enabled: {s:?}");
            }
        }
        // Padded restrictive enabled / start-on-login twins.
        for s in both_orders(&format!("speech.enabled{pad}=false")) {
            assert!(!s.enabled, "padded enabled twin shielded: {s:?}");
        }
        for s in both_orders(&format!("{pad}speech.start_on_login=false")) {
            assert!(!s.start_on_login, "padded start twin shielded: {s:?}");
            assert!(s.enabled, "{s:?}");
        }
        // Padded push-to-talk occurrence restores the
        // protective value over an exact permissive line.
        let push_grant = format!("{}speech.push_to_talk=false\n", grant());
        for text in [
            format!("{push_grant}{pad}speech.push_to_talk=false\n"),
            format!("{pad}speech.push_to_talk=false\n{push_grant}"),
        ] {
            let (s, _) = SpeechSettings::from_text(&text).unwrap();
            assert!(s.push_to_talk, "padded push-to-talk twin shielded: {s:?}");
        }
        // Padded profile duplicates tombstone, including
        // padding inside the identity field itself.
        for line in [
            format!("{pad}SPEECH.PROFILE=Sam:en-US:Headset Mic:not-calibrated:0:0"),
            format!("speech.profile{pad}=Sam:en-US:Headset Mic:not-calibrated:0:0"),
            format!("speech.profile=Sam{pad}:en-US:Headset Mic:calibrated:3:60"),
            format!("speech.profile={pad}Sam:en-US:Headset Mic:calibrated:3:60"),
        ] {
            for s in both_orders(&line) {
                assert!(!s.enabled, "padded profile duplicate shielded: {s:?}");
                assert_eq!(
                    s.profiles[0].calibration,
                    CalibrationState::NotCalibrated,
                    "{s:?}"
                );
            }
        }
        // Padded folded active selection clears the grant.
        for s in both_orders(&format!("{pad}SPEECH.ACTIVE_PROFILE=Sam")) {
            assert!(s.active_profile.is_none() && !s.enabled, "{s:?}");
        }
        // Benign exact grant, and a padded unknown key, still
        // grant exactly.
        let (s, skipped) = SpeechSettings::from_text(grant()).unwrap();
        assert_eq!(skipped, 0);
        assert!(s.enabled && s.dictation_enabled && s.start_on_login);
        for s in both_orders(&format!("{pad}unknown.key=false")) {
            assert!(
                s.enabled && s.dictation_enabled,
                "padded unknown key restricted a grant: {s:?}"
            );
        }
    }

    #[test]
    fn remy3261_remove_profile_bounds_forged_vector() {
        let mut s = SpeechSettings::default();
        s.profiles = vec![SpeechProfile::new("Sam", "en").unwrap(); 1000];
        s.active_profile = Some("Sam".into());
        s.enabled = true;
        s.remove_profile("sam").unwrap();
        assert!(
            s.profiles.is_empty(),
            "forged twins survived: {:?}",
            s.profiles.len()
        );
        assert!(s.active_profile.is_none() && !s.enabled);
        // Unknown removal on a forged vector is bounded too.
        let mut s = SpeechSettings::default();
        s.profiles = vec![SpeechProfile::new("Sam", "en").unwrap(); 1000];
        assert!(s.remove_profile("Jo").is_err());
        assert!(
            s.profiles.len() <= MAX_LIST_SCAN,
            "forged vector retained whole: {}",
            s.profiles.len()
        );
        // Benign removal is exact.
        let mut s = SpeechSettings::default();
        s.add_profile(SpeechProfile::new("Sam", "en").unwrap())
            .unwrap();
        s.add_profile(SpeechProfile::new("Jo", "en").unwrap())
            .unwrap();
        assert_eq!(s.remove_profile("Sam").unwrap().name, "Sam");
        assert_eq!(s.profiles.len(), 1);
        assert_eq!(s.profiles[0].name, "Jo");
    }
}
