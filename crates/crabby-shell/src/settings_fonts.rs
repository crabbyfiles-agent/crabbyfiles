//! Settings complete-OS depth: Fonts — font inventory model.
//!
//! The classic Fonts applet lists installed families, previews
//! them, and installs/removes font files. This module is the
//! pure model: face inventory (family / style / weight /
//! format / source), install validation, enable-disable,
//! family grouping, search, and bounded text serialization.
//! It performs no I/O and never parses a font file — the font
//! backend supplies face metadata it read from real files, and
//! system faces cannot be removed here (only hidden), matching
//! how the classic applet protects system fonts.
//!
//! Hardening (Settings bundle pattern): the whole
//! invisible/default-ignorable class is refused in identities,
//! preview text, and install file names — never sanitized into
//! a different identity. Forged structs and floods are judged
//! by length/count before scanning, cloning, or sorting, and
//! every sink (Debug, Display, rows, serializer) is bounded.
//! Config keys judge by folded identity: a respelled or
//! wrong-typed key/value can restrict (hide a face, drop system
//! trust, keep hidden faces hidden, keep the default preview)
//! but never grant, and duplicates merge most-restrictive.
//! Benign exact values round-trip exactly. There is no audit
//! or executor surface in this module, so no credential
//! redaction sink exists here.

/// Owed verification, named in every bundle report:
/// real-hardware fonts smoke on Windows/macOS/Linux (installed
/// family enumeration, preview rendering, install/remove of a
/// user face, hide/show in pickers, screen-reader
/// announcement). Owner: chief/hardware. Not claimed done;
/// offline model tests only here.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware fonts smoke on Windows/macOS/Linux; owner chief/hardware";

pub const MAX_FACES: usize = 2048;
pub const MAX_FAMILY_LEN: usize = 96;
pub const MAX_PREVIEW_LEN: usize = 256;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;
/// Longest legitimate config line: an escaped preview
/// (256 bytes, each `%`/`:`/`=` tripled) plus its key.
const MAX_LINE_BYTES: usize = 1024;
/// Longest legitimate key: `font.` plus two escaped fields
/// and their colon (5 + 288 + 1 + 288).
const MAX_KEY_BYTES: usize = 640;
/// Escaped family/style field: 96 bytes, worst case tripled.
const MAX_ENCODED_FIELD_BYTES: usize = MAX_FAMILY_LEN * 3;
const MAX_ENCODED_PREVIEW_BYTES: usize = MAX_PREVIEW_LEN * 3;
const MAX_FILE_NAME_BYTES: usize = MAX_FAMILY_LEN + 16;
/// Distinct face identities (created plus restrictive
/// tombstones) one parse will track.
const MAX_FACE_SLOTS: usize = MAX_FACES * 2;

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

/// Identity judgement: at least one visible alphanumeric.
/// Invisible-only or punctuation-only identities are refused,
/// never sanitized into a different identity. Callers cap the
/// length first, so this scan is bounded.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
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

/// Fold a config key to its identity: case, separators,
/// fullwidth/circled forms, common confusables, combining
/// marks, and invisible/default-ignorable characters are all
/// dropped or mapped, so a respelled restrictive key judges as
/// itself and cannot bypass duplicate protection or grant.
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

/// Fold a face identity (family or style) for comparison only:
/// Unicode lowercase, fullwidth/circled forms, Cyrillic/Greek
/// lookalikes, and Latin-1 precomposed accents decomposed to
/// base + combining mark, so a case/accent/lookalike twin
/// judges as the same face and cannot shadow the protected
/// system face. The stored spelling is never rewritten.
/// Caller bounds the length first (valid identities are at
/// most MAX_FAMILY_LEN bytes).
fn fold_identity(text: &str) -> String {
    fn decomposed(c: char) -> Option<(char, char)> {
        // Latin-1 accented letters: base plus combining mark,
        // matching the decomposed spelling of the same letter.
        const MARKS: [char; 6] = [
            '\u{0300}', '\u{0301}', '\u{0302}', '\u{0303}', '\u{0308}', '\u{030a}',
        ];
        let (base, mark) = match c {
            '\u{00c0}'..='\u{00c5}' => ('a', MARKS[(c as u32 - 0xc0) as usize]),
            '\u{00e0}'..='\u{00e5}' => ('a', MARKS[(c as u32 - 0xe0) as usize]),
            '\u{00c8}'..='\u{00cb}' => ('e', MARKS[(c as u32 - 0xc8) as usize]),
            '\u{00e8}'..='\u{00eb}' => ('e', MARKS[(c as u32 - 0xe8) as usize]),
            '\u{00cc}'..='\u{00cf}' => ('i', MARKS[(c as u32 - 0xcc) as usize]),
            '\u{00ec}'..='\u{00ef}' => ('i', MARKS[(c as u32 - 0xec) as usize]),
            '\u{00d2}'..='\u{00d6}' => ('o', MARKS[(c as u32 - 0xd2) as usize]),
            '\u{00f2}'..='\u{00f6}' => ('o', MARKS[(c as u32 - 0xf2) as usize]),
            '\u{00d9}'..='\u{00dc}' => ('u', MARKS[(c as u32 - 0xd9) as usize]),
            '\u{00f9}'..='\u{00fc}' => ('u', MARKS[(c as u32 - 0xf9) as usize]),
            '\u{00c7}' | '\u{00e7}' => ('c', '\u{0327}'),
            '\u{00d1}' | '\u{00f1}' => ('n', '\u{0303}'),
            '\u{00dd}' | '\u{00fd}' => ('y', '\u{0301}'),
            '\u{00ff}' => ('y', '\u{0308}'),
            _ => return None,
        };
        Some((base, mark))
    }
    let mut out = String::new();
    for c in text.chars() {
        if let Some((base, mark)) = decomposed(c) {
            out.push(base);
            out.push(mark);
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
            '\u{0430}' | '\u{03b1}' | '\u{0410}' => 'a',
            '\u{0435}' | '\u{03b5}' | '\u{0415}' => 'e',
            '\u{043e}' | '\u{03bf}' | '\u{041e}' => 'o',
            '\u{0440}' | '\u{03c1}' | '\u{0420}' => 'p',
            '\u{0441}' | '\u{0421}' => 'c',
            '\u{0445}' | '\u{03c7}' | '\u{0425}' => 'x',
            '\u{0443}' => 'y',
            '\u{0456}' | '\u{0458}' => 'i',
            '\u{0455}' => 's',
            '\u{04bb}' | '\u{041d}' => 'h',
            '\u{043a}' | '\u{041a}' => 'k',
            '\u{043c}' | '\u{041c}' => 'm',
            '\u{0442}' | '\u{0422}' => 't',
            '\u{0432}' | '\u{0412}' => 'b',
            _ => c,
        };
        out.extend(mapped.to_lowercase());
    }
    out
}

fn identity_key(family: &str, style: &str) -> (String, String) {
    (fold_identity(family), fold_identity(style))
}

/// Same face identity, judged by length before folding: an
/// over-long forged spelling is never the same identity, and
/// folding never scans a flood.
fn same_identity(a_family: &str, a_style: &str, b_family: &str, b_style: &str) -> bool {
    a_family.len() <= MAX_FAMILY_LEN
        && a_style.len() <= MAX_FAMILY_LEN
        && b_family.len() <= MAX_FAMILY_LEN
        && b_style.len() <= MAX_FAMILY_LEN
        && fold_identity(a_family) == fold_identity(b_family)
        && fold_identity(a_style) == fold_identity(b_style)
}

/// A family/style identity we will store, compare, or display:
/// bounded, visible-alphanumeric, no control/invisible
/// spoofing, no config separators, single internal ASCII
/// spaces only (a lookalike-space twin is a different visual
/// identity and is refused, never normalized into one).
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

fn valid_family(family: &str) -> bool {
    if family.is_empty() || family.len() > MAX_FAMILY_LEN {
        return false;
    }
    if family.starts_with(char::is_whitespace) || family.ends_with(char::is_whitespace) {
        return false;
    }
    let mut prev_space = true; // a leading combining mark has no base
    for c in family.chars() {
        if c.is_control() || is_invisible_char(c) || c == '=' || c == ':' {
            return false;
        }
        if prev_space && is_combining_mark(c) {
            return false;
        }
        if c.is_whitespace() && c != ' ' {
            return false;
        }
        if c == ' ' && prev_space {
            return false;
        }
        prev_space = c == ' ';
    }
    has_visible_alphanumeric(family)
}

fn valid_weight(weight: u16) -> bool {
    (100..=900).contains(&weight) && weight % 100 == 0
}

fn valid_face(face: &FontFace) -> bool {
    valid_family(&face.family) && valid_family(&face.style) && valid_weight(face.weight)
}

/// Preview sample text: bounded, no control/invisible
/// material, no leading/trailing whitespace (which the line
/// format could not round-trip exactly).
fn valid_preview(text: &str) -> bool {
    text.len() <= MAX_PREVIEW_LEN
        && !text.starts_with(char::is_whitespace)
        && !text.ends_with(char::is_whitespace)
        && !has_forbidden_text_char(text)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FontFormat {
    TrueType,
    OpenType,
    Woff2,
}

impl FontFormat {
    pub fn slug(self) -> &'static str {
        match self {
            FontFormat::TrueType => "ttf",
            FontFormat::OpenType => "otf",
            FontFormat::Woff2 => "woff2",
        }
    }
    pub fn from_slug(s: &str) -> Option<FontFormat> {
        match s {
            "ttf" => Some(FontFormat::TrueType),
            "otf" => Some(FontFormat::OpenType),
            "woff2" => Some(FontFormat::Woff2),
            _ => None,
        }
    }
    /// Format implied by a file name, if it is a font file.
    /// Judged by length before any scan or clone; a name with
    /// control/invisible material, a path separator, or no
    /// visible-alphanumeric stem is not a font file identity.
    pub fn from_file_name(file: &str) -> Option<FontFormat> {
        if file.is_empty() || file.len() > MAX_FILE_NAME_BYTES {
            return None;
        }
        if has_forbidden_text_char(file)
            || file.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
        {
            return None;
        }
        let (stem, ext) = file.rsplit_once('.')?;
        if stem.is_empty()
            || stem.starts_with(is_combining_mark)
            || stem.starts_with('.')
            || stem.starts_with(char::is_whitespace)
            || stem.ends_with('.')
            || stem.ends_with(char::is_whitespace)
            || !has_visible_alphanumeric(stem)
        {
            return None;
        }
        if ext.eq_ignore_ascii_case("ttf") || ext.eq_ignore_ascii_case("ttc") {
            Some(FontFormat::TrueType)
        } else if ext.eq_ignore_ascii_case("otf") {
            Some(FontFormat::OpenType)
        } else if ext.eq_ignore_ascii_case("woff2") {
            Some(FontFormat::Woff2)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FontSource {
    System,
    User,
}

impl FontSource {
    pub fn slug(self) -> &'static str {
        match self {
            FontSource::System => "system",
            FontSource::User => "user",
        }
    }
    pub fn from_slug(s: &str) -> Option<FontSource> {
        match s {
            "system" => Some(FontSource::System),
            "user" => Some(FontSource::User),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct FontFace {
    pub family: String,
    /// Style name, e.g. "Regular", "Bold Italic".
    pub style: String,
    /// CSS weight 100..=900.
    pub weight: u16,
    pub format: FontFormat,
    pub source: FontSource,
    /// Hidden faces stay installed but leave font pickers.
    pub enabled: bool,
}

impl std::fmt::Debug for FontFace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FontFace")
            .field("family", &bounded_render(&self.family, 128))
            .field("style", &bounded_render(&self.style, 128))
            .field("weight", &self.weight)
            .field("format", &self.format)
            .field("source", &self.source)
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum FontsError {
    InvalidFamily(String),
    InvalidWeight(u16),
    NotAFontFile(String),
    DuplicateFace { family: String, style: String },
    UnknownFace { family: String, style: String },
    SystemFaceProtected { family: String, style: String },
    InventoryFull,
    TextTooLong(usize),
}

impl std::fmt::Debug for FontsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FontsError::InvalidFamily(n) => f
                .debug_tuple("InvalidFamily")
                .field(&bounded_render(n, 128))
                .finish(),
            FontsError::InvalidWeight(w) => f.debug_tuple("InvalidWeight").field(w).finish(),
            FontsError::NotAFontFile(n) => f
                .debug_tuple("NotAFontFile")
                .field(&bounded_render(n, 128))
                .finish(),
            FontsError::DuplicateFace { family, style } => f
                .debug_struct("DuplicateFace")
                .field("family", &bounded_render(family, 128))
                .field("style", &bounded_render(style, 128))
                .finish(),
            FontsError::UnknownFace { family, style } => f
                .debug_struct("UnknownFace")
                .field("family", &bounded_render(family, 128))
                .field("style", &bounded_render(style, 128))
                .finish(),
            FontsError::SystemFaceProtected { family, style } => f
                .debug_struct("SystemFaceProtected")
                .field("family", &bounded_render(family, 128))
                .field("style", &bounded_render(style, 128))
                .finish(),
            FontsError::InventoryFull => write!(f, "InventoryFull"),
            FontsError::TextTooLong(n) => f.debug_tuple("TextTooLong").field(n).finish(),
        }
    }
}

impl std::fmt::Display for FontsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FontsError::InvalidFamily(n) => {
                write!(f, "invalid font family: {:?}", bounded_render(n, 128))
            }
            FontsError::InvalidWeight(w) => write!(f, "invalid font weight: {w} (100..=900)"),
            FontsError::NotAFontFile(n) => {
                write!(f, "not a font file: {}", bounded_render(n, 128))
            }
            FontsError::DuplicateFace { family, style } => {
                write!(
                    f,
                    "{} {} is already installed",
                    bounded_render(family, 128),
                    bounded_render(style, 128)
                )
            }
            FontsError::UnknownFace { family, style } => {
                write!(
                    f,
                    "no such font face: {} {}",
                    bounded_render(family, 128),
                    bounded_render(style, 128)
                )
            }
            FontsError::SystemFaceProtected { family, style } => {
                write!(
                    f,
                    "{} {} is a system font; hide it instead of removing",
                    bounded_render(family, 128),
                    bounded_render(style, 128)
                )
            }
            FontsError::InventoryFull => write!(f, "font inventory is full"),
            FontsError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for FontsError {}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct FontInventory {
    pub faces: Vec<FontFace>,
}

impl std::fmt::Debug for FontInventory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FontInventory")
            .field("faces_len", &self.faces.len())
            .field("faces", &self.faces.iter().take(16).collect::<Vec<_>>())
            .finish()
    }
}

/// Bounded string comparison for sorting: exact for valid
/// identities (at most MAX_FAMILY_LEN bytes), and a forged
/// flood string never makes a comparison scan it whole.
fn cmp_bounded_str(a: &str, b: &str) -> std::cmp::Ordering {
    let a_head = &a.as_bytes()[..a.len().min(128)];
    let b_head = &b.as_bytes()[..b.len().min(128)];
    a_head.cmp(b_head).then_with(|| a.len().cmp(&b.len()))
}

/// Canonical faces of a possibly forged inventory: valid
/// faces only, first twin's spelling/weight/format wins,
/// twins merge most-restrictive (hidden wins, user trust
/// wins), judged within the first MAX_FACES entries so a
/// forged tail is never scanned or cloned.
fn canonical_faces(faces: &[FontFace]) -> Vec<FontFace> {
    let mut out: Vec<FontFace> = Vec::new();
    let mut index: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    for face in faces.iter().take(MAX_FACES) {
        if !valid_face(face) {
            continue;
        }
        let key = identity_key(&face.family, &face.style);
        match index.get(&key) {
            Some(&i) => {
                out[i].enabled = out[i].enabled && face.enabled;
                if face.source == FontSource::User {
                    out[i].source = FontSource::User;
                }
            }
            None => {
                index.insert(key, out.len());
                out.push(face.clone());
            }
        }
    }
    out
}

impl FontInventory {
    pub fn install(&mut self, face: FontFace) -> Result<(), FontsError> {
        if !valid_family(&face.family) || !valid_family(&face.style) {
            return Err(FontsError::InvalidFamily(bounded_render(&face.family, 128)));
        }
        if !valid_weight(face.weight) {
            return Err(FontsError::InvalidWeight(face.weight));
        }
        // Capacity judged before the duplicate scan, so a
        // forged over-full inventory is refused without
        // scanning it.
        if self.faces.len() >= MAX_FACES {
            return Err(FontsError::InventoryFull);
        }
        // Folded identity: case/accent/lookalike twins are one
        // face in every picker, and a respelled user copy must
        // not shadow the protected system face.
        if self
            .faces
            .iter()
            .any(|f| same_identity(&f.family, &f.style, &face.family, &face.style))
        {
            return Err(FontsError::DuplicateFace {
                family: bounded_render(&face.family, 128),
                style: bounded_render(&face.style, 128),
            });
        }
        self.faces.push(face);
        self.faces.sort_by(|a, b| {
            cmp_bounded_str(&a.family, &b.family)
                .then_with(|| a.weight.cmp(&b.weight))
                .then_with(|| cmp_bounded_str(&a.style, &b.style))
        });
        Ok(())
    }

    /// Validate an install candidate by file name before the
    /// backend reads it: only real font extensions pass, as a
    /// bare visible file name. The error payload is bounded,
    /// so a flood name is never cloned into the error.
    pub fn check_install_file(file: &str) -> Result<FontFormat, FontsError> {
        FontFormat::from_file_name(file)
            .ok_or_else(|| FontsError::NotAFontFile(bounded_render(file, 128)))
    }

    pub fn remove(&mut self, family: &str, style: &str) -> Result<FontFace, FontsError> {
        // An identity we cannot validate is unknown, never
        // sanitized into a stored face.
        if !valid_family(family) || !valid_family(style) {
            return Err(FontsError::UnknownFace {
                family: bounded_render(family, 128),
                style: bounded_render(style, 128),
            });
        }
        // Forged excess beyond the inventory cap is dropped
        // before judging, so scans and retain stay bounded.
        self.faces.truncate(MAX_FACES);
        // Remove every matching non-system twin; a system twin
        // stays and does not shield user twins behind it.
        // Only-system is protected.
        let matches = |f: &FontFace| same_identity(&f.family, &f.style, family, style);
        if !self.faces.iter().any(&matches) {
            return Err(FontsError::UnknownFace {
                family: bounded_render(family, 128),
                style: bounded_render(style, 128),
            });
        }
        let Some(idx) = self
            .faces
            .iter()
            .position(|f| matches(f) && f.source != FontSource::System)
        else {
            return Err(FontsError::SystemFaceProtected {
                family: bounded_render(family, 128),
                style: bounded_render(style, 128),
            });
        };
        let removed = self.faces.remove(idx);
        self.faces
            .retain(|f| !(matches(f) && f.source != FontSource::System));
        Ok(removed)
    }

    pub fn set_enabled(
        &mut self,
        family: &str,
        style: &str,
        enabled: bool,
    ) -> Result<(), FontsError> {
        if !valid_family(family) || !valid_family(style) {
            return Err(FontsError::UnknownFace {
                family: bounded_render(family, 128),
                style: bounded_render(style, 128),
            });
        }
        self.faces.truncate(MAX_FACES);
        let mut found = false;
        for face in self
            .faces
            .iter_mut()
            .filter(|f| same_identity(&f.family, &f.style, family, style))
        {
            // All twins, not just the first.
            face.enabled = enabled;
            found = true;
        }
        if !found {
            return Err(FontsError::UnknownFace {
                family: bounded_render(family, 128),
                style: bounded_render(style, 128),
            });
        }
        Ok(())
    }

    /// Distinct family names, sorted, optionally enabled-only
    /// (what a font picker shows). Forged invalid faces never
    /// list, and a hidden twin hides its identity even if an
    /// enabled twin was forged beside it.
    pub fn families(&self, enabled_only: bool) -> Vec<String> {
        let mut set = std::collections::BTreeSet::new();
        for face in canonical_faces(&self.faces) {
            if enabled_only && !face.enabled {
                continue;
            }
            set.insert(face.family);
        }
        set.into_iter().collect()
    }

    pub fn faces_of(&self, family: &str) -> Vec<&FontFace> {
        if !valid_family(family) {
            return Vec::new();
        }
        let folded = fold_identity(family);
        self.faces
            .iter()
            .take(MAX_FACES)
            .filter(|f| {
                valid_family(&f.family)
                    && valid_family(&f.style)
                    && fold_identity(&f.family) == folded
            })
            .collect()
    }

    pub fn search(&self, query: &str) -> Vec<String> {
        // Judged by length and forbidden material before any
        // folding or cloning; an invisible query is refused,
        // never stripped into a match.
        if query.len() > MAX_FAMILY_LEN || has_forbidden_text_char(query) {
            return Vec::new();
        }
        let folded_query = fold_identity(query);
        // Distinct exact family names by reference first; only
        // valid faces within the cap, only matches cloned.
        let distinct: std::collections::BTreeSet<&str> = self
            .faces
            .iter()
            .take(MAX_FACES)
            .filter(|f| valid_face(f))
            .map(|f| f.family.as_str())
            .collect();
        distinct
            .into_iter()
            .filter(|f| fold_identity(f).contains(&folded_query))
            .map(str::to_string)
            .collect()
    }

    /// Canonical export: valid faces only, twins merged
    /// most-restrictive, aggregate byte budget so the output
    /// always reparses within MAX_TEXT_BYTES. Benign exact
    /// inventories export exactly.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for face in canonical_faces(&self.faces) {
            let line = format!(
                "font.{}:{}={}:{}:{}:{}",
                esc(&face.family),
                esc(&face.style),
                face.weight,
                face.format.slug(),
                face.source.slug(),
                if face.enabled { "enabled" } else { "hidden" }
            );
            let extra = line.len() + usize::from(!out.is_empty());
            if out.len().saturating_add(extra) > MAX_TEXT_BYTES {
                continue;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&line);
        }
        out
    }

    pub fn from_text(text: &str) -> Result<(FontInventory, usize), FontsError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(FontsError::TextTooLong(text.len()));
        }
        let mut parser = FaceParser::default();
        let mut skipped = 0usize;
        for line in text.lines() {
            skipped = skipped.saturating_add(parser.apply_line(line));
        }
        parser.sort_faces();
        Ok((
            FontInventory {
                faces: parser.faces,
            },
            skipped,
        ))
    }
}

fn esc(s: &str) -> String {
    foundation::text::escape_colon_equals_field(s)
}

/// Strict inverse of `esc`: only the canonical uppercase
/// escapes the serializer emits are decoded; any other
/// percent spelling is refused rather than decoded into a
/// separator or a second identity. Caller bounds the length
/// before decoding, so the clone is bounded.
fn unesc(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match (chars.next(), chars.next()) {
            (Some('2'), Some('5')) => out.push('%'),
            (Some('3'), Some('A')) => out.push(':'),
            (Some('3'), Some('D')) => out.push('='),
            (Some('0'), Some('A')) => out.push('\n'),
            _ => return None,
        }
    }
    Some(out)
}

/// One classified config line. `exact` is the canonical key
/// spelling; a respelled key judges by folded identity and
/// can only restrict.
enum ConfigLine<'a> {
    Blank,
    Preview {
        value: &'a str,
        exact: bool,
    },
    ShowHidden {
        value: &'a str,
        exact: bool,
    },
    Face {
        family_enc: &'a str,
        style_enc: &'a str,
        value: &'a str,
        exact: bool,
    },
    Unknown,
}

fn classify_line(line: &str) -> ConfigLine<'_> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return ConfigLine::Blank;
    }
    // First `=` (or its fullwidth respelling) splits key/value.
    let mut split = None;
    for (i, c) in line.char_indices() {
        if c == '=' || c == '\u{ff1d}' {
            split = Some((i, c.len_utf8()));
            break;
        }
    }
    let Some((eq, eq_len)) = split else {
        return ConfigLine::Unknown;
    };
    let raw_key = line[..eq].trim();
    let value = &line[eq + eq_len..];
    if raw_key.len() > MAX_KEY_BYTES {
        return ConfigLine::Unknown;
    }
    match fold_config_key(raw_key).as_str() {
        "fontspreview" => {
            return ConfigLine::Preview {
                value,
                exact: raw_key == "fonts.preview",
            }
        }
        "fontsshowhidden" => {
            return ConfigLine::ShowHidden {
                value,
                exact: raw_key == "fonts.show_hidden",
            }
        }
        _ => {}
    }
    // Face key: `font.<family>:<style>`, judged by folded
    // prefix identity under separator/case/fullwidth/invisible
    // respellings of the prefix and the colon.
    let colon = raw_key
        .char_indices()
        .rev()
        .find(|(_, c)| *c == ':' || *c == '\u{ff1a}');
    let Some((colon_at, colon_char)) = colon else {
        return ConfigLine::Unknown;
    };
    let left = &raw_key[..colon_at];
    let style_enc = &raw_key[colon_at + colon_char.len_utf8()..];
    let sep = left.char_indices().find(|(_, c)| {
        matches!(
            c,
            '.' | '_' | '-' | '/' | ' ' | '\u{ff0e}' | '\u{ff3f}' | '\u{ff0d}'
        )
    });
    let Some((sep_at, sep_char)) = sep else {
        return ConfigLine::Unknown;
    };
    if fold_config_key(&left[..sep_at]) != "font" {
        return ConfigLine::Unknown;
    }
    ConfigLine::Face {
        family_enc: &left[sep_at + sep_char.len_utf8()..],
        style_enc,
        value,
        exact: raw_key.starts_with("font.") && colon_char == ':',
    }
}

/// Face-line parser shared by the inventory and settings
/// text forms. Duplicates merge most-restrictive (hidden
/// wins, user trust wins); a respelled key or a wrong-typed
/// field creates/merges a hidden user face, or a restrictive
/// tombstone when weight/format cannot be judged, so a later
/// exact duplicate cannot grant what an earlier corrupt line
/// restricted. Every non-benign occurrence is counted.
#[derive(Default)]
struct FaceParser {
    faces: Vec<FontFace>,
    index: std::collections::HashMap<(String, String), usize>,
    /// Identity -> (force hidden, force user) from corrupt
    /// lines whose face could not be created yet.
    restrictive: std::collections::HashMap<(String, String), (bool, bool)>,
}

impl FaceParser {
    fn sort_faces(&mut self) {
        self.faces.sort_by(|a, b| {
            cmp_bounded_str(&a.family, &b.family)
                .then_with(|| a.weight.cmp(&b.weight))
                .then_with(|| cmp_bounded_str(&a.style, &b.style))
        });
    }

    fn restrict_identity(&mut self, key: (String, String)) {
        if let Some(&i) = self.index.get(&key) {
            self.faces[i].enabled = false;
            self.faces[i].source = FontSource::User;
        } else if self.index.len() + self.restrictive.len() < MAX_FACE_SLOTS {
            self.restrictive.insert(key, (true, true));
        }
    }

    /// Apply one face line; returns the counted-skip delta.
    /// Singleton handling lives in FontsSettings.
    fn apply_face(
        &mut self,
        family_enc: &str,
        style_enc: &str,
        value: &str,
        exact_key: bool,
    ) -> usize {
        // Encoded fields judged by length before decoding.
        if family_enc.len() > MAX_ENCODED_FIELD_BYTES || style_enc.len() > MAX_ENCODED_FIELD_BYTES {
            return 1;
        }
        let (Some(family), Some(style)) = (unesc(family_enc), unesc(style_enc)) else {
            return 1;
        };
        // An invalid identity is refused outright, never
        // folded/sanitized into a stored face or a tombstone
        // against a different identity.
        if !valid_family(&family) || !valid_family(&style) {
            return 1;
        }
        let key = identity_key(&family, &style);
        let duplicate = self.index.contains_key(&key) || self.restrictive.contains_key(&key);
        let mut fields = value.trim().split(':');
        let weight_raw = fields.next().unwrap_or("");
        let format_raw = fields.next().unwrap_or("");
        let source_raw = fields.next().unwrap_or("");
        let enabled_raw = fields.next().unwrap_or("");
        let extra = fields.next().is_some();
        // Canonical weight only: three digits, 100..=900 step
        // 100. `+400`, `0400`, `400.0`, fullwidth digits, and
        // floods are wrong-typed, never clamped into validity.
        let weight = (weight_raw.len() == 3 && weight_raw.bytes().all(|b| b.is_ascii_digit()))
            .then(|| weight_raw.parse::<u16>().ok())
            .flatten()
            .filter(|w| valid_weight(*w));
        let format = FontFormat::from_slug(format_raw);
        let source = FontSource::from_slug(source_raw);
        let enabled = match enabled_raw {
            "enabled" => Some(true),
            "hidden" => Some(false),
            _ => None,
        };
        let clean = exact_key && !extra && source.is_some() && enabled.is_some();
        let (Some(weight), Some(format)) = (weight, format) else {
            // Weight/format cannot be judged: restrict the
            // identity so no later duplicate grants it.
            self.restrict_identity(key);
            return 1;
        };
        // A respelled key, an extra field, or wrong-typed
        // source/enabled can only restrict: hidden, user trust.
        let mut face = FontFace {
            family,
            style,
            weight,
            format,
            source: if clean {
                source.unwrap_or(FontSource::User)
            } else {
                FontSource::User
            },
            enabled: clean && enabled.unwrap_or(false),
        };
        if let Some(&(force_hidden, force_user)) = self.restrictive.get(&key) {
            if force_hidden {
                face.enabled = false;
            }
            if force_user {
                face.source = FontSource::User;
            }
        }
        match self.index.get(&key) {
            Some(&i) => {
                self.faces[i].enabled = self.faces[i].enabled && face.enabled;
                if face.source == FontSource::User {
                    self.faces[i].source = FontSource::User;
                }
                1 // duplicate counted, merged most-restrictive
            }
            None => {
                if self.faces.len() >= MAX_FACES
                    || self.index.len() + self.restrictive.len() >= MAX_FACE_SLOTS
                {
                    return 1;
                }
                self.index.insert(key, self.faces.len());
                self.faces.push(face);
                usize::from(!clean || duplicate)
            }
        }
    }

    /// Restrictive judgement for an over-long line, from its
    /// bounded head only: a known key with a flooded value
    /// still restricts; anything else is inert. Returns the
    /// counted-skip delta for singleton keys so the settings
    /// parser can mark them seen; face tombstones are applied
    /// here directly.
    fn apply_overlong_head(&mut self, line: &str) -> Option<ConfigLine<'static>> {
        let mut head_end = MAX_LINE_BYTES.min(line.len());
        while head_end > 0 && !line.is_char_boundary(head_end) {
            head_end -= 1;
        }
        match classify_line(&line[..head_end]) {
            ConfigLine::Face {
                family_enc,
                style_enc,
                ..
            } => {
                if family_enc.len() <= MAX_ENCODED_FIELD_BYTES
                    && style_enc.len() <= MAX_ENCODED_FIELD_BYTES
                {
                    if let (Some(family), Some(style)) = (unesc(family_enc), unesc(style_enc)) {
                        if valid_family(&family) && valid_family(&style) {
                            self.restrict_identity(identity_key(&family, &style));
                        }
                    }
                }
                None
            }
            ConfigLine::Preview { .. } => Some(ConfigLine::Preview {
                value: "",
                exact: false,
            }),
            ConfigLine::ShowHidden { .. } => Some(ConfigLine::ShowHidden {
                value: "",
                exact: false,
            }),
            _ => None,
        }
    }

    /// Inventory-form line: faces judged, everything else
    /// unknown counted, blanks/comments free.
    fn apply_line(&mut self, line: &str) -> usize {
        if line.len() > MAX_LINE_BYTES {
            self.apply_overlong_head(line);
            return 1;
        }
        match classify_line(line) {
            ConfigLine::Blank => 0,
            ConfigLine::Face {
                family_enc,
                style_enc,
                value,
                exact,
            } => self.apply_face(family_enc, style_enc, value, exact),
            _ => 1,
        }
    }
}

/// Page preferences rendered as the Fonts rows.
#[derive(Clone, PartialEq, Eq)]
pub struct FontsSettings {
    pub inventory: FontInventory,
    /// Preview sample text (bounded, control/invisible-free).
    pub preview_text: String,
    /// Show hidden faces in the list.
    pub show_hidden: bool,
}

impl std::fmt::Debug for FontsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FontsSettings")
            .field("inventory", &self.inventory)
            .field("preview_text", &bounded_render(&self.preview_text, 256))
            .field("show_hidden", &self.show_hidden)
            .finish()
    }
}

impl Default for FontsSettings {
    fn default() -> Self {
        FontsSettings {
            inventory: FontInventory::default(),
            preview_text: "The quick brown fox jumps over the lazy dog".into(),
            show_hidden: false,
        }
    }
}

impl FontsSettings {
    pub fn set_preview(&mut self, text: &str) -> Result<(), FontsError> {
        if !valid_preview(text) {
            return Err(FontsError::InvalidFamily(bounded_render(text, 128)));
        }
        self.preview_text = text.to_string();
        Ok(())
    }

    pub fn to_text(&self) -> String {
        // Invalid forged preview exports as the default, never
        // control/invisible text the loader counts. Output is
        // bounded and reparses clean; benign exact settings
        // export exactly.
        let preview = if valid_preview(&self.preview_text) {
            self.preview_text.clone()
        } else {
            FontsSettings::default().preview_text
        };
        let mut lines = vec![
            format!("fonts.preview={}", esc(&preview)),
            format!("fonts.show_hidden={}", self.show_hidden),
        ];
        let inv = self.inventory.to_text();
        if !inv.is_empty() {
            lines.push(inv);
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize is an
    /// error (never silently defaults). Keys judge by folded
    /// identity: a respelled or wrong-typed key/value can
    /// restrict but never grant, duplicates merge
    /// most-restrictive (show_hidden: hidden wins; preview:
    /// first exact valid wins and any occurrence blocks later
    /// ones; faces: hidden/user wins), and every non-benign
    /// occurrence is counted. Floods are judged by total,
    /// line, key, field, face, and slot budgets before
    /// folding, decoding, or cloning.
    pub fn from_text_counted(text: &str) -> Result<(FontsSettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES + 4096 {
            return Err(format!(
                "fonts settings text is {} bytes (max {})",
                text.len(),
                MAX_TEXT_BYTES + 4096
            ));
        }
        let mut s = FontsSettings::default();
        let mut skipped = 0usize;
        let mut seen_preview = false;
        let mut seen_show_hidden = false;
        let mut parser = FaceParser::default();
        // A preview occurrence: only the first exact valid
        // value is stored; any occurrence (respelled,
        // wrong-typed, duplicate) is counted and blocks later
        // ones from granting a different preview.
        macro_rules! apply_preview {
            ($value:expr, $exact:expr) => {{
                let value: &str = $value;
                let stored = !seen_preview
                    && $exact
                    && value.len() <= MAX_ENCODED_PREVIEW_BYTES
                    && unesc(value).is_some_and(|v| s.set_preview(&v).is_ok());
                if !stored {
                    skipped = skipped.saturating_add(1);
                }
                seen_preview = true;
            }};
        }
        // A show_hidden occurrence: only exact `true` grants;
        // respelled/wrong-typed/duplicate occurrences merge
        // most-restrictive (false wins in either order).
        macro_rules! apply_show_hidden {
            ($value:expr, $exact:expr) => {{
                let value = $value.trim();
                let candidate = $exact && value == "true";
                if seen_show_hidden || !$exact || !matches!(value, "true" | "false") {
                    skipped = skipped.saturating_add(1);
                }
                s.show_hidden = if seen_show_hidden {
                    s.show_hidden && candidate
                } else {
                    candidate
                };
                seen_show_hidden = true;
            }};
        }
        for line in text.lines() {
            if line.len() > MAX_LINE_BYTES {
                // Flooded line counted; a known key in its
                // bounded head still restricts.
                skipped = skipped.saturating_add(1);
                match parser.apply_overlong_head(line) {
                    Some(ConfigLine::Preview { .. }) => {
                        seen_preview = true;
                    }
                    Some(ConfigLine::ShowHidden { .. }) => {
                        s.show_hidden = false;
                        seen_show_hidden = true;
                    }
                    _ => {}
                }
                continue;
            }
            match classify_line(line) {
                ConfigLine::Blank => {}
                ConfigLine::Preview { value, exact } => apply_preview!(value, exact),
                ConfigLine::ShowHidden { value, exact } => {
                    apply_show_hidden!(value, exact)
                }
                ConfigLine::Face {
                    family_enc,
                    style_enc,
                    value,
                    exact,
                } => {
                    skipped = skipped
                        .saturating_add(parser.apply_face(family_enc, style_enc, value, exact));
                }
                ConfigLine::Unknown => skipped = skipped.saturating_add(1),
            }
        }
        parser.sort_faces();
        s.inventory = FontInventory {
            faces: parser.faces,
        };
        Ok((s, skipped))
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> FontsSettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn face(family: &str, style: &str, weight: u16, source: FontSource) -> FontFace {
        FontFace {
            family: family.into(),
            style: style.into(),
            weight,
            format: FontFormat::TrueType,
            source,
            enabled: true,
        }
    }

    #[test]
    fn inventory_rules() {
        let mut inv = FontInventory::default();
        inv.install(face("Inter", "Regular", 400, FontSource::System))
            .unwrap();
        inv.install(face("Inter", "Bold", 700, FontSource::System))
            .unwrap();
        inv.install(face("Fira Code", "Regular", 400, FontSource::User))
            .unwrap();
        assert_eq!(inv.families(false), vec!["Fira Code", "Inter"]);
        assert!(matches!(
            inv.install(face("Inter", "Regular", 400, FontSource::User)),
            Err(FontsError::DuplicateFace { .. })
        ));
        assert!(matches!(
            inv.install(face("X", "Regular", 450, FontSource::User)),
            Err(FontsError::InvalidWeight(450))
        ));
        assert!(matches!(
            inv.remove("Inter", "Regular"),
            Err(FontsError::SystemFaceProtected { .. })
        ));
        inv.set_enabled("Inter", "Regular", false).unwrap();
        inv.set_enabled("Inter", "Bold", false).unwrap();
        assert_eq!(inv.families(true), vec!["Fira Code"]);
        inv.remove("Fira Code", "Regular").unwrap();
        assert_eq!(inv.search("int"), vec!["Inter"]);
        assert_eq!(
            FontInventory::check_install_file("MyFont.OTF").unwrap(),
            FontFormat::OpenType
        );
        assert!(FontInventory::check_install_file("evil.exe").is_err());
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut s = FontsSettings::default();
        s.inventory
            .install(face("Inter", "Bold Italic", 700, FontSource::User))
            .unwrap();
        s.set_preview("Pack my box").unwrap();
        assert_eq!(FontsSettings::from_text(&s.to_text()), s);
        let (inv, skipped) =
            FontInventory::from_text("font.Inter:Regular=400:ttf:system:enabled\ngarbage").unwrap();
        assert_eq!(inv.faces.len(), 1);
        assert_eq!(skipped, 1);
        assert!(FontInventory::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        assert!(s.set_preview(&"x".repeat(MAX_PREVIEW_LEN + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl FontsSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys; system faces are hide-only, never removable.
    /// Forged faces/preview are judged before formatting a
    /// row: only canonical valid faces list (bounded count),
    /// and the preview renders bounded with head, true length,
    /// and tail hash when it is not benign exact text.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let faces = canonical_faces(&self.inventory.faces);
        let hidden = faces.iter().filter(|f| !f.enabled).count();
        let mut rows = vec![
            row_toggle(
                "fonts.show_hidden",
                "Show hidden fonts",
                "Show hidden faces in the font list; stored preference",
                self.show_hidden,
            ),
            row_info(
                "fonts.preview",
                "Preview text",
                "Sample text used in font previews",
                bounded_render(&self.preview_text, 256),
            ),
            row_info(
                "fonts.face_count",
                "Installed fonts",
                "System faces can be hidden but not removed",
                format!("{} faces, {hidden} hidden", faces.len()),
            ),
        ];
        for face in faces.iter().take(32) {
            rows.push(row_info(
                &format!(
                    "fonts.face.{}.{}",
                    bounded_render(&face.family, 128),
                    bounded_render(&face.style, 128)
                ),
                &bounded_render(&face.family, 128),
                &bounded_render(&face.style, 128),
                if face.enabled {
                    "Shown".into()
                } else {
                    "Hidden".into()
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
        let rows = FontsSettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "fonts.show_hidden"));
        assert!(rows.iter().any(|r| r.id == "fonts.preview"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn counted_parse_garbage_bool_preview_and_oversize() {
        let long_preview = "x".repeat(MAX_PREVIEW_LEN + 1);
        let text = format!("fonts.show_hidden=banana\nfonts.preview={long_preview}\n");
        let (s, skipped) = FontsSettings::from_text_counted(&text).unwrap();
        assert_eq!(skipped, 2);
        assert!(!s.show_hidden);
        assert!(FontsSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 4097)).is_err());
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    fn face(family: &str, style: &str, source: FontSource) -> FontFace {
        FontFace {
            family: family.into(),
            style: style.into(),
            weight: 400,
            format: FontFormat::TrueType,
            source,
            enabled: true,
        }
    }
    #[test]
    fn proof7_case_variant_duplicate_face_refused() {
        let mut inv = FontInventory::default();
        inv.install(face("Arial", "Regular", FontSource::System))
            .unwrap();
        // Same face under different case: duplicate in pickers,
        // ambiguous remove/set_enabled, and a way to shadow the
        // protected system face with a removable user copy.
        assert!(inv
            .install(face("arial", "regular", FontSource::User))
            .is_err());
        assert_eq!(inv.faces.len(), 1);
    }
    #[test]
    fn proof7_check_install_file_rejects_paths_and_junk_names() {
        for bad in [
            "../../etc/evil.ttf",
            "/tmp/evil.ttf",
            "a/b.ttf",
            ".ttf",
            "evil.ttf\0",
            " evil.ttf",
            "evil.ttf ",
            "..ttf",
            ".hidden.ttf",
        ] {
            assert!(
                FontInventory::check_install_file(bad).is_err(),
                "{bad:?} accepted"
            );
        }
        assert_eq!(
            FontInventory::check_install_file("DejaVuSans.ttf").unwrap(),
            FontFormat::TrueType
        );
        assert_eq!(
            FontInventory::check_install_file("My Font.OTF").unwrap(),
            FontFormat::OpenType
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    fn face(family: &str, style: &str) -> FontFace {
        FontFace {
            family: family.into(),
            style: style.into(),
            weight: 400,
            format: FontFormat::TrueType,
            source: FontSource::User,
            enabled: true,
        }
    }

    #[test]
    fn proof16_font_lookup_case_insensitive_like_install() {
        let mut inv = FontInventory::default();
        inv.install(face("Arial", "Regular")).unwrap();
        assert_eq!(inv.faces_of("arial").len(), 1, "faces_of case-split");
        inv.set_enabled("arial", "regular", false)
            .expect("set_enabled case-split");
        assert!(!inv.faces[0].enabled);
        inv.remove("ARIAL", "REGULAR").expect("remove case-split");
        assert!(inv.faces.is_empty());
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_fonts_duplicate_singletons_first_wins_counted() {
        let (s, skipped) = FontsSettings::from_text_counted(
            "fonts.show_hidden=false\nfonts.show_hidden=true\nfonts.preview=Safe\nfonts.preview=Pwned\n",
        ).unwrap();
        assert!(!s.show_hidden, "duplicate show_hidden last-won");
        assert_eq!(s.preview_text, "Safe");
        assert_eq!(skipped, 2, "duplicates not counted");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn proof24_face(source: FontSource) -> FontFace {
        FontFace {
            family: "Crabby Sans".into(),
            style: "Regular".into(),
            weight: 400,
            format: FontFormat::TrueType,
            source,
            enabled: true,
        }
    }
    #[test]
    fn proof24_duplicate_twins_and_to_text_canonical() {
        let mut inv = FontInventory {
            faces: vec![
                proof24_face(FontSource::User),
                proof24_face(FontSource::User),
            ],
        };
        inv.set_enabled("Crabby Sans", "Regular", false).unwrap();
        assert!(
            inv.families(true).is_empty(),
            "hidden twin still listed enabled"
        );
        // System twin first must not shield the removable user twin.
        let mut inv = FontInventory {
            faces: vec![
                proof24_face(FontSource::System),
                proof24_face(FontSource::User),
            ],
        };
        inv.remove("Crabby Sans", "Regular").unwrap();
        assert_eq!(inv.faces.len(), 1);
        assert_eq!(inv.faces[0].source, FontSource::System);
        // to_text emits only valid deduplicated faces.
        let mut bad = proof24_face(FontSource::User);
        bad.weight = 0;
        let inv = FontInventory {
            faces: vec![
                proof24_face(FontSource::User),
                proof24_face(FontSource::User),
                bad,
            ],
        };
        let (back, skipped) = FontInventory::from_text(&inv.to_text()).unwrap();
        assert_eq!(back.faces.len(), 1);
        assert_eq!(skipped, 0, "to_text emitted unparseable faces");
        let settings = FontsSettings {
            inventory: FontInventory::default(),
            preview_text: "bad\u{7}preview".into(),
            show_hidden: false,
        };
        let (back, skipped) = FontsSettings::from_text_counted(&settings.to_text()).unwrap();
        assert_eq!(
            skipped, 0,
            "control preview emitted: {:?}",
            back.preview_text
        );
        assert!(!back.preview_text.contains('\u{7}'));
    }
}

#[cfg(test)]
mod chief0311_tests {
    use super::*;

    fn face(family: &str, style: &str) -> FontFace {
        FontFace {
            family: family.into(),
            style: style.into(),
            weight: 400,
            format: FontFormat::TrueType,
            source: FontSource::User,
            enabled: true,
        }
    }

    #[test]
    fn chief0311_search_and_export_dedup_case_folded() {
        let mut inv = FontInventory::default();
        // Forged duplicates pushed directly, bypassing install.
        inv.faces = vec![
            face("Inter", "Regular"),
            face("inter", "regular"),
            face("Inter", "Bold"),
            face("Fira Code", "Regular"),
            face("Fira Code", "Regular"),
        ];
        // Exact-case distinct families both match, sorted.
        assert_eq!(inv.search("INT"), vec!["Inter", "inter"]);
        assert_eq!(inv.search("code"), vec!["Fira Code"]);
        assert_eq!(inv.search(""), vec!["Fira Code", "Inter", "inter"]);
        let text = inv.to_text();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(text.contains("font.Inter:Regular="), "{text}");
        assert!(!text.contains("font.inter:regular="), "{text}");
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    fn face(family: &str, style: &str, source: FontSource, enabled: bool) -> FontFace {
        FontFace {
            family: family.into(),
            style: style.into(),
            weight: 400,
            format: FontFormat::TrueType,
            source,
            enabled,
        }
    }

    #[test]
    fn pin_invisible_class_and_identity_refusal_benign_twins_exact() {
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        for c in [
            '\u{00ad}',
            '\u{0600}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{202e}',
            '\u{2060}',
            '\u{feff}',
            '\u{fff9}',
            '\u{110bd}',
            '\u{13430}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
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
            '\u{e0000}',
            '\u{e0fff}',
        ] {
            assert!(is_invisible_char(c), "U+{:04X}", c as u32);
            let mut inv = FontInventory::default();
            assert!(inv
                .install(face(
                    &format!("Inter{c}"),
                    "Regular",
                    FontSource::User,
                    true
                ))
                .is_err());
            let mut s = FontsSettings::default();
            assert!(s.set_preview(&format!("hi{c}")).is_err());
            assert!(FontInventory::check_install_file(&format!("Inter{c}.ttf")).is_err());
        }
        assert!(!is_invisible_char('a'));
        // Punctuation/invisible/lookalike-space-only identities
        // refuse, never sanitize into another identity.
        let mut inv = FontInventory::default();
        for bad in [
            "!!!",
            "\u{3164}\u{ffa0}",
            "\u{2800}",
            "Fira  Code",
            "Fira\u{00a0}Code",
            "\u{0301}Inter",
            "Inter = Regular",
        ] {
            assert!(
                inv.install(face(bad, "Regular", FontSource::User, true))
                    .is_err(),
                "{bad:?} accepted"
            );
        }
        // Benign twins exact, folded twins are one identity.
        inv.install(face("Inter", "Regular", FontSource::System, true))
            .unwrap();
        inv.install(face("Fira Code", "Regular", FontSource::User, true))
            .unwrap();
        inv.install(face("Caf\u{00e9}", "Regular", FontSource::User, true))
            .unwrap();
        inv.install(face("Arial", "Regular", FontSource::System, true))
            .unwrap();
        assert!(inv
            .install(face("Cafe\u{0301}", "Regular", FontSource::User, true))
            .is_err());
        assert!(inv
            .install(face("\u{0410}rial", "Regular", FontSource::User, true))
            .is_err());
        assert_eq!(inv.search("int"), vec!["Inter"]);
        assert_eq!(inv.search("cafe"), vec!["Caf\u{00e9}"]);
        assert_eq!(inv.faces_of("Cafe\u{0301}").len(), 1);
        // Invisible respellings never reach the stored face.
        assert!(inv.set_enabled("Inter\u{200b}", "Regular", false).is_err());
        assert!(
            inv.faces
                .iter()
                .find(|f| f.family == "Inter")
                .unwrap()
                .enabled
        );
        assert!(inv.search("Int\u{200b}er").is_empty());
        assert!(inv.remove("Inter", "Regular\u{3164}").is_err());
        assert_eq!(
            FontInventory::check_install_file("My Font.OTF").unwrap(),
            FontFormat::OpenType
        );
        for bad in [
            "!!!.ttf",
            "\u{3164}.ttf",
            "evil\u{2800}.ttf",
            "evil.ttf:stream",
        ] {
            assert!(FontInventory::check_install_file(bad).is_err(), "{bad:?}");
        }
        // Weight boundaries exact.
        let mut inv = FontInventory::default();
        for (weight, ok) in [
            (100, true),
            (900, true),
            (0, false),
            (99, false),
            (1000, false),
        ] {
            let mut f = face(&format!("W{weight}"), "Regular", FontSource::User, true);
            f.weight = weight;
            assert_eq!(inv.install(f).is_ok(), ok, "weight {weight}");
        }
    }

    #[test]
    fn pin_folded_keys_restrict_never_grant_duplicates_most_restrictive() {
        // Benign exact config parses exactly, nothing counted.
        let (s, skipped) = FontsSettings::from_text_counted(
            "fonts.preview=Pack my box\nfonts.show_hidden=true\n\
             font.Inter:Regular=400:ttf:system:enabled\n",
        )
        .unwrap();
        assert_eq!(skipped, 0);
        assert!(s.show_hidden);
        assert_eq!(s.preview_text, "Pack my box");
        assert_eq!(s.inventory.faces[0].source, FontSource::System);
        assert!(s.inventory.faces[0].enabled);

        // Respelled show_hidden can only restrict.
        for text in [
            "FONTS.SHOW_HIDDEN=true\n",
            "fonts\u{200b}.show_hidden=true\n",
            "fonts-show-hidden=true\n",
            "\u{ff46}\u{ff4f}\u{ff4e}\u{ff54}\u{ff53}\u{ff0e}\u{ff53}\u{ff48}\u{ff4f}\u{ff57}\u{ff3f}\u{ff48}\u{ff49}\u{ff44}\u{ff44}\u{ff45}\u{ff4e}=true\n",
            "fonts.show_hidden=TRUE\n",
            "fonts.show_hidden=banana\nfonts.show_hidden=true\n",
            "fonts.show_hidden=true\nfonts.show_hidden=false\n",
            "fonts.show_hidden=false\nfonts.show_hidden=true\n",
        ] {
            let (s, skipped) = FontsSettings::from_text_counted(text).unwrap();
            assert!(!s.show_hidden, "{text:?} granted");
            assert!(skipped >= 1, "{text:?} not counted");
        }

        // Respelled/wrong-typed preview keeps the default and
        // blocks a later exact grant.
        for text in [
            "FONTS.PREVIEW=Pwned\nfonts.preview=Safe\n",
            "fonts.preview=bad\u{200b}text\nfonts.preview=Safe\n",
            "fonts.preview=%zz\nfonts.preview=Safe\n",
        ] {
            let (s, skipped) = FontsSettings::from_text_counted(text).unwrap();
            assert_eq!(
                s.preview_text,
                FontsSettings::default().preview_text,
                "{text:?}"
            );
            assert_eq!(skipped, 2, "{text:?}");
        }

        // Respelled face keys and wrong-typed fields create a
        // hidden user face, never an enabled system face.
        for text in [
            "FONT.Inter:Regular=400:ttf:system:enabled\n",
            "font_Inter:Regular=400:ttf:system:enabled\n",
            "font.Inter:Regular=400:ttf:SYSTEM:enabled\n",
            "font.Inter:Regular=400:ttf:system:Enabled\n",
            "font.Inter:Regular=400:ttf:system:enabled:extra\n",
        ] {
            let (inv, skipped) = FontInventory::from_text(text).unwrap();
            assert_eq!(inv.faces.len(), 1, "{text:?}");
            assert!(!inv.faces[0].enabled, "{text:?} granted enabled");
            assert_eq!(inv.faces[0].source, FontSource::User, "{text:?}");
            assert_eq!(skipped, 1, "{text:?}");
        }
        // Duplicate faces merge most-restrictive in either order.
        for text in [
            "font.Inter:Regular=400:ttf:system:enabled\nfont.Inter:Regular=400:ttf:user:hidden\n",
            "font.Inter:Regular=400:ttf:user:hidden\nfont.Inter:Regular=400:ttf:system:enabled\n",
        ] {
            let (inv, skipped) = FontInventory::from_text(text).unwrap();
            assert_eq!(inv.faces.len(), 1);
            assert!(!inv.faces[0].enabled);
            assert_eq!(inv.faces[0].source, FontSource::User);
            assert_eq!(skipped, 1);
        }
        // Wrong-typed weight tombstones the identity: a later
        // exact line cannot grant enabled/system.
        let (inv, skipped) = FontInventory::from_text(
            "font.Inter:Regular=+400:ttf:system:enabled\n\
             font.Inter:Regular=400:ttf:system:enabled\n",
        )
        .unwrap();
        assert_eq!(inv.faces.len(), 1);
        assert!(!inv.faces[0].enabled);
        assert_eq!(inv.faces[0].source, FontSource::User);
        assert_eq!(skipped, 2);
        let (inv, skipped) =
            FontInventory::from_text("font.Inter:Regular=0400:ttf:system:enabled\n").unwrap();
        assert!(inv.faces.is_empty());
        assert_eq!(skipped, 1);
    }

    #[test]
    fn pin_serializer_injection_proof_reparsing_benign_exact() {
        // Benign punctuation/percent preview and family twins
        // round-trip exactly and cannot forge a second line.
        let mut s = FontsSettings::default();
        s.set_preview("100% : = %0A fonts.show_hidden=true")
            .unwrap();
        s.inventory
            .install(face("100% Sans", "Regular", FontSource::User, true))
            .unwrap();
        let text = s.to_text();
        assert_eq!(text.lines().count(), 3, "{text}");
        let (back, skipped) = FontsSettings::from_text_counted(&text).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(back, s);
        assert!(!back.show_hidden);

        // Encoded injection in a hand-edited file is counted,
        // never decoded into a granting line.
        let (s, skipped) = FontsSettings::from_text_counted(
            "fonts.preview=%0Afonts.show_hidden%3Dtrue\nfonts.show_hidden=false\n",
        )
        .unwrap();
        assert_eq!(s.preview_text, FontsSettings::default().preview_text);
        assert!(!s.show_hidden);
        assert_eq!(skipped, 1);

        // Forged invalid preview/faces and inconsistent twins
        // export canonically: reparse is clean and restrictive.
        let forged = FontsSettings {
            inventory: FontInventory {
                faces: vec![
                    face("Inter", "Regular", FontSource::System, true),
                    face("Inter", "Regular", FontSource::User, false),
                    face("Bad\u{200b}Face", "Regular", FontSource::System, true),
                    face("!!!", "Regular", FontSource::System, true),
                ],
            },
            preview_text: "bad\u{3164}preview".into(),
            show_hidden: false,
        };
        let text = forged.to_text();
        assert!(!text.chars().any(is_invisible_char), "{text:?}");
        let (back, skipped) = FontsSettings::from_text_counted(&text).unwrap();
        assert_eq!(skipped, 0, "{text}");
        assert_eq!(back.preview_text, FontsSettings::default().preview_text);
        assert_eq!(back.inventory.faces.len(), 1);
        assert!(!back.inventory.faces[0].enabled);
        assert_eq!(back.inventory.faces[0].source, FontSource::User);

        // Aggregate byte budget: worst-case valid faces export
        // within the reparse cap and reparse clean.
        let faces = (0..MAX_FACES)
            .map(|i| {
                face(
                    &format!("Family{i:04} {}", "%".repeat(80)),
                    &format!("{}R", "%".repeat(90)),
                    FontSource::User,
                    true,
                )
            })
            .collect();
        let inv = FontInventory { faces };
        let text = inv.to_text();
        assert!(text.len() <= MAX_TEXT_BYTES, "{}", text.len());
        let (back, skipped) = FontInventory::from_text(&text).unwrap();
        assert_eq!(skipped, 0);
        assert!(!back.faces.is_empty() && back.faces.len() < MAX_FACES);
    }

    #[test]
    fn pin_bounded_debug_display_rows_and_floods() {
        let flood = "A".repeat(100_000);
        let forged = FontFace {
            family: flood.clone(),
            style: flood.clone(),
            weight: 400,
            format: FontFormat::TrueType,
            source: FontSource::User,
            enabled: true,
        };
        let dbg = format!("{forged:?}");
        assert!(dbg.len() < 1024, "Debug flood: {}", dbg.len());
        assert!(dbg.contains("100000 bytes"), "{dbg}");
        // Distinct floods stay distinct via the tail hash.
        let mut other = forged.clone();
        other.family = format!("{}B", "A".repeat(99_999));
        assert_ne!(dbg, format!("{other:?}"));
        // Benign Debug is exact.
        let benign = face("Inter", "Regular", FontSource::System, true);
        assert!(format!("{benign:?}").contains("\"Inter\""));

        let err = FontsError::InvalidFamily(flood.clone());
        assert!(format!("{err}").len() < 512);
        assert!(format!("{err:?}").len() < 512);
        // Flood inputs are judged before cloning into errors.
        match FontInventory::check_install_file(&format!("{flood}.ttf")) {
            Err(FontsError::NotAFontFile(name)) => assert!(name.len() < 256),
            other => panic!("unexpected {other:?}"),
        }
        let mut s = FontsSettings::default();
        match s.set_preview(&flood) {
            Err(FontsError::InvalidFamily(name)) => assert!(name.len() < 256),
            other => panic!("unexpected {other:?}"),
        }
        assert!(s.inventory.search(&flood).is_empty());

        // Forged over-cap inventory: every sink stays bounded
        // and canonical, hidden twin hides the identity.
        let mut faces = vec![
            face("Inter", "Regular", FontSource::System, true),
            face("Inter", "Regular", FontSource::User, false),
        ];
        faces.extend((0..5000).map(|_| face("Inter", "Regular", FontSource::User, true)));
        let settings = FontsSettings {
            inventory: FontInventory { faces },
            preview_text: flood,
            show_hidden: true,
        };
        assert_eq!(settings.inventory.families(false), vec!["Inter"]);
        assert!(settings.inventory.families(true).is_empty());
        assert_eq!(settings.inventory.search("int"), vec!["Inter"]);
        assert_eq!(settings.inventory.to_text().lines().count(), 1);
        let rows = settings.rows();
        assert!(rows.len() <= 35, "rows flood: {}", rows.len());
        assert!(rows.iter().all(|r| {
            r.id.len() < 512
                && r.label.len() < 512
                && r.desc.len() < 512
                && match &r.kind {
                    crate::settings::RowKind::Info(v) => v.len() < 512,
                    _ => true,
                }
        }));
        let dbg = format!("{settings:?}");
        assert!(dbg.len() < 8192, "settings Debug flood: {}", dbg.len());
        assert!(!dbg.chars().any(is_invisible_char));
    }
}
