//! Settings complete-OS depth: Family Safety — local-only
//! child profile model.
//!
//! The classic Family Safety applet manages child accounts,
//! screen-time limits, bedtime windows, allowed apps, blocked
//! web categories, and activity reporting. This module is the
//! pure model: child profiles and their limits, validation,
//! remaining-time and bedtime helpers, and bounded text
//! serialization. It performs no I/O, has no cloud account,
//! and never probes usage or enforces anything — the settings
//! backend supplies real usage figures, applies limits, and
//! stores activity locally; the model never invents state
//! about what a child actually did.
//!
//! Honest bounded transitions: identities (child names, app
//! and category entries) must carry a visible alphanumeric and
//! no invisible/default-ignorable material, and are refused —
//! never sanitized into a different identity. Config keys are
//! judged folded (case/separator/fullwidth/circled/combining/
//! invisible/Cyrillic-Greek confusable/accented spellings) and
//! restrict, never grant: a respelled or wrong-typed
//! restrictive line fails closed, duplicates merge
//! most-restrictive in either order, and a malformed child
//! line tombstones that profile (zero minutes, near-full
//! bedtime, no allowed apps, filter and reporting on) instead
//! of dropping the child into unrestricted defaults. Every
//! non-canonical line is counted in the skipped total so
//! consumers still see the state as corrupt. Serialization of
//! forged public-field state is bounded, injection-proof, and
//! reparses to the tightened state; benign state round-trips
//! exactly. There is no audit, executor, argv, or credential
//! surface in this module.
//!
//! Owed verification is named in [`TESTING_BACKLOG_OWED`] and
//! is not claimed done.

/// Owed verification, named in every bundle report:
/// real-hardware family smoke on Windows/macOS/Linux (child
/// profile creation, screen-time and bedtime enforcement
/// read-back, web-filter and activity-reporting toggles,
/// screen-reader announcement). Owner: chief/hardware. Not
/// claimed done.
pub const TESTING_BACKLOG_OWED: &str = "owner chief/hardware: real-hardware family smoke on Windows/macOS/Linux (child profile creation, screen-time/bedtime enforcement read-back, web-filter/activity-reporting toggles, screen-reader announcement); not claimed done";

pub const MAX_CHILDREN: usize = 16;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_ALLOWED_APPS: usize = 64;
pub const MAX_BLOCKED_CATEGORIES: usize = 32;
pub const MAX_ENTRY_LEN: usize = 96;
/// A daily limit cannot exceed the minutes in a day.
pub const MAX_SCREEN_TIME_MINS: u32 = 24 * 60;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;
/// Bounded scan window over a forged public-field children
/// vec when serializing: duplicates inside the window still
/// merge most-restrictive, entries past it are never served.
const MAX_CHILD_SCAN: usize = 64;
/// Sentinel allowed-apps entry for a tombstoned profile: an
/// empty list means unrestricted, so "no apps" must be a
/// non-empty list that no real app identity matches.
const NO_APPS_SENTINEL: &str = "family-tombstone-no-apps";
/// Sentinel blocked category for a tombstoned profile or an
/// unjudgeable blocked entry.
const BLOCKED_SENTINEL: &str = "family-tombstone-blocked";
/// Generated identity for a child line whose name cannot be
/// judged: the profile is tombstoned under this name rather
/// than sanitized into somebody else's identity.
const TOMBSTONE_NAME: &str = "family-tombstone";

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
/// alphanumeric fillers (U+115F/U+1160/U+3164/U+FFA0),
/// Braille blank U+2800, Khmer inherent, grapheme joiner,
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

/// At least one visible alphanumeric. The alphanumeric
/// fillers are alphanumeric to Unicode, so the invisible
/// class is excluded first.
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
    // Hash only bounded head/tail material; the true length
    // rides in the rendered suffix, so distinct floods stay
    // distinct.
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

/// Render at most `max_chars` clean chars; overflow or
/// forbidden material keeps head, true byte length, and a
/// tail hash. Benign in-cap text is exact.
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

/// Bound a hostile string before echoing it in a
/// message/Debug/row.
pub fn bounded_echo(text: &str) -> String {
    bounded_render(text, 32)
}

/// Bounded echo for error construction: valid names/entries
/// stay exact; floods keep head, true length, and tail hash.
fn bounded_name(text: &str) -> String {
    bounded_render(text, 128)
}

fn bounded_debug_items<T>(items: &[T], render: impl Fn(&T) -> String) -> Vec<String> {
    let mut out: Vec<String> = items.iter().take(8).map(|i| render(i)).collect();
    if items.len() > 8 {
        out.push(format!("...({} total)", items.len()));
    }
    out
}

/// One folded config character, or `None` for a scan drop:
/// invisible/control material, combining marks, and every
/// separator / punctuation spelling. Non-Latin alphanumerics
/// are kept (lowercased) so folded identities in other
/// scripts do not all collapse to empty.
fn fold_config_char(c: char) -> Option<char> {
    if c.is_control() || is_invisible_char(c) {
        return None;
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
        return None;
    }
    let mapped = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{24b6}'..='\u{24cf}' => char::from_u32(c as u32 - 0x24b6 + u32::from(b'a')).unwrap_or(c),
        '\u{24d0}'..='\u{24e9}' => char::from_u32(c as u32 - 0x24d0 + u32::from(b'a')).unwrap_or(c),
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
        Some(mapped.to_ascii_lowercase())
    } else if mapped.is_alphanumeric() && !is_invisible_char(mapped) {
        mapped.to_lowercase().next()
    } else {
        None
    }
}

/// Fold with a cap on the folded output only. Scan drops
/// (invisible padding, separators, combining marks) never
/// count toward the cap, so padding cannot shield a
/// restrictive respelling from judgement; the scan stops as
/// soon as the folded output exceeds the cap.
fn fold_config_key_bounded(key: &str, max_out: usize) -> Option<String> {
    let mut out = String::new();
    for c in key.chars() {
        if let Some(mapped) = fold_config_char(c) {
            if out.len() >= max_out {
                return None;
            }
            out.push(mapped);
        }
    }
    Some(out)
}

fn fold_identity(text: &str) -> Option<String> {
    fold_config_key_bounded(text, 128)
}

/// Case-insensitive equality without allocating either
/// lowercase form; iteration is capped so a flood query
/// cannot force unbounded work.
fn eq_case_insensitive(a: &str, b: &str) -> bool {
    let mut ai = a.chars().flat_map(char::to_lowercase);
    let mut bi = b.chars().flat_map(char::to_lowercase);
    for _ in 0..512 {
        match (ai.next(), bi.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x == y => {}
            _ => return false,
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgeBand {
    Under13,
    Teen,
}

impl AgeBand {
    pub fn slug(self) -> &'static str {
        match self {
            AgeBand::Under13 => "under-13",
            AgeBand::Teen => "teen",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            AgeBand::Under13 => "Under 13",
            AgeBand::Teen => "Teen",
        }
    }
    pub fn from_slug(s: &str) -> Option<AgeBand> {
        match s {
            "under-13" => Some(AgeBand::Under13),
            "teen" => Some(AgeBand::Teen),
            _ => None,
        }
    }
}

/// A daily bedtime window in whole hours, `[start, end)`.
/// `start > end` wraps past midnight (21 to 7 is the usual
/// case); `start == end` is an empty window that never
/// matches, not a full day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BedtimeWindow {
    pub start_hour: u8,
    pub end_hour: u8,
}

impl BedtimeWindow {
    pub fn new(start_hour: u8, end_hour: u8) -> Result<BedtimeWindow, FamilyError> {
        let window = BedtimeWindow {
            start_hour,
            end_hour,
        };
        window.validate()?;
        Ok(window)
    }

    pub fn validate(&self) -> Result<(), FamilyError> {
        if self.start_hour > 23 {
            return Err(FamilyError::InvalidHour(self.start_hour));
        }
        if self.end_hour > 23 {
            return Err(FamilyError::InvalidHour(self.end_hour));
        }
        Ok(())
    }

    /// Whether `hour` (0..=23) falls inside the window,
    /// handling the overnight wrap. An out-of-range hour is
    /// never inside.
    pub fn is_within(&self, hour: u8) -> bool {
        // Forged invalid hours never match (proof24): the
        // wrap branch made {200,201} always-bedtime.
        if hour > 23
            || self.start_hour > 23
            || self.end_hour > 23
            || self.start_hour == self.end_hour
        {
            return false;
        }
        if self.start_hour < self.end_hour {
            hour >= self.start_hour && hour < self.end_hour
        } else {
            hour >= self.start_hour || hour < self.end_hour
        }
    }

    fn covered_hours(&self) -> [bool; 24] {
        let mut covered = [false; 24];
        for (hour, slot) in covered.iter_mut().enumerate() {
            *slot = self.is_within(hour as u8);
        }
        covered
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum FamilyError {
    InvalidName(String),
    InvalidHour(u8),
    InvalidScreenTime(u32),
    InvalidEntry(String),
    DuplicateEntry(String),
    DuplicateChild(String),
    UnknownChild(String),
    TooManyChildren,
    ListFull(&'static str),
    TextTooLong(usize),
}

impl std::fmt::Debug for FamilyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Manual bounded Debug: a forged flood payload must
        // not echo unbounded into logs.
        match self {
            FamilyError::InvalidName(n) => f
                .debug_tuple("InvalidName")
                .field(&bounded_name(n))
                .finish(),
            FamilyError::InvalidHour(h) => f.debug_tuple("InvalidHour").field(h).finish(),
            FamilyError::InvalidScreenTime(m) => {
                f.debug_tuple("InvalidScreenTime").field(m).finish()
            }
            FamilyError::InvalidEntry(e) => f
                .debug_tuple("InvalidEntry")
                .field(&bounded_name(e))
                .finish(),
            FamilyError::DuplicateEntry(e) => f
                .debug_tuple("DuplicateEntry")
                .field(&bounded_name(e))
                .finish(),
            FamilyError::DuplicateChild(n) => f
                .debug_tuple("DuplicateChild")
                .field(&bounded_name(n))
                .finish(),
            FamilyError::UnknownChild(n) => f
                .debug_tuple("UnknownChild")
                .field(&bounded_name(n))
                .finish(),
            FamilyError::TooManyChildren => write!(f, "TooManyChildren"),
            FamilyError::ListFull(what) => f
                .debug_tuple("ListFull")
                .field(&bounded_name(what))
                .finish(),
            FamilyError::TextTooLong(n) => f.debug_tuple("TextTooLong").field(n).finish(),
        }
    }
}

impl std::fmt::Display for FamilyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FamilyError::InvalidName(n) => {
                write!(f, "invalid child name: {:?}", bounded_name(n))
            }
            FamilyError::InvalidHour(h) => write!(f, "invalid hour: {h} (0..=23)"),
            FamilyError::InvalidScreenTime(m) => {
                write!(
                    f,
                    "invalid screen-time limit: {m} minutes (0..={MAX_SCREEN_TIME_MINS})"
                )
            }
            FamilyError::InvalidEntry(e) => {
                write!(f, "invalid list entry: {:?}", bounded_name(e))
            }
            FamilyError::DuplicateEntry(e) => {
                write!(f, "duplicate list entry: {}", bounded_name(e))
            }
            FamilyError::DuplicateChild(n) => {
                write!(f, "child already exists: {}", bounded_name(n))
            }
            FamilyError::UnknownChild(n) => {
                write!(f, "no such child: {}", bounded_name(n))
            }
            FamilyError::TooManyChildren => {
                write!(f, "family settings hold at most {MAX_CHILDREN} children")
            }
            FamilyError::ListFull(what) => {
                write!(f, "{} list is full", bounded_name(what))
            }
            FamilyError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
        }
    }
}
impl std::error::Error for FamilyError {}

/// Unicode format/bidi characters: a blocked category or
/// child name carrying one renders as a different string
/// than the one matched, so the restriction never fires
/// (proof19). Now the whole invisible/default-ignorable
/// class, including the alphanumeric fillers, Braille blank,
/// and the whole Tags block.
pub(crate) fn is_format_spoof(c: char) -> bool {
    is_invisible_char(c)
}

fn valid_identity_text(text: &str, max_len: usize) -> bool {
    // Judge length before scanning content.
    !text.is_empty()
        && text.len() <= max_len
        && has_visible_alphanumeric(text)
        && !text.starts_with(' ')
        && !text.ends_with(' ')
        && text.chars().all(|c| {
            !c.is_control()
                && !is_invisible_char(c)
                // Only the plain space is honest whitespace;
                // NBSP and friends render as a gap the
                // matcher does not see.
                && (!c.is_whitespace() || c == ' ')
        })
}

fn valid_name(name: &str) -> bool {
    valid_identity_text(name, MAX_NAME_LEN)
        // The identity starts with a visible alphanumeric:
        // a leading combining mark or punctuation renders as
        // a different name than the one matched.
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() && !is_invisible_char(c))
        && !name.contains('=')
        && !name.contains(':')
}

fn valid_entry(entry: &str) -> bool {
    valid_identity_text(entry, MAX_ENTRY_LEN)
}

fn validate_list(list: &[String], cap: usize, what: &'static str) -> Result<(), FamilyError> {
    // Cap judged before any entry is scanned or cloned.
    if list.len() > cap {
        return Err(FamilyError::ListFull(what));
    }
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for entry in list {
        if !valid_entry(entry) {
            return Err(FamilyError::InvalidEntry(bounded_name(entry)));
        }
        // Folded duplicates refused: "Paint", "paint", and a
        // confusable respelling are one confusing identity.
        let folded = fold_identity(entry).unwrap_or_default();
        if !seen.insert(folded) {
            return Err(FamilyError::DuplicateEntry(bounded_name(entry)));
        }
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
pub struct ChildProfile {
    pub name: String,
    pub age_band: AgeBand,
    /// Daily screen-time limit in minutes; `None` is
    /// unlimited. Usage itself is supplied by the backend.
    pub screen_time_daily_limit_mins: Option<u32>,
    pub bedtime: Option<BedtimeWindow>,
    /// Apps the child may use. The model records the list;
    /// whether an empty list means "all" or "none" is an
    /// enforcement decision for the backend, not invented
    /// here.
    pub allowed_apps: Vec<String>,
    pub blocked_categories: Vec<String>,
    pub web_filter_enabled: bool,
    pub activity_reporting: bool,
}

impl std::fmt::Debug for ChildProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Manual bounded Debug over the string/vec fields.
        f.debug_struct("ChildProfile")
            .field("name", &bounded_render(&self.name, MAX_NAME_LEN))
            .field("age_band", &self.age_band)
            .field(
                "screen_time_daily_limit_mins",
                &self.screen_time_daily_limit_mins,
            )
            .field("bedtime", &self.bedtime)
            .field(
                "allowed_apps",
                &bounded_debug_items(&self.allowed_apps, |a| bounded_render(a, 48)),
            )
            .field(
                "blocked_categories",
                &bounded_debug_items(&self.blocked_categories, |c| bounded_render(c, 48)),
            )
            .field("web_filter_enabled", &self.web_filter_enabled)
            .field("activity_reporting", &self.activity_reporting)
            .finish()
    }
}

impl ChildProfile {
    /// A new profile with the safe defaults: web filter and
    /// local activity reporting on, no limits set yet.
    pub fn new(name: &str, age_band: AgeBand) -> Result<ChildProfile, FamilyError> {
        // Judge before cloning the identity into the profile.
        if !valid_name(name) {
            return Err(FamilyError::InvalidName(bounded_name(name)));
        }
        Ok(ChildProfile {
            name: name.to_string(),
            age_band,
            screen_time_daily_limit_mins: None,
            bedtime: None,
            allowed_apps: Vec::new(),
            blocked_categories: Vec::new(),
            web_filter_enabled: true,
            activity_reporting: true,
        })
    }

    /// Most-restrictive profile under `name`: used when a
    /// stored child line cannot be judged, so corruption
    /// tightens instead of dropping the child into
    /// unrestricted defaults.
    fn tombstone(name: String) -> ChildProfile {
        ChildProfile {
            name,
            age_band: AgeBand::Under13,
            screen_time_daily_limit_mins: Some(0),
            // No window expresses a full day; 0..23 is the
            // widest honest window and the zero limit above
            // covers the remaining hour.
            bedtime: Some(BedtimeWindow {
                start_hour: 0,
                end_hour: 23,
            }),
            allowed_apps: vec![NO_APPS_SENTINEL.to_string()],
            blocked_categories: vec![BLOCKED_SENTINEL.to_string()],
            web_filter_enabled: true,
            activity_reporting: true,
        }
    }

    pub fn validate(&self) -> Result<(), FamilyError> {
        if !valid_name(&self.name) {
            return Err(FamilyError::InvalidName(bounded_name(&self.name)));
        }
        if let Some(limit) = self.screen_time_daily_limit_mins {
            if limit > MAX_SCREEN_TIME_MINS {
                return Err(FamilyError::InvalidScreenTime(limit));
            }
        }
        if let Some(bedtime) = self.bedtime {
            bedtime.validate()?;
        }
        validate_list(&self.allowed_apps, MAX_ALLOWED_APPS, "allowed apps")?;
        validate_list(
            &self.blocked_categories,
            MAX_BLOCKED_CATEGORIES,
            "blocked categories",
        )?;
        Ok(())
    }

    /// Minutes left today given backend-supplied usage;
    /// `None` when no daily limit is set. Never negative:
    /// over-limit usage reports zero remaining. A forged
    /// over-max limit clamps to a day, saturating.
    pub fn remaining_minutes(&self, used_mins: u32) -> Option<u32> {
        self.screen_time_daily_limit_mins
            .map(|limit| limit.min(MAX_SCREEN_TIME_MINS).saturating_sub(used_mins))
    }

    /// Whether `hour` (0..=23) is inside this child's
    /// bedtime window; `false` when no bedtime is set.
    pub fn is_within_bedtime(&self, hour: u8) -> bool {
        self.bedtime.map(|b| b.is_within(hour)).unwrap_or(false)
    }

    pub fn is_category_blocked(&self, category: &str) -> bool {
        // Folded matching both sides: case, separator,
        // fullwidth/circled, combining, invisible, and
        // confusable respellings of a blocked category are
        // still that category (a miss would unblock it).
        // Invisible padding never counts toward the folded
        // cap, so it cannot shield the category.
        let Some(folded) = fold_identity(category) else {
            return false;
        };
        if folded.is_empty() {
            return false;
        }
        // A forged over-cap blocked list fails closed rather
        // than scanning a flood or dropping restrictions.
        if self.blocked_categories.len() > MAX_BLOCKED_CATEGORIES {
            return true;
        }
        self.blocked_categories
            .iter()
            .any(|c| fold_identity(c).as_deref() == Some(folded.as_str()))
    }

    /// Whether `app` may launch for this child. An empty
    /// allowed-apps list is documented as *unrestricted*
    /// (no allowlist recorded); a non-empty list is an
    /// exact-match allowlist and everything else is refused.
    /// A grant is never folded: case, confusable, or
    /// invisible respellings of an allowed app do not match,
    /// and entries past the cap in a forged list are never
    /// served.
    pub fn is_app_allowed(&self, app: &str) -> bool {
        if self.allowed_apps.is_empty() {
            return true;
        }
        if !valid_entry(app) {
            return false;
        }
        self.allowed_apps
            .iter()
            .take(MAX_ALLOWED_APPS)
            .any(|a| a == app)
    }

    /// Merge `other` (same folded identity) into `self`,
    /// most-restrictive in either order.
    fn merge_restrictive(&mut self, other: ChildProfile) {
        if other.age_band == AgeBand::Under13 {
            self.age_band = AgeBand::Under13;
        }
        self.screen_time_daily_limit_mins = match (
            self.screen_time_daily_limit_mins,
            other.screen_time_daily_limit_mins,
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let mut force_zero_limit = false;
        self.bedtime = match (self.bedtime, other.bedtime) {
            (Some(a), Some(b)) => {
                let (window, zero) = merge_bedtime(a, b);
                force_zero_limit = zero;
                Some(window)
            }
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        // Allowed apps intersect; empty means unrestricted,
        // so it intersects to the other list, and an empty
        // intersection becomes the no-apps sentinel rather
        // than unrestricted.
        self.allowed_apps = if self.allowed_apps.is_empty() {
            other.allowed_apps.clone()
        } else if other.allowed_apps.is_empty() {
            std::mem::take(&mut self.allowed_apps)
        } else {
            let other_folded: Vec<Option<String>> = other
                .allowed_apps
                .iter()
                .map(|a| fold_identity(a))
                .collect();
            let kept: Vec<String> = self
                .allowed_apps
                .iter()
                .filter(|a| {
                    let folded = fold_identity(a);
                    folded.is_some() && other_folded.contains(&folded)
                })
                .cloned()
                .collect();
            if kept.is_empty() {
                vec![NO_APPS_SENTINEL.to_string()]
            } else {
                kept
            }
        };
        // Blocked categories union; overflow past the cap
        // cannot drop a restriction silently, so it forces
        // the zero limit and the web filter instead.
        let mut seen: std::collections::HashSet<String> = self
            .blocked_categories
            .iter()
            .filter_map(|c| fold_identity(c))
            .collect();
        for entry in other.blocked_categories {
            let Some(folded) = fold_identity(&entry) else {
                continue;
            };
            if seen.insert(folded) {
                if self.blocked_categories.len() >= MAX_BLOCKED_CATEGORIES {
                    force_zero_limit = true;
                    self.web_filter_enabled = true;
                } else {
                    self.blocked_categories.push(entry);
                }
            }
        }
        self.web_filter_enabled |= other.web_filter_enabled;
        self.activity_reporting |= other.activity_reporting;
        if force_zero_limit {
            self.screen_time_daily_limit_mins = Some(0);
            self.web_filter_enabled = true;
        }
    }
}

/// Smallest window covering both bedtime windows (the
/// complement of the largest uncovered run). If the union
/// covers the whole day no window expresses it, so the
/// second return forces a zero screen-time limit instead of
/// granting the uncovered hour.
fn merge_bedtime(a: BedtimeWindow, b: BedtimeWindow) -> (BedtimeWindow, bool) {
    if a == b {
        return (a, false);
    }
    let ca = a.covered_hours();
    let cb = b.covered_hours();
    let mut covered = [false; 24];
    for i in 0..24 {
        covered[i] = ca[i] || cb[i];
    }
    if covered.iter().all(|c| *c) {
        return (
            BedtimeWindow {
                start_hour: 0,
                end_hour: 23,
            },
            true,
        );
    }
    // Largest circular run of uncovered hours.
    let (mut best_start, mut best_len) = (0usize, 0usize);
    let (mut run_start, mut run_len) = (0usize, 0usize);
    for i in 0..48 {
        if !covered[i % 24] {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
            if run_len > best_len && run_len <= 24 {
                best_start = run_start;
                best_len = run_len;
            }
        } else {
            run_len = 0;
        }
    }
    let start = ((best_start + best_len) % 24) as u8;
    let end = (best_start % 24) as u8;
    (
        BedtimeWindow {
            start_hour: start,
            end_hour: end,
        },
        false,
    )
}

#[derive(Clone, PartialEq, Eq)]
pub struct FamilySettings {
    pub children: Vec<ChildProfile>,
    pub require_parent_approval_for_purchases: bool,
}

impl std::fmt::Debug for FamilySettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FamilySettings")
            .field(
                "children",
                &bounded_debug_items(&self.children, |c| {
                    format!("{} ({:?})", bounded_render(&c.name, 32), c.age_band)
                }),
            )
            .field(
                "require_parent_approval_for_purchases",
                &self.require_parent_approval_for_purchases,
            )
            .finish()
    }
}

impl Default for FamilySettings {
    fn default() -> Self {
        FamilySettings {
            children: Vec::new(),
            require_parent_approval_for_purchases: true,
        }
    }
}

impl FamilySettings {
    pub fn validate(&self) -> Result<(), FamilyError> {
        // Cap judged before any child is scanned.
        if self.children.len() > MAX_CHILDREN {
            return Err(FamilyError::TooManyChildren);
        }
        // Single pass with a folded-name set: each child is
        // validated, then checked against the folded names
        // before it, so the first duplicate reported is the
        // same as the old prefix scan.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for child in &self.children {
            child.validate()?;
            let folded = fold_identity(&child.name).unwrap_or_default();
            if !seen.insert(folded) {
                return Err(FamilyError::DuplicateChild(bounded_name(&child.name)));
            }
        }
        Ok(())
    }

    /// Child names are unique folded, so "Sam", "sam", and a
    /// confusable or accented respelling cannot become two
    /// confusing profiles.
    pub fn add_child(&mut self, child: ChildProfile) -> Result<(), FamilyError> {
        child.validate()?;
        let folded = fold_identity(&child.name).unwrap_or_default();
        // Bounded scan: only the first MAX_CHILDREN stored
        // profiles can be served, so only they are judged
        // for duplication; a forged flood past the cap is
        // refused by the length check below without scanning
        // or folding it.
        if self
            .children
            .iter()
            .take(MAX_CHILDREN)
            .any(|c| fold_identity(&c.name).as_deref() == Some(folded.as_str()))
        {
            return Err(FamilyError::DuplicateChild(bounded_name(&child.name)));
        }
        if self.children.len() >= MAX_CHILDREN {
            return Err(FamilyError::TooManyChildren);
        }
        self.children.push(child);
        Ok(())
    }

    /// Lookup judge: a query carrying invisible/control
    /// material or past a bounded length never matches an
    /// identity; confusable respellings do not sanitize into
    /// another child's profile. Case variants match, as
    /// uniqueness is case-insensitive.
    fn child_index(&self, name: &str) -> Option<usize> {
        if name.len() > 256 || has_forbidden_text_char(name) {
            return None;
        }
        self.children
            .iter()
            .take(MAX_CHILDREN)
            .position(|c| c.name.len() <= MAX_NAME_LEN && eq_case_insensitive(&c.name, name))
    }

    pub fn remove_child(&mut self, name: &str) -> Result<ChildProfile, FamilyError> {
        let idx = self
            .child_index(name)
            .ok_or_else(|| FamilyError::UnknownChild(bounded_name(name)))?;
        Ok(self.children.remove(idx))
    }

    pub fn child(&self, name: &str) -> Option<&ChildProfile> {
        self.child_index(name).map(|idx| &self.children[idx])
    }

    /// Minutes left today for the named child given
    /// backend-supplied usage; the inner `None` means the
    /// child has no daily limit.
    pub fn remaining_minutes(
        &self,
        name: &str,
        used_mins: u32,
    ) -> Result<Option<u32>, FamilyError> {
        let child = self
            .child(name)
            .ok_or_else(|| FamilyError::UnknownChild(bounded_name(name)))?;
        Ok(child.remaining_minutes(used_mins))
    }

    /// Bounded, injection-proof serialization. Benign valid
    /// state is exact. Forged public-field state is
    /// tightened before it is written: invalid identities
    /// tombstone under a generated name, over-max limits
    /// become zero, invalid bedtimes become near-full,
    /// grant lists keep only valid in-cap entries (a
    /// non-empty list that judges empty becomes the no-apps
    /// sentinel, never unrestricted), blocked lists keep
    /// their restrictions, folded duplicates merge
    /// most-restrictive, and the whole text stays inside
    /// `MAX_TEXT_BYTES` by tombstoning lines that would
    /// overflow the aggregate budget. The output reparses
    /// with zero skipped lines.
    pub fn to_text(&self) -> String {
        let mut profiles: Vec<ChildProfile> = Vec::new();
        for child in self.children.iter().take(MAX_CHILD_SCAN) {
            let sanitized = sanitize_child(child);
            let folded = fold_identity(&sanitized.name).unwrap_or_default();
            if let Some(existing) = profiles
                .iter_mut()
                .find(|p| fold_identity(&p.name).as_deref() == Some(folded.as_str()))
            {
                existing.merge_restrictive(sanitized);
            } else if profiles.len() < MAX_CHILDREN {
                profiles.push(sanitized);
            }
            // New identities past the cap are not served;
            // duplicates inside the scan window above still
            // merged most-restrictive.
        }
        let mut out = format!(
            "family.require_parent_approval_for_purchases={}",
            self.require_parent_approval_for_purchases
        );
        for (idx, child) in profiles.iter().enumerate() {
            let line = child_line(child);
            // Reserve room for a tombstone line per remaining
            // child so the aggregate budget always holds.
            let reserve = (profiles.len() - idx - 1) * 128;
            let chosen = if out.len() + 1 + line.len() + reserve <= MAX_TEXT_BYTES {
                line
            } else {
                child_line(&ChildProfile::tombstone(child.name.clone()))
            };
            out.push('\n');
            out.push_str(&chosen);
        }
        out
    }

    pub fn from_text(text: &str) -> Result<(FamilySettings, usize), FamilyError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(FamilyError::TextTooLong(text.len()));
        }
        let mut settings = FamilySettings::default();
        let mut skipped = 0usize;
        // Approval state: exact `false` alone grants; any
        // restrictive, respelled, or wrong-typed approval
        // line locks approval on, in either order.
        let mut approval_lines = 0usize;
        let mut approval_locked = false;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                // Wrong-typed restrictive line with no value:
                // a folded approval/child key still fails
                // closed instead of being dropped.
                let folded = fold_config_key_bounded(line, 64).unwrap_or_default();
                if folded == "familyrequireparentapprovalforpurchases" {
                    settings.require_parent_approval_for_purchases = true;
                    approval_locked = true;
                    approval_lines += 1;
                } else if folded.starts_with("familychild") {
                    settings
                        .merge_parsed_child(ChildProfile::tombstone(TOMBSTONE_NAME.to_string()));
                }
                skipped = skipped.saturating_add(1);
                continue;
            };
            // Judge the key folded with an output-only cap:
            // invisible/separator padding cannot shield a
            // respelled restrictive key, and a flood key
            // stops folding once past the longest target.
            let folded_key = fold_config_key_bounded(key, 64);
            match folded_key.as_deref() {
                Some("familyrequireparentapprovalforpurchases") => {
                    approval_lines += 1;
                    let exact_key = key == "family.require_parent_approval_for_purchases";
                    if exact_key && value == "false" && !approval_locked {
                        settings.require_parent_approval_for_purchases = false;
                        if approval_lines > 1 {
                            skipped = skipped.saturating_add(1);
                        }
                    } else if exact_key && value == "true" && approval_lines == 1 {
                        settings.require_parent_approval_for_purchases = true;
                        approval_locked = true;
                    } else {
                        // Restrictive, respelled-grant, or
                        // wrong-typed: approval on and locked.
                        // A respelled `false` never grants.
                        settings.require_parent_approval_for_purchases = true;
                        approval_locked = true;
                        skipped = skipped.saturating_add(1);
                    }
                }
                Some("familychild") => {
                    let exact_key = key == "family.child";
                    let (child, canonical) = parse_child_line(value, exact_key);
                    let (merged, overflow) = settings.merge_parsed_child(child);
                    if overflow {
                        approval_locked = true;
                    }
                    if !canonical || merged {
                        skipped = skipped.saturating_add(1);
                    }
                }
                _ => {
                    skipped = skipped.saturating_add(1);
                }
            }
        }
        Ok((settings, skipped))
    }

    /// Insert a parsed child, merging most-restrictive into
    /// an existing folded identity. Returns whether it
    /// merged (a duplicate line) and whether it overflowed
    /// the cap. A new identity past the cap is refused and
    /// parent approval locks on, so the overflow cannot
    /// silently grant purchases either.
    fn merge_parsed_child(&mut self, child: ChildProfile) -> (bool, bool) {
        let folded = fold_identity(&child.name).unwrap_or_default();
        if let Some(existing) = self
            .children
            .iter_mut()
            .take(MAX_CHILDREN)
            .find(|c| fold_identity(&c.name).as_deref() == Some(folded.as_str()))
        {
            existing.merge_restrictive(child);
            return (true, false);
        }
        if self.children.len() >= MAX_CHILDREN {
            self.require_parent_approval_for_purchases = true;
            return (true, true);
        }
        self.children.push(child);
        (false, false)
    }
}

/// Tighten one forged profile into a valid restrictive one
/// for serialization.
fn sanitize_child(child: &ChildProfile) -> ChildProfile {
    if !valid_name(&child.name) {
        return ChildProfile::tombstone(TOMBSTONE_NAME.to_string());
    }
    let mut force_zero_limit = false;
    let limit = match child.screen_time_daily_limit_mins {
        Some(m) if m <= MAX_SCREEN_TIME_MINS => Some(m),
        Some(_) => Some(0),
        None => None,
    };
    let bedtime = match child.bedtime {
        Some(window) if window.validate().is_ok() => Some(window),
        Some(_) => Some(BedtimeWindow {
            start_hour: 0,
            end_hour: 23,
        }),
        None => None,
    };
    // Grant list: valid in-cap entries only, folded dedup.
    let mut allowed: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for entry in child.allowed_apps.iter().take(MAX_ALLOWED_APPS) {
        if valid_entry(entry) && seen.insert(fold_identity(entry).unwrap_or_default()) {
            allowed.push(entry.clone());
        }
    }
    if allowed.is_empty() && !child.allowed_apps.is_empty() {
        allowed.push(NO_APPS_SENTINEL.to_string());
    }
    // Restriction list: entries are fold-sanitized so a
    // spoofed category still blocks; unjudgeable entries
    // become the sentinel; overflow forces zero limit.
    let mut blocked: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut web_filter_enabled = child.web_filter_enabled;
    if child.blocked_categories.len() > MAX_BLOCKED_CATEGORIES * 8 {
        // Forged flood: restrictions past the scan window
        // cannot be judged, so the limit tightens instead.
        force_zero_limit = true;
        web_filter_enabled = true;
    }
    for entry in child
        .blocked_categories
        .iter()
        .take(MAX_BLOCKED_CATEGORIES * 8)
    {
        if blocked.len() >= MAX_BLOCKED_CATEGORIES {
            force_zero_limit = true;
            web_filter_enabled = true;
            break;
        }
        let cleaned = clean_blocked_entry(entry);
        let judged = if valid_entry(&cleaned) {
            cleaned
        } else {
            web_filter_enabled = true;
            BLOCKED_SENTINEL.to_string()
        };
        if seen.insert(fold_identity(&judged).unwrap_or_default()) {
            blocked.push(judged);
        }
    }
    ChildProfile {
        name: child.name.clone(),
        age_band: child.age_band,
        screen_time_daily_limit_mins: if force_zero_limit { Some(0) } else { limit },
        bedtime,
        allowed_apps: allowed,
        blocked_categories: blocked,
        web_filter_enabled,
        activity_reporting: child.activity_reporting,
    }
}

/// Strip invisible/control material from a blocked entry so
/// the restriction it names still fires. Bounded scan: an
/// over-long entry cleans to a bounded prefix that then
/// fails entry validation and becomes the sentinel.
fn clean_blocked_entry(entry: &str) -> String {
    entry
        .chars()
        .take(MAX_ENTRY_LEN + 1)
        .filter(|c| !c.is_control() && !is_invisible_char(*c))
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

fn child_line(child: &ChildProfile) -> String {
    let limit = child
        .screen_time_daily_limit_mins
        .map(|m| m.to_string())
        .unwrap_or_else(|| "-".into());
    let bedtime = child
        .bedtime
        .map(|b| format!("{}-{}", b.start_hour, b.end_hour))
        .unwrap_or_else(|| "-".into());
    let allowed = child
        .allowed_apps
        .iter()
        .map(|a| esc(a))
        .collect::<Vec<_>>()
        .join(";");
    let blocked = child
        .blocked_categories
        .iter()
        .map(|c| esc(c))
        .collect::<Vec<_>>()
        .join(";");
    format!(
        "family.child={}:{}:{}:{}:{}:{}:{}:{}",
        esc(&child.name),
        child.age_band.slug(),
        limit,
        bedtime,
        child.web_filter_enabled,
        child.activity_reporting,
        allowed,
        blocked
    )
}

/// Parse one child value. Returns the profile (tightened
/// wherever a field grants non-canonically or cannot be
/// judged) and whether the line was fully canonical.
/// A folded (respelled) key tombstones the named profile:
/// recognition restricts, it never grants the permissive
/// fields the line carries.
fn parse_child_line(value: &str, exact_key: bool) -> (ChildProfile, bool) {
    // Bounded field scan: at most 9 fields are materialized
    // as slices; nothing is cloned before it is judged.
    let parts: Vec<&str> = value.split(':').take(9).collect();
    let name_field = parts.first().copied().unwrap_or("");
    let (name, name_canonical, name_valid) = parse_name_field(name_field);
    if !exact_key || parts.len() != 8 || !name_valid {
        // An unjudgeable identity tombstones the whole
        // profile: the permissive fields on the line do not
        // survive under the generated name.
        return (ChildProfile::tombstone(name), false);
    }
    let mut canonical = name_canonical;
    // Age: `teen` grants, so only the exact spelling earns
    // it; every other spelling is Under13.
    let age_band = match parts[1] {
        "under-13" => AgeBand::Under13,
        "teen" => AgeBand::Teen,
        _ => {
            canonical = false;
            AgeBand::Under13
        }
    };
    // Limit: exact `-` is unlimited; a judgeable number is
    // the stated restriction; anything else is zero.
    let limit = if parts[2] == "-" {
        None
    } else {
        match parse_folded_u32(parts[2], MAX_SCREEN_TIME_MINS) {
            Some((m, number_canonical)) => {
                canonical &= number_canonical;
                Some(m)
            }
            None => {
                canonical = false;
                Some(0)
            }
        }
    };
    // Bedtime: exact `-` is none; a judgeable window is the
    // stated restriction; anything else is near-full.
    let bedtime = if parts[3] == "-" {
        None
    } else {
        match parse_bedtime(parts[3]) {
            Some((window, window_canonical)) => {
                canonical &= window_canonical;
                Some(window)
            }
            None => {
                canonical = false;
                Some(BedtimeWindow {
                    start_hour: 0,
                    end_hour: 23,
                })
            }
        }
    };
    let (web_filter_enabled, filter_canonical) = parse_restrictive_bool(parts[4]);
    let (activity_reporting, activity_canonical) = parse_restrictive_bool(parts[5]);
    canonical &= filter_canonical && activity_canonical;
    let (allowed_apps, allowed_canonical) = parse_allowed_list(parts[6]);
    let (blocked_categories, blocked_canonical, blocked_overflow) = parse_blocked_list(parts[7]);
    canonical &= allowed_canonical && blocked_canonical;
    let mut child = ChildProfile {
        name,
        age_band,
        screen_time_daily_limit_mins: limit,
        bedtime,
        allowed_apps,
        blocked_categories,
        web_filter_enabled,
        activity_reporting,
    };
    if blocked_overflow {
        child.screen_time_daily_limit_mins = Some(0);
        child.web_filter_enabled = true;
        canonical = false;
    }
    (child, canonical)
}

/// Judge a name field without cloning a flood: an escaped
/// valid name is at most three bytes per stored byte.
fn parse_name_field(field: &str) -> (String, bool, bool) {
    if field.len() > MAX_NAME_LEN * 3 {
        return (TOMBSTONE_NAME.to_string(), false, false);
    }
    let (name, escape_canonical) = unesc(field);
    if valid_name(&name) {
        (name, escape_canonical, true)
    } else {
        // Refused, never sanitized into another identity.
        (TOMBSTONE_NAME.to_string(), false, false)
    }
}

/// A restrictive boolean field: exact `false` grants and
/// only exact `false` grants; exact `true` is canonical;
/// every respelling or wrong type is true.
fn parse_restrictive_bool(s: &str) -> (bool, bool) {
    match s {
        "true" => (true, true),
        "false" => (false, true),
        _ => (true, false),
    }
}

/// Judgeable unsigned number: ASCII/fullwidth digits with
/// separator or invisible padding recognized as the stated
/// restriction, flagged non-canonical unless it is the
/// plain decimal spelling the writer emits. Signs, letters,
/// overflow, and over-max values are wrong-typed.
fn parse_folded_u32(s: &str, max: u32) -> Option<(u32, bool)> {
    let canonical = !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'));
    let mut value: u64 = 0;
    let mut digits = 0usize;
    for c in s.chars() {
        let digit = match c {
            '0'..='9' => u64::from(c as u32 - '0' as u32),
            '\u{ff10}'..='\u{ff19}' => u64::from(c as u32 - 0xff10),
            // Padding/separators drop; a sign does not.
            c if c.is_whitespace()
                || is_invisible_char(c)
                || matches!(c, '.' | ',' | '_' | '\'') =>
            {
                continue
            }
            _ => return None,
        };
        digits += 1;
        value = value.saturating_mul(10).saturating_add(digit);
        if value > u64::from(max) {
            return None;
        }
    }
    if digits == 0 {
        return None;
    }
    Some((value as u32, canonical))
}

fn parse_bedtime(s: &str) -> Option<(BedtimeWindow, bool)> {
    let (start, end) = s.split_once(['-', '\u{ff0d}'])?;
    let (start_hour, start_canonical) = parse_folded_u32(start, 23)?;
    let (end_hour, end_canonical) = parse_folded_u32(end, 23)?;
    Some((
        BedtimeWindow {
            start_hour: start_hour as u8,
            end_hour: end_hour as u8,
        },
        start_canonical && end_canonical && s.contains('-'),
    ))
}

/// Grant list from text: only valid entries are kept,
/// folded duplicates drop, overflow grants drop. A
/// non-empty field that judges empty becomes the no-apps
/// sentinel, never unrestricted.
fn parse_allowed_list(s: &str) -> (Vec<String>, bool) {
    if s.is_empty() {
        return (Vec::new(), true);
    }
    let mut canonical = true;
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for field in s.split(';') {
        if out.len() >= MAX_ALLOWED_APPS {
            canonical = false;
            break;
        }
        if field.len() > MAX_ENTRY_LEN * 3 {
            canonical = false;
            continue;
        }
        let (entry, escape_canonical) = unesc(field);
        canonical &= escape_canonical;
        if !valid_entry(&entry) {
            canonical = false;
            continue;
        }
        if seen.insert(fold_identity(&entry).unwrap_or_default()) {
            out.push(entry);
        } else {
            canonical = false;
        }
    }
    if out.is_empty() {
        out.push(NO_APPS_SENTINEL.to_string());
        canonical = false;
    }
    (out, canonical)
}

/// Restriction list from text: spoofed entries clean to the
/// category they name, unjudgeable entries become the
/// sentinel, and overflow is reported so the caller forces
/// a zero limit instead of dropping restrictions.
fn parse_blocked_list(s: &str) -> (Vec<String>, bool, bool) {
    if s.is_empty() {
        return (Vec::new(), true, false);
    }
    let mut canonical = true;
    let mut overflow = false;
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for field in s.split(';') {
        if field.len() > MAX_ENTRY_LEN * 3 {
            canonical = false;
            if seen.insert(fold_identity(BLOCKED_SENTINEL).unwrap_or_default()) {
                if out.len() >= MAX_BLOCKED_CATEGORIES {
                    overflow = true;
                    break;
                }
                out.push(BLOCKED_SENTINEL.to_string());
            }
            continue;
        }
        let (entry, escape_canonical) = unesc(field);
        canonical &= escape_canonical;
        let judged = if valid_entry(&entry) {
            entry
        } else {
            canonical = false;
            let cleaned = clean_blocked_entry(&entry);
            if valid_entry(&cleaned) {
                cleaned
            } else {
                BLOCKED_SENTINEL.to_string()
            }
        };
        if seen.insert(fold_identity(&judged).unwrap_or_default()) {
            if out.len() >= MAX_BLOCKED_CATEGORIES {
                overflow = true;
                canonical = false;
                break;
            }
            out.push(judged);
        } else {
            canonical = false;
        }
    }
    (out, canonical, overflow)
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace(';', "%3B")
        .replace('=', "%3D")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Strict unescape: only the exact escapes the writer emits
/// decode; any other `%` spelling stays literal and is
/// flagged non-canonical, so it cannot alias a separator.
fn unesc(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len());
    let mut canonical = true;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let decoded = match s.get(i..i + 3) {
                Some("%25") => Some('%'),
                Some("%3A") => Some(':'),
                Some("%3B") => Some(';'),
                Some("%3D") => Some('='),
                Some("%0A") => Some('\n'),
                Some("%0D") => Some('\r'),
                _ => None,
            };
            match decoded {
                Some(c) => {
                    out.push(c);
                    i += 3;
                    continue;
                }
                None => canonical = false,
            }
        }
        let ch_len = s[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    (out, canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(name: &str) -> ChildProfile {
        ChildProfile::new(name, AgeBand::Under13).unwrap()
    }

    #[test]
    fn defaults_are_safe() {
        let settings = FamilySettings::default();
        assert!(settings.children.is_empty());
        assert!(settings.require_parent_approval_for_purchases);
        let c = child("Sam");
        assert!(c.web_filter_enabled);
        assert!(c.activity_reporting);
        assert_eq!(c.screen_time_daily_limit_mins, None);
        assert_eq!(c.bedtime, None);
        assert_eq!(
            AgeBand::from_slug(AgeBand::Teen.slug()),
            Some(AgeBand::Teen)
        );
        assert_eq!(AgeBand::from_slug("adult"), None);
    }

    #[test]
    fn validation_refusals() {
        assert!(matches!(
            ChildProfile::new("", AgeBand::Teen),
            Err(FamilyError::InvalidName(_))
        ));
        assert!(matches!(
            ChildProfile::new(&"x".repeat(MAX_NAME_LEN + 1), AgeBand::Teen),
            Err(FamilyError::InvalidName(_))
        ));
        assert!(matches!(
            BedtimeWindow::new(24, 7),
            Err(FamilyError::InvalidHour(24))
        ));
        assert!(matches!(
            BedtimeWindow::new(21, 24),
            Err(FamilyError::InvalidHour(24))
        ));
        let mut settings = FamilySettings::default();
        settings.add_child(child("Sam")).unwrap();
        assert!(matches!(
            settings.add_child(child("sam")),
            Err(FamilyError::DuplicateChild(_))
        ));
        assert!(matches!(
            settings.remove_child("Jo"),
            Err(FamilyError::UnknownChild(_))
        ));
        let mut over = child("Jo");
        over.screen_time_daily_limit_mins = Some(MAX_SCREEN_TIME_MINS + 1);
        assert!(matches!(
            settings.add_child(over),
            Err(FamilyError::InvalidScreenTime(_))
        ));
        let mut dup = child("Jo");
        dup.allowed_apps = vec!["Paint".into(), "Paint".into()];
        assert!(matches!(
            settings.add_child(dup),
            Err(FamilyError::DuplicateEntry(_))
        ));
        let mut many = child("Jo");
        many.blocked_categories = (0..=MAX_BLOCKED_CATEGORIES)
            .map(|i| format!("cat{i}"))
            .collect();
        assert!(matches!(
            settings.add_child(many),
            Err(FamilyError::ListFull(_))
        ));
    }

    #[test]
    fn bedtime_wrap_and_remaining_minutes() {
        let mut c = child("Sam");
        c.bedtime = Some(BedtimeWindow::new(21, 7).unwrap());
        assert!(c.is_within_bedtime(21));
        assert!(c.is_within_bedtime(23));
        assert!(c.is_within_bedtime(0));
        assert!(c.is_within_bedtime(6));
        assert!(!c.is_within_bedtime(7));
        assert!(!c.is_within_bedtime(12));
        assert!(!c.is_within_bedtime(20));
        assert!(!c.is_within_bedtime(24));
        let nap = BedtimeWindow::new(13, 15).unwrap();
        assert!(nap.is_within(14));
        assert!(!nap.is_within(15));
        assert!(!BedtimeWindow::new(21, 21).unwrap().is_within(21));

        assert_eq!(c.remaining_minutes(30), None);
        c.screen_time_daily_limit_mins = Some(120);
        assert_eq!(c.remaining_minutes(45), Some(75));
        assert_eq!(c.remaining_minutes(200), Some(0));
        let mut settings = FamilySettings::default();
        settings.add_child(c).unwrap();
        assert_eq!(settings.remaining_minutes("Sam", 45).unwrap(), Some(75));
        assert!(settings.remaining_minutes("Jo", 0).is_err());
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut settings = FamilySettings::default();
        let mut c = child("Sam");
        c.screen_time_daily_limit_mins = Some(120);
        c.bedtime = Some(BedtimeWindow::new(21, 7).unwrap());
        c.allowed_apps = vec!["Paint".into(), "Reader: Kids".into()];
        c.blocked_categories = vec!["gambling".into()];
        settings.add_child(c).unwrap();
        settings
            .add_child(ChildProfile::new("Jo", AgeBand::Teen).unwrap())
            .unwrap();
        let (parsed, skipped) = FamilySettings::from_text(&settings.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(parsed, settings);
        let (parsed, skipped) =
            FamilySettings::from_text("family.child=Sam:under-13:-:-:true:true::\ngarbage")
                .unwrap();
        assert_eq!(parsed.children.len(), 1);
        assert_eq!(skipped, 1);
        assert!(FamilySettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl FamilySettings {
    /// Native Settings rows. The approval id matches the
    /// serialized text key. Family settings are local-only:
    /// no account, no sync, no telemetry. Forged profiles
    /// render bounded: at most MAX_CHILDREN rows, names
    /// through the bounded renderer, and an over-max limit
    /// shown as the invalid zero it tightens to.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let mut rows = vec![
            row_toggle(
                "family.require_parent_approval_for_purchases",
                "Parent approval for purchases",
                "Ask a parent before a child profile can buy anything; local-only, stored preference",
                self.require_parent_approval_for_purchases,
            ),
            row_info(
                "family.child_count",
                "Child profiles",
                "Local profiles with screen-time and bedtime limits",
                format!("{} profiles", self.children.len().min(MAX_CHILD_SCAN)),
            ),
        ];
        for child in self.children.iter().take(MAX_CHILDREN) {
            let limit = match child.screen_time_daily_limit_mins {
                Some(m) if m <= MAX_SCREEN_TIME_MINS => format!("{m} min/day"),
                Some(_) => "Invalid limit (0 min/day)".into(),
                None => "Unlimited".into(),
            };
            let name = bounded_render(&child.name, MAX_NAME_LEN);
            rows.push(row_info(
                &format!("family.child.{name}"),
                &name,
                child.age_band.label(),
                limit,
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key() {
        let rows = FamilySettings::default().rows();
        assert!(rows
            .iter()
            .any(|r| r.id == "family.require_parent_approval_for_purchases"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn allowed_apps_empty_unrestricted_nonempty_allowlist() {
        let mut kid = ChildProfile::new("Kid", AgeBand::Under13).unwrap();
        assert!(kid.is_app_allowed("Anything"));
        kid.allowed_apps = vec!["Paint".into(), "Reader".into()];
        assert!(kid.is_app_allowed("Paint"));
        assert!(!kid.is_app_allowed("Browser"));
        assert!(!kid.is_app_allowed("paint"), "exact match only");
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_child_lookup_case_insensitive_like_uniqueness() {
        let mut f = FamilySettings::default();
        let mut sam = ChildProfile::new("Sam", AgeBand::Teen).unwrap();
        sam.screen_time_daily_limit_mins = Some(60);
        f.add_child(sam).unwrap();
        assert!(f.child("sam").is_some());
        assert_eq!(f.remaining_minutes("sam", 15).unwrap(), Some(45));
        assert!(f.remove_child("SAM").is_ok());
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_duplicate_approval_first_wins_and_blocked_category_case() {
        // Duplicate approval lines: the restrictive copy
        // wins and the later copy is counted, instead of a
        // second line silently turning parent approval off.
        let (s, skipped) = FamilySettings::from_text(
            "family.require_parent_approval_for_purchases=true\n\
             family.require_parent_approval_for_purchases=false\n",
        )
        .unwrap();
        assert!(
            s.require_parent_approval_for_purchases,
            "duplicate approval line last-won"
        );
        assert!(skipped >= 1, "duplicate approval not counted: {skipped}");
        // Blocked-category matching is case-insensitive: a
        // category recorded as "Gambling" still blocks the
        // lowercase spelling a store/backend reports.
        let mut child = ChildProfile::new("Sam", AgeBand::Under13).unwrap();
        child.blocked_categories = vec!["Gambling".into()];
        assert!(
            child.is_category_blocked("gambling"),
            "blocked category missed on case"
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_bidi_format_char_in_blocked_category_rejected() {
        // A bidi override in a blocked category passed
        // validation and then never matched, so the stored
        // restriction silently never fired.
        let mut child = ChildProfile::new("Kid", AgeBand::Teen).unwrap();
        child.blocked_categories = vec!["gambling\u{202e}".into()];
        assert!(child.validate().is_err(), "bidi category validated");
        child.blocked_categories = vec!["gambling".into()];
        child.name = "Kid\u{200b}".into();
        assert!(child.validate().is_err(), "zero-width name validated");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_forged_bedtime_limit_and_spoof_names_fail_closed() {
        let mut c = ChildProfile::new("Sam", AgeBand::Under13).unwrap();
        c.bedtime = Some(BedtimeWindow {
            start_hour: 200,
            end_hour: 201,
        });
        assert!(!c.is_within_bedtime(12), "invalid window always blocks");
        c.screen_time_daily_limit_mins = Some(u32::MAX);
        assert_eq!(c.remaining_minutes(0), Some(MAX_SCREEN_TIME_MINS));
        assert!(
            ChildProfile::new("Sam\u{034f}", AgeBand::Under13).is_err(),
            "U+034F name accepted"
        );
        assert!(
            ChildProfile::new("Sam\u{fff9}", AgeBand::Under13).is_err(),
            "U+FFF9 name accepted"
        );
        let mut c = ChildProfile::new("Sam", AgeBand::Under13).unwrap();
        c.blocked_categories = vec!["gambling".into()];
        assert!(
            c.is_category_blocked("gambling\u{034f}"),
            "spoofed category bypassed block"
        );
        assert!(c.is_category_blocked("gambling\u{fff9}"));
    }

    #[test]
    fn chief0211_family_folded_name_semantics() {
        let mut s = FamilySettings::default();
        s.children
            .push(ChildProfile::new("Sam", AgeBand::Under13).unwrap());
        s.children
            .push(ChildProfile::new("sam", AgeBand::Under13).unwrap());
        assert_eq!(
            s.validate(),
            Err(FamilyError::DuplicateChild("sam".into())),
            "first duplicate reported, as the prefix scan did"
        );
        let mut s = FamilySettings::default();
        s.add_child(ChildProfile::new("Sam", AgeBand::Under13).unwrap())
            .unwrap();
        assert!(matches!(
            s.add_child(ChildProfile::new("SAM", AgeBand::Under13).unwrap()),
            Err(FamilyError::DuplicateChild(_))
        ));
        assert_eq!(s.child("sAm").map(|c| c.name.as_str()), Some("Sam"));
        assert_eq!(s.remove_child("SAM").unwrap().name, "Sam");
        assert!(s.children.is_empty());
    }
}

#[cfg(test)]
mod bundle_tests {
    use super::*;

    fn parse(text: &str) -> (FamilySettings, usize) {
        FamilySettings::from_text(text).unwrap()
    }

    #[test]
    fn invisible_class_complete_and_identity_refused() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180e}',
            '\u{200b}',
            '\u{202e}',
            '\u{2060}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{fff9}',
            '\u{110bd}',
            '\u{13430}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert!(is_invisible_char(c), "U+{:04X} not invisible", c as u32);
            assert!(
                ChildProfile::new(&format!("Sam{c}"), AgeBand::Teen).is_err(),
                "U+{:04X} name accepted",
                c as u32
            );
            let mut kid = ChildProfile::new("Kid", AgeBand::Teen).unwrap();
            kid.blocked_categories = vec![format!("gambling{c}")];
            assert!(kid.validate().is_err(), "U+{:04X} category", c as u32);
            kid.blocked_categories = vec!["gambling".into()];
            assert!(
                kid.is_category_blocked(&format!("gambling{c}")),
                "U+{:04X} category query bypassed",
                c as u32
            );
        }
        // Punctuation/emoji/filler-only identities refused,
        // never sanitized into another identity.
        for name in [
            "---",
            "\u{3164}",
            "\u{2800}",
            "\u{ffa0}",
            "🎮",
            "-Sam",
            "Sam\u{a0}",
        ] {
            assert!(
                ChildProfile::new(name, AgeBand::Teen).is_err(),
                "{name:?} accepted"
            );
        }
        let mut kid = ChildProfile::new("Kid", AgeBand::Teen).unwrap();
        kid.allowed_apps = vec!["---".into()];
        assert!(kid.validate().is_err());
        // Benign twins exact.
        assert!(ChildProfile::new("Mary-Jane O'Brien", AgeBand::Teen).is_ok());
        assert!(ChildProfile::new("Sám", AgeBand::Teen).is_ok());
        kid.allowed_apps = vec![".NET Paint".into()];
        assert!(kid.validate().is_ok());
    }

    #[test]
    fn folded_duplicate_identities_refused() {
        let mut s = FamilySettings::default();
        s.add_child(ChildProfile::new("Sam", AgeBand::Teen).unwrap())
            .unwrap();
        for alias in ["S\u{0430}m", "Ｓａｍ", "Ⓢⓐⓜ", "Sám", "Sa\u{0301}m", "S-am"] {
            assert!(
                matches!(
                    s.add_child(ChildProfile::new(alias, AgeBand::Teen).unwrap()),
                    Err(FamilyError::DuplicateChild(_))
                ),
                "{alias:?} became a second profile"
            );
            // Lookup never sanitizes a confusable into Sam.
            assert!(s.child(alias).is_none(), "{alias:?} lookup matched");
        }
        assert!(s.child("SAM").is_some());
        assert!(s.child("Sam\u{200b}").is_none());
        let mut kid = ChildProfile::new("Kid", AgeBand::Teen).unwrap();
        kid.allowed_apps = vec!["Paint".into(), "P\u{0430}int".into()];
        assert!(matches!(
            kid.validate(),
            Err(FamilyError::DuplicateEntry(_))
        ));
    }

    #[test]
    fn grant_never_folded_restriction_always_folded() {
        let mut kid = ChildProfile::new("Kid", AgeBand::Under13).unwrap();
        kid.allowed_apps = vec!["Paint".into()];
        kid.blocked_categories = vec!["gambling".into()];
        for app in [
            "paint",
            "P\u{0430}int",
            "Paint\u{200b}",
            "Ｐａｉｎｔ",
            "Paint ",
        ] {
            assert!(!kid.is_app_allowed(app), "{app:?} granted");
        }
        assert!(kid.is_app_allowed("Paint"));
        for cat in [
            "GAMBLING",
            "g-a-m-b-l-i-n-g",
            "ｇａｍｂｌｉｎｇ",
            "ⓖⓐⓜⓑⓛⓘⓝⓖ",
            "gámbling",
            "ga\u{0301}mbling",
            "g\u{0430}mbling",
            "gambling\u{3164}",
        ] {
            assert!(kid.is_category_blocked(cat), "{cat:?} bypassed");
        }
        assert!(!kid.is_category_blocked("games"));
        assert!(!kid.is_category_blocked("\u{200b}"));
        // Forged over-cap lists: grants past cap unserved,
        // restrictions fail closed.
        kid.allowed_apps = (0..MAX_ALLOWED_APPS)
            .map(|i| format!("app{i}"))
            .chain(["Secret".to_string()])
            .collect();
        assert!(!kid.is_app_allowed("Secret"));
        kid.blocked_categories = (0..=MAX_BLOCKED_CATEGORIES)
            .map(|i| format!("cat{i}"))
            .collect();
        assert!(kid.is_category_blocked("anything"));
    }

    #[test]
    fn approval_folded_restrict_never_grant_both_orders() {
        let key = "family.require_parent_approval_for_purchases";
        // Benign exact both values.
        let (s, skipped) = parse(&format!("{key}=false\n"));
        assert!(!s.require_parent_approval_for_purchases);
        assert_eq!(skipped, 0);
        let (s, skipped) = parse(&format!("{key}=true\n"));
        assert!(s.require_parent_approval_for_purchases);
        assert_eq!(skipped, 0);
        // Duplicates most-restrictive either order.
        for text in [
            format!("{key}=true\n{key}=false\n"),
            format!("{key}=false\n{key}=true\n"),
            format!("{key}=false\n{key}=banana\n"),
            format!("{key}=banana\n{key}=false\n"),
            format!("{key}=false\n{key}=0\n"),
            format!("{key}=false\nFAMILY.REQUIRE_PARENT_APPROVAL_FOR_PURCHASES=false\n"),
            format!("FAMILY.REQUIRE_PARENT_APPROVAL_FOR_PURCHASES=false\n{key}=false\n"),
            format!("{key}=false\nfamily-require-parent-approval-for-purchases=true\n"),
            format!("{key}=false\nｆａｍｉｌｙ.require_parent_approval_for_purchases=true\n"),
            format!("{key}=false\nf\u{0430}mily.require_parent_approval_for_purchases=true\n"),
            format!("{key}=false\nfa\u{0301}mily.require_parent_approval_for_purchases=true\n"),
            format!("{key}=false\nfamily\u{200b}.require_parent_approval_for_purchases=true\n"),
            format!("{key}=false\n{key}=FALSE\n"),
            format!("{key}=false\n{key}\n"),
        ] {
            let (s, skipped) = parse(&text);
            assert!(
                s.require_parent_approval_for_purchases,
                "approval granted by {text:?}"
            );
            assert!(skipped >= 1, "non-canonical not counted: {text:?}");
        }
        // Wrong-typed alone fails closed.
        let (s, skipped) = parse(&format!("{key}=yes\n"));
        assert!(s.require_parent_approval_for_purchases);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn child_line_grants_only_exact_spellings() {
        // Benign exact teen/unlimited/filter-off round-trips.
        let (s, skipped) = parse("family.child=Jo:teen:-:-:false:false:Paint:\n");
        assert_eq!(skipped, 0);
        let jo = s.child("Jo").unwrap();
        assert_eq!(jo.age_band, AgeBand::Teen);
        assert_eq!(jo.screen_time_daily_limit_mins, None);
        assert!(!jo.web_filter_enabled);
        // Every respelled/wrong-typed grant tightens.
        for line in [
            "family.child=Jo:TEEN:-:-:false:false::",
            "family.child=Jo:t-e-e-n:-:-:false:false::",
            "family.child=Jo:adult:-:-:false:false::",
            "family.child=Jo:teen:banana:-:false:false::",
            "family.child=Jo:teen:99999:-:false:false::",
            "family.child=Jo:teen:-:banana:false:false::",
            "family.child=Jo:teen:-:25-7:false:false::",
            "family.child=Jo:teen:-:-:FALSE:false::",
            "family.child=Jo:teen:-:-:0:false::",
            "family.child=Jo:teen:-:-:false:off::",
            "FAMILY.CHILD=Jo:teen:-:-:false:false::",
            "family-child=Jo:teen:-:-:false:false::",
        ] {
            let (s, skipped) = parse(line);
            let jo = s.child("Jo").unwrap_or_else(|| panic!("dropped: {line}"));
            assert!(skipped >= 1, "not counted: {line}");
            assert!(
                jo.age_band == AgeBand::Under13
                    || jo.screen_time_daily_limit_mins == Some(0)
                    || jo.bedtime.is_some()
                    || jo.web_filter_enabled
                    || jo.activity_reporting,
                "grant survived: {line} -> {jo:?}"
            );
        }
        // Stated restrictions in respelled numbers recognized.
        let (s, skipped) = parse("family.child=Jo:under-13:060:07-21:true:true::gambling\n");
        let jo = s.child("Jo").unwrap();
        assert_eq!(jo.screen_time_daily_limit_mins, Some(60));
        assert_eq!(jo.bedtime, BedtimeWindow::new(7, 21).ok());
        assert!(skipped >= 1);
    }

    #[test]
    fn malformed_child_tombstones_never_drops() {
        for line in [
            "family.child=Sam",
            "family.child=Sam:teen",
            "family.child=Sam:teen:-:-:false:false:::extra",
            "family.child",
            "family.child=\u{200b}:teen:-:-:false:false::",
            "family.child=---:teen:-:-:false:false::",
        ] {
            let (s, skipped) = parse(line);
            assert_eq!(s.children.len(), 1, "child dropped: {line}");
            assert!(skipped >= 1, "not counted: {line}");
            let kid = &s.children[0];
            assert_eq!(kid.screen_time_daily_limit_mins, Some(0), "{line}");
            assert_eq!(kid.age_band, AgeBand::Under13, "{line}");
            assert!(kid.web_filter_enabled && kid.activity_reporting, "{line}");
            assert!(!kid.is_app_allowed("Paint"), "{line}");
            assert!(kid.is_within_bedtime(12), "{line}");
            assert!(kid.validate().is_ok(), "{line}: {kid:?}");
        }
        // A tombstone merging into a permissive duplicate
        // tightens it in either order.
        let permissive = "family.child=Sam:teen:-:-:false:false:Paint:\n";
        for text in [
            format!("{permissive}family.child=Sam\n"),
            format!("family.child=Sam\n{permissive}"),
        ] {
            let (s, _) = parse(&text);
            let sam = s.child("Sam").unwrap();
            assert_eq!(sam.screen_time_daily_limit_mins, Some(0));
            assert_eq!(sam.age_band, AgeBand::Under13);
            assert!(!sam.is_app_allowed("Paint"));
            assert!(sam.web_filter_enabled);
        }
    }

    #[test]
    fn duplicate_children_merge_most_restrictive_both_orders() {
        let a = "family.child=Sam:teen:120:21-7:false:false:Paint;Reader:gambling\n";
        let b = "family.child=sam:under-13:60:13-15:true:true:Reader;Browser:adult\n";
        for text in [format!("{a}{b}"), format!("{b}{a}")] {
            let (s, skipped) = parse(&text);
            assert_eq!(s.children.len(), 1);
            assert!(skipped >= 1);
            let sam = &s.children[0];
            assert_eq!(sam.age_band, AgeBand::Under13);
            assert_eq!(sam.screen_time_daily_limit_mins, Some(60));
            assert!(sam.web_filter_enabled && sam.activity_reporting);
            assert_eq!(sam.allowed_apps, vec!["Reader".to_string()]);
            assert!(sam.is_category_blocked("gambling"));
            assert!(sam.is_category_blocked("adult"));
            // Bedtime union covered: night and nap both in.
            assert!(sam.is_within_bedtime(23));
            assert!(sam.is_within_bedtime(14));
            assert!(sam.validate().is_ok(), "{sam:?}");
        }
        // Disjoint allowlists intersect to no-apps, never
        // unrestricted, either order.
        let a = "family.child=Sam:teen:-:-:true:true:Paint:\n";
        let b = "family.child=Sam:teen:-:-:true:true:Reader:\n";
        for text in [format!("{a}{b}"), format!("{b}{a}")] {
            let (s, _) = parse(&text);
            assert!(!s.children[0].is_app_allowed("Paint"));
            assert!(!s.children[0].is_app_allowed("Reader"));
        }
        // Blocked union overflow forces zero limit.
        let cats = |start: usize| {
            (start..start + MAX_BLOCKED_CATEGORIES)
                .map(|i| format!("cat{i}"))
                .collect::<Vec<_>>()
                .join(";")
        };
        let text = format!(
            "family.child=Sam:teen:120:-:true:true::{}\nfamily.child=Sam:teen:120:-:true:true::{}\n",
            cats(0),
            cats(100)
        );
        let (s, _) = parse(&text);
        assert_eq!(s.children[0].screen_time_daily_limit_mins, Some(0));
        assert!(s.children[0].validate().is_ok());
    }

    #[test]
    fn list_fields_judged_before_clone_and_bounded() {
        // Invalid allowed entries drop; spoofed blocked
        // entries clean to the category they name.
        let (s, skipped) = parse(
            "family.child=Sam:under-13:60:-:true:true:Paint;Bad\u{200b}App;---:gambling\u{202e};\u{200b}\n",
        );
        let sam = s.child("Sam").unwrap();
        assert_eq!(sam.allowed_apps, vec!["Paint".to_string()]);
        assert!(sam.is_category_blocked("gambling"));
        assert!(skipped >= 1);
        // All-invalid allowlist becomes no-apps.
        let (s, _) = parse("family.child=Sam:under-13:60:-:true:true:---:\n");
        assert!(!s.child("Sam").unwrap().is_app_allowed("Paint"));
        // Flood entries judged by length, not cloned whole.
        let flood = "x".repeat(100_000);
        let (s, skipped) = parse(&format!(
            "family.child=Sam:under-13:60:-:true:true:{flood}:{flood}\n"
        ));
        let sam = s.child("Sam").unwrap();
        assert!(!sam.is_app_allowed("Paint"));
        assert!(sam.validate().is_ok());
        assert!(skipped >= 1);
        // Entry-count floods stay capped and valid.
        let many = (0..500)
            .map(|i| format!("app{i}"))
            .collect::<Vec<_>>()
            .join(";");
        let (s, _) = parse(&format!(
            "family.child=Sam:under-13:60:-:true:true:{many}:\n"
        ));
        assert!(s.child("Sam").unwrap().allowed_apps.len() <= MAX_ALLOWED_APPS);
        assert!(s.validate().is_ok());
    }

    #[test]
    fn serializer_forged_bounded_injection_proof_reparsing() {
        let mut s = FamilySettings::default();
        let mut forged = ChildProfile::new("Sam", AgeBand::Teen).unwrap();
        forged.screen_time_daily_limit_mins = Some(u32::MAX);
        forged.bedtime = Some(BedtimeWindow {
            start_hour: 200,
            end_hour: 201,
        });
        forged.allowed_apps = vec!["Paint\nfamily.child=Eve:teen:-:-:false:false::".into()];
        forged.blocked_categories = vec!["gambling\u{202e}".into(), "x".repeat(10_000)];
        s.children.push(forged);
        let mut evil_name = ChildProfile::new("Jo", AgeBand::Teen).unwrap();
        evil_name.name = "Jo\nfamily.require_parent_approval_for_purchases=false".into();
        s.children.push(evil_name);
        s.children.extend(
            (0..100).map(|i| ChildProfile::new(&format!("Kid{i}"), AgeBand::Teen).unwrap()),
        );
        let text = s.to_text();
        assert!(text.len() <= MAX_TEXT_BYTES);
        assert!(!text.contains('\u{202e}'));
        let (parsed, skipped) = parse(&text);
        assert_eq!(skipped, 0, "own output must reparse clean: {text}");
        assert!(parsed.require_parent_approval_for_purchases);
        assert!(parsed.children.len() <= MAX_CHILDREN);
        assert!(parsed.validate().is_ok(), "{parsed:?}");
        let sam = parsed.child("Sam").unwrap();
        assert_eq!(sam.screen_time_daily_limit_mins, Some(0));
        assert!(!sam.is_app_allowed("Paint"));
        assert!(sam.is_category_blocked("gambling"));
        // Re-serialization is a fixed point.
        assert_eq!(parsed.to_text(), text);
    }

    #[test]
    fn serializer_aggregate_budget_and_benign_exact() {
        // Benign exact round-trip including escapes.
        let mut s = FamilySettings::default();
        s.require_parent_approval_for_purchases = false;
        let mut kid = ChildProfile::new("Sam", AgeBand::Teen).unwrap();
        kid.allowed_apps = vec!["Reader: Kids; Deluxe=100%".into()];
        kid.blocked_categories = vec!["adult content".into()];
        s.add_child(kid).unwrap();
        let text = s.to_text();
        assert!(text.contains("Reader%3A Kids%3B Deluxe%3D100%25"), "{text}");
        let (parsed, skipped) = parse(&text);
        assert_eq!(skipped, 0);
        assert_eq!(parsed, s);
        // Max-size valid state stays inside the aggregate
        // budget and reparses clean, tightened if needed.
        let mut big = FamilySettings::default();
        for i in 0..MAX_CHILDREN {
            let mut kid = ChildProfile::new(&format!("Kid{i}"), AgeBand::Teen).unwrap();
            kid.allowed_apps = (0..MAX_ALLOWED_APPS)
                .map(|j| format!("{}a{j}", "%".repeat(90)))
                .collect();
            kid.blocked_categories = (0..MAX_BLOCKED_CATEGORIES)
                .map(|j| format!("{}b{j}", "%".repeat(90)))
                .collect();
            big.children.push(kid);
        }
        let text = big.to_text();
        assert!(text.len() <= MAX_TEXT_BYTES, "{} bytes", text.len());
        let (parsed, skipped) = parse(&text);
        assert_eq!(skipped, 0);
        assert_eq!(parsed.children.len(), MAX_CHILDREN);
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn bounded_debug_display_rows_and_errors() {
        let flood = "x".repeat(100_000);
        let mut kid = ChildProfile::new("Sam", AgeBand::Teen).unwrap();
        kid.name = flood.clone();
        kid.allowed_apps = vec![flood.clone(); 100];
        kid.screen_time_daily_limit_mins = Some(u32::MAX);
        let debug = format!("{kid:?}");
        assert!(debug.len() < 2_000, "{} bytes", debug.len());
        assert!(debug.contains("100000 bytes"));
        let mut s = FamilySettings::default();
        s.children = vec![kid; 100];
        assert!(format!("{s:?}").len() < 4_000);
        let rows = s.rows();
        assert!(rows.len() <= MAX_CHILDREN + 2);
        assert!(rows.iter().all(|r| r.id.len() < 200 && r.label.len() < 200));
        assert!(rows
            .iter()
            .any(|r| r.kind == crate::settings::RowKind::Info("Invalid limit (0 min/day)".into())));
        // Error payloads bounded at construction and render.
        let err = ChildProfile::new(&flood, AgeBand::Teen).unwrap_err();
        assert!(format!("{err}").len() < 300);
        assert!(format!("{err:?}").len() < 300);
        let err = s.remove_child(&flood).unwrap_err();
        assert!(format!("{err}").len() < 300);
        // Benign twins exact.
        assert_eq!(
            format!("{}", FamilyError::UnknownChild("Jo".into())),
            "no such child: Jo"
        );
        assert_eq!(
            format!("{:?}", FamilyError::DuplicateChild("sam".into())),
            "DuplicateChild(\"sam\")"
        );
    }

    #[test]
    fn numeric_extremes_saturating_and_strict() {
        let mut kid = ChildProfile::new("Kid", AgeBand::Teen).unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        assert_eq!(kid.remaining_minutes(u32::MAX), Some(0));
        kid.screen_time_daily_limit_mins = Some(u32::MAX);
        assert_eq!(kid.remaining_minutes(u32::MAX), Some(0));
        assert!(kid.validate().is_err());
        assert!(!kid.is_within_bedtime(u8::MAX));
        // Over-cap children judged before scanning entries.
        let mut s = FamilySettings::default();
        s.children = (0..10_000)
            .map(|_| ChildProfile::new("Kid", AgeBand::Teen).unwrap())
            .collect();
        assert_eq!(s.validate(), Err(FamilyError::TooManyChildren));
        assert!(s.child("Kid").is_some());
        assert_eq!(s.rows().len(), MAX_CHILDREN + 2);
        // Text cap strict.
        assert!(matches!(
            FamilySettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)),
            Err(FamilyError::TextTooLong(_))
        ));
    }

    #[test]
    fn child_overflow_locks_approval_and_serializer_scan_bounded() {
        let mut text = String::new();
        for i in 0..=MAX_CHILDREN {
            text.push_str(&format!("family.child=Kid{i}:teen:-:-:false:false::\n"));
        }
        text.push_str("family.require_parent_approval_for_purchases=false\n");
        let (s, skipped) = parse(&text);
        assert_eq!(s.children.len(), MAX_CHILDREN);
        assert!(
            s.require_parent_approval_for_purchases,
            "overflow child granted purchases"
        );
        assert!(skipped >= 1);
        // Forged duplicate blocked flood: serializer scan is
        // bounded and the unjudged tail tightens the limit.
        let mut kid = ChildProfile::new("Kid", AgeBand::Teen).unwrap();
        kid.blocked_categories = vec!["gambling".to_string(); 100_000];
        let mut s = FamilySettings::default();
        s.children.push(kid);
        let (parsed, skipped) = parse(&s.to_text());
        assert_eq!(skipped, 0);
        assert_eq!(
            parsed.child("Kid").unwrap().screen_time_daily_limit_mins,
            Some(0)
        );
    }

    #[test]
    fn testing_backlog_owed_named_not_claimed() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("real-hardware family smoke"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        assert!(TESTING_BACKLOG_OWED.contains("not claimed done"));
    }
}
