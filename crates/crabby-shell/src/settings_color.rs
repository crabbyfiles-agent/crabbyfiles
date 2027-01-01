//! Settings complete-OS depth: Color Management — ICC profile
//! assignment model.
//!
//! The classic Color Management applet lists installed ICC
//! profiles per device class (display / printer / scanner),
//! assigns a default profile per device, and picks a rendering
//! intent. This module is the pure model: profile inventory
//! with validation, per-device assignment with class defaults,
//! intent descriptions, and bounded text serialization. It
//! performs no I/O and does not transform pixels — profile
//! files are read by the display backend, and a profile whose
//! class does not match the device is refused here so the UI
//! cannot offer a printer profile for a monitor.

/// Owed verification, named in every bundle report:
/// real-hardware color smoke on Windows/macOS/Linux (ICC
/// profile assignment per device class, rendering intent).
/// Owner: chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware color smoke on Windows/macOS/Linux; owner chief/hardware";
pub const MAX_PROFILES: usize = 256;
pub const MAX_DEVICES: usize = 64;
pub const MAX_NAME_LEN: usize = 96;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Bounded scan windows over forged pub-field vecs: entries
/// past the window are never served or serialized
/// (fail-closed), so floods stay bounded linear.
const MAX_PROFILE_SCAN: usize = 1024;
const MAX_ASSIGNMENT_SCAN: usize = 256;
const MAX_DEFAULT_SCAN: usize = 64;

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

/// One folded config character, or `None` for a scan drop:
/// invisible/control material, combining marks, and every
/// separator / punctuation spelling.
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
    } else {
        None
    }
}

fn fold_config_key(key: &str) -> String {
    fold_config_key_bounded(key, usize::MAX).unwrap_or_default()
}

/// Fold with a cap on the folded output only. Scan drops
/// (invisible padding, separators, combining marks) never
/// count toward the cap, so padding cannot shield a
/// restrictive respelling from judgement; the scan itself is
/// bounded by the aggregate text cap at the parse entry, and
/// stops as soon as the folded output exceeds the cap.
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

/// Folded identity of an escaped assign device id, with the
/// same output-only cap. The exact escapes `unesc` decodes
/// (`%0A`/`%3D`/`%2E`/`%25`) all decode to fold drops, so
/// they are skipped in place without cloning the identity.
fn folded_unescaped_bounded(text: &str, max_out: usize) -> Option<String> {
    let mut out = String::new();
    let mut skip_until = 0usize;
    for (idx, c) in text.char_indices() {
        if idx < skip_until {
            continue;
        }
        if c == '%'
            && ["%0A", "%3D", "%2E", "%25"]
                .iter()
                .any(|esc| text[idx..].starts_with(esc))
        {
            skip_until = idx + 3;
            continue;
        }
        if let Some(mapped) = fold_config_char(c) {
            if out.len() >= max_out {
                return None;
            }
            out.push(mapped);
        }
    }
    Some(out)
}

/// Bounded echo for error construction: valid names (at most
/// MAX_NAME_LEN) stay exact; floods keep head, true length,
/// and tail hash.
fn bounded_name(text: &str) -> String {
    bounded_render(text, 128)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceClass {
    Display,
    Printer,
    Scanner,
}

impl DeviceClass {
    pub fn slug(self) -> &'static str {
        match self {
            DeviceClass::Display => "display",
            DeviceClass::Printer => "printer",
            DeviceClass::Scanner => "scanner",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            DeviceClass::Display => "Display",
            DeviceClass::Printer => "Printer",
            DeviceClass::Scanner => "Scanner",
        }
    }
    pub fn from_slug(s: &str) -> Option<DeviceClass> {
        match s {
            "display" => Some(DeviceClass::Display),
            "printer" => Some(DeviceClass::Printer),
            "scanner" => Some(DeviceClass::Scanner),
            _ => None,
        }
    }
}

/// ICC rendering intents, with the user-visible tradeoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderingIntent {
    Perceptual,
    RelativeColorimetric,
    Saturation,
    AbsoluteColorimetric,
}

impl RenderingIntent {
    pub fn slug(self) -> &'static str {
        match self {
            RenderingIntent::Perceptual => "perceptual",
            RenderingIntent::RelativeColorimetric => "relative",
            RenderingIntent::Saturation => "saturation",
            RenderingIntent::AbsoluteColorimetric => "absolute",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            RenderingIntent::Perceptual => "Perceptual (photos)",
            RenderingIntent::RelativeColorimetric => "Relative colorimetric (general)",
            RenderingIntent::Saturation => "Saturation (charts and graphics)",
            RenderingIntent::AbsoluteColorimetric => "Absolute colorimetric (proofing)",
        }
    }
    pub fn from_slug(s: &str) -> Option<RenderingIntent> {
        match s {
            "perceptual" => Some(RenderingIntent::Perceptual),
            "relative" => Some(RenderingIntent::RelativeColorimetric),
            "saturation" => Some(RenderingIntent::Saturation),
            "absolute" => Some(RenderingIntent::AbsoluteColorimetric),
            _ => None,
        }
    }
    pub const ALL: [RenderingIntent; 4] = [
        RenderingIntent::Perceptual,
        RenderingIntent::RelativeColorimetric,
        RenderingIntent::Saturation,
        RenderingIntent::AbsoluteColorimetric,
    ];
}

#[derive(Clone, PartialEq, Eq)]
pub struct IccProfile {
    /// File name as installed, e.g. `sRGB.icc`.
    pub file: String,
    /// Human description from the profile header.
    pub description: String,
    pub class: DeviceClass,
}

impl std::fmt::Debug for IccProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IccProfile")
            .field("file", &bounded_render(&self.file, 128))
            .field("description", &bounded_render(&self.description, 128))
            .field("class", &self.class)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum ColorError {
    InvalidName(String),
    DuplicateProfile(String),
    UnknownProfile(String),
    ClassMismatch {
        profile: String,
        profile_class: DeviceClass,
        device_class: DeviceClass,
    },
    InventoryFull,
    TextTooLong(usize),
}

impl std::fmt::Debug for ColorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ColorError::InvalidName(n) => f
                .debug_tuple("InvalidName")
                .field(&bounded_render(n, 128))
                .finish(),
            ColorError::DuplicateProfile(n) => f
                .debug_tuple("DuplicateProfile")
                .field(&bounded_render(n, 128))
                .finish(),
            ColorError::UnknownProfile(n) => f
                .debug_tuple("UnknownProfile")
                .field(&bounded_render(n, 128))
                .finish(),
            ColorError::ClassMismatch {
                profile,
                profile_class,
                device_class,
            } => f
                .debug_struct("ClassMismatch")
                .field("profile", &bounded_render(profile, 128))
                .field("profile_class", profile_class)
                .field("device_class", device_class)
                .finish(),
            ColorError::InventoryFull => write!(f, "InventoryFull"),
            ColorError::TextTooLong(n) => f.debug_tuple("TextTooLong").field(n).finish(),
        }
    }
}

impl std::fmt::Display for ColorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ColorError::InvalidName(n) => {
                write!(f, "invalid profile name: {}", bounded_render(n, 128))
            }
            ColorError::DuplicateProfile(n) => {
                write!(f, "profile {} is already installed", bounded_render(n, 128))
            }
            ColorError::UnknownProfile(n) => {
                write!(f, "unknown profile: {}", bounded_render(n, 128))
            }
            ColorError::ClassMismatch {
                profile,
                profile_class,
                device_class,
            } => write!(
                f,
                "profile {} is a {} profile and cannot be assigned to a {}",
                bounded_render(profile, 128),
                profile_class.label(),
                device_class.label()
            ),
            ColorError::InventoryFull => write!(f, "profile inventory is full"),
            ColorError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for ColorError {}

fn spoof_free(s: &str) -> bool {
    !has_forbidden_text_char(s)
}

/// Identity judgement for a device id: bounded, spoof-free,
/// no separator that breaks the text form, at least one
/// visible alphanumeric, and no leading/trailing whitespace
/// ambiguity. Refused outright, never sanitized into a
/// different identity.
fn valid_device_id(device: &str) -> bool {
    !device.is_empty()
        && device.len() <= MAX_NAME_LEN
        && device.trim() == device
        && !device.contains('=')
        && spoof_free(device)
        && has_visible_alphanumeric(device)
}

fn valid_profile_file(file: &str) -> bool {
    // Judge length before any clone/fold/scan of the name.
    if file.len() > MAX_NAME_LEN || file.len() <= 4 || file.trim() != file {
        return false;
    }
    let lower = file.to_ascii_lowercase();
    (lower.ends_with(".icc") || lower.ends_with(".icm"))
        && !file.contains(['/', '\\', '=', ':'])
        && spoof_free(file)
        // The stem itself must carry a visible alphanumeric:
        // "..icc", " .icc", and invisible-filler stems are
        // refused, never sanitized into another profile.
        && has_visible_alphanumeric(&file[..file.len() - 4])
}

/// A class slug respelling (case, invisible padding,
/// separator, combining, fullwidth, confusable) that folds
/// to a known class. Callers check the exact slug first, so
/// a hit here is always a variant, never the benign exact
/// spelling. Padding drops do not count toward the cap.
fn variant_device_class(slug: &str) -> Option<DeviceClass> {
    match fold_config_key_bounded(slug, 16)?.as_str() {
        "display" => Some(DeviceClass::Display),
        "printer" => Some(DeviceClass::Printer),
        "scanner" => Some(DeviceClass::Scanner),
        _ => None,
    }
}

/// An intent slug respelling folding to a known intent;
/// callers check the exact slug first.
fn variant_intent_slug(value: &str) -> bool {
    fold_config_key_bounded(value, 16).map_or(false, |folded| {
        matches!(
            folded.as_str(),
            "perceptual" | "relative" | "saturation" | "absolute"
        )
    })
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ColorSettings {
    pub profiles: Vec<IccProfile>,
    /// (device id, device class, assigned profile file).
    pub assignments: Vec<(String, DeviceClass, String)>,
    /// Default profile file per class, used for new devices.
    pub class_defaults: Vec<(DeviceClass, String)>,
    pub intent: RenderingIntent,
}

impl std::fmt::Debug for ColorSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColorSettings")
            .field(
                "profiles",
                &bounded_debug_items(&self.profiles, |p| format!("{p:?}")),
            )
            .field(
                "assignments",
                &bounded_debug_items(&self.assignments, |(d, c, file)| {
                    format!(
                        "({}, {c:?}, {})",
                        bounded_render(d, 128),
                        bounded_render(file, 128)
                    )
                }),
            )
            .field(
                "class_defaults",
                &bounded_debug_items(&self.class_defaults, |(c, file)| {
                    format!("({c:?}, {})", bounded_render(file, 128))
                }),
            )
            .field("intent", &self.intent)
            .finish()
    }
}

impl Default for RenderingIntent {
    fn default() -> Self {
        RenderingIntent::RelativeColorimetric
    }
}

impl ColorSettings {
    pub fn install(&mut self, profile: IccProfile) -> Result<(), ColorError> {
        if !valid_profile_file(&profile.file)
            || profile.description.len() > MAX_NAME_LEN
            || !spoof_free(&profile.description)
        {
            return Err(ColorError::InvalidName(bounded_name(&profile.file)));
        }
        // Forged over-cap inventory: refuse before scanning it
        // for duplicates (bounded linear, fail-closed).
        if self.profiles.len() > MAX_PROFILES {
            return Err(ColorError::InventoryFull);
        }
        // Case-insensitive: "sRGB.icc" and "SRGB.ICC" are the same
        // file on case-insensitive filesystems and would make
        // assignment lookup ambiguous.
        if self
            .profiles
            .iter()
            .any(|p| p.file.eq_ignore_ascii_case(&profile.file))
        {
            return Err(ColorError::DuplicateProfile(bounded_name(&profile.file)));
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(ColorError::InventoryFull);
        }
        self.profiles.push(profile);
        Ok(())
    }

    /// Removing a profile also clears assignments and class
    /// defaults pointing at it, so no device is left assigned
    /// to a profile that no longer exists.
    pub fn remove(&mut self, file: &str) -> Result<IccProfile, ColorError> {
        // Case-insensitive, matching install's uniqueness:
        // "SRGB.ICC" is the installed "sRGB.icc". Assignments
        // and defaults pointing at it under any case clear too.
        if file.len() > MAX_NAME_LEN {
            return Err(ColorError::UnknownProfile(bounded_name(file)));
        }
        // Forged over-cap vecs: refuse before the position
        // scan, the Vec::remove shift, or either retain can
        // walk a whole forged flood. No mutation on refusal,
        // matching install/assign's over-cap judgement.
        if self.profiles.len() > MAX_PROFILES
            || self.assignments.len() > MAX_DEVICES
            || self.class_defaults.len() > MAX_DEFAULT_SCAN
        {
            return Err(ColorError::InventoryFull);
        }
        let idx = self
            .profiles
            .iter()
            .take(MAX_PROFILE_SCAN)
            .position(|p| p.file.eq_ignore_ascii_case(file))
            .ok_or_else(|| ColorError::UnknownProfile(bounded_name(file)))?;
        let removed = self.profiles.remove(idx);
        self.assignments
            .retain(|(_, _, f)| !f.eq_ignore_ascii_case(&removed.file));
        self.class_defaults
            .retain(|(_, f)| !f.eq_ignore_ascii_case(&removed.file));
        Ok(removed)
    }

    pub fn profiles_for(&self, class: DeviceClass) -> Vec<&IccProfile> {
        self.profiles
            .iter()
            .take(MAX_PROFILES)
            .filter(|p| p.class == class)
            .collect()
    }

    pub fn assign(
        &mut self,
        device: &str,
        class: DeviceClass,
        file: &str,
    ) -> Result<(), ColorError> {
        if !valid_device_id(device) {
            return Err(ColorError::InvalidName(bounded_name(device)));
        }
        if file.len() > MAX_NAME_LEN || self.profiles.len() > MAX_PROFILES {
            return Err(ColorError::UnknownProfile(bounded_name(file)));
        }
        let profile = self
            .profiles
            .iter()
            .find(|p| p.file.eq_ignore_ascii_case(file))
            .ok_or_else(|| ColorError::UnknownProfile(bounded_name(file)))?;
        if profile.class != class {
            return Err(ColorError::ClassMismatch {
                profile: bounded_name(file),
                profile_class: profile.class,
                device_class: class,
            });
        }
        // Store the installed spelling, not the caller's case.
        let canonical_file = profile.file.clone();
        if self.assignments.len() > MAX_DEVICES {
            return Err(ColorError::InventoryFull);
        }
        // Capacity check BEFORE mutating: a failed assign must
        // not destroy the device's prior assignment.
        let existing = self
            .assignments
            .iter()
            .filter(|(d, _, _)| d == device)
            .count();
        if self.assignments.len() - existing + 1 > MAX_DEVICES {
            return Err(ColorError::InventoryFull);
        }
        self.assignments.retain(|(d, _, _)| d != device);
        self.assignments
            .push((device.to_string(), class, canonical_file));
        Ok(())
    }

    pub fn set_class_default(&mut self, class: DeviceClass, file: &str) -> Result<(), ColorError> {
        if file.len() > MAX_NAME_LEN
            || self.profiles.len() > MAX_PROFILES
            || self.class_defaults.len() > MAX_DEFAULT_SCAN
        {
            return Err(ColorError::UnknownProfile(bounded_name(file)));
        }
        let profile = self
            .profiles
            .iter()
            .find(|p| p.file.eq_ignore_ascii_case(file))
            .ok_or_else(|| ColorError::UnknownProfile(bounded_name(file)))?;
        if profile.class != class {
            return Err(ColorError::ClassMismatch {
                profile: bounded_name(file),
                profile_class: profile.class,
                device_class: class,
            });
        }
        let canonical_file = profile.file.clone();
        self.class_defaults.retain(|(c, _)| *c != class);
        self.class_defaults.push((class, canonical_file));
        Ok(())
    }

    /// Effective profile for a device: explicit assignment,
    /// else the class default, else none (system sRGB assumed
    /// by the backend and the UI says so).
    pub fn effective_profile(&self, device: &str, class: DeviceClass) -> Option<&str> {
        // The stored class must match the query: a display
        // assignment must not serve a printer query for the
        // same device id (class mismatch by the back door).
        // Re-validate at use (proof16): forged pub-field
        // assignments/defaults bypass assign()'s checks, so
        // the referenced profile must exist and match the
        // class; conflicting duplicates are ambiguous and
        // serve nothing.
        if !valid_device_id(device)
            || self.profiles.len() > MAX_PROFILES
            || self.assignments.len() > MAX_DEVICES
            || self.class_defaults.len() > MAX_DEFAULT_SCAN
        {
            return None;
        }
        let valid = |file: &str| {
            // Exactly one profile with this identity
            // (proof24): a duplicate under another class
            // makes the identity ambiguous.
            let mut matches = self
                .profiles
                .iter()
                .filter(|p| p.file.eq_ignore_ascii_case(file));
            match (matches.next(), matches.next()) {
                (Some(p), None) => p.file == file && p.class == class,
                _ => false,
            }
        };
        let mut assigned: Vec<&str> = self
            .assignments
            .iter()
            .filter(|(d, c, _)| d == device && *c == class)
            .map(|(_, _, f)| f.as_str())
            .collect();
        assigned.sort_unstable();
        assigned.dedup();
        if assigned.len() > 1 {
            return None;
        }
        if let Some(file) = assigned.first() {
            if valid(file) {
                return Some(file);
            }
        }
        let mut defaults: Vec<&str> = self
            .class_defaults
            .iter()
            .filter(|(c, _)| *c == class)
            .map(|(_, f)| f.as_str())
            .collect();
        defaults.sort_unstable();
        defaults.dedup();
        if defaults.len() > 1 {
            return None;
        }
        defaults.first().copied().filter(|f| valid(f))
    }

    pub fn to_text(&self) -> String {
        // Re-validate at serialization (proof20): forged
        // pub-field entries must not inject lines or grant
        // assignments install/assign would refuse. Only
        // entries that round-trip honestly are emitted. The
        // serializer must also not grant what
        // effective_profile withholds: conflicting duplicate
        // assignments/defaults, assignments/defaults naming
        // an ambiguous duplicate profile identity, and any
        // grant at all from over-cap forged vecs (which
        // effective_profile refuses wholesale) are withheld,
        // never first-wins. Exact duplicates still emit once.
        let grants_withheld = self.profiles.len() > MAX_PROFILES
            || self.assignments.len() > MAX_DEVICES
            || self.class_defaults.len() > MAX_DEFAULT_SCAN;
        let mut lines = vec![format!("color.intent={}", self.intent.slug())];
        let mut profiles: Vec<&IccProfile> = Vec::new();
        // Folded-file set: the per-profile
        // any(eq_ignore_ascii_case) scan was forged-profiles
        // x kept-profiles. ASCII folding is exactly
        // eq_ignore_ascii_case equivalence.
        let mut seen_files: std::collections::HashSet<String> = std::collections::HashSet::new();
        for p in self.profiles.iter().take(MAX_PROFILE_SCAN) {
            if profiles.len() >= MAX_PROFILES
                || !valid_profile_file(&p.file)
                || p.description.len() > MAX_NAME_LEN
                || !spoof_free(&p.description)
                || seen_files.contains(&p.file.to_ascii_lowercase())
            {
                continue;
            }
            seen_files.insert(p.file.to_ascii_lowercase());
            profiles.push(p);
            lines.push(format!(
                "color.profile.{}={}:{}",
                p.file,
                p.class.slug(),
                esc(&p.description)
            ));
        }
        // Installed index keyed by (class slug, file): the
        // closure rescanned kept profiles per assignment and
        // per class default, over forged-unbounded lists.
        let installed_set: std::collections::HashSet<(&str, &str)> = profiles
            .iter()
            .map(|p| (p.class.slug(), p.file.as_str()))
            .collect();
        let installed =
            |class: DeviceClass, file: &str| installed_set.contains(&(class.slug(), file));
        // Ambiguous profile identities: a case-insensitive
        // duplicate anywhere in the inventory (valid or not)
        // makes effective_profile refuse that identity, so
        // no assignment/default naming it is emitted either.
        // Only bounded-length files can name an installed
        // profile, so only those are folded/counted.
        let mut profile_identity_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        // Conflicting duplicates, judged on the serializer
        // identity (device alone for assignments, class for
        // defaults): any second entry that is not an exact
        // duplicate withholds the whole identity. Overlong
        // files are never compared byte-wise; a duplicate
        // naming one is a conflict, restrictively.
        let mut assignment_first: std::collections::HashMap<&str, (DeviceClass, &str)> =
            std::collections::HashMap::new();
        let mut conflicted_devices: std::collections::HashSet<&str> =
            std::collections::HashSet::new();
        let mut conflicted_assignment_classes: std::collections::HashSet<&str> =
            std::collections::HashSet::new();
        let mut default_first: std::collections::HashMap<&str, &str> =
            std::collections::HashMap::new();
        let mut conflicted_defaults: std::collections::HashSet<&str> =
            std::collections::HashSet::new();
        if !grants_withheld {
            for p in &self.profiles {
                if p.file.len() <= MAX_NAME_LEN {
                    *profile_identity_counts
                        .entry(p.file.to_ascii_lowercase())
                        .or_insert(0) += 1;
                }
            }
            for (device, class, file) in &self.assignments {
                if !valid_device_id(device) {
                    continue;
                }
                match assignment_first.get(device.as_str()).copied() {
                    None => {
                        assignment_first.insert(device.as_str(), (*class, file.as_str()));
                    }
                    Some((first_class, first_file)) => {
                        let exact = first_class == *class
                            && first_file.len() <= MAX_NAME_LEN
                            && file.len() <= MAX_NAME_LEN
                            && first_file == file.as_str();
                        if !exact {
                            conflicted_devices.insert(device.as_str());
                            conflicted_assignment_classes.insert(first_class.slug());
                            conflicted_assignment_classes.insert(class.slug());
                        }
                    }
                }
            }
            for (class, file) in &self.class_defaults {
                match default_first.get(class.slug()).copied() {
                    None => {
                        default_first.insert(class.slug(), file.as_str());
                    }
                    Some(first_file) => {
                        let exact = first_file.len() <= MAX_NAME_LEN
                            && file.len() <= MAX_NAME_LEN
                            && first_file == file.as_str();
                        if !exact {
                            conflicted_defaults.insert(class.slug());
                        }
                    }
                }
            }
        }
        if !grants_withheld {
            let mut seen_devices: std::collections::HashSet<&str> =
                std::collections::HashSet::new();
            for (device, class, file) in self.assignments.iter().take(MAX_ASSIGNMENT_SCAN) {
                if seen_devices.len() >= MAX_DEVICES
                    || !valid_device_id(device)
                    || conflicted_devices.contains(device.as_str())
                    || seen_devices.contains(device.as_str())
                    || file.len() > MAX_NAME_LEN
                    || profile_identity_counts
                        .get(&file.to_ascii_lowercase())
                        .copied()
                        .unwrap_or(0)
                        > 1
                    || !installed(*class, file)
                {
                    continue;
                }
                seen_devices.insert(device);
                lines.push(format!(
                    "color.assign.{}={}:{}",
                    esc(device),
                    class.slug(),
                    file
                ));
            }
            let mut seen_defaults: std::collections::HashSet<&str> =
                std::collections::HashSet::new();
            for (class, file) in self.class_defaults.iter().take(MAX_DEFAULT_SCAN) {
                // A class default is also withheld when a
                // conflicting assignment names that class:
                // effective_profile returns none for that
                // device rather than falling back, so emitting
                // the default would grant it on reparse.
                if seen_defaults.contains(class.slug())
                    || conflicted_defaults.contains(class.slug())
                    || conflicted_assignment_classes.contains(class.slug())
                    || file.len() > MAX_NAME_LEN
                    || profile_identity_counts
                        .get(&file.to_ascii_lowercase())
                        .copied()
                        .unwrap_or(0)
                        > 1
                    || !installed(*class, file)
                {
                    continue;
                }
                seen_defaults.insert(class.slug());
                lines.push(format!("color.default.{}={file}", class.slug()));
            }
        }
        lines.join("\n")
    }

    pub fn from_text(text: &str) -> Result<(ColorSettings, usize), ColorError> {
        // Aggregate budget first: the whole config is capped
        // before any line is folded, cloned, or scanned.
        if text.len() > MAX_TEXT_BYTES {
            return Err(ColorError::TextTooLong(text.len()));
        }
        let mut s = ColorSettings::default();
        let mut skipped = 0usize;
        // Duplicate intent/assign/default/profile lines: the
        // first exact occurrence judges, later copies are
        // counted instead of silently re-pointing the intent,
        // device, class default, or profile. A wrong-typed
        // first occurrence fails closed (it still claims the
        // identity, so a later valid copy cannot grant), and
        // a folded (respelled) key restricts and never grants:
        // it poisons its identity and revokes any grant an
        // exact line already made, so duplicates combine
        // most-restrictive regardless of order. The same
        // tombstone judgement applies to exact-prefix
        // respellings inside the identity part (invisible
        // material in an assign device id or profile file, a
        // variant class slug in a default/assign/profile
        // line, a variant intent value), and invisible
        // padding never shields a restrictive spelling:
        // scan drops do not count toward any bound.
        let mut seen_intent = false;
        let mut seen_profiles: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut poisoned_profiles: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut seen_assigns: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut poisoned_assigns: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut seen_defaults: std::collections::HashSet<&str> = std::collections::HashSet::new();
        // Profiles first so assignments validate against them.
        for pass in 0..2 {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let is_profile = line.starts_with("color.profile.");
                if (pass == 0) != is_profile {
                    continue;
                }
                let ok = (|| {
                    let (key, value) = match line.split_once('=') {
                        Some(pair) => pair,
                        None => (line, ""),
                    };
                    if let Some(file) = key.strip_prefix("color.profile.") {
                        if file.len() > MAX_NAME_LEN {
                            // Overlong cannot be benign exact;
                            // padding drops must not shield the
                            // folded identity it respells.
                            if let Some(folded) = fold_config_key_bounded(file, MAX_NAME_LEN) {
                                if !folded.is_empty() {
                                    poisoned_profiles.insert(folded.clone());
                                    revoke_profile_folded(&mut s, &folded);
                                }
                            }
                            return None;
                        }
                        let folded_file = fold_config_key(file);
                        if poisoned_profiles.contains(&folded_file) {
                            return None;
                        }
                        if !valid_profile_file(file) {
                            // Invisible/respelled file identity
                            // tombstones its exact twin.
                            if !folded_file.is_empty() {
                                poisoned_profiles.insert(folded_file.clone());
                                revoke_profile_folded(&mut s, &folded_file);
                            }
                            return None;
                        }
                        let Some((class_slug, desc)) = value.split_once(':') else {
                            seen_profiles.insert(folded_file);
                            return None;
                        };
                        let Some(class) = DeviceClass::from_slug(class_slug) else {
                            if variant_device_class(class_slug).is_some() {
                                poisoned_profiles.insert(folded_file.clone());
                                revoke_profile_folded(&mut s, &folded_file);
                            } else {
                                seen_profiles.insert(folded_file);
                            }
                            return None;
                        };
                        if seen_profiles.contains(&folded_file) {
                            // A respelled identity (case variant)
                            // revokes; an exact duplicate line
                            // stays first-wins.
                            let respelled = s
                                .profiles
                                .iter()
                                .any(|p| fold_config_key(&p.file) == folded_file && p.file != file);
                            if respelled {
                                poisoned_profiles.insert(folded_file.clone());
                                revoke_profile_folded(&mut s, &folded_file);
                            }
                            return None;
                        }
                        seen_profiles.insert(folded_file);
                        // Judge the escaped length before the
                        // unescape clone (esc expands at most 3x).
                        if desc.len() > MAX_NAME_LEN * 3 {
                            return None;
                        }
                        s.install(IccProfile {
                            file: file.to_string(),
                            description: unesc(desc),
                            class,
                        })
                        .ok()?;
                    } else if let Some(device) = key.strip_prefix("color.assign.") {
                        if device.len() > MAX_NAME_LEN * 3 {
                            // Overlong cannot be benign exact
                            // (esc expands at most 3x); invisible
                            // padding must not shield the folded
                            // device identity it respells.
                            if let Some(folded) = folded_unescaped_bounded(device, MAX_NAME_LEN) {
                                if !folded.is_empty() {
                                    poisoned_assigns.insert(folded.clone());
                                    revoke_assignment_folded(&mut s, &folded);
                                }
                            }
                            return None;
                        }
                        let device = unesc(device);
                        if !valid_device_id(&device) {
                            // Invisible/respelled device identity
                            // tombstones its exact twin, both
                            // orders. A valid distinct device
                            // that merely folds alike is benign
                            // and never reaches this branch.
                            let folded = fold_config_key(&device);
                            if !folded.is_empty() {
                                poisoned_assigns.insert(folded.clone());
                                revoke_assignment_folded(&mut s, &folded);
                            }
                            return None;
                        }
                        let folded_device = fold_config_key(&device);
                        if poisoned_assigns.contains(&folded_device) {
                            return None;
                        }
                        let Some((class_slug, file)) = value.split_once(':') else {
                            seen_assigns.insert(device);
                            return None;
                        };
                        let Some(class) = DeviceClass::from_slug(class_slug) else {
                            if variant_device_class(class_slug).is_some() {
                                poisoned_assigns.insert(folded_device.clone());
                                revoke_assignment_folded(&mut s, &folded_device);
                            } else {
                                seen_assigns.insert(device);
                            }
                            return None;
                        };
                        if !seen_assigns.insert(device.clone()) {
                            return None;
                        }
                        s.assign(&device, class, file).ok()?;
                    } else if let Some(class_slug) = key.strip_prefix("color.default.") {
                        let Some(class) = DeviceClass::from_slug(class_slug) else {
                            // Variant class slug tombstones the
                            // exact default, both orders; padding
                            // drops do not count toward the fold
                            // cap, so a padded slug still judges.
                            if let Some(class) = variant_device_class(class_slug) {
                                seen_defaults.insert(class.slug());
                                s.class_defaults.retain(|(c, _)| *c != class);
                            }
                            return None;
                        };
                        if !seen_defaults.insert(class.slug()) {
                            return None;
                        }
                        s.set_class_default(class, value).ok()?;
                    } else if key == "color.intent" {
                        if RenderingIntent::from_slug(value).is_none() && variant_intent_slug(value)
                        {
                            // Variant intent value resets and
                            // blocks, like a folded intent key.
                            s.intent = RenderingIntent::default();
                            seen_intent = true;
                            return None;
                        }
                        if seen_intent {
                            return None;
                        }
                        seen_intent = true;
                        s.intent = RenderingIntent::from_slug(value)?;
                    } else {
                        // Folded/respelled key judgement: case,
                        // separator, fullwidth, combining,
                        // invisible, and confusable spellings of
                        // a known key restrict, never grant.
                        // Only the folded output is capped:
                        // invisible/separator padding drops in
                        // the scan and must not count toward
                        // the bound or shield a restrictive
                        // spelling. The aggregate text cap
                        // bounds the scan itself.
                        let key_part = line.split(['=', '\u{ff1d}', ':']).next().unwrap_or(line);
                        let Some(folded) = fold_config_key_bounded(key_part, 512) else {
                            return None;
                        };
                        if folded == "colorintent" {
                            s.intent = RenderingIntent::default();
                            seen_intent = true;
                        } else if let Some(rest) = folded.strip_prefix("colorprofile") {
                            poisoned_profiles.insert(rest.to_string());
                            if let Some(installed) = s
                                .profiles
                                .iter()
                                .find(|p| fold_config_key(&p.file) == rest)
                                .map(|p| p.file.clone())
                            {
                                let _ = s.remove(&installed);
                            }
                        } else if let Some(rest) = folded.strip_prefix("colorassign") {
                            poisoned_assigns.insert(rest.to_string());
                            s.assignments.retain(|(d, _, _)| fold_config_key(d) != rest);
                        } else if let Some(rest) = folded.strip_prefix("colordefault") {
                            let class = match rest {
                                "display" => Some(DeviceClass::Display),
                                "printer" => Some(DeviceClass::Printer),
                                "scanner" => Some(DeviceClass::Scanner),
                                _ => None,
                            };
                            if let Some(class) = class {
                                seen_defaults.insert(class.slug());
                                s.class_defaults.retain(|(c, _)| *c != class);
                            }
                        }
                        return None;
                    }
                    Some(())
                })();
                if ok.is_none() {
                    skipped += 1;
                }
            }
        }
        Ok((s, skipped))
    }
}

/// Revoke the installed profile whose folded identity
/// matches, clearing assignments/defaults naming it.
fn revoke_profile_folded(s: &mut ColorSettings, folded: &str) {
    if let Some(installed) = s
        .profiles
        .iter()
        .find(|p| fold_config_key(&p.file) == folded)
        .map(|p| p.file.clone())
    {
        let _ = s.remove(&installed);
    }
}

/// Revoke assignments whose folded device identity matches.
fn revoke_assignment_folded(s: &mut ColorSettings, folded: &str) {
    s.assignments
        .retain(|(d, _, _)| fold_config_key(d) != folded);
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('.', "%2E")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

fn unesc(s: &str) -> String {
    s.replace("%0A", "\n")
        .replace("%3D", "=")
        .replace("%2E", ".")
        .replace("%25", "%")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: file.trim_end_matches(".icc").into(),
            class,
        }
    }

    #[test]
    fn assignment_class_rules_and_defaults() {
        let mut s = ColorSettings::default();
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        s.install(profile("CMYK.icc", DeviceClass::Printer))
            .unwrap();
        assert!(matches!(
            s.assign("Monitor 1", DeviceClass::Display, "CMYK.icc"),
            Err(ColorError::ClassMismatch { .. })
        ));
        assert!(matches!(
            s.assign("Monitor 1", DeviceClass::Display, "nope.icc"),
            Err(ColorError::UnknownProfile(_))
        ));
        s.set_class_default(DeviceClass::Display, "sRGB.icc")
            .unwrap();
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            Some("sRGB.icc")
        );
        s.assign("Monitor 1", DeviceClass::Display, "sRGB.icc")
            .unwrap();
        // Removing the profile clears assignment and default.
        s.remove("sRGB.icc").unwrap();
        assert_eq!(s.effective_profile("Monitor 1", DeviceClass::Display), None);
        assert!(matches!(
            s.install(profile("evil.exe", DeviceClass::Display)),
            Err(ColorError::InvalidName(_))
        ));
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut s = ColorSettings::default();
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        s.assign("DELL U2723QE", DeviceClass::Display, "sRGB.icc")
            .unwrap();
        s.intent = RenderingIntent::Perceptual;
        let (parsed, skipped) = ColorSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(parsed, s);
        let (_, skipped) =
            ColorSettings::from_text("color.intent=wat\ngarbage\ncolor.profile.x.icc=display:X")
                .unwrap();
        assert_eq!(skipped, 2);
        assert!(ColorSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl ColorSettings {
    /// Native Settings rows. The intent id matches the
    /// serialized text key; profile/assignment rows state the
    /// device class so a mismatched assignment is visible.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_choice, row_info};
        let mut rows = vec![
            row_choice(
                "color.intent",
                "Rendering intent",
                "How out-of-gamut colors are mapped; stored preference",
                &[
                    ("perceptual", "Perceptual"),
                    ("relative", "Relative colorimetric"),
                    ("saturation", "Saturation"),
                    ("absolute", "Absolute colorimetric"),
                ],
                self.intent.slug(),
            ),
            row_info(
                "color.profile_count",
                "Installed profiles",
                "ICC profiles available for assignment",
                format!("{} profiles", self.profiles.len().min(MAX_PROFILE_SCAN)),
            ),
        ];
        for (device, class, file) in self.assignments.iter().take(32) {
            rows.push(row_info(
                &format!("color.assignment.{}", bounded_render(device, 128)),
                &bounded_render(device, 128),
                class.label(),
                bounded_render(file, 128),
            ));
        }
        for (class, file) in self.class_defaults.iter().take(16) {
            rows.push(row_info(
                &format!("color.default.{}", class.slug()),
                &format!("{} default", class.label()),
                "Profile used for new devices of this class",
                bounded_render(file, 128),
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key_and_intent_options() {
        let rows = ColorSettings::default().rows();
        let intent = rows.iter().find(|r| r.id == "color.intent").unwrap();
        match &intent.kind {
            crate::settings::RowKind::Choice { options, .. } => {
                assert_eq!(options.len(), 4);
            }
            other => panic!("intent must be a choice, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod proof7_tests {
    use super::*;
    fn profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: "d".into(),
            class,
        }
    }
    #[test]
    fn proof7_failed_assign_keeps_prior_assignment() {
        let mut s = ColorSettings::default();
        s.install(profile("a.icc", DeviceClass::Display)).unwrap();
        // Forge a full assignment table including our device, so
        // the capacity check fires after the retain() removal.
        for i in 0..MAX_DEVICES {
            s.assignments
                .push((format!("dev{i}"), DeviceClass::Display, "a.icc".into()));
        }
        s.assignments
            .push(("mine".into(), DeviceClass::Display, "a.icc".into()));
        let before = s.assignments.clone();
        assert!(s.assign("mine", DeviceClass::Display, "a.icc").is_err());
        assert_eq!(s.assignments, before, "failed assign destroyed prior state");
    }
    #[test]
    fn proof7_effective_profile_respects_device_class() {
        let mut s = ColorSettings::default();
        s.install(profile("disp.icc", DeviceClass::Display))
            .unwrap();
        s.assign("Monitor 1", DeviceClass::Display, "disp.icc")
            .unwrap();
        // Same device id queried as a printer must not inherit a
        // display profile (class mismatch by the back door).
        assert_eq!(s.effective_profile("Monitor 1", DeviceClass::Printer), None);
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            Some("disp.icc")
        );
    }
    #[test]
    fn proof7_profile_file_with_equals_round_trips_or_rejected() {
        let mut s = ColorSettings::default();
        // '=' in the file name breaks the key=value text format;
        // install must refuse it rather than emit unparseable text.
        assert!(s.install(profile("a=b.icc", DeviceClass::Display)).is_err());
        assert!(s.install(profile("a:b.icc", DeviceClass::Display)).is_err());
        // Case-insensitive duplicate: same file on a
        // case-insensitive filesystem, ambiguous assignment.
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        assert!(s
            .install(profile("SRGB.ICC", DeviceClass::Printer))
            .is_err());
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_forged_assignment_and_default_revalidated_at_use() {
        let mut s = ColorSettings::default();
        s.install(IccProfile {
            file: "CMYK.icc".into(),
            description: "CMYK".into(),
            class: DeviceClass::Printer,
        })
        .unwrap();
        // Forged pub-field state bypassing assign()'s checks.
        s.assignments
            .push(("Monitor 1".into(), DeviceClass::Display, "CMYK.icc".into()));
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            None,
            "printer profile served for display"
        );
        s.assignments.clear();
        s.class_defaults
            .push((DeviceClass::Display, "missing.icc".into()));
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            None,
            "missing default profile served"
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    // Same shape as the `tests` module helper (private there).
    fn profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: file.trim_end_matches(".icc").into(),
            class,
        }
    }

    #[test]
    fn proof17_duplicate_intent_assign_first_wins_and_remove_case_insensitive() {
        // Duplicate color.intent / color.assign lines: first
        // wins and later copies are counted, instead of the
        // second line silently re-pointing the device/intent.
        let (s, skipped) = ColorSettings::from_text(
            "color.profile.sRGB.icc=display:sRGB\n\
             color.profile.Adobe.icc=display:Adobe\n\
             color.intent=perceptual\n\
             color.intent=saturation\n\
             color.assign.Monitor 1=display:sRGB.icc\n\
             color.assign.Monitor 1=display:Adobe.icc\n",
        )
        .unwrap();
        assert_eq!(
            s.intent,
            RenderingIntent::Perceptual,
            "duplicate intent last-won"
        );
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            Some("sRGB.icc"),
            "duplicate assign last-won"
        );
        assert!(skipped >= 1, "duplicates not counted: {skipped}");
        // Install already treats file names case-insensitively;
        // remove must find the same profile under another case
        // (and clear assignments pointing at it).
        let mut s = ColorSettings::default();
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        s.assign("Monitor 1", DeviceClass::Display, "sRGB.icc")
            .unwrap();
        s.remove("SRGB.ICC")
            .expect("remove missed installed profile on case");
        assert!(s.profiles.is_empty(), "profile not removed");
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            None,
            "assignment survived profile removal"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_color_to_text_forged_assignment_cannot_inject_line() {
        let mut s = ColorSettings::default();
        s.install(IccProfile {
            file: "Adobe.icc".into(),
            description: "d".into(),
            class: DeviceClass::Display,
        })
        .unwrap();
        s.assignments.push((
            "Monitor 1".into(),
            DeviceClass::Display,
            "missing.icc\ncolor.assign.Monitor 1=display:Adobe.icc".into(),
        ));
        assert_eq!(s.effective_profile("Monitor 1", DeviceClass::Display), None);
        let (back, _) = ColorSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(
            back.effective_profile("Monitor 1", DeviceClass::Display),
            None,
            "round-trip granted injected assignment"
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn proof24_profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: "d".into(),
            class,
        }
    }
    #[test]
    fn proof24_duplicate_profile_identity_ambiguous_and_spoof_refused() {
        let mut s = ColorSettings::default();
        s.profiles = vec![
            proof24_profile("sRGB.icc", DeviceClass::Display),
            proof24_profile("sRGB.icc", DeviceClass::Printer),
        ];
        s.assignments = vec![("mon".into(), DeviceClass::Display, "sRGB.icc".into())];
        assert_eq!(
            s.effective_profile("mon", DeviceClass::Display),
            None,
            "ambiguous profile served"
        );
        assert!(s
            .install(proof24_profile("sRGB\u{202e}icc.icc", DeviceClass::Display))
            .is_err());
        let mut s = ColorSettings::default();
        s.install(proof24_profile("ok.icc", DeviceClass::Display))
            .unwrap();
        assert!(
            s.assign("mon\u{202e}", DeviceClass::Display, "ok.icc")
                .is_err(),
            "spoof device accepted"
        );
    }
}

#[cfg(test)]
mod chief0311_tests {
    use super::*;

    #[test]
    fn chief0311_color_export_and_parse_first_wins() {
        let mut s = ColorSettings::default();
        // Forged state: case-variant duplicate profile,
        // duplicate device, uninstalled assignment, duplicate
        // class default.
        s.profiles = vec![
            profile("sRGB.icc", DeviceClass::Display),
            profile("SRGB.ICC", DeviceClass::Display),
            profile("CMYK.icc", DeviceClass::Printer),
        ];
        s.assignments = vec![
            ("Mon".into(), DeviceClass::Display, "sRGB.icc".into()),
            ("Mon".into(), DeviceClass::Display, "SRGB.ICC".into()),
            ("Ghost".into(), DeviceClass::Display, "nope.icc".into()),
            ("Print".into(), DeviceClass::Display, "CMYK.icc".into()),
        ];
        s.class_defaults = vec![
            (DeviceClass::Display, "sRGB.icc".into()),
            (DeviceClass::Display, "SRGB.ICC".into()),
        ];
        // Conflicting duplicate assignment/default identities
        // are withheld whole, never first-wins: effective
        // judgement refuses them, so the serializer must not
        // grant either on reparse. Profile inventory still
        // deduplicates case-insensitively.
        assert_eq!(s.effective_profile("Mon", DeviceClass::Display), None);
        let text = s.to_text();
        assert_eq!(text.matches("color.profile.").count(), 2, "{text}");
        assert_eq!(text.matches("color.assign.").count(), 0, "{text}");
        assert_eq!(text.matches("color.default.").count(), 0, "{text}");
        let (back, _) = ColorSettings::from_text(&text).unwrap();
        assert_eq!(back.effective_profile("Mon", DeviceClass::Display), None);
        // Parse: duplicate assign/default lines counted, first wins.
        let (back, skipped) = ColorSettings::from_text(
            "color.profile.sRGB.icc=display:sRGB\ncolor.assign.Mon=display:sRGB.icc\ncolor.assign.Mon=display:sRGB.icc\ncolor.default.display=sRGB.icc\ncolor.default.display=sRGB.icc\n",
        )
        .unwrap();
        assert_eq!(back.assignments.len(), 1);
        assert_eq!(back.class_defaults.len(), 1);
        assert_eq!(skipped, 2);
    }

    fn profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: file.trim_end_matches(".icc").into(),
            class,
        }
    }
}

#[cfg(test)]
mod hardening_pin_tests {
    use super::*;

    fn profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: "d".into(),
            class,
        }
    }

    #[test]
    fn pin_invisible_class_identity_and_benign_twins() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2060}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff9}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{e0fff}',
        ] {
            assert!(is_invisible_char(c), "U+{:04X}", c as u32);
            let mut s = ColorSettings::default();
            assert!(
                s.install(profile(&format!("a{c}b.icc"), DeviceClass::Display))
                    .is_err(),
                "invisible profile U+{:04X}",
                c as u32
            );
            s.install(profile("ok.icc", DeviceClass::Display)).unwrap();
            assert!(
                s.assign(&format!("Mon{c}"), DeviceClass::Display, "ok.icc")
                    .is_err(),
                "invisible device U+{:04X}",
                c as u32
            );
            let mut bad_desc = profile("x.icc", DeviceClass::Display);
            bad_desc.description = format!("d{c}");
            assert!(s.install(bad_desc).is_err());
        }
        assert!(!is_invisible_char('a'));
        // Punctuation/invisible-only identities are refused,
        // never sanitized into another identity.
        let mut s = ColorSettings::default();
        for file in ["..icc", " .icc", "---.icc", "\u{3164}.icc"] {
            assert!(
                s.install(profile(file, DeviceClass::Display)).is_err(),
                "{file:?}"
            );
        }
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        for device in ["", "!!!", "   ", " Monitor 1", "Monitor 1 "] {
            assert!(
                s.assign(device, DeviceClass::Display, "sRGB.icc").is_err(),
                "{device:?}"
            );
        }
        // Benign twins stay exact.
        s.assign("Monitor 1", DeviceClass::Display, "sRGB.icc")
            .unwrap();
        assert_eq!(
            s.effective_profile("Monitor 1", DeviceClass::Display),
            Some("sRGB.icc")
        );
    }

    #[test]
    fn pin_bounded_render_debug_display_and_floods() {
        assert_eq!(bounded_render("Monitor 1", 128), "Monitor 1");
        let flood = "z".repeat(100_000);
        let rendered = bounded_render(&flood, 32);
        assert!(rendered.len() < 80, "{rendered}");
        assert!(rendered.contains("100000 bytes"), "{rendered}");
        assert_ne!(
            bounded_render(&format!("{}a", "z".repeat(1000)), 32),
            bounded_render(&format!("{}b", "z".repeat(1000)), 32)
        );
        assert!(!bounded_render("a\u{202e}b\u{3164}c", 128)
            .chars()
            .any(is_invisible_char));
        // Benign error text exact; forged flood error bounded.
        assert_eq!(
            ColorError::UnknownProfile("nope.icc".into()).to_string(),
            "unknown profile: nope.icc"
        );
        let dbg = format!("{:?}", profile(&flood, DeviceClass::Display));
        assert!(dbg.len() < 512, "{}", dbg.len());
        let mut s = ColorSettings::default();
        s.assignments = (0..10_000)
            .map(|i| {
                (
                    format!("dev{i}{flood}"),
                    DeviceClass::Display,
                    flood.clone(),
                )
            })
            .collect();
        let dbg = format!("{s:?}");
        assert!(dbg.len() < 4096, "{}", dbg.len());
        assert!(dbg.contains("10000 total"), "{dbg}");
        // Forged over-cap state serves nothing and rows stay bounded.
        assert_eq!(s.effective_profile("dev0", DeviceClass::Display), None);
        for row in s.rows() {
            assert!(row.id.len() < 256 && row.label.len() < 256);
        }
        // Serializer output is capped despite forged floods.
        s.profiles = (0..5000)
            .map(|i| profile(&format!("p{i}.icc"), DeviceClass::Display))
            .collect();
        s.assignments = (0..5000)
            .map(|i| (format!("dev{i}"), DeviceClass::Display, "p0.icc".into()))
            .collect();
        let text = s.to_text();
        assert!(text.len() <= MAX_TEXT_BYTES, "{}", text.len());
        assert!(text.matches("color.profile.").count() <= MAX_PROFILES);
        assert!(text.matches("color.assign.").count() <= MAX_DEVICES);
        assert_eq!(s.profiles_for(DeviceClass::Display).len(), MAX_PROFILES);
    }

    #[test]
    fn pin_folded_wrong_typed_and_duplicate_keys_restrict() {
        let base = "color.profile.sRGB.icc=display:sRGB\n";
        // Folded intent spellings reset/block, never grant.
        for folded in [
            "COLOR.INTENT=perceptual",
            "color_intent=perceptual",
            "\u{ff43}\u{ff4f}\u{ff4c}\u{ff4f}\u{ff52}\u{ff0e}\u{ff49}\u{ff4e}\u{ff54}\u{ff45}\u{ff4e}\u{ff54}=perceptual",
            "color.inte\u{301}nt=perceptual",
            "color\u{200b}.intent=perceptual",
            "c\u{43e}lor.intent=perceptual",
        ] {
            let (s, skipped) =
                ColorSettings::from_text(&format!("{base}color.intent=saturation\n{folded}\n"))
                    .unwrap();
            assert_eq!(s.intent, RenderingIntent::default(), "{folded:?}");
            assert!(skipped >= 1);
            let (s, _) =
                ColorSettings::from_text(&format!("{base}{folded}\ncolor.intent=saturation\n"))
                    .unwrap();
            assert_eq!(s.intent, RenderingIntent::default(), "poison {folded:?}");
        }
        // Wrong-typed first intent claims the identity.
        let (s, _) = ColorSettings::from_text(&format!(
            "{base}color.intent=wat\ncolor.intent=saturation\n"
        ))
        .unwrap();
        assert_eq!(s.intent, RenderingIntent::default());
        // Folded assign/default/profile revoke and poison.
        let (s, _) = ColorSettings::from_text(&format!(
            "{base}color.assign.Mon=display:sRGB.icc\ncolor-assign-Mon=display:sRGB.icc\n"
        ))
        .unwrap();
        assert_eq!(s.effective_profile("Mon", DeviceClass::Display), None);
        let (s, _) = ColorSettings::from_text(&format!(
            "{base}color.default.display=sRGB.icc\nCOLOR_DEFAULT_DISPLAY=sRGB.icc\n"
        ))
        .unwrap();
        assert!(s.class_defaults.is_empty());
        let (s, _) = ColorSettings::from_text(&format!(
            "{base}color.assign.Mon=display:sRGB.icc\nCOLOR.PROFILE.sRGB.icc=display:X\n"
        ))
        .unwrap();
        assert!(s.profiles.is_empty() && s.assignments.is_empty());
        // Wrong-typed first assign/default/profile poison later grants.
        let (s, _) = ColorSettings::from_text(&format!(
            "{base}color.assign.Mon=wat:sRGB.icc\ncolor.assign.Mon=display:sRGB.icc\n"
        ))
        .unwrap();
        assert!(s.assignments.is_empty());
        let (s, _) = ColorSettings::from_text(&format!(
            "{base}color.default.display=nope.icc\ncolor.default.display=sRGB.icc\n"
        ))
        .unwrap();
        assert!(s.class_defaults.is_empty());
        let (s, _) =
            ColorSettings::from_text("color.profile.a.icc=wat:X\ncolor.profile.a.icc=display:X\n")
                .unwrap();
        assert!(s.profiles.is_empty());
        // Benign exact twins still grant exactly.
        let (s, skipped) = ColorSettings::from_text(&format!(
            "{base}color.intent=perceptual\ncolor.assign.Mon=display:sRGB.icc\ncolor.default.display=sRGB.icc\n"
        ))
        .unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(s.intent, RenderingIntent::Perceptual);
        assert_eq!(
            s.effective_profile("Mon", DeviceClass::Display),
            Some("sRGB.icc")
        );
    }

    #[test]
    fn pin_serializer_injection_proof_benign_exact_and_backlog() {
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        let mut s = ColorSettings::default();
        s.install(IccProfile {
            file: "Adobe.icc".into(),
            description: "Adobe RGB (1998): 100% = wide. gamut".into(),
            class: DeviceClass::Display,
        })
        .unwrap();
        s.assign("DELL U2723QE: rev.2 %1", DeviceClass::Display, "Adobe.icc")
            .unwrap();
        s.set_class_default(DeviceClass::Display, "Adobe.icc")
            .unwrap();
        s.intent = RenderingIntent::AbsoluteColorimetric;
        let (back, skipped) = ColorSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(back, s);
        // Forged injection material is never emitted or granted.
        let mut forged = s.clone();
        forged.profiles.push(IccProfile {
            file: "evil.icc\ncolor.intent=saturation".into(),
            description: "x\u{202e}".into(),
            class: DeviceClass::Display,
        });
        forged.assignments.push((
            "Mon\ncolor.intent=saturation".into(),
            DeviceClass::Display,
            "Adobe.icc".into(),
        ));
        let text = forged.to_text();
        assert!(!text.chars().any(is_invisible_char), "{text}");
        let (back, _) = ColorSettings::from_text(&text).unwrap();
        assert_eq!(back.intent, RenderingIntent::AbsoluteColorimetric);
        assert_eq!(back.assignments.len(), 1);
    }
}

#[cfg(test)]
mod supplement3261_tests {
    use super::*;

    fn profile(file: &str, class: DeviceClass) -> IccProfile {
        IccProfile {
            file: file.into(),
            description: "d".into(),
            class,
        }
    }

    fn base() -> ColorSettings {
        let mut s = ColorSettings::default();
        s.install(profile("sRGB.icc", DeviceClass::Display))
            .unwrap();
        s.install(profile("Adobe.icc", DeviceClass::Display))
            .unwrap();
        s.install(profile("CMYK.icc", DeviceClass::Printer))
            .unwrap();
        s
    }

    #[test]
    fn supplement_serializer_withholds_conflicting_duplicates() {
        // Conflicting assignments, both orders, with a class
        // default that must not grant the device on reparse
        // by fallback.
        for files in [["sRGB.icc", "Adobe.icc"], ["Adobe.icc", "sRGB.icc"]] {
            let mut s = base();
            s.assignments = files
                .iter()
                .map(|f| ("Mon".into(), DeviceClass::Display, (*f).into()))
                .collect();
            s.class_defaults = vec![(DeviceClass::Display, "sRGB.icc".into())];
            assert_eq!(s.effective_profile("Mon", DeviceClass::Display), None);
            let text = s.to_text();
            assert!(!text.contains("color.assign."), "{text}");
            assert!(!text.contains("color.default.display"), "{text}");
            let (back, _) = ColorSettings::from_text(&text).unwrap();
            assert_eq!(
                back.effective_profile("Mon", DeviceClass::Display),
                None,
                "reparse granted conflicting assignment: {text}"
            );
        }
        // Conflicting defaults, both orders; an unrelated
        // exact assignment still grants exactly.
        for files in [["sRGB.icc", "Adobe.icc"], ["Adobe.icc", "sRGB.icc"]] {
            let mut s = base();
            s.assignments = vec![("Mon".into(), DeviceClass::Display, "Adobe.icc".into())];
            s.class_defaults = files
                .iter()
                .map(|f| (DeviceClass::Display, (*f).into()))
                .collect();
            assert_eq!(s.effective_profile("Other", DeviceClass::Display), None);
            let text = s.to_text();
            assert!(!text.contains("color.default."), "{text}");
            let (back, _) = ColorSettings::from_text(&text).unwrap();
            assert_eq!(back.effective_profile("Other", DeviceClass::Display), None);
            assert_eq!(
                back.effective_profile("Mon", DeviceClass::Display),
                Some("Adobe.icc")
            );
        }
        // Ambiguous duplicate profile identity: neither the
        // assignment nor the default naming it is emitted.
        let mut s = ColorSettings::default();
        s.profiles = vec![
            profile("sRGB.icc", DeviceClass::Display),
            profile("SRGB.ICC", DeviceClass::Printer),
        ];
        s.assignments = vec![("Mon".into(), DeviceClass::Display, "sRGB.icc".into())];
        s.class_defaults = vec![(DeviceClass::Display, "sRGB.icc".into())];
        assert_eq!(s.effective_profile("Mon", DeviceClass::Display), None);
        let text = s.to_text();
        assert!(!text.contains("color.assign."), "{text}");
        assert!(!text.contains("color.default."), "{text}");
        let (back, _) = ColorSettings::from_text(&text).unwrap();
        assert_eq!(back.effective_profile("Mon", DeviceClass::Display), None);
        // Over-cap forged vecs grant nothing through the
        // serializer, matching effective judgement.
        let mut s = base();
        s.assignments = (0..=MAX_DEVICES)
            .map(|i| (format!("dev{i}"), DeviceClass::Display, "sRGB.icc".into()))
            .collect();
        s.class_defaults = vec![(DeviceClass::Display, "sRGB.icc".into())];
        assert_eq!(s.effective_profile("dev0", DeviceClass::Display), None);
        let text = s.to_text();
        assert!(!text.contains("color.assign."), "{text}");
        assert!(!text.contains("color.default."), "{text}");
        // Exact duplicates emit once and grant exactly.
        let mut s = base();
        s.assignments = vec![
            ("Mon".into(), DeviceClass::Display, "sRGB.icc".into()),
            ("Mon".into(), DeviceClass::Display, "sRGB.icc".into()),
        ];
        s.class_defaults = vec![
            (DeviceClass::Display, "Adobe.icc".into()),
            (DeviceClass::Display, "Adobe.icc".into()),
        ];
        let text = s.to_text();
        assert_eq!(text.matches("color.assign.").count(), 1, "{text}");
        assert_eq!(text.matches("color.default.").count(), 1, "{text}");
        let (back, skipped) = ColorSettings::from_text(&text).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(
            back.effective_profile("Mon", DeviceClass::Display),
            Some("sRGB.icc")
        );
        assert_eq!(
            back.effective_profile("Other", DeviceClass::Display),
            Some("Adobe.icc")
        );
    }

    #[test]
    fn supplement_invisible_padding_cannot_shield_restrictive_keys() {
        let padding = "\u{200b}\u{2060}\u{feff}\u{3164}".repeat(200);
        let base = "color.profile.sRGB.icc=display:sRGB\n";
        // Padded restrictive intent, both orders and padding
        // before, inside, and after the key.
        for restrictive in [
            format!("{padding}COLOR.INTENT=perceptual"),
            format!("color{padding}.intent=perceptual"),
            format!("color.intent{padding}=perceptual"),
        ] {
            for text in [
                format!("{base}color.intent=saturation\n{restrictive}\n"),
                format!("{base}{restrictive}\ncolor.intent=saturation\n"),
            ] {
                let (s, skipped) = ColorSettings::from_text(&text).unwrap();
                assert_eq!(s.intent, RenderingIntent::default(), "{text:?}");
                assert!(skipped >= 1, "{text:?}");
            }
        }
        // Padded folded assign/default/profile keys revoke
        // and poison the same way, both orders.
        let exact_assign = "color.assign.Mon=display:sRGB.icc\n";
        let padded_assign = format!("{padding}COLOR.ASSIGN.Mon=display:sRGB.icc\n");
        for text in [
            format!("{base}{exact_assign}{padded_assign}"),
            format!("{base}{padded_assign}{exact_assign}"),
        ] {
            let (s, _) = ColorSettings::from_text(&text).unwrap();
            assert_eq!(s.effective_profile("Mon", DeviceClass::Display), None);
        }
        let exact_default = "color.default.display=sRGB.icc\n";
        let padded_default = format!("{padding}COLOR.DEFAULT.DISPLAY=sRGB.icc\n");
        for text in [
            format!("{base}{exact_default}{padded_default}"),
            format!("{base}{padded_default}{exact_default}"),
        ] {
            let (s, _) = ColorSettings::from_text(&text).unwrap();
            assert!(s.class_defaults.is_empty(), "{text:?}");
        }
        let padded_profile = format!("{padding}COLOR.PROFILE.sRGB.icc=display:X\n");
        for text in [
            format!("{base}{exact_assign}{padded_profile}"),
            format!("{base}{padded_profile}{exact_assign}"),
        ] {
            let (s, _) = ColorSettings::from_text(&text).unwrap();
            assert!(
                s.profiles.is_empty() && s.assignments.is_empty(),
                "{text:?}"
            );
        }
        // Benign exact twins still grant exactly.
        let (s, skipped) = ColorSettings::from_text(&format!(
            "{base}color.intent=saturation\n{exact_assign}{exact_default}"
        ))
        .unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(s.intent, RenderingIntent::Saturation);
        assert_eq!(
            s.effective_profile("Mon", DeviceClass::Display),
            Some("sRGB.icc")
        );
    }

    #[test]
    fn supplement_exact_prefix_respellings_tombstone_both_orders() {
        let padding = "\u{200b}".repeat(600);
        let base = "color.profile.sRGB.icc=display:sRGB\n";
        // Invisible in the assign device id, short and
        // padded past the raw length bound.
        let exact_assign = "color.assign.Mon=display:sRGB.icc\n";
        for restrictive in [
            "color.assign.Mon\u{200b}=display:sRGB.icc\n".to_string(),
            format!("color.assign.{padding}Mon=display:sRGB.icc\n"),
            "color.assign.Mon=DISPLAY:sRGB.icc\n".to_string(),
        ] {
            for text in [
                format!("{base}{exact_assign}{restrictive}"),
                format!("{base}{restrictive}{exact_assign}"),
            ] {
                let (s, skipped) = ColorSettings::from_text(&text).unwrap();
                assert!(s.assignments.is_empty(), "{text:?}");
                assert_eq!(s.effective_profile("Mon", DeviceClass::Display), None);
                assert!(skipped >= 1, "{text:?}");
            }
        }
        // Variant class slug in the default line, short and
        // padded past any head bound.
        let exact_default = "color.default.display=sRGB.icc\n";
        for restrictive in [
            "color.default.DISPLAY=sRGB.icc\n".to_string(),
            "color.default.disp\u{301}lay=sRGB.icc\n".to_string(),
            format!("color.default.display{padding}=sRGB.icc\n"),
        ] {
            for text in [
                format!("{base}{exact_default}{restrictive}"),
                format!("{base}{restrictive}{exact_default}"),
            ] {
                let (s, skipped) = ColorSettings::from_text(&text).unwrap();
                assert!(s.class_defaults.is_empty(), "{text:?}");
                assert!(skipped >= 1, "{text:?}");
            }
        }
        // Invisible in the profile file identity.
        for restrictive in [
            "color.profile.sRGB\u{200b}.icc=display:X\n".to_string(),
            format!("color.profile.{padding}sRGB.icc=display:X\n"),
            "color.profile.SRGB.ICC=display:X\n".to_string(),
        ] {
            for text in [
                format!("{base}{restrictive}{exact_assign}"),
                format!("{restrictive}{base}{exact_assign}"),
            ] {
                let (s, _) = ColorSettings::from_text(&text).unwrap();
                assert!(
                    s.profiles.is_empty() && s.assignments.is_empty(),
                    "{text:?}"
                );
            }
        }
        // Variant intent value.
        for text in [
            format!("{base}color.intent=saturation\ncolor.intent=PERCEPTUAL\n"),
            format!("{base}color.intent=PERCEPTUAL\ncolor.intent=saturation\n"),
        ] {
            let (s, _) = ColorSettings::from_text(&text).unwrap();
            assert_eq!(s.intent, RenderingIntent::default(), "{text:?}");
        }
        // Benign exact round-trip with % . : = twins exact.
        let mut s = ColorSettings::default();
        s.install(IccProfile {
            file: "Adobe.icc".into(),
            description: "Adobe RGB (1998): 100% = wide. gamut".into(),
            class: DeviceClass::Display,
        })
        .unwrap();
        s.assign("DELL U2723QE: rev.2 %1", DeviceClass::Display, "Adobe.icc")
            .unwrap();
        s.set_class_default(DeviceClass::Display, "Adobe.icc")
            .unwrap();
        s.intent = RenderingIntent::Saturation;
        let (back, skipped) = ColorSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(back, s);
    }

    #[test]
    fn supplement_remove_refuses_forged_over_cap_vecs() {
        // Benign remove still works and clears references.
        let mut s = base();
        s.assign("Mon", DeviceClass::Display, "sRGB.icc").unwrap();
        s.remove("sRGB.icc").unwrap();
        assert_eq!(s.effective_profile("Mon", DeviceClass::Display), None);
        // Forged floods: refused before any whole-vec scan,
        // shift, or retain, with no mutation.
        let mut s = base();
        s.assignments = (0..10_000)
            .map(|i| (format!("dev{i}"), DeviceClass::Display, "sRGB.icc".into()))
            .collect();
        assert!(s.remove("sRGB.icc").is_err());
        assert_eq!(s.profiles.len(), 3);
        assert_eq!(s.assignments.len(), 10_000);
        let mut s = base();
        s.profiles = (0..1_000)
            .map(|_| profile("sRGB.icc", DeviceClass::Display))
            .collect();
        assert!(s.remove("sRGB.icc").is_err());
        assert_eq!(s.profiles.len(), 1_000);
        let mut s = base();
        s.class_defaults = (0..1_000)
            .map(|_| (DeviceClass::Display, "sRGB.icc".into()))
            .collect();
        assert!(s.remove("sRGB.icc").is_err());
        assert_eq!(s.class_defaults.len(), 1_000);
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
}
