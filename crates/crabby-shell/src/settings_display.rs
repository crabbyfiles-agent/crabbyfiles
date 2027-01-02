//! Crabby Settings: Display completeness model.
//!
//! Self-contained pure model (std only, no dependencies) covering
//! resolution, scale, orientation, multi-monitor arrangement, night
//! light, HDR, color, refresh rate, and advanced options. The shell
//! renders this generically; a compositor/platform backend applies it.
//!
//! Honesty rules:
//! - Linux readout helpers only *read* `/sys/class/drm` and
//!   `/sys/class/backlight`; they never write to sysfs (mode setting
//!   belongs to the compositor/DRM master, not a settings page).
//! - The executor at the bottom applies modes for real: Linux
//!   xrandr/wlr-randr, Windows ChangeDisplaySettingsEx (fixed
//!   PowerShell template, integer-only interpolation) + registry
//!   scale + WMI brightness, macOS displayplacer/`brightness`
//!   bridges when installed. What has no stock command (Night
//!   Light/HDR, macOS mode without displayplacer) refuses honestly.
//! - Applying an agent action mutates this model and produces an
//!   audit entry marked `ModelOnly` until a real backend confirms.
//!
//! Persistence is a small `key=value` text format (one key per line,
//! `#` comments, unknown keys ignored for forward compatibility) so
//! it can be embedded in, or sit beside, the shell's settings file.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Canonical enum-name lookup input: raw length is bounded
/// *before* trim/lowercase, so a multi-megabyte padded spelling
/// is refused without scanning or allocating for it. Surrounding
/// whitespace within the bound is tolerated (persisted values
/// are already trimmed by the config parser); internal padding
/// never matches a canonical name.
fn bounded_name(name: &str) -> Option<String> {
    if name.len() > 64 {
        return None;
    }
    Some(name.trim().to_ascii_lowercase())
}

/// Two independent FNV-1a 64-bit hashes of `bytes`, hex-encoded.
/// Used only to preserve distinction when a bounded rendering
/// must shorten a caller-supplied value: distinct long values
/// keep distinct bounded forms instead of colliding on a shared
/// truncated prefix. Not a security hash.
fn distinction_hash(bytes: impl Iterator<Item = u8>) -> String {
    let mut a: u64 = 0xcbf2_9ce4_8422_2325;
    let mut b: u64 = 0x8422_2325_cbf2_9ce4;
    for byte in bytes {
        a = (a ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
        b = (b ^ u64::from(byte).rotate_left(3)).wrapping_mul(0x0000_0100_0000_01b3);
        b ^= a >> 29;
    }
    format!("{a:016x}{b:016x}")
}

/// Bounded, neutralised rendering of a caller/enumeration
/// supplied string for UI/log sinks (`MonitorInfo::label`,
/// forged `MonitorId` display, bounded `Debug` impls). Control, bidi/format, and
/// line-separator characters become spaces, so the result is
/// always one line and cannot reorder surrounding text.
/// Allocation is bounded by `max_chars` plus a distinction
/// hash: a value that was shortened or neutralised carries a
/// hash of its whole original form, so distinct hostile
/// values sharing a prefix (or differing only in a control)
/// never render identically. Benign values within the bound
/// render exactly (outer whitespace trimmed).
/// Control, format, and line-separator characters: the
/// class every UI/log/config sink in this module refuses or
/// neutralises, so no sink can reorder or forge surrounding
/// text while another sink bounds the same value. The
/// format ranges are the complete Unicode general category
/// Cf (deprecated format controls, Arabic/Syriac/Kaithi
/// marks, Egyptian hieroglyph format controls, shorthand
/// and musical format controls, and tag characters
/// included), not a list of the spellings seen so far:
/// a finite vocabulary of invisible characters leaks its
/// next neighbour. U+2028/U+2029 (Zl/Zp) ride along as
/// line separators.
fn is_format_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0001}'
                | '\u{e0020}'..='\u{e007f}'
        )
}

/// One ICC-profile refusal rule for validate, the config
/// parser, and the serialiser: empty, padded, overlong, or
/// carrying a control/format/bidi character is refused
/// whole, never truncated into a different profile and
/// never emitted raw into a config a viewer would reorder.
/// Byte length first so a forged huge value is refused
/// without a scan (4 bytes/char max).
fn icc_profile_refused(icc: &str) -> bool {
    icc.is_empty()
        || icc.len() > MAX_ICC_PROFILE_CHARS * 4
        || icc.chars().count() > MAX_ICC_PROFILE_CHARS
        || icc.chars().any(is_format_char)
        || icc.trim() != icc
}

/// Debug wrapper rendering a caller/enumeration-supplied
/// string bounded/neutralised with a distinction hash, so
/// hand-written `Debug` impls below are not an unbounded
/// sink for the strings `label`/audit already bound.
struct BoundedStr<'a>(&'a str);

impl fmt::Debug for BoundedStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", bounded_render(self.0, 64))
    }
}

struct BoundedOptStr<'a>(&'a Option<String>);

impl fmt::Debug for BoundedOptStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => write!(f, "None"),
            Some(value) => write!(f, "Some({:?})", BoundedStr(value)),
        }
    }
}

fn bounded_render(value: &str, max_chars: usize) -> String {
    let mut head = String::new();
    let mut head_chars = 0usize;
    let mut emitted = 0usize;
    let mut pending_spaces = 0usize;
    let mut started = false;
    let mut neutralised = false;
    let emit = |c: char, head: &mut String, head_chars: &mut usize, emitted: &mut usize| {
        *emitted += 1;
        if *head_chars < max_chars {
            head.push(c);
            *head_chars += 1;
        }
    };
    for c in value.chars() {
        // A tab is ordinary name whitespace, not hostile
        // format material: it collapses to a space without
        // earning a distinction-hash suffix.
        let c = if c == '\t' {
            ' '
        } else if is_format_char(c) {
            neutralised = true;
            ' '
        } else {
            c
        };
        if c == ' ' {
            if started {
                pending_spaces += 1;
            }
            continue;
        }
        for _ in 0..pending_spaces {
            emit(' ', &mut head, &mut head_chars, &mut emitted);
        }
        pending_spaces = 0;
        started = true;
        emit(c, &mut head, &mut head_chars, &mut emitted);
    }
    if emitted <= max_chars && !neutralised {
        return head;
    }
    let hash = distinction_hash(value.bytes());
    if emitted > max_chars {
        // Keep the whole rendering within roughly max_chars:
        // readable prefix plus the distinction hash.
        let keep = max_chars.saturating_sub(34);
        let prefix: String = head.chars().take(keep).collect();
        format!("{prefix}…#{hash}")
    } else {
        format!("{head}…#{hash}")
    }
}

// ---------------------------------------------------------------------------
// Basic value types
// ---------------------------------------------------------------------------

/// A pixel resolution. Both dimensions must be non-zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct Resolution {
    pub width: u32,
    pub height: u32,
}

impl Resolution {
    pub const fn new(width: u32, height: u32) -> Resolution {
        Resolution { width, height }
    }
    pub fn is_valid(self) -> bool {
        self.width >= 320 && self.height >= 200 && self.width <= 16384 && self.height <= 16384
    }
    /// "1920x1080" as found in `/sys/class/drm/*/modes`.
    pub fn parse(text: &str) -> Option<Resolution> {
        // Canonical "1920x1080" only, and in the valid range:
        // signed/leading-zero/internal-padding/uppercase-
        // separator or absurd dimensions are not a mode. Raw
        // length is bounded before trim (surrounding whitespace
        // within the bound is tolerated), so padded floods are
        // refused without a scan.
        if text.len() > 32 {
            return None;
        }
        let text = text.trim();
        let (w, h) = text.split_once('x')?;
        let canonical = |v: &str| {
            !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit())
                && !(v.len() > 1 && v.starts_with('0'))
        };
        if !canonical(w) || !canonical(h) {
            return None;
        }
        let res = Resolution::new(w.parse().ok()?, h.parse().ok()?);
        res.is_valid().then_some(res)
    }
    pub fn aspect_ratio(self) -> f64 {
        if self.height == 0 {
            0.0
        } else {
            f64::from(self.width) / f64::from(self.height)
        }
    }
    pub fn megapixels(self) -> f64 {
        f64::from(self.width) * f64::from(self.height) / 1_000_000.0
    }
    /// Common marketing name, when one exists.
    pub fn friendly_name(self) -> Option<&'static str> {
        Some(match (self.width, self.height) {
            (1280, 720) => "HD 720p",
            (1366, 768) => "HD",
            (1600, 900) => "HD+",
            (1920, 1080) => "Full HD 1080p",
            (1920, 1200) => "WUXGA",
            (2560, 1080) => "Ultrawide FHD",
            (2560, 1440) => "QHD 1440p",
            (3440, 1440) => "Ultrawide QHD",
            (3840, 2160) => "4K UHD",
            (5120, 2880) => "5K",
            (7680, 4320) => "8K UHD",
            _ => return None,
        })
    }
}

impl fmt::Display for Resolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}x{}", self.width, self.height)
    }
}

/// Refresh rate in millihertz, so 59.94 Hz is exact (59940).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct RefreshRate {
    pub millihz: u32,
}

impl RefreshRate {
    pub const fn from_hz(hz: u32) -> RefreshRate {
        // Saturating: a forged huge Hz must not panic (debug)
        // or wrap into a plausible rate (release).
        RefreshRate {
            millihz: hz.saturating_mul(1000),
        }
    }
    pub fn hz(self) -> f64 {
        f64::from(self.millihz) / 1000.0
    }
    pub fn is_valid(self) -> bool {
        (10_000..=1_000_000).contains(&self.millihz)
    }
    /// Parse a canonical Hz spelling ("60", "59.94", "59.940")
    /// exactly into millihertz. Signed, scientific, internally
    /// padded, over-precise, or out-of-range spellings are
    /// refused rather than rounded/clamped into a plausible
    /// rate. Raw length is bounded before trim (surrounding
    /// whitespace within the bound is tolerated), so a padded
    /// flood is refused without a scan.
    pub fn parse_hz(text: &str) -> Option<RefreshRate> {
        if text.len() > 32 {
            return None;
        }
        let text = text.trim();
        if text.is_empty() || text.len() > 10 {
            return None;
        }
        let (whole, frac) = match text.split_once('.') {
            Some((w, f)) => (w, f),
            None => (text, ""),
        };
        if whole.is_empty()
            || !whole.bytes().all(|b| b.is_ascii_digit())
            || (whole.len() > 1 && whole.starts_with('0'))
            || frac.len() > 3
            || !frac.bytes().all(|b| b.is_ascii_digit())
            || (text.contains('.') && frac.is_empty())
        {
            return None;
        }
        let whole_millihz = whole.parse::<u32>().ok()?.checked_mul(1000)?;
        let frac_millihz = if frac.is_empty() {
            0
        } else {
            frac.parse::<u32>().ok()? * 10u32.pow(3 - frac.len() as u32)
        };
        let rate = RefreshRate {
            millihz: whole_millihz.checked_add(frac_millihz)?,
        };
        rate.is_valid().then_some(rate)
    }
    /// "59.94 Hz" / "60 Hz" (trailing zeros trimmed).
    pub fn label(self) -> String {
        let whole = self.millihz / 1000;
        let frac = self.millihz % 1000;
        if frac == 0 {
            format!("{whole} Hz")
        } else {
            let mut s = format!("{whole}.{frac:03}");
            while s.ends_with('0') {
                s.pop();
            }
            format!("{s} Hz")
        }
    }
}

/// One selectable mode of a monitor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DisplayMode {
    pub resolution: Resolution,
    pub refresh: RefreshRate,
    /// The panel's native/preferred mode (first mode in DRM sysfs).
    pub preferred: bool,
    /// Interlaced modes are listed by some TVs; we keep the flag so
    /// the UI can de-prioritise them rather than hide them silently.
    pub interlaced: bool,
}

impl DisplayMode {
    pub fn new(resolution: Resolution, refresh: RefreshRate) -> DisplayMode {
        DisplayMode {
            resolution,
            refresh,
            preferred: false,
            interlaced: false,
        }
    }
    pub fn is_valid(self) -> bool {
        self.resolution.is_valid() && self.refresh.is_valid()
    }
    /// Parse "1920x1080@59.94" (the spelling mode lists and
    /// wlr-randr use). Both halves must be canonical and valid;
    /// a missing refresh is refused, never defaulted to 60 Hz.
    pub fn parse(text: &str) -> Option<DisplayMode> {
        // Raw bound before trim, as in the half parsers.
        if text.len() > 64 {
            return None;
        }
        let text = text.trim();
        if text.len() > 32 {
            return None;
        }
        let (resolution, refresh) = text.split_once('@')?;
        Some(DisplayMode::new(
            Resolution::parse(resolution)?,
            RefreshRate::parse_hz(refresh)?,
        ))
    }
    pub fn label(&self) -> String {
        match self.resolution.friendly_name() {
            Some(name) => format!("{} ({}) at {}", self.resolution, name, self.refresh.label()),
            None => format!("{} at {}", self.resolution, self.refresh.label()),
        }
    }
}

/// UI scale as a percentage (100 = 1.0x). Stored as an integer so
/// persistence and equality are exact; fractional steps such as
/// 125% / 150% are representable.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Scale {
    pub percent: u16,
}

impl Scale {
    pub const MIN_PERCENT: u16 = 50;
    pub const MAX_PERCENT: u16 = 300;
    /// Steps offered by the UI slider (25-point steps; no
    /// sentinel — every entry is a real, selectable scale).
    pub const STEPS: [u16; 11] = [50, 75, 100, 125, 150, 175, 200, 225, 250, 275, 300];
    /// The presets Windows/Ubuntu offer by name. Custom values
    /// between presets are legal in this model (KDE-style 5%
    /// steps, compositor fractional scale), but a Settings page
    /// should present these first.
    pub const PRESETS: [u16; 5] = [100, 125, 150, 175, 200];

    pub fn new(percent: u16) -> Scale {
        Scale {
            percent: percent.clamp(Scale::MIN_PERCENT, Scale::MAX_PERCENT),
        }
    }
    /// The percent actually used for geometry. `percent` is a
    /// public field (persistence and tests assign it directly),
    /// so a hostile/hand-edited 0 or 65535 must never reach a
    /// division: geometry always sees the clamped value, while
    /// `is_valid`/`validate` still report the stored value.
    pub fn effective_percent(self) -> u16 {
        self.percent.clamp(Scale::MIN_PERCENT, Scale::MAX_PERCENT)
    }
    pub fn factor(self) -> f64 {
        f64::from(self.effective_percent()) / 100.0
    }
    pub fn is_valid(self) -> bool {
        (Scale::MIN_PERCENT..=Scale::MAX_PERCENT).contains(&self.percent)
    }
    /// Logical DPI (96 at 100%): 125% = 120, 150% = 144,
    /// 175% = 168, 200% = 192 — exact for every preset.
    pub fn dpi(self) -> u32 {
        (96 * u32::from(self.effective_percent()) + 50) / 100
    }
    /// From a compositor/host scale factor (1.25, 1.5, ...).
    /// Non-finite or out-of-range factors are refused, never
    /// clamped into a plausible-looking scale.
    pub fn from_factor(factor: f64) -> Option<Scale> {
        if !factor.is_finite() || !(0.5..=3.0).contains(&factor) {
            return None;
        }
        Some(Scale::new((factor * 100.0).round() as u16))
    }
    /// Nearest slider step (ties round up, matching the density
    /// slider snap rule).
    pub fn snapped(self) -> Scale {
        Scale::new(nearest_in(&Scale::STEPS, self.effective_percent()))
    }
    /// Nearest named preset (100/125/150/175/200).
    pub fn nearest_preset(self) -> Scale {
        Scale::new(nearest_in(&Scale::PRESETS, self.effective_percent()))
    }
    pub fn is_preset(self) -> bool {
        Scale::PRESETS.contains(&self.percent)
    }
    /// Parse a canonical percent ("125", optionally "125%").
    /// Out-of-range values are refused, not clamped: a persisted
    /// 0 or 1000 is corruption, not a scale choice.
    pub fn parse_percent(text: &str) -> Option<Scale> {
        // Raw bound before trim, as in the other parsers.
        if text.len() > 16 {
            return None;
        }
        let text = text.trim().strip_suffix('%').unwrap_or(text.trim());
        if text.is_empty()
            || text.len() > 3
            || !text.bytes().all(|b| b.is_ascii_digit())
            || (text.len() > 1 && text.starts_with('0'))
        {
            return None;
        }
        let percent = text.parse::<u16>().ok()?;
        (Scale::MIN_PERCENT..=Scale::MAX_PERCENT)
            .contains(&percent)
            .then_some(Scale { percent })
    }
    /// Validated transition to `percent`: refused when out of
    /// range, or fractional while fractional scaling is off
    /// (the same rule `validate` enforces, checked before the
    /// change is offered rather than after it is stored).
    pub fn transition_to(percent: u16, fractional_scaling: bool) -> Option<Scale> {
        if !(Scale::MIN_PERCENT..=Scale::MAX_PERCENT).contains(&percent)
            || (!fractional_scaling && percent % 100 != 0)
        {
            return None;
        }
        Some(Scale { percent })
    }
    /// Next/previous UI slider step from the current value;
    /// saturates at the ends instead of wrapping.
    pub fn step_up(self) -> Scale {
        let current = self.effective_percent();
        Scale::new(
            Scale::STEPS
                .iter()
                .copied()
                .find(|step| *step > current)
                .unwrap_or(Scale::MAX_PERCENT),
        )
    }
    pub fn step_down(self) -> Scale {
        let current = self.effective_percent();
        Scale::new(
            Scale::STEPS
                .iter()
                .rev()
                .copied()
                .find(|step| *step < current)
                .unwrap_or(Scale::MIN_PERCENT),
        )
    }
    /// Physical pixels -> logical pixels, rounded half away
    /// from zero in exact integer arithmetic. This is the one
    /// rounding rule for the whole model: converting the two
    /// *edges* of a rect (not origin + size) keeps adjacent
    /// windows gapless and makes the conversion its own
    /// inverse up to one physical pixel.
    pub fn logical_from_physical(self, physical: i64) -> i64 {
        div_round_half_away(
            physical.saturating_mul(100),
            i64::from(self.effective_percent()),
        )
    }
    /// Logical pixels -> physical pixels; same rounding rule.
    pub fn physical_from_logical(self, logical: i64) -> i64 {
        div_round_half_away(
            logical.saturating_mul(i64::from(self.effective_percent())),
            100,
        )
    }
    /// Size conversion: a non-zero physical size never collapses
    /// to zero logical pixels (a 1px sliver at 300% is still a
    /// visible, hit-testable sliver), and vice versa.
    pub fn logical_size_from_physical(self, physical: u32) -> u32 {
        if physical == 0 {
            return 0;
        }
        u32::try_from(self.logical_from_physical(i64::from(physical)))
            .unwrap_or(u32::MAX)
            .max(1)
    }
    pub fn physical_size_from_logical(self, logical: u32) -> u32 {
        if logical == 0 {
            return 0;
        }
        u32::try_from(self.physical_from_logical(i64::from(logical)))
            .unwrap_or(u32::MAX)
            .max(1)
    }
    /// Suggested scale for a panel: high-DPI panels get >100%.
    /// Heuristic only; the user choice always wins. A
    /// non-finite/absurd diagonal is treated as unknown rather
    /// than producing a confident wrong answer.
    pub fn recommended(resolution: Resolution, diagonal_inches: Option<f64>) -> Scale {
        let dpi = diagonal_inches
            .filter(|d| d.is_finite() && (5.0..=120.0).contains(d))
            .map(|d| {
                let diag_px = (f64::from(resolution.width).powi(2)
                    + f64::from(resolution.height).powi(2))
                .sqrt();
                diag_px / d
            });
        match dpi {
            Some(d) if d >= 220.0 => Scale::new(200),
            Some(d) if d >= 190.0 => Scale::new(175),
            Some(d) if d >= 165.0 => Scale::new(150),
            Some(d) if d >= 130.0 => Scale::new(125),
            _ => Scale::new(100),
        }
    }
}

/// Nearest entry in a sorted step table; ties round up.
fn nearest_in(steps: &[u16], value: u16) -> u16 {
    let mut best = steps[0];
    for &step in steps {
        let dist = (i32::from(step) - i32::from(value)).abs();
        let best_dist = (i32::from(best) - i32::from(value)).abs();
        if dist < best_dist || (dist == best_dist && step > best) {
            best = step;
        }
    }
    best
}

/// `numer / denom` (denom > 0) rounded half away from zero,
/// exact for the magnitudes display geometry produces.
fn div_round_half_away(numer: i64, denom: i64) -> i64 {
    debug_assert!(denom > 0);
    let q = numer / denom;
    let r = numer % denom;
    if 2 * r.abs() >= denom {
        q + numer.signum()
    } else {
        q
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Orientation {
    Landscape,
    Portrait,
    LandscapeFlipped,
    PortraitFlipped,
}

impl Orientation {
    pub const ALL: [Orientation; 4] = [
        Orientation::Landscape,
        Orientation::Portrait,
        Orientation::LandscapeFlipped,
        Orientation::PortraitFlipped,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Orientation::Landscape => "Landscape",
            Orientation::Portrait => "Portrait",
            Orientation::LandscapeFlipped => "Landscape (flipped)",
            Orientation::PortraitFlipped => "Portrait (flipped)",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Orientation::Landscape => "landscape",
            Orientation::Portrait => "portrait",
            Orientation::LandscapeFlipped => "landscape-flipped",
            Orientation::PortraitFlipped => "portrait-flipped",
        }
    }
    pub fn from_name(name: &str) -> Option<Orientation> {
        Orientation::ALL
            .iter()
            .copied()
            .find(|o| bounded_name(name).as_deref() == Some(o.name()))
    }
    pub fn swaps_axes(self) -> bool {
        matches!(self, Orientation::Portrait | Orientation::PortraitFlipped)
    }
    pub fn degrees(self) -> u16 {
        match self {
            Orientation::Landscape => 0,
            Orientation::Portrait => 90,
            Orientation::LandscapeFlipped => 180,
            Orientation::PortraitFlipped => 270,
        }
    }
    /// Resolution as seen by the user after rotation.
    pub fn apply(self, r: Resolution) -> Resolution {
        if self.swaps_axes() {
            Resolution::new(r.height, r.width)
        } else {
            r
        }
    }
}

// ---------------------------------------------------------------------------
// Color, HDR, night light, advanced
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ColorSpace {
    Srgb,
    DisplayP3,
    AdobeRgb,
    Bt2020,
    /// A user-supplied ICC profile, named in `ColorSettings`.
    CustomIcc,
}

impl ColorSpace {
    pub fn label(self) -> &'static str {
        match self {
            ColorSpace::Srgb => "sRGB",
            ColorSpace::DisplayP3 => "Display P3",
            ColorSpace::AdobeRgb => "Adobe RGB",
            ColorSpace::Bt2020 => "BT.2020",
            ColorSpace::CustomIcc => "Custom ICC profile",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ColorSpace::Srgb => "srgb",
            ColorSpace::DisplayP3 => "display-p3",
            ColorSpace::AdobeRgb => "adobe-rgb",
            ColorSpace::Bt2020 => "bt2020",
            ColorSpace::CustomIcc => "custom-icc",
        }
    }
    pub fn from_name(name: &str) -> Option<ColorSpace> {
        [
            ColorSpace::Srgb,
            ColorSpace::DisplayP3,
            ColorSpace::AdobeRgb,
            ColorSpace::Bt2020,
            ColorSpace::CustomIcc,
        ]
        .iter()
        .copied()
        .find(|c| bounded_name(name).as_deref() == Some(c.name()))
    }
}

#[derive(Clone, PartialEq)]
pub struct ColorSettings {
    pub space: ColorSpace,
    /// ICC profile file name/path; required iff `space == CustomIcc`.
    pub icc_profile: Option<String>,
    /// Color temperature override in kelvin; `None` = profile default.
    pub temperature_k: Option<u16>,
    /// Gamma; `None` = profile default (typically 2.2).
    pub gamma: Option<f32>,
}

/// Bounded: `icc_profile` is caller-supplied, so Debug must
/// not flood a log/UI path formatting this type.
impl fmt::Debug for ColorSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ColorSettings")
            .field("space", &self.space)
            .field("icc_profile", &BoundedOptStr(&self.icc_profile))
            .field("temperature_k", &self.temperature_k)
            .field("gamma", &self.gamma)
            .finish()
    }
}

impl Default for ColorSettings {
    fn default() -> Self {
        ColorSettings {
            space: ColorSpace::Srgb,
            icc_profile: None,
            temperature_k: None,
            gamma: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HdrMode {
    Off,
    /// HDR for HDR content only; desktop stays SDR.
    Auto,
    /// Always on (tone-mapped desktop). Can wash out SDR content.
    AlwaysOn,
}

impl HdrMode {
    pub fn label(self) -> &'static str {
        match self {
            HdrMode::Off => "Off",
            HdrMode::Auto => "Auto (HDR content only)",
            HdrMode::AlwaysOn => "Always on",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            HdrMode::Off => "off",
            HdrMode::Auto => "auto",
            HdrMode::AlwaysOn => "always",
        }
    }
    pub fn from_name(name: &str) -> Option<HdrMode> {
        match bounded_name(name).as_deref() {
            Some("off") => Some(HdrMode::Off),
            Some("auto") => Some(HdrMode::Auto),
            Some("always") => Some(HdrMode::AlwaysOn),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct HdrSettings {
    pub mode: HdrMode,
    /// Whether the panel advertises HDR at all (from EDID/backend).
    /// Settings UI must disable HDR controls when this is false.
    pub panel_supports_hdr: bool,
    /// Peak brightness used for tone mapping, in nits.
    pub peak_nits: u32,
    /// SDR content brightness relative to HDR, percent (0-100).
    pub sdr_brightness_pct: u8,
}

impl Default for HdrSettings {
    fn default() -> Self {
        HdrSettings {
            mode: HdrMode::Off,
            panel_supports_hdr: false,
            peak_nits: 600,
            sdr_brightness_pct: 40,
        }
    }
}

impl HdrSettings {
    pub const MIN_PEAK_NITS: u32 = 100;
    pub const MAX_PEAK_NITS: u32 = 10_000;
    pub fn is_valid(self) -> bool {
        (Self::MIN_PEAK_NITS..=Self::MAX_PEAK_NITS).contains(&self.peak_nits)
            && self.sdr_brightness_pct <= 100
            && (self.mode == HdrMode::Off || self.panel_supports_hdr)
    }
    /// Validated transition: enabling HDR on a panel that does
    /// not advertise it, or an out-of-range peak/SDR value, is
    /// refused whole (no partial update, no silent clamp). The
    /// panel-support fact itself is never changed here; it comes
    /// from enumeration, not from a settings toggle.
    pub fn transition(
        self,
        mode: HdrMode,
        peak_nits: u32,
        sdr_brightness_pct: u8,
    ) -> Option<HdrSettings> {
        let next = HdrSettings {
            mode,
            panel_supports_hdr: self.panel_supports_hdr,
            peak_nits,
            sdr_brightness_pct,
        };
        next.is_valid().then_some(next)
    }
    /// SDR white level implied by the tone-mapping settings, in
    /// nits; `None` while HDR is off (SDR brightness is then the
    /// ordinary backlight, not this ratio).
    pub fn sdr_white_nits(self) -> Option<u32> {
        if self.mode == HdrMode::Off || !self.is_valid() {
            return None;
        }
        Some(self.peak_nits * u32::from(self.sdr_brightness_pct) / 100)
    }
}

/// Minutes since midnight, 0..=1439.
pub type MinuteOfDay = u16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NightLightSchedule {
    /// Manual on/off only.
    Manual,
    /// Sunset to sunrise. Needs a location; the model only stores
    /// the choice, the backend resolves actual times.
    SunsetToSunrise,
    Custom {
        start: MinuteOfDay,
        end: MinuteOfDay,
    },
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct NightLight {
    pub enabled: bool,
    /// Warmth in kelvin: lower is warmer. 6500 K ≈ no change.
    pub temperature_k: u16,
    pub schedule: NightLightSchedule,
}

impl NightLight {
    pub const MIN_K: u16 = 1000;
    pub const MAX_K: u16 = 6500;
    /// Strength 0.0 (neutral) .. 1.0 (warmest), for slider UIs.
    pub fn strength(self) -> f64 {
        let t = f64::from(self.temperature_k.clamp(Self::MIN_K, Self::MAX_K));
        (f64::from(Self::MAX_K) - t) / f64::from(Self::MAX_K - Self::MIN_K)
    }
    pub fn from_strength(strength: f64) -> u16 {
        // Legacy slider helper: a non-finite strength is neutral,
        // never a wrapped/clamped extreme.
        if !strength.is_finite() {
            return Self::MAX_K;
        }
        let s = strength.clamp(0.0, 1.0);
        (f64::from(Self::MAX_K) - s * f64::from(Self::MAX_K - Self::MIN_K)).round() as u16
    }
    /// Checked strength conversion for persisted/agent input:
    /// non-finite or out-of-range strengths are refused.
    pub fn from_strength_checked(strength: f64) -> Option<u16> {
        if !strength.is_finite() || !(0.0..=1.0).contains(&strength) {
            return None;
        }
        Some(Self::from_strength(strength))
    }
    pub fn is_valid(self) -> bool {
        (Self::MIN_K..=Self::MAX_K).contains(&self.temperature_k)
            && match self.schedule {
                NightLightSchedule::Custom { start, end } => start <= 1439 && end <= 1439,
                _ => true,
            }
    }
    /// Validated transition, refused whole on any invalid part.
    pub fn transition(
        enabled: bool,
        temperature_k: u16,
        schedule: NightLightSchedule,
    ) -> Option<NightLight> {
        let next = NightLight {
            enabled,
            temperature_k,
            schedule,
        };
        next.is_valid().then_some(next)
    }
    /// Is night light active at `minute`, given sunset/sunrise
    /// minutes when the schedule needs them? Pure and testable.
    pub fn is_active_at(
        self,
        minute: MinuteOfDay,
        sunset: Option<MinuteOfDay>,
        sunrise: Option<MinuteOfDay>,
    ) -> bool {
        if !self.enabled || minute > 1439 || !self.is_valid() {
            return false;
        }
        // Equal bounds are pinned per schedule kind, not as a
        // blanket rule: a *custom* 21:00 -> 21:00 schedule is a
        // disclosed full-day window (always active; this was a
        // deliberate behaviour change from never-active), while
        // sunset == sunrise is a degenerate/forged enumeration
        // (polar day/night has no sunset/sunrise pair to claim)
        // and makes no claim at any minute.
        let in_window = |start: MinuteOfDay, end: MinuteOfDay, equal_is_full_day: bool| {
            if start > 1439 || end > 1439 {
                // Forged sunset/sunrise minutes: no claim.
                false
            } else if start == end {
                equal_is_full_day
            } else if start < end {
                minute >= start && minute < end
            } else {
                // Window wraps past midnight, e.g. 21:00 -> 07:00.
                minute >= start || minute < end
            }
        };
        match self.schedule {
            NightLightSchedule::Manual => true,
            NightLightSchedule::Custom { start, end } => in_window(start, end, true),
            NightLightSchedule::SunsetToSunrise => match (sunset, sunrise) {
                (Some(s), Some(r)) => in_window(s, r, false),
                // Without location data we cannot claim it is night.
                _ => false,
            },
        }
    }
}

impl Default for NightLight {
    fn default() -> Self {
        NightLight {
            enabled: false,
            temperature_k: 3500,
            schedule: NightLightSchedule::SunsetToSunrise,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VrrMode {
    Off,
    /// Variable refresh for fullscreen apps/games only.
    FullscreenOnly,
    Always,
}

impl VrrMode {
    pub fn name(self) -> &'static str {
        match self {
            VrrMode::Off => "off",
            VrrMode::FullscreenOnly => "fullscreen",
            VrrMode::Always => "always",
        }
    }
    pub fn from_name(name: &str) -> Option<VrrMode> {
        match bounded_name(name).as_deref() {
            Some("off") => Some(VrrMode::Off),
            Some("fullscreen") => Some(VrrMode::FullscreenOnly),
            Some("always") => Some(VrrMode::Always),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RgbRange {
    Full,
    Limited,
}

impl RgbRange {
    pub fn name(self) -> &'static str {
        match self {
            RgbRange::Full => "full",
            RgbRange::Limited => "limited",
        }
    }
    pub fn from_name(name: &str) -> Option<RgbRange> {
        match bounded_name(name).as_deref() {
            Some("full") => Some(RgbRange::Full),
            Some("limited") => Some(RgbRange::Limited),
            _ => None,
        }
    }
}

/// Advanced per-monitor options. Defaults are the safe choices.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct AdvancedSettings {
    pub variable_refresh: VrrMode,
    /// Panel supports VRR (from EDID/backend); UI disables otherwise.
    pub panel_supports_vrr: bool,
    /// Allow non-integer scale factors (125%, 150%, ...).
    pub fractional_scaling: bool,
    /// Bits per color channel: 6, 8, 10, or 12.
    pub color_depth_bits: u8,
    pub rgb_range: RgbRange,
    /// Overscan compensation percent (TVs), 0 = none.
    pub overscan_pct: u8,
    /// Keep this display awake while others sleep.
    pub prevent_sleep: bool,
}

impl Default for AdvancedSettings {
    fn default() -> Self {
        AdvancedSettings {
            variable_refresh: VrrMode::Off,
            panel_supports_vrr: false,
            fractional_scaling: true,
            color_depth_bits: 8,
            rgb_range: RgbRange::Full,
            overscan_pct: 0,
            prevent_sleep: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Monitors and arrangement
// ---------------------------------------------------------------------------

/// Stable monitor identifier: connector name on Linux ("HDMI-A-1",
/// "eDP-1"), or a backend-provided id elsewhere. Sanitised so it is
/// safe as a config key component.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonitorId(pub String);

/// Bounded like `Display`: a forged id is caller-supplied
/// and must not flood Debug sinks; distinct forged ids
/// sharing a long prefix stay distinct via the hash.
impl fmt::Debug for MonitorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_canonical() {
            f.debug_tuple("MonitorId").field(&self.0).finish()
        } else {
            f.debug_tuple("MonitorId")
                .field(&BoundedStr(&self.0))
                .finish()
        }
    }
}

impl MonitorId {
    /// Longest canonical id (config-key component). The config
    /// parser refuses longer outright.
    pub const MAX_CHARS: usize = 64;

    /// Sanitise a backend id into canonical form. Ids whose
    /// cleaned form fits keep it exactly. A longer cleaned form
    /// is *not* truncated into a collision with every other id
    /// sharing its prefix: it keeps a readable prefix plus a
    /// hash of the whole cleaned form, so distinct long ids
    /// stay distinct identities at canonical length. The scan
    /// is linear in the caller's own input; allocation is
    /// bounded by `MAX_CHARS`.
    ///
    /// Disclosed canonicalisation (pre-existing, chief call
    /// to extend): short spellings that clean to the same
    /// form merge — dot vs dash, distinct non-ASCII, and
    /// empty vs "display" are one identity here. Only the
    /// long-id truncation collision is refused above.
    pub fn new(raw: &str) -> MonitorId {
        let cleaned = |c: char| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        };
        let mut prefix = String::new();
        let mut total = 0usize;
        for c in raw.trim().chars() {
            total += 1;
            if prefix.len() < 31 {
                prefix.push(cleaned(c));
            }
        }
        if total == 0 {
            return MonitorId("display".to_string());
        }
        if total <= Self::MAX_CHARS {
            // Re-collect the short form exactly (prefix above
            // holds only its first 31 chars).
            return MonitorId(raw.trim().chars().map(cleaned).collect());
        }
        let hash = distinction_hash(raw.trim().chars().map(cleaned).flat_map(|c| {
            let mut buf = [0u8; 4];
            c.encode_utf8(&mut buf).as_bytes().to_vec()
        }));
        MonitorId(format!("{prefix}-{hash}"))
    }

    /// Strict constructor: refuse (rather than sanitise/hash)
    /// anything that is not already a canonical id.
    pub fn try_new(raw: &str) -> Option<MonitorId> {
        let id = MonitorId(raw.to_string());
        id.is_canonical().then_some(id)
    }

    /// Canonical form: 1..=64 ASCII alphanumerics, `-`, `_`.
    /// A directly constructed `MonitorId(pub String)` may not
    /// be canonical; serialisers must check this before
    /// emitting it as a config key component.
    pub fn is_canonical(&self) -> bool {
        // Length first: a forged huge id is refused without a
        // scan (canonical ids are ASCII, so bytes == chars).
        !self.0.is_empty()
            && self.0.len() <= Self::MAX_CHARS
            && self
                .0
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }
}

impl fmt::Display for MonitorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A forged non-canonical id must not inject newlines or
        // unbounded text into logs/UI: render canonical ids
        // exactly, anything else bounded/neutralised with a
        // distinction hash (so two forged ids sharing a long
        // prefix never render identically), Debug-quoted.
        if self.is_canonical() {
            write!(f, "{}", self.0)
        } else {
            write!(f, "{:?}", bounded_render(&self.0, Self::MAX_CHARS))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ConnectorKind {
    Internal,
    Hdmi,
    DisplayPort,
    UsbC,
    Dvi,
    Vga,
    Virtual,
    Unknown,
}

impl ConnectorKind {
    /// Classify from a DRM connector name like "HDMI-A-1" / "eDP-1".
    pub fn from_connector_name(name: &str) -> ConnectorKind {
        let upper: String = name
            .chars()
            .take(64)
            .collect::<String>()
            .to_ascii_uppercase();
        if upper.starts_with("EDP") || upper.starts_with("LVDS") || upper.starts_with("DSI") {
            ConnectorKind::Internal
        } else if upper.starts_with("HDMI") {
            ConnectorKind::Hdmi
        } else if upper.starts_with("DP") {
            ConnectorKind::DisplayPort
        } else if upper.contains("USB") || upper.starts_with("TYPEC") {
            ConnectorKind::UsbC
        } else if upper.starts_with("DVI") {
            ConnectorKind::Dvi
        } else if upper.starts_with("VGA") {
            ConnectorKind::Vga
        } else if upper.starts_with("VIRTUAL") || upper.starts_with("HEADLESS") {
            ConnectorKind::Virtual
        } else {
            ConnectorKind::Unknown
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ConnectorKind::Internal => "Built-in display",
            ConnectorKind::Hdmi => "HDMI",
            ConnectorKind::DisplayPort => "DisplayPort",
            ConnectorKind::UsbC => "USB-C",
            ConnectorKind::Dvi => "DVI",
            ConnectorKind::Vga => "VGA",
            ConnectorKind::Virtual => "Virtual display",
            ConnectorKind::Unknown => "Display",
        }
    }
}

/// What the hardware/backend reports about a monitor. Read-only facts,
/// kept separate from user choices in `MonitorSettings`.
#[derive(Clone, PartialEq)]
pub struct MonitorInfo {
    pub id: MonitorId,
    pub connector: ConnectorKind,
    pub connected: bool,
    /// Human name, e.g. "DELL U2723QE" when EDID provides one.
    pub display_name: Option<String>,
    /// Three-letter EDID manufacturer code, e.g. "DEL".
    pub manufacturer: Option<String>,
    pub modes: Vec<DisplayMode>,
    pub diagonal_inches: Option<f64>,
}

/// Bounded: `display_name`/`manufacturer` are enumeration
/// supplied (EDID/hostile) and `modes` is a pub Vec, so
/// Debug renders strings through `bounded_render` and caps
/// the mode list (exact count disclosed when capped) —
/// never the unbounded flood `label` already refuses.
impl fmt::Debug for MonitorInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MAX_DEBUG_MODES: usize = 16;
        struct Modes<'a>(&'a [DisplayMode]);
        impl fmt::Debug for Modes<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut list = f.debug_list();
                list.entries(self.0.iter().take(MAX_DEBUG_MODES));
                if self.0.len() > MAX_DEBUG_MODES {
                    list.finish_non_exhaustive()
                } else {
                    list.finish()
                }
            }
        }
        let mut debug = f.debug_struct("MonitorInfo");
        debug
            .field("id", &self.id)
            .field("connector", &self.connector)
            .field("connected", &self.connected)
            .field("display_name", &BoundedOptStr(&self.display_name))
            .field("manufacturer", &BoundedOptStr(&self.manufacturer))
            .field("modes", &Modes(&self.modes));
        if self.modes.len() > MAX_DEBUG_MODES {
            debug.field("modes_len", &self.modes.len());
        }
        debug
            .field("diagonal_inches", &self.diagonal_inches)
            .finish()
    }
}

impl MonitorInfo {
    /// One enumeration policy for every mode query and for
    /// validation: an enumeration over `MAX_MODES_PER_MONITOR`
    /// is refused whole (no query answers from its prefix, so
    /// select/supports/preferred/best/validate can never
    /// disagree about a tail mode), and every scan is bounded
    /// by that cap. Real panels list tens of modes.
    fn enumerated_modes(&self) -> Option<&[DisplayMode]> {
        (self.modes.len() <= MAX_MODES_PER_MONITOR).then_some(&self.modes)
    }
    /// The hardware-flagged preferred mode, else the first
    /// progressive valid mode, else the first valid mode.
    /// Disclosed divergence from `select_mode`: a flagged
    /// preferred mode is returned even when interlaced (it is
    /// a hardware fact), while user selection de-prioritises
    /// interlaced ties. Over-cap/invalid/empty enumerations
    /// answer `None`; no mode is ever invented here.
    pub fn preferred_mode(&self) -> Option<DisplayMode> {
        let modes = self.enumerated_modes()?;
        modes
            .iter()
            .find(|m| m.preferred && m.is_valid())
            .copied()
            .or_else(|| {
                modes
                    .iter()
                    .find(|m| m.is_valid() && !m.interlaced)
                    .copied()
            })
            .or_else(|| modes.iter().find(|m| m.is_valid()).copied())
    }
    /// Highest refresh available at a resolution, if any.
    pub fn best_refresh_at(&self, resolution: Resolution) -> Option<RefreshRate> {
        if !resolution.is_valid() {
            return None;
        }
        self.enumerated_modes()?
            .iter()
            .filter(|m| m.is_valid() && m.resolution == resolution)
            .map(|m| m.refresh)
            .max()
    }
    /// Validated mode selection: an exact refresh when asked,
    /// otherwise the best refresh the panel enumerated at that
    /// resolution. Unsupported resolutions/refreshes are
    /// refused (`None`), never substituted with a near mode.
    /// Over-cap enumerations are refused whole (see
    /// `enumerated_modes`). Ties break deterministically:
    /// higher refresh, then progressive over interlaced (the
    /// stated de-prioritisation), then preferred, then first
    /// enumerated — never last-wins.
    pub fn select_mode(
        &self,
        resolution: Resolution,
        refresh: Option<RefreshRate>,
    ) -> Option<DisplayMode> {
        if !resolution.is_valid() || refresh.is_some_and(|r| !r.is_valid()) {
            return None;
        }
        let mut best: Option<DisplayMode> = None;
        for mode in self.enumerated_modes()?.iter().copied().filter(|m| {
            m.is_valid() && m.resolution == resolution && refresh.is_none_or(|r| m.refresh == r)
        }) {
            let better = match best {
                None => true,
                Some(current) => {
                    (mode.refresh.millihz, !mode.interlaced, mode.preferred)
                        > (
                            current.refresh.millihz,
                            !current.interlaced,
                            current.preferred,
                        )
                }
            };
            if better {
                best = Some(mode);
            }
        }
        best
    }
    pub fn supports_mode(&self, mode: DisplayMode) -> bool {
        if !mode.is_valid() {
            return false;
        }
        // An empty mode list means "backend did not enumerate", not
        // "nothing is supported"; validation treats it as unknown.
        // An over-cap enumeration supports nothing here: it is
        // refused whole, agreeing with select/validate.
        match self.enumerated_modes() {
            None => false,
            Some([]) => true,
            Some(modes) => modes.iter().any(|m| {
                m.is_valid()
                    && m.resolution == mode.resolution
                    && m.refresh.millihz == mode.refresh.millihz
            }),
        }
    }
    /// UI/log-facing label. `display_name` is enumeration
    /// supplied (EDID/hostile), so it is bounded and
    /// neutralised with a distinction hash when shortened —
    /// never interpolated raw. `manufacturer` is not rendered
    /// here (or anywhere in the shell today), so it needs no
    /// rendering bound; render it through the same helper if
    /// that changes. Benign names render exactly (a tab
    /// collapses to a space, no hash suffix); disclosed
    /// exception: a benign name that is exactly the
    /// hash-only rendering (`…#` plus 32 hex digits) is
    /// indistinguishable from a neutralised hostile name
    /// and falls back to the connector label.
    pub fn label(&self) -> String {
        let name = self
            .display_name
            .as_deref()
            .map(|name| bounded_render(name, 64))
            // Empty, or nothing but neutralised controls
            // (exactly the hash-only rendering): fall back
            // to connector. A benign name merely starting
            // with the marker prefix renders exactly.
            .filter(|name| {
                !name.is_empty()
                    && !(name.len() == "…#".len() + 32
                        && name.starts_with("…#")
                        && name["…#".len()..].bytes().all(|b| b.is_ascii_hexdigit()))
            });
        match name {
            Some(name) => format!("{name} ({})", self.id),
            None => format!("{} ({})", self.connector.label(), self.id),
        }
    }
}

/// User choices for one monitor.
#[derive(Clone, PartialEq)]
pub struct MonitorSettings {
    pub id: MonitorId,
    pub enabled: bool,
    pub primary: bool,
    pub mode: DisplayMode,
    pub scale: Scale,
    pub orientation: Orientation,
    /// Position of the top-left corner in the virtual desktop, in
    /// logical pixels. (0,0) is conventionally the primary display.
    pub position_x: i32,
    pub position_y: i32,
    /// Brightness percent; `None` = leave hardware brightness alone
    /// (typical for external monitors without DDC/CI control).
    pub brightness_pct: Option<u8>,
    pub color: ColorSettings,
    pub hdr: HdrSettings,
    pub advanced: AdvancedSettings,
}

/// Bounded via the `MonitorId`/`ColorSettings` Debug
/// impls: no caller-supplied string floods this sink.
impl fmt::Debug for MonitorSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonitorSettings")
            .field("id", &self.id)
            .field("enabled", &self.enabled)
            .field("primary", &self.primary)
            .field("mode", &self.mode)
            .field("scale", &self.scale)
            .field("orientation", &self.orientation)
            .field("position_x", &self.position_x)
            .field("position_y", &self.position_y)
            .field("brightness_pct", &self.brightness_pct)
            .field("color", &self.color)
            .field("hdr", &self.hdr)
            .field("advanced", &self.advanced)
            .finish()
    }
}

impl MonitorSettings {
    pub fn new(id: MonitorId, mode: DisplayMode) -> MonitorSettings {
        MonitorSettings {
            id,
            enabled: true,
            primary: false,
            mode,
            scale: Scale::new(100),
            orientation: Orientation::Landscape,
            position_x: 0,
            position_y: 0,
            brightness_pct: None,
            color: ColorSettings::default(),
            hdr: HdrSettings::default(),
            advanced: AdvancedSettings::default(),
        }
    }
    /// Size in logical pixels after rotation and scaling.
    /// Integer edge rounding via [`Scale`]; a hostile stored
    /// scale (0%, 65535%) is clamped for geometry so this can
    /// never return an absurd size before `validate` runs.
    pub fn logical_size(&self) -> (u32, u32) {
        let r = self.orientation.apply(self.mode.resolution);
        // A forged scale percent (0, or huge) must not divide by
        // zero / saturate the size to u32::MAX (proof26):
        // logical_size_from_physical goes through
        // effective_percent(), which clamps for geometry while
        // validate() still rejects the invalid scale itself.
        (
            self.scale.logical_size_from_physical(r.width).max(1),
            self.scale.logical_size_from_physical(r.height).max(1),
        )
    }
    /// Size in physical (device) pixels after rotation.
    pub fn physical_size(&self) -> (u32, u32) {
        let r = self.orientation.apply(self.mode.resolution);
        (r.width.max(1), r.height.max(1))
    }
    /// Rectangle in the virtual desktop: (x, y, width, height).
    pub fn logical_rect(&self) -> (i32, i32, u32, u32) {
        let (w, h) = self.logical_size();
        (self.position_x, self.position_y, w, h)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ArrangementMode {
    /// One large desktop across displays.
    Extend,
    /// Same image on every display.
    Mirror,
    /// Only the primary display is on.
    PrimaryOnly,
}

impl ArrangementMode {
    pub fn label(self) -> &'static str {
        match self {
            ArrangementMode::Extend => "Extend these displays",
            ArrangementMode::Mirror => "Duplicate these displays",
            ArrangementMode::PrimaryOnly => "Show only on primary display",
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            ArrangementMode::Extend => "extend",
            ArrangementMode::Mirror => "mirror",
            ArrangementMode::PrimaryOnly => "primary-only",
        }
    }
    pub fn from_name(name: &str) -> Option<ArrangementMode> {
        match bounded_name(name).as_deref() {
            Some("extend") => Some(ArrangementMode::Extend),
            Some("mirror") => Some(ArrangementMode::Mirror),
            Some("primary-only") => Some(ArrangementMode::PrimaryOnly),
            _ => None,
        }
    }
}

/// The whole Display settings page state.
#[derive(Clone, PartialEq)]
pub struct DisplaySettings {
    pub monitors: Vec<MonitorSettings>,
    pub arrangement: ArrangementMode,
    pub night_light: NightLight,
    /// Dim/turn off displays after this many idle minutes; 0 = never.
    pub sleep_after_minutes: u16,
    /// Lock the session when displays sleep.
    pub lock_on_sleep: bool,
}

/// Bounded: `monitors` is a pub Vec, so Debug caps the
/// rendered list at `MAX_MONITORS` entries (exact count
/// disclosed when capped) and each entry is itself
/// bounded — a forged 100k-monitor state cannot flood a
/// log/UI path formatting it.
impl fmt::Debug for DisplaySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Monitors<'a>(&'a [MonitorSettings]);
        impl fmt::Debug for Monitors<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut list = f.debug_list();
                list.entries(self.0.iter().take(MAX_MONITORS));
                if self.0.len() > MAX_MONITORS {
                    list.finish_non_exhaustive()
                } else {
                    list.finish()
                }
            }
        }
        let mut debug = f.debug_struct("DisplaySettings");
        debug.field("monitors", &Monitors(&self.monitors));
        if self.monitors.len() > MAX_MONITORS {
            debug.field("monitors_len", &self.monitors.len());
        }
        debug
            .field("arrangement", &self.arrangement)
            .field("night_light", &self.night_light)
            .field("sleep_after_minutes", &self.sleep_after_minutes)
            .field("lock_on_sleep", &self.lock_on_sleep)
            .finish()
    }
}

impl Default for DisplaySettings {
    fn default() -> Self {
        DisplaySettings {
            monitors: Vec::new(),
            arrangement: ArrangementMode::Extend,
            night_light: NightLight::default(),
            sleep_after_minutes: 15,
            lock_on_sleep: true,
        }
    }
}

impl DisplaySettings {
    /// Build sensible defaults from detected hardware: preferred
    /// mode, recommended scale, first connected display primary,
    /// others placed to its right.
    ///
    /// One enumeration policy, agreeing with `validate`: an
    /// enumeration over `MAX_ENUMERATED_MONITORS` is refused
    /// whole (empty defaults, so a disconnected prefix can
    /// neither hide nor invent a connected tail); duplicate
    /// enumerated ids are ambiguous identity and that id is
    /// skipped entirely, never first-wins; a monitor whose
    /// mode enumeration is over-cap, empty, or all-invalid is
    /// skipped rather than given an invented 1920x1080@60
    /// mode; non-canonical enumerated ids are skipped.
    pub fn from_detected(infos: &[MonitorInfo]) -> DisplaySettings {
        let mut settings = DisplaySettings::default();
        if infos.len() > MAX_ENUMERATED_MONITORS {
            return settings;
        }
        let mut seen: std::collections::HashSet<&MonitorId> = std::collections::HashSet::new();
        let mut duplicates: std::collections::HashSet<&MonitorId> =
            std::collections::HashSet::new();
        for info in infos {
            if !seen.insert(&info.id) {
                duplicates.insert(&info.id);
            }
        }
        let mut next_x: i32 = 0;
        for info in infos.iter().filter(|i| i.connected) {
            if settings.monitors.len() >= MAX_MONITORS
                || duplicates.contains(&info.id)
                || !info.id.is_canonical()
            {
                continue;
            }
            let Some(mut mode) = info.preferred_mode().filter(|m| m.is_valid()) else {
                continue;
            };
            // `preferred` is a hardware fact, not a user choice; do
            // not persist it inside settings.
            mode.preferred = false;
            let mut mon = MonitorSettings::new(info.id.clone(), mode);
            mon.scale = Scale::recommended(mode.resolution, info.diagonal_inches);
            mon.primary = settings.monitors.is_empty();
            mon.position_x = next_x;
            next_x = next_x.saturating_add(mon.logical_size().0 as i32);
            settings.monitors.push(mon);
        }
        settings
    }

    pub fn monitor(&self, id: &MonitorId) -> Option<&MonitorSettings> {
        self.monitors.iter().find(|m| &m.id == id)
    }
    pub fn monitor_mut(&mut self, id: &MonitorId) -> Option<&mut MonitorSettings> {
        self.monitors.iter_mut().find(|m| &m.id == id)
    }
    pub fn primary(&self) -> Option<&MonitorSettings> {
        self.monitors.iter().find(|m| m.primary)
    }
    /// Bounding box of the virtual desktop in logical pixels.
    pub fn desktop_bounds(&self) -> Option<(i32, i32, u32, u32)> {
        let mut bounds: Option<(i64, i64, i64, i64)> = None; // min_x,min_y,max_x,max_y
        for m in self.monitors.iter().filter(|m| m.enabled) {
            let (x, y, w, h) = m.logical_rect();
            // i64 edges: a hostile position near i32::MAX must
            // not overflow-panic (debug) or wrap (release).
            let (x, y) = (i64::from(x), i64::from(y));
            let (x2, y2) = (x + i64::from(w), y + i64::from(h));
            bounds = Some(match bounds {
                None => (x, y, x2, y2),
                Some((a, b, c, d)) => (a.min(x), b.min(y), c.max(x2), d.max(y2)),
            });
        }
        bounds.map(|(a, b, c, d)| {
            (
                a.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
                b.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
                u32::try_from(c - a).unwrap_or(u32::MAX),
                u32::try_from(d - b).unwrap_or(u32::MAX),
            )
        })
    }
}

/// Largest absolute virtual-desktop coordinate (logical px)
/// this model accepts. Real desktops are a few 10k px across;
/// beyond this a persisted position is corruption, and letting
/// it through risks overflow in every rect computation.
pub const MAX_DESKTOP_COORD: i32 = 65_536;
/// Most monitors one persisted config may declare. Bounds the
/// O(n^2) overlap validation against a hostile file.
pub const MAX_MONITORS: usize = 32;
/// Most enumerated modes selection/validation will accept for
/// one monitor. Real panels list tens; beyond this the
/// enumeration is hostile or corrupt and is refused whole by
/// every mode query and by validation (never prefix-scanned,
/// so no query can disagree about a tail mode).
pub const MAX_MODES_PER_MONITOR: usize = 512;
/// Most enumerated monitors validation/defaults will accept.
/// Beyond this the enumeration is refused whole by both,
/// rather than a monitor at position cap+1 being falsely
/// unknown while a disabled tail monitor escapes mode
/// checks, or a disconnected prefix hiding a connected tail
/// from defaults.
pub const MAX_ENUMERATED_MONITORS: usize = MAX_MONITORS * 4;
/// Longest ICC profile path/name accepted (chars). Longer is
/// refused by the parser and not serialised, never truncated
/// into a different profile.
pub const MAX_ICC_PROFILE_CHARS: usize = 1024;
/// Largest persisted display config accepted (bytes/lines/line
/// length). A real config is a few KiB; floods are refused
/// before per-line work.
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
pub const MAX_CONFIG_LINES: usize = 8192;
pub const MAX_CONFIG_LINE_BYTES: usize = 4096;

// ---------------------------------------------------------------------------
// Mixed-DPI window placement
// ---------------------------------------------------------------------------
//
// Per-monitor scaling means one window has three rects: logical
// (virtual-desktop, scale-independent), monitor-local logical,
// and monitor-local physical (what the framebuffer is). The
// rules below are the Windows per-monitor-v2 / Wayland
// fractional-scale semantics Crabby chrome follows:
//
// * A window keeps its *logical* size when it crosses to a
//   monitor with a different scale; its physical size changes
//   by the scale ratio (that is the whole point of DIP).
// * The monitor a window "belongs" to is the enabled monitor
//   with the largest overlap area; ties go to the primary,
//   then to declaration order. A window overlapping nothing
//   (monitor unplugged, stale restore) belongs to the nearest
//   monitor by centre distance, so it can be pulled back.
// * Clamping keeps the whole window inside when it fits; a
//   window larger than the monitor pins its top-left to the
//   monitor origin so the title bar stays reachable.
// * Edge-based rounding (convert left and right separately)
//   so two windows sharing a logical edge share the physical
//   edge exactly — no 1px gaps or overlaps at 125/150/175%.

/// A window rectangle in virtual-desktop logical pixels.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WindowRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl WindowRect {
    pub fn new(x: i32, y: i32, width: u32, height: u32) -> WindowRect {
        WindowRect {
            x: x.clamp(-MAX_DESKTOP_COORD, MAX_DESKTOP_COORD),
            y: y.clamp(-MAX_DESKTOP_COORD, MAX_DESKTOP_COORD),
            width: width.clamp(1, 65_536),
            height: height.clamp(1, 65_536),
        }
    }
    pub fn right(self) -> i64 {
        i64::from(self.x) + i64::from(self.width)
    }
    pub fn bottom(self) -> i64 {
        i64::from(self.y) + i64::from(self.height)
    }
    pub fn center(self) -> (i64, i64) {
        (
            i64::from(self.x) + i64::from(self.width) / 2,
            i64::from(self.y) + i64::from(self.height) / 2,
        )
    }
    /// Overlap area with a monitor's logical rect (0 = none).
    pub fn overlap_area(self, monitor: &MonitorSettings) -> i64 {
        let (mx, my, mw, mh) = monitor.logical_rect();
        let w = (self.right().min(i64::from(mx) + i64::from(mw))
            - i64::from(self.x).max(i64::from(mx)))
        .max(0);
        let h = (self.bottom().min(i64::from(my) + i64::from(mh))
            - i64::from(self.y).max(i64::from(my)))
        .max(0);
        w.saturating_mul(h)
    }
}

impl DisplaySettings {
    /// The enabled monitor a window belongs to (largest
    /// overlap; primary wins ties; nearest centre when it
    /// overlaps nothing). `None` only when no monitor is
    /// enabled.
    pub fn monitor_for_window(&self, rect: WindowRect) -> Option<&MonitorSettings> {
        let enabled: Vec<&MonitorSettings> = self.monitors.iter().filter(|m| m.enabled).collect();
        let mut best: Option<(&MonitorSettings, i64)> = None;
        for m in &enabled {
            let area = rect.overlap_area(m);
            let better = match best {
                None => true,
                Some((b, best_area)) => {
                    area > best_area || (area == best_area && m.primary && !b.primary)
                }
            };
            if better {
                best = Some((m, area));
            }
        }
        match best {
            Some((m, area)) if area > 0 => Some(m),
            _ => {
                // Stranded window: nearest monitor centre.
                let (cx, cy) = rect.center();
                enabled.into_iter().min_by_key(|m| {
                    let (mx, my, mw, mh) = m.logical_rect();
                    let dx = cx - (i64::from(mx) + i64::from(mw) / 2);
                    let dy = cy - (i64::from(my) + i64::from(mh) / 2);
                    // Primary breaks exact ties via a 1-unit bias
                    // far below any real distance difference.
                    dx.saturating_mul(dx)
                        .saturating_add(dy.saturating_mul(dy))
                        .saturating_sub(i64::from(m.primary))
                })
            }
        }
    }

    /// Clamp a window fully inside `monitor` when it fits; pin
    /// top-left to the monitor origin when it does not.
    pub fn clamp_window_to_monitor(rect: WindowRect, monitor: &MonitorSettings) -> WindowRect {
        let (mx, my, mw, mh) = monitor.logical_rect();
        let clamp_axis = |pos: i32, size: u32, origin: i32, span: u32| -> i32 {
            if size >= span {
                origin
            } else {
                // i64 bounds: a hostile origin near i32::MAX
                // must not overflow the upper bound.
                let hi = i64::from(origin) + i64::from(span - size);
                i64::from(pos).clamp(i64::from(origin), hi) as i32
            }
        };
        WindowRect {
            x: clamp_axis(rect.x, rect.width, mx, mw),
            y: clamp_axis(rect.y, rect.height, my, mh),
            width: rect.width,
            height: rect.height,
        }
    }

    /// Move a window from one monitor to another, preserving
    /// its logical size and its relative position (fraction of
    /// the free space on each axis), then clamping inside the
    /// target. This is what a drag across a mixed-DPI boundary
    /// or a "move to display 2" command should land on.
    pub fn move_window_between(
        rect: WindowRect,
        from: &MonitorSettings,
        to: &MonitorSettings,
    ) -> WindowRect {
        let axis = |pos: i32,
                    size: u32,
                    from_origin: i32,
                    from_span: u32,
                    to_origin: i32,
                    to_span: u32|
         -> i32 {
            let free_from = i64::from(from_span) - i64::from(size);
            let free_to = i64::from(to_span) - i64::from(size);
            if free_from <= 0 || free_to <= 0 {
                return to_origin;
            }
            let offset = (i64::from(pos) - i64::from(from_origin)).clamp(0, free_from);
            // Round half up in exact integer arithmetic.
            let moved = (offset * free_to + free_from / 2) / free_from;
            to_origin + moved as i32
        };
        let (fx, fy, fw, fh) = from.logical_rect();
        let (tx, ty, tw, th) = to.logical_rect();
        let moved = WindowRect {
            x: axis(rect.x, rect.width, fx, fw, tx, tw),
            y: axis(rect.y, rect.height, fy, fh, ty, th),
            width: rect.width,
            height: rect.height,
        };
        Self::clamp_window_to_monitor(moved, to)
    }

    /// Monitor-local physical rect for a logical desktop rect:
    /// the framebuffer size/offset a backend must allocate.
    /// Edge-based conversion (see module rules above).
    pub fn window_physical_rect(rect: WindowRect, monitor: &MonitorSettings) -> WindowRect {
        let scale = monitor.scale;
        let left = scale.physical_from_logical(i64::from(rect.x) - i64::from(monitor.position_x));
        let right = scale.physical_from_logical(rect.right() - i64::from(monitor.position_x));
        let top = scale.physical_from_logical(i64::from(rect.y) - i64::from(monitor.position_y));
        let bottom = scale.physical_from_logical(rect.bottom() - i64::from(monitor.position_y));
        WindowRect {
            x: i32::try_from(left).unwrap_or(i32::MAX),
            y: i32::try_from(top).unwrap_or(i32::MAX),
            width: u32::try_from((right - left).max(1)).unwrap_or(u32::MAX),
            height: u32::try_from((bottom - top).max(1)).unwrap_or(u32::MAX),
        }
    }

    /// Inverse of [`Self::window_physical_rect`].
    pub fn window_logical_rect(physical: WindowRect, monitor: &MonitorSettings) -> WindowRect {
        let scale = monitor.scale;
        let left =
            i64::from(monitor.position_x) + scale.logical_from_physical(i64::from(physical.x));
        let right = i64::from(monitor.position_x) + scale.logical_from_physical(physical.right());
        let top =
            i64::from(monitor.position_y) + scale.logical_from_physical(i64::from(physical.y));
        let bottom = i64::from(monitor.position_y) + scale.logical_from_physical(physical.bottom());
        WindowRect {
            x: i32::try_from(left).unwrap_or(i32::MAX),
            y: i32::try_from(top).unwrap_or(i32::MAX),
            width: u32::try_from((right - left).max(1)).unwrap_or(u32::MAX),
            height: u32::try_from((bottom - top).max(1)).unwrap_or(u32::MAX),
        }
    }
}

/// Physical rect after the window's monitor scale changes
/// (WM_DPICHANGED suggested-rect semantics): logical size is
/// preserved, physical size scales by the ratio, top-left
/// physical position is the caller's to place (the OS suggests
/// one; here it is preserved so the caller can diff).
pub fn rescale_physical_rect(rect: WindowRect, from: Scale, to: Scale) -> WindowRect {
    let logical_w = from.logical_from_physical(i64::from(rect.width));
    let logical_h = from.logical_from_physical(i64::from(rect.height));
    WindowRect {
        x: rect.x,
        y: rect.y,
        width: u32::try_from(to.physical_from_logical(logical_w).max(1)).unwrap_or(u32::MAX),
        height: u32::try_from(to.physical_from_logical(logical_h).max(1)).unwrap_or(u32::MAX),
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
pub enum DisplayError {
    NoMonitors,
    TooManyMonitors(usize),
    /// Enumeration over `MAX_ENUMERATED_MONITORS`: refused
    /// whole rather than prefix-scanned.
    TooManyEnumeratedMonitors(usize),
    /// One monitor's enumeration over `MAX_MODES_PER_MONITOR`.
    TooManyEnumeratedModes(MonitorId, usize),
    DuplicateMonitor(MonitorId),
    UnknownMonitor(MonitorId),
    /// Enabled monitor enumerated but not connected (proof28).
    DisconnectedMonitor(MonitorId),
    NoPrimary,
    MultiplePrimaries,
    PrimaryDisabled(MonitorId),
    AllMonitorsDisabled,
    InvalidResolution(MonitorId, Resolution),
    InvalidRefresh(MonitorId, RefreshRate),
    UnsupportedMode(MonitorId, DisplayMode),
    InvalidScale(MonitorId, u16),
    FractionalScaleNotAllowed(MonitorId, u16),
    InvalidBrightness(MonitorId, u8),
    InvalidNightLightTemperature(u16),
    InvalidScheduleMinute(u16),
    HdrNotSupported(MonitorId),
    InvalidHdrPeakNits(MonitorId, u32),
    VrrNotSupported(MonitorId),
    InvalidColorDepth(MonitorId, u8),
    InvalidOverscan(MonitorId, u8),
    InvalidColorTemperature(MonitorId, u16),
    InvalidGamma(MonitorId),
    MissingIccProfile(MonitorId),
    OverlappingDisplays(MonitorId, MonitorId),
    InvalidPosition(MonitorId, i32, i32),
    MirrorResolutionMismatch,
    InvalidSleepTimeout(u16),
    ParseError {
        line: usize,
        message: String,
    },
    PermissionDenied(AgentPermission),
}

/// Bounded: `ParseError.message` is caller-supplied and
/// `MonitorId` may be forged, so Debug renders both
/// through the bounded helpers — never an unbounded
/// log/UI sink. Benign values render as derived Debug did.
impl fmt::Debug for DisplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use DisplayError::*;
        match self {
            NoMonitors => write!(f, "NoMonitors"),
            TooManyMonitors(n) => f.debug_tuple("TooManyMonitors").field(n).finish(),
            TooManyEnumeratedMonitors(n) => {
                f.debug_tuple("TooManyEnumeratedMonitors").field(n).finish()
            }
            TooManyEnumeratedModes(id, n) => f
                .debug_tuple("TooManyEnumeratedModes")
                .field(id)
                .field(n)
                .finish(),
            DuplicateMonitor(id) => f.debug_tuple("DuplicateMonitor").field(id).finish(),
            UnknownMonitor(id) => f.debug_tuple("UnknownMonitor").field(id).finish(),
            DisconnectedMonitor(id) => f.debug_tuple("DisconnectedMonitor").field(id).finish(),
            NoPrimary => write!(f, "NoPrimary"),
            MultiplePrimaries => write!(f, "MultiplePrimaries"),
            PrimaryDisabled(id) => f.debug_tuple("PrimaryDisabled").field(id).finish(),
            AllMonitorsDisabled => write!(f, "AllMonitorsDisabled"),
            InvalidResolution(id, r) => f
                .debug_tuple("InvalidResolution")
                .field(id)
                .field(r)
                .finish(),
            InvalidRefresh(id, r) => f.debug_tuple("InvalidRefresh").field(id).field(r).finish(),
            UnsupportedMode(id, m) => f.debug_tuple("UnsupportedMode").field(id).field(m).finish(),
            InvalidScale(id, p) => f.debug_tuple("InvalidScale").field(id).field(p).finish(),
            FractionalScaleNotAllowed(id, p) => f
                .debug_tuple("FractionalScaleNotAllowed")
                .field(id)
                .field(p)
                .finish(),
            InvalidBrightness(id, p) => f
                .debug_tuple("InvalidBrightness")
                .field(id)
                .field(p)
                .finish(),
            InvalidNightLightTemperature(k) => f
                .debug_tuple("InvalidNightLightTemperature")
                .field(k)
                .finish(),
            InvalidScheduleMinute(m) => f.debug_tuple("InvalidScheduleMinute").field(m).finish(),
            HdrNotSupported(id) => f.debug_tuple("HdrNotSupported").field(id).finish(),
            InvalidHdrPeakNits(id, n) => f
                .debug_tuple("InvalidHdrPeakNits")
                .field(id)
                .field(n)
                .finish(),
            VrrNotSupported(id) => f.debug_tuple("VrrNotSupported").field(id).finish(),
            InvalidColorDepth(id, b) => f
                .debug_tuple("InvalidColorDepth")
                .field(id)
                .field(b)
                .finish(),
            InvalidOverscan(id, p) => f.debug_tuple("InvalidOverscan").field(id).field(p).finish(),
            InvalidColorTemperature(id, k) => f
                .debug_tuple("InvalidColorTemperature")
                .field(id)
                .field(k)
                .finish(),
            InvalidGamma(id) => f.debug_tuple("InvalidGamma").field(id).finish(),
            MissingIccProfile(id) => f.debug_tuple("MissingIccProfile").field(id).finish(),
            OverlappingDisplays(a, b) => f
                .debug_tuple("OverlappingDisplays")
                .field(a)
                .field(b)
                .finish(),
            InvalidPosition(id, x, y) => f
                .debug_tuple("InvalidPosition")
                .field(id)
                .field(x)
                .field(y)
                .finish(),
            MirrorResolutionMismatch => write!(f, "MirrorResolutionMismatch"),
            InvalidSleepTimeout(m) => f.debug_tuple("InvalidSleepTimeout").field(m).finish(),
            ParseError { line, message } => f
                .debug_struct("ParseError")
                .field("line", line)
                .field("message", &BoundedStr(message))
                .finish(),
            PermissionDenied(p) => f.debug_tuple("PermissionDenied").field(p).finish(),
        }
    }
}

impl fmt::Display for DisplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use DisplayError::*;
        match self {
            NoMonitors => write!(f, "no displays configured"),
            TooManyMonitors(n) => write!(f, "too many displays configured ({n})"),
            TooManyEnumeratedMonitors(n) => {
                write!(f, "too many displays enumerated ({n})")
            }
            TooManyEnumeratedModes(id, n) => write!(
                f,
                "too many modes enumerated for {id:?} ({n})",
                id = crate::core::bounded_echo(&id.0)
            ),
            DuplicateMonitor(id) => write!(
                f,
                "duplicate display {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            UnknownMonitor(id) => write!(
                f,
                "unknown display {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            DisconnectedMonitor(id) => write!(
                f,
                "display {id:?} is not connected",
                id = crate::core::bounded_echo(&id.0)
            ),
            NoPrimary => write!(f, "no primary display selected"),
            MultiplePrimaries => write!(f, "more than one primary display"),
            PrimaryDisabled(id) => write!(
                f,
                "primary display {id:?} is disabled",
                id = crate::core::bounded_echo(&id.0)
            ),
            AllMonitorsDisabled => write!(f, "all displays are disabled"),
            InvalidResolution(id, r) => write!(
                f,
                "invalid resolution {r} for {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            InvalidRefresh(id, r) => write!(
                f,
                "invalid refresh rate {} for {id:?}",
                r.label(),
                id = crate::core::bounded_echo(&id.0)
            ),
            UnsupportedMode(id, m) => write!(
                f,
                "mode {} not supported by {id:?}",
                m.label(),
                id = crate::core::bounded_echo(&id.0)
            ),
            InvalidScale(id, p) => write!(
                f,
                "invalid scale {p}% for {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            FractionalScaleNotAllowed(id, p) => {
                write!(
                    f,
                    "scale {p}% for {id:?} needs fractional scaling enabled",
                    id = crate::core::bounded_echo(&id.0)
                )
            }
            InvalidBrightness(id, p) => write!(
                f,
                "invalid brightness {p}% for {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            InvalidNightLightTemperature(k) => {
                write!(f, "night light temperature {k}K out of range")
            }
            InvalidScheduleMinute(m) => write!(f, "invalid schedule minute {m}"),
            HdrNotSupported(id) => write!(
                f,
                "HDR not supported by {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            InvalidHdrPeakNits(id, n) => write!(
                f,
                "invalid HDR peak {n} nits for {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            VrrNotSupported(id) => write!(
                f,
                "variable refresh not supported by {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            InvalidColorDepth(id, b) => write!(
                f,
                "invalid color depth {b} bits for {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            InvalidOverscan(id, p) => write!(
                f,
                "invalid overscan {p}% for {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            InvalidColorTemperature(id, k) => {
                write!(
                    f,
                    "invalid color temperature {k}K for {id:?}",
                    id = crate::core::bounded_echo(&id.0)
                )
            }
            InvalidGamma(id) => write!(
                f,
                "invalid gamma for {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            MissingIccProfile(id) => write!(
                f,
                "custom ICC profile not set for {id:?}",
                id = crate::core::bounded_echo(&id.0)
            ),
            OverlappingDisplays(a, b) => write!(
                f,
                "displays {a:?} and {b:?} overlap",
                a = crate::core::bounded_echo(&a.0),
                b = crate::core::bounded_echo(&b.0)
            ),
            InvalidPosition(id, x, y) => {
                write!(
                    f,
                    "display {id:?} position ({x}, {y}) is outside the virtual desktop",
                    id = crate::core::bounded_echo(&id.0)
                )
            }
            MirrorResolutionMismatch => {
                write!(f, "mirrored displays must share a resolution")
            }
            InvalidSleepTimeout(m) => write!(f, "invalid sleep timeout {m} minutes"),
            // Bounded/neutralised like Debug: a forged
            // message must not flood or reorder the log/UI
            // line printing this error. Benign parser
            // messages render exactly.
            ParseError { line, message } => {
                write!(f, "config line {line}: {}", bounded_render(message, 128))
            }
            PermissionDenied(p) => write!(f, "missing permission {}", p.label()),
        }
    }
}

impl std::error::Error for DisplayError {}

fn rects_overlap(a: (i32, i32, u32, u32), b: (i32, i32, u32, u32)) -> bool {
    // i64 arithmetic: forged positions/sizes must not overflow
    // (proof26) in debug or wrap into a false "no overlap".
    let (ax, ay, aw, ah) = (
        i64::from(a.0),
        i64::from(a.1),
        i64::from(a.2),
        i64::from(a.3),
    );
    let (bx, by, bw, bh) = (
        i64::from(b.0),
        i64::from(b.1),
        i64::from(b.2),
        i64::from(b.3),
    );
    ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah
}

impl DisplaySettings {
    /// Validate internal consistency. `infos` (when supplied) also
    /// checks modes against what the hardware actually enumerated.
    pub fn validate(&self, infos: &[MonitorInfo]) -> Result<(), DisplayError> {
        if self.monitors.is_empty() {
            return Err(DisplayError::NoMonitors);
        }
        if self.monitors.len() > MAX_MONITORS {
            return Err(DisplayError::TooManyMonitors(self.monitors.len()));
        }
        // Seen-set: monitors is a pub Vec, so a forged
        // duplicate-heavy list made the Vec scan quadratic.
        // First duplicate still errors, in order.
        let mut seen: std::collections::HashSet<&MonitorId> = std::collections::HashSet::new();
        for m in &self.monitors {
            if !seen.insert(&m.id) {
                return Err(DisplayError::DuplicateMonitor(m.id.clone()));
            }
        }
        if !self.monitors.iter().any(|m| m.enabled) {
            return Err(DisplayError::AllMonitorsDisabled);
        }
        let primaries: Vec<&MonitorSettings> = self.monitors.iter().filter(|m| m.primary).collect();
        match primaries.len() {
            0 => return Err(DisplayError::NoPrimary),
            1 => {
                if !primaries[0].enabled {
                    return Err(DisplayError::PrimaryDisabled(primaries[0].id.clone()));
                }
            }
            _ => return Err(DisplayError::MultiplePrimaries),
        }
        // Enumeration policy, agreeing with every mode query:
        // over-cap enumerations are refused whole before any
        // per-monitor lookup, and duplicate enumerated ids are
        // ambiguous identity, not first-wins. The map makes
        // lookup one bounded pass, not a scan per monitor.
        if infos.len() > MAX_ENUMERATED_MONITORS {
            return Err(DisplayError::TooManyEnumeratedMonitors(infos.len()));
        }
        let mut enumerated: std::collections::HashMap<&MonitorId, &MonitorInfo> =
            std::collections::HashMap::new();
        for info in infos {
            if enumerated.insert(&info.id, info).is_some() {
                return Err(DisplayError::DuplicateMonitor(info.id.clone()));
            }
            // Over-cap mode enumeration is refused whole even
            // for a monitor no setting matches: the policy is
            // about the enumeration, not the match, so validate
            // never answers from a prefix another query refuses.
            if info.modes.len() > MAX_MODES_PER_MONITOR {
                return Err(DisplayError::TooManyEnumeratedModes(
                    info.id.clone(),
                    info.modes.len(),
                ));
            }
        }
        if self.sleep_after_minutes > 24 * 60 {
            return Err(DisplayError::InvalidSleepTimeout(self.sleep_after_minutes));
        }
        let nl = self.night_light;
        if !(NightLight::MIN_K..=NightLight::MAX_K).contains(&nl.temperature_k) {
            return Err(DisplayError::InvalidNightLightTemperature(nl.temperature_k));
        }
        if let NightLightSchedule::Custom { start, end } = nl.schedule {
            for minute in [start, end] {
                if minute > 1439 {
                    return Err(DisplayError::InvalidScheduleMinute(minute));
                }
            }
        }
        for m in &self.monitors {
            if !m.mode.resolution.is_valid() {
                return Err(DisplayError::InvalidResolution(
                    m.id.clone(),
                    m.mode.resolution,
                ));
            }
            if !m.mode.refresh.is_valid() {
                return Err(DisplayError::InvalidRefresh(m.id.clone(), m.mode.refresh));
            }
            // When hardware was enumerated, an enabled monitor
            // must be in it and connected (proof28): a primary
            // that is unplugged or never enumerated is not
            // ready. Disabled stored monitors may be absent
            // (docked/undocked profiles), and empty `infos`
            // means enumeration unknown, not failure.
            // (Over-cap mode enumerations were refused whole
            // above, matched or not, enabled or disabled.)
            if m.enabled && !infos.is_empty() {
                match enumerated.get(&m.id) {
                    None => return Err(DisplayError::UnknownMonitor(m.id.clone())),
                    Some(info) if !info.connected => {
                        return Err(DisplayError::DisconnectedMonitor(m.id.clone()));
                    }
                    Some(info) => {
                        if !info.supports_mode(m.mode) {
                            return Err(DisplayError::UnsupportedMode(m.id.clone(), m.mode));
                        }
                    }
                }
            } else if let Some(info) = enumerated.get(&m.id) {
                if info.connected && !info.supports_mode(m.mode) {
                    return Err(DisplayError::UnsupportedMode(m.id.clone(), m.mode));
                }
            }
            if m.hdr.sdr_brightness_pct > 100 {
                return Err(DisplayError::InvalidBrightness(
                    m.id.clone(),
                    m.hdr.sdr_brightness_pct,
                ));
            }
            if !m.scale.is_valid() {
                return Err(DisplayError::InvalidScale(m.id.clone(), m.scale.percent));
            }
            // Positions are bounded (proof26) at the one
            // range validate, the parser, and the serialiser
            // all enforce, so emitted config never re-parses
            // into settings validate then rejects.
            if !(-MAX_DESKTOP_COORD..=MAX_DESKTOP_COORD).contains(&m.position_x)
                || !(-MAX_DESKTOP_COORD..=MAX_DESKTOP_COORD).contains(&m.position_y)
            {
                return Err(DisplayError::InvalidPosition(
                    m.id.clone(),
                    m.position_x,
                    m.position_y,
                ));
            }
            if !m.advanced.fractional_scaling && m.scale.percent % 100 != 0 {
                return Err(DisplayError::FractionalScaleNotAllowed(
                    m.id.clone(),
                    m.scale.percent,
                ));
            }
            if let Some(b) = m.brightness_pct {
                if b > 100 {
                    return Err(DisplayError::InvalidBrightness(m.id.clone(), b));
                }
            }
            if m.hdr.mode != HdrMode::Off && !m.hdr.panel_supports_hdr {
                return Err(DisplayError::HdrNotSupported(m.id.clone()));
            }
            if !(100..=10_000).contains(&m.hdr.peak_nits) {
                return Err(DisplayError::InvalidHdrPeakNits(
                    m.id.clone(),
                    m.hdr.peak_nits,
                ));
            }
            if m.advanced.variable_refresh != VrrMode::Off && !m.advanced.panel_supports_vrr {
                return Err(DisplayError::VrrNotSupported(m.id.clone()));
            }
            if !matches!(m.advanced.color_depth_bits, 6 | 8 | 10 | 12) {
                return Err(DisplayError::InvalidColorDepth(
                    m.id.clone(),
                    m.advanced.color_depth_bits,
                ));
            }
            if m.advanced.overscan_pct > 25 {
                return Err(DisplayError::InvalidOverscan(
                    m.id.clone(),
                    m.advanced.overscan_pct,
                ));
            }
            if let Some(k) = m.color.temperature_k {
                if !(1000..=12000).contains(&k) {
                    return Err(DisplayError::InvalidColorTemperature(m.id.clone(), k));
                }
            }
            if let Some(g) = m.color.gamma {
                if !(0.5..=3.0).contains(&g) || !g.is_finite() {
                    return Err(DisplayError::InvalidGamma(m.id.clone()));
                }
            }
            if let Some(icc) = &m.color.icc_profile {
                // The one refusal rule parser/serialiser
                // enforce too, format/bidi included.
                if icc_profile_refused(icc) {
                    return Err(DisplayError::MissingIccProfile(m.id.clone()));
                }
            }
            if m.color.space == ColorSpace::CustomIcc
                && m.color
                    .icc_profile
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
            {
                return Err(DisplayError::MissingIccProfile(m.id.clone()));
            }
        }
        match self.arrangement {
            ArrangementMode::Extend => {
                let enabled: Vec<&MonitorSettings> =
                    self.monitors.iter().filter(|m| m.enabled).collect();
                for i in 0..enabled.len() {
                    for j in (i + 1)..enabled.len() {
                        if rects_overlap(enabled[i].logical_rect(), enabled[j].logical_rect()) {
                            return Err(DisplayError::OverlappingDisplays(
                                enabled[i].id.clone(),
                                enabled[j].id.clone(),
                            ));
                        }
                    }
                }
            }
            ArrangementMode::Mirror => {
                let mut resolutions = self
                    .monitors
                    .iter()
                    .filter(|m| m.enabled)
                    .map(|m| m.orientation.apply(m.mode.resolution));
                if let Some(first) = resolutions.next() {
                    if resolutions.any(|r| r != first) {
                        return Err(DisplayError::MirrorResolutionMismatch);
                    }
                }
            }
            ArrangementMode::PrimaryOnly => {}
        }
        Ok(())
    }

    /// Non-fatal advisories for the UI (e.g. "HDR always-on can wash
    /// out SDR content"). Never blocks applying settings.
    pub fn warnings(&self) -> Vec<String> {
        // Bound the *reported* count, not the scanned
        // prefix: the scan is linear in the already
        // allocated Vec, so a warning on monitor cap+1 is
        // reported instead of hidden behind a benign or
        // refused prefix, while a forged flood still
        // returns a bounded list with the exact dropped
        // count disclosed.
        const MAX_WARNINGS: usize = MAX_MONITORS * 4;
        let mut out: Vec<String> = Vec::new();
        let mut dropped = 0usize;
        let mut push = |out: &mut Vec<String>, warning: String| {
            if out.len() < MAX_WARNINGS {
                out.push(warning);
            } else {
                dropped += 1;
            }
        };
        for m in &self.monitors {
            if m.hdr.mode == HdrMode::AlwaysOn {
                push(
                    &mut out,
                    format!(
                        "{}: HDR always-on can make SDR content look washed out",
                        m.id
                    ),
                );
            }
            if m.mode.interlaced {
                push(&mut out, format!("{}: interlaced mode may flicker", m.id));
            }
            if m.scale.percent < 100 {
                push(
                    &mut out,
                    format!("{}: scale below 100% may make text small", m.id),
                );
            }
            if m.advanced.rgb_range == RgbRange::Limited {
                push(
                    &mut out,
                    format!(
                        "{}: limited RGB range can make blacks look grey on PC monitors",
                        m.id
                    ),
                );
            }
        }
        if dropped > 0 {
            out.push(format!(
                "{dropped} more display warnings not reported (bounded)"
            ));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Persistence: key=value text
// ---------------------------------------------------------------------------

fn bool_str(b: bool) -> &'static str {
    foundation::text::bool_str(b)
}

fn parse_bool(text: &str) -> Option<bool> {
    foundation::text::parse_bool_loose(text)
}

impl DisplaySettings {
    /// Serialise deterministically (monitor order preserved).
    ///
    /// Bounded and re-parseable by construction: at most
    /// `MAX_MONITORS` monitors are serialised — the bound
    /// applies to the serialised count after refusal
    /// filtering, not the scanned prefix (the scan is
    /// linear in the already-allocated Vec), so refused
    /// entries never consume slots and hide a valid tail
    /// monitor, and the excess comment counts exactly the
    /// eligible monitors dropped for excess. Duplicate
    /// monitor ids are refused after the first (the parser
    /// refuses duplicate keys), and every
    /// field whose forged value the parser would refuse —
    /// out-of-range, non-finite, control/padded/overlong — is
    /// refused per field with a disclosed comment instead of
    /// being emitted raw. Emitted config therefore always
    /// re-parses; what was refused is explicit, never
    /// silently clamped, truncated, or invented.
    pub fn to_config_string(&self) -> String {
        fn field(out: &mut String, key: &str, value: Option<String>) {
            match value {
                Some(value) => out.push_str(&format!("{key}={value}\n")),
                None => out.push_str(&format!("# {key} refused: out of range (not serialised)\n")),
            }
        }
        fn ranged<T: std::fmt::Display>(value: T, ok: bool) -> Option<String> {
            ok.then(|| value.to_string())
        }
        let mut out = String::from("# Crabby display settings\n");
        out.push_str(&format!("arrangement={}\n", self.arrangement.name()));
        field(
            &mut out,
            "sleep_after_minutes",
            ranged(
                self.sleep_after_minutes,
                self.sleep_after_minutes <= 24 * 60,
            ),
        );
        out.push_str(&format!("lock_on_sleep={}\n", bool_str(self.lock_on_sleep)));
        let nl = self.night_light;
        out.push_str(&format!("night_light.enabled={}\n", bool_str(nl.enabled)));
        field(
            &mut out,
            "night_light.temperature_k",
            ranged(
                nl.temperature_k,
                (NightLight::MIN_K..=NightLight::MAX_K).contains(&nl.temperature_k),
            ),
        );
        match nl.schedule {
            NightLightSchedule::Manual => out.push_str("night_light.schedule=manual\n"),
            NightLightSchedule::SunsetToSunrise => out.push_str("night_light.schedule=sunset\n"),
            NightLightSchedule::Custom { start, end } => {
                if start <= 1439 && end <= 1439 {
                    out.push_str("night_light.schedule=custom\n");
                    out.push_str(&format!("night_light.start_minute={start}\n"));
                    out.push_str(&format!("night_light.end_minute={end}\n"));
                } else {
                    // Emitting schedule=custom without both
                    // bounds would not re-parse; refuse whole.
                    out.push_str(
                        "# night_light.schedule refused: custom minute out of range (not serialised)\n",
                    );
                }
            }
        }
        // Classify first, bound second: a forged
        // non-canonical id (newline, dot, overlong) is not
        // emitted as a config key at all, so it cannot
        // inject keys or merge identities, and duplicates
        // are refused after the first — but neither kind
        // consumes a serialised slot. Refusals are disclosed
        // as exact-count comments (duplicate examples
        // capped, remainder counted); no raw caller value
        // is echoed, and output stays bounded however many
        // entries were refused.
        let mut seen: std::collections::HashSet<&MonitorId> = std::collections::HashSet::new();
        let mut eligible: Vec<&MonitorSettings> = Vec::new();
        let mut eligible_total = 0usize;
        let mut non_canonical = 0usize;
        let mut duplicates = 0usize;
        let mut duplicate_examples: Vec<(&MonitorId, usize)> = Vec::new();
        for m in &self.monitors {
            if !m.id.is_canonical() {
                non_canonical += 1;
            } else if !seen.insert(&m.id) {
                duplicates += 1;
                if let Some((_, count)) = duplicate_examples.iter_mut().find(|(id, _)| *id == &m.id)
                {
                    *count += 1;
                } else if duplicate_examples.len() < 4 {
                    duplicate_examples.push((&m.id, 1));
                }
            } else {
                eligible_total += 1;
                if eligible.len() < MAX_MONITORS {
                    eligible.push(m);
                }
            }
        }
        if non_canonical > 0 {
            out.push_str(&format!(
                "# refused monitor with non-canonical id: {non_canonical} monitor(s) (not serialised)\n"
            ));
        }
        for (id, _) in &duplicate_examples {
            out.push_str(&format!(
                "# refused duplicate monitor {id} (not serialised)\n"
            ));
        }
        let duplicates_shown: usize = duplicate_examples.iter().map(|(_, count)| count).sum();
        if duplicates > duplicates_shown {
            out.push_str(&format!(
                "# refused {} more duplicate monitors (not serialised)\n",
                duplicates - duplicates_shown
            ));
        }
        let excess = eligible_total - eligible.len();
        if excess > 0 {
            out.push_str(&format!(
                "# refused {excess} excess monitors over the {MAX_MONITORS} monitor bound (not serialised)\n"
            ));
        }
        for m in eligible {
            let p = format!("monitor.{}", m.id.0);
            out.push_str(&format!("{p}.enabled={}\n", bool_str(m.enabled)));
            out.push_str(&format!("{p}.primary={}\n", bool_str(m.primary)));
            field(
                &mut out,
                &format!("{p}.resolution"),
                ranged(m.mode.resolution, m.mode.resolution.is_valid()),
            );
            field(
                &mut out,
                &format!("{p}.refresh_millihz"),
                ranged(m.mode.refresh.millihz, m.mode.refresh.is_valid()),
            );
            field(
                &mut out,
                &format!("{p}.scale_percent"),
                ranged(m.scale.percent, m.scale.is_valid()),
            );
            out.push_str(&format!("{p}.orientation={}\n", m.orientation.name()));
            field(
                &mut out,
                &format!("{p}.position_x"),
                ranged(
                    m.position_x,
                    (-MAX_DESKTOP_COORD..=MAX_DESKTOP_COORD).contains(&m.position_x),
                ),
            );
            field(
                &mut out,
                &format!("{p}.position_y"),
                ranged(
                    m.position_y,
                    (-MAX_DESKTOP_COORD..=MAX_DESKTOP_COORD).contains(&m.position_y),
                ),
            );
            if let Some(b) = m.brightness_pct {
                field(
                    &mut out,
                    &format!("{p}.brightness_percent"),
                    ranged(b, b <= 100),
                );
            }
            out.push_str(&format!("{p}.color_space={}\n", m.color.space.name()));
            if let Some(icc) = &m.color.icc_profile {
                // Refuse, never truncate/replace: the one
                // icc_profile_refused rule (empty, control/
                // format/bidi, padded, overlong) validate and
                // the parser enforce too, plus the parser's
                // line bound. Disclosed as a comment, no raw
                // value echoed.
                let refused = icc_profile_refused(icc)
                    || p.len() + ".icc_profile=".len() + icc.len() > MAX_CONFIG_LINE_BYTES;
                if refused {
                    out.push_str(&format!(
                        "# {p}.icc_profile refused: empty, control/format, padded, or overlong (not serialised)\n"
                    ));
                } else {
                    out.push_str(&format!("{p}.icc_profile={icc}\n"));
                }
            }
            if let Some(k) = m.color.temperature_k {
                field(
                    &mut out,
                    &format!("{p}.color_temperature_k"),
                    ranged(k, (1000..=12000).contains(&k)),
                );
            }
            if let Some(g) = m.color.gamma {
                field(
                    &mut out,
                    &format!("{p}.gamma"),
                    ranged(g, g.is_finite() && (0.5..=3.0).contains(&g)),
                );
            }
            out.push_str(&format!("{p}.hdr_mode={}\n", m.hdr.mode.name()));
            out.push_str(&format!(
                "{p}.hdr_panel_supports={}\n",
                bool_str(m.hdr.panel_supports_hdr)
            ));
            field(
                &mut out,
                &format!("{p}.hdr_peak_nits"),
                ranged(
                    m.hdr.peak_nits,
                    (HdrSettings::MIN_PEAK_NITS..=HdrSettings::MAX_PEAK_NITS)
                        .contains(&m.hdr.peak_nits),
                ),
            );
            field(
                &mut out,
                &format!("{p}.hdr_sdr_brightness_percent"),
                ranged(m.hdr.sdr_brightness_pct, m.hdr.sdr_brightness_pct <= 100),
            );
            out.push_str(&format!("{p}.vrr={}\n", m.advanced.variable_refresh.name()));
            out.push_str(&format!(
                "{p}.vrr_panel_supports={}\n",
                bool_str(m.advanced.panel_supports_vrr)
            ));
            out.push_str(&format!(
                "{p}.fractional_scaling={}\n",
                bool_str(m.advanced.fractional_scaling)
            ));
            field(
                &mut out,
                &format!("{p}.color_depth_bits"),
                ranged(
                    m.advanced.color_depth_bits,
                    matches!(m.advanced.color_depth_bits, 6 | 8 | 10 | 12),
                ),
            );
            out.push_str(&format!("{p}.rgb_range={}\n", m.advanced.rgb_range.name()));
            field(
                &mut out,
                &format!("{p}.overscan_percent"),
                ranged(m.advanced.overscan_pct, m.advanced.overscan_pct <= 25),
            );
            out.push_str(&format!(
                "{p}.prevent_sleep={}\n",
                bool_str(m.advanced.prevent_sleep)
            ));
        }
        out
    }

    /// Parse the format written by `to_config_string`. Unknown keys
    /// are ignored (forward compatibility); malformed known values
    /// are errors with line numbers. Duplicate known keys are
    /// refused rather than last-wins, and numeric values outside
    /// the range `validate` accepts are refused rather than
    /// clamped/wrapped into a plausible value (proof27). Result is
    /// still *not* auto-validated for cross-field consistency
    /// (primary/overlap/...): call `validate` for that.
    pub fn from_config_str(text: &str) -> Result<DisplaySettings, DisplayError> {
        // Known keys, for duplicate detection. Unknown keys stay
        // ignored (and may repeat) for forward compatibility.
        const TOP_KEYS: [&str; 8] = [
            "arrangement",
            "sleep_after_minutes",
            "lock_on_sleep",
            "night_light.enabled",
            "night_light.temperature_k",
            "night_light.schedule",
            "night_light.start_minute",
            "night_light.end_minute",
        ];
        const MONITOR_FIELDS: [&str; 24] = [
            "enabled",
            "primary",
            "resolution",
            "refresh_millihz",
            "scale_percent",
            "orientation",
            "position_x",
            "position_y",
            "brightness_percent",
            "color_space",
            "icc_profile",
            "color_temperature_k",
            "gamma",
            "hdr_mode",
            "hdr_panel_supports",
            "hdr_peak_nits",
            "hdr_sdr_brightness_percent",
            "vrr",
            "vrr_panel_supports",
            "fractional_scaling",
            "color_depth_bits",
            "rgb_range",
            "overscan_percent",
            "prevent_sleep",
        ];
        if text.len() > MAX_CONFIG_BYTES {
            return Err(DisplayError::ParseError {
                line: 1,
                message: "display config too large".to_string(),
            });
        }
        let mut settings = DisplaySettings::default();
        // Monitors in first-seen order.
        let mut order: Vec<String> = Vec::new();
        let mut monitors: BTreeMap<String, MonitorSettings> = BTreeMap::new();
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();
        let mut nl_start: Option<MinuteOfDay> = None;
        let mut nl_end: Option<MinuteOfDay> = None;
        let mut nl_custom = false;

        let err = |line: usize, msg: &str| DisplayError::ParseError {
            line,
            message: msg.to_string(),
        };

        for (idx, raw) in text.lines().enumerate() {
            let line = idx + 1;
            if line > MAX_CONFIG_LINES || raw.len() > MAX_CONFIG_LINE_BYTES {
                return Err(err(line, "display config line flood"));
            }
            // Tolerate a UTF-8 BOM (Windows editors) on line 1.
            let trimmed = raw.trim().trim_start_matches('\u{feff}').trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((key, value)) = trimmed.split_once('=') else {
                return Err(err(line, "expected key=value"));
            };
            let key = key.trim();
            let value = value.trim();
            // Duplicate known keys refuse (proof27): a second
            // occurrence must not silently override the first.
            // Monitor keys canonicalise through MonitorId, so ids
            // that sanitise to the same monitor still collide.
            let canonical_key = if TOP_KEYS.contains(&key) {
                Some(key.to_string())
            } else if let Some(rest) = key.strip_prefix("monitor.") {
                rest.split_once('.').and_then(|(id, field)| {
                    MONITOR_FIELDS
                        .contains(&field)
                        .then(|| format!("monitor.{}.{}", MonitorId::new(id).0, field))
                })
            } else {
                None
            };
            if let Some(canonical_key) = canonical_key {
                if !seen_keys.insert(canonical_key) {
                    return Err(err(line, "duplicate key"));
                }
            }
            // Range-checked numbers (proof27): refuse values
            // outside the range validate() accepts instead of
            // clamping/wrapping them into plausible ones. Every
            // caller passes lo..=hi within the target type, so
            // the `as` casts below cannot wrap.
            let parse_range = |v: &str, lo: i64, hi: i64| -> Result<i64, DisplayError> {
                let n = v
                    .parse::<i64>()
                    .map_err(|_| err(line, "expected a number"))?;
                if (lo..=hi).contains(&n) {
                    Ok(n)
                } else {
                    Err(err(line, "number out of range"))
                }
            };
            match key {
                "arrangement" => {
                    settings.arrangement = ArrangementMode::from_name(value)
                        .ok_or_else(|| err(line, "unknown arrangement"))?;
                }
                // 0 = never; validate() caps at 24h.
                "sleep_after_minutes" => {
                    settings.sleep_after_minutes = parse_range(value, 0, 24 * 60)? as u16;
                }
                "lock_on_sleep" => {
                    settings.lock_on_sleep =
                        parse_bool(value).ok_or_else(|| err(line, "expected true/false"))?;
                }
                "night_light.enabled" => {
                    settings.night_light.enabled =
                        parse_bool(value).ok_or_else(|| err(line, "expected true/false"))?;
                }
                "night_light.temperature_k" => {
                    settings.night_light.temperature_k = parse_range(
                        value,
                        i64::from(NightLight::MIN_K),
                        i64::from(NightLight::MAX_K),
                    )? as u16;
                }
                "night_light.schedule" => match value.to_ascii_lowercase().as_str() {
                    "manual" => settings.night_light.schedule = NightLightSchedule::Manual,
                    "sunset" => settings.night_light.schedule = NightLightSchedule::SunsetToSunrise,
                    "custom" => nl_custom = true,
                    _ => return Err(err(line, "unknown night light schedule")),
                },
                "night_light.start_minute" => nl_start = Some(parse_range(value, 0, 1439)? as u16),
                "night_light.end_minute" => nl_end = Some(parse_range(value, 0, 1439)? as u16),
                _ => {
                    if let Some(rest) = key.strip_prefix("monitor.") {
                        // monitor.<id>.<field>; ids contain no dots
                        // (MonitorId sanitises them to '-').
                        let Some((id, field)) = rest.split_once('.') else {
                            return Err(err(line, "expected monitor.<id>.<field>"));
                        };
                        if !MONITOR_FIELDS.contains(&field) {
                            // Unknown monitor field: ignore the
                            // line entirely (proof28). Creating
                            // the monitor first manufactured an
                            // enabled display from a typo.
                            continue;
                        }
                        // The writer only emits canonical ids
                        // (MonitorId-sanitised, bounded). A
                        // non-canonical id would sanitise into a
                        // *different* monitor's id and collide
                        // with it, so refuse it by name (main);
                        // this is stricter than proof27's
                        // sanitise-and-merge, and subsumes it:
                        // accepted ids are already canonical.
                        // (Also covers proof28's empty id.)
                        if !MonitorId(id.to_string()).is_canonical() {
                            return Err(err(line, "non-canonical monitor id"));
                        }
                        let id = id.to_string();
                        if !monitors.contains_key(&id) && monitors.len() >= MAX_MONITORS {
                            return Err(err(line, "too many displays"));
                        }
                        if !monitors.contains_key(&id) {
                            order.push(id.clone());
                            monitors.insert(
                                id.clone(),
                                MonitorSettings::new(
                                    MonitorId(id.clone()),
                                    DisplayMode::new(
                                        Resolution::new(1920, 1080),
                                        RefreshRate::from_hz(60),
                                    ),
                                ),
                            );
                        }
                        let m = monitors.get_mut(&id).expect("just inserted");
                        match field {
                            "enabled" => {
                                m.enabled = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "primary" => {
                                m.primary = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "resolution" => {
                                m.mode.resolution = Resolution::parse(value)
                                    .ok_or_else(|| err(line, "expected WxH resolution"))?
                            }
                            // RefreshRate::is_valid range.
                            "refresh_millihz" => {
                                m.mode.refresh.millihz =
                                    parse_range(value, 10_000, 1_000_000)? as u32
                            }
                            "scale_percent" => {
                                m.scale.percent = parse_range(
                                    value,
                                    i64::from(Scale::MIN_PERCENT),
                                    i64::from(Scale::MAX_PERCENT),
                                )? as u16
                            }
                            "orientation" => {
                                m.orientation = Orientation::from_name(value)
                                    .ok_or_else(|| err(line, "unknown orientation"))?
                            }
                            // validate()'s position bound, the
                            // same range the serialiser emits;
                            // the old i64->i32 cast wrapped
                            // 4294967297 to 1.
                            "position_x" => {
                                m.position_x = parse_range(
                                    value,
                                    i64::from(-MAX_DESKTOP_COORD),
                                    i64::from(MAX_DESKTOP_COORD),
                                )? as i32
                            }
                            "position_y" => {
                                m.position_y = parse_range(
                                    value,
                                    i64::from(-MAX_DESKTOP_COORD),
                                    i64::from(MAX_DESKTOP_COORD),
                                )? as i32
                            }
                            "brightness_percent" => {
                                m.brightness_pct = Some(parse_range(value, 0, 100)? as u8)
                            }
                            "color_space" => {
                                m.color.space = ColorSpace::from_name(value)
                                    .ok_or_else(|| err(line, "unknown color space"))?
                            }
                            "icc_profile" => {
                                // The one refusal rule validate
                                // and the serialiser enforce too,
                                // format/bidi included.
                                if icc_profile_refused(value) {
                                    return Err(err(
                                        line,
                                        "empty, control/format, or overlong icc_profile",
                                    ));
                                }
                                m.color.icc_profile = Some(value.to_string())
                            }
                            "color_temperature_k" => {
                                m.color.temperature_k =
                                    Some(parse_range(value, 1000, 12000)? as u16)
                            }
                            "gamma" => {
                                let gamma = value
                                    .parse::<f32>()
                                    .map_err(|_| err(line, "expected gamma number"))?;
                                // validate()'s range; also refuses
                                // NaN/inf, which f32 parsing accepts.
                                if !gamma.is_finite() || !(0.5..=3.0).contains(&gamma) {
                                    return Err(err(line, "gamma out of range"));
                                }
                                m.color.gamma = Some(gamma)
                            }
                            "hdr_mode" => {
                                m.hdr.mode = HdrMode::from_name(value)
                                    .ok_or_else(|| err(line, "unknown HDR mode"))?
                            }
                            "hdr_panel_supports" => {
                                m.hdr.panel_supports_hdr = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "hdr_peak_nits" => {
                                m.hdr.peak_nits = parse_range(value, 100, 10_000)? as u32
                            }
                            // Documented 0-100 (validate() does not
                            // check this field; parse still refuses
                            // laundering it into range).
                            "hdr_sdr_brightness_percent" => {
                                m.hdr.sdr_brightness_pct = parse_range(value, 0, 100)? as u8
                            }
                            "vrr" => {
                                m.advanced.variable_refresh = VrrMode::from_name(value)
                                    .ok_or_else(|| err(line, "unknown VRR mode"))?
                            }
                            "vrr_panel_supports" => {
                                m.advanced.panel_supports_vrr = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "fractional_scaling" => {
                                m.advanced.fractional_scaling = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            "color_depth_bits" => {
                                let bits = parse_range(value, 6, 12)?;
                                if !matches!(bits, 6 | 8 | 10 | 12) {
                                    return Err(err(line, "color depth out of range"));
                                }
                                m.advanced.color_depth_bits = bits as u8
                            }
                            "rgb_range" => {
                                m.advanced.rgb_range = RgbRange::from_name(value)
                                    .ok_or_else(|| err(line, "unknown RGB range"))?
                            }
                            "overscan_percent" => {
                                m.advanced.overscan_pct = parse_range(value, 0, 25)? as u8
                            }
                            "prevent_sleep" => {
                                m.advanced.prevent_sleep = parse_bool(value)
                                    .ok_or_else(|| err(line, "expected true/false"))?
                            }
                            _ => {} // unknown monitor field: ignore
                        }
                    }
                    // Unknown top-level keys: ignore.
                }
            }
        }
        if nl_custom {
            // Both bounds required (proof28): inventing
            // 21:00-07:00 for a half-written custom schedule
            // is a silent repair.
            let (Some(start), Some(end)) = (nl_start, nl_end) else {
                return Err(err(
                    text.lines().count().max(1),
                    "custom night light schedule needs start and end minutes",
                ));
            };
            settings.night_light.schedule = NightLightSchedule::Custom { start, end };
        }
        settings.monitors = order.iter().filter_map(|id| monitors.remove(id)).collect();
        Ok(settings)
    }
}

// ---------------------------------------------------------------------------
// Linux readout (read-only sysfs) + honest platform stubs
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Platform {
    Linux,
    Windows,
    MacOs,
    Other,
}

impl Platform {
    pub fn current() -> Platform {
        if cfg!(target_os = "linux") {
            Platform::Linux
        } else if cfg!(target_os = "windows") {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::MacOs
        } else {
            Platform::Other
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Support {
    /// Real implementation exists.
    Supported,
    /// Read-only: values can be shown, not changed from here.
    ReadOnly(&'static str),
    /// Honest stub: not implemented yet, with the reason.
    NotImplemented(&'static str),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BackendCapabilities {
    pub enumerate_monitors: Support,
    pub read_modes: Support,
    pub apply_mode: Support,
    pub apply_scale_orientation: Support,
    pub night_light: Support,
    pub hdr: Support,
    pub color_profile: Support,
    pub brightness: Support,
}

/// What each platform backend can really do today. Mode setting
/// runs through the executor below (xrandr/wlr-randr,
/// ChangeDisplaySettingsEx, displayplacer bridge); Linux night
/// light runs through GNOME's gsettings color schema; HDR and
/// Windows/macOS night light have no stock command and stay
/// honestly refused.
pub fn backend_capabilities(platform: Platform) -> BackendCapabilities {
    match platform {
        Platform::Linux => BackendCapabilities {
            enumerate_monitors: Support::ReadOnly("reads /sys/class/drm"),
            read_modes: Support::ReadOnly("reads /sys/class/drm/*/modes"),
            apply_mode: Support::Supported,
            apply_scale_orientation: Support::NotImplemented(
                "pending compositor output-management protocol support",
            ),
            night_light: Support::Supported,
            hdr: Support::NotImplemented(
                "pending compositor HDR signalling support; preference is stored",
            ),
            color_profile: Support::NotImplemented("ICC loading pending; preference is stored"),
            brightness: Support::ReadOnly("reads /sys/class/backlight"),
        },
        Platform::Windows => BackendCapabilities {
            enumerate_monitors: Support::ReadOnly("reads Win32_VideoController via PowerShell CIM"),
            read_modes: Support::ReadOnly("current mode/refresh from Win32_VideoController"),
            apply_mode: Support::Supported,
            apply_scale_orientation: Support::Supported,
            night_light: Support::NotImplemented(
                "Night Light has no documented stock CLI; preference stored",
            ),
            hdr: Support::NotImplemented("HDR toggle has no stock CLI; preference stored"),
            color_profile: Support::NotImplemented(
                "ICC profile assignment not wired; preference stored",
            ),
            brightness: Support::Supported,
        },
        Platform::MacOs => BackendCapabilities {
            enumerate_monitors: Support::ReadOnly("reads system_profiler SPDisplaysDataType"),
            read_modes: Support::ReadOnly("current resolution from system_profiler"),
            apply_mode: Support::NotImplemented(
                "no stock macOS CLI sets an exact display mode; displayplacer bridge applies when installed",
            ),
            apply_scale_orientation: Support::NotImplemented(
                "no stock macOS CLI for scale/orientation; preference stored",
            ),
            night_light: Support::NotImplemented("Night Shift has no stock CLI; preference stored"),
            hdr: Support::NotImplemented("HDR toggle has no stock CLI; preference stored"),
            color_profile: Support::NotImplemented(
                "ColorSync profile assignment not wired; preference stored",
            ),
            brightness: Support::NotImplemented(
                "macOS has no stock CLI for exact brightness; preference stored",
            ),
        },
        Platform::Other => BackendCapabilities {
            enumerate_monitors: Support::NotImplemented("no display backend for this platform"),
            read_modes: Support::NotImplemented("no display backend for this platform"),
            apply_mode: Support::NotImplemented("no display backend for this platform"),
            apply_scale_orientation: Support::NotImplemented(
                "no display backend for this platform",
            ),
            night_light: Support::NotImplemented("no display backend for this platform"),
            hdr: Support::NotImplemented("no display backend for this platform"),
            color_profile: Support::NotImplemented("no display backend for this platform"),
            brightness: Support::NotImplemented("no display backend for this platform"),
        },
    }
}

/// Strip the `card<N>-` prefix from a DRM sysfs entry name:
/// "card0-HDMI-A-1" -> "HDMI-A-1". Returns `None` for non-connector
/// entries such as "card0" itself or "version".
pub fn connector_name_from_sysfs(entry: &str) -> Option<String> {
    let rest = entry.strip_prefix("card")?;
    let (num, name) = rest.split_once('-')?;
    if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) || name.is_empty() {
        return None;
    }
    // Render nodes / writeback etc. are not user displays.
    if name.starts_with("Writeback") {
        return None;
    }
    Some(name.to_string())
}

/// Parse the contents of `/sys/class/drm/<conn>/modes`: one "WxH" per
/// line, preferred mode first, duplicates possible. Refresh rates are
/// not exposed by this file, so modes get `RefreshRate::from_hz(60)`
/// as a placeholder the compositor backend must replace with real
/// rates; callers must not present 60 Hz as measured fact.
pub fn parse_drm_modes(text: &str) -> Vec<DisplayMode> {
    // Bounded: a hostile modes file cannot grow the list (or
    // the dedupe scan) without limit.
    let mut modes: Vec<DisplayMode> = Vec::new();
    for line in text.lines().take(4096) {
        if modes.len() >= 256 {
            break;
        }
        let Some(res) = Resolution::parse(line) else {
            continue;
        };
        if modes.iter().any(|m| m.resolution == res) {
            continue;
        }
        let mut mode = DisplayMode::new(res, RefreshRate::from_hz(60));
        mode.preferred = modes.is_empty();
        modes.push(mode);
    }
    modes
}

/// Decode the three-letter manufacturer code from EDID bytes 8-9
/// (big-endian, 5 bits per letter, A=1). E.g. Dell = "DEL".
pub fn edid_manufacturer(edid: &[u8]) -> Option<String> {
    if edid.len() < 128 {
        return None;
    }
    // Verify the fixed EDID header so random data is not decoded.
    const HEADER: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
    if edid[..8] != HEADER {
        return None;
    }
    let bits = u16::from_be_bytes([edid[8], edid[9]]);
    let letter = |shift: u16| -> Option<char> {
        let v = ((bits >> shift) & 0x1F) as u8;
        if (1..=26).contains(&v) {
            Some((b'A' + v - 1) as char)
        } else {
            None
        }
    };
    Some([letter(10)?, letter(5)?, letter(0)?].iter().collect())
}

/// Extract the monitor name from an EDID descriptor block (tag 0xFC),
/// e.g. "DELL U2723QE". Returns `None` when absent.
pub fn edid_monitor_name(edid: &[u8]) -> Option<String> {
    if edid.len() < 128 {
        return None;
    }
    // Same fixed-header check as edid_manufacturer: random
    // bytes with an 0xFC tag are not a monitor name.
    const HEADER: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
    if edid[..8] != HEADER {
        return None;
    }
    // Four 18-byte descriptors start at offset 54. Conflicting
    // name descriptors are ambiguous; control/non-ASCII bytes
    // are not a display name.
    let mut found: Option<String> = None;
    for i in 0..4 {
        let start = 54 + i * 18;
        let block = &edid[start..start + 18];
        if block[0] == 0 && block[1] == 0 && block[2] == 0 && block[3] == 0xFC {
            if block[4] != 0 {
                return None;
            }
            let raw: Vec<u8> = block[5..]
                .iter()
                .take_while(|&&b| b != 0x0A && b != 0)
                .copied()
                .collect();
            if raw.iter().any(|&b| !(0x20..0x7F).contains(&b)) {
                return None;
            }
            let name = String::from_utf8_lossy(&raw).trim().to_string();
            if name.is_empty() {
                continue;
            }
            match &found {
                Some(prev) if *prev != name => return None,
                Some(_) => {}
                None => found = Some(name),
            }
        }
    }
    found
}

/// Read connected displays from a DRM sysfs root (normally
/// `/sys/class/drm`). Read-only and best-effort: unreadable entries
/// are skipped, never an error, so the settings page still opens on
/// odd hardware. Taking the root as a parameter keeps it testable.
pub fn read_drm_monitors(drm_root: &Path) -> Vec<MonitorInfo> {
    let mut monitors = Vec::new();
    let Ok(entries) = std::fs::read_dir(drm_root) else {
        return monitors;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        let Some(entry) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(connector) = connector_name_from_sysfs(entry) else {
            continue;
        };
        let status = crate::read_text_capped(&path.join("status"), 4 * 1024).unwrap_or_default();
        let connected = status.trim() == "connected";
        let modes = crate::read_text_capped(&path.join("modes"), 256 * 1024)
            .map(|t| parse_drm_modes(&t))
            .unwrap_or_default();
        let edid = crate::core::read_bytes_bounded(&path.join("edid"), 64 * 1024, true)
            .unwrap_or_default();
        monitors.push(MonitorInfo {
            id: MonitorId::new(&connector),
            connector: ConnectorKind::from_connector_name(&connector),
            connected,
            display_name: edid_monitor_name(&edid),
            manufacturer: edid_manufacturer(&edid),
            modes,
            diagonal_inches: None, // not in sysfs; EDID size parsing is future work
        });
    }
    monitors
}

/// Convenience wrapper for the real Linux location. On other
/// platforms this simply finds nothing (path does not exist).
pub fn read_system_monitors() -> Vec<MonitorInfo> {
    read_drm_monitors(Path::new("/sys/class/drm"))
}

/// One backlight device reading.
#[derive(Clone, PartialEq, Eq)]
pub struct BacklightReading {
    pub device: String,
    pub brightness: u32,
    pub max_brightness: u32,
}

/// Bounded: `device` is enumeration-supplied.
impl fmt::Debug for BacklightReading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BacklightReading")
            .field("device", &BoundedStr(&self.device))
            .field("brightness", &self.brightness)
            .field("max_brightness", &self.max_brightness)
            .finish()
    }
}

impl BacklightReading {
    pub fn percent(&self) -> u8 {
        if self.max_brightness == 0 {
            0
        } else {
            ((u64::from(self.brightness) * 100) / u64::from(self.max_brightness)).min(100) as u8
        }
    }
}

/// Read `/sys/class/backlight/*` (root parameterised for tests).
/// Read-only; writing brightness needs permissions and is a backend
/// job, not done here.
pub fn read_backlights(root: &Path) -> Vec<BacklightReading> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return out;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        let read_num = |name: &str| -> Option<u32> {
            crate::read_text_capped(&path.join(name), 4 * 1024)?
                .trim()
                .parse()
                .ok()
        };
        if let (Some(brightness), Some(max_brightness)) =
            (read_num("brightness"), read_num("max_brightness"))
        {
            out.push(BacklightReading {
                device: path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("backlight")
                    .to_string(),
                brightness,
                max_brightness,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Semantic agent actions, permissions, audit
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AgentPermission {
    ReadDisplay,
    ModifyDisplay,
    ModifyArrangement,
    ModifyColor,
}

impl AgentPermission {
    pub fn label(self) -> &'static str {
        match self {
            AgentPermission::ReadDisplay => "read display settings",
            AgentPermission::ModifyDisplay => "change display settings",
            AgentPermission::ModifyArrangement => "change display arrangement",
            AgentPermission::ModifyColor => "change display color/HDR",
        }
    }
}

/// Typed, semantic actions an agent may request. Each maps to one
/// user-visible change; there is deliberately no "run shell command"
/// or raw-config escape hatch.
#[derive(Clone, PartialEq)]
pub enum DisplayAction {
    SetResolution {
        monitor: MonitorId,
        resolution: Resolution,
    },
    SetRefreshRate {
        monitor: MonitorId,
        refresh: RefreshRate,
    },
    SetScale {
        monitor: MonitorId,
        scale: Scale,
    },
    SetOrientation {
        monitor: MonitorId,
        orientation: Orientation,
    },
    SetEnabled {
        monitor: MonitorId,
        enabled: bool,
    },
    SetPrimary {
        monitor: MonitorId,
    },
    SetPosition {
        monitor: MonitorId,
        x: i32,
        y: i32,
    },
    SetArrangement {
        mode: ArrangementMode,
    },
    SetBrightness {
        monitor: MonitorId,
        percent: Option<u8>,
    },
    SetNightLight {
        night_light: NightLight,
    },
    SetHdrMode {
        monitor: MonitorId,
        mode: HdrMode,
    },
    SetColorSpace {
        monitor: MonitorId,
        space: ColorSpace,
        icc_profile: Option<String>,
    },
    SetVariableRefresh {
        monitor: MonitorId,
        mode: VrrMode,
    },
    SetSleepTimeout {
        minutes: u16,
    },
    /// Flash numbers on each display so the user can identify them.
    /// No model change; the backend performs it.
    IdentifyDisplays,
}

/// Bounded: `SetColorSpace.icc_profile` is caller-supplied
/// and every `MonitorId` may be forged, so Debug renders
/// both through the bounded helpers.
impl fmt::Debug for DisplayAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use DisplayAction::*;
        match self {
            SetResolution {
                monitor,
                resolution,
            } => f
                .debug_struct("SetResolution")
                .field("monitor", monitor)
                .field("resolution", resolution)
                .finish(),
            SetRefreshRate { monitor, refresh } => f
                .debug_struct("SetRefreshRate")
                .field("monitor", monitor)
                .field("refresh", refresh)
                .finish(),
            SetScale { monitor, scale } => f
                .debug_struct("SetScale")
                .field("monitor", monitor)
                .field("scale", scale)
                .finish(),
            SetOrientation {
                monitor,
                orientation,
            } => f
                .debug_struct("SetOrientation")
                .field("monitor", monitor)
                .field("orientation", orientation)
                .finish(),
            SetEnabled { monitor, enabled } => f
                .debug_struct("SetEnabled")
                .field("monitor", monitor)
                .field("enabled", enabled)
                .finish(),
            SetPrimary { monitor } => f
                .debug_struct("SetPrimary")
                .field("monitor", monitor)
                .finish(),
            SetPosition { monitor, x, y } => f
                .debug_struct("SetPosition")
                .field("monitor", monitor)
                .field("x", x)
                .field("y", y)
                .finish(),
            SetArrangement { mode } => f
                .debug_struct("SetArrangement")
                .field("mode", mode)
                .finish(),
            SetBrightness { monitor, percent } => f
                .debug_struct("SetBrightness")
                .field("monitor", monitor)
                .field("percent", percent)
                .finish(),
            SetNightLight { night_light } => f
                .debug_struct("SetNightLight")
                .field("night_light", night_light)
                .finish(),
            SetHdrMode { monitor, mode } => f
                .debug_struct("SetHdrMode")
                .field("monitor", monitor)
                .field("mode", mode)
                .finish(),
            SetColorSpace {
                monitor,
                space,
                icc_profile,
            } => f
                .debug_struct("SetColorSpace")
                .field("monitor", monitor)
                .field("space", space)
                .field("icc_profile", &BoundedOptStr(icc_profile))
                .finish(),
            SetVariableRefresh { monitor, mode } => f
                .debug_struct("SetVariableRefresh")
                .field("monitor", monitor)
                .field("mode", mode)
                .finish(),
            SetSleepTimeout { minutes } => f
                .debug_struct("SetSleepTimeout")
                .field("minutes", minutes)
                .finish(),
            IdentifyDisplays => write!(f, "IdentifyDisplays"),
        }
    }
}

impl DisplayAction {
    pub fn required_permission(&self) -> AgentPermission {
        use DisplayAction::*;
        match self {
            IdentifyDisplays => AgentPermission::ReadDisplay,
            SetPrimary { .. } | SetPosition { .. } | SetArrangement { .. } => {
                AgentPermission::ModifyArrangement
            }
            SetHdrMode { .. } | SetColorSpace { .. } | SetNightLight { .. } => {
                AgentPermission::ModifyColor
            }
            _ => AgentPermission::ModifyDisplay,
        }
    }
    /// Changes that can leave the user staring at a blank/wrong
    /// screen deserve a confirmation + auto-revert timer in the UI.
    pub fn requires_confirmation(&self) -> bool {
        matches!(
            self,
            DisplayAction::SetResolution { .. }
                | DisplayAction::SetRefreshRate { .. }
                | DisplayAction::SetOrientation { .. }
                | DisplayAction::SetEnabled { enabled: false, .. }
                | DisplayAction::SetArrangement { .. }
        )
    }
    pub fn describe(&self) -> String {
        use DisplayAction::*;
        match self {
            SetResolution {
                monitor,
                resolution,
            } => format!("Set {monitor} resolution to {resolution}"),
            SetRefreshRate { monitor, refresh } => {
                format!("Set {monitor} refresh rate to {}", refresh.label())
            }
            SetScale { monitor, scale } => {
                format!("Set {monitor} scale to {}%", scale.percent)
            }
            SetOrientation {
                monitor,
                orientation,
            } => format!("Set {monitor} orientation to {}", orientation.label()),
            SetEnabled { monitor, enabled } => {
                format!(
                    "{} display {monitor}",
                    if *enabled { "Enable" } else { "Disable" }
                )
            }
            SetPrimary { monitor } => format!("Make {monitor} the primary display"),
            SetPosition { monitor, x, y } => format!("Move {monitor} to ({x}, {y})"),
            SetArrangement { mode } => format!("Set arrangement: {}", mode.label()),
            SetBrightness { monitor, percent } => match percent {
                Some(p) => format!("Set {monitor} brightness to {p}%"),
                None => format!("Stop controlling {monitor} brightness"),
            },
            SetNightLight { night_light } => {
                if night_light.enabled {
                    format!("Turn night light on ({}K)", night_light.temperature_k)
                } else {
                    "Turn night light off".to_string()
                }
            }
            SetHdrMode { monitor, mode } => {
                format!("Set {monitor} HDR to {}", mode.label())
            }
            SetColorSpace { monitor, space, .. } => {
                format!("Set {monitor} color space to {}", space.label())
            }
            SetVariableRefresh { monitor, mode } => {
                format!("Set {monitor} variable refresh to {}", mode.name())
            }
            SetSleepTimeout { minutes } => {
                if *minutes == 0 {
                    "Never turn displays off automatically".to_string()
                } else {
                    format!("Turn displays off after {minutes} idle minutes")
                }
            }
            IdentifyDisplays => "Identify displays".to_string(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditOutcome {
    /// Model updated; a backend still has to apply it for real.
    ModelOnly,
    /// Backend confirmed the change on hardware.
    AppliedByBackend,
    /// Rejected (validation or permission); nothing changed.
    Rejected,
}

/// One audit-log entry. The caller supplies the timestamp and actor
/// so this module stays pure and deterministic in tests.
#[derive(Clone, PartialEq)]
pub struct AuditEntry {
    pub timestamp_unix: u64,
    pub actor: String,
    pub action: String,
    pub permission: AgentPermission,
    pub outcome: AuditOutcome,
    pub detail: Option<String>,
}

/// Bounded: actor/action/detail are caller-supplied.
impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEntry")
            .field("timestamp_unix", &self.timestamp_unix)
            .field("actor", &BoundedStr(&self.actor))
            .field("action", &BoundedStr(&self.action))
            .field("permission", &self.permission)
            .field("outcome", &self.outcome)
            .field("detail", &BoundedOptStr(&self.detail))
            .finish()
    }
}

impl AuditEntry {
    pub fn to_log_line(&self) -> String {
        // Every caller-supplied field is quoted and bounded:
        // spaces/`=`/quotes/controls inside a field cannot
        // forge apparent log fields or extra lines, and a
        // huge field cannot make a huge log line. A shortened
        // field carries a hash of its whole value, so distinct
        // long values stay distinguishable in the log.
        fn quoted(field: &str, max_chars: usize) -> String {
            // Format/bidi characters become spaces (the
            // shared Cf class), so a quoted field cannot
            // reorder the log line around it; a field that
            // was shortened or neutralised carries a hash
            // of its whole value. Other characters,
            // spaces and `=` included, render exactly
            // inside the quotes. A tab stays a tab: Debug
            // quoting escapes it, so it cannot forge a line.
            let mut head = String::new();
            let mut neutralised = false;
            let mut chars = field.chars();
            for c in chars.by_ref().take(max_chars) {
                if c != '\t' && is_format_char(c) {
                    neutralised = true;
                    head.push(' ');
                } else {
                    head.push(c);
                }
            }
            if chars.next().is_none() && !neutralised {
                format!("{head:?}")
            } else {
                let hash = distinction_hash(field.bytes());
                format!("{:?}", format!("{head}…#{hash}"))
            }
        }
        format!(
            "{} actor={} permission={:?} outcome={:?} action={}{}",
            self.timestamp_unix,
            quoted(&self.actor, 128),
            self.permission,
            self.outcome,
            quoted(&self.action, 256),
            match &self.detail {
                Some(d) => format!(" detail={}", quoted(d, 512)),
                None => String::new(),
            }
        )
    }
}

/// Apply one agent action to the model: check permission, mutate a
/// copy, validate the result, and only then commit. On any error the
/// original settings are untouched. Returns the audit entry to log.
pub fn apply_action(
    settings: &mut DisplaySettings,
    infos: &[MonitorInfo],
    action: &DisplayAction,
    granted: &[AgentPermission],
    actor: &str,
    timestamp_unix: u64,
) -> Result<AuditEntry, DisplayError> {
    let permission = action.required_permission();
    if !granted.contains(&permission) {
        return Err(DisplayError::PermissionDenied(permission));
    }
    let mut next = settings.clone();
    use DisplayAction::*;
    fn need<'a>(
        next: &'a mut DisplaySettings,
        id: &MonitorId,
    ) -> Result<&'a mut MonitorSettings, DisplayError> {
        next.monitor_mut(id)
            .ok_or_else(|| DisplayError::UnknownMonitor(id.clone()))
    }
    match action {
        SetResolution {
            monitor,
            resolution,
        } => need(&mut next, monitor)?.mode.resolution = *resolution,
        SetRefreshRate { monitor, refresh } => need(&mut next, monitor)?.mode.refresh = *refresh,
        SetScale { monitor, scale } => need(&mut next, monitor)?.scale = *scale,
        SetOrientation {
            monitor,
            orientation,
        } => need(&mut next, monitor)?.orientation = *orientation,
        SetEnabled { monitor, enabled } => need(&mut next, monitor)?.enabled = *enabled,
        SetPrimary { monitor } => {
            if next.monitor(monitor).is_none() {
                return Err(DisplayError::UnknownMonitor(monitor.clone()));
            }
            for m in &mut next.monitors {
                m.primary = &m.id == monitor;
            }
        }
        SetPosition { monitor, x, y } => {
            let m = need(&mut next, monitor)?;
            m.position_x = *x;
            m.position_y = *y;
        }
        SetArrangement { mode } => next.arrangement = *mode,
        SetBrightness { monitor, percent } => need(&mut next, monitor)?.brightness_pct = *percent,
        SetNightLight { night_light } => next.night_light = *night_light,
        SetHdrMode { monitor, mode } => need(&mut next, monitor)?.hdr.mode = *mode,
        SetColorSpace {
            monitor,
            space,
            icc_profile,
        } => {
            let m = need(&mut next, monitor)?;
            m.color.space = *space;
            m.color.icc_profile = icc_profile.clone();
        }
        SetVariableRefresh { monitor, mode } => {
            need(&mut next, monitor)?.advanced.variable_refresh = *mode
        }
        SetSleepTimeout { minutes } => next.sleep_after_minutes = *minutes,
        IdentifyDisplays => {}
    }
    next.validate(infos)?;
    *settings = next;
    Ok(AuditEntry {
        timestamp_unix,
        // Stored bounded like every rendering of it: a
        // huge or format-carrying actor name cannot sit
        // unbounded in the audit record (distinct long
        // actors stay distinct via the hash).
        actor: bounded_render(actor, 128),
        action: action.describe(),
        permission,
        outcome: AuditOutcome::ModelOnly,
        detail: Some("model updated; platform backend must apply and confirm".to_string()),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------
// Backend executor: display apply (Linux xrandr/wlr-randr, Windows
// ChangeDisplaySettingsEx + registry scale + WMI brightness, macOS
// displayplacer/brightness bridges when installed)
// ---------------------------------------------------------------------
//
// Same contract as the other Settings executors: allowlisted argv,
// validated values only (the Windows PowerShell template is a
// compile-time constant; only clamped integers are interpolated),
// read-back where the tool reports state, honest refusal for what
// has no stock command (Windows/macOS Night Light/HDR, macOS mode
// without displayplacer). Nothing here needs admin.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecStatus {
    Applied,
    Unavailable,
    Failed,
    Refused,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub status: ExecStatus,
    pub message: String,
    pub attempted: Vec<Vec<String>>,
}

/// Bounded at both levels: `message` and every attempted
/// argv entry are backend/caller-supplied strings in a
/// pub nested Vec, so Debug caps the argv count and the
/// argument count per argv (exact counts disclosed when
/// capped) and renders each string through
/// `bounded_render` — no level is an unbounded sink.
impl fmt::Debug for ExecOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MAX_DEBUG_ARGV: usize = 16;
        const MAX_DEBUG_ARGS: usize = 16;
        struct Argv<'a>(&'a [String]);
        impl fmt::Debug for Argv<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut list = f.debug_list();
                list.entries(
                    self.0
                        .iter()
                        .take(MAX_DEBUG_ARGS)
                        .map(|arg| BoundedStr(arg)),
                );
                if self.0.len() > MAX_DEBUG_ARGS {
                    list.finish_non_exhaustive()
                } else {
                    list.finish()
                }
            }
        }
        struct Attempted<'a>(&'a [Vec<String>]);
        impl fmt::Debug for Attempted<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut list = f.debug_list();
                list.entries(self.0.iter().take(MAX_DEBUG_ARGV).map(|argv| Argv(argv)));
                if self.0.len() > MAX_DEBUG_ARGV {
                    list.finish_non_exhaustive()
                } else {
                    list.finish()
                }
            }
        }
        let mut debug = f.debug_struct("ExecOutcome");
        debug
            .field("status", &self.status)
            .field("message", &BoundedStr(&self.message))
            .field("attempted", &Attempted(&self.attempted));
        if self.attempted.len() > MAX_DEBUG_ARGV {
            debug.field("attempted_len", &self.attempted.len());
        }
        let capped_args: Vec<usize> = self
            .attempted
            .iter()
            .take(MAX_DEBUG_ARGV)
            .map(|argv| argv.len())
            .filter(|len| *len > MAX_DEBUG_ARGS)
            .collect();
        if !capped_args.is_empty() {
            debug.field("attempted_args_len", &capped_args);
        }
        debug.finish()
    }
}

impl ExecOutcome {
    fn new(status: ExecStatus, message: String, attempted: Vec<Vec<String>>) -> Self {
        Self {
            status,
            message,
            attempted,
        }
    }
    pub fn applied(&self) -> bool {
        self.status == ExecStatus::Applied
    }
}

pub const DISPLAY_BACKEND_PROGRAMS: &[&str] = &[
    "xrandr",
    "wlr-randr",
    "powershell",
    "reg",
    "displayplacer",
    "brightness",
    "gsettings",
];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(DISPLAY_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

fn last_line(text: &str) -> String {
    foundation::text::last_line_or_no_output(text)
}

fn valid_output_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Current mode for one output from `xrandr --query` text: the
/// mode line carrying `*`. Returns (resolution, refresh Hz).
pub fn parse_xrandr_current(text: &str, output: &str) -> Option<(Resolution, u32)> {
    // Exactly one section for the output and exactly one
    // current (`*`) rate in it, spelled as a plain decimal
    // in range: NaN/inf/signed/scientific rates and duplicate
    // sections are ambiguous, not a current mode.
    let mut in_output = false;
    let mut seen_output = false;
    let mut found: Option<(Resolution, u32)> = None;
    for line in text.lines().take(8192) {
        if !line.starts_with(char::is_whitespace) {
            let is_output = line.split_whitespace().next() == Some(output);
            if is_output {
                if seen_output {
                    return None;
                }
                seen_output = true;
            }
            in_output = is_output;
            continue;
        }
        if in_output && line.contains('*') {
            if found.is_some() {
                return None;
            }
            let mut parts = line.split_whitespace();
            let res = Resolution::parse(parts.next()?)?;
            let mut rates = parts.filter(|t| t.contains('*'));
            let rate = rates.next()?;
            if rates.next().is_some() {
                return None;
            }
            let rate = rate.strip_suffix('+').unwrap_or(rate);
            let num = rate.strip_suffix('*')?;
            let (whole, frac) = num.split_once('.')?;
            if whole.is_empty()
                || !whole.bytes().all(|b| b.is_ascii_digit())
                || (whole.len() > 1 && whole.starts_with('0'))
                || frac.len() != 2
                || !frac.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let hz: f64 = num.parse().ok()?;
            if !(10.0..=1000.0).contains(&hz) {
                return None;
            }
            found = Some((res, hz.round() as u32));
        }
    }
    found
}

/// First persistent screen id + its resolution from
/// `displayplacer list` text.
pub fn parse_displayplacer_list(text: &str) -> Option<(String, Option<Resolution>)> {
    let mut id: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Persistent screen id:") {
            if id.is_none() {
                id = Some(rest.trim().to_string());
            }
        } else if id.is_some() {
            if let Some(rest) = line.strip_prefix("Resolution:") {
                let id = id?;
                // Empty id is not an identity (proof28): the
                // caller's hex/all() check is vacuous on "".
                if id.is_empty() {
                    return None;
                }
                return Some((id, Resolution::parse(rest.trim())));
            }
        }
    }
    id.filter(|i| !i.is_empty()).map(|i| (i, None))
}

/// Fixed Windows mode-set template. Only validated integers are
/// interpolated (width, height, Hz, orientation 0-3); the script
/// prints `CRABBY_MODE <code> <w>x<h>@<hz> <orient>` after
/// re-reading the current mode with EnumDisplaySettings.
pub fn windows_mode_script(width: u32, height: u32, hz: u32, orientation: u32) -> String {
    format!(
        r#"Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CrabbyDisplay {{
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
  public struct DEVMODE {{
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
    public short dmSpecVersion; public short dmDriverVersion; public short dmSize;
    public short dmDriverExtra; public int dmFields;
    public int dmPositionX; public int dmPositionY; public int dmDisplayOrientation;
    public int dmDisplayFixedOutput; public short dmColor; public short dmDuplex;
    public short dmYResolution; public short dmTTOption; public short dmCollate;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
    public short dmLogPixels; public int dmBitsPerPel; public int dmPelsWidth;
    public int dmPelsHeight; public int dmDisplayFlags; public int dmDisplayFrequency;
    public int dmICMMethod; public int dmICMIntent; public int dmMediaType;
    public int dmDitherType; public int dmReserved1; public int dmReserved2;
    public int dmPanningWidth; public int dmPanningHeight;
  }}
  [DllImport("user32.dll", CharSet = CharSet.Ansi)]
  public static extern int ChangeDisplaySettingsEx(string device, ref DEVMODE mode, IntPtr hwnd, int flags, IntPtr param);
  [DllImport("user32.dll", CharSet = CharSet.Ansi)]
  public static extern bool EnumDisplaySettings(string device, int modeNum, ref DEVMODE mode);
}}
'@
$dm = New-Object CrabbyDisplay+DEVMODE
$dm.dmSize = [System.Runtime.InteropServices.Marshal]::SizeOf($dm)
$dm.dmPelsWidth = {width}; $dm.dmPelsHeight = {height}
$dm.dmDisplayFrequency = {hz}; $dm.dmDisplayOrientation = {orientation}
$dm.dmFields = 0x80000 -bor 0x100000 -bor 0x400000 -bor 0x80
$code = [CrabbyDisplay]::ChangeDisplaySettingsEx($null, [ref]$dm, [IntPtr]::Zero, 1, [IntPtr]::Zero)
$cur = New-Object CrabbyDisplay+DEVMODE
$cur.dmSize = [System.Runtime.InteropServices.Marshal]::SizeOf($cur)
[void][CrabbyDisplay]::EnumDisplaySettings($null, -1, [ref]$cur)
Write-Output ("CRABBY_MODE " + $code + " " + $cur.dmPelsWidth + "x" + $cur.dmPelsHeight + "@" + $cur.dmDisplayFrequency + " " + $cur.dmDisplayOrientation)"#
    )
}

/// Parse the template's `CRABBY_MODE` line:
/// (result code, width, height, Hz, orientation).
pub fn parse_windows_mode_result(text: &str) -> Option<(i32, u32, u32, u32, u32)> {
    // Exactly one marker line, exact field count, canonical
    // integers, Hz/orientation in the ranges the script can
    // legitimately report.
    let mut lines = text
        .lines()
        .filter(|l| l.trim_start().starts_with("CRABBY_MODE"));
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let canonical = |v: &str| {
        let digits = v.strip_prefix('-').unwrap_or(v);
        !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && !(digits.len() > 1 && digits.starts_with('0'))
            && v != "-0"
    };
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 4 || parts[0] != "CRABBY_MODE" || !canonical(parts[1]) {
        return None;
    }
    let code: i32 = parts[1].parse().ok()?;
    let (res, hz) = parts[2].split_once('@')?;
    let res = Resolution::parse(res)?;
    if !canonical(hz) || !canonical(parts[3]) {
        return None;
    }
    let hz: u32 = hz.parse().ok()?;
    let orientation: u32 = parts[3].parse().ok()?;
    if !(10..=1000).contains(&hz) || orientation > 3 {
        return None;
    }
    Some((code, res.width, res.height, hz, orientation))
}

fn powershell_argv(script: &str) -> Vec<String> {
    vec![
        "powershell".into(),
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-Command".into(),
        script.to_string(),
    ]
}

/// Apply resolution/refresh/orientation for one monitor.
pub fn apply_display_mode_with(
    runner: Runner<'_>,
    platform: Platform,
    monitor: &MonitorSettings,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    let res = monitor.mode.resolution;
    let hz = (monitor.mode.refresh.hz().round() as u32).clamp(10, 1000);
    if !res.is_valid() || !monitor.mode.refresh.is_valid() {
        return ExecOutcome::new(
            ExecStatus::Refused,
            format!(
                "invalid display mode {} at {}; nothing applied",
                res,
                monitor.mode.refresh.label()
            ),
            attempted,
        );
    }
    match platform {
        Platform::Linux => {
            let output = monitor.id.0.as_str();
            if !valid_output_name(output) {
                return ExecOutcome::new(
                    ExecStatus::Refused,
                    "display output name has an unsafe shape; nothing applied".into(),
                    attempted,
                );
            }
            let mode = format!("{res}");
            let rate = hz.to_string();
            let rotate = match monitor.orientation {
                Orientation::Landscape => "normal",
                Orientation::Portrait => "left",
                Orientation::LandscapeFlipped => "inverted",
                Orientation::PortraitFlipped => "right",
            };
            let transform = match monitor.orientation {
                Orientation::Landscape => "normal",
                Orientation::Portrait => "90",
                Orientation::LandscapeFlipped => "180",
                Orientation::PortraitFlipped => "270",
            };
            let mode_hz = format!("{res}@{hz}");
            let chain: Vec<Vec<&str>> = vec![
                vec![
                    "xrandr", "--output", output, "--mode", &mode, "--rate", &rate, "--rotate",
                    rotate,
                ],
                vec![
                    "wlr-randr",
                    "--output",
                    output,
                    "--mode",
                    &mode_hz,
                    "--transform",
                    transform,
                ],
            ];
            let mut last = String::new();
            for argv in chain {
                match run_argv(runner, &mut attempted, &argv) {
                    Ok(out) if out.success => {
                        // Read back through xrandr when it answers.
                        if argv[0] == "xrandr" {
                            if let Ok(q) = run_argv(runner, &mut attempted, &["xrandr", "--query"])
                            {
                                if q.success {
                                    match parse_xrandr_current(&q.stdout, output) {
                                        Some((got, got_hz))
                                            if got == monitor.orientation.apply(res)
                                                && got_hz.abs_diff(hz) <= 1 => {}
                                        Some((got, got_hz)) => {
                                            return ExecOutcome::new(
                                                ExecStatus::Failed,
                                                format!(
                                                    "xrandr read-back mismatch on {output}: wanted {res}@{hz}, got {got}@{got_hz}"
                                                ),
                                                attempted,
                                            )
                                        }
                                        None => {}
                                    }
                                }
                            }
                        }
                        return ExecOutcome::new(
                            ExecStatus::Applied,
                            format!(
                                "Display {output} set to {res} at {hz} Hz ({}) via {}",
                                monitor.orientation.label(),
                                argv[0]
                            ),
                            attempted,
                        );
                    }
                    Ok(out) => last = last_line(&out.stderr),
                    Err(e) => last = e,
                }
            }
            ExecOutcome::new(
                ExecStatus::Unavailable,
                format!(
                    "no display backend answered ({last}); on GNOME Wayland mode setting belongs to the compositor"
                ),
                attempted,
            )
        }
        Platform::Windows => {
            let orient = match monitor.orientation {
                Orientation::Landscape => 0,
                Orientation::Portrait => 1,
                Orientation::LandscapeFlipped => 2,
                Orientation::PortraitFlipped => 3,
            };
            let shown = monitor.orientation.apply(res);
            let script = windows_mode_script(shown.width, shown.height, hz, orient);
            let argv = powershell_argv(&script);
            let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
            match run_argv(runner, &mut attempted, &refs) {
                Ok(out) if out.success => match parse_windows_mode_result(&out.stdout) {
                    Some((0, w, h, got_hz, got_orient))
                        if w == shown.width
                            && h == shown.height
                            && got_hz.abs_diff(hz) <= 1
                            && got_orient == orient =>
                    {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!(
                                "Windows display set to {shown} at {hz} Hz ({}) via ChangeDisplaySettingsEx (read back)",
                                monitor.orientation.label()
                            ),
                            attempted,
                        )
                    }
                    Some((1, ..)) => ExecOutcome::new(
                        ExecStatus::Failed,
                        "Windows accepted the mode but requires a restart to apply it (DISP_CHANGE_RESTART)".into(),
                        attempted,
                    ),
                    Some((code, w, h, got_hz, _)) => ExecOutcome::new(
                        ExecStatus::Failed,
                        format!(
                            "ChangeDisplaySettingsEx returned {code}; current mode is {w}x{h}@{got_hz}, wanted {shown}@{hz}"
                        ),
                        attempted,
                    ),
                    None => ExecOutcome::new(
                        ExecStatus::Failed,
                        format!(
                            "Windows mode script gave no CRABBY_MODE result: {}",
                            last_line(&out.stdout)
                        ),
                        attempted,
                    ),
                },
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("PowerShell display script failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("powershell unavailable: {e}; display mode unchanged"),
                    attempted,
                ),
            }
        }
        Platform::MacOs => {
            // No stock CLI sets a mode; displayplacer (user-installed)
            // is the real bridge, probed by running it.
            let list = run_argv(runner, &mut attempted, &["displayplacer", "list"]);
            let (id, _) = match list {
                Ok(out) if out.success => match parse_displayplacer_list(&out.stdout) {
                    Some(pair) => pair,
                    None => {
                        return ExecOutcome::new(
                            ExecStatus::Failed,
                            "displayplacer list named no persistent screen id".into(),
                            attempted,
                        )
                    }
                },
                Ok(out) => {
                    return ExecOutcome::new(
                        ExecStatus::Failed,
                        format!("displayplacer list failed: {}", last_line(&out.stderr)),
                        attempted,
                    )
                }
                Err(_) => {
                    return ExecOutcome::new(
                        ExecStatus::Unavailable,
                        "macOS has no stock display-mode command and displayplacer is not installed; mode stored only".into(),
                        attempted,
                    )
                }
            };
            if !valid_output_name(&id) && !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
                return ExecOutcome::new(
                    ExecStatus::Refused,
                    "displayplacer screen id has an unsafe shape; nothing applied".into(),
                    attempted,
                );
            }
            let degree = monitor.orientation.degrees();
            let spec = format!(
                "id:{id} res:{}x{} hz:{hz} scaling:off origin:(0,0) degree:{degree}",
                res.width, res.height
            );
            match run_argv(runner, &mut attempted, &["displayplacer", &spec]) {
                Ok(out) if out.success => {
                    let back = run_argv(runner, &mut attempted, &["displayplacer", "list"])
                        .ok()
                        .filter(|o| o.success)
                        .and_then(|o| parse_displayplacer_list(&o.stdout))
                        .and_then(|(_, r)| r);
                    if back == Some(monitor.orientation.apply(res)) || back == Some(res) {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("macOS display set to {res} at {hz} Hz via displayplacer (read back)"),
                            attempted,
                        )
                    } else {
                        ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "displayplacer read-back mismatch: wanted {res}, got {}",
                                back.map(|r| r.to_string())
                                    .unwrap_or_else(|| "no answer".into())
                            ),
                            attempted,
                        )
                    }
                }
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("displayplacer failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("displayplacer unavailable: {e}; display mode unchanged"),
                    attempted,
                ),
            }
        }
        Platform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no display backend for this platform".into(),
            attempted,
        ),
    }
}

/// Apply UI scale. Windows: LogPixels registry (next sign-in, said
/// plainly). Linux/macOS: no stock per-user command that covers
/// the session honestly, so refuse instead of half-applying.
pub fn apply_display_scale_with(
    runner: Runner<'_>,
    platform: Platform,
    scale: Scale,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    if !scale.is_valid() {
        return ExecOutcome::new(
            ExecStatus::Refused,
            format!("invalid display scale {}%", scale.percent),
            attempted,
        );
    }
    match platform {
        Platform::Windows => {
            let log_pixels = (96 * u32::from(scale.percent) / 100).to_string();
            for (name, value) in [("LogPixels", log_pixels.as_str()), ("Win8DpiScaling", "1")] {
                match run_argv(
                    runner,
                    &mut attempted,
                    &[
                        "reg",
                        "add",
                        r"HKCU\Control Panel\Desktop",
                        "/v",
                        name,
                        "/t",
                        "REG_DWORD",
                        "/d",
                        value,
                        "/f",
                    ],
                ) {
                    Ok(out) if out.success => {}
                    Ok(out) => {
                        return ExecOutcome::new(
                            ExecStatus::Failed,
                            format!("reg add {name} failed: {}", last_line(&out.stderr)),
                            attempted,
                        )
                    }
                    Err(e) => {
                        return ExecOutcome::new(
                            ExecStatus::Unavailable,
                            format!("reg unavailable: {e}; display scale unchanged"),
                            attempted,
                        )
                    }
                }
            }
            ExecOutcome::new(
                ExecStatus::Applied,
                format!(
                    "Windows display scale {}% written (LogPixels {log_pixels}); takes effect at next sign-in",
                    scale.percent
                ),
                attempted,
            )
        }
        Platform::Linux => ExecOutcome::new(
            ExecStatus::Refused,
            "Linux session scale belongs to the compositor (no stock cross-desktop command); Crabby chrome scales itself".into(),
            attempted,
        ),
        Platform::MacOs => ExecOutcome::new(
            ExecStatus::Refused,
            "macOS scaled resolutions need displayplacer scaling modes per panel; not guessed here".into(),
            attempted,
        ),
        Platform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no display backend for this platform".into(),
            attempted,
        ),
    }
}

/// Apply brightness: Windows WMI, macOS `brightness` bridge when
/// installed, Linux sysfs stays with settings_backends (refused
/// here so there is exactly one Linux brightness writer).
pub fn apply_display_brightness_with(
    runner: Runner<'_>,
    platform: Platform,
    pct: u8,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    let pct = pct.min(100);
    match platform {
        Platform::Windows => {
            let script = format!(
                "(Get-WmiObject -Namespace root/WMI -Class WmiMonitorBrightnessMethods).WmiSetBrightness(1,{pct}); \
                 (Get-WmiObject -Namespace root/WMI -Class WmiMonitorBrightness).CurrentBrightness"
            );
            let argv = powershell_argv(&script);
            let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
            match run_argv(runner, &mut attempted, &refs) {
                Ok(out) if out.success => {
                    let back: Option<u8> = out
                        .stdout
                        .split_whitespace()
                        .last()
                        .and_then(|t| t.parse().ok());
                    if back == Some(pct) {
                        ExecOutcome::new(
                            ExecStatus::Applied,
                            format!("Windows brightness set to {pct}% via WMI (read back)"),
                            attempted,
                        )
                    } else {
                        ExecOutcome::new(
                            ExecStatus::Failed,
                            format!(
                                "WMI brightness read-back mismatch: wanted {pct}%, got {}",
                                back.map(|b| b.to_string()).unwrap_or_else(|| "no answer".into())
                            ),
                            attempted,
                        )
                    }
                }
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("WMI brightness failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!("powershell unavailable: {e}; brightness unchanged"),
                    attempted,
                ),
            }
        }
        Platform::MacOs => {
            let level = format!("{:.2}", f32::from(pct) / 100.0);
            match run_argv(runner, &mut attempted, &["brightness", &level]) {
                Ok(out) if out.success => ExecOutcome::new(
                    ExecStatus::Applied,
                    format!("macOS brightness set to {pct}% via the brightness tool"),
                    attempted,
                ),
                Ok(out) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!("brightness tool failed: {}", last_line(&out.stderr)),
                    attempted,
                ),
                Err(_) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    "macOS has no stock exact-brightness command and the brightness tool is not installed; preference stored only".into(),
                    attempted,
                ),
            }
        }
        Platform::Linux => ExecOutcome::new(
            ExecStatus::Refused,
            "Linux brightness is applied by the sysfs backend in settings_backends, not duplicated here".into(),
            attempted,
        ),
        Platform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no display backend for this platform".into(),
            attempted,
        ),
    }
}

/// GNOME night-light gsettings legs (schema
/// org.gnome.settings-daemon.plugins.color): temperature is
/// clamped to the schema range 1700..=4700 K, schedule maps to
/// schedule-automatic / schedule-from / schedule-to (hours).
/// Returns (key, value) pairs in apply order, enabled last.
pub fn night_light_gsettings(night_light: &NightLight) -> Vec<(&'static str, String)> {
    let temp = night_light.temperature_k.clamp(1700, 4700);
    let mut legs = vec![("night-light-temperature", format!("uint32 {temp}"))];
    match night_light.schedule {
        NightLightSchedule::Manual => {
            legs.push(("night-light-schedule-automatic", "false".into()));
        }
        NightLightSchedule::SunsetToSunrise => {
            legs.push(("night-light-schedule-automatic", "true".into()));
        }
        NightLightSchedule::Custom { start, end } => {
            legs.push(("night-light-schedule-automatic", "false".into()));
            legs.push((
                "night-light-schedule-from",
                format!("{:.4}", f64::from(start.min(1439)) / 60.0),
            ));
            legs.push((
                "night-light-schedule-to",
                format!("{:.4}", f64::from(end.min(1439)) / 60.0),
            ));
        }
    }
    legs.push((
        "night-light-enabled",
        if night_light.enabled { "true" } else { "false" }.into(),
    ));
    legs
}

/// Night light: real on Linux via GNOME gsettings (the same
/// host-leg pattern as fractional scaling); no documented stock
/// command on Windows/macOS, refused with the reason there.
pub fn apply_night_light_with(
    runner: Runner<'_>,
    platform: Platform,
    night_light: &NightLight,
) -> ExecOutcome {
    match platform {
        Platform::Linux => {
            let mut attempted = Vec::new();
            let mut failures = Vec::new();
            for (key, value) in night_light_gsettings(night_light) {
                match run_argv(
                    runner,
                    &mut attempted,
                    &[
                        "gsettings",
                        "set",
                        "org.gnome.settings-daemon.plugins.color",
                        key,
                        &value,
                    ],
                ) {
                    Ok(out) if out.success => {}
                    Ok(out) => failures.push(format!("{key}: {}", last_line(&out.stderr))),
                    Err(e) => failures.push(format!("{key}: {e}")),
                }
            }
            if failures.is_empty() {
                ExecOutcome::new(
                    ExecStatus::Applied,
                    format!(
                        "Night light {} via GNOME gsettings ({} K)",
                        if night_light.enabled { "on" } else { "off" },
                        night_light.temperature_k.clamp(1700, 4700)
                    ),
                    attempted,
                )
            } else {
                ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "Night light partially applied; failed legs: {}",
                        failures.join("; ")
                    ),
                    attempted,
                )
            }
        }
        Platform::Windows => ExecOutcome::new(
            ExecStatus::Refused,
            "Windows Night Light has no documented stock command; preference stored".into(),
            Vec::new(),
        ),
        Platform::MacOs => ExecOutcome::new(
            ExecStatus::Refused,
            "macOS Night Shift has no stock command; preference stored".into(),
            Vec::new(),
        ),
        Platform::Other => ExecOutcome::new(
            ExecStatus::Refused,
            "no display backend for this platform".into(),
            Vec::new(),
        ),
    }
}

/// Apply the primary monitor's mode (+ scale/brightness legs).
/// Partial success is named per leg, never rounded up.
pub fn apply_display_with(
    runner: Runner<'_>,
    platform: Platform,
    settings: &DisplaySettings,
) -> ExecOutcome {
    let Some(monitor) = settings.primary().or_else(|| settings.monitors.first()) else {
        return ExecOutcome::new(
            ExecStatus::Unavailable,
            "no display configured; nothing applied".into(),
            Vec::new(),
        );
    };
    let mut legs = vec![("mode", apply_display_mode_with(runner, platform, monitor))];
    legs.push((
        "scale",
        apply_display_scale_with(runner, platform, monitor.scale),
    ));
    if let Some(pct) = monitor.brightness_pct {
        legs.push((
            "brightness",
            apply_display_brightness_with(runner, platform, pct),
        ));
    }
    let applied = legs.iter().filter(|(_, o)| o.applied()).count();
    let attempted: Vec<Vec<String>> = legs.iter().flat_map(|(_, o)| o.attempted.clone()).collect();
    let detail = legs
        .iter()
        .map(|(name, o)| format!("{name}: {}", o.message))
        .collect::<Vec<_>>()
        .join("; ");
    let status = if applied == legs.len() {
        ExecStatus::Applied
    } else if applied == 0 {
        ExecStatus::Unavailable
    } else {
        ExecStatus::Failed
    };
    ExecOutcome::new(
        status,
        format!("Display {applied}/{} applied — {detail}", legs.len()),
        attempted,
    )
}

// ---------------------------------------------------------------------
// Host executor round 2: Display settings remainder -> host
// ---------------------------------------------------------------------
// Mode/scale/brightness already have executors; night light's
// Linux gsettings legs run here (its standalone executor is the
// same legs). This
// covers orientation, arrangement, fractional scaling, display
// sleep/lock, and names the HDR/VRR/color legs that have no stock
// writer. Linux: xrandr rotate/same-as/right-of with validated
// connector names, GNOME mutter fractional-scaling experimental
// feature, session idle-delay + screensaver lock. Windows/macOS:
// orientation/arrangement need display-config APIs with no stock
// command, so they are refused; sleep/lock use the documented
// user values. Monitor positions beyond mirror/extend ordering,
// ICC assignment, gamma/temperature, HDR peak and VRR are refused.

use crate::settings_backends::{valid_host_token, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

fn xrandr_rotate(orientation: Orientation) -> &'static str {
    match orientation {
        Orientation::Landscape => "normal",
        Orientation::Portrait => "left",
        Orientation::LandscapeFlipped => "inverted",
        Orientation::PortraitFlipped => "right",
    }
}

pub fn apply_display_extras_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &DisplaySettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            let primary = s.primary().or_else(|| s.monitors.first());
            for m in &s.monitors {
                if valid_host_token(&m.id.0) {
                    a.command(
                        runner,
                        &format!("orientation {}", m.id.0),
                        &[
                            "xrandr",
                            "--output",
                            &m.id.0,
                            "--rotate",
                            xrandr_rotate(m.orientation),
                        ],
                    );
                    if !m.enabled {
                        a.command(
                            runner,
                            &format!("disable {}", m.id.0),
                            &["xrandr", "--output", &m.id.0, "--off"],
                        );
                    }
                } else {
                    a.leg_refused(
                        &format!("monitor {}", m.id.0),
                        "connector name is not a safe token",
                    );
                }
            }
            match (s.arrangement, primary) {
                (ArrangementMode::Mirror, Some(p)) if s.monitors.len() > 1 => {
                    for m in s.monitors.iter().filter(|m| m.id != p.id && m.enabled) {
                        if valid_host_token(&m.id.0) && valid_host_token(&p.id.0) {
                            a.command(
                                runner,
                                &format!("mirror {} on {}", m.id.0, p.id.0),
                                &["xrandr", "--output", &m.id.0, "--same-as", &p.id.0],
                            );
                        }
                    }
                }
                (ArrangementMode::Extend, Some(p)) if s.monitors.len() > 1 => {
                    let mut prev = p.id.0.clone();
                    for m in s.monitors.iter().filter(|m| m.id != p.id && m.enabled) {
                        if valid_host_token(&m.id.0) && valid_host_token(&prev) {
                            a.command(
                                runner,
                                &format!("extend {} right of {prev}", m.id.0),
                                &["xrandr", "--output", &m.id.0, "--right-of", &prev],
                            );
                            prev = m.id.0.clone();
                        }
                    }
                    a.leg_refused("exact monitor positions",
                        "extend ordering is applied; exact x/y positions belong to the compositor layout, not xrandr guesses");
                }
                (ArrangementMode::PrimaryOnly, Some(p)) => {
                    for m in s.monitors.iter().filter(|m| m.id != p.id) {
                        if valid_host_token(&m.id.0) {
                            a.command(
                                runner,
                                &format!("primary-only: off {}", m.id.0),
                                &["xrandr", "--output", &m.id.0, "--off"],
                            );
                        }
                    }
                }
                _ => {}
            }
            let fractional = s.monitors.iter().any(|m| m.advanced.fractional_scaling);
            a.gsettings(
                runner,
                "fractional scaling (mutter experimental)",
                "org.gnome.mutter",
                "experimental-features",
                if fractional {
                    "['scale-monitor-framebuffer']"
                } else {
                    "@as []"
                },
            );
            a.gsettings(
                runner,
                "display sleep delay",
                "org.gnome.desktop.session",
                "idle-delay",
                &format!(
                    "uint32 {}",
                    u32::from(s.sleep_after_minutes).saturating_mul(60)
                ),
            );
            a.gsettings_bool(
                runner,
                "lock when displays sleep",
                "org.gnome.desktop.screensaver",
                "lock-enabled",
                s.lock_on_sleep,
            );
            for (key, value) in night_light_gsettings(&s.night_light) {
                a.gsettings(
                    runner,
                    &format!("night light {key}"),
                    "org.gnome.settings-daemon.plugins.color",
                    key,
                    &value,
                );
            }
        }
        OsKind::Windows => {
            let minutes = u32::from(s.sleep_after_minutes).to_string();
            a.command(
                runner,
                "monitor timeout (AC)",
                &["powercfg", "/change", "monitor-timeout-ac", &minutes],
            );
            a.command(
                runner,
                "monitor timeout (battery)",
                &["powercfg", "/change", "monitor-timeout-dc", &minutes],
            );
            a.leg_refused("orientation and arrangement",
                "Windows display topology needs the display-config API; no stock command, not guessing registry topology blobs");
            a.leg_refused("fractional scaling",
                "per-display scale is a display-config value with no stock command; apply_display_scale_with covers the primary leg it can");
            a.leg_refused("lock when displays sleep",
                "no documented stock value separates display-sleep lock from wake sign-in (Power settings)");
        }
        OsKind::MacOs => {
            a.defaults(
                runner,
                "screensaver idle time",
                "com.apple.screensaver",
                "idleTime",
                "-int",
                &(u32::from(s.sleep_after_minutes).saturating_mul(60)).to_string(),
            );
            a.defaults_bool(
                runner,
                "require password after sleep/screensaver",
                "com.apple.screensaver",
                "askForPassword",
                s.lock_on_sleep,
            );
            a.leg_refused(
                "orientation and arrangement",
                "macOS display topology has no stock command (displayplacer is not stock)",
            );
            a.leg_refused(
                "fractional scaling",
                "macOS scaled resolutions have no stock command",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "display extras",
                "no host display backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        a.leg_refused(
            "HDR mode/peak and SDR brightness",
            "no stock unprivileged HDR writer on any OS; panel capability is read-only here",
        );
        a.leg_refused(
            "variable refresh rate",
            "VRR is a compositor/driver mode with no stock settings writer",
        );
        a.leg_refused("color space, ICC profile, gamma and temperature",
            "ICC assignment belongs to colord/ColorSync profile stores; not writing profile blobs from Settings");
        if os != OsKind::Linux {
            a.leg_refused(
                "night light",
                "no documented stock command on this OS; preference stored",
            );
        }
    }
    a.finish("Display extras")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    fn two() -> DisplaySettings {
        let infos = vec![
            MonitorInfo {
                id: MonitorId::new("eDP-1"),
                connector: ConnectorKind::from_connector_name("eDP-1"),
                connected: true,
                display_name: None,
                manufacturer: None,
                modes: vec![DisplayMode::new(
                    Resolution::new(1920, 1080),
                    RefreshRate::from_hz(60),
                )],
                diagonal_inches: None,
            },
            MonitorInfo {
                id: MonitorId::new("HDMI-A-1"),
                connector: ConnectorKind::from_connector_name("HDMI-A-1"),
                connected: true,
                display_name: None,
                manufacturer: None,
                modes: vec![DisplayMode::new(
                    Resolution::new(2560, 1440),
                    RefreshRate::from_hz(144),
                )],
                diagonal_inches: None,
            },
        ];
        DisplaySettings::from_detected(&infos)
    }

    #[test]
    fn linux_orientation_arrangement_and_sleep() {
        let mut s = two();
        s.monitors[1].orientation = Orientation::Portrait;
        let probe = apply_display_extras_host_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(probe
            .attempted
            .iter()
            .any(|a| a.contains(&"left".to_string())));
        assert!(probe
            .attempted
            .iter()
            .any(|a| a.contains(&"--right-of".to_string())));
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            let refs: Vec<&str> = argv.iter().map(|x| x.as_str()).collect();
            mock = mock.on(&refs, CommandOutput::ok(""));
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock.on(
                    &["gsettings", "get", &argv[2], &argv[3]],
                    CommandOutput::ok(format!("{}\n", argv[4])),
                );
            }
        }
        let out = apply_display_extras_host_with(&mock, OsKind::Linux, &s);
        assert!(out.applied_legs >= 5, "{}", out.message);
        assert!(out.message.contains("HDR"), "{}", out.message);
    }

    #[test]
    fn windows_mac_other_display_honesty() {
        let s = two();
        let out = apply_display_extras_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "powercfg"));
        assert!(out.message.contains("orientation"), "{}", out.message);
        let out = apply_display_extras_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        let out = apply_display_extras_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(id: &str, modes: &[(u32, u32, u32)]) -> MonitorInfo {
        MonitorInfo {
            id: MonitorId::new(id),
            connector: ConnectorKind::from_connector_name(id),
            connected: true,
            display_name: None,
            manufacturer: None,
            modes: modes
                .iter()
                .enumerate()
                .map(|(i, &(w, h, hz))| {
                    let mut m = DisplayMode::new(Resolution::new(w, h), RefreshRate::from_hz(hz));
                    m.preferred = i == 0;
                    m
                })
                .collect(),
            diagonal_inches: None,
        }
    }

    fn two_monitors() -> (DisplaySettings, Vec<MonitorInfo>) {
        let infos = vec![
            info("eDP-1", &[(1920, 1080, 60), (1280, 720, 60)]),
            info("HDMI-A-1", &[(2560, 1440, 144), (1920, 1080, 60)]),
        ];
        let settings = DisplaySettings::from_detected(&infos);
        (settings, infos)
    }

    #[test]
    fn resolution_parse_and_names() {
        assert_eq!(
            Resolution::parse("1920x1080"),
            Some(Resolution::new(1920, 1080))
        );
        assert_eq!(Resolution::parse("garbage"), None);
        assert_eq!(Resolution::new(3840, 2160).friendly_name(), Some("4K UHD"));
        assert!(Resolution::new(1920, 1080).is_valid());
        assert!(!Resolution::new(10, 10).is_valid());
    }

    #[test]
    fn refresh_rate_labels() {
        assert_eq!(RefreshRate::from_hz(60).label(), "60 Hz");
        assert_eq!(RefreshRate { millihz: 59940 }.label(), "59.94 Hz");
        assert_eq!(RefreshRate { millihz: 143_856 }.label(), "143.856 Hz");
        assert!(RefreshRate::from_hz(144).is_valid());
        assert!(!RefreshRate { millihz: 1 }.is_valid());
    }

    #[test]
    fn scale_recommendation_and_clamp() {
        assert_eq!(Scale::new(10).percent, 50);
        assert_eq!(Scale::new(999).percent, 300);
        // 4K on a 14" laptop is high-DPI; 1080p on 24" is not.
        assert_eq!(
            Scale::recommended(Resolution::new(3840, 2160), Some(14.0)).percent,
            200
        );
        assert_eq!(
            Scale::recommended(Resolution::new(1920, 1080), Some(24.0)).percent,
            100
        );
        assert_eq!(
            Scale::recommended(Resolution::new(1920, 1080), None).percent,
            100
        );
    }

    #[test]
    fn orientation_rotation() {
        let r = Resolution::new(1920, 1080);
        assert_eq!(Orientation::Portrait.apply(r), Resolution::new(1080, 1920));
        assert_eq!(Orientation::LandscapeFlipped.apply(r), r);
        assert_eq!(
            Orientation::from_name("portrait-flipped"),
            Some(Orientation::PortraitFlipped)
        );
    }

    #[test]
    fn from_detected_lays_out_side_by_side() {
        let (settings, infos) = two_monitors();
        assert_eq!(settings.monitors.len(), 2);
        assert!(settings.monitors[0].primary);
        assert_eq!(settings.monitors[1].position_x, 1920);
        settings.validate(&infos).unwrap();
        let bounds = settings.desktop_bounds().unwrap();
        assert_eq!(bounds, (0, 0, 1920 + 2560, 1440));
    }

    #[test]
    fn validation_catches_problems() {
        let (mut settings, infos) = two_monitors();
        settings.monitors[1].position_x = 100; // overlaps primary
        assert!(matches!(
            settings.validate(&infos),
            Err(DisplayError::OverlappingDisplays(..))
        ));

        let (mut settings, infos) = two_monitors();
        settings.monitors[1].primary = true;
        assert_eq!(
            settings.validate(&infos),
            Err(DisplayError::MultiplePrimaries)
        );

        let (mut settings, infos) = two_monitors();
        settings.monitors[0].mode.resolution = Resolution::new(800, 600);
        assert!(matches!(
            settings.validate(&infos),
            Err(DisplayError::UnsupportedMode(..))
        ));

        let (mut settings, infos) = two_monitors();
        settings.monitors[0].hdr.mode = HdrMode::Auto; // panel flag false
        assert!(matches!(
            settings.validate(&infos),
            Err(DisplayError::HdrNotSupported(..))
        ));

        let (mut settings, infos) = two_monitors();
        settings.arrangement = ArrangementMode::Mirror; // 1080p vs 1440p
        assert_eq!(
            settings.validate(&infos),
            Err(DisplayError::MirrorResolutionMismatch)
        );

        let (mut settings, infos) = two_monitors();
        settings.monitors[0].scale = Scale { percent: 125 };
        settings.monitors[0].advanced.fractional_scaling = false;
        assert!(matches!(
            settings.validate(&infos),
            Err(DisplayError::FractionalScaleNotAllowed(..))
        ));
    }

    #[test]
    fn night_light_schedule_wraps_midnight() {
        let nl = NightLight {
            enabled: true,
            temperature_k: 3000,
            schedule: NightLightSchedule::Custom {
                start: 21 * 60,
                end: 7 * 60,
            },
        };
        assert!(nl.is_active_at(22 * 60, None, None));
        assert!(nl.is_active_at(6 * 60, None, None));
        assert!(!nl.is_active_at(12 * 60, None, None));
        let sunset = NightLight {
            schedule: NightLightSchedule::SunsetToSunrise,
            ..nl
        };
        assert!(sunset.is_active_at(20 * 60, Some(19 * 60), Some(6 * 60)));
        assert!(!sunset.is_active_at(20 * 60, None, None)); // no location, no claim
        assert!((NightLight::from_strength(0.0)) == 6500);
        assert!((NightLight::from_strength(1.0)) == 1000);
    }

    #[test]
    fn config_round_trip() {
        let (mut settings, _infos) = two_monitors();
        settings.night_light = NightLight {
            enabled: true,
            temperature_k: 3200,
            schedule: NightLightSchedule::Custom {
                start: 20 * 60 + 30,
                end: 6 * 60 + 45,
            },
        };
        settings.monitors[1].orientation = Orientation::Portrait;
        settings.monitors[1].position_x = 1920;
        settings.monitors[1].scale = Scale::new(125);
        settings.monitors[1].hdr.panel_supports_hdr = true;
        settings.monitors[1].hdr.mode = HdrMode::Auto;
        settings.monitors[1].color.space = ColorSpace::DisplayP3;
        settings.monitors[1].brightness_pct = Some(80);
        let text = settings.to_config_string();
        let parsed = DisplaySettings::from_config_str(&text).unwrap();
        assert_eq!(parsed, settings);
        // Serialising the parsed copy is a fixed point.
        assert_eq!(parsed.to_config_string(), text);
    }

    #[test]
    fn config_parse_errors_and_forward_compat() {
        // Unknown keys are ignored.
        let ok = DisplaySettings::from_config_str(
            "future_key=whatever\nmonitor.eDP-1.primary=true\nmonitor.eDP-1.unknown_field=3\n",
        )
        .unwrap();
        assert_eq!(ok.monitors.len(), 1);
        // Malformed known values report the line.
        let bad =
            DisplaySettings::from_config_str("arrangement=extend\nsleep_after_minutes=soon\n");
        assert!(matches!(bad, Err(DisplayError::ParseError { line: 2, .. })));
        assert!(DisplaySettings::from_config_str("no equals here").is_err());
    }

    #[test]
    fn drm_sysfs_parsing() {
        assert_eq!(
            connector_name_from_sysfs("card0-HDMI-A-1").as_deref(),
            Some("HDMI-A-1")
        );
        assert_eq!(
            connector_name_from_sysfs("card1-eDP-1").as_deref(),
            Some("eDP-1")
        );
        assert_eq!(connector_name_from_sysfs("card0"), None);
        assert_eq!(connector_name_from_sysfs("version"), None);
        assert_eq!(connector_name_from_sysfs("card0-Writeback-1"), None);

        let modes = parse_drm_modes("2560x1440\n1920x1080\n1920x1080\njunk\n1280x720\n");
        assert_eq!(modes.len(), 3);
        assert!(modes[0].preferred);
        assert_eq!(modes[0].resolution, Resolution::new(2560, 1440));
    }

    #[test]
    fn edid_decoding() {
        let mut edid = vec![0u8; 128];
        edid[..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        // "DEL": D=4, E=5, L=12 -> bits (4<<10)|(5<<5)|12
        let bits: u16 = (4 << 10) | (5 << 5) | 12;
        edid[8..10].copy_from_slice(&bits.to_be_bytes());
        // Name descriptor at offset 54.
        edid[54 + 3] = 0xFC;
        let name = b"DELL U2723QE\n";
        edid[54 + 5..54 + 5 + name.len()].copy_from_slice(name);
        assert_eq!(edid_manufacturer(&edid).as_deref(), Some("DEL"));
        assert_eq!(edid_monitor_name(&edid).as_deref(), Some("DELL U2723QE"));
        assert_eq!(edid_manufacturer(&[0u8; 128]), None);
        assert_eq!(edid_manufacturer(&[]), None);
    }

    #[test]
    fn drm_and_backlight_readout_from_fake_sysfs() {
        let root = std::env::temp_dir().join(format!("crabby-display-test-{}", std::process::id()));
        let conn = root.join("drm").join("card0-HDMI-A-1");
        std::fs::create_dir_all(&conn).unwrap();
        std::fs::write(conn.join("status"), "connected\n").unwrap();
        std::fs::write(conn.join("modes"), "1920x1080\n1280x720\n").unwrap();
        std::fs::create_dir_all(root.join("drm").join("card0")).unwrap();
        let bl = root.join("backlight").join("intel_backlight");
        std::fs::create_dir_all(&bl).unwrap();
        std::fs::write(bl.join("brightness"), "500\n").unwrap();
        std::fs::write(bl.join("max_brightness"), "1000\n").unwrap();

        let monitors = read_drm_monitors(&root.join("drm"));
        assert_eq!(monitors.len(), 1);
        assert!(monitors[0].connected);
        assert_eq!(monitors[0].connector, ConnectorKind::Hdmi);
        assert_eq!(monitors[0].modes.len(), 2);

        let lights = read_backlights(&root.join("backlight"));
        assert_eq!(lights.len(), 1);
        assert_eq!(lights[0].percent(), 50);

        // Missing roots are empty, not errors.
        assert!(read_drm_monitors(&root.join("nope")).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn platform_capabilities_are_honest() {
        let win = backend_capabilities(Platform::Windows);
        assert!(matches!(win.apply_mode, Support::Supported));
        let mac = backend_capabilities(Platform::MacOs);
        assert!(matches!(mac.enumerate_monitors, Support::ReadOnly(_)));
        assert!(matches!(mac.apply_mode, Support::NotImplemented(_)));
        assert!(matches!(win.enumerate_monitors, Support::ReadOnly(_)));
        assert!(matches!(win.brightness, Support::Supported));
        let linux = backend_capabilities(Platform::Linux);
        assert!(matches!(linux.enumerate_monitors, Support::ReadOnly(_)));
        assert!(matches!(linux.apply_mode, Support::Supported));
        // Linux night light is real (GNOME gsettings); HDR and
        // Windows night light stay refused (no stock command).
        assert!(matches!(linux.night_light, Support::Supported));
        assert!(matches!(linux.hdr, Support::NotImplemented(_)));
        assert!(matches!(win.night_light, Support::NotImplemented(_)));
    }

    #[test]
    fn agent_actions_permissions_and_audit() {
        let (mut settings, infos) = two_monitors();
        let action = DisplayAction::SetScale {
            monitor: MonitorId::new("HDMI-A-1"),
            scale: Scale::new(125),
        };
        // Without permission: denied, model untouched.
        let before = settings.clone();
        assert_eq!(
            apply_action(&mut settings, &infos, &action, &[], "agent", 1),
            Err(DisplayError::PermissionDenied(
                AgentPermission::ModifyDisplay
            ))
        );
        assert_eq!(settings, before);
        // With permission: applied to model, audit entry produced.
        let entry = apply_action(
            &mut settings,
            &infos,
            &action,
            &[AgentPermission::ModifyDisplay],
            "agent",
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(entry.outcome, AuditOutcome::ModelOnly);
        assert!(entry.action.contains("125%"));
        assert!(entry.to_log_line().contains("actor=\"agent\""));
        assert_eq!(settings.monitors[1].scale.percent, 125);

        // Invalid change (unsupported resolution) rolls back fully.
        let bad = DisplayAction::SetResolution {
            monitor: MonitorId::new("eDP-1"),
            resolution: Resolution::new(800, 600),
        };
        let before = settings.clone();
        assert!(apply_action(
            &mut settings,
            &infos,
            &bad,
            &[AgentPermission::ModifyDisplay],
            "agent",
            2,
        )
        .is_err());
        assert_eq!(settings, before);
        assert!(bad.requires_confirmation());
        assert!(!action.requires_confirmation());

        // Unknown monitor and primary switching.
        let primary = DisplayAction::SetPrimary {
            monitor: MonitorId::new("HDMI-A-1"),
        };
        apply_action(
            &mut settings,
            &infos,
            &primary,
            &[AgentPermission::ModifyArrangement],
            "agent",
            3,
        )
        .unwrap();
        assert_eq!(settings.primary().unwrap().id, MonitorId::new("HDMI-A-1"));
    }

    #[test]
    fn logical_size_accounts_for_scale_and_rotation() {
        let mut m = MonitorSettings::new(
            MonitorId::new("DP-1"),
            DisplayMode::new(Resolution::new(3840, 2160), RefreshRate::from_hz(60)),
        );
        m.scale = Scale::new(200);
        assert_eq!(m.logical_size(), (1920, 1080));
        m.orientation = Orientation::Portrait;
        assert_eq!(m.logical_size(), (1080, 1920));
    }

    #[test]
    fn monitor_id_sanitised_for_config_keys() {
        assert_eq!(MonitorId::new("HDMI.A 1").0, "HDMI-A-1");
        assert_eq!(MonitorId::new("  ").0, "display");
    }
}

#[cfg(test)]
mod exec_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    fn monitor() -> MonitorSettings {
        let mut m = MonitorSettings::new(
            MonitorId::new("HDMI-A-1"),
            DisplayMode::new(Resolution::new(1920, 1080), RefreshRate::from_hz(60)),
        );
        m.primary = true;
        m
    }

    #[test]
    fn parsers_xrandr_displayplacer_windows() {
        let text = "HDMI-A-1 connected primary 1920x1080+0+0\n   1920x1080     60.00*+  59.94\n   1280x720      60.00\nDP-1 disconnected\n";
        assert_eq!(
            parse_xrandr_current(text, "HDMI-A-1"),
            Some((Resolution::new(1920, 1080), 60))
        );
        assert_eq!(parse_xrandr_current(text, "DP-1"), None);
        let list = "Persistent screen id: 37D8832A-2D66-02CA-B9F7-8F30A301B230\nResolution: 2560x1440\nHz: 60\n";
        let (id, res) = parse_displayplacer_list(list).unwrap();
        assert!(id.starts_with("37D8832A"));
        assert_eq!(res, Some(Resolution::new(2560, 1440)));
        assert_eq!(
            parse_windows_mode_result("noise\nCRABBY_MODE 0 1920x1080@60 0\n"),
            Some((0, 1920, 1080, 60, 0))
        );
        assert_eq!(parse_windows_mode_result("nothing"), None);
        // Template interpolates integers only.
        let script = windows_mode_script(1920, 1080, 60, 0);
        assert!(script.contains("$dm.dmPelsWidth = 1920"));
        assert!(script.contains("ChangeDisplaySettingsEx"));
    }

    #[test]
    fn linux_mode_xrandr_read_back_and_fallback() {
        let runner = MockRunner::new()
            .on(
                &[
                    "xrandr",
                    "--output",
                    "HDMI-A-1",
                    "--mode",
                    "1920x1080",
                    "--rate",
                    "60",
                    "--rotate",
                    "normal",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &["xrandr", "--query"],
                CommandOutput::ok("HDMI-A-1 connected 1920x1080+0+0\n   1920x1080 60.00*+\n"),
            );
        let out = apply_display_mode_with(&runner, Platform::Linux, &monitor());
        assert!(out.applied(), "{}", out.message);
        // xrandr absent, wlr-randr answers.
        let runner = MockRunner::new().on(
            &[
                "wlr-randr",
                "--output",
                "HDMI-A-1",
                "--mode",
                "1920x1080@60",
                "--transform",
                "normal",
            ],
            CommandOutput::ok(""),
        );
        assert!(apply_display_mode_with(&runner, Platform::Linux, &monitor()).applied());
        // Neither: Unavailable, GNOME Wayland named.
        let out = apply_display_mode_with(&MockRunner::new(), Platform::Linux, &monitor());
        assert_eq!(out.status, ExecStatus::Unavailable);
        assert!(out.message.contains("GNOME Wayland"));
    }

    #[test]
    fn windows_mode_scale_brightness() {
        let script = windows_mode_script(1920, 1080, 60, 0);
        let runner = MockRunner::new().on(
            &[
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &script,
            ],
            CommandOutput::ok("CRABBY_MODE 0 1920x1080@60 0\n"),
        );
        let out = apply_display_mode_with(&runner, Platform::Windows, &monitor());
        assert!(out.applied(), "{}", out.message);
        // Restart-required is Failed, not applied.
        let runner = MockRunner::new().on(
            &[
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &script,
            ],
            CommandOutput::ok("CRABBY_MODE 1 1920x1080@60 0\n"),
        );
        assert_eq!(
            apply_display_mode_with(&runner, Platform::Windows, &monitor()).status,
            ExecStatus::Failed
        );
        let runner = MockRunner::new()
            .on(
                &[
                    "reg",
                    "add",
                    r"HKCU\Control Panel\Desktop",
                    "/v",
                    "LogPixels",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "120",
                    "/f",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "reg",
                    "add",
                    r"HKCU\Control Panel\Desktop",
                    "/v",
                    "Win8DpiScaling",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "1",
                    "/f",
                ],
                CommandOutput::ok(""),
            );
        let out = apply_display_scale_with(&runner, Platform::Windows, Scale::new(125));
        assert!(out.applied() && out.message.contains("next sign-in"));
    }

    #[test]
    fn macos_bridges_and_honest_refusals() {
        // No displayplacer: Unavailable with the stock-CLI truth.
        let out = apply_display_mode_with(&MockRunner::new(), Platform::MacOs, &monitor());
        assert_eq!(out.status, ExecStatus::Unavailable);
        assert!(out.message.contains("displayplacer is not installed"));
        let list = "Persistent screen id: ABC-123\nResolution: 1920x1080\n";
        let runner = MockRunner::new()
            .on(&["displayplacer", "list"], CommandOutput::ok(list))
            .on(
                &[
                    "displayplacer",
                    "id:ABC-123 res:1920x1080 hz:60 scaling:off origin:(0,0) degree:0",
                ],
                CommandOutput::ok(""),
            );
        let out = apply_display_mode_with(&runner, Platform::MacOs, &monitor());
        assert!(out.applied(), "{}", out.message);
        assert_eq!(
            apply_display_brightness_with(&MockRunner::new(), Platform::MacOs, 70).status,
            ExecStatus::Unavailable
        );
        let runner = MockRunner::new().on(&["brightness", "0.70"], CommandOutput::ok(""));
        assert!(apply_display_brightness_with(&runner, Platform::MacOs, 70).applied());
        for platform in [Platform::Windows, Platform::MacOs] {
            assert_eq!(
                apply_night_light_with(&MockRunner::new(), platform, &NightLight::default()).status,
                ExecStatus::Refused
            );
        }
        // Linux night light is real: GNOME gsettings legs, with
        // temperature clamped to the schema range.
        let nl = NightLight {
            enabled: true,
            temperature_k: 6500,
            schedule: NightLightSchedule::Custom {
                start: 20 * 60 + 30,
                end: 6 * 60,
            },
        };
        let legs = night_light_gsettings(&nl);
        assert_eq!(legs[0].1, "uint32 4700");
        assert!(legs
            .iter()
            .any(|(k, v)| *k == "night-light-schedule-from" && v == "20.5000"));
        assert_eq!(legs.last().unwrap().0, "night-light-enabled");
        let mut runner = MockRunner::new();
        for (key, value) in &legs {
            runner = runner.on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.settings-daemon.plugins.color",
                    key,
                    value,
                ],
                CommandOutput::ok(""),
            );
        }
        let out = apply_night_light_with(&runner, Platform::Linux, &nl);
        assert!(out.applied(), "{}", out.message);
        // No gsettings: failed legs named, never claimed applied.
        let out = apply_night_light_with(&MockRunner::new(), Platform::Linux, &nl);
        assert_eq!(out.status, ExecStatus::Failed);
        assert_eq!(
            apply_display_scale_with(&MockRunner::new(), Platform::Linux, Scale::new(125)).status,
            ExecStatus::Refused
        );
    }
    #[test]
    fn scale_presets_steps_and_dpi() {
        assert_eq!(Scale::PRESETS, [100, 125, 150, 175, 200]);
        assert!(Scale::STEPS.iter().all(|&p| (50..=300).contains(&p)));
        for (pct, dpi) in [(100, 96), (125, 120), (150, 144), (175, 168), (200, 192)] {
            assert_eq!(Scale::new(pct).dpi(), dpi);
            assert!(Scale::new(pct).is_preset());
        }
        assert_eq!(Scale::new(137).snapped().percent, 125);
        assert_eq!(Scale::new(138).snapped().percent, 150);
        assert_eq!(Scale::new(163).nearest_preset().percent, 175);
        assert_eq!(Scale::from_factor(1.25).unwrap().percent, 125);
        assert_eq!(Scale::from_factor(1.5).unwrap().percent, 150);
        for bad in [f64::NAN, f64::INFINITY, 0.0, -1.0, 0.25, 4.0] {
            assert_eq!(Scale::from_factor(bad), None, "{bad}");
        }
        // Hostile stored percent: geometry clamps, validity reports.
        let hostile = Scale { percent: 0 };
        assert!(!hostile.is_valid());
        assert_eq!(hostile.effective_percent(), 50);
        assert_eq!(hostile.logical_size_from_physical(1920), 3840);
        let hostile = Scale { percent: 65_535 };
        assert_eq!(hostile.effective_percent(), 300);
        assert_eq!(hostile.logical_size_from_physical(1920), 640);
        // Recommended: 175% tier exists; absurd diagonals ignored.
        assert_eq!(
            Scale::recommended(Resolution::new(2560, 1440), Some(14.0)).percent,
            175
        );
        assert_eq!(
            Scale::recommended(Resolution::new(3840, 2160), Some(f64::NAN)).percent,
            100
        );
        assert_eq!(
            Scale::recommended(Resolution::new(3840, 2160), Some(10_000.0)).percent,
            100
        );
    }

    #[test]
    fn scale_rounding_is_edge_exact_at_every_preset() {
        for pct in Scale::PRESETS {
            let scale = Scale::new(pct);
            // Round trip physical->logical->physical within 1px,
            // and logical sizes of common panels are exact.
            for physical in [1i64, 3, 100, 1366, 1920, 2560, 3840] {
                let logical = scale.logical_from_physical(physical);
                let back = scale.physical_from_logical(logical);
                assert!(
                    (back - physical).abs() <= 1,
                    "{pct}% {physical}->{logical}->{back}"
                );
            }
            // Adjacent windows sharing a logical edge share the
            // physical edge (edge conversion, not origin+size).
            let mon = {
                let mut m = MonitorSettings::new(
                    MonitorId::new("DP-1"),
                    DisplayMode::new(Resolution::new(3840, 2160), RefreshRate::from_hz(60)),
                );
                m.scale = scale;
                m
            };
            let a = WindowRect::new(0, 0, 333, 200);
            let b = WindowRect::new(333, 0, 333, 200);
            let pa = DisplaySettings::window_physical_rect(a, &mon);
            let pb = DisplaySettings::window_physical_rect(b, &mon);
            assert_eq!(pa.x + pa.width as i32, pb.x, "{pct}% shared edge");
            // Inverse conversion recovers the logical rect.
            let back = DisplaySettings::window_logical_rect(pa, &mon);
            assert!((back.x - a.x).abs() <= 1 && (back.width as i64 - 333).abs() <= 1);
        }
        // Known logical sizes.
        assert_eq!(Scale::new(125).logical_size_from_physical(1920), 1536);
        assert_eq!(Scale::new(150).logical_size_from_physical(3840), 2560);
        assert_eq!(Scale::new(175).logical_size_from_physical(2560), 1463);
        assert_eq!(Scale::new(200).logical_size_from_physical(3840), 1920);
        // Non-zero never collapses to zero.
        assert_eq!(Scale::new(300).logical_size_from_physical(1), 1);
        assert_eq!(Scale::new(50).physical_size_from_logical(1), 1);
        assert_eq!(Scale::new(125).logical_size_from_physical(0), 0);
    }

    fn mixed_dpi_settings() -> DisplaySettings {
        // Laptop 4K at 200% (logical 1920x1080) + external
        // 1440p at 100% to its right.
        let mut laptop = MonitorSettings::new(
            MonitorId::new("eDP-1"),
            DisplayMode::new(Resolution::new(3840, 2160), RefreshRate::from_hz(60)),
        );
        laptop.primary = true;
        laptop.scale = Scale::new(200);
        let mut external = MonitorSettings::new(
            MonitorId::new("HDMI-A-1"),
            DisplayMode::new(Resolution::new(2560, 1440), RefreshRate::from_hz(60)),
        );
        external.position_x = 1920;
        DisplaySettings {
            monitors: vec![laptop, external],
            ..DisplaySettings::default()
        }
    }

    #[test]
    fn mixed_dpi_window_ownership_and_moves() {
        let settings = mixed_dpi_settings();
        assert_eq!(settings.monitors[0].logical_size(), (1920, 1080));
        // Mostly on the external monitor -> belongs there.
        let rect = WindowRect::new(1800, 100, 800, 600);
        assert_eq!(settings.monitor_for_window(rect).unwrap().id.0, "HDMI-A-1");
        // Stranded (monitor unplugged): nearest centre wins.
        let stranded = WindowRect::new(9000, 9000, 800, 600);
        assert_eq!(
            settings.monitor_for_window(stranded).unwrap().id.0,
            "HDMI-A-1"
        );
        // Move preserves logical size + relative position.
        let from = &settings.monitors[0];
        let to = &settings.monitors[1];
        let centred = WindowRect::new(560, 240, 800, 600);
        let moved = DisplaySettings::move_window_between(centred, from, to);
        assert_eq!((moved.width, moved.height), (800, 600));
        assert_eq!(moved.x, 1920 + (2560 - 800) / 2);
        assert_eq!(moved.y, (1440 - 600) / 2);
        // Physical size doubles on the 200% panel, same logical.
        let on_laptop = DisplaySettings::window_physical_rect(centred, from);
        assert_eq!((on_laptop.width, on_laptop.height), (1600, 1200));
        let on_external = DisplaySettings::window_physical_rect(moved, to);
        assert_eq!((on_external.width, on_external.height), (800, 600));
        // Clamp: partially off-screen pulls fully inside;
        // oversized pins top-left (title bar reachable).
        let clamped =
            DisplaySettings::clamp_window_to_monitor(WindowRect::new(-500, 900, 800, 600), from);
        assert_eq!((clamped.x, clamped.y), (0, 480));
        let huge =
            DisplaySettings::clamp_window_to_monitor(WindowRect::new(300, 300, 4000, 3000), from);
        assert_eq!((huge.x, huge.y), (0, 0));
        // Scale-change suggested rect: logical preserved.
        let rescaled = rescale_physical_rect(
            WindowRect::new(0, 0, 1600, 1200),
            Scale::new(200),
            Scale::new(125),
        );
        assert_eq!((rescaled.width, rescaled.height), (1000, 750));
    }

    #[test]
    fn hostile_display_config_is_bounded() {
        // Duplicate keys: refused outright (proof27 stricter
        // semantics supersede first-wins on merge).
        assert!(DisplaySettings::from_config_str(
            "monitor.DP-1.scale_percent=125\nmonitor.DP-1.scale_percent=300\n",
        )
        .is_err());
        // BOM tolerated.
        let parsed = DisplaySettings::from_config_str("\u{feff}arrangement=mirror\n").unwrap();
        assert_eq!(parsed.arrangement, ArrangementMode::Mirror);
        // Huge positions are refused at parse (proof27 range
        // check supersedes clamp-then-validate on merge).
        assert!(DisplaySettings::from_config_str(
            "monitor.DP-1.primary=true\nmonitor.DP-1.position_x=99999999999\n",
        )
        .is_err());
        // Non-canonical monitor id (would sanitise-collide).
        assert!(DisplaySettings::from_config_str("monitor.HDMI A 1.enabled=true\n").is_err());
        assert!(DisplaySettings::from_config_str("monitor..enabled=true\n").is_err());
        // NaN gamma refused; monitor flood refused.
        assert!(DisplaySettings::from_config_str("monitor.DP-1.gamma=NaN\n").is_err());
        let mut flood = String::new();
        for i in 0..(MAX_MONITORS + 1) {
            flood.push_str(&format!("monitor.DP-{i}.enabled=true\n"));
        }
        assert!(DisplaySettings::from_config_str(&flood).is_err());
        // Hostile scale in file: refused at parse (proof27
        // range check; Scale::MIN_PERCENT is 50).
        assert!(DisplaySettings::from_config_str("monitor.DP-1.scale_percent=0\n").is_err());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_resolution_canonical_and_valid() {
        assert_eq!(
            Resolution::parse("1920x1080"),
            Some(Resolution::new(1920, 1080))
        );
        for bad in [
            "0x0",
            "319x200",
            "16385x1080",
            "+1920x1080",
            "01920x1080",
            "1920 x 1080",
            "1920X1080",
            "1920x1080 junk",
        ] {
            assert_eq!(Resolution::parse(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_refresh_from_hz_no_overflow() {
        assert_eq!(RefreshRate::from_hz(60).millihz, 60000);
        assert!(!RefreshRate::from_hz(u32::MAX).is_valid());
        assert_eq!(RefreshRate::from_hz(u32::MAX).millihz, u32::MAX);
    }
    #[test]
    fn proof11_xrandr_rate_exact_and_unambiguous() {
        let ok = "HDMI-A-1 connected\n   1920x1080     60.00*+  59.94\n";
        assert_eq!(
            parse_xrandr_current(ok, "HDMI-A-1"),
            Some((Resolution::new(1920, 1080), 60))
        );
        for rate in [
            "NaN*", "inf*", "-60.00*", "0.00*", "1e3*", "1001.00*", "60.00**",
        ] {
            let text = format!("HDMI-A-1 connected\n   1920x1080     {rate}\n");
            assert_eq!(parse_xrandr_current(&text, "HDMI-A-1"), None, "{rate}");
        }
        let dup = "HDMI-A-1 connected\n   1920x1080     60.00*\nHDMI-A-1 connected\n   1280x720     60.00*\n";
        assert_eq!(
            parse_xrandr_current(dup, "HDMI-A-1"),
            None,
            "duplicate output section"
        );
        let two = "HDMI-A-1 connected\n   1920x1080     60.00*  59.94*\n";
        assert_eq!(
            parse_xrandr_current(two, "HDMI-A-1"),
            None,
            "two current rates"
        );
    }
    #[test]
    fn proof11_windows_mode_exact() {
        assert_eq!(
            parse_windows_mode_result("CRABBY_MODE 0 1920x1080@60 0"),
            Some((0, 1920, 1080, 60, 0))
        );
        for bad in [
            "CRABBY_MODE 0 1920x1080@60 0 extra",
            "CRABBY_MODE 0 1920x1080@60 4",
            "CRABBY_MODE 0 1920x1080@0 0",
            "CRABBY_MODE 0 1920x1080@1001 0",
            "CRABBY_MODE +0 1920x1080@60 0",
            "CRABBY_MODEJUNK 0 1920x1080@60 0",
            "CRABBY_MODE 0 1920x1080@60 0\nCRABBY_MODE 0 1280x720@60 0",
        ] {
            assert_eq!(parse_windows_mode_result(bad), None, "{bad}");
        }
    }
    #[test]
    fn proof11_edid_name_needs_header_and_clean_descriptor() {
        let mut edid = vec![0u8; 128];
        edid[54 + 3] = 0xFC;
        edid[54 + 5..54 + 10].copy_from_slice(b"DELL\n");
        assert_eq!(
            edid_monitor_name(&edid),
            None,
            "name decoded without EDID header"
        );
        edid[..8].copy_from_slice(&[0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0]);
        assert_eq!(edid_monitor_name(&edid).as_deref(), Some("DELL"));
        let mut ctrl = edid.clone();
        ctrl[54 + 5] = 0x1b;
        assert_eq!(edid_monitor_name(&ctrl), None, "control char in name");
        let mut dup = edid.clone();
        dup[72 + 3] = 0xFC;
        dup[72 + 5..72 + 10].copy_from_slice(b"EVIL\n");
        assert_eq!(
            edid_monitor_name(&dup),
            None,
            "conflicting name descriptors"
        );
    }
    #[test]
    fn proof11_drm_modes_bounded_and_valid() {
        let mut text = String::from("0x0\n99999x99999\n");
        for i in 0..2000 {
            text.push_str(&format!("{}x{}\n", 320 + i, 200 + i));
        }
        let modes = parse_drm_modes(&text);
        assert!(modes.len() <= 256, "unbounded modes {}", modes.len());
        assert!(modes.iter().all(|m| m.resolution.is_valid()));
        assert!(modes[0].preferred);
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    fn infos() -> Vec<MonitorInfo> {
        ["eDP-1", "HDMI-A-1"]
            .iter()
            .map(|id| MonitorInfo {
                id: MonitorId::new(id),
                connector: ConnectorKind::from_connector_name(id),
                connected: true,
                display_name: None,
                manufacturer: None,
                modes: vec![DisplayMode::new(
                    Resolution::new(1920, 1080),
                    RefreshRate::from_hz(60),
                )],
                diagonal_inches: None,
            })
            .collect()
    }

    #[test]
    fn proof26_forged_monitor_position_refused_not_overflowing() {
        let infos = infos();
        let mut settings = DisplaySettings::from_detected(&infos);
        settings.monitors[1].position_x = i32::MAX;
        assert!(
            settings.validate(&infos).is_err(),
            "validate accepted/panicked on an i32::MAX monitor position"
        );
        // Geometry helpers must not overflow on forged state either.
        assert!(settings.desktop_bounds().is_some());
        settings.monitors[1].position_x = i32::MIN;
        settings.monitors[1].position_y = i32::MAX;
        assert!(settings.validate(&infos).is_err());
        assert!(settings.desktop_bounds().is_some());
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;

    #[test]
    fn proof27_config_duplicate_keys_refused_not_last_wins() {
        // A duplicated lock_on_sleep must not flip the first
        // value silently; same for per-monitor fields.
        let dup = DisplaySettings::from_config_str(
            "lock_on_sleep=true\nlock_on_sleep=false\nmonitor.eDP-1.primary=true\n",
        );
        assert!(dup.is_err(), "duplicate lock_on_sleep accepted: {dup:?}");
        let dup_monitor = DisplaySettings::from_config_str(
            "monitor.eDP-1.primary=true\nmonitor.eDP-1.primary=false\n",
        );
        assert!(
            dup_monitor.is_err(),
            "duplicate monitor field accepted: {dup_monitor:?}"
        );
    }

    #[test]
    fn proof27_config_out_of_range_numbers_refused_not_laundered() {
        // i64 -> i32 wrap: 4294967297 used to become position 1.
        for text in [
            "monitor.eDP-1.primary=true\nmonitor.eDP-1.position_x=4294967297\n",
            "monitor.eDP-1.primary=true\nmonitor.eDP-1.position_y=-4294967297\n",
            // Negative / absurd sleep timeouts clamped to a
            // plausible value instead of refusing.
            "sleep_after_minutes=-5\nmonitor.eDP-1.primary=true\n",
            "sleep_after_minutes=99999\nmonitor.eDP-1.primary=true\n",
            // Non-finite / out-of-range gamma accepted.
            "monitor.eDP-1.primary=true\nmonitor.eDP-1.gamma=NaN\n",
            "monitor.eDP-1.primary=true\nmonitor.eDP-1.gamma=inf\n",
            "monitor.eDP-1.primary=true\nmonitor.eDP-1.gamma=99\n",
            // Brightness past 100 clamped to 255/100-ish.
            "monitor.eDP-1.primary=true\nmonitor.eDP-1.brightness_percent=999\n",
            "monitor.eDP-1.primary=true\nmonitor.eDP-1.brightness_percent=-1\n",
            // Night-light minute past a day clamped to 1439.
            "night_light.schedule=custom\nnight_light.start_minute=9999\nmonitor.eDP-1.primary=true\n",
        ] {
            let parsed = DisplaySettings::from_config_str(text);
            assert!(parsed.is_err(), "laundered config accepted: {text:?} -> {parsed:?}");
        }
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    #[test]
    fn proof28_config_unknown_monitor_field_creates_no_phantom() {
        // Unknown top-level keys are ignored without side
        // effects; an unknown monitor field must not manufacture
        // an enabled monitor, and an empty monitor id must not
        // sanitise into a real one.
        let parsed = DisplaySettings::from_config_str("monitor.FOO.bogus=1\n").unwrap();
        assert!(
            parsed.monitors.is_empty(),
            "phantom monitor: {:?}",
            parsed.monitors
        );
        let parsed = DisplaySettings::from_config_str("monitor.HDMI-A-1.enabeld=false\n").unwrap();
        assert!(
            parsed.monitors.is_empty(),
            "typo created monitor: {:?}",
            parsed.monitors
        );
        assert!(
            DisplaySettings::from_config_str("monitor..enabled=true\n").is_err(),
            "empty monitor id accepted"
        );
        // Empty/control ICC profile is not a profile.
        assert!(
            DisplaySettings::from_config_str("monitor.eDP-1.icc_profile=\n").is_err(),
            "empty icc_profile accepted"
        );
        // Custom night-light schedule without both bounds must
        // not silently invent 21:00-07:00.
        assert!(
            DisplaySettings::from_config_str("night_light.schedule=custom\n").is_err(),
            "custom schedule without bounds accepted"
        );
        assert!(
            DisplaySettings::from_config_str(
                "night_light.schedule=custom\nnight_light.start_minute=1200\n"
            )
            .is_err(),
            "custom schedule with one bound accepted"
        );
    }

    #[test]
    fn proof28_validate_rejects_disconnected_or_unknown_enabled_monitor() {
        let mut m = MonitorSettings::new(
            MonitorId::new("HDMI-A-1"),
            DisplayMode::new(Resolution::new(1920, 1080), RefreshRate::from_hz(60)),
        );
        m.primary = true;
        let settings = DisplaySettings {
            monitors: vec![m],
            ..Default::default()
        };
        // No enumeration supplied: unknown, not a failure.
        assert!(settings.validate(&[]).is_ok());
        let disconnected = MonitorInfo {
            id: MonitorId::new("HDMI-A-1"),
            connector: ConnectorKind::Hdmi,
            connected: false,
            display_name: None,
            manufacturer: None,
            modes: vec![DisplayMode::new(
                Resolution::new(1920, 1080),
                RefreshRate::from_hz(60),
            )],
            diagonal_inches: None,
        };
        assert!(
            settings.validate(&[disconnected]).is_err(),
            "disconnected primary validated ready"
        );
        let other = MonitorInfo {
            id: MonitorId::new("DP-1"),
            connector: ConnectorKind::DisplayPort,
            connected: true,
            display_name: None,
            manufacturer: None,
            modes: vec![DisplayMode::new(
                Resolution::new(1920, 1080),
                RefreshRate::from_hz(60),
            )],
            diagonal_inches: None,
        };
        assert!(
            settings.validate(&[other]).is_err(),
            "unknown enabled monitor validated ready"
        );
    }

    #[test]
    fn proof28_displayplacer_empty_screen_id_refused() {
        assert_eq!(
            parse_displayplacer_list("Persistent screen id: \nResolution: 1920x1080\n"),
            None,
            "empty persistent screen id accepted"
        );
    }
}

#[cfg(test)]
mod settings_display_transition_tests {
    use super::*;

    #[test]
    fn settings_display_transitions_bounded_hostile() {
        // Modes: canonical exact parse, no invented refresh.
        let mode = DisplayMode::parse("1920x1080@59.94").unwrap();
        assert_eq!(mode.refresh.millihz, 59_940);
        assert!(mode.is_valid());
        for bad in [
            "1920x1080",
            "1920x1080@60.0000",
            "1920x1080@060",
            "1920x1080@-60",
            "1920x1080@1e2",
            "0x1080@60",
            "1920x1080@9",
            "1920x1080@1001",
        ] {
            assert_eq!(DisplayMode::parse(bad), None, "{bad}");
        }
        assert_eq!(RefreshRate::parse_hz("144").unwrap().millihz, 144_000);
        assert_eq!(RefreshRate::parse_hz("59.940").unwrap().millihz, 59_940);

        // Mode selection refuses unsupported, picks best refresh.
        let info = MonitorInfo {
            id: MonitorId::new("DP-1"),
            connector: ConnectorKind::DisplayPort,
            connected: true,
            display_name: None,
            manufacturer: None,
            modes: vec![
                DisplayMode::parse("1920x1080@60").unwrap(),
                DisplayMode::parse("1920x1080@144").unwrap(),
                DisplayMode::parse("2560x1440@60").unwrap(),
            ],
            diagonal_inches: None,
        };
        assert_eq!(
            info.select_mode(Resolution::new(1920, 1080), None)
                .unwrap()
                .refresh
                .millihz,
            144_000
        );
        assert!(info
            .select_mode(Resolution::new(1920, 1080), Some(RefreshRate::from_hz(75)))
            .is_none());
        assert!(info.select_mode(Resolution::new(800, 600), None).is_none());

        // Scaling: refuse, never clamp; fractional gate; steps saturate.
        assert_eq!(Scale::parse_percent("125%").unwrap().percent, 125);
        for bad in ["0", "49", "301", "0125", "12.5", "-100", ""] {
            assert_eq!(Scale::parse_percent(bad), None, "{bad}");
        }
        assert!(Scale::transition_to(125, false).is_none());
        assert_eq!(Scale::transition_to(125, true).unwrap().percent, 125);
        assert_eq!(Scale::new(100).step_up().percent, 125);
        assert_eq!(Scale::new(110).step_down().percent, 100);
        assert_eq!(Scale::new(300).step_up().percent, 300);
        assert_eq!(Scale::new(50).step_down().percent, 50);

        // HDR: unsupported panel and out-of-range refused whole.
        let hdr = HdrSettings::default();
        assert!(hdr.transition(HdrMode::Auto, 600, 40).is_none());
        let hdr = HdrSettings {
            panel_supports_hdr: true,
            ..hdr
        };
        let on = hdr.transition(HdrMode::Auto, 1000, 40).unwrap();
        assert_eq!(on.sdr_white_nits(), Some(400));
        assert!(hdr.transition(HdrMode::Auto, 99, 40).is_none());
        assert!(hdr.transition(HdrMode::Auto, 1000, 101).is_none());
        assert_eq!(hdr.sdr_white_nits(), None);

        // Night light: checked strength, invalid minutes, full-day pin.
        assert_eq!(NightLight::from_strength_checked(0.5), Some(3750));
        assert_eq!(NightLight::from_strength_checked(f64::NAN), None);
        assert_eq!(NightLight::from_strength_checked(1.5), None);
        assert_eq!(NightLight::from_strength(f64::INFINITY), NightLight::MAX_K);
        let all_day = NightLight::transition(
            true,
            3000,
            NightLightSchedule::Custom {
                start: 21 * 60,
                end: 21 * 60,
            },
        )
        .unwrap();
        assert!(all_day.is_active_at(12 * 60, None, None));
        assert!(!all_day.is_active_at(1440, None, None));
        assert!(NightLight::transition(true, 999, NightLightSchedule::Manual).is_none());
        assert!(NightLight::transition(
            true,
            3000,
            NightLightSchedule::Custom {
                start: 0,
                end: 1440
            }
        )
        .is_none());

        // Hostile bounds: config flood, id flood, log/config injection.
        let flood = "x=1\n".repeat(MAX_CONFIG_LINES + 1);
        assert!(DisplaySettings::from_config_str(&flood).is_err());
        assert!(DisplaySettings::from_config_str(&"x".repeat(MAX_CONFIG_BYTES + 1)).is_err());
        assert_eq!(MonitorId::new(&"A".repeat(10_000)).0.len(), 64);
        let mut settings = DisplaySettings::default();
        let mut mon = MonitorSettings::new(MonitorId::new("DP-1"), mode);
        mon.primary = true;
        mon.color.icc_profile = Some("a.icc\nmonitor.DP-1.primary=false".to_string());
        settings.monitors.push(mon);
        let text = settings.to_config_string();
        assert!(!text.contains("a.icc\nmonitor"));
        let entry = AuditEntry {
            timestamp_unix: 1,
            actor: "evil\nforged=1".to_string(),
            action: "x".to_string(),
            permission: AgentPermission::ReadDisplay,
            outcome: AuditOutcome::ModelOnly,
            detail: None,
        };
        assert_eq!(entry.to_log_line().lines().count(), 1);

        // Too many monitors refused before overlap work.
        let mut many = DisplaySettings::default();
        for i in 0..=MAX_MONITORS {
            let mut m = MonitorSettings::new(MonitorId::new(&format!("DP-{i}")), mode);
            m.primary = i == 0;
            many.monitors.push(m);
        }
        assert!(matches!(
            many.validate(&[]),
            Err(DisplayError::TooManyMonitors(_))
        ));
    }

    #[test]
    fn settings_display_bound_escape_scan_tie_schedules() {
        let mode = DisplayMode::parse("1920x1080@60").unwrap();
        let info_with = |id: MonitorId, modes: Vec<DisplayMode>| MonitorInfo {
            id,
            connector: ConnectorKind::DisplayPort,
            connected: true,
            display_name: None,
            manufacturer: None,
            modes,
            diagonal_inches: None,
        };
        let one_monitor = |id: MonitorId, enabled: bool| {
            let mut settings = DisplaySettings::default();
            let mut mon = MonitorSettings::new(id, mode);
            mon.primary = true;
            mon.enabled = enabled;
            settings.monitors.push(mon);
            settings
        };

        // Identity: long ids differing only past the canonical
        // bound stay distinct; strict construction refuses.
        let long_a = MonitorId::new(&format!("{}A", "D".repeat(100)));
        let long_b = MonitorId::new(&format!("{}B", "D".repeat(100)));
        assert_ne!(long_a, long_b);
        assert!(long_a.is_canonical() && long_a.0.len() <= MonitorId::MAX_CHARS);
        assert_eq!(MonitorId::try_new("DP-1"), Some(MonitorId::new("DP-1")));
        assert_eq!(MonitorId::try_new(&"D".repeat(65)), None);
        assert_eq!(MonitorId::try_new("DP.1"), None);
        assert_eq!(MonitorId::try_new(""), None);

        // Serialisation refuses forged id / overlong icc whole:
        // no injected keys, no truncated profile, disclosed.
        let mut settings = one_monitor(
            MonitorId("DP-1\nmonitor.EVIL.primary=true".to_string()),
            true,
        );
        let text = settings.to_config_string();
        assert!(!text.contains("EVIL"), "{text}");
        assert!(text.contains("refused monitor with non-canonical id"));
        settings = one_monitor(MonitorId::new("DP-1"), true);
        settings.monitors[0].color.icc_profile =
            Some(format!("{}.icc", "a".repeat(MAX_ICC_PROFILE_CHARS)));
        let text = settings.to_config_string();
        assert!(text.contains("icc_profile refused"), "{text}");
        assert!(!text.contains(&"a".repeat(64)));
        assert!(settings.validate(&[]).is_err());
        settings.monitors[0].color.icc_profile = Some("ok.icc".to_string());
        assert!(settings
            .to_config_string()
            .contains("monitor.DP-1.icc_profile=ok.icc"));
        assert!(settings.validate(&[]).is_ok());

        // Enumeration caps agree at cap-1/cap/cap+1 for modes:
        // over-cap refused whole by every query and validate,
        // enabled or disabled; at-cap tail mode is supported.
        for count in [
            MAX_MODES_PER_MONITOR - 1,
            MAX_MODES_PER_MONITOR,
            MAX_MODES_PER_MONITOR + 1,
        ] {
            let mut modes = vec![DisplayMode::parse("1280x720@60").unwrap(); count - 1];
            modes.push(mode);
            let info = info_with(MonitorId::new("DP-1"), modes);
            let over = count > MAX_MODES_PER_MONITOR;
            assert_eq!(info.supports_mode(mode), !over, "count {count}");
            assert_eq!(
                info.select_mode(Resolution::new(1920, 1080), None)
                    .is_some(),
                !over,
                "count {count}"
            );
            assert_eq!(info.preferred_mode().is_some(), !over, "count {count}");
            assert_eq!(
                info.best_refresh_at(Resolution::new(1920, 1080)).is_some(),
                !over,
                "count {count}"
            );
            for enabled in [true, false] {
                let mut settings = one_monitor(MonitorId::new("DP-1"), enabled);
                if !enabled {
                    // Keep a primary enabled monitor beside it.
                    let mut primary = MonitorSettings::new(MonitorId::new("DP-2"), mode);
                    primary.primary = true;
                    settings.monitors[0].primary = false;
                    settings.monitors.push(primary);
                }
                let infos = vec![info.clone(), info_with(MonitorId::new("DP-2"), vec![mode])];
                let result = settings.validate(&infos);
                if over {
                    assert!(
                        matches!(result, Err(DisplayError::TooManyEnumeratedModes(_, _))),
                        "count {count} enabled {enabled}: {result:?}"
                    );
                } else {
                    assert!(
                        result.is_ok(),
                        "count {count} enabled {enabled}: {result:?}"
                    );
                }
            }
        }

        // Enumeration cap for monitors: at-cap tail monitor is
        // known; cap+1 enumeration refused whole by name.
        for count in [MAX_ENUMERATED_MONITORS, MAX_ENUMERATED_MONITORS + 1] {
            let mut infos: Vec<MonitorInfo> = (0..count - 1)
                .map(|i| info_with(MonitorId::new(&format!("DP-{i}")), vec![mode]))
                .collect();
            infos.push(info_with(MonitorId::new("TAIL-1"), vec![mode]));
            let settings = one_monitor(MonitorId::new("TAIL-1"), true);
            let result = settings.validate(&infos);
            if count > MAX_ENUMERATED_MONITORS {
                assert!(
                    matches!(result, Err(DisplayError::TooManyEnumeratedMonitors(_))),
                    "{result:?}"
                );
            } else {
                assert!(result.is_ok(), "{result:?}");
            }
        }
        // Duplicate enumerated identity is ambiguous, not first-wins.
        let dup = vec![
            info_with(MonitorId::new("DP-1"), vec![mode]),
            info_with(MonitorId::new("DP-1"), vec![mode]),
        ];
        assert!(matches!(
            one_monitor(MonitorId::new("DP-1"), true).validate(&dup),
            Err(DisplayError::DuplicateMonitor(_))
        ));

        // Tie: progressive preferred beats later interlaced at
        // the same resolution/refresh; first wins exact ties.
        let mut interlaced = mode;
        interlaced.interlaced = true;
        let mut preferred = mode;
        preferred.preferred = true;
        let info = info_with(MonitorId::new("DP-1"), vec![preferred, interlaced]);
        assert_eq!(
            info.select_mode(Resolution::new(1920, 1080), None),
            Some(preferred)
        );
        let info = info_with(MonitorId::new("DP-1"), vec![interlaced, mode]);
        assert_eq!(
            info.select_mode(Resolution::new(1920, 1080), None),
            Some(mode)
        );

        // Audit: every caller field quoted/bounded, no forged
        // fields, distinct long values stay distinct.
        let entry = AuditEntry {
            timestamp_unix: 1,
            actor: "x permission=ReadDisplay outcome=AppliedByBackend".to_string(),
            action: "a".repeat(100_000),
            permission: AgentPermission::ReadDisplay,
            outcome: AuditOutcome::ModelOnly,
            detail: Some("d".repeat(100_000)),
        };
        let line = entry.to_log_line();
        assert_eq!(line.lines().count(), 1);
        assert!(line.len() < 4096, "{}", line.len());
        assert!(line.contains("actor=\"x permission=ReadDisplay"));
        let other = AuditEntry {
            action: format!("{}b", "a".repeat(100_000)),
            ..entry.clone()
        };
        assert_ne!(line, other.to_log_line());

        // Schedules pinned per kind: custom equal is full-day,
        // sunset == sunrise makes no claim.
        let sunset =
            NightLight::transition(true, 3000, NightLightSchedule::SunsetToSunrise).unwrap();
        assert!(!sunset.is_active_at(12 * 60, Some(19 * 60), Some(19 * 60)));
        assert!(sunset.is_active_at(20 * 60, Some(19 * 60), Some(6 * 60)));
        assert!(!sunset.is_active_at(12 * 60, Some(1440), Some(6 * 60)));

        // Parse bounds before trim: padded flood refused,
        // surrounding whitespace within bound tolerated,
        // internal padding refused.
        assert_eq!(RefreshRate::parse_hz(&" ".repeat(100_000)), None);
        assert_eq!(DisplayMode::parse(&" ".repeat(100_000)), None);
        assert_eq!(Scale::parse_percent(&" ".repeat(100_000)), None);
        assert_eq!(Resolution::parse(&" ".repeat(100_000)), None);
        assert_eq!(RefreshRate::parse_hz(" 60 ").unwrap().millihz, 60_000);
        assert_eq!(RefreshRate::parse_hz("6 0"), None);
        assert_eq!(HdrMode::from_name(&" ".repeat(100_000)), None);
        assert_eq!(HdrMode::from_name(" auto "), Some(HdrMode::Auto));
    }

    #[test]
    fn settings_display_enumeration_label_config_reparse() {
        let mode = DisplayMode::parse("1920x1080@60").unwrap();
        let info_with = |id: MonitorId, connected: bool, modes: Vec<DisplayMode>| MonitorInfo {
            id,
            connector: ConnectorKind::DisplayPort,
            connected,
            display_name: None,
            manufacturer: None,
            modes,
            diagonal_inches: None,
        };

        // Defaults never invent a mode: over-cap, invalid,
        // empty, duplicate, and non-canonical enumerations are
        // skipped; a valid neighbour still gets defaults.
        let over_cap = info_with(
            MonitorId::new("DP-1"),
            true,
            vec![mode; MAX_MODES_PER_MONITOR + 1],
        );
        assert!(DisplaySettings::from_detected(&[over_cap])
            .monitors
            .is_empty());
        let invalid = info_with(
            MonitorId::new("DP-1"),
            true,
            vec![DisplayMode::new(
                Resolution::new(10, 10),
                RefreshRate::from_hz(60),
            )],
        );
        assert!(DisplaySettings::from_detected(&[invalid])
            .monitors
            .is_empty());
        let empty = info_with(MonitorId::new("DP-1"), true, Vec::new());
        assert!(DisplaySettings::from_detected(&[empty]).monitors.is_empty());
        let dup_invalid_first = vec![
            info_with(MonitorId::new("DP-1"), true, Vec::new()),
            info_with(MonitorId::new("DP-1"), true, vec![mode]),
            info_with(MonitorId::new("DP-2"), true, vec![mode]),
        ];
        let defaults = DisplaySettings::from_detected(&dup_invalid_first);
        assert_eq!(defaults.monitors.len(), 1);
        assert_eq!(defaults.monitors[0].id, MonitorId::new("DP-2"));
        let forged = info_with(MonitorId("DP-1\nEVIL".to_string()), true, vec![mode]);
        assert!(DisplaySettings::from_detected(&[forged])
            .monitors
            .is_empty());

        // Enumeration cap pinned at cap-1/cap/cap+1 for
        // defaults: a disconnected prefix within the cap does
        // not hide the connected tail; over the cap the whole
        // enumeration is refused, agreeing with validate.
        for disconnected in [
            MAX_ENUMERATED_MONITORS - 2,
            MAX_ENUMERATED_MONITORS - 1,
            MAX_ENUMERATED_MONITORS,
        ] {
            let mut infos: Vec<MonitorInfo> = (0..disconnected)
                .map(|i| info_with(MonitorId::new(&format!("DP-{i}")), false, vec![mode]))
                .collect();
            infos.push(info_with(MonitorId::new("TAIL-1"), true, vec![mode]));
            let defaults = DisplaySettings::from_detected(&infos);
            if disconnected < MAX_ENUMERATED_MONITORS {
                assert_eq!(defaults.monitors.len(), 1, "disconnected {disconnected}");
                assert_eq!(defaults.monitors[0].id, MonitorId::new("TAIL-1"));
            } else {
                assert!(defaults.monitors.is_empty(), "disconnected {disconnected}");
            }
        }

        // Preferred: flagged interlaced is the hardware fact;
        // unflagged fallback prefers progressive.
        let mut interlaced = mode;
        interlaced.interlaced = true;
        let mut flagged = interlaced;
        flagged.preferred = true;
        let info = info_with(MonitorId::new("DP-1"), true, vec![mode, flagged]);
        assert_eq!(info.preferred_mode(), Some(flagged));
        let info = info_with(MonitorId::new("DP-1"), true, vec![interlaced, mode]);
        assert_eq!(info.preferred_mode(), Some(mode));

        // Validate refuses an over-cap enumeration even when
        // no setting matches that monitor.
        let mut settings = DisplaySettings::default();
        let mut mon = MonitorSettings::new(MonitorId::new("DP-1"), mode);
        mon.primary = true;
        settings.monitors.push(mon);
        let infos = vec![
            info_with(MonitorId::new("DP-1"), true, vec![mode]),
            info_with(
                MonitorId::new("DP-9"),
                false,
                vec![mode; MAX_MODES_PER_MONITOR + 1],
            ),
        ];
        assert!(matches!(
            settings.validate(&infos),
            Err(DisplayError::TooManyEnumeratedModes(_, _))
        ));

        // Label: benign exact; hostile name bounded, one
        // line, no bidi/control, distinct long names distinct.
        let mut info = info_with(MonitorId::new("DP-1"), true, vec![mode]);
        info.display_name = Some("DELL U2723QE".to_string());
        assert_eq!(info.label(), "DELL U2723QE (DP-1)");
        info.display_name = Some(format!("{}\u{202e}evil\nforged", "A".repeat(100_000)));
        let label = info.label();
        assert_eq!(label.lines().count(), 1);
        assert!(label.len() < 256, "{}", label.len());
        assert!(!label.contains('\u{202e}'));
        let mut other = info.clone();
        other.display_name = Some(format!("{}B", "A".repeat(100_000)));
        assert_ne!(label, other.label());
        info.display_name = Some("\n\u{202e}".to_string());
        assert_eq!(info.label(), "DisplayPort (DP-1)");
        // Forged ids sharing a long prefix render distinctly.
        let forged_a = MonitorId(format!("{}A", "D".repeat(100)));
        let forged_b = MonitorId(format!("{}B", "D".repeat(100)));
        assert_ne!(forged_a.to_string(), forged_b.to_string());
        assert!(forged_a.to_string().len() < 256);
        // Short-id canonicalisation merges, disclosed pin.
        assert_eq!(MonitorId::new("DP.1"), MonitorId::new("DP-1"));
        assert_eq!(MonitorId::new(""), MonitorId::new("display"));

        // Config: bounded count, duplicates refused, forged
        // fields refused per field, output always re-parses.
        let mut many = DisplaySettings::default();
        for i in 0..100_000 {
            many.monitors.push(MonitorSettings::new(
                MonitorId::new(&format!("DP-{i}")),
                mode,
            ));
        }
        let text = many.to_config_string();
        assert!(text.len() < MAX_CONFIG_BYTES, "{}", text.len());
        assert!(text.contains("excess monitors"));
        assert!(DisplaySettings::from_config_str(&text).is_ok());

        let mut forged = DisplaySettings::default();
        forged.sleep_after_minutes = u16::MAX;
        forged.night_light.temperature_k = 0;
        forged.night_light.schedule = NightLightSchedule::Custom {
            start: 1440,
            end: 60,
        };
        let mut mon = MonitorSettings::new(MonitorId::new("DP-1"), mode);
        mon.primary = true;
        mon.mode.resolution = Resolution::new(10, 10);
        mon.mode.refresh = RefreshRate { millihz: 1 };
        mon.scale = Scale { percent: 0 };
        mon.position_x = i32::MAX;
        mon.brightness_pct = Some(255);
        mon.color.temperature_k = Some(0);
        mon.color.gamma = Some(f32::NAN);
        mon.color.icc_profile = Some("🖥".repeat(MAX_ICC_PROFILE_CHARS));
        mon.hdr.peak_nits = 0;
        mon.hdr.sdr_brightness_pct = 255;
        mon.advanced.color_depth_bits = 7;
        mon.advanced.overscan_pct = 255;
        forged.monitors.push(mon.clone());
        forged.monitors.push(mon);
        let text = forged.to_config_string();
        assert!(!text.contains("gamma=NaN"), "{text}");
        assert!(!text.contains("scale_percent=0"), "{text}");
        assert!(text.contains("refused duplicate monitor DP-1"), "{text}");
        assert!(text.contains("icc_profile refused"), "{text}");
        let parsed = DisplaySettings::from_config_str(&text).unwrap();
        assert_eq!(parsed.monitors.len(), 1);
        // Re-serialising the re-parse is stable and re-parses.
        let text2 = parsed.to_config_string();
        assert!(DisplaySettings::from_config_str(&text2).is_ok());

        // Benign config still round-trips exactly.
        let settings = DisplaySettings::from_detected(&[
            info_with(MonitorId::new("eDP-1"), true, vec![mode]),
            info_with(
                MonitorId::new("HDMI-A-1"),
                true,
                vec![DisplayMode::parse("2560x1440@144").unwrap()],
            ),
        ]);
        let text = settings.to_config_string();
        assert_eq!(
            DisplaySettings::from_config_str(&text)
                .unwrap()
                .to_config_string(),
            text
        );
    }
    #[test]
    fn settings_display_serialised_bound_debug_icc_bidi_position_notes() {
        let mode = DisplayMode::parse("1920x1080@60").unwrap();
        let mon = |id: MonitorId| MonitorSettings::new(id, mode);

        // Serialised bound after refusal filtering: refused
        // entries never consume slots or hide a valid tail,
        // and the excess count is exact.
        let mut settings = DisplaySettings::default();
        for i in 0..MAX_MONITORS {
            settings
                .monitors
                .push(mon(MonitorId(format!("bad id {i}"))));
        }
        let mut valid = mon(MonitorId::new("DP-9"));
        valid.primary = true;
        settings.monitors.push(valid);
        let text = settings.to_config_string();
        assert!(text.contains("monitor.DP-9.primary=true"), "{text}");
        assert!(
            text.contains(&format!(
                "refused monitor with non-canonical id: {MAX_MONITORS} monitor(s)"
            )),
            "{text}"
        );
        assert!(!text.contains("excess monitors"), "{text}");
        assert_eq!(
            DisplaySettings::from_config_str(&text)
                .unwrap()
                .monitors
                .len(),
            1
        );

        let mut settings = DisplaySettings::default();
        for _ in 0..MAX_MONITORS {
            settings.monitors.push(mon(MonitorId::new("DP-1")));
        }
        settings.monitors.push(mon(MonitorId::new("DP-9")));
        let text = settings.to_config_string();
        assert!(text.contains("monitor.DP-1.primary=false"), "{text}");
        assert!(text.contains("monitor.DP-9.primary=false"), "{text}");
        assert!(text.contains("refused duplicate monitor DP-1"), "{text}");
        assert!(!text.contains("more duplicate monitors"), "{text}");
        assert!(!text.contains("excess monitors"), "{text}");
        assert_eq!(
            DisplaySettings::from_config_str(&text)
                .unwrap()
                .monitors
                .len(),
            2
        );

        // Exact excess: refused prefix does not inflate it.
        let mut settings = DisplaySettings::default();
        for i in 0..5 {
            settings
                .monitors
                .push(mon(MonitorId(format!("bad id {i}"))));
        }
        for i in 0..MAX_MONITORS + 8 {
            settings
                .monitors
                .push(mon(MonitorId::new(&format!("DP-{i}"))));
        }
        let text = settings.to_config_string();
        assert!(text.contains("refused 8 excess monitors"), "{text}");
        assert_eq!(
            DisplaySettings::from_config_str(&text)
                .unwrap()
                .monitors
                .len(),
            MAX_MONITORS
        );

        // Warnings: tail warning reported, flood bounded
        // with exact dropped count.
        let mut settings = DisplaySettings::default();
        for i in 0..MAX_MONITORS {
            settings
                .monitors
                .push(mon(MonitorId::new(&format!("DP-{i}"))));
        }
        let mut tail = mon(MonitorId::new("DP-TAIL"));
        tail.hdr.mode = HdrMode::AlwaysOn;
        settings.monitors.push(tail);
        assert!(
            settings
                .warnings()
                .iter()
                .any(|w| w.contains("DP-TAIL") && w.contains("HDR always-on")),
            "{:?}",
            settings.warnings()
        );
        let mut flood = DisplaySettings::default();
        for i in 0..1000 {
            let mut m = mon(MonitorId::new(&format!("DP-{i}")));
            m.hdr.mode = HdrMode::AlwaysOn;
            flood.monitors.push(m);
        }
        let warnings = flood.warnings();
        assert_eq!(warnings.len(), MAX_MONITORS * 4 + 1);
        assert!(
            warnings.last().unwrap().contains(&format!(
                "{} more display warnings",
                1000 - MAX_MONITORS * 4
            )),
            "{:?}",
            warnings.last()
        );

        // Bounded Debug for every string/list-bearing type.
        let mut info = MonitorInfo {
            id: MonitorId::new("DP-1"),
            connector: ConnectorKind::DisplayPort,
            connected: true,
            display_name: Some(format!("{}\u{202e}evil", "A".repeat(100_000))),
            manufacturer: Some("B".repeat(100_000)),
            modes: vec![mode; 100_000],
            diagonal_inches: None,
        };
        let debug = format!("{info:?}");
        assert!(debug.len() < 4096, "{}", debug.len());
        assert!(!debug.contains('\u{202e}'));
        assert!(debug.contains("modes_len: 100000"), "{debug}");
        let mut other = info.clone();
        other.display_name = Some(format!("{}C", "A".repeat(100_000)));
        assert_ne!(debug, format!("{other:?}"));
        info.display_name = Some("DELL U2723QE".to_string());
        info.manufacturer = Some("DEL".to_string());
        info.modes = vec![mode];
        assert!(format!("{info:?}").contains("DELL U2723QE"));

        let mut settings = DisplaySettings::default();
        let mut forged = mon(MonitorId("x".repeat(100_000)));
        forged.color.icc_profile = Some("y".repeat(100_000));
        settings.monitors.push(forged);
        let debug = format!("{settings:?}");
        assert!(debug.len() < 4096, "{}", debug.len());
        assert!(format!("{:?}", settings.monitors[0]).len() < 4096);
        assert!(format!("{:?}", settings.monitors[0].color).len() < 1024);
        let mut many = DisplaySettings::default();
        for i in 0..100_000 {
            many.monitors.push(mon(MonitorId::new(&format!("DP-{i}"))));
        }
        let debug = format!("{many:?}");
        assert!(debug.len() < 32_768, "{}", debug.len());
        assert!(debug.contains("monitors_len: 100000"), "{debug}");

        // ICC format/bidi refused by validate, parser, and
        // serialiser alike; benign profile still round-trips.
        for bad in ["a\u{202e}b.icc", "a\u{200b}b.icc", "a\u{2066}b.icc"] {
            let mut settings = DisplaySettings::default();
            let mut m = mon(MonitorId::new("DP-1"));
            m.primary = true;
            m.color.icc_profile = Some(bad.to_string());
            settings.monitors.push(m);
            assert!(settings.validate(&[]).is_err(), "{bad:?}");
            let text = settings.to_config_string();
            assert!(text.contains("icc_profile refused"), "{text}");
            assert!(!text.contains(bad), "{text}");
            assert!(
                DisplaySettings::from_config_str(&format!("monitor.DP-1.icc_profile={bad}\n"))
                    .is_err()
            );
        }

        // Position range aligned across all three sinks.
        let mut settings = DisplaySettings::default();
        let mut m = mon(MonitorId::new("DP-1"));
        m.primary = true;
        m.position_x = 70_000;
        settings.monitors.push(m);
        assert!(settings.validate(&[]).is_err());
        let text = settings.to_config_string();
        assert!(text.contains("position_x refused"), "{text}");
        assert!(DisplaySettings::from_config_str("monitor.DP-1.position_x=70000\n").is_err());
        settings.monitors[0].position_x = MAX_DESKTOP_COORD;
        assert!(settings.validate(&[]).is_ok());
        let text = settings.to_config_string();
        assert!(
            text.contains(&format!("position_x={MAX_DESKTOP_COORD}")),
            "{text}"
        );
        assert_eq!(
            DisplaySettings::from_config_str(&text).unwrap().monitors[0].position_x,
            MAX_DESKTOP_COORD
        );

        // Notes pinned: marker-prefix benign name exact,
        // tab collapses without a hash, exact hash-only
        // name falls back to the connector label.
        let mut info = MonitorInfo {
            id: MonitorId::new("DP-1"),
            connector: ConnectorKind::DisplayPort,
            connected: true,
            display_name: Some("…#hello".to_string()),
            manufacturer: None,
            modes: vec![mode],
            diagonal_inches: None,
        };
        assert_eq!(info.label(), "…#hello (DP-1)");
        info.display_name = Some("DELL\tU2723QE".to_string());
        assert_eq!(info.label(), "DELL U2723QE (DP-1)");
        info.display_name = Some(format!("…#{}", "a".repeat(32)));
        assert_eq!(info.label(), "DisplayPort (DP-1)");
    }

    #[test]
    fn settings_display_cf_class_bounded_debug_attempted_parse_error() {
        let mode = DisplayMode::parse("1920x1080@60").unwrap();
        // The complete Cf class, beyond every previously
        // listed spelling: deprecated format controls,
        // Arabic/Syriac/Kaithi marks, Egyptian/shorthand/
        // musical format controls, and tag characters are
        // refused in ICC profiles by validate, parser, and
        // serialiser, and neutralised in labels, audit log
        // lines, and bounded Debug alike.
        let cf = [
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
            '\u{206a}',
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
            '\u{1d17a}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e0041}',
            '\u{e007f}',
        ];
        for c in cf {
            assert!(is_format_char(c), "{c:?}");
            let bad = format!("a{c}b.icc");
            let mut settings = DisplaySettings::default();
            let mut m = MonitorSettings::new(MonitorId::new("DP-1"), mode);
            m.primary = true;
            m.color.icc_profile = Some(bad.clone());
            settings.monitors.push(m);
            assert!(settings.validate(&[]).is_err(), "{c:?}");
            let text = settings.to_config_string();
            assert!(text.contains("icc_profile refused"), "{c:?} {text}");
            assert!(!text.contains(&bad), "{c:?}");
            assert!(
                DisplaySettings::from_config_str(&format!("monitor.DP-1.icc_profile={bad}\n"))
                    .is_err(),
                "{c:?}"
            );
            // apply_action stores nothing: validation refuses.
            let infos = vec![MonitorInfo {
                id: MonitorId::new("eDP-1"),
                connector: ConnectorKind::Internal,
                connected: true,
                display_name: None,
                manufacturer: None,
                modes: vec![mode],
                diagonal_inches: None,
            }];
            let mut settings = DisplaySettings::from_detected(&infos);
            let before = settings.clone();
            let action = DisplayAction::SetColorSpace {
                monitor: MonitorId::new("eDP-1"),
                space: ColorSpace::CustomIcc,
                icc_profile: Some(bad),
            };
            assert!(apply_action(
                &mut settings,
                &infos,
                &action,
                &[AgentPermission::ModifyColor],
                "agent",
                1,
            )
            .is_err());
            assert_eq!(settings, before);
            // Label and audit sinks neutralise the same char.
            let info = MonitorInfo {
                id: MonitorId::new("DP-1"),
                connector: ConnectorKind::DisplayPort,
                connected: true,
                display_name: Some(format!("DELL{c}EVIL")),
                manufacturer: None,
                modes: vec![mode],
                diagonal_inches: None,
            };
            assert!(!info.label().contains(c), "{c:?}");
            let entry = AuditEntry {
                timestamp_unix: 1,
                actor: format!("a{c}b"),
                action: "x".to_string(),
                permission: AgentPermission::ReadDisplay,
                outcome: AuditOutcome::ModelOnly,
                detail: None,
            };
            assert!(!entry.to_log_line().contains(c), "{c:?}");
            assert!(!format!("{entry:?}").contains(c), "{c:?}");
        }
        // Neighbours outside Cf stay benign.
        for c in ['a', ' ', '\u{034f}', '\u{2065}', '\u{1d17b}', '\u{e0080}'] {
            assert!(!is_format_char(c), "{c:?}");
        }

        // Bounded Debug for the remaining string/list types.
        let huge = "A".repeat(100_000);
        let action = DisplayAction::SetColorSpace {
            monitor: MonitorId::new("DP-1"),
            space: ColorSpace::CustomIcc,
            icc_profile: Some(format!("{huge}\u{206a}")),
        };
        let debug = format!("{action:?}");
        assert!(debug.len() < 1024, "{}", debug.len());
        assert!(!debug.contains('\u{206a}'));
        assert!(format!("{action:#?}").len() < 1024);

        let entry = AuditEntry {
            timestamp_unix: 1,
            actor: huge.clone(),
            action: huge.clone(),
            permission: AgentPermission::ReadDisplay,
            outcome: AuditOutcome::ModelOnly,
            detail: Some(huge.clone()),
        };
        assert!(format!("{entry:?}").len() < 1024);
        assert!(format!("{entry:#?}").len() < 1024);
        // Distinct long actors stay distinct, benign exact.
        let other = AuditEntry {
            actor: format!("{huge}B"),
            ..entry.clone()
        };
        assert_ne!(format!("{entry:?}"), format!("{other:?}"));

        let reading = BacklightReading {
            device: huge.clone(),
            brightness: 1,
            max_brightness: 2,
        };
        assert!(format!("{reading:?}").len() < 512);
        let benign = BacklightReading {
            device: "intel_backlight".to_string(),
            brightness: 1,
            max_brightness: 2,
        };
        assert!(format!("{benign:?}").contains("intel_backlight"));

        // ExecOutcome: attempted capped at both levels with
        // exact counts disclosed.
        let outcome = ExecOutcome {
            status: ExecStatus::Failed,
            message: huge.clone(),
            attempted: std::iter::once(vec![huge.clone(); 100])
                .chain((0..99_999).map(|_| vec!["x".to_string()]))
                .collect(),
        };
        let debug = format!("{outcome:?}");
        assert!(debug.len() < 16_384, "{}", debug.len());
        assert!(debug.contains("attempted_len: 100000"), "{debug}");
        assert!(debug.contains("attempted_args_len"), "{debug}");
        assert!(format!("{outcome:#?}").len() < 32_768);
        let benign = ExecOutcome {
            status: ExecStatus::Applied,
            message: "done".to_string(),
            attempted: vec![vec!["xrandr".to_string(), "--query".to_string()]],
        };
        let debug = format!("{benign:?}");
        assert!(
            debug.contains("done") && debug.contains("xrandr"),
            "{debug}"
        );
        assert!(!debug.contains("attempted_len"), "{debug}");

        // ParseError: Debug and Display both bounded and
        // neutralised; benign message exact in both.
        let err = DisplayError::ParseError {
            line: 2,
            message: format!("{huge}\u{202e}evil"),
        };
        let debug = format!("{err:?}");
        assert!(debug.len() < 512, "{}", debug.len());
        assert!(!debug.contains('\u{202e}'));
        let display = err.to_string();
        assert!(display.len() < 512, "{}", display.len());
        assert!(!display.contains('\u{202e}'));
        assert_eq!(display.lines().count(), 1);
        let benign = DisplayError::ParseError {
            line: 2,
            message: "bad value".to_string(),
        };
        assert_eq!(benign.to_string(), "config line 2: bad value");
        assert!(format!("{benign:?}").contains("bad value"));

        // apply_action stores the actor bounded.
        let infos = vec![MonitorInfo {
            id: MonitorId::new("eDP-1"),
            connector: ConnectorKind::Internal,
            connected: true,
            display_name: None,
            manufacturer: None,
            modes: vec![mode],
            diagonal_inches: None,
        }];
        let mut settings = DisplaySettings::from_detected(&infos);
        let action = DisplayAction::IdentifyDisplays;
        let entry = apply_action(
            &mut settings,
            &infos,
            &action,
            &[AgentPermission::ReadDisplay],
            &huge,
            1,
        )
        .unwrap();
        assert!(entry.actor.len() < 256, "{}", entry.actor.len());
        assert!(entry.to_log_line().len() < 1024);
    }
}

// ---------------------------------------------------------------------------
// Layout/enumeration/mode digests and apply-readiness planning (additive)
//
// Pure, bounded summaries for panel badges, diagnostics, and agent
// planning. Outputs are counts, booleans, and static category strings
// only: monitor ids, EDID names, and manufacturer strings are
// counted, never echoed. Scans are capped so a hostile enumeration
// cannot turn a digest into unbounded (or quadratic) work;
// truncation is disclosed, not hidden.
// ---------------------------------------------------------------------------

/// Most configured monitors one layout digest scans.
pub const MAX_DIGEST_LAYOUT_MONITORS: usize = 64;
/// Most enumerated monitors one enumeration digest scans.
pub const MAX_DIGEST_ENUMERATED_MONITORS: usize = 128;
/// Most modes one mode digest scans.
pub const MAX_DIGEST_MODES: usize = 512;

/// Bounded counts over configured [`DisplaySettings`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplayLayoutDigest {
    pub monitors_scanned: usize,
    pub truncated: bool,
    pub enabled: usize,
    pub disabled: usize,
    pub primary_count: usize,
    pub portrait: usize,
    pub flipped: usize,
    pub interlaced_modes: usize,
    pub invalid_modes: usize,
    /// Saturating logical-pixel total over enabled monitors.
    pub enabled_logical_pixels: u64,
    /// Virtual-desktop bounds, only when the whole configuration fit
    /// the scan cap (bounds over a prefix would misstate the layout).
    pub bounds_width: Option<u32>,
    pub bounds_height: Option<u32>,
}

impl DisplayLayoutDigest {
    pub fn category(&self) -> &'static str {
        if self.monitors_scanned == 0 {
            "no-monitors"
        } else if self.enabled == 0 {
            "all-disabled"
        } else if self.primary_count == 0 {
            "no-primary"
        } else if self.primary_count > 1 {
            "multiple-primary"
        } else if self.invalid_modes > 0 {
            "invalid-mode"
        } else if self.enabled == 1 {
            "single-display"
        } else {
            "multi-display"
        }
    }

    pub fn summary_line(&self) -> String {
        format!(
            "display layout {}: {}/{} enabled, {} primary, {} portrait{}",
            self.category(),
            self.enabled,
            self.monitors_scanned,
            self.primary_count,
            self.portrait,
            if self.truncated { ", truncated" } else { "" },
        )
    }
}

/// Digest a configuration in one capped pass.
pub fn display_layout_digest(settings: &DisplaySettings) -> DisplayLayoutDigest {
    let mut digest = DisplayLayoutDigest {
        truncated: settings.monitors.len() > MAX_DIGEST_LAYOUT_MONITORS,
        ..DisplayLayoutDigest::default()
    };
    for monitor in settings.monitors.iter().take(MAX_DIGEST_LAYOUT_MONITORS) {
        digest.monitors_scanned += 1;
        if monitor.enabled {
            digest.enabled += 1;
            let (width, height) = monitor.logical_size();
            digest.enabled_logical_pixels = digest
                .enabled_logical_pixels
                .saturating_add(u64::from(width).saturating_mul(u64::from(height)));
        } else {
            digest.disabled += 1;
        }
        digest.primary_count += usize::from(monitor.primary);
        digest.portrait += usize::from(monitor.orientation.swaps_axes());
        digest.flipped += usize::from(matches!(
            monitor.orientation,
            Orientation::LandscapeFlipped | Orientation::PortraitFlipped
        ));
        digest.interlaced_modes += usize::from(monitor.mode.interlaced);
        digest.invalid_modes += usize::from(!monitor.mode.is_valid());
    }
    if !digest.truncated {
        if let Some((_, _, width, height)) = settings.desktop_bounds() {
            digest.bounds_width = Some(width);
            digest.bounds_height = Some(height);
        }
    }
    digest
}

/// Bounded counts over enumerated [`MonitorInfo`] hardware facts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplayEnumerationDigest {
    pub monitors_scanned: usize,
    pub truncated: bool,
    pub connected: usize,
    pub disconnected: usize,
    pub internal: usize,
    pub external: usize,
    pub virtual_displays: usize,
    pub unknown_connector: usize,
    pub with_modes: usize,
    pub without_modes: usize,
    /// Connected monitors with a usable preferred mode.
    pub with_preferred_mode: usize,
    /// Saturating mode total; each monitor contributes at most
    /// [`MAX_MODES_PER_MONITOR`], matching the enumeration policy.
    pub modes_counted: usize,
}

impl DisplayEnumerationDigest {
    pub fn category(&self) -> &'static str {
        if self.monitors_scanned == 0 {
            "no-monitors"
        } else if self.connected == 0 {
            "none-connected"
        } else if self.with_preferred_mode == 0 {
            "no-usable-mode"
        } else if self.connected == 1 {
            "single-connected"
        } else {
            "multi-connected"
        }
    }

    pub fn summary_line(&self) -> String {
        format!(
            "display enumeration {}: {}/{} connected, {} internal, {} external, {} modes{}",
            self.category(),
            self.connected,
            self.monitors_scanned,
            self.internal,
            self.external,
            self.modes_counted,
            if self.truncated { ", truncated" } else { "" },
        )
    }
}

/// Digest an enumeration in one capped pass.
pub fn display_enumeration_digest(infos: &[MonitorInfo]) -> DisplayEnumerationDigest {
    let mut digest = DisplayEnumerationDigest {
        truncated: infos.len() > MAX_DIGEST_ENUMERATED_MONITORS,
        ..DisplayEnumerationDigest::default()
    };
    for info in infos.iter().take(MAX_DIGEST_ENUMERATED_MONITORS) {
        digest.monitors_scanned += 1;
        if info.connected {
            digest.connected += 1;
            digest.with_preferred_mode += usize::from(info.preferred_mode().is_some());
        } else {
            digest.disconnected += 1;
        }
        match info.connector {
            ConnectorKind::Internal => digest.internal += 1,
            ConnectorKind::Virtual => digest.virtual_displays += 1,
            ConnectorKind::Unknown => digest.unknown_connector += 1,
            _ => digest.external += 1,
        }
        if info.modes.is_empty() {
            digest.without_modes += 1;
        } else {
            digest.with_modes += 1;
        }
        digest.modes_counted = digest
            .modes_counted
            .saturating_add(info.modes.len().min(MAX_MODES_PER_MONITOR));
    }
    digest
}

/// Static refresh bucket for a millihertz rate. Invalid rates are
/// their own bucket, never rounded into a plausible one.
pub fn refresh_bucket(millihz: u32) -> &'static str {
    if !(10_000..=1_000_000).contains(&millihz) {
        "invalid"
    } else if millihz < 30_000 {
        "under-30hz"
    } else if millihz < 60_000 {
        "30-to-59hz"
    } else if millihz < 120_000 {
        "60-to-119hz"
    } else {
        "120hz-plus"
    }
}

/// Bounded counts over one monitor's mode list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DisplayModeDigest {
    pub modes_scanned: usize,
    pub truncated: bool,
    pub valid: usize,
    pub invalid: usize,
    pub preferred: usize,
    pub interlaced: usize,
    pub distinct_resolutions: usize,
    pub refresh_under_30hz: usize,
    pub refresh_30_to_59hz: usize,
    pub refresh_60_to_119hz: usize,
    pub refresh_120hz_plus: usize,
    /// Fastest valid refresh in millihertz, if any mode is valid.
    pub max_valid_refresh_millihz: Option<u32>,
}

impl DisplayModeDigest {
    pub fn category(&self) -> &'static str {
        if self.modes_scanned == 0 {
            "no-modes"
        } else if self.valid == 0 {
            "no-valid-modes"
        } else if self.refresh_120hz_plus > 0 {
            "high-refresh-available"
        } else {
            "standard-refresh"
        }
    }

    pub fn summary_line(&self) -> String {
        format!(
            "display modes {}: {}/{} valid, {} resolutions, fastest {}{}",
            self.category(),
            self.valid,
            self.modes_scanned,
            self.distinct_resolutions,
            self.max_valid_refresh_millihz
                .map(|millihz| RefreshRate { millihz }.label())
                .unwrap_or_else(|| "unknown".to_string()),
            if self.truncated { ", truncated" } else { "" },
        )
    }
}

/// Digest a mode list in one capped pass. Distinct resolutions are
/// counted over valid modes only, in a set bounded by the scan cap.
pub fn display_mode_digest(modes: &[DisplayMode]) -> DisplayModeDigest {
    let mut digest = DisplayModeDigest {
        truncated: modes.len() > MAX_DIGEST_MODES,
        ..DisplayModeDigest::default()
    };
    let mut resolutions = BTreeSet::new();
    for mode in modes.iter().take(MAX_DIGEST_MODES) {
        digest.modes_scanned += 1;
        digest.preferred += usize::from(mode.preferred);
        digest.interlaced += usize::from(mode.interlaced);
        if mode.is_valid() {
            digest.valid += 1;
            resolutions.insert((mode.resolution.width, mode.resolution.height));
            digest.max_valid_refresh_millihz = Some(
                digest
                    .max_valid_refresh_millihz
                    .map_or(mode.refresh.millihz, |best| best.max(mode.refresh.millihz)),
            );
            match refresh_bucket(mode.refresh.millihz) {
                "under-30hz" => digest.refresh_under_30hz += 1,
                "30-to-59hz" => digest.refresh_30_to_59hz += 1,
                "120hz-plus" => digest.refresh_120hz_plus += 1,
                _ => digest.refresh_60_to_119hz += 1,
            }
        } else {
            digest.invalid += 1;
        }
    }
    digest.distinct_resolutions = resolutions.len();
    digest
}

/// Ordered static apply steps plus static blockers. Planning only:
/// nothing here touches a compositor, and no monitor id is echoed.
/// Identity matching is bounded: over-cap inputs block as a whole
/// rather than judging a prefix (matching `from_detected` policy).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisplayApplyPlan {
    pub steps: Vec<&'static str>,
    pub blockers: Vec<&'static str>,
}

impl DisplayApplyPlan {
    pub fn ready(&self) -> bool {
        self.blockers.is_empty()
    }

    pub fn category(&self) -> &'static str {
        if self.ready() {
            "ready"
        } else {
            "blocked"
        }
    }
}

/// Plan applying a configuration against enumerated hardware:
/// modes/scales/orientations first, primary assignment last.
pub fn display_apply_plan(settings: &DisplaySettings, infos: &[MonitorInfo]) -> DisplayApplyPlan {
    let mut plan = DisplayApplyPlan::default();
    if settings.monitors.len() > MAX_DIGEST_LAYOUT_MONITORS
        || infos.len() > MAX_DIGEST_ENUMERATED_MONITORS
    {
        plan.blockers.push("enumeration-too-large");
        return plan;
    }
    let layout = display_layout_digest(settings);
    if layout.monitors_scanned == 0 {
        plan.blockers.push("no-monitors-configured");
        return plan;
    }
    if layout.enabled == 0 {
        plan.blockers.push("no-enabled-monitor");
    }
    if layout.primary_count == 0 {
        plan.blockers.push("no-primary-monitor");
    } else if layout.primary_count > 1 {
        plan.blockers.push("multiple-primary-monitors");
    }
    if layout.invalid_modes > 0 {
        plan.blockers.push("invalid-mode-configured");
    }
    // Every enabled configured monitor must be enumerated and
    // connected; both lists are within their caps, so this bounded
    // cross-check cannot go quadratic on hostile input.
    let mut unconnected = false;
    for monitor in settings.monitors.iter().filter(|m| m.enabled) {
        let connected = infos
            .iter()
            .any(|info| info.id == monitor.id && info.connected);
        if !connected {
            unconnected = true;
            break;
        }
    }
    if unconnected {
        plan.blockers.push("enabled-monitor-not-connected");
    }
    if plan.blockers.is_empty() {
        plan.steps.push("apply-modes");
        plan.steps.push("apply-scales");
        if layout.portrait > 0 || layout.flipped > 0 {
            plan.steps.push("apply-orientations");
        }
        plan.steps.push("set-primary");
    }
    plan
}

#[cfg(test)]
mod display_digest_tests {
    use super::*;

    fn mode(width: u32, height: u32, hz: u32) -> DisplayMode {
        DisplayMode::new(Resolution::new(width, height), RefreshRate::from_hz(hz))
    }

    fn info(id: &str, connector: ConnectorKind, connected: bool) -> MonitorInfo {
        MonitorInfo {
            id: MonitorId::new(id),
            connector,
            connected,
            display_name: None,
            manufacturer: None,
            modes: vec![mode(1920, 1080, 60)],
            diagonal_inches: None,
        }
    }

    fn settings_with(monitors: Vec<MonitorSettings>) -> DisplaySettings {
        DisplaySettings {
            monitors,
            ..DisplaySettings::default()
        }
    }

    #[test]
    fn empty_layout_is_no_monitors() {
        let digest = display_layout_digest(&DisplaySettings::default());
        assert_eq!(digest.category(), "no-monitors");
        assert_eq!(digest.bounds_width, None);
        assert!(digest.summary_line().contains("0/0 enabled"));
    }

    #[test]
    fn layout_counts_primary_portrait_and_bounds() {
        let mut primary = MonitorSettings::new(MonitorId::new("eDP-1"), mode(1920, 1080, 60));
        primary.primary = true;
        let mut side = MonitorSettings::new(MonitorId::new("HDMI-A-1"), mode(1920, 1080, 60));
        side.orientation = Orientation::Portrait;
        side.position_x = 1920;
        let digest = display_layout_digest(&settings_with(vec![primary, side]));
        assert_eq!(digest.category(), "multi-display");
        assert_eq!(
            (digest.enabled, digest.primary_count, digest.portrait),
            (2, 1, 1)
        );
        assert_eq!(digest.bounds_width, Some(1920 + 1080));
        assert_eq!(digest.bounds_height, Some(1920));
        assert!(digest.enabled_logical_pixels > 0);
    }

    #[test]
    fn layout_flags_no_primary_multiple_primary_and_invalid() {
        let one = MonitorSettings::new(MonitorId::new("eDP-1"), mode(1920, 1080, 60));
        assert_eq!(
            display_layout_digest(&settings_with(vec![one.clone()])).category(),
            "no-primary"
        );
        let mut a = one.clone();
        a.primary = true;
        let mut b = one.clone();
        b.primary = true;
        assert_eq!(
            display_layout_digest(&settings_with(vec![a, b])).category(),
            "multiple-primary"
        );
        let mut forged = one;
        forged.primary = true;
        forged.mode = mode(0, 0, 0);
        let digest = display_layout_digest(&settings_with(vec![forged]));
        assert_eq!(digest.category(), "invalid-mode");
        assert_eq!(digest.invalid_modes, 1);
    }

    #[test]
    fn layout_caps_oversized_configuration() {
        let monitors: Vec<MonitorSettings> = (0..MAX_DIGEST_LAYOUT_MONITORS + 10)
            .map(|i| MonitorSettings::new(MonitorId::new(&format!("DP-{i}")), mode(1920, 1080, 60)))
            .collect();
        let digest = display_layout_digest(&settings_with(monitors));
        assert!(digest.truncated);
        assert_eq!(digest.monitors_scanned, MAX_DIGEST_LAYOUT_MONITORS);
        assert_eq!(digest.bounds_width, None, "no bounds over a prefix");
    }

    #[test]
    fn enumeration_counts_connectors_without_echoing_names() {
        let marker = ["edid", "marker", "value"].join("-");
        let mut internal = info("eDP-1", ConnectorKind::Internal, true);
        internal.display_name = Some(marker.clone());
        internal.manufacturer = Some(marker.clone());
        let infos = vec![
            internal,
            info("HDMI-A-1", ConnectorKind::Hdmi, true),
            info("DP-1", ConnectorKind::DisplayPort, false),
            info("Virtual-1", ConnectorKind::Virtual, false),
        ];
        let digest = display_enumeration_digest(&infos);
        assert_eq!(digest.category(), "multi-connected");
        assert_eq!((digest.connected, digest.disconnected), (2, 2));
        assert_eq!(
            (digest.internal, digest.external, digest.virtual_displays),
            (1, 2, 1)
        );
        assert_eq!(digest.with_preferred_mode, 2);
        assert!(!digest.summary_line().contains(&marker));
        assert!(!format!("{digest:?}").contains(&marker));
        assert_eq!(display_enumeration_digest(&[]).category(), "no-monitors");
    }

    #[test]
    fn enumeration_caps_oversized_input() {
        let infos: Vec<MonitorInfo> = (0..MAX_DIGEST_ENUMERATED_MONITORS + 20)
            .map(|i| info(&format!("DP-{i}"), ConnectorKind::DisplayPort, true))
            .collect();
        let digest = display_enumeration_digest(&infos);
        assert!(digest.truncated);
        assert_eq!(digest.monitors_scanned, MAX_DIGEST_ENUMERATED_MONITORS);
        assert_eq!(digest.modes_counted, MAX_DIGEST_ENUMERATED_MONITORS);
    }

    #[test]
    fn refresh_buckets_cover_boundaries_and_invalid() {
        assert_eq!(refresh_bucket(0), "invalid");
        assert_eq!(refresh_bucket(9_999), "invalid");
        assert_eq!(refresh_bucket(24_000), "under-30hz");
        assert_eq!(refresh_bucket(30_000), "30-to-59hz");
        assert_eq!(refresh_bucket(59_940), "30-to-59hz");
        assert_eq!(refresh_bucket(60_000), "60-to-119hz");
        assert_eq!(refresh_bucket(120_000), "120hz-plus");
        assert_eq!(refresh_bucket(u32::MAX), "invalid");
    }

    #[test]
    fn mode_digest_buckets_distinct_and_fastest() {
        let mut preferred = mode(2560, 1440, 144);
        preferred.preferred = true;
        let modes = vec![
            preferred,
            mode(2560, 1440, 60),
            mode(1920, 1080, 60),
            mode(1920, 1080, 24),
            mode(0, 0, 0),
        ];
        let digest = display_mode_digest(&modes);
        assert_eq!(digest.category(), "high-refresh-available");
        assert_eq!((digest.valid, digest.invalid, digest.preferred), (4, 1, 1));
        assert_eq!(digest.distinct_resolutions, 2);
        assert_eq!(digest.max_valid_refresh_millihz, Some(144_000));
        assert_eq!(
            (
                digest.refresh_under_30hz,
                digest.refresh_60_to_119hz,
                digest.refresh_120hz_plus
            ),
            (1, 2, 1)
        );
        assert_eq!(display_mode_digest(&[]).category(), "no-modes");
        assert_eq!(
            display_mode_digest(&[mode(0, 0, 0)]).category(),
            "no-valid-modes"
        );
    }

    #[test]
    fn mode_digest_caps_oversized_input() {
        let modes = vec![mode(1920, 1080, 60); MAX_DIGEST_MODES + 50];
        let digest = display_mode_digest(&modes);
        assert!(digest.truncated);
        assert_eq!(digest.modes_scanned, MAX_DIGEST_MODES);
        assert_eq!(digest.distinct_resolutions, 1);
    }

    #[test]
    fn apply_plan_ready_orders_steps() {
        let mut primary = MonitorSettings::new(MonitorId::new("eDP-1"), mode(1920, 1080, 60));
        primary.primary = true;
        let settings = settings_with(vec![primary]);
        let infos = vec![info("eDP-1", ConnectorKind::Internal, true)];
        let plan = display_apply_plan(&settings, &infos);
        assert!(plan.ready());
        assert_eq!(plan.category(), "ready");
        assert_eq!(
            plan.steps,
            vec!["apply-modes", "apply-scales", "set-primary"]
        );
    }

    #[test]
    fn apply_plan_blockers_for_primary_and_disconnected() {
        let monitor = MonitorSettings::new(MonitorId::new("eDP-1"), mode(1920, 1080, 60));
        let settings = settings_with(vec![monitor]);
        let plan = display_apply_plan(&settings, &[]);
        assert!(!plan.ready());
        assert_eq!(plan.category(), "blocked");
        assert!(plan.blockers.contains(&"no-primary-monitor"));
        assert!(plan.blockers.contains(&"enabled-monitor-not-connected"));
        assert!(plan.steps.is_empty());
        let empty = display_apply_plan(&DisplaySettings::default(), &[]);
        assert_eq!(empty.blockers, vec!["no-monitors-configured"]);
    }

    #[test]
    fn apply_plan_refuses_oversized_enumeration_whole() {
        let infos: Vec<MonitorInfo> = (0..MAX_DIGEST_ENUMERATED_MONITORS + 1)
            .map(|i| info(&format!("DP-{i}"), ConnectorKind::DisplayPort, true))
            .collect();
        let plan = display_apply_plan(&DisplaySettings::default(), &infos);
        assert_eq!(plan.blockers, vec!["enumeration-too-large"]);
        assert!(plan.steps.is_empty());
    }
}
