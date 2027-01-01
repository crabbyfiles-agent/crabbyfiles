//! Browser appearance choices the user can pick in Settings:
//! the chrome accent (a fixed palette, plus a custom color
//! carried over from `CRABBY_BROWSER_ACCENT`) and the vertical
//! tab-rail density. Pure model: the shell paints swatches /
//! segmented controls from these tables, the profile persists
//! the ids, and corrupt profile values are refused whole by
//! the bounded parsers here (never partially applied).
//!
//! Precedence, stated once: a saved Settings choice wins over
//! the env var; the env var only seeds a profile with no saved
//! choice, and the seed itself is never persisted -- it
//! re-seeds from the env on each run until the user actually
//! picks a swatch. Theme (Light/Dark/Glass) switches keep the
//! chosen accent.

use foundation::Color;

/// One fixed-palette accent. Coral is the brand default.
/// Filled-surface text on any of these (after the theme layer
/// lightens/shades the accent per Light/Dark/Glass) is picked
/// by WCAG contrast in `text_on`, never assumed white.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccentChoice {
    Coral,
    Teal,
    Blue,
    Violet,
    Pink,
    Green,
    Amber,
    Slate,
}

impl AccentChoice {
    pub const ALL: [AccentChoice; 8] = [
        AccentChoice::Coral,
        AccentChoice::Teal,
        AccentChoice::Blue,
        AccentChoice::Violet,
        AccentChoice::Pink,
        AccentChoice::Green,
        AccentChoice::Amber,
        AccentChoice::Slate,
    ];

    /// Stable profile id (never rename: saved profiles use it).
    pub fn id(self) -> &'static str {
        match self {
            AccentChoice::Coral => "coral",
            AccentChoice::Teal => "teal",
            AccentChoice::Blue => "blue",
            AccentChoice::Violet => "violet",
            AccentChoice::Pink => "pink",
            AccentChoice::Green => "green",
            AccentChoice::Amber => "amber",
            AccentChoice::Slate => "slate",
        }
    }

    pub fn i18n_key(self) -> &'static str {
        match self {
            AccentChoice::Coral => "accent_coral",
            AccentChoice::Teal => "accent_teal",
            AccentChoice::Blue => "accent_blue",
            AccentChoice::Violet => "accent_violet",
            AccentChoice::Pink => "accent_pink",
            AccentChoice::Green => "accent_green",
            AccentChoice::Amber => "accent_amber",
            AccentChoice::Slate => "accent_slate",
        }
    }

    pub fn color(self) -> Color {
        match self {
            AccentChoice::Coral => Color::rgb(0xf0, 0x64, 0x23),
            AccentChoice::Teal => Color::rgb(0x0f, 0x76, 0x6e),
            AccentChoice::Blue => Color::rgb(0x1d, 0x4e, 0xd8),
            AccentChoice::Violet => Color::rgb(0x6d, 0x28, 0xd9),
            AccentChoice::Pink => Color::rgb(0xbe, 0x18, 0x5d),
            AccentChoice::Green => Color::rgb(0x15, 0x80, 0x3d),
            AccentChoice::Amber => Color::rgb(0xf5, 0x9e, 0x0b),
            AccentChoice::Slate => Color::rgb(0x47, 0x55, 0x69),
        }
    }

    /// Bounded parse of a profile id: exact match only, no
    /// trimming/case folding (a planted near-miss is corrupt,
    /// not a guess).
    pub fn from_id(id: &str) -> Option<AccentChoice> {
        if id.len() > 16 {
            return None;
        }
        AccentChoice::ALL.iter().copied().find(|c| c.id() == id)
    }

    /// Next palette entry (keyboard cycling / tests).
    pub fn next(self) -> AccentChoice {
        let i = AccentChoice::ALL
            .iter()
            .position(|c| *c == self)
            .unwrap_or(0);
        AccentChoice::ALL[(i + 1) % AccentChoice::ALL.len()]
    }
}

/// The accent actually in force: a palette pick, or a custom
/// opaque color from the env seed. The seed is not persisted
/// (see module precedence); picking a swatch replaces it and
/// that pick is what the profile stores. A custom value found
/// in a saved profile (older builds persisted the seed) still
/// parses and wins over the env, as a saved choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccentSetting {
    Palette(AccentChoice),
    Custom(Color),
}

impl Default for AccentSetting {
    fn default() -> Self {
        AccentSetting::Palette(AccentChoice::Coral)
    }
}

impl AccentSetting {
    pub fn color(self) -> Color {
        match self {
            AccentSetting::Palette(choice) => choice.color(),
            AccentSetting::Custom(color) => color,
        }
    }

    /// Profile spelling: palette id, or `#rrggbb` for custom.
    pub fn to_profile_value(self) -> String {
        match self {
            AccentSetting::Palette(choice) => choice.id().to_string(),
            AccentSetting::Custom(color) => {
                format!("#{:02x}{:02x}{:02x}", color.r, color.g, color.b)
            }
        }
    }

    /// Bounded, corruption-tolerant parse: palette id or an
    /// opaque `#RGB`/`#RRGGBB`. Anything else (alpha forms,
    /// overlong, unknown id) is refused whole.
    pub fn from_profile_value(raw: &str) -> Option<AccentSetting> {
        if raw.len() > 16 {
            return None;
        }
        if let Some(choice) = AccentChoice::from_id(raw) {
            return Some(AccentSetting::Palette(choice));
        }
        let color = parse_opaque_hex(raw)?;
        // A custom spelling of a palette color normalizes to
        // the palette entry, so the swatch shows selected.
        if let Some(choice) = AccentChoice::ALL
            .iter()
            .copied()
            .find(|c| c.color() == color)
        {
            return Some(AccentSetting::Palette(choice));
        }
        Some(AccentSetting::Custom(color))
    }
}

/// `#RGB` or `#RRGGBB`, opaque only, bounded length. Shared by
/// the profile parser and the env seed.
pub fn parse_opaque_hex(raw: &str) -> Option<Color> {
    let raw = raw.trim();
    if raw.len() > 7 || !raw.starts_with('#') {
        return None;
    }
    let color = Color::from_hex(raw)?;
    if color.a != 255 {
        return None;
    }
    Some(color)
}

/// Relative luminance (sRGB coefficients); contrast guard only.
pub fn luminance(c: Color) -> f32 {
    (0.2126 * c.r as f32 + 0.7152 * c.g as f32 + 0.0722 * c.b as f32) / 255.0
}

/// Text color that stays legible on a filled accent surface:
/// whichever of black/white has the higher WCAG contrast
/// ratio against the actual fill. This is the one shared
/// judgement for filled surfaces (primary buttons, selected
/// segments, toggle on-track knob) and the Settings swatch
/// check; callers must pass
/// the fill as painted (the theme layer lightens the accent
/// in Dark/Glass, so judging the raw palette color is wrong).
/// Black/white is also the pair that always clears AA: the
/// better of the two ratios is at least sqrt(21) ~= 4.58 for
/// any fill, which a near-black ink cannot guarantee.
pub fn text_on(accent: Color) -> Color {
    accent.best_text_color()
}

/// Vertical tab-rail density. Comfortable is the shipped
/// geometry; Compact fits more tabs, Spacious enlarges hit
/// targets. Metrics are the rail cell heights/gap the shell
/// paints and hit-tests (one table, no drift).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RailDensity {
    Compact,
    #[default]
    Comfortable,
    Spacious,
}

/// Rail cell geometry for one density.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RailMetrics {
    pub tab_card_h: f32,
    pub group_chip_h: f32,
    pub cell_gap: f32,
    /// Slim (icon) rail tab height.
    pub slim_tab_h: f32,
}

impl RailDensity {
    pub const ALL: [RailDensity; 3] = [
        RailDensity::Compact,
        RailDensity::Comfortable,
        RailDensity::Spacious,
    ];

    pub fn id(self) -> &'static str {
        match self {
            RailDensity::Compact => "compact",
            RailDensity::Comfortable => "comfortable",
            RailDensity::Spacious => "spacious",
        }
    }

    pub fn i18n_key(self) -> &'static str {
        match self {
            RailDensity::Compact => "density_compact",
            RailDensity::Comfortable => "density_comfortable",
            RailDensity::Spacious => "density_spacious",
        }
    }

    pub fn from_id(id: &str) -> Option<RailDensity> {
        if id.len() > 16 {
            return None;
        }
        RailDensity::ALL.iter().copied().find(|d| d.id() == id)
    }

    pub fn metrics(self) -> RailMetrics {
        match self {
            RailDensity::Compact => RailMetrics {
                tab_card_h: 44.0,
                group_chip_h: 32.0,
                cell_gap: 4.0,
                slim_tab_h: 40.0,
            },
            RailDensity::Comfortable => RailMetrics {
                tab_card_h: 54.0,
                group_chip_h: 38.0,
                cell_gap: 6.0,
                slim_tab_h: 48.0,
            },
            RailDensity::Spacious => RailMetrics {
                tab_card_h: 64.0,
                group_chip_h: 44.0,
                cell_gap: 8.0,
                slim_tab_h: 56.0,
            },
        }
    }

    pub fn next(self) -> RailDensity {
        let i = RailDensity::ALL
            .iter()
            .position(|d| *d == self)
            .unwrap_or(1);
        RailDensity::ALL[(i + 1) % RailDensity::ALL.len()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_ids_and_colors_are_unique() {
        for (i, a) in AccentChoice::ALL.iter().enumerate() {
            for b in &AccentChoice::ALL[i + 1..] {
                assert_ne!(a.id(), b.id());
                assert_ne!(a.color(), b.color());
                assert_ne!(a.i18n_key(), b.i18n_key());
            }
            assert_eq!(AccentChoice::from_id(a.id()), Some(*a));
        }
        assert_eq!(AccentChoice::Coral.color(), Color::rgb(0xf0, 0x64, 0x23));
    }

    #[test]
    fn palette_text_contrast_guard() {
        // WCAG AA (>= 4.5:1) for the chosen ink on every
        // palette fill, plus a hostile custom green whose
        // gamma luminance sits just under the old 0.62
        // threshold (white ink measured 1.88:1 on it).
        for choice in AccentChoice::ALL {
            let fill = choice.color();
            let ratio = text_on(fill).contrast_ratio(fill);
            assert!(ratio >= 4.5, "{} ratio {ratio}", choice.id());
        }
        let hostile = Color::rgb(0x00, 0xdb, 0x12);
        assert_eq!(text_on(hostile), Color::BLACK);
        assert!(text_on(hostile).contrast_ratio(hostile) >= 4.5);
        assert_eq!(text_on(AccentChoice::Amber.color()), Color::BLACK);
        assert_eq!(text_on(AccentChoice::Blue.color()), Color::WHITE);
        // The black/white choice clears AA on any fill:
        // sweep the sRGB cube coarsely to pin that.
        for r in (0..=255).step_by(17) {
            for g in (0..=255).step_by(17) {
                for b in (0..=255).step_by(17) {
                    let fill = Color::rgb(r as u8, g as u8, b as u8);
                    let ratio = text_on(fill).contrast_ratio(fill);
                    assert!(ratio >= 4.5, "{fill:?} ratio {ratio}");
                }
            }
        }
    }

    #[test]
    fn accent_profile_roundtrip_and_normalization() {
        for choice in AccentChoice::ALL {
            let setting = AccentSetting::Palette(choice);
            assert_eq!(
                AccentSetting::from_profile_value(&setting.to_profile_value()),
                Some(setting)
            );
        }
        let custom = AccentSetting::Custom(Color::rgb(0x12, 0x34, 0x56));
        assert_eq!(custom.to_profile_value(), "#123456");
        assert_eq!(AccentSetting::from_profile_value("#123456"), Some(custom));
        // Palette hex spelling normalizes to the swatch.
        assert_eq!(
            AccentSetting::from_profile_value("#f06423"),
            Some(AccentSetting::Palette(AccentChoice::Coral))
        );
        assert_eq!(
            AccentSetting::default().color(),
            AccentChoice::Coral.color()
        );
    }

    #[test]
    fn accent_parse_refuses_hostile_values() {
        for raw in [
            "",
            "Coral",
            " coral",
            "coral ",
            "#f0642380", // alpha form
            "#f0642",    // short
            "#gggggg",
            "123456", // missing '#'
            "javascript:alert(1)",
            "coral\tevil",
        ] {
            assert_eq!(AccentSetting::from_profile_value(raw), None, "{raw:?}");
        }
        assert_eq!(AccentSetting::from_profile_value(&"x".repeat(10_000)), None);
        assert_eq!(parse_opaque_hex("#0af"), Some(Color::rgb(0, 0xaa, 0xff)));
        assert_eq!(parse_opaque_hex("#0af8"), None);
    }

    #[test]
    fn density_metrics_ordered_and_touch_safe() {
        let compact = RailDensity::Compact.metrics();
        let comfortable = RailDensity::Comfortable.metrics();
        let spacious = RailDensity::Spacious.metrics();
        assert!(compact.tab_card_h < comfortable.tab_card_h);
        assert!(comfortable.tab_card_h < spacious.tab_card_h);
        assert!(compact.group_chip_h < comfortable.group_chip_h);
        assert!(comfortable.group_chip_h < spacious.group_chip_h);
        assert!(compact.cell_gap < comfortable.cell_gap);
        assert!(comfortable.cell_gap < spacious.cell_gap);
        assert!(compact.slim_tab_h < comfortable.slim_tab_h);
        assert!(comfortable.slim_tab_h < spacious.slim_tab_h);
        // Even Compact keeps a usable hit target.
        assert!(compact.group_chip_h >= 32.0 && compact.tab_card_h >= 44.0);
        // Comfortable is exactly the previously shipped geometry.
        assert_eq!(comfortable.tab_card_h, 54.0);
        assert_eq!(comfortable.group_chip_h, 38.0);
        assert_eq!(comfortable.cell_gap, 6.0);
        assert_eq!(comfortable.slim_tab_h, 48.0);
        assert_eq!(RailDensity::default(), RailDensity::Comfortable);
    }

    #[test]
    fn density_ids_roundtrip_and_refuse_junk() {
        for density in RailDensity::ALL {
            assert_eq!(RailDensity::from_id(density.id()), Some(density));
        }
        for raw in ["", "Compact", " compact", "huge", "comfortable\tevil"] {
            assert_eq!(RailDensity::from_id(raw), None, "{raw:?}");
        }
        assert_eq!(RailDensity::from_id(&"x".repeat(10_000)), None);
    }

    #[test]
    fn cycling_wraps() {
        assert_eq!(AccentChoice::Slate.next(), AccentChoice::Coral);
        assert_eq!(AccentChoice::Coral.next(), AccentChoice::Teal);
        assert_eq!(RailDensity::Spacious.next(), RailDensity::Compact);
        assert_eq!(RailDensity::Compact.next(), RailDensity::Comfortable);
    }
}
