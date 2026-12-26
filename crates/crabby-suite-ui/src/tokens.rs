//! Shared token-plus-offset helpers for spacing and type.
//!
//! This is the single owner of the `space_token` /
//! `type_token` pair that the system apps (devmgr, diskmgr,
//! eventviewer, firewall, launcher, lock, login,
//! notifications, recovery, search, security, services) each
//! carried as a byte-identical local copy, mirroring the
//! earlier [`crate::radius_token`] promotion. The helpers live
//! here rather than in [`crate::density`] /
//! [`crate::chrome`] so this promotion touches neither of
//! those modules; they only read the density metrics and the
//! type-scale constants those modules own.
//!
//! Both helpers resolve a nominal literal as the nearest
//! shared token at or below it plus its offset from that
//! token, so call sites name their token provenance instead
//! of freezing bare literals, and a future scale
//! reconciliation has one place to land. They differ in what
//! they return, deliberately:
//!
//! * [`space_token`] returns a density-scaled length (token
//!   and offset scaled by the padding/UI-scale sliders),
//!   pixel-identical to the literal at default density.
//! * [`type_token`] returns the nominal size, because
//!   `Text::width`/`draw` already multiply by
//!   `current_density().text()` (UI scale x text scale);
//!   scaling here would double-apply. It is pixel-identical
//!   at every density and text-scale responsive downstream.

use crate::chrome::type_scale;
use crate::density::{metrics, Metrics};

/// `elevation.shadow.alpha.*` scale: the exact shadow
/// opacities the system apps already drew, named by surface
/// role so a future reconciliation has one place to land.
/// Colour stays at call sites (palette `shadow` token,
/// fixed black, or accent glow are per-surface choices);
/// only the alpha is tokenised here. Values are nominal
/// 0..=255 alphas — `Painter::shadow` does not scale alpha
/// by density, so neither does this scale.
pub mod shadow_alpha {
    /// Resting panel on a solid surface.
    pub const RESTING: u8 = 28;
    /// Floating pill / command bar / credential field.
    pub const FLOATING: u8 = 36;
    /// Raised panel (search results).
    pub const RAISED: u8 = 60;
    /// Soft accent glow (launcher accent tile).
    pub const GLOW_SOFT: u8 = 64;
    /// Accent glow (launcher accent marks).
    pub const GLOW: u8 = 70;
    /// Toast / floating notification surface.
    pub const TOAST: u8 = 70;
    /// Card / glass panel / sidebar card.
    pub const CARD: u8 = 80;
    /// Stronger glass card (firewall/services panels).
    pub const CARD_STRONG: u8 = 90;
    /// Modal dialog.
    pub const DIALOG: u8 = 140;
    /// Strongest modal dialog (disk/recovery).
    pub const DIALOG_STRONG: u8 = 160;
}

/// `space.*` token-plus-offset helper: resolve a nominal
/// spacing length to a density-scaled token, preserving its
/// offset from the band base. App spacing sits between and
/// above the shared scale (xs/sm/md/lg/xl = 4/8/12/16/24 at
/// 100% density), so a nominal length resolves as the
/// nearest shared token at or below it plus its offset, with
/// the offset scaled by the same factor as the token.
/// Pixel-identical at default density; honours the
/// padding/UI-scale sliders instead of freezing literals.
/// Sub-8 detail offsets, element sizes, font metrics and
/// text baselines stay literal at call sites — they are
/// geometry, not spacing tokens.
pub fn space_token(nominal: f32) -> f32 {
    space_token_with(metrics(), nominal)
}

/// [`space_token`] against explicit [`Metrics`] (see its
/// docs for the band/offset semantics).
pub fn space_token_with(m: Metrics, nominal: f32) -> f32 {
    if !nominal.is_finite() || nominal <= 0.0 {
        return 0.0;
    }
    let (token, base) = if nominal >= 24.0 {
        (m.space_xl, 24.0)
    } else if nominal >= 16.0 {
        (m.space_lg, 16.0)
    } else if nominal >= 12.0 {
        (m.space_md, 12.0)
    } else if nominal >= 8.0 {
        (m.space_sm, 8.0)
    } else {
        (m.space_xs, 4.0)
    };
    (token + (nominal - base) * (token / base)).max(0.0)
}

/// `type.*` token-plus-offset helper: name a nominal font
/// size by its nearest shared [`type_scale`] token at or
/// below it (MICRO 11 / CAPTION 12 / BODY_SM 13.5 / BODY 14
/// / TITLE 16 / DISPLAY 32) plus its offset — e.g. 13 is
/// CAPTION+1, 26 is TITLE+10.
///
/// Returns the NOMINAL size: `Text::width`/`draw` already
/// multiply by `current_density().text()` (UI scale x text
/// scale), so scaling here would double-apply.
/// Pixel-identical at every density; text-scale responsive
/// downstream. Coordinates, rect/icon/glyph sizes and
/// line-height constants stay literal at call sites.
pub fn type_token(nominal: f32) -> f32 {
    type_token_with(1.0, nominal)
}

/// [`type_token`] with an explicit scale factor applied to
/// the resolved nominal size, for the rare caller that does
/// its own text scaling instead of going through
/// `Text::width`/`draw`. A non-finite or non-positive scale
/// fails closed to zero, like an invalid nominal size.
/// Callers on the normal text path must use [`type_token`]
/// (scale 1.0) or the density text multiplier double-applies.
pub fn type_token_with(scale: f32, nominal: f32) -> f32 {
    if !nominal.is_finite() || nominal <= 0.0 || !scale.is_finite() || scale <= 0.0 {
        return 0.0;
    }
    let base = if nominal >= type_scale::DISPLAY {
        type_scale::DISPLAY
    } else if nominal >= type_scale::TITLE {
        type_scale::TITLE
    } else if nominal >= type_scale::BODY {
        type_scale::BODY
    } else if nominal >= type_scale::BODY_SM {
        type_scale::BODY_SM
    } else if nominal >= type_scale::CAPTION {
        type_scale::CAPTION
    } else {
        type_scale::MICRO
    };
    (base + (nominal - base)) * scale
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::density::{set_current, UiDensity, TEST_DENSITY_LOCK};

    #[test]
    fn space_token_offset_preserves_nominal_and_scales() {
        // Padding slider clamps at 60..=160, so build the
        // 200%/50% equivalents by scaling the space tokens
        // of the default metrics directly (ported from the
        // identical per-app copies).
        let at = |factor: f32| {
            let mut m = UiDensity::default().metrics();
            m.space_xs *= factor;
            m.space_sm *= factor;
            m.space_md *= factor;
            m.space_lg *= factor;
            m.space_xl *= factor;
            m
        };
        // Default density: pixel-identical to the literals.
        for nominal in [8.0, 12.0, 16.0, 18.0, 24.0, 28.0, 48.0] {
            assert_eq!(space_token_with(at(1.0), nominal), nominal);
        }
        // Token and offset scale together.
        assert_eq!(space_token_with(at(2.0), 18.0), 36.0);
        assert_eq!(space_token_with(at(0.5), 18.0), 9.0);
        assert_eq!(space_token_with(at(0.0), 18.0), 0.0);
        // Band boundaries and just below each band resolve
        // through the lower band with the offset preserved.
        for nominal in [4.0, 7.5, 8.0, 11.5, 12.0, 15.5, 16.0, 23.5, 24.0] {
            assert_eq!(space_token_with(at(1.0), nominal), nominal);
            assert_eq!(space_token_with(at(2.0), nominal), nominal * 2.0);
            assert_eq!(space_token_with(at(0.5), nominal), nominal / 2.0);
        }
        // Sub-4 nominals take the xs band with a negative
        // offset, exactly as the per-app copies did (call
        // sites still keep such detail offsets literal).
        for nominal in [1.0, 2.0] {
            assert_eq!(space_token_with(at(1.0), nominal), nominal);
            assert_eq!(space_token_with(at(2.0), nominal), nominal * 2.0);
            assert_eq!(space_token_with(at(0.5), nominal), nominal / 2.0);
            assert_eq!(space_token_with(at(0.0), nominal), 0.0);
        }
        // Non-finite / zero / negative are zero spacing.
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -8.0] {
            assert_eq!(space_token_with(at(1.0), nominal), 0.0);
        }
        // The current-metrics wrapper reads the global density:
        // padding 160 scales an 18 nominal to 28.8.
        let _guard = TEST_DENSITY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_current(UiDensity::default());
        assert_eq!(space_token(18.0), 18.0);
        set_current(UiDensity {
            padding_pct: 160,
            ..Default::default()
        });
        assert_eq!(space_token(18.0), 18.0 * 1.6);
        set_current(UiDensity::default());
    }

    #[test]
    fn shadow_alpha_scale_pinned() {
        assert_eq!(shadow_alpha::RESTING, 28);
        assert_eq!(shadow_alpha::FLOATING, 36);
        assert_eq!(shadow_alpha::RAISED, 60);
        assert_eq!(shadow_alpha::GLOW_SOFT, 64);
        assert_eq!(shadow_alpha::GLOW, 70);
        assert_eq!(shadow_alpha::TOAST, 70);
        assert_eq!(shadow_alpha::CARD, 80);
        assert_eq!(shadow_alpha::CARD_STRONG, 90);
        assert_eq!(shadow_alpha::DIALOG, 140);
        assert_eq!(shadow_alpha::DIALOG_STRONG, 160);
    }

    #[test]
    fn type_token_offset_preserves_nominal() {
        // Pixel-identical to the literals at every density:
        // type_token returns the nominal size (density scaling
        // happens inside Text::width/draw). Ported from the
        // identical per-app copies.
        for nominal in [
            11.0, 12.0, 13.0, 13.5, 14.0, 15.0, 16.0, 17.0, 26.0, 32.0, 40.0,
        ] {
            assert_eq!(type_token(nominal), nominal);
            assert_eq!(type_token_with(1.0, nominal), nominal);
        }
        // Exact token sizes resolve to the shared tokens.
        assert_eq!(type_token(11.0), type_scale::MICRO);
        assert_eq!(type_token(12.0), type_scale::CAPTION);
        assert_eq!(type_token(13.5), type_scale::BODY_SM);
        assert_eq!(type_token(14.0), type_scale::BODY);
        assert_eq!(type_token(16.0), type_scale::TITLE);
        assert_eq!(type_token(32.0), type_scale::DISPLAY);
        // Sub-MICRO nominals take the MICRO band with a
        // negative offset, exactly as the per-app copies did.
        assert_eq!(type_token(10.0), 10.0);
        // Explicit scale multiplies the resolved nominal.
        assert_eq!(type_token_with(2.0, 13.0), 26.0);
        assert_eq!(type_token_with(0.5, 26.0), 13.0);
        // Invalid sizes and scales fail closed to zero.
        for nominal in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -13.0] {
            assert_eq!(type_token(nominal), 0.0);
            assert_eq!(type_token_with(2.0, nominal), 0.0);
        }
        for scale in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0, -1.0] {
            assert_eq!(type_token_with(scale, 14.0), 0.0);
        }
    }
}
