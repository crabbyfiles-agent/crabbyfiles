//! Clipboard chrome: window background, navy title band
//! with the small shared crab mark, navy status band, and
//! the shared small controls every region draws with
//! (clipped rounded cards, pill buttons, section headings).
//! Suite components come from `suite` (crabby-suite-ui);
//! this module is Clipboard's own chrome layer over the
//! design tokens in `theme`. Hit ids are unchanged
//! (`theme:*` switcher); Capture/Watch/Insights/search
//! moved into the floating pill in `command_bar`, but hit
//! registration order is preserved (command pill first,
//! then the theme radios) so Tab order is unchanged.

use super::*;
use crate::theme::LOGO_PX;

/// Title band height: density title height, floored so the
/// title/subtitle fit at 100%.
pub(crate) fn header_h() -> f32 {
    suite::title_h().max(56.0)
}

/// Window surround: cream paper in Light, deep navy in
/// Dark, deep-sea gradient in Glass (the frost needs
/// something to refract). Flat, no wallpaper scene; Glass
/// keeps two soft accent/teal glows so translucent chrome
/// has something to composite over.
pub(crate) fn draw_background(p: &mut Painter, ctx: &DrawCtx) {
    let (top, bottom) = if ctx.high_contrast {
        (ctx.pal.bg_top, ctx.pal.bg_bottom)
    } else {
        (ctx.design.surface_canvas, ctx.design.surface_canvas_bottom)
    };
    p.rounded_rect_gradient(Rect::new(0.0, 0.0, ctx.w, ctx.h), 0.0, top, bottom);
    if ctx.design.is_glass() && !ctx.high_contrast {
        p.circle(
            Point::new(ctx.w * 0.86, ctx.h * 0.12),
            190.0,
            ctx.teal_mark().with_alpha(30),
        );
        p.circle(
            Point::new(ctx.w * 0.08, ctx.h * 0.92),
            140.0,
            ctx.accent_mark().with_alpha(20),
        );
    }
}

/// Begin a rounded card: fill, then clip contents to the
/// corner radius so rows/fields can never paint square
/// corners over the card edge. Pair with [`end_card`].
pub(crate) fn begin_card(p: &mut Painter, r: Rect, radius: f32, fill: Color, glass: bool) {
    if glass && fill.a < 255 {
        p.glass_panel(r, radius, fill, 7.0);
    } else {
        p.rounded_rect(r, radius, fill);
    }
    p.push_rounded_clip(r, render::CornerRadii::uniform(radius));
}

/// Finish a card begun with [`begin_card`]: pop the clip and
/// stroke the hairline border over the contents' edge.
pub(crate) fn end_card(p: &mut Painter, r: Rect, radius: f32, border: Color) {
    p.pop_clip();
    p.border(r, radius, 1.0, border);
}

/// Reading-surface card (entry rows, detail, insights):
/// opaque in every theme (Glass rule), clipped contents,
/// hairline border. Pair with [`end_surface_card`].
pub(crate) fn begin_surface_card(p: &mut Painter, r: Rect, ctx: &DrawCtx) {
    begin_card(p, r, ctx.design.radius_card, ctx.surface_dialog(), false);
}

pub(crate) fn end_surface_card(p: &mut Painter, r: Rect, ctx: &DrawCtx) {
    end_card(p, r, ctx.design.radius_card, ctx.border());
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Pill {
    Primary,
    Normal,
    Danger,
    Ghost,
    Disabled,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pill_button(
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
    rect: Rect,
    label: &str,
    style: Pill,
    hover: bool,
    size: f32,
) {
    let rad = (rect.height() / 2.0).min(14.0);
    let enabled = style != Pill::Disabled;
    match style {
        Pill::Primary => {
            p.rounded_rect(rect, rad, ctx.accent_fill());
        }
        Pill::Danger => {
            p.rounded_rect(rect, rad, ctx.danger().with_alpha(26));
            p.border(rect, rad, 1.0, ctx.danger().with_alpha(140));
        }
        Pill::Ghost => {
            if hover {
                p.rounded_rect(rect, rad, ctx.teal_soft());
                p.border(rect, rad, 1.0, ctx.teal_mark().with_alpha(150));
            }
        }
        Pill::Normal | Pill::Disabled => {
            if hover && enabled {
                p.rounded_rect(rect, rad, ctx.teal_soft());
                p.border(rect, rad, 1.0, ctx.teal_mark().with_alpha(150));
            } else {
                p.rounded_rect(rect, rad, ctx.surface_card_opaque());
                p.border(rect, rad, 1.0, ctx.border());
            }
        }
    }
    let ink = match style {
        Pill::Primary => ctx.on_accent(),
        Pill::Danger => ctx.danger(),
        Pill::Disabled => ctx.faint(),
        _ => ctx.ink(),
    };
    let label = text.fit(label, size, (rect.width() - 16.0).max(0.0));
    text.draw_center(
        p,
        &label,
        rect.center().x,
        rect.center().y + text.scaled(size) * 0.36,
        size,
        ink,
        style == Pill::Primary,
    );
}

/// Pill button on the navy sidebar (all themes): ghost
/// white-alpha resting, accent when active, white wash on
/// hover.
#[allow(clippy::too_many_arguments)]
pub(crate) fn chrome_pill(
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
    rect: Rect,
    label: &str,
    active: bool,
    hover: bool,
    size: f32,
) {
    let rad = rect.height() / 2.0;
    if active {
        p.rounded_rect(rect, rad, ctx.accent_fill());
    } else if hover {
        p.rounded_rect(rect, rad, Color::WHITE.with_alpha(38));
    } else {
        p.rounded_rect(rect, rad, Color::WHITE.with_alpha(14));
    }
    if !active {
        p.border(rect, rad, 1.0, Color::WHITE.with_alpha(36));
    }
    let ink = if active {
        ctx.on_accent()
    } else {
        ctx.chrome_ink()
    };
    let label = text.fit(label, size, (rect.width() - 14.0).max(0.0));
    text.draw_center(
        p,
        &label,
        rect.center().x,
        rect.center().y + text.scaled(size) * 0.36,
        size,
        ink,
        active,
    );
}

/// Section heading with a small teal bar (detail/insights).
pub(crate) fn section_heading(
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
    label: &str,
    x: f32,
    y: f32,
) {
    p.rounded_rect(Rect::new(x, y - 11.0, 3.0, 14.0), 1.5, ctx.teal_mark());
    text.draw_bold(p, label, x + 10.0, y, 13.5, ctx.ink());
}

/// Navy title band in every theme (translucent in Glass):
/// small shared crab mark (18px, no tile), title/subtitle,
/// accent hairline below. The theme switcher is drawn by
/// [`draw_theme_switcher`] after the command pill so hit
/// (Tab) order stays capture/watch/insights/theme.
pub(crate) fn draw_title_bar(app: &App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    let w = ctx.w;
    let th = header_h();
    let (band, band_bottom) = if ctx.high_contrast {
        (ctx.pal.chrome, ctx.pal.chrome_bottom)
    } else {
        (ctx.design.surface_chrome, ctx.design.surface_chrome_bottom)
    };
    if ctx.design.is_glass() && band.a < 255 && !ctx.high_contrast {
        p.glass_panel(Rect::new(0.0, 0.0, w, th), 0.0, band, 7.0);
    } else {
        p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, th), 0.0, band, band_bottom);
    }
    // Accent hairline under the band: the one brand stripe.
    p.fill_rect(Rect::new(0.0, th - 2.0, w, 2.0), ctx.accent_mark());
    // Shared crab mark (suite-ui owner; no local copy),
    // monochrome accent at the 18px logo size, no tile.
    suite::crab_mark(
        p,
        Point::new(suite::space::lg() + LOGO_PX / 2.0, th / 2.0),
        LOGO_PX / 2.0,
        ctx.accent_mark(),
    );
    let tx = suite::space::lg() + LOGO_PX + suite::space::md();
    let m = crabby_suite_ui::density_metrics();
    let seg_bw = (62.0 * crabby_suite_ui::current_density().ui())
        .max(text.width("Glass", 12.5) + m.button_pad_x * 1.4);
    let title_max =
        (w - tx - (seg_bw * 3.0 + 8.0) - suite::space::lg() - suite::space::md()).max(0.0);
    let title_fit = text.fit_styled("Crabby Clipboard", 16.0, title_max, true);
    let sub_fit = text.fit(t("subtitle"), 12.0, title_max);
    let _ = app;
    if sub_fit.is_empty() || ui_scale() >= 1.5 {
        text.draw_bold(
            p,
            &title_fit,
            tx,
            th / 2.0 + text.scaled(16.0) * 0.36,
            16.0,
            ctx.chrome_ink(),
        );
    } else {
        text.draw_bold(p, &title_fit, tx, th / 2.0 - 2.0, 16.0, ctx.chrome_ink());
        text.draw(
            p,
            &sub_fit,
            tx,
            th / 2.0 + 14.0 * crabby_suite_ui::current_density().text(),
            12.0,
            ctx.chrome_muted(),
        );
    }
}

/// Segmented theme switcher on the title band: quiet track
/// on navy, raised cream active segment with navy ink
/// (Clock pattern). Hit ids `theme:*` unchanged.
pub(crate) fn draw_theme_switcher(app: &mut App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    let w = ctx.w;
    let th = header_h();
    let m = crabby_suite_ui::density_metrics();
    let bw = (62.0 * crabby_suite_ui::current_density().ui())
        .max(text.width("Glass", 12.5) + m.button_pad_x * 1.4);
    let bh = m.control_h * 0.86;
    let track = Rect::new(
        w - suite::space::lg() - bw * 3.0 - suite::space::sm(),
        (th - bh - 8.0) / 2.0,
        bw * 3.0 + 8.0,
        bh + 8.0,
    );
    let track_radius = (bh + 8.0) / 2.0;
    p.rounded_rect(track, track_radius, Color::WHITE.with_alpha(22));
    p.border(track, track_radius, 1.0, Color::WHITE.with_alpha(52));
    let labels = [
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ];
    let mut x = track.x() + 4.0;
    for (label, k) in labels {
        let r = Rect::new(x, track.y() + 4.0, bw, bh);
        let active = k == app.kind;
        if active {
            p.rounded_rect(
                r,
                bh / 2.0,
                if ctx.high_contrast {
                    ctx.pal.card
                } else {
                    Color::rgb(0xf4, 0xf7, 0xff)
                },
            );
        }
        text.draw_center(
            p,
            label,
            x + bw / 2.0,
            r.center().y + text.scaled(12.5) * 0.36,
            12.5,
            if active {
                if ctx.high_contrast {
                    ctx.pal.ink
                } else {
                    Color::rgb(0x0d, 0x26, 0x50)
                }
            } else {
                ctx.chrome_muted()
            },
            active,
        );
        app.hits.push_semantic(
            r,
            format!("theme:{}", label.to_ascii_lowercase()),
            HitMeta::button(format!("{label} theme"))
                .role(ui::Role::RadioButton)
                .selected(active)
                .checked(active)
                .group("Theme"),
        );
        x += bw;
    }
}

/// Navy status band (translucent in Glass), teal status
/// dot, message left, hint right (right capped at 45% so
/// the two never overlap). Same band as Clock/Paint.
pub(crate) fn draw_status_bar(app: &App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    let (w, h) = (ctx.w, ctx.h);
    let sh = suite::status_h();
    let band = if ctx.high_contrast {
        ctx.pal.chrome
    } else {
        ctx.design.surface_chrome
    };
    if ctx.design.is_glass() && band.a < 255 && !ctx.high_contrast {
        p.glass_panel(Rect::new(0.0, h - sh, w, sh), 0.0, band, 7.0);
    } else {
        p.fill_rect(Rect::new(0.0, h - sh, w, sh), band);
    }
    p.circle(
        Point::new(suite::space::lg() + 3.0, h - sh / 2.0),
        3.0,
        ctx.teal_mark(),
    );
    let right = if app.watch {
        t("watching_status")
    } else {
        t("shortcuts_hint")
    };
    let right_fit = text.fit(right, 12.0, (w * 0.45).max(0.0));
    let right_w = text.width(&right_fit, 12.0);
    let left_fit = text.fit(
        &app.status,
        12.0,
        (w - right_w - suite::space::xl() * 2.0 - 14.0).max(0.0),
    );
    let baseline = h - sh / 2.0 + text.scaled(12.0) * 0.36;
    text.draw(
        p,
        &left_fit,
        suite::space::lg() + 14.0,
        baseline,
        12.0,
        ctx.chrome_ink(),
    );
    text.draw_right(
        p,
        &right_fit,
        w - suite::space::lg(),
        baseline,
        12.0,
        ctx.chrome_muted(),
        false,
    );
}
