//! Archive chrome: window background, navy title band with
//! the small shared crab mark, theme segmented control,
//! floating status pill, and the shared small controls every
//! region draws with (pill buttons, file/folder marks).
//! Hit ids and Tab order are unchanged by the extraction.

use super::*;

/// Floating status pill inset in the reserved status band:
/// layout heights are unchanged, the pill floats over the
/// background with a shadow instead of a flat chrome strip.
pub(crate) fn status_pill_rect(w: f32, h: f32) -> Rect {
    Rect::new(
        14.0,
        h - status_h() + 2.0,
        (w - 28.0).max(120.0),
        (status_h() - 6.0).max(18.0),
    )
}

pub(crate) fn draw_folder(p: &mut Painter, x: f32, y: f32) {
    let c = Color::rgb(0xf2, 0xc1, 0x4c);
    p.rounded_rect(Rect::new(x, y + 3.0, 20.0, 14.0), 3.0, c);
    p.rounded_rect(Rect::new(x, y, 10.0, 6.0), 2.0, c);
}
pub(crate) fn draw_file(p: &mut Painter, x: f32, y: f32, design: &ArchiveDesign) {
    p.rounded_rect(Rect::new(x + 3.0, y, 14.0, 18.0), 2.0, design.surface_key);
    p.border(Rect::new(x + 3.0, y, 14.0, 18.0), 2.0, 1.0, design.border);
    p.fill_rect(Rect::new(x + 6.0, y + 5.0, 8.0, 2.0), design.accent_fill);
    p.fill_rect(Rect::new(x + 6.0, y + 9.0, 8.0, 2.0), design.muted);
    p.fill_rect(Rect::new(x + 6.0, y + 13.0, 5.0, 2.0), design.muted);
}

/// Pill button on content/card surfaces (command bar, listing
/// controls, dialogs): coral primary, teal-soft hover with a
/// teal ring, hairline resting border, dimmed when disabled.
/// Mirrors PDF's `pill_button`; label is fitted, never spilled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pill_button(
    p: &mut Painter,
    text: &Text,
    design: &ArchiveDesign,
    rect: Rect,
    label: &str,
    primary: bool,
    enabled: bool,
    hover_fade: f32,
    size: f32,
) {
    let rad = rect.height() / 2.0;
    if primary && enabled {
        p.rounded_rect(rect, rad, design.accent_fill);
    } else {
        p.rounded_rect(rect, rad, design.surface_key);
        if hover_fade > 0.0 && enabled {
            // Shared hover fade over the resting key surface.
            p.rounded_rect(
                rect,
                rad,
                crabby_suite_ui::hover_fill(design.teal_soft, hover_fade),
            );
            p.border(
                rect,
                rad,
                1.0,
                crabby_suite_ui::hover_fill(design.teal.with_alpha(150), hover_fade),
            );
        } else {
            p.border(rect, rad, 1.0, design.border);
        }
    }
    let ink = if !enabled {
        design.muted
    } else if primary {
        design.on_accent
    } else {
        design.ink
    };
    let label = text.fit(label, size, rect.width() - 14.0);
    let lw = text.width(&label, size);
    text.draw(
        p,
        &label,
        rect.center().x - lw / 2.0,
        rect.center().y + 4.5 * scale_s(),
        size,
        ink,
    );
}

pub(crate) fn draw_background_and_title(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
) {
    // Background: paper (light), teal-tinted navy (dark),
    // deep teal-navy gradient + teal/coral glow (glass).
    // Translucent glass surfaces sit over this; no full-pane
    // blur pass runs per frame.
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, ctx.w, ctx.h),
        0.0,
        ctx.design.surface_canvas,
        ctx.design.surface_canvas_bottom,
    );
    if ctx.design.is_glass() {
        p.circle(
            Point::new(ctx.w * 0.86, ctx.h * 0.12),
            190.0,
            ctx.design.teal.with_alpha(38),
        );
        p.circle(
            Point::new(ctx.w * 0.08, ctx.h * 0.92),
            140.0,
            crabby_suite_ui::CRAB.with_alpha(24),
        );
        p.circle(
            Point::new(ctx.w * 0.55, ctx.h * 0.98),
            170.0,
            ctx.design.teal.with_alpha(20),
        );
    } else if ctx.design.kind == ThemeKind::Dark {
        p.circle(
            Point::new(ctx.w * 0.90, ctx.h * 0.08),
            150.0,
            ctx.design.teal.with_alpha(15),
        );
    }

    // Title chrome: dark teal-navy in every theme, gradient
    // + teal hairline. Small crab mark, no app-icon tile.
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, ctx.w, title_h()),
        0.0,
        ctx.design.surface_chrome,
        ctx.design.surface_chrome_bottom,
    );
    p.fill_rect(
        Rect::new(0.0, title_h() - 1.0, ctx.w, 1.0),
        ctx.accent_mark().with_alpha(160),
    );
    suite::crab_mark(
        p,
        Point::new(26.0 * scale_s(), title_h() / 2.0),
        theme::LOGO_PX / 2.0 * scale_s(),
        ctx.accent_mark(),
    );
    text.draw(
        p,
        "Crabby Archive",
        46.0 * scale_s(),
        25.0 * scale_s(),
        16.0,
        Color::WHITE,
    );
    let sub = format!(
        "{}  \u{00b7}  {}  \u{00b7}  {} files  \u{00b7}  {}{}",
        app.doc.display_name,
        app.doc.format.label(),
        app.doc.file_count(),
        format_size(app.doc.archive_size),
        if app.is_sample {
            "  \u{00b7}  SAMPLE"
        } else {
            ""
        }
    );
    // Fitted clear of the theme segmented track.
    let sub_max = (theme_seg_rect(ctx.w, 0).x() - 12.0 - 46.0 * scale_s()).max(80.0);
    text.draw(
        p,
        &text.fit(&sub, 12.0, sub_max),
        46.0 * scale_s(),
        43.0 * scale_s(),
        12.0,
        Color::WHITE.with_alpha(178),
    );

    // Theme segmented control: one pill track, coral thumb.
    {
        let first = theme_seg_rect(ctx.w, 0);
        let last = theme_seg_rect(ctx.w, 2);
        let track = Rect::new(
            first.x() - 4.0,
            first.y() - 4.0,
            last.right() - first.x() + 8.0,
            first.height() + 8.0,
        );
        let rad = track.height() / 2.0;
        p.rounded_rect(track, rad, Color::WHITE.with_alpha(14));
        p.border(track, rad, 1.0, Color::WHITE.with_alpha(38));
        for (kind, r, label) in theme_segments(ctx.w, app) {
            let active = ctx.design.kind == kind;
            if active {
                p.rounded_rect(r, r.height() / 2.0, ctx.design.accent_fill);
            } else if r.contains(app.hover) {
                p.rounded_rect(r, r.height() / 2.0, Color::WHITE.with_alpha(24));
            }
            let label = text.fit(label, 12.5, r.width() - 8.0);
            let lw = text.width(&label, 12.5);
            text.draw(
                p,
                &label,
                r.center().x - lw / 2.0,
                r.center().y + 4.5 * scale_s(),
                12.5,
                if active {
                    ctx.design.on_accent
                } else {
                    Color::WHITE.with_alpha(205)
                },
            );
        }
    }
}

pub(crate) fn draw_status_pill(app: &mut App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    // Floating status pill: dark teal-navy chrome gradient,
    // shadow, teal dot; status left, key hints right. It
    // floats in the reserved status band, so no layout moves.
    let pill = status_pill_rect(ctx.w, ctx.h);
    let pill_rad = pill.height() / 2.0;
    p.rounded_rect(
        Rect::new(pill.x(), pill.y() + 2.0, pill.width(), pill.height()),
        pill_rad,
        ctx.design.shadow,
    );
    p.rounded_rect_gradient(
        pill,
        pill_rad,
        ctx.design.surface_chrome_bottom,
        ctx.design.surface_chrome,
    );
    p.border(pill, pill_rad, 1.0, ctx.design.teal.with_alpha(80));
    p.circle(
        Point::new(pill.x() + 16.0, pill.center().y),
        3.5,
        ctx.teal_mark(),
    );
    let keys = if scale_s() > 1.3 {
        "Tab \u{00b7} E extract \u{00b7} T test \u{00b7} I inspect \u{00b7} P preview \u{00b7} C convert \u{00b7} D edit"
    } else {
        "Tab focus  \u{00b7}  E extract  \u{00b7}  T test  \u{00b7}  I inspect  \u{00b7}  P preview  \u{00b7}  C convert  \u{00b7}  D edit  \u{00b7}  Ctrl+F filter"
    };
    let keys_w = text.width(keys, 12.0);
    let status = text.fit(&app.status, 12.0, (pill.width() - keys_w - 64.0).max(80.0));
    text.draw(
        p,
        &status,
        pill.x() + 28.0,
        pill.center().y + 4.5 * scale_s(),
        12.0,
        Color::WHITE,
    );
    text.draw_right(
        p,
        keys,
        pill.right() - 16.0,
        pill.center().y + 4.5 * scale_s(),
        12.0,
        Color::WHITE.with_alpha(178),
        false,
    );
}
