//! Command bar: the floating command pill under the title
//! band — Capture now (accent primary), Watch toggle,
//! Insights toggle, a teal separator, then the search field
//! inset in the same pill, with the demo badge at the right
//! when demo data is showing. One rounded surface with
//! clipped contents over the canvas surround (the unified
//! Paint/Text Editor/Terminal/Calculator/Clock command
//! surface). Hit ids and registration order are unchanged
//! (`capture`, `watch`, `insights`, `search-field`); the
//! theme radios register after, in `chrome`. Button hover
//! uses the shared suite-ui `HoverFades`/`hover_fill`
//! helper (slot category 1, as in Clock); reduced motion
//! snaps.

use super::*;
use crate::chrome::{begin_card, end_card};

/// Height of the command pill (controls inset inside it).
pub(crate) const COMMAND_H: f32 = 52.0;

/// Command-pill button geometry: one source for draw, hits
/// and tests. Buttons sit at the pill's left; the search
/// field takes the remaining width. Widths grow
/// sub-linearly with display scale and cap so the row fits
/// a 1280 laptop beside a usable search field. Pure in
/// (pill, scale).
pub(crate) fn command_geometry(pill: Rect, scale: f32) -> Vec<(Rect, &'static str)> {
    let defs: [(&'static str, f32); 3] =
        [("capture", 132.0), ("watch", 196.0), ("insights", 104.0)];
    let f = grown(1.0, scale, 0.6).min(1.15);
    let bh = COMMAND_H - 12.0;
    let by = pill.y() + 6.0;
    let mut x = pill.x() + 8.0;
    let mut buttons = Vec::with_capacity(defs.len());
    for (id, bw) in defs {
        let r = Rect::new(x, by, bw * f, bh);
        x += bw * f + 6.0;
        buttons.push((r, id));
    }
    buttons
}

pub(crate) fn draw_command_bar(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
    pill: Rect,
) {
    let design = &ctx.design;
    p.shadow(
        pill,
        design.radius_pill,
        Point::new(0.0, 3.0),
        12.0,
        ctx.shadow(),
    );
    begin_card(
        p,
        pill,
        design.radius_pill,
        if ctx.high_contrast {
            ctx.pal.card
        } else {
            design.surface_command
        },
        design.is_glass() && !ctx.high_contrast,
    );
    // In Glass the pill is navy chrome: its ink is chrome
    // ink, not dialog ink.
    let glass_pill = design.is_glass() && !ctx.high_contrast;
    let ink = if glass_pill {
        ctx.chrome_ink()
    } else {
        ctx.ink()
    };
    let muted = if glass_pill {
        ctx.chrome_muted()
    } else {
        ctx.muted()
    };
    let label_size = 13.0 / grown(1.0, ui_scale(), 0.35);
    let buttons = command_geometry(pill, ui_scale());
    for (i, (r, id)) in buttons.iter().enumerate() {
        let r = *r;
        let active = match *id {
            "capture" => true,
            "insights" => app.insights,
            _ => false,
        };
        // Shared hover fade: register unconditionally so
        // fade-out progresses after the pointer leaves.
        let fade = app
            .hover_fades
            .fade((1, i), !active && r.contains(app.hover));
        let rad = r.height() / 2.0;
        match *id {
            "capture" => {
                p.rounded_rect(r, rad, ctx.accent_fill());
                let label = text.fit(t("capture_now"), label_size, (r.width() - 16.0).max(0.0));
                text.draw_center(
                    p,
                    &label,
                    r.center().x,
                    r.center().y + text.scaled(label_size) * 0.36,
                    label_size,
                    ctx.on_accent(),
                    true,
                );
                app.hits.push_semantic(
                    r,
                    "capture",
                    HitMeta::button(t("capture_now")).access_key('c'),
                );
            }
            "watch" => {
                // Toggle pill: label left, switch right.
                if fade > 0.001 {
                    p.rounded_rect(
                        r,
                        rad,
                        crabby_suite_ui::hover_fill(
                            if glass_pill {
                                Color::WHITE.with_alpha(28)
                            } else {
                                ctx.teal_soft()
                            },
                            fade,
                        ),
                    );
                }
                p.border(
                    r,
                    rad,
                    1.0,
                    if glass_pill {
                        Color::WHITE.with_alpha(36)
                    } else {
                        ctx.border()
                    },
                );
                let label = text.fit(
                    t("watch_clipboard"),
                    label_size,
                    (r.width() - 62.0).max(0.0),
                );
                text.draw(
                    p,
                    &label,
                    r.x() + 14.0,
                    r.center().y + text.scaled(label_size) * 0.36,
                    label_size,
                    ink,
                );
                let sw = Rect::new(r.right() - 50.0, r.center().y - 11.0, 36.0, 22.0);
                p.rounded_rect(
                    sw,
                    11.0,
                    if app.watch {
                        ctx.teal_mark()
                    } else if glass_pill {
                        Color::WHITE.with_alpha(40)
                    } else {
                        ctx.border()
                    },
                );
                p.border(sw, 11.0, 1.0, ctx.border());
                p.circle(
                    Point::new(
                        if app.watch {
                            sw.right() - 11.0
                        } else {
                            sw.x() + 11.0
                        },
                        sw.center().y,
                    ),
                    8.0,
                    Color::WHITE,
                );
                app.hits.push_semantic(
                    r,
                    "watch",
                    HitMeta::button(t("watch_clipboard"))
                        .role(ui::Role::ToggleButton)
                        .checked(app.watch)
                        .access_key('w'),
                );
            }
            _ => {
                // Insights toggle.
                if active {
                    p.rounded_rect(r, rad, ctx.accent_fill());
                } else if fade > 0.001 {
                    p.rounded_rect(
                        r,
                        rad,
                        crabby_suite_ui::hover_fill(
                            if glass_pill {
                                Color::WHITE.with_alpha(28)
                            } else {
                                ctx.teal_soft()
                            },
                            fade,
                        ),
                    );
                }
                if !active {
                    p.border(
                        r,
                        rad,
                        1.0,
                        if glass_pill {
                            Color::WHITE.with_alpha(36)
                        } else {
                            ctx.border()
                        },
                    );
                }
                let label = text.fit(t("insights"), label_size, (r.width() - 16.0).max(0.0));
                text.draw_center(
                    p,
                    &label,
                    r.center().x,
                    r.center().y + text.scaled(label_size) * 0.36,
                    label_size,
                    if active { ctx.on_accent() } else { ink },
                    active,
                );
                app.hits.push_semantic(
                    r,
                    "insights",
                    HitMeta::button(t("history_insights"))
                        .role(ui::Role::ToggleButton)
                        .checked(app.insights)
                        .access_key('i'),
                );
            }
        }
    }
    // Teal group separator before the search field.
    let sep_x = buttons
        .last()
        .map(|b| b.0.right() + 8.0)
        .unwrap_or(pill.x());
    p.line(
        Point::new(sep_x, pill.y() + 10.0),
        Point::new(sep_x, pill.bottom() - 10.0),
        1.5,
        ctx.teal_mark(),
    );
    // Search field inset in the pill; demo badge reserves
    // its width at the right so search text never slides
    // under it.
    let demo_w = if app.demo {
        text.width(t("demo_data"), 11.0) + 44.0
    } else {
        0.0
    };
    let search = Rect::new(
        sep_x + 10.0,
        pill.y() + 6.0,
        (pill.right() - 8.0 - demo_w - (sep_x + 10.0)).max(0.0),
        COMMAND_H - 12.0,
    );
    let srad = search.height() / 2.0;
    p.rounded_rect(
        search,
        srad,
        if glass_pill {
            Color::WHITE.with_alpha(18)
        } else {
            ctx.surface_field()
        },
    );
    p.border(
        search,
        srad,
        if app.focus == Focus::Search { 1.8 } else { 1.0 },
        if app.focus == Focus::Search {
            ctx.accent_ink()
        } else if glass_pill {
            Color::WHITE.with_alpha(36)
        } else {
            ctx.border()
        },
    );
    p.circle_border(
        Point::new(search.x() + 20.0, search.center().y),
        7.0,
        2.0,
        muted,
    );
    p.line(
        Point::new(search.x() + 25.0, search.center().y + 5.0),
        Point::new(search.x() + 30.0, search.center().y + 10.0),
        2.2,
        muted,
    );
    let shown = if app.query.is_empty() {
        t("search_placeholder").to_string()
    } else {
        app.query.clone()
    };
    text.draw(
        p,
        &text.fit(&shown, 13.5, (search.width() - 56.0).max(0.0)),
        search.x() + 40.0,
        search.center().y + text.scaled(13.5) * 0.36,
        13.5,
        if app.query.is_empty() { muted } else { ink },
    );
    // Typed text is echoed into the accessible name only
    // when it does not itself look like a secret: a search
    // probe or manual paste of a token must not reach the
    // semantics tree verbatim.
    let search_label = if app.query.is_empty() {
        t("search_history").to_string()
    } else if looks_sensitive(&app.query) {
        t("search_sensitive").to_string()
    } else {
        tf("search_query", &[("query", &app.query)])
    };
    app.hits.push_semantic(
        search,
        "search-field",
        HitMeta::button(search_label)
            .role(ui::Role::TextField)
            .access_key('f')
            .shortcut("Ctrl+F"),
    );
    if app.demo {
        let label = t("demo_data");
        let cw = demo_w - 12.0;
        let r = Rect::new(
            pill.right() - cw - 8.0,
            pill.y() + (COMMAND_H - 22.0) / 2.0,
            cw,
            22.0,
        );
        p.rounded_rect(r, 11.0, design.accent_soft);
        p.border(r, 11.0, 1.0, ctx.accent_mark().with_alpha(160));
        p.circle(
            Point::new(r.x() + 12.0, r.center().y),
            3.0,
            ctx.accent_ink(),
        );
        text.draw(
            p,
            label,
            r.x() + 21.0,
            r.center().y + text.scaled(11.0) * 0.36,
            11.0,
            if glass_pill {
                ctx.chrome_ink()
            } else {
                ctx.accent_ink()
            },
        );
    }
    end_card(
        p,
        pill,
        design.radius_pill,
        if ctx.high_contrast {
            ctx.pal.border
        } else {
            design.surface_command_border
        },
    );
}
