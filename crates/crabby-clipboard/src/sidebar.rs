//! Sidebar region: navy filter rail (watch honesty
//! caption, kind/pinned filters with counts, manual add,
//! history stats, clear-sensitive/clear-unpinned danger
//! pills). Hit ids unchanged (`filter:*`, `manual-field`,
//! `manual-add`, `clear-sensitive`, `clear-unpinned`).
//! Filter-row hover uses the shared suite-ui
//! `HoverFades`/`hover_fill` helper (slot category 2).

use super::*;
use crate::chrome::{begin_card, chrome_pill, end_card};

pub(crate) fn draw_sidebar(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    // Navy sidebar in every theme (translucent chrome in
    // Glass, opaque under reduced transparency/HC); ink is
    // chrome ink throughout. Contents clipped to the card.
    let panel = Rect::new(x, y, w, h);
    begin_card(
        p,
        panel,
        ctx.design.radius_card,
        ctx.surface_sidebar(),
        ctx.design.is_glass() && !ctx.high_contrast,
    );
    let ink = ctx.chrome_ink();
    let muted = ctx.chrome_muted();
    // Watch honesty caption (the toggle lives in the header
    // command pill now): no background watcher exists.
    p.circle(
        Point::new(x + 20.0, y + 24.0),
        3.5,
        if app.watch { ctx.teal_mark() } else { muted },
    );
    text.draw(
        p,
        &text.fit(t("watch_hint"), 11.5, w - 48.0),
        x + 30.0,
        y + 28.0,
        11.5,
        muted,
    );

    let mut cy = y + 58.0;
    text.draw_bold(p, t("filter"), x + 16.0, cy, 13.0, muted);
    cy += 16.0;
    let filters: [(String, Filter, usize); 9] = [
        (
            t("filter_all").into(),
            Filter::All,
            app.history.entries.len(),
        ),
        (
            t("filter_pinned").into(),
            Filter::Pinned,
            app.history.pinned_count(),
        ),
        (
            t("kind_url").into(),
            Filter::Kind(EntryKind::Url),
            app.history.count_kind(EntryKind::Url),
        ),
        (
            t("kind_email").into(),
            Filter::Kind(EntryKind::Email),
            app.history.count_kind(EntryKind::Email),
        ),
        (
            t("kind_path").into(),
            Filter::Kind(EntryKind::Path),
            app.history.count_kind(EntryKind::Path),
        ),
        (
            t("kind_colour").into(),
            Filter::Kind(EntryKind::Color),
            app.history.count_kind(EntryKind::Color),
        ),
        (
            t("kind_number").into(),
            Filter::Kind(EntryKind::Number),
            app.history.count_kind(EntryKind::Number),
        ),
        (
            t("kind_code").into(),
            Filter::Kind(EntryKind::Code),
            app.history.count_kind(EntryKind::Code),
        ),
        (
            t("kind_text").into(),
            Filter::Kind(EntryKind::Text),
            app.history.count_kind(EntryKind::Text),
        ),
    ];
    // Rows shrink to fit the panel at display scale so the
    // manual block never overlaps the anchored stats/clear
    // block (fixed chrome above/below the filter list).
    let row_h = grown(34.0, ui_scale(), 0.4).min(((h - 372.0) / 9.0).max(24.0));
    for (fi, (label, filter, count)) in filters.into_iter().enumerate() {
        let r = Rect::new(x + 12.0, cy, w - 24.0, row_h - 3.0);
        let active = app.filter == filter;
        // Shared hover fade (slot category 2 = sidebar rows).
        let fade = app
            .hover_fades
            .fade((2, fi), !active && r.contains(app.hover));
        if active {
            p.rounded_rect(r, 9.0, ctx.accent_fill());
        } else if fade > 0.001 {
            p.rounded_rect(
                r,
                9.0,
                crabby_suite_ui::hover_fill(Color::WHITE.with_alpha(24), fade),
            );
        }
        let baseline = r.center().y + text.scaled(13.5) * 0.36;
        text.draw(
            p,
            &text.fit(&label, 13.5, w - 84.0),
            x + 26.0,
            baseline,
            13.5,
            if active { ctx.on_accent() } else { ink },
        );
        text.draw_right(
            p,
            &count.to_string(),
            x + w - 26.0,
            baseline,
            12.5,
            if active {
                Color::WHITE.with_alpha(220)
            } else {
                muted
            },
            false,
        );
        let id = match filter {
            Filter::All => "filter:all".to_string(),
            Filter::Pinned => "filter:pinned".to_string(),
            Filter::Kind(k) => format!("filter:{}", k.label()),
        };
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(tf(
                "filter_a11y",
                &[
                    ("label", &label),
                    ("count", &count.to_string()),
                    (
                        "entries",
                        t(if count == 1 {
                            "entry_one"
                        } else {
                            "entry_many"
                        }),
                    ),
                ],
            ))
            .role(ui::Role::ListItem)
            .selected(active)
            .group(t("filter")),
        );
        cy += row_h;
    }

    cy += 14.0;
    text.draw_bold(p, t("add_manually"), x + 16.0, cy, 13.0, muted);
    cy += 16.0;
    let field = Rect::new(x + 16.0, cy, w - 32.0, 38.0);
    p.rounded_rect(field, 19.0, Color::WHITE.with_alpha(20));
    p.border(
        field,
        19.0,
        if app.focus == Focus::Manual { 1.8 } else { 1.0 },
        if app.focus == Focus::Manual {
            ctx.teal_mark()
        } else {
            Color::WHITE.with_alpha(55)
        },
    );
    let shown = if app.manual_text.is_empty() {
        t("manual_placeholder").to_string()
    } else {
        app.manual_text.clone()
    };
    text.draw(
        p,
        &text.fit(&shown, 13.0, w - 60.0),
        x + 30.0,
        field.center().y + text.scaled(13.0) * 0.36,
        13.0,
        if app.manual_text.is_empty() {
            muted
        } else {
            ink
        },
    );
    let manual_label = if app.manual_text.is_empty() {
        t("add_manually").to_string()
    } else if looks_sensitive(&app.manual_text) {
        t("manual_sensitive").to_string()
    } else {
        tf("manual_query", &[("text", &app.manual_text)])
    };
    app.hits.push_semantic(
        field,
        "manual-field",
        HitMeta::button(manual_label).role(ui::Role::TextField),
    );
    cy += 48.0;
    let add = Rect::new(x + 16.0, cy, w - 32.0, 36.0);
    chrome_pill(
        text,
        p,
        ctx,
        add,
        t("add_to_history"),
        false,
        add.contains(app.hover),
        13.5,
    );
    app.hits
        .push_semantic(add, "manual-add", HitMeta::button(t("add_to_history")));

    // History stats + sensitive panic button. The sensitive
    // count re-detects (sensitive_count) rather than trusting
    // stored flags (stats.sensitive), so the count and the
    // Clear button agree with what clear_sensitive removes.
    let stats = app.history.stats();
    let sensitive = app.history.sensitive_count();
    let stats_line = tf(
        "stats_line",
        &[
            ("total", &stats.total.to_string()),
            ("pinned", &stats.pinned.to_string()),
            ("sensitive", &sensitive.to_string()),
        ],
    );
    text.draw(
        p,
        &text.fit(&stats_line, 11.5, w - 32.0),
        x + 16.0,
        y + h - 164.0,
        11.5,
        muted,
    );
    let clear_sensitive = Rect::new(x + 16.0, y + h - 156.0, w - 32.0, 36.0);
    sidebar_danger_pill(
        text,
        p,
        ctx,
        clear_sensitive,
        t("clear_sensitive"),
        sensitive > 0,
        clear_sensitive.contains(app.hover),
    );
    app.hits.push_semantic(
        clear_sensitive,
        "clear-sensitive",
        HitMeta::button(tf(
            "clear_sensitive_a11y",
            &[("count", &sensitive.to_string())],
        ))
        .disabled(sensitive == 0),
    );
    let clear = Rect::new(x + 16.0, y + h - 112.0, w - 32.0, 36.0);
    sidebar_danger_pill(
        text,
        p,
        ctx,
        clear,
        t("clear_unpinned"),
        true,
        clear.contains(app.hover),
    );
    app.hits.push_semantic(
        clear,
        "clear-unpinned",
        HitMeta::button(t("clear_unpinned_a11y")),
    );
    let lines = text.wrap(t("sidebar_note"), 11.5, w - 32.0, 4);
    for (i, line) in lines.iter().enumerate() {
        text.draw(
            p,
            line,
            x + 16.0,
            y + h - 52.0 + i as f32 * 16.0,
            11.5,
            muted,
        );
    }
    end_card(p, panel, ctx.design.radius_card, ctx.border());
}

/// Danger pill on the navy sidebar: danger tint + ink that
/// stays readable on navy (the content danger token is
/// tuned for paper in Light).
pub(crate) fn sidebar_danger_pill(
    text: &Text,
    p: &mut Painter,
    ctx: &DrawCtx,
    rect: Rect,
    label: &str,
    enabled: bool,
    hover: bool,
) {
    let rad = rect.height() / 2.0;
    let tint = ctx.danger_on_dark();
    p.rounded_rect(
        rect,
        rad,
        tint.with_alpha(if hover && enabled { 52 } else { 30 }),
    );
    p.border(
        rect,
        rad,
        1.0,
        tint.with_alpha(if enabled { 150 } else { 70 }),
    );
    let label = text.fit(label, 13.5, (rect.width() - 16.0).max(0.0));
    text.draw_center(
        p,
        &label,
        rect.center().x,
        rect.center().y + text.scaled(13.5) * 0.36,
        13.5,
        if enabled { tint } else { tint.with_alpha(120) },
        false,
    );
}
