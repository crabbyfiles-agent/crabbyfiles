//! Content region: entry list (kind icons, masked
//! previews, pin/copy) and detail pane (body, facts,
//! transform preview/row, actions). Opaque clipped cards
//! in every theme; list-row hover uses the shared
//! `HoverFades`/`hover_fill` helper (slot category 0).
//! Sensitive entries stay masked here exactly as before:
//! previews/facts go through `safe_preview` /
//! `safe_detail_facts`, never the raw text.

use super::*;
use crate::chrome::{
    begin_card, begin_surface_card, end_card, end_surface_card, pill_button, section_heading, Pill,
};

pub(crate) fn kind_icon(p: &mut Painter, kind: EntryKind, c: Point, color: Color) {
    let (x, y) = (c.x, c.y);
    match kind {
        EntryKind::Url => {
            p.circle_border(c, 8.0, 2.0, color);
            p.line(Point::new(x - 8.0, y), Point::new(x + 8.0, y), 1.6, color);
            p.line(Point::new(x, y - 8.0), Point::new(x, y + 8.0), 1.6, color);
        }
        EntryKind::Email => {
            p.border(Rect::new(x - 9.0, y - 6.0, 18.0, 12.0), 2.0, 2.0, color);
            p.line(
                Point::new(x - 9.0, y - 6.0),
                Point::new(x, y + 1.0),
                2.0,
                color,
            );
            p.line(
                Point::new(x + 9.0, y - 6.0),
                Point::new(x, y + 1.0),
                2.0,
                color,
            );
        }
        EntryKind::Path => {
            p.polygon(
                &[
                    Point::new(x - 9.0, y - 5.0),
                    Point::new(x - 3.0, y - 5.0),
                    Point::new(x - 1.0, y - 2.0),
                    Point::new(x + 9.0, y - 2.0),
                    Point::new(x + 9.0, y + 7.0),
                    Point::new(x - 9.0, y + 7.0),
                ],
                color,
            );
        }
        EntryKind::Color => {
            p.circle_border(c, 7.0, 2.4, color);
            p.circle(c, 3.0, color);
        }
        EntryKind::Number => {
            p.line(
                Point::new(x - 3.0, y - 8.0),
                Point::new(x - 5.0, y + 8.0),
                2.2,
                color,
            );
            p.line(
                Point::new(x + 5.0, y - 8.0),
                Point::new(x + 3.0, y + 8.0),
                2.2,
                color,
            );
            p.line(
                Point::new(x - 8.0, y - 3.0),
                Point::new(x + 8.0, y - 3.0),
                2.2,
                color,
            );
            p.line(
                Point::new(x - 8.0, y + 3.0),
                Point::new(x + 8.0, y + 3.0),
                2.2,
                color,
            );
        }
        EntryKind::Code => {
            p.line(
                Point::new(x - 3.0, y - 7.0),
                Point::new(x - 9.0, y),
                2.4,
                color,
            );
            p.line(
                Point::new(x - 9.0, y),
                Point::new(x - 3.0, y + 7.0),
                2.4,
                color,
            );
            p.line(
                Point::new(x + 3.0, y - 7.0),
                Point::new(x + 9.0, y),
                2.4,
                color,
            );
            p.line(
                Point::new(x + 9.0, y),
                Point::new(x + 3.0, y + 7.0),
                2.4,
                color,
            );
        }
        EntryKind::Text => {
            for i in 0..3 {
                let ly = y - 6.0 + i as f32 * 6.0;
                p.line(
                    Point::new(x - 8.0, ly),
                    Point::new(x + if i == 2 { 2.0 } else { 8.0 }, ly),
                    2.2,
                    color,
                );
            }
        }
    }
}

pub(crate) fn pin_icon(p: &mut Painter, c: Point, color: Color, filled: bool) {
    if filled {
        p.circle(c, 5.0, color);
        p.line(
            Point::new(c.x, c.y + 4.0),
            Point::new(c.x, c.y + 10.0),
            2.4,
            color,
        );
    } else {
        p.circle_border(c, 5.0, 2.0, color);
        p.line(
            Point::new(c.x, c.y + 4.0),
            Point::new(c.x, c.y + 10.0),
            2.0,
            color,
        );
    }
}

/// Command-pill header geometry: one source for draw, hits
/// and tests. Groups: Capture · Watch/Insights ·
/// Light/Dark/Glass segmented (flush segments, English
/// labels per Media/PDF/Image precedent; a11y names stay
/// the existing "Light theme" radio names, one Tab stop
/// via the roving Theme group). Pure in (w, scale) so
/// geometry tests exercise the real layout at any scale;
/// widths grow sub-linearly and cap so the pill row fits

pub(crate) fn draw_list(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    // Cloned: rows register hits on `app` while iterating.
    let visible = app.visible();
    if visible.is_empty() {
        let panel = Rect::new(x, y, w, h);
        begin_surface_card(p, panel, ctx);
        // An empty result from a search/filter is not an
        // empty history; say which one it is.
        let message = if !app.query.trim().is_empty() || app.filter != Filter::All {
            t("no_matches")
        } else {
            t("empty_history")
        };
        let lines = text.wrap(message, 14.0, w - 40.0, 5);
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                x + 20.0,
                y + 40.0 + i as f32 * 21.0,
                14.0,
                ctx.muted(),
            );
        }
        end_surface_card(p, panel, ctx);
        return;
    }
    let row_h = grown(72.0, ui_scale(), 0.35);
    let now = app.now();
    let mut cy = y;
    for (row_idx, entry) in visible.iter().skip(app.list_scroll).enumerate() {
        if cy + row_h > y + h {
            break;
        }
        let r = Rect::new(x, cy, w, row_h - 8.0);
        // Opaque clipped card in every theme (Glass rule:
        // entry previews are reading material).
        begin_card(
            p,
            r,
            ctx.design.radius_card,
            ctx.surface_card_opaque(),
            false,
        );
        let selected = app.selected == Some(entry.id);
        // Shared hover fade (slot category 0 = list rows),
        // keyed by visible position so it stays stable.
        let fade = app.hover_fades.fade(
            (0, app.list_scroll + row_idx),
            !selected && r.contains(app.hover),
        );
        if selected {
            p.rounded_rect(r, ctx.design.radius_card, ctx.teal_soft());
            p.rounded_rect(
                Rect::new(r.x() + 5.0, r.y() + 10.0, 3.0, r.height() - 20.0),
                1.5,
                ctx.teal_mark(),
            );
        } else if fade > 0.001 {
            p.rounded_rect(
                r,
                ctx.design.radius_card,
                crabby_suite_ui::hover_fill(ctx.teal_soft(), fade),
            );
        }
        // Kind icon in a tinted disc; colour entries show swatch.
        let disc_c = Point::new(x + 34.0, cy + 32.0);
        if entry.kind == EntryKind::Color && !entry_is_sensitive(entry) {
            let color = parse_color(&entry.text).unwrap_or(0xff88_8888);
            p.circle(disc_c, 17.0, Color::from_argb_u32(color));
            p.circle_border(disc_c, 17.0, 1.0, ctx.border());
        } else {
            p.circle(disc_c, 17.0, ctx.teal_soft());
            kind_icon(
                p,
                entry.kind,
                disc_c,
                if entry_is_sensitive(entry) {
                    ctx.danger()
                } else {
                    ctx.teal_mark()
                },
            );
        }
        let preview = text.fit(&safe_preview(&entry), 14.5, w - 204.0);
        text.draw_bold(p, &preview, x + 64.0, cy + 30.0, 14.5, ctx.ink());
        let meta = format!(
            "{} · {} · {}{}",
            kind_label(entry.kind),
            relative_time(now, entry.created_unix),
            source_label(entry.source),
            if entry_is_sensitive(entry) {
                t("sensitive_suffix")
            } else {
                ""
            }
        );
        text.draw(
            p,
            &meta,
            x + 64.0,
            cy + 52.0,
            12.0,
            if entry_is_sensitive(&entry) {
                ctx.danger()
            } else {
                ctx.muted()
            },
        );
        // Pin + copy buttons.
        let pin_r = Rect::new(x + w - 126.0, cy + 14.0, 38.0, 36.0);
        if pin_r.contains(app.hover) {
            p.rounded_rect(pin_r, 18.0, ctx.teal_soft());
        }
        pin_icon(
            p,
            Point::new(pin_r.x() + 19.0, pin_r.y() + 14.0),
            if entry.pinned {
                ctx.accent_mark()
            } else {
                ctx.faint()
            },
            entry.pinned,
        );
        let copy_r = Rect::new(x + w - 82.0, cy + 14.0, 72.0, 36.0);
        pill_button(
            text,
            p,
            ctx,
            copy_r,
            t("copy"),
            Pill::Ghost,
            copy_r.contains(app.hover),
            11.5,
        );
        // Accessible name uses the (masked for sensitive
        // entries) preview only: the secret itself never
        // reaches the semantics tree.
        let mut entry_label = format!(
            "{}, {}, {}, {}",
            safe_preview(&entry),
            kind_label(entry.kind),
            relative_time(now, entry.created_unix),
            source_label(entry.source)
        );
        if entry.pinned {
            entry_label.push_str(t("pinned_suffix"));
        }
        if entry_is_sensitive(&entry) {
            entry_label.push_str(t("sensitive_masked_suffix"));
        }
        app.hits.push_semantic(
            r,
            format!("entry:{}", entry.id),
            HitMeta::button(entry_label)
                .role(ui::Role::ListItem)
                .selected(selected)
                .group(t("entries_group")),
        );
        app.hits.push_semantic(
            pin_r,
            format!("act-pin:{}", entry.id),
            HitMeta::button(tf(
                if entry.pinned {
                    "unpin_entry"
                } else {
                    "pin_entry"
                },
                &[("preview", &safe_preview(&entry))],
            ))
            .role(ui::Role::ToggleButton)
            .checked(entry.pinned)
            .shortcut("Ctrl+P"),
        );
        app.hits.push_semantic(
            copy_r,
            format!("act-copy:{}", entry.id),
            HitMeta::button(tf("copy_entry", &[("preview", &safe_preview(&entry))])),
        );
        end_card(
            p,
            r,
            ctx.design.radius_card,
            if selected {
                ctx.teal_mark()
            } else {
                ctx.border()
            },
        );
        if selected {
            p.border(r, ctx.design.radius_card, 1.8, ctx.teal_mark());
        }
        cy += row_h;
    }
    if visible.len() > app.list_scroll + ((h / row_h) as usize) {
        text.draw_center(
            p,
            t("scroll_more"),
            x + w / 2.0,
            y + h - 6.0,
            11.5,
            ctx.faint(),
            false,
        );
    }
}

pub(crate) fn parse_color(text: &str) -> Option<u32> {
    let hex = text.trim().strip_prefix('#')?;
    match hex.len() {
        6 => u32::from_str_radix(hex, 16).ok().map(|v| 0xff00_0000 | v),
        3 => {
            let v = u32::from_str_radix(hex, 16).ok()?;
            let (r, g, b) = ((v >> 8) & 0xf, (v >> 4) & 0xf, v & 0xf);
            Some(0xff00_0000 | (r * 17) << 16 | (g * 17) << 8 | (b * 17))
        }
        8 => u32::from_str_radix(hex, 16).ok(),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_detail(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let panel = Rect::new(x, y, w, h);
    // Detail reading surface: opaque clipped card in every
    // theme (Glass rule), contents clipped to the radius.
    begin_surface_card(p, panel, ctx);
    let Some(entry) = app.selected.and_then(|id| app.history.get(id).cloned()) else {
        text.draw(p, t("select_entry"), x + 20.0, y + 40.0, 14.0, ctx.muted());
        end_surface_card(p, panel, ctx);
        return;
    };
    section_heading(text, p, ctx, kind_label(entry.kind), x + 18.0, y + 32.0);
    let mut chip_x = x + 18.0 + text.width(kind_label(entry.kind), 13.5) + 26.0;
    if entry.pinned {
        {
            let label = t("pinned_chip");
            let cw = text.width(label, 11.5) + 18.0;
            let chip = Rect::new(chip_x, y + 16.0, cw, 22.0);
            p.rounded_rect(chip, 11.0, ctx.teal_soft());
            p.border(chip, 11.0, 1.0, ctx.teal_mark().with_alpha(120));
            text.draw(p, label, chip_x + 9.0, y + 31.5, 11.5, ctx.teal_mark());
            chip_x += cw + 8.0;
        }
    }
    if entry_is_sensitive(&entry) {
        let label = t("sensitive_chip");
        let cw = text.width(label, 11.5) + 18.0;
        p.rounded_rect(
            Rect::new(chip_x, y + 16.0, cw, 22.0),
            11.0,
            ctx.danger().with_alpha(30),
        );
        text.draw(p, label, chip_x + 9.0, y + 31.5, 11.5, ctx.danger());
    }
    // Body.
    let sensitive = entry_is_sensitive(&entry);
    let revealed = !sensitive || app.revealed == Some(entry.id);
    let body = if revealed {
        display_safe(&entry.text)
    } else {
        tf("masked_body", &[("preview", &masked_preview(&entry.text))])
    };
    // Preview card fills the pane above the facts card.
    let facts_pre = safe_detail_facts(&entry);
    let fact_h_pre = 54.0 + (facts_pre.len() + 3) as f32 * 24.0;
    let preview_bottom = y + h - 196.0 - fact_h_pre - 32.0;
    if preview_bottom > y + 110.0 {
        let preview_card = Rect::new(x + 18.0, y + 52.0, w - 36.0, preview_bottom - (y + 52.0));
        p.rounded_rect(
            preview_card,
            ctx.design.radius_control,
            ctx.surface_card_opaque(),
        );
        p.border(preview_card, ctx.design.radius_control, 1.0, ctx.border());
    }
    let mut cy = y + 84.0;
    for para in body.split('\n') {
        if para.is_empty() {
            cy += 12.0;
            continue;
        }
        for line in text.wrap(para, 14.5, w - 76.0, 3) {
            if cy > y + h - 236.0 {
                break;
            }
            text.draw(p, &line, x + 34.0, cy, 14.5, ctx.ink());
            cy += 21.0;
        }
        if cy > y + h - 236.0 {
            text.draw(p, "…", x + 34.0, cy, 14.5, ctx.muted());
            break;
        }
    }
    // Kind-specific facts card: fills the detail pane with
    // useful, honest metadata instead of empty paper.
    let facts = safe_detail_facts(&entry);
    let fact_h = 54.0 + (facts.len() + 3) as f32 * 24.0;
    let fact_y = (y + h - 196.0 - fact_h - 18.0).max(cy + 14.0);
    let fact_card = Rect::new(x + 18.0, fact_y, w - 36.0, fact_h);
    p.rounded_rect(
        fact_card,
        ctx.design.radius_control,
        ctx.surface_card_opaque(),
    );
    p.border(fact_card, ctx.design.radius_control, 1.0, ctx.border());
    if entry.kind == EntryKind::Color && !sensitive {
        if let Some(c) = parse_color(&entry.text) {
            p.rounded_rect(
                Rect::new(fact_card.x() + 14.0, fact_y + 10.0, 26.0, 26.0),
                7.0,
                Color::from_argb_u32(c),
            );
            p.border(
                Rect::new(fact_card.x() + 14.0, fact_y + 10.0, 26.0, 26.0),
                7.0,
                1.0,
                ctx.border(),
            );
        }
    }
    text.draw_bold(
        p,
        t("details"),
        fact_card.x() + 52.0,
        fact_y + 27.0,
        12.5,
        ctx.ink(),
    );
    for (i, (label, value)) in facts.iter().enumerate() {
        let ry = fact_y + 52.0 + i as f32 * 24.0;
        text.draw(p, label, fact_card.x() + 16.0, ry, 12.5, ctx.faint());
        let shown = text.fit(value, 12.5, fact_card.width() - 150.0);
        text.draw_right(
            p,
            &shown,
            fact_card.right() - 16.0,
            ry,
            12.5,
            ctx.muted(),
            false,
        );
    }
    // Metadata, inside the same card (it used to spill below
    // the card border and read as a layout bug).
    let meta_y = fact_y + 52.0 + facts.len() as f32 * 24.0 + 12.0;
    p.fill_rect(
        Rect::new(
            fact_card.x() + 14.0,
            meta_y - 18.0,
            fact_card.width() - 28.0,
            1.0,
        ),
        ctx.border(),
    );
    let rows = [
        (
            t("captured"),
            format!(
                "{} ({})",
                relative_time(app.now(), entry.created_unix),
                source_label(entry.source)
            ),
        ),
        (
            t("size"),
            tf(
                "size_value",
                &[
                    ("chars", &entry.char_count().to_string()),
                    ("lines", &entry.line_count().to_string()),
                ],
            ),
        ),
        (
            t("copied_from_here"),
            tf("times_value", &[("count", &entry.copy_count.to_string())]),
        ),
    ];
    for (i, (label, value)) in rows.iter().enumerate() {
        let ry = meta_y + i as f32 * 24.0;
        text.draw(p, label, fact_card.x() + 16.0, ry, 12.5, ctx.faint());
        text.draw_right(
            p,
            value,
            fact_card.right() - 16.0,
            ry,
            12.5,
            ctx.muted(),
            false,
        );
    }
    // Transform preview: see the result (or the refusal)
    // before applying; Apply still adds a new entry.
    {
        let strip = Rect::new(x + 18.0, y + h - 206.0, w - 36.0, 86.0);
        p.rounded_rect(strip, ctx.design.radius_control, ctx.surface_card_opaque());
        p.border(strip, ctx.design.radius_control, 1.0, ctx.border());
        let tlabel = Transform::ALL[app.transform_index].label();
        text.draw_bold(
            p,
            &tf("preview_transform", &[("label", tlabel)]),
            strip.x() + 14.0,
            strip.y() + 22.0,
            12.0,
            ctx.muted(),
        );
        let (body, color) = match app.transform_preview() {
            Some(Ok(result)) if result == entry.text => {
                (t("transform_no_change").to_string(), ctx.muted())
            }
            Some(Ok(result)) => (display_safe(&result), ctx.ink()),
            Some(Err(e)) => (tf("transform_refused", &[("error", &e)]), ctx.danger()),
            None => (String::new(), ctx.muted()),
        };
        let mut ly = strip.y() + 44.0;
        for para in body.split('\n').take(2) {
            for line in text.wrap(para, 13.0, strip.width() - 28.0, 2) {
                if ly > strip.bottom() - 8.0 {
                    break;
                }
                text.draw(
                    p,
                    &text.fit(&line, 13.0, strip.width() - 28.0),
                    strip.x() + 14.0,
                    ly,
                    13.0,
                    color,
                );
                ly += 18.0;
            }
        }
    }
    // Transform row: cycle the engine transform, apply as a
    // new entry (original kept; sensitive entries refused).
    {
        let ty = y + h - 112.0;
        let row_h = crabby_suite_ui::density_metrics()
            .control_h
            .clamp(30.0, 36.0);
        text.draw(
            p,
            t("transform"),
            x + 20.0,
            ty + row_h / 2.0 + 4.5,
            12.5,
            ctx.muted(),
        );
        let prev_r = Rect::new(x + 104.0, ty, 38.0, row_h);
        let label_r = Rect::new(x + 148.0, ty, w - 148.0 - 196.0, row_h);
        let next_r = Rect::new(label_r.right() + 6.0, ty, 38.0, row_h);
        let apply_r = Rect::new(x + w - 142.0, ty, 122.0, row_h);
        for (r, label, id, name) in [
            (
                prev_r,
                "<",
                "transform-prev",
                t("prev_transform").to_string(),
            ),
            (
                next_r,
                ">",
                "transform-next",
                tf(
                    "next_transform",
                    &[("label", Transform::ALL[app.transform_index].label())],
                ),
            ),
        ] {
            p.rounded_rect(r, 9.0, ctx.surface_field());
            p.border(r, 9.0, 1.0, ctx.border());
            text.draw_center(
                p,
                label,
                r.center().x,
                ty + row_h / 2.0 + 5.0,
                15.0,
                ctx.ink(),
                true,
            );
            let mut meta = HitMeta::button(name);
            if id == "transform-next" {
                meta = meta.shortcut("Ctrl+T");
            }
            app.hits.push_semantic(r, id, meta);
        }
        p.rounded_rect(label_r, 9.0, ctx.surface_field());
        p.border(label_r, 9.0, 1.0, ctx.border());
        let tlabel = Transform::ALL[app.transform_index].label();
        app.hits.push_semantic(
            label_r,
            "transform-cycle",
            HitMeta::button(tf("transform_cycle", &[("label", tlabel)])),
        );
        text.draw(
            p,
            &text.fit(tlabel, 13.0, label_r.width() - 20.0),
            label_r.x() + 12.0,
            ty + row_h / 2.0 + 4.5,
            13.0,
            ctx.ink(),
        );
        let can = !entry_is_sensitive(&entry);
        pill_button(
            text,
            p,
            ctx,
            apply_r,
            if can {
                t("apply_as_new")
            } else {
                t("sensitive_no")
            },
            if can { Pill::Primary } else { Pill::Disabled },
            apply_r.contains(app.hover),
            12.5,
        );
        app.hits.push_semantic(
            apply_r,
            "transform-apply",
            HitMeta::button(tf(
                "apply_a11y",
                &[
                    ("label", tlabel),
                    (
                        "suffix",
                        if can {
                            ""
                        } else {
                            t("apply_unavailable_suffix")
                        },
                    ),
                ],
            ))
            .disabled(!can)
            .shortcut("Ctrl+U"),
        );
    }
    // Actions.
    let by = y + h - 58.0;
    let bw = (w - 40.0 - 24.0) / 4.0;
    let actions: [(&str, String, Pill); 4] = [
        (
            t("copy"),
            format!("act-copy-detail:{}", entry.id),
            Pill::Primary,
        ),
        (
            if entry.pinned { t("unpin") } else { t("pin") },
            format!("act-pin-detail:{}", entry.id),
            Pill::Normal,
        ),
        (
            if entry_is_sensitive(&entry) {
                if revealed {
                    t("hide")
                } else {
                    t("reveal")
                }
            } else {
                t("reveal")
            },
            format!("act-reveal-detail:{}", entry.id),
            if entry_is_sensitive(&entry) {
                Pill::Normal
            } else {
                Pill::Disabled
            },
        ),
        (
            t("delete"),
            format!("act-delete-detail:{}", entry.id),
            Pill::Danger,
        ),
    ];
    for (i, (label, id, style)) in actions.iter().enumerate() {
        let r = Rect::new(x + 20.0 + i as f32 * (bw + 8.0), by, bw, 40.0);
        pill_button(text, p, ctx, r, label, *style, r.contains(app.hover), 13.5);
        // Distinct ids from the list-row pin/copy buttons so
        // focus/AT lookup is unambiguous; disabled actions are
        // registered (announced) but skipped by traversal.
        let name = match i {
            0 => tf("copy_selected", &[("preview", &safe_preview(&entry))]),
            1 => tf(
                if entry.pinned {
                    "unpin_selected"
                } else {
                    "pin_selected"
                },
                &[("preview", &safe_preview(&entry))],
            ),
            2 if sensitive => t(if revealed {
                "hide_sensitive"
            } else {
                "reveal_sensitive"
            })
            .to_string(),
            2 => t("reveal_only").to_string(),
            _ => tf("delete_selected", &[("preview", &safe_preview(&entry))]),
        };
        let mut meta = HitMeta::button(name).disabled(*style == Pill::Disabled);
        if i == 1 {
            meta = meta
                .role(ui::Role::ToggleButton)
                .checked(entry.pinned)
                .shortcut("Ctrl+P");
        }
        if i == 2 && sensitive {
            meta = meta.role(ui::Role::ToggleButton).checked(revealed);
        }
        app.hits.push_semantic(r, id.clone(), meta);
    }
    end_surface_card(p, panel, ctx);
}
