//! Archive content: listing controls (filter/sort/preview/
//! edit/overwrite) and the opaque entry table card; row
//! hover/selection through the shared tokens (slot
//! category 3 for the listing-control pills).

use super::*;

/// Content group capped on wide displays so the entry table
/// keeps archive proportions instead of stretching to
/// desktop width (Clipboard/Clock pattern). Draw, hit
/// registry and click all read the same capped geometry.
pub(crate) fn content_w(w: f32) -> f32 {
    w.min(1908.0)
}

pub(crate) fn table_rect(w: f32, h: f32) -> Rect {
    Rect::new(
        side_w() + 14.0,
        title_h() + cmd_h() + 58.0 * scale_s(),
        (content_w(w) - side_w() - 28.0).max(200.0),
        (h - title_h() - cmd_h() - status_h() - 70.0 * scale_s()).max(120.0),
    )
}

/// Listing controls row above the table: filter field, Sort,
/// Preview, overwrite mode. (filter, sort, preview, overwrite)
pub(crate) fn listing_controls(w: f32) -> (Rect, Rect, Rect, Rect, Rect) {
    let x = side_w() + 14.0;
    let y = title_h() + cmd_h() + 12.0 * scale_s();
    let table_w = (content_w(w) - side_w() - 28.0).max(200.0);
    let ch = 34.0 * scale_s();
    let cw = scale_s().sqrt();
    let filter = Rect::new(x, y, (table_w - 656.0 * cw).max(140.0), ch);
    let sort = Rect::new(filter.right() + 8.0, y, 196.0 * cw, ch);
    let preview = Rect::new(sort.right() + 8.0, y, 104.0 * cw, ch);
    let edit = Rect::new(preview.right() + 8.0, y, 88.0 * cw, ch);
    let overwrite = Rect::new(edit.right() + 8.0, y, 220.0 * cw, ch);
    (filter, sort, preview, edit, overwrite)
}

pub(crate) fn draw_content(app: &mut App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    // Listing controls: filter / sort / preview / overwrite.
    {
        let (filter, sort_b, preview_b, edit_b, overwrite_b) = listing_controls(ctx.w);
        // Filter as a fully rounded search pill (Media
        // language): magnifier, teal ring when focused.
        let frad = filter.height() / 2.0;
        p.rounded_rect(filter, frad, ctx.design.surface_key);
        p.border(
            filter,
            frad,
            if app.filter_focused { 1.5 } else { 1.0 },
            if app.filter_focused {
                ctx.design.teal
            } else {
                ctx.design.border
            },
        );
        p.circle_border(
            Point::new(filter.x() + 17.0, filter.center().y - 1.0),
            6.0,
            1.8,
            ctx.design.muted,
        );
        p.line(
            Point::new(filter.x() + 21.5, filter.center().y + 3.5),
            Point::new(filter.x() + 26.0, filter.center().y + 8.0),
            1.8,
            ctx.design.muted,
        );
        let shown = if app.filter.is_empty() {
            tr(app.locale, "filter_hint").to_string()
        } else {
            format!("{}|", app.filter)
        };
        let color = if app.filter.is_empty() {
            ctx.design.muted
        } else {
            ctx.design.ink
        };
        text.draw(
            p,
            &text.fit(&shown, 13.0, filter.width() - 48.0),
            filter.x() + 36.0,
            filter.center().y + 5.0 * scale_s(),
            13.0,
            color,
        );
        // (rect, label, primary, enabled) mirroring the hit
        // registry's disabled flags.
        let controls: [(Rect, String, bool, bool); 4] = [
            (sort_b, format!("Sort: {}", app.sort_label()), false, true),
            (
                preview_b,
                "Preview".into(),
                !app.selected.is_empty(),
                !app.selected.is_empty(),
            ),
            (
                edit_b,
                tr(app.locale, "edit").into(),
                false,
                !app.doc.entries.is_empty(),
            ),
            (
                overwrite_b,
                format!("Extract: {}", app.overwrite_label()),
                false,
                true,
            ),
        ];
        for (i, (r, label, primary, enabled)) in controls.into_iter().enumerate() {
            pill_button(
                p,
                text,
                &ctx.design,
                r,
                &label,
                primary,
                enabled,
                app.hover_fades.fade((3, i), r.contains(app.hover)),
                12.5,
            );
        }
    }

    // Contents table: framed rounded content card with a
    // soft shadow (opaque-enough in Glass, no blur pass).
    let table = table_rect(ctx.w, ctx.h);
    let table_rad = ctx.design.radius_card;
    p.rounded_rect(
        Rect::new(table.x(), table.y() + 3.0, table.width(), table.height()),
        table_rad,
        ctx.design.shadow,
    );
    p.rounded_rect(table, table_rad, ctx.design.surface_dialog);
    p.border(table, table_rad, 1.0, ctx.design.border);
    // Clip rows/header to the card's rounded corners.
    p.push_rounded_clip(table, render::CornerRadii::uniform(table_rad));
    let cols: [(&str, f32, bool); 6] = [
        ("Name", 0.0, false),
        ("Size", 380.0, true),
        ("Packed", 470.0, true),
        ("Ratio", 530.0, true),
        ("Method", 625.0, false),
        ("Protection", 740.0, false),
    ];
    let tx = table.x() + 16.0;
    let tw = table.width() - 32.0;
    let col_x = |off: f32| tx + off.min(tw - 60.0) * (tw / 860.0).min(1.0);
    let header_y = table.y() + 26.0 * scale_s();
    for (label, off, right) in cols {
        if right {
            text.draw_right(
                p,
                label,
                col_x(off) + 70.0,
                header_y,
                12.0,
                ctx.design.muted,
                false,
            );
        } else {
            text.draw(p, label, col_x(off), header_y, 12.0, ctx.design.muted);
        }
    }
    p.fill_rect(
        Rect::new(
            table.x() + 12.0,
            table.y() + 36.0 * scale_s(),
            table.width() - 24.0,
            1.0,
        ),
        ctx.design.border,
    );

    let entries = app.visible();
    if entries.is_empty() {
        text.draw(
            p,
            &format!("No entries match filter {:?}.", app.filter),
            tx,
            table.y() + 72.0 * scale_s(),
            13.0,
            ctx.design.muted,
        );
    }
    let visible = ((table.height() - 48.0 * scale_s()) / row_h())
        .floor()
        .max(1.0) as usize;
    let start = app.scroll.min(entries.len().saturating_sub(1));
    for (vi, entry) in entries.iter().skip(start).take(visible).enumerate() {
        let ry = table.y() + 42.0 * scale_s() + vi as f32 * row_h();
        let row = Rect::new(table.x() + 8.0, ry, table.width() - 16.0, row_h() - 2.0);
        if app.selected.contains(&entry.index) {
            p.rounded_rect(row, 8.0, ctx.design.teal_soft);
            p.border(row, 8.0, 1.0, ctx.design.teal.with_alpha(150));
        } else if row.contains(app.hover) {
            p.rounded_rect(row, 8.0, ctx.design.surface_key);
        }
        let base = ry + 21.0 * scale_s();
        if entry.is_dir {
            draw_folder(p, tx, ry + 7.0);
        } else {
            draw_file(p, tx, ry + 6.0, &ctx.design);
        }
        let name = text.fit(&entry.name, 13.0, col_x(380.0) - tx - 40.0);
        text.draw(p, &name, tx + 30.0, base, 13.0, ctx.design.ink);
        if !entry.is_dir {
            text.draw_right(
                p,
                &format_size(entry.size),
                col_x(380.0) + 70.0,
                base,
                12.5,
                ctx.design.muted,
                false,
            );
            let packed = entry
                .packed_size
                .map(format_size)
                .unwrap_or_else(|| "-".into());
            text.draw_right(
                p,
                &packed,
                col_x(470.0) + 70.0,
                base,
                12.5,
                ctx.design.muted,
                false,
            );
            let ratio = entry
                .ratio_percent()
                .map(|r| format!("{r:.0}%"))
                .unwrap_or_else(|| "-".into());
            text.draw_right(
                p,
                &ratio,
                col_x(530.0) + 70.0,
                base,
                12.5,
                ctx.design.muted,
                false,
            );
        }
        text.draw(p, &entry.method, col_x(625.0), base, 12.5, ctx.design.muted);
        let prot = entry.encryption.label();
        let prot_color = if entry.encryption.is_encrypted() {
            ctx.design.accent_ink
        } else {
            ctx.design.muted
        };
        text.draw(p, prot, col_x(740.0), base, 12.5, prot_color);
    }
    if entries.len() > visible {
        text.draw_right(
            p,
            &format!(
                "{} of {} entries",
                visible.min(entries.len()),
                entries.len()
            ),
            table.right() - 16.0,
            table.bottom() - 10.0,
            11.5,
            ctx.design.muted,
            false,
        );
    }
    p.pop_clip();
    if app.drag_over {
        p.border(
            Rect::new(4.0, 4.0, ctx.w - 8.0, ctx.h - 8.0),
            12.0,
            2.5,
            ctx.design.teal,
        );
    }
}
