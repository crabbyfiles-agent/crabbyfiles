//! Archive sidebar: navy info + create-queue card and the
//! listing-health panel pinned to its bottom (translucent
//! in Glass: it is chrome; the entry table stays opaque).

use super::*;

/// Sidebar geometry shared by draw + click (queue row remove).
pub(crate) fn sidebar_rect(h: f32) -> Rect {
    Rect::new(
        14.0,
        title_h() + cmd_h() + 12.0 * scale_s(),
        side_w() - 14.0,
        h - title_h() - cmd_h() - status_h() - 24.0 * scale_s(),
    )
}

/// Baseline y of the first create-queue row in the sidebar.
pub(crate) fn queue_first_baseline(h: f32) -> f32 {
    sidebar_rect(h).y() + 216.0 * scale_s()
}

pub(crate) fn draw_sidebar(app: &mut App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    // Sidebar: archive info + create queue.
    // Sidebar: dark teal-navy glass card in every theme
    // (Media language), so its ink is the white family.
    let side = sidebar_rect(ctx.h);
    let side_rad = ctx.design.radius_card;
    p.rounded_rect(
        Rect::new(side.x(), side.y() + 3.0, side.width(), side.height()),
        side_rad,
        ctx.design.shadow,
    );
    if ctx.design.is_glass() {
        p.glass_panel(side, side_rad, ctx.design.surface_sidebar, 6.0);
    } else {
        p.rounded_rect_gradient(
            side,
            side_rad,
            ctx.design.surface_sidebar,
            ctx.design.surface_chrome_bottom,
        );
    }
    p.border(side, side_rad, 1.0, Color::WHITE.with_alpha(30));
    let sx = side.x() + 16.0;
    let mut sy = side.y() + 30.0 * scale_s();
    text.draw(p, "Archive", sx, sy, 14.0, Color::WHITE);
    sy += 12.0 * scale_s();
    let info: Vec<(String, String)> = vec![
        ("Format".into(), app.doc.format.label().into()),
        ("Archive size".into(), format_size(app.doc.archive_size)),
        ("Files".into(), app.doc.file_count().to_string()),
        ("Unpacked".into(), format_size(app.doc.total_unpacked())),
        (
            "Password-protected".into(),
            if app.doc.has_encrypted() {
                format!("{} entries", app.doc.encrypted_count())
            } else {
                "None detected".into()
            },
        ),
    ];
    for (k, v) in info {
        sy += 22.0 * scale_s();
        // Fit the label against the value so long labels
        // ("Password-protected") never run under it at scale.
        let label = text.fit(
            &k,
            12.5,
            (side.width() - 40.0 - text.width(&v, 12.5)).max(40.0),
        );
        text.draw(p, &label, sx, sy, 12.5, Color::WHITE.with_alpha(172));
        text.draw_right(p, &v, side.right() - 16.0, sy, 12.5, Color::WHITE, false);
    }
    sy += 34.0 * scale_s();
    p.fill_rect(
        Rect::new(sx, sy - 14.0 * scale_s(), side.width() - 32.0, 1.0),
        Color::WHITE.with_alpha(36),
    );
    text.draw(
        p,
        "Create queue",
        sx,
        sy + 8.0 * scale_s(),
        14.0,
        Color::WHITE,
    );
    sy += 30.0 * scale_s();
    if app.queue.items.is_empty() {
        // Cap the hint above the pinned health card; line
        // offsets below scale with the capped height.
        let hint_h =
            (86.0 * scale_s()).min((side.bottom() - 108.0 * scale_s() - 12.0 - sy).max(48.0));
        let hint = Rect::new(sx, sy, side.width() - 32.0, hint_h);
        p.rounded_rect(hint, 10.0, Color::WHITE.with_alpha(13));
        p.border(
            hint,
            10.0,
            1.0,
            if app.drag_over {
                ctx.design.teal
            } else {
                Color::WHITE.with_alpha(36)
            },
        );
        // Two lines when the capped hint is too short for
        // three scaled baselines without overlap.
        let hint_lines: [(&str, f32, Color); 3] = if hint_h < 80.0 * scale_s() {
            [
                (
                    "Drop files here to queue.",
                    36.0,
                    Color::WHITE.with_alpha(178),
                ),
                (
                    "Drop an archive to open it.",
                    62.0,
                    Color::WHITE.with_alpha(140),
                ),
                ("", 86.0, Color::WHITE.with_alpha(140)),
            ]
        } else {
            [
                (
                    "Drop files here to queue",
                    30.0,
                    Color::WHITE.with_alpha(178),
                ),
                (
                    "them for a new archive.",
                    50.0,
                    Color::WHITE.with_alpha(178),
                ),
                (
                    "Drop an archive to open it.",
                    70.0,
                    Color::WHITE.with_alpha(140),
                ),
            ]
        };
        for (line, off, color) in hint_lines {
            if !line.is_empty() {
                text.draw(
                    p,
                    &text.fit(line, 12.5, hint.width() - 24.0),
                    sx + 14.0,
                    sy + hint_h * off / 86.0,
                    12.5,
                    color,
                );
            }
        }
    } else {
        for item in app.queue.items.iter().take(9) {
            let (mark, color) = match item.state {
                QueueState::Ready => ("Ready", Color::WHITE.with_alpha(178)),
                QueueState::Missing => ("Missing", ctx.design.danger_on_dark),
                QueueState::Duplicate => ("Duplicate name", ctx.design.danger_on_dark),
                QueueState::Symlink => ("Symlink skipped", ctx.design.danger_on_dark),
                QueueState::Unsupported => ("Unsupported", ctx.design.danger_on_dark),
            };
            if item.is_dir {
                draw_folder(p, sx, sy - 13.0);
            } else {
                draw_file(p, sx, sy - 14.0, &ctx.design);
            }
            let name = text.fit(&item.archive_name, 12.5, side.width() - 150.0);
            text.draw(p, &name, sx + 28.0, sy, 12.5, Color::WHITE);
            text.draw_right(p, mark, side.right() - 38.0, sy, 11.5, color, false);
            // Remove control for this queue row.
            let remove = Rect::new(
                side.right() - 32.0,
                sy - 16.0 * scale_s(),
                20.0 * scale_s(),
                20.0 * scale_s(),
            );
            if remove.contains(app.hover) {
                p.rounded_rect(remove, 10.0, Color::WHITE.with_alpha(28));
            }
            text.draw(
                p,
                "x",
                remove.x() + 6.0,
                remove.center().y + 4.0,
                12.0,
                Color::WHITE.with_alpha(178),
            );
            sy += 24.0 * scale_s();
        }
        if app.queue.items.len() > 9 {
            text.draw(
                p,
                &format!("+ {} more", app.queue.items.len() - 9),
                sx + 28.0,
                sy,
                12.0,
                Color::WHITE.with_alpha(140),
            );
        }
    }

    // Listing-health panel pinned to the sidebar bottom:
    // duplicates / case collisions / unsafe names / savings.
    {
        let health = analyze_listing(&app.doc.entries);
        let card = Rect::new(
            sx,
            side.bottom() - 108.0 * scale_s(),
            side.width() - 32.0,
            92.0 * scale_s(),
        );
        p.rounded_rect(card, ctx.design.radius_card, Color::WHITE.with_alpha(13));
        p.border(
            card,
            ctx.design.radius_card,
            1.0,
            Color::WHITE.with_alpha(36),
        );
        p.fill_rect(
            Rect::new(card.x(), card.y() + 10.0, 3.0, card.height() - 20.0),
            if health.is_clean() {
                ctx.design.teal
            } else {
                ctx.design.danger_on_dark
            },
        );
        text.draw(
            p,
            "LISTING HEALTH",
            card.x() + 14.0,
            card.y() + 24.0 * scale_s(),
            11.0,
            Color::WHITE.with_alpha(140),
        );
        let verdict = text.fit(&health.summary(), 12.5, card.width() - 28.0);
        text.draw(
            p,
            &verdict,
            card.x() + 14.0,
            card.y() + 46.0 * scale_s(),
            12.5,
            Color::WHITE,
        );
        let detail = match health.largest.first() {
            Some((name, size)) => format!(
                "Largest: {} ({})",
                name.rsplit('/').next().unwrap_or(name),
                format_size(*size)
            ),
            None => "No files in this archive".to_string(),
        };
        let detail = text.fit(&detail, 11.5, card.width() - 28.0);
        text.draw(
            p,
            &detail,
            card.x() + 14.0,
            card.y() + 68.0 * scale_s(),
            11.5,
            Color::WHITE.with_alpha(178),
        );
        let queue_line = if app.queue.items.is_empty() {
            if scale_s() > 1.3 {
                "Preflight before writing".to_string()
            } else {
                "Create preflight runs before writing".to_string()
            }
        } else {
            format!("{} queued for create preflight", app.queue.ready_count())
        };
        let queue_line = text.fit(&queue_line, 11.5, card.width() - 28.0);
        text.draw(
            p,
            &queue_line,
            card.x() + 14.0,
            card.y() + 84.0 * scale_s(),
            11.5,
            Color::WHITE.with_alpha(140),
        );
    }
}
