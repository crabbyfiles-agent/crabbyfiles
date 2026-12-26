//! Dialogs region: the Insights overlay (kind breakdown,
//! most copied, retention, prune/clear-all) — Clipboard's
//! only modal-like surface. Opaque clipped card in every
//! theme. Hit ids unchanged (`insights-bg`,
//! `insights-close`, `insights-entry:*`, `prune-now`,
//! `clear-all`). Most-copied previews stay masked for
//! sensitive entries via `safe_preview`.

use super::*;
use crate::chrome::{begin_card, end_card, pill_button, section_heading, Pill};

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_insights(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    w: f32,
    cy: f32,
    ch: f32,
    ctx: &DrawCtx,
) {
    // Opaque overlay over the list/detail right side.
    let pw = 540.0f32.min(w - 300.0);
    let r = Rect::new(x + w - pw, cy, pw, ch);
    p.shadow(
        r,
        ctx.design.radius_dialog,
        Point::new(0.0, 5.0),
        14.0,
        ctx.shadow(),
    );
    // Opaque clipped dialog card in every theme (Glass
    // translucency stays on chrome).
    begin_card(p, r, ctx.design.radius_dialog, ctx.surface_dialog(), false);
    // Background hit first; overlay buttons pushed later win
    // (Hits::hit is topmost-last), clicks never fall through.
    app.hits.push_semantic(
        r,
        "insights-bg",
        HitMeta::button(t("insights_panel"))
            .role(ui::Role::Dialog)
            .disabled(true),
    );
    text.draw_bold(
        p,
        t("history_insights"),
        r.x() + 20.0,
        r.y() + 32.0,
        17.0,
        ctx.ink(),
    );
    let close = Rect::new(r.right() - 92.0, r.y() + 14.0, 74.0, 32.0);
    pill_button(
        text,
        p,
        ctx,
        close,
        t("close"),
        Pill::Normal,
        close.contains(app.hover),
        12.5,
    );
    app.hits.push_semantic(
        close,
        "insights-close",
        HitMeta::button(t("close_insights")),
    );
    let stats = app.history.stats();
    let x = r.x() + 20.0;
    let inner = pw - 40.0;
    let mut y = r.y() + 58.0;
    text.draw(
        p,
        &tf(
            "insights_stats",
            &[
                ("total", &stats.total.to_string()),
                ("pinned", &stats.pinned.to_string()),
                ("sensitive", &app.history.sensitive_count().to_string()),
                ("copies", &stats.total_copies.to_string()),
            ],
        ),
        x,
        y,
        12.5,
        ctx.muted(),
    );
    y += 22.0;
    let storage = match &app.store_path {
        Some(path) => tf(
            "store_line",
            &[
                ("path", &path.display().to_string()),
                ("used", &(stats.unpinned_bytes / 1024).to_string()),
                ("budget", &(stats.byte_budget / 1024).to_string()),
            ],
        ),
        None if app.demo => t("demo_nothing_stored").to_string(),
        None => tf(
            "memory_only",
            &[
                ("used", &(stats.unpinned_bytes / 1024).to_string()),
                ("budget", &(stats.byte_budget / 1024).to_string()),
            ],
        ),
    };
    text.draw(p, &text.fit(&storage, 12.0, inner), x, y, 12.0, ctx.muted());
    y += 30.0;
    section_heading(text, p, ctx, t("by_kind"), x, y);
    y += 14.0;
    let max_kind = EntryKind::ALL
        .iter()
        .map(|k| app.history.count_kind(*k))
        .max()
        .unwrap_or(1)
        .max(1);
    for kind in EntryKind::ALL {
        let count = app.history.count_kind(kind);
        if count == 0 {
            continue;
        }
        text.draw(p, kind_label(kind), x, y + 15.0, 12.5, ctx.muted());
        let bar = Rect::new(x + 86.0, y + 4.0, inner - 130.0, 12.0);
        p.rounded_rect(bar, 6.0, ctx.teal_soft());
        p.rounded_rect(
            Rect::new(
                bar.x(),
                bar.y(),
                (bar.width() * count as f32 / max_kind as f32).max(12.0),
                12.0,
            ),
            6.0,
            ctx.teal_mark(),
        );
        text.draw_right(
            p,
            &count.to_string(),
            x + inner,
            y + 15.0,
            12.5,
            ctx.ink(),
            true,
        );
        y += 24.0;
    }
    y += 10.0;
    section_heading(text, p, ctx, t("most_copied"), x, y);
    y += 14.0;
    let most: Vec<Entry> = app.history.most_copied(4).into_iter().cloned().collect();
    if most.iter().all(|e| e.copy_count == 0) {
        text.draw(p, t("nothing_copied"), x, y + 16.0, 12.5, ctx.muted());
        y += 30.0;
    } else {
        for entry in &most {
            let row = Rect::new(x, y, inner, 46.0);
            p.rounded_rect(
                row,
                9.0,
                if row.contains(app.hover) {
                    ctx.teal_soft()
                } else {
                    ctx.surface_card_opaque()
                },
            );
            p.border(row, 9.0, 1.0, ctx.border());
            text.draw_bold(
                p,
                &text.fit(&safe_preview(&entry), 13.0, inner - 120.0),
                x + 12.0,
                y + 20.0,
                13.0,
                ctx.ink(),
            );
            text.draw(
                p,
                &format!(
                    "{} · {}",
                    kind_label(entry.kind),
                    relative_time(app.now(), entry.created_unix)
                ),
                x + 12.0,
                y + 38.0,
                11.5,
                ctx.muted(),
            );
            text.draw_right(
                p,
                &format!("{}x", entry.copy_count),
                x + inner - 12.0,
                y + 28.0,
                14.0,
                ctx.accent_mark(),
                true,
            );
            app.hits.push_semantic(
                row,
                format!("insights-entry:{}", entry.id),
                HitMeta::button(tf(
                    "copied_a11y",
                    &[
                        ("preview", &safe_preview(&entry)),
                        ("kind", kind_label(entry.kind)),
                        ("count", &entry.copy_count.to_string()),
                        (
                            "times",
                            t(if entry.copy_count == 1 {
                                "time_one"
                            } else {
                                "time_many"
                            }),
                        ),
                    ],
                ))
                .role(ui::Role::ListItem)
                .selected(app.selected == Some(entry.id))
                .group(t("most_copied")),
            );
            y += 50.0;
        }
    }
    y += 8.0;
    section_heading(text, p, ctx, t("retention"), x, y);
    y += 14.0;
    for line in text.wrap(t("retention_text"), 12.5, inner, 3) {
        text.draw(p, &line, x, y + 16.0, 12.5, ctx.muted());
        y += 18.0;
    }
    let btn_y = (y + 12.0).min(r.bottom() - 54.0);
    let half = (inner - 10.0) / 2.0;
    let prune = Rect::new(x, btn_y, half, 38.0);
    pill_button(
        text,
        p,
        ctx,
        prune,
        t("prune_expired"),
        Pill::Normal,
        prune.contains(app.hover),
        13.5,
    );
    app.hits
        .push_semantic(prune, "prune-now", HitMeta::button(t("prune_a11y")));
    let clear_all = Rect::new(x + half + 10.0, btn_y, half, 38.0);
    pill_button(
        text,
        p,
        ctx,
        clear_all,
        if app.clear_all_armed {
            t("confirm_clear_all")
        } else {
            t("clear_all_history")
        },
        Pill::Danger,
        clear_all.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        clear_all,
        "clear-all",
        HitMeta::button(if app.clear_all_armed {
            t("confirm_clear_a11y")
        } else {
            t("clear_all_a11y")
        }),
    );
    end_card(p, r, ctx.design.radius_dialog, ctx.border());
}
