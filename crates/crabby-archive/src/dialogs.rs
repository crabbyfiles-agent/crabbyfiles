//! Archive dialogs: inspect, preview, convert, edit and
//! the modal password prompt — opaque panels over a dim
//! backdrop in every theme (Glass included). Geometry is
//! shared by draw and the hit registry. Password handling
//! itself is untouched: presentation only.

use super::*;

/// Word-wrap to at most two lines, ellipsizing overflow, so
/// dialog text never overlaps or runs past its panel.
pub(crate) fn wrap_two(text: &Text, s: &str, size: f32, max_w: f32) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        let cand = if cur.is_empty() {
            word.to_string()
        } else {
            format!("{cur} {word}")
        };
        if text.width(&cand, size) <= max_w {
            cur = cand;
        } else {
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
            }
            cur = word.to_string();
            if lines.len() == 2 {
                break;
            }
        }
    }
    if lines.len() < 2 && !cur.is_empty() {
        lines.push(cur);
    }
    // Ellipsize the second line if words were dropped.
    let dropped = lines.join(" ").split_whitespace().count() < s.split_whitespace().count();
    if let Some(last) = lines.last_mut() {
        if dropped {
            *last = text.fit(&format!("{last} …"), size, max_w);
        } else {
            *last = text.fit(last, size, max_w);
        }
    }
    lines
}

/// Password dialog geometry shared by draw + click:
/// (dialog, password field, Unlock button, Cancel button).
pub(crate) fn prompt_rects(w: f32, h: f32, has_error: bool) -> (Rect, Rect, Rect, Rect) {
    let dw = (w - 80.0).clamp(360.0, 540.0);
    let dh = if has_error { 344.0 } else { 292.0 };
    let d = Rect::new((w - dw) / 2.0, ((h - dh) / 2.0).max(16.0), dw, dh);
    let field = Rect::new(d.x() + 24.0, d.y() + 154.0, dw - 48.0, 40.0);
    let unlock = Rect::new(d.right() - 24.0 - 130.0, d.bottom() - 58.0, 130.0, 38.0);
    let cancel = Rect::new(unlock.x() - 10.0 - 110.0, d.bottom() - 58.0, 110.0, 38.0);
    (d, field, unlock, cancel)
}

pub(crate) fn draw_lock(p: &mut Painter, cx: f32, cy: f32, color: Color) {
    // Shackle: rounded border whose lower half the body covers.
    p.border(Rect::new(cx - 7.0, cy - 13.0, 14.0, 16.0), 7.0, 3.0, color);
    // Body + keyhole.
    p.rounded_rect(Rect::new(cx - 11.0, cy - 2.0, 22.0, 16.0), 3.5, color);
    p.circle(Point::new(cx, cy + 4.0), 3.0, Color::WHITE);
    p.fill_rect(Rect::new(cx - 1.2, cy + 5.0, 2.4, 5.0), Color::WHITE);
}

/// Inspect dialog geometry shared by draw + registry.
pub(crate) fn inspect_rect(app: &App, w: f32, h: f32) -> Rect {
    let dw = (w - 80.0).min(640.0 * scale_s().sqrt());
    let dh = ((92.0 + app.inspect_lines().len() as f32 * 24.0) * scale_s()).min(h - 40.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

/// Preview dialog geometry shared by draw + registry.
pub(crate) fn preview_rect(lines: usize, w: f32, h: f32) -> Rect {
    let dw = (w - 80.0).min(760.0 * scale_s().sqrt());
    let dh = ((120.0 + lines as f32 * 20.0) * scale_s()).min(h - 40.0);
    Rect::new((w - dw) / 2.0, (h - dh) / 2.0, dw, dh)
}

/// Convert dialog geometry shared by draw + registry:
/// (dialog, scope, format, level, cancel, run).
pub(crate) fn convert_rects(w: f32, h: f32) -> (Rect, Rect, Rect, Rect, Rect, Rect) {
    let dw = (w - 80.0).clamp(420.0, 600.0);
    let dh = 372.0;
    let d = Rect::new((w - dw) / 2.0, ((h - dh) / 2.0).max(16.0), dw, dh);
    let row_y = d.y() + 168.0;
    let scope = Rect::new(d.x() + 24.0, row_y, dw - 48.0, 36.0);
    let half = (dw - 56.0) / 2.0;
    let format = Rect::new(d.x() + 24.0, row_y + 46.0, half, 36.0);
    let level = Rect::new(format.right() + 8.0, row_y + 46.0, half, 36.0);
    let run = Rect::new(d.right() - 24.0 - 150.0, d.bottom() - 58.0, 150.0, 38.0);
    let cancel = Rect::new(run.x() - 10.0 - 110.0, d.bottom() - 58.0, 110.0, 38.0);
    (d, scope, format, level, cancel, run)
}

/// Edit dialog geometry: (dialog, rename field, rename,
/// delete, add-queued, close).
pub(crate) fn edit_rects(w: f32, h: f32) -> (Rect, Rect, Rect, Rect, Rect, Rect) {
    let dw = (w - 80.0).clamp(460.0, 640.0);
    let dh = 404.0;
    let d = Rect::new((w - dw) / 2.0, ((h - dh) / 2.0).max(16.0), dw, dh);
    let field = Rect::new(d.x() + 24.0, d.y() + 150.0, dw - 48.0, 38.0);
    let half = (dw - 56.0) / 2.0;
    let rename = Rect::new(d.x() + 24.0, d.y() + 198.0, half, 38.0);
    let delete = Rect::new(rename.right() + 8.0, d.y() + 198.0, half, 38.0);
    let add = Rect::new(d.x() + 24.0, d.y() + 246.0, dw - 48.0, 38.0);
    let close = Rect::new(d.right() - 24.0 - 110.0, d.bottom() - 58.0, 110.0, 38.0);
    (d, field, rename, delete, add, close)
}

/// Visible Close button in inspect/preview dialogs.
pub(crate) fn dialog_close_rect(d: Rect) -> Rect {
    Rect::new(
        d.right() - 24.0 - 86.0 * scale_s().sqrt(),
        d.y() + 16.0 * scale_s(),
        86.0 * scale_s().sqrt(),
        30.0 * scale_s(),
    )
}

/// Paint the visible Close button shared by inspect/preview.
pub(crate) fn draw_dialog_close(
    app: &App,
    text: &Text,
    p: &mut Painter,
    d: Rect,
    design: &ArchiveDesign,
) {
    let r = dialog_close_rect(d);
    pill_button(
        p,
        text,
        design,
        r,
        "Close",
        false,
        true,
        if r.contains(app.hover) { 1.0 } else { 0.0 },
        12.5,
    );
}

pub(crate) fn draw_dialogs(app: &mut App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    if app.inspect {
        // Opaque dialog over a dim backdrop (Glass included).
        p.fill_rect(
            Rect::new(0.0, 0.0, ctx.w, ctx.h),
            Color::BLACK.with_alpha(120),
        );
        let lines = app.inspect_lines();
        let d = inspect_rect(app, ctx.w, ctx.h);
        let dw = d.width();
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(d, 16.0, ctx.design.surface_dialog);
        p.border(d, 16.0, 1.0, ctx.design.border);
        text.draw(
            p,
            "Inspect archive",
            d.x() + 24.0,
            d.y() + 38.0 * scale_s(),
            19.0,
            ctx.design.ink,
        );
        draw_dialog_close(app, text, p, d, &ctx.design);
        let mut ly = d.y() + 72.0 * scale_s();
        for line in &lines {
            if ly > d.bottom() - 20.0 {
                break;
            }
            text.draw(
                p,
                &text.fit(line, 13.0, dw - 48.0),
                d.x() + 24.0,
                ly,
                13.0,
                ctx.design.ink,
            );
            ly += 24.0 * scale_s();
        }
    }

    if let Some((name, lines)) = &app.preview {
        // Opaque preview dialog (Glass included).
        p.fill_rect(
            Rect::new(0.0, 0.0, ctx.w, ctx.h),
            Color::BLACK.with_alpha(120),
        );
        let d = preview_rect(lines.len(), ctx.w, ctx.h);
        let dw = d.width();
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(d, 16.0, ctx.design.surface_dialog);
        p.border(d, 16.0, 1.0, ctx.design.border);
        p.rounded_rect_gradient(
            Rect::new(d.x() + 16.0, d.y() + 8.0, d.width() - 32.0, 4.0),
            2.0,
            ctx.design.teal,
            ctx.design.accent_fill,
        );
        text.draw(
            p,
            &text.fit(&format!("Preview: {name}"), 17.0, dw - 160.0),
            d.x() + 24.0,
            d.y() + 38.0,
            17.0,
            ctx.design.ink,
        );
        draw_dialog_close(app, text, p, d, &ctx.design);
        let mut ly = d.y() + 70.0 * scale_s();
        for line in lines {
            if ly > d.bottom() - 18.0 {
                break;
            }
            text.draw(
                p,
                &text.fit(line, 12.5, dw - 48.0),
                d.x() + 24.0,
                ly,
                12.5,
                ctx.design.ink,
            );
            ly += 20.0 * scale_s();
        }
    }

    if app.convert_dialog {
        // Modal convert dialog: opaque panel over a dim
        // backdrop in every theme (Glass included).
        p.fill_rect(
            Rect::new(0.0, 0.0, ctx.w, ctx.h),
            Color::BLACK.with_alpha(120),
        );
        let (d, scope, format_b, level_b, cancel, run) = convert_rects(ctx.w, ctx.h);
        let plan = app.convert_plan();
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(d, 16.0, ctx.design.surface_dialog);
        p.border(d, 16.0, 1.0, ctx.design.border);
        p.rounded_rect_gradient(
            Rect::new(d.x() + 16.0, d.y() + 8.0, d.width() - 32.0, 4.0),
            2.0,
            ctx.design.teal,
            ctx.design.accent_fill,
        );
        text.draw(
            p,
            &text.fit(
                &format!("{}: {}", tr(app.locale, "convert"), app.doc.display_name),
                19.0,
                d.width() - 48.0,
            ),
            d.x() + 24.0,
            d.y() + 42.0,
            19.0,
            ctx.design.ink,
        );
        let mut ly = d.y() + 70.0;
        let lines = [
            format!(
                "{} ({}) -> {} ({})",
                app.doc.format.label(),
                format_size(app.doc.archive_size),
                app.spec.format.label(),
                app.spec.level.label()
            ),
            plan.summary(),
            format!("Writes: {}", app.convert_out_path().display()),
            "Original archive is never overwritten; output is verified by reopening.".into(),
        ];
        for line in &lines {
            for wrapped in wrap_two(text, line, 13.0, d.width() - 48.0) {
                text.draw(p, &wrapped, d.x() + 24.0, ly, 13.0, ctx.design.ink);
                ly += 19.0;
            }
        }
        if plan.encrypted > 0 {
            // The de-protection warning is part of the commit
            // decision, painted before Run, never after.
            let banner = Rect::new(d.x() + 24.0, ly + 2.0, d.width() - 48.0, 34.0);
            p.rounded_rect(banner, 9.0, ctx.pal.danger.with_alpha(28));
            p.border(banner, 9.0, 1.0, ctx.pal.danger.with_alpha(120));
            text.draw(
                p,
                &text.fit(
                    "Password-protected entries: the new archive will NOT be encrypted.",
                    12.5,
                    banner.width() - 24.0,
                ),
                banner.x() + 12.0,
                banner.center().y + 4.5,
                12.5,
                ctx.design.ink,
            );
        }
        let controls: [(Rect, String, bool, bool); 5] = [
            (
                scope,
                if app.convert_selected_only {
                    format!(
                        "{} ({})",
                        tr(app.locale, "convert_selected_entries"),
                        app.selected.len()
                    )
                } else {
                    tr(app.locale, "convert_all_entries").into()
                },
                false,
                false,
            ),
            (
                format_b,
                format!("{}: {}", tr(app.locale, "format"), app.spec.format.label()),
                false,
                false,
            ),
            (
                level_b,
                format!("{}: {}", tr(app.locale, "level"), app.spec.level.label()),
                false,
                false,
            ),
            (cancel, "Cancel".into(), false, false),
            (
                run,
                format!("{} {}", tr(app.locale, "convert"), app.spec.format.label()),
                true,
                !plan.is_ready(),
            ),
        ];
        for (i, (r, label, primary, disabled)) in controls.into_iter().enumerate() {
            pill_button(
                p,
                text,
                &ctx.design,
                r,
                &label,
                primary,
                !disabled,
                app.hover_fades.fade((4, i), r.contains(app.hover)),
                13.0,
            );
        }
        text.draw(
            p,
            "Enter to convert · Esc to cancel",
            d.x() + 24.0,
            d.bottom() - 34.0,
            11.5,
            ctx.design.muted,
        );
    }

    if app.edit_dialog {
        // Modal edit dialog: opaque panel over a dim backdrop
        // in every theme (Glass included), matching convert.
        p.fill_rect(
            Rect::new(0.0, 0.0, ctx.w, ctx.h),
            Color::BLACK.with_alpha(120),
        );
        let (d, field, rename_b, delete_b, add_b, close_b) = edit_rects(ctx.w, ctx.h);
        let spec = app.edit_spec();
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 6.0),
            18.0,
            Color::BLACK.with_alpha(70),
        );
        p.rounded_rect(d, 16.0, ctx.design.surface_dialog);
        p.border(d, 16.0, 1.0, ctx.design.border);
        p.rounded_rect_gradient(
            Rect::new(d.x() + 16.0, d.y() + 8.0, d.width() - 32.0, 4.0),
            2.0,
            ctx.design.teal,
            ctx.design.accent_fill,
        );
        text.draw(
            p,
            &text.fit(
                &format!("{}: {}", tr(app.locale, "edit"), app.doc.display_name),
                19.0,
                d.width() - 48.0,
            ),
            d.x() + 24.0,
            d.y() + 42.0,
            19.0,
            ctx.design.ink,
        );
        let selected_name = app
            .selected
            .first()
            .and_then(|i| app.doc.entries.get(*i))
            .map(|e| e.name.clone())
            .unwrap_or_else(|| "no entry selected".into());
        let mut ly = d.y() + 70.0;
        let lines = [
            format!(
                "Selected: {selected_name} ({} selected)",
                app.selected.len()
            ),
            format!(
                "Writes: {} as {} ({})",
                app.edit_out_path().display(),
                spec.format.label(),
                spec.level.label()
            ),
            "Original archive is never overwritten; output is verified by reopening.".into(),
        ];
        for line in &lines {
            for wrapped in wrap_two(text, line, 13.0, d.width() - 48.0) {
                text.draw(p, &wrapped, d.x() + 24.0, ly, 13.0, ctx.design.ink);
                ly += 19.0;
            }
        }
        if app.doc.has_encrypted() {
            let banner = Rect::new(d.x() + 24.0, ly + 2.0, d.width() - 48.0, 34.0);
            p.rounded_rect(banner, 9.0, ctx.pal.danger.with_alpha(28));
            p.border(banner, 9.0, 1.0, ctx.pal.danger.with_alpha(120));
            text.draw(
                p,
                &text.fit(
                    "Password-protected entries: the new archive will NOT be encrypted.",
                    12.5,
                    banner.width() - 24.0,
                ),
                banner.x() + 12.0,
                banner.center().y + 4.5,
                12.5,
                ctx.design.ink,
            );
        }
        // Rename field.
        p.rounded_rect(field, 8.0, ctx.design.surface_key);
        p.border(field, 8.0, 1.5, ctx.design.teal);
        let shown = if app.edit_rename.is_empty() {
            "New entry name".to_string()
        } else {
            format!("{}|", app.edit_rename)
        };
        text.draw(
            p,
            &text.fit(&shown, 13.0, field.width() - 20.0),
            field.x() + 12.0,
            field.center().y + 5.0,
            13.0,
            if app.edit_rename.is_empty() {
                ctx.design.muted
            } else {
                ctx.design.ink
            },
        );
        let controls: [(Rect, String, bool, bool); 4] = [
            (
                rename_b,
                "Rename selected".into(),
                true,
                app.selected.is_empty(),
            ),
            (
                delete_b,
                format!("Delete selected ({})", app.selected.len()),
                false,
                app.selected.is_empty(),
            ),
            (
                add_b,
                format!("Add queued files ({})", app.queue.ready_count()),
                false,
                app.queue.ready_count() == 0,
            ),
            (close_b, "Close".into(), false, false),
        ];
        for (i, (r, label, primary, disabled)) in controls.into_iter().enumerate() {
            pill_button(
                p,
                text,
                &ctx.design,
                r,
                &label,
                primary,
                !disabled,
                app.hover_fades.fade((5, i), r.contains(app.hover)),
                13.0,
            );
        }
        text.draw(
            p,
            "Type the new name, Enter renames · Esc closes",
            d.x() + 24.0,
            d.bottom() - 34.0,
            11.5,
            ctx.design.muted,
        );
    }

    if let Some(prompt) = &app.prompt {
        // Modal password prompt: opaque panel over a dim
        // backdrop in every theme (Glass included), matching
        // the inspect/preview dialogs.
        p.fill_rect(
            Rect::new(0.0, 0.0, ctx.w, ctx.h),
            Color::BLACK.with_alpha(140),
        );
        let (d, field, unlock, cancel) = prompt_rects(ctx.w, ctx.h, prompt.error().is_some());
        p.shadow(
            d,
            16.0,
            Point::new(0.0, 8.0),
            22.0,
            Color::BLACK.with_alpha(80),
        );
        p.rounded_rect(d, 16.0, ctx.design.surface_dialog);
        p.border(d, 16.0, 1.0, ctx.design.border);
        p.rounded_rect_gradient(
            Rect::new(d.x() + 16.0, d.y() + 8.0, d.width() - 32.0, 4.0),
            2.0,
            ctx.design.teal,
            ctx.design.accent_fill,
        );
        // Lock tile + title.
        let tile = Rect::new(d.x() + 24.0, d.y() + 24.0, 44.0, 44.0);
        p.rounded_rect(tile, 11.0, ctx.design.teal_soft);
        draw_lock(p, tile.center().x, tile.center().y + 1.0, ctx.design.teal);
        text.draw(
            p,
            &text.fit(&prompt.title, 19.0, d.width() - 190.0),
            d.x() + 84.0,
            d.y() + 46.0,
            19.0,
            ctx.design.ink,
        );
        text.draw(
            p,
            "Encrypted archive",
            d.x() + 84.0,
            d.y() + 66.0,
            12.0,
            ctx.design.muted,
        );
        if prompt.attempts() > 0 {
            let chip_label = format!("Attempt {}", prompt.attempts() + 1);
            let chip_w = text.width(&chip_label, 11.5) + 20.0;
            let chip = Rect::new(d.right() - 24.0 - chip_w, d.y() + 28.0, chip_w, 24.0);
            p.rounded_rect(chip, 12.0, ctx.design.surface_key);
            p.border(chip, 12.0, 1.0, ctx.design.border);
            text.draw(
                p,
                &chip_label,
                chip.x() + 10.0,
                chip.center().y + 4.0,
                11.5,
                ctx.design.muted,
            );
        }
        // What is protected / what will happen (never the password).
        let mut ly = d.y() + 98.0;
        for line in wrap_two(text, &prompt.detail, 13.0, d.width() - 48.0) {
            text.draw(p, &line, d.x() + 24.0, ly, 13.0, ctx.design.ink);
            ly += 20.0;
        }
        text.draw(
            p,
            "Password",
            d.x() + 24.0,
            d.y() + 146.0,
            12.0,
            ctx.design.muted,
        );
        // Masked field: bullets only, tail shown when long.
        p.rounded_rect(field, 9.0, ctx.design.surface_key);
        p.border(field, 9.0, 1.5, ctx.design.teal);
        if prompt.is_empty() {
            text.draw(
                p,
                "Archive password",
                field.x() + 22.0,
                field.center().y + 5.0,
                13.5,
                ctx.design.muted,
            );
            p.fill_rect(
                Rect::new(field.x() + 14.0, field.center().y - 9.0, 1.6, 18.0),
                ctx.design.teal,
            );
        } else {
            let bullet_w = text.width("\u{2022}", 15.0).max(6.0);
            let max_bullets = (((field.width() - 36.0) / bullet_w).floor() as usize).max(1);
            let shown = prompt.char_count().min(max_bullets);
            let masked = "\u{2022}".repeat(shown);
            text.draw(
                p,
                &masked,
                field.x() + 14.0,
                field.center().y + 5.5,
                15.0,
                ctx.design.ink,
            );
            let caret_x = field.x() + 16.0 + text.width(&masked, 15.0);
            p.fill_rect(
                Rect::new(caret_x, field.center().y - 9.0, 1.6, 18.0),
                ctx.design.teal,
            );
        }
        // Wrong-password error banner with retry guidance.
        let mut note_y = d.y() + 220.0;
        if let Some(error) = prompt.error() {
            let banner = Rect::new(d.x() + 24.0, d.y() + 206.0, d.width() - 48.0, 46.0);
            p.rounded_rect(banner, 9.0, ctx.pal.danger.with_alpha(28));
            p.border(banner, 9.0, 1.0, ctx.pal.danger.with_alpha(120));
            p.circle(
                Point::new(banner.x() + 20.0, banner.center().y),
                9.0,
                ctx.pal.danger,
            );
            text.draw(
                p,
                "!",
                banner.x() + 17.5,
                banner.center().y + 4.5,
                13.0,
                Color::WHITE,
            );
            let mut ey = banner.y() + 19.0;
            for line in wrap_two(text, error, 12.5, banner.width() - 52.0) {
                text.draw(p, &line, banner.x() + 38.0, ey, 12.5, ctx.design.ink);
                ey += 17.0;
            }
            note_y = d.y() + 272.0;
        }
        text.draw(
            p,
            "Used for this operation only — never stored, logged, or sent anywhere.",
            d.x() + 24.0,
            note_y,
            11.5,
            ctx.design.muted,
        );
        // Cancel / Unlock (Enter), Esc cancels.
        for (i, (r, label, primary)) in [(cancel, "Cancel", false), (unlock, "Unlock", true)]
            .into_iter()
            .enumerate()
        {
            pill_button(
                p,
                text,
                &ctx.design,
                r,
                label,
                primary,
                true,
                app.hover_fades.fade((6, i), r.contains(app.hover)),
                13.5,
            );
        }
        text.draw(
            p,
            "Enter to unlock · Esc to cancel",
            d.x() + 24.0,
            d.bottom() - 34.0,
            11.5,
            ctx.design.muted,
        );
    }
}
