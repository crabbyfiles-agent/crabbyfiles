//! Dialogs: the ringing-alarm / finished-timer /
//! finished-focus banner above the status bar — Clock's
//! only modal-like surface (the alarm editor is an inline
//! panel in `content`). Navy opaque clipped card in every
//! theme (it carries an action the user must read; Glass
//! translucency stays on chrome), small crab mark, accent
//! ring. Hit ids unchanged (`alarm-snooze[:N]`,
//! `alarm-dismiss`, `timer-dismiss`, `focus-toggle`,
//! `focus-dismiss`).

use super::*;
use crate::chrome::{begin_card, draw_crab_mark, end_card};
use crate::theme::LOGO_PX;

pub(crate) fn draw_banners(app: &mut App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    let pal = &ctx.pal;
    let (w, h) = (ctx.w, ctx.h);
    // Ringing alarm / finished timer banner above the status bar.
    let (title, body, primary, secondary) = if let Some(rid) = app.ringing {
        let label = app
            .alarms
            .iter()
            .find(|a| a.id == rid)
            .map(|a| sanitize_display(&a.label, "Alarm"))
            .unwrap_or_else(|| "Alarm".into());
        (
            "Alarm — snooze:".to_string(),
            label,
            (format!("{} 10 min", app.strings().snooze), "alarm-snooze"),
            (app.strings().dismiss.to_string(), "alarm-dismiss"),
        )
    } else if let Some(phase) = app.focus_finished {
        (
            format!("{} finished", phase.label()),
            format!("{} is ready", app.focus.phase.label()),
            (app.strings().start_next.to_string(), "focus-toggle"),
            (app.strings().dismiss.to_string(), "focus-dismiss"),
        )
    } else if let Some(tid) = app.finished_timer {
        let label = app
            .timers
            .iter()
            .find(|t| t.id == tid)
            .map(|t| sanitize_display(&t.label, "Timer"))
            .unwrap_or_else(|| "Timer".into());
        (
            "Timer finished".to_string(),
            label,
            (app.strings().dismiss.to_string(), "timer-dismiss"),
            (String::new(), ""),
        )
    } else {
        return;
    };
    let bw = if app.ringing.is_some() {
        680.0f32
    } else {
        520.0
    }
    .min(w - 32.0);
    let r = Rect::new((w - bw) / 2.0, h - suite::status_h() - 92.0, bw, 78.0);
    let radius = ctx.design.radius_dialog;
    p.shadow(r, radius, Point::new(0.0, 4.0), 12.0, ctx.design.shadow);
    // Opaque navy in every theme (high contrast: AAA chrome).
    let band = if ctx.high_contrast {
        pal.chrome
    } else {
        ctx.design.surface_chrome_bottom.with_alpha(255)
    };
    begin_card(p, r, radius, band, false);
    draw_crab_mark(
        p,
        Rect::new(r.x() + 20.0, r.y() + 39.0 - LOGO_PX / 2.0, LOGO_PX, LOGO_PX),
        ctx.accent_mark(),
    );
    text.draw_bold(p, &title, r.x() + 52.0, r.y() + 32.0, 15.0, Color::WHITE);
    text.draw(
        p,
        &text.fit(&body, 14.0, (bw - 420.0).max(80.0)),
        r.x() + 52.0,
        r.y() + 56.0,
        14.0,
        Color::WHITE.with_alpha(200),
    );
    let mut bx = r.x() + bw - 16.0;
    // Ringing alarms offer 5/10/30-minute snoozes, not just 10.
    let snooze_choices: Vec<(&str, &str)> = if app.ringing.is_some() {
        vec![
            ("5 min", "alarm-snooze:5"),
            ("10 min", "alarm-snooze:10"),
            ("30 min", "alarm-snooze:30"),
        ]
    } else {
        vec![(primary.0.as_str(), primary.1)]
    };
    let mut buttons: Vec<(&str, &str)> = vec![(secondary.0.as_str(), secondary.1)];
    buttons.extend(snooze_choices);
    for (label, id) in buttons.into_iter().rev() {
        if label.is_empty() {
            continue;
        }
        let btn_w = text.width(label, 13.5) + 52.0;
        bx -= btn_w;
        let br = Rect::new(bx, r.y() + 22.0, btn_w, 34.0);
        suite::button(
            text,
            p,
            br,
            label,
            if id == primary.1 || id == "alarm-snooze:10" {
                Btn::Accent
            } else {
                Btn::Normal
            },
            pal,
            br.contains(app.hover),
            13.5,
        );
        app.hits
            .push_semantic(br, id, HitMeta::button(label.to_string()));
        bx -= 10.0;
    }
    end_card(p, r, radius, ctx.accent_mark());
    p.border(r, radius, 1.6, ctx.accent_mark());
}
