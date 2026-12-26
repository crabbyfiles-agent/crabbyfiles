//! Archive command bar: floating command-pill group tracks
//! (archive actions / create actions) with pill buttons
//! inside; hover through the shared `HoverFades`/`hover_fill`
//! helper (slot category 1). Geometry is shared by draw,
//! the hit registry and click, so it lives here.

use super::*;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Btn {
    ExtractAll,
    ExtractSelected,
    Test,
    Inspect,
    Convert,
    Format,
    Level,
    Create,
    ClearQueue,
}

pub(crate) fn buttons(_w: f32, app: &App) -> Vec<(Btn, Rect, String, bool)> {
    // (id, rect, label, primary)
    let y = title_h() + 8.0 * scale_s();
    let mut x = 14.0;
    let mut out = Vec::new();
    let mut push =
        |id: Btn, label: String, width: f32, primary: bool, gap: f32, out: &mut Vec<_>| {
            let width = width * scale_s().sqrt();
            out.push((id, Rect::new(x, y, width, 32.0 * scale_s()), label, primary));
            x += width + 8.0 + gap;
        };
    push(
        Btn::ExtractAll,
        tr(app.locale, "extract_all").into(),
        104.0,
        true,
        0.0,
        &mut out,
    );
    push(
        Btn::ExtractSelected,
        tr(app.locale, "extract_selected").into(),
        138.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Test,
        tr(app.locale, "test").into(),
        64.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Inspect,
        tr(app.locale, "inspect").into(),
        84.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Convert,
        tr(app.locale, "convert").into(),
        92.0,
        false,
        14.0,
        &mut out,
    );
    push(
        Btn::Format,
        format!("{}: {}", tr(app.locale, "format"), app.spec.format.label()),
        118.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Level,
        format!("{}: {}", tr(app.locale, "level"), app.spec.level.label()),
        168.0,
        false,
        0.0,
        &mut out,
    );
    push(
        Btn::Create,
        format!(
            "{} ({})",
            tr(app.locale, "create_archive"),
            app.queue.ready_count()
        ),
        168.0,
        app.queue.ready_count() > 0,
        0.0,
        &mut out,
    );
    push(
        Btn::ClearQueue,
        tr(app.locale, "clear_queue").into(),
        104.0,
        false,
        0.0,
        &mut out,
    );
    out
}

/// Theme segmented control pinned top-right in the title
/// chrome: three real radio segments (Light/Dark/Glass), not
/// a cycle button. One geometry source for draw/hits/tests.

pub(crate) fn theme_seg_rect(w: f32, i: usize) -> Rect {
    let seg_w = 58.0 * scale_s().sqrt();
    let seg_h = 32.0 * scale_s();
    Rect::new(
        w - 14.0 - seg_w * 3.0 + i as f32 * seg_w,
        (title_h() - seg_h) / 2.0,
        seg_w,
        seg_h,
    )
}

pub(crate) fn theme_segments(w: f32, app: &App) -> [(ThemeKind, Rect, &'static str); 3] {
    [
        (
            ThemeKind::Light,
            theme_seg_rect(w, 0),
            tr(app.locale, "light"),
        ),
        (
            ThemeKind::Dark,
            theme_seg_rect(w, 1),
            tr(app.locale, "dark"),
        ),
        (
            ThemeKind::Glass,
            theme_seg_rect(w, 2),
            tr(app.locale, "glass"),
        ),
    ]
}

/// Command-pill group tracks behind the command buttons,
/// derived from the actual button rects: archive actions
/// (Extract..Convert) and create actions (Format..Clear).

pub(crate) fn command_group_rects(w: f32, app: &App) -> Vec<Rect> {
    let btns = buttons(w, app);
    let rect_of = |want: Btn| {
        btns.iter()
            .find(|(b, _, _, _)| *b == want)
            .map(|(_, r, _, _)| *r)
    };
    let pad = 5.0;
    [
        (Btn::ExtractAll, Btn::Convert),
        (Btn::Format, Btn::ClearQueue),
    ]
    .into_iter()
    .filter_map(|(first, last)| {
        let (a, b) = (rect_of(first)?, rect_of(last)?);
        Some(Rect::new(
            a.x() - pad,
            a.y() - pad,
            b.right() - a.x() + pad * 2.0,
            a.height() + pad * 2.0,
        ))
    })
    .collect()
}

pub(crate) fn draw_command_bar(app: &mut App, text: &Text, p: &mut Painter, ctx: &DrawCtx) {
    // Command-pill toolbar: group tracks behind the archive
    // and create action groups, pill buttons inside. Enabled
    // state mirrors the hit registry's disabled flags.
    for group in command_group_rects(ctx.w, app) {
        let rad = group.height() / 2.0;
        p.rounded_rect(group, rad, ctx.design.surface_key);
        p.border(group, rad, 1.0, ctx.design.border);
    }
    for (i, (btn, r, label, primary)) in buttons(ctx.w, app).into_iter().enumerate() {
        let enabled = match btn {
            Btn::ExtractSelected => !app.selected.is_empty(),
            Btn::Convert => !app.doc.entries.is_empty(),
            Btn::Create => app.queue.ready_count() > 0,
            Btn::ClearQueue => !app.queue.items.is_empty(),
            _ => true,
        };
        pill_button(
            p,
            text,
            &ctx.design,
            r,
            &label,
            primary,
            enabled,
            app.hover_fades.fade((1, i), r.contains(app.hover)),
            13.0,
        );
    }
}
