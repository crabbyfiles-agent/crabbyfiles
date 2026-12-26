//! Image Viewer chrome: navy title band with the small
//! shared crab mark, floating command-pill group tracks,
//! status pill, and the shared pill/chrome buttons every
//! region draws with. Hit ids and Tab order are unchanged
//! by the extraction.

use super::*;

/// Pill button on content/panel surfaces (Tools/Albums/Edit/
/// curation controls): coral active, teal-soft hover with a
/// teal ring, hairline resting border, dimmed when disabled.
/// Mirrors Archive/PDF `pill_button`; label fitted, never spilled.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pill_button(
    p: &mut Painter,
    text: &Text,
    ip: &ImagePalette,
    rect: Rect,
    label: &str,
    primary: bool,
    enabled: bool,
    hover: bool,
    size: f32,
) {
    let rad = rect.height() / 2.0;
    if primary && enabled {
        p.rounded_rect(rect, rad, ip.accent);
    } else if hover && enabled {
        p.rounded_rect(rect, rad, ip.teal_soft);
        p.border(rect, rad, 1.0, ip.teal.with_alpha(150));
    } else {
        p.rounded_rect(rect, rad, ip.card);
        p.border(rect, rad, 1.0, ip.line);
    }
    let ink = if !enabled {
        ip.faint
    } else if primary {
        ip.on_accent
    } else {
        ip.ink
    };
    centered_label(text, p, label, rect, size, ink);
}

/// Toolbar pill on the dark teal-navy chrome (all themes):
/// ghost white-alpha resting, coral when active, dimmed when
/// disabled. Mirrors PDF `chrome_button`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn chrome_button(
    p: &mut Painter,
    text: &Text,
    ip: &ImagePalette,
    rect: Rect,
    label: &str,
    active: bool,
    enabled: bool,
    hover: bool,
    size: f32,
) {
    let rad = rect.height() / 2.0;
    if active && enabled {
        p.rounded_rect(rect, rad, ip.accent);
    } else if hover && enabled {
        p.rounded_rect(rect, rad, Color::WHITE.with_alpha(38));
    } else if enabled {
        p.rounded_rect(rect, rad, Color::WHITE.with_alpha(14));
    }
    if !active {
        p.border(rect, rad, 1.0, Color::WHITE.with_alpha(36));
    }
    let ink = if !enabled {
        Color::WHITE.with_alpha(105)
    } else if active {
        ip.on_accent
    } else {
        ip.chrome_ink
    };
    centered_label(text, p, label, rect, size, ink);
}

pub(crate) fn draw_toolbar(app: &App, text: &Text, p: &mut Painter, w: f32, ip: &ImagePalette) {
    // Dark teal-navy chrome in every theme (Archive/Media
    // language), gradient + teal hairline, small crab mark.
    let bar = Rect::new(0.0, 0.0, w, top_h());
    p.rounded_rect_gradient(bar, 0.0, ip.chrome, ip.chrome_bottom);
    p.fill_rect(Rect::new(0.0, 0.0, w, 1.0), Color::WHITE.with_alpha(36));
    p.fill_rect(
        Rect::new(0.0, top_h() - 1.0, w, 1.0),
        ip.teal.with_alpha(90),
    );
    suite::crab_mark(
        &mut *p,
        Point::new(26.0, top_h() / 2.0),
        9.5,
        crabby_suite_ui::CRAB,
    );
    // Command-pill group tracks behind the buttons (last
    // track is the theme segmented control).
    for group in toolbar_groups(w) {
        let rad = group.height() / 2.0;
        p.rounded_rect(group, rad, Color::WHITE.with_alpha(9));
        p.border(group, rad, 1.0, Color::WHITE.with_alpha(26));
    }
    let buttons = toolbar(app, w);
    let title_x = 46.0;
    let title_max = buttons.first().map(|b| b.0.x()).unwrap_or(w) - title_x - 15.0;
    let title = app
        .current()
        .map(|i| i.name.clone())
        .unwrap_or_else(|| "Crabby Image Viewer".into());
    // Title type grows sub-linearly at display scale: at the
    // full rate the filename ellipsised beside the wider
    // toolbar even though the band had room for it.
    let title_size = 16.0 / grown(1.0, ui_scale(), 0.65);
    // At >=125% the capped toolbar leaves a narrow title slot:
    // ellipsise, and drop the title entirely rather than show
    // a stub when even that would crowd the pill tracks.
    if ui_scale() < 1.25 || title_max >= 140.0 {
        let title = text.fit(&title, title_size, title_max.max(40.0));
        text.draw(
            p,
            &title,
            title_x,
            top_h() / 2.0 + 6.0 * grown(1.0, ui_scale(), 0.6),
            title_size,
            ip.chrome_ink,
        );
    }
    for (r, action, label) in buttons {
        let active = match action {
            Action::Gallery => app.grid,
            Action::Albums => app.albums_open,
            Action::Tools => app.tools_open,
            Action::Edit => app.edit_open,
            Action::Info => app.info,
            Action::Slideshow => app.slideshow && !app.slide_paused,
            Action::Fit => app.fit_mode,
            Action::SetTheme(kind) => app.theme_kind == kind,
            _ => false,
        };
        let enabled = match action {
            Action::Prev | Action::Next | Action::Slideshow => app.items.len() >= 2,
            Action::ZoomOut
            | Action::ZoomLabel
            | Action::ZoomIn
            | Action::Fit
            | Action::Actual
            | Action::Rotate => app.image.is_some(),
            _ => true,
        };
        chrome_button(
            p,
            text,
            ip,
            r,
            &label,
            active,
            enabled,
            r.contains(app.hover),
            // Labels shrink sub-linearly past the toolbar
            // factor cap so they keep fitting at 150%.
            if matches!(action, Action::SetTheme(_)) {
                12.5 / grown(1.0, ui_scale(), 0.5)
            } else {
                13.5 / grown(1.0, ui_scale(), 0.35)
            },
        );
    }
}

pub(crate) fn draw_status(
    app: &App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    ip: &ImagePalette,
) {
    // Status band matching the toolbar chrome.
    let bar = Rect::new(0.0, h - status_h(), w, status_h());
    p.rounded_rect_gradient(bar, 0.0, ip.chrome_bottom, ip.chrome);
    p.fill_rect(Rect::new(0.0, bar.y(), w, 1.0), ip.teal.with_alpha(80));
    p.circle(Point::new(16.0, bar.center().y), 3.5, ip.teal);
    let left = if app.items.is_empty() {
        strings(app.locale).no_image.to_string()
    } else {
        let dims = app
            .image
            .as_ref()
            .map(|i| format!(" · {}×{}", i.width, i.height))
            .unwrap_or_default();
        format!(
            "{} / {}{} · {}",
            app.index + 1,
            app.items.len(),
            dims,
            app.current().map(|i| i.name.as_str()).unwrap_or("")
        )
    };
    let left = text.fit(&left, 12.5, w * 0.42);
    text.draw(p, &left, 28.0, bar.center().y + 4.5, 12.5, ip.chrome_ink);
    let hint = if !app.status.is_empty() {
        app.status.clone()
    } else if app.edit_open {
        "Drag sliders · Ctrl+Z undo · Ctrl+Y redo · E close editor".into()
    } else if app.albums_open {
        "Search/filter above · Results opens the grid · click an album · A back".into()
    } else if app.grid {
        "Click to select · double-click or Enter to open · G back to viewer".into()
    } else {
        "+/− zoom · arrows pan when zoomed (navigate when fit) · 0 fit · 1 actual · I info · G gallery"
            .into()
    };
    let right = if app.image.is_none() {
        String::new()
    } else {
        format!(
            "{}%{}",
            (app.transform.scale * 100.0).round() as i64,
            match app.transform.rotation {
                Rotation::Deg0 => "",
                Rotation::Deg90 => " · rot 90",
                Rotation::Deg180 => " · rot 180",
                Rotation::Deg270 => " · rot 270",
            }
        )
    };
    text.draw(
        p,
        &right,
        w - text.width(&right, 12.5) - 14.0,
        bar.center().y + 4.5,
        12.5,
        ip.chrome_ink,
    );
    // Hint gets the space actually left between the left and
    // right segments (a fixed 44% of width ellipsised it at
    // 125%/150% even when the bar had room), centred in it.
    let left_end = 28.0 + text.width(&left, 12.5);
    let right_start = w - text.width(&right, 12.5) - 14.0;
    let avail = (right_start - left_end - 32.0).max(0.0);
    if avail > 60.0 {
        let hint = text.fit(&hint, 12.5, avail);
        let hint_w = text.width(&hint, 12.5);
        text.draw(
            p,
            &hint,
            left_end + (right_start - left_end - hint_w) / 2.0,
            bar.center().y + 4.5,
            12.5,
            ip.chrome_muted,
        );
    }
}

// ---------- input ----------
