//! Content: the five mode surfaces (Clock/world, Stopwatch,
//! Timer, Alarms, Focus) as opaque clipped cards on the
//! canvas surround (Glass rule: only chrome is
//! translucent). Hit ids, layout proportions and every
//! state (empty search, no laps/timers/alarms, finished,
//! snoozed, collisions) are unchanged from the
//! pre-overhaul draw; colours resolve from `theme` tokens
//! via `DrawCtx` and the repaired shared `Pal`.

use super::*;
use crate::chrome::{begin_surface_card, draw_field, end_surface_card, small_button};

fn analog_clock(
    text: &Text,
    p: &mut Painter,
    center: Point,
    radius: f32,
    hour: u32,
    minute: u32,
    second: u32,
    show_seconds: bool,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    p.circle(center, radius, pal.paper);
    p.circle_border(center, radius, 2.0, pal.border);
    p.circle_border(center, radius - 6.0, 1.0, pal.border.with_alpha(120));
    for i in 0..60 {
        let a = i as f32 / 60.0 * std::f32::consts::TAU;
        let (sin, cos) = (a.sin(), a.cos());
        let major = i % 5 == 0;
        let inner = radius - if major { 20.0 } else { 13.0 };
        p.line(
            Point::new(center.x + sin * inner, center.y - cos * inner),
            Point::new(
                center.x + sin * (radius - 9.0),
                center.y - cos * (radius - 9.0),
            ),
            if major { 3.0 } else { 1.4 },
            if major { pal.ink } else { pal.faint },
        );
    }
    for (label, dx, dy) in [
        ("12", 0.0, -1.0),
        ("3", 1.0, 0.0),
        ("6", 0.0, 1.0),
        ("9", -1.0, 0.0),
    ] {
        text.draw_center(
            p,
            label,
            center.x + dx * (radius - 38.0),
            center.y + dy * (radius - 38.0) + 7.0,
            17.0,
            pal.muted,
            true,
        );
    }
    let hand = |p: &mut Painter, frac: f32, len: f32, width: f32, color: Color| {
        let a = frac * std::f32::consts::TAU;
        p.line(
            center,
            Point::new(center.x + a.sin() * len, center.y - a.cos() * len),
            width,
            color,
        );
    };
    hand(
        p,
        ((hour % 12) as f32 + minute as f32 / 60.0) / 12.0,
        radius * 0.52,
        7.0,
        pal.ink,
    );
    hand(
        p,
        (minute as f32 + second as f32 / 60.0) / 60.0,
        radius * 0.74,
        4.5,
        pal.ink,
    );
    if show_seconds {
        hand(
            p,
            second as f32 / 60.0,
            radius * 0.82,
            2.0,
            ctx.accent_ink(),
        );
    }
    p.circle(center, 7.0, ctx.accent_fill());
    p.circle(center, 3.0, Color::WHITE);
}

fn day_part_icon(p: &mut Painter, c: Point, part: DayPart, ctx: &DrawCtx) {
    let pal = &ctx.pal;
    match part {
        DayPart::Night => {
            // Crescent: moon disc with a paper-coloured cutout.
            p.circle(c, 8.0, suite::hex(0xe8c95a));
            p.circle(
                Point::new(c.x + 4.5, c.y - 3.0),
                6.5,
                if ctx.high_contrast {
                    pal.paper
                } else {
                    ctx.design.surface_dialog
                },
            );
        }
        _ => {
            let color = if part == DayPart::Evening {
                ctx.accent_fill()
            } else {
                suite::hex(0xe8a33d)
            };
            p.circle(c, 6.0, color);
            for i in 0..8 {
                let a = i as f32 / 8.0 * std::f32::consts::TAU;
                p.line(
                    Point::new(c.x + a.sin() * 8.5, c.y - a.cos() * 8.5),
                    Point::new(c.x + a.sin() * 11.5, c.y - a.cos() * 11.5),
                    2.0,
                    color,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_clock_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    let now = app.time.now_unix();
    let local = civil_from_unix(now, app.offset_min);
    let left_w = (w * 0.38).min(460.0);
    let card_r = Rect::new(x, y, left_w, h);
    begin_surface_card(p, card_r, ctx);
    let radius = (left_w / 2.0 - 34.0).min(h * 0.272);
    analog_clock(
        text,
        p,
        Point::new(x + left_w / 2.0, y + radius + 30.0),
        radius,
        local.hour,
        local.minute,
        local.second,
        app.show_seconds,
        ctx,
    );
    let digital = format_time(&local, app.hour12, true);
    text.draw_center(
        p,
        &digital,
        x + left_w / 2.0,
        y + radius * 2.0 + 76.0,
        42.0,
        pal.ink,
        true,
    );
    text.draw_center(
        p,
        &app.locale.format_date_long(&local),
        x + left_w / 2.0,
        y + radius * 2.0 + 104.0,
        15.0,
        pal.muted,
        false,
    );
    let offset_note = format!(
        "Local {} ({})",
        format_offset(app.offset_min),
        app.offset_source.label()
    );
    text.draw_center(
        p,
        &offset_note,
        x + left_w / 2.0,
        y + radius * 2.0 + 126.0,
        12.5,
        pal.faint,
        false,
    );
    let next_alarm = app
        .alarms
        .iter()
        .filter_map(|a| {
            a.next_trigger(now, app.offset_min)
                .map(|t| (t, sanitize_display(&a.label, "Alarm")))
        })
        .min_by_key(|(t, _)| *t);
    if let Some((when, label)) = next_alarm {
        text.draw_center(
            p,
            &text.fit(
                &format!("Next alarm: {label} in {}", format_remaining(when - now)),
                12.5,
                left_w - 28.0,
            ),
            x + left_w / 2.0,
            y + radius * 2.0 + 148.0,
            12.5,
            ctx.accent_ink(),
            true,
        );
    }
    // Selected-city DST detail (engine dst module): next
    // transition + today's 9-17 business overlap with local.
    {
        let city = &WORLD_CITIES[app.selected_city.min(WORLD_CITIES.len() - 1)];
        let dy = y + radius * 2.0 + 166.0;
        if dy + 24.0 < y + h - 54.0 {
            let transitions = next_transitions(city, now, 2);
            let dst_line = match transitions.first() {
                Some((when, to_dst)) => {
                    let civil = civil_from_unix(*when, effective_offset(city, *when).0);
                    let short_month = |month: u32| {
                        app.locale
                            .month_name(month)
                            .chars()
                            .take(3)
                            .collect::<String>()
                    };
                    let mut line = format!(
                        "{}: {} {} {} {} ({})",
                        city.name,
                        if *to_dst { "DST starts" } else { "DST ends" },
                        civil.day,
                        short_month(civil.month),
                        format_time(&civil, app.hour12, false),
                        format_relative_secs(when - now)
                    );
                    // The transition after next, so a planner sees
                    // the whole coming DST season at a glance.
                    if let Some((then, then_dst)) = transitions.get(1) {
                        let then_civil = civil_from_unix(*then, effective_offset(city, *then).0);
                        line.push_str(&format!(
                            "; then {} {} {}",
                            if *then_dst { "starts" } else { "ends" },
                            then_civil.day,
                            short_month(then_civil.month)
                        ));
                    }
                    line
                }
                None => format!("{}: no DST rule for this city", city.name),
            };
            text.draw_center(
                p,
                &text.fit(&dst_line, 12.0, left_w - 28.0),
                x + left_w / 2.0,
                dy,
                12.0,
                pal.muted,
                false,
            );
            // Business overlap needs a local-city proxy: use the
            // selected city against itself is meaningless, so pair
            // it with the first city at the local offset if any.
            let local_city = WORLD_CITIES
                .iter()
                .find(|c| effective_offset(c, now).0 == app.offset_min && c.name != city.name);
            let overlap_line = match local_city {
                Some(local) => match business_overlap(&[local, city], now, 9, 17) {
                    Some((a, b)) => format!(
                        "9-17 overlap with {}: {}-{} local",
                        local.name,
                        format_time(&civil_from_unix(a, app.offset_min), app.hour12, false),
                        format_time(&civil_from_unix(b, app.offset_min), app.hour12, false)
                    ),
                    None => format!("No 9-17 overlap with {} today", local.name),
                },
                None => "No listed city at the local offset for overlap".to_string(),
            };
            text.draw_center(
                p,
                &text.fit(&overlap_line, 12.0, left_w - 28.0),
                x + left_w / 2.0,
                dy + 20.0,
                12.0,
                pal.muted,
                false,
            );
            // Approximate sunrise/sunset for the selected city
            // today (NOAA estimate from city-centre coords).
            let (city_offset, _) = effective_offset(city, now);
            let city_civil = civil_from_unix(now, city_offset);
            let sun = sun_times(
                city,
                city_civil.year,
                city_civil.month,
                city_civil.day,
                city_offset,
            );
            let sun_line = match sun {
                SunTimes::RiseSet {
                    sunrise_min,
                    sunset_min,
                } => format!(
                    "{} sunrise ~{} sunset ~{} (day {})",
                    city.name,
                    format_sun_minute(sunrise_min),
                    format_sun_minute(sunset_min),
                    sun_day_length_label(&sun)
                ),
                SunTimes::PolarDay => format!("{}: polar day (sun up all day)", city.name),
                SunTimes::PolarNight => {
                    format!("{}: polar night (sun down all day)", city.name)
                }
            };
            if dy + 40.0 < y + h - 56.0 {
                text.draw_center(
                    p,
                    &text.fit(&sun_line, 12.0, left_w - 28.0),
                    x + left_w / 2.0,
                    dy + 40.0,
                    12.0,
                    pal.muted,
                    false,
                );
            }
            // Civil dawn/dusk and solar noon from the same NOAA
            // estimate; white nights name the missing dusk
            // instead of inventing one.
            if dy + 60.0 < y + h - 56.0 {
                if let Some(day) = daylight_summary(
                    city,
                    city_civil.year,
                    city_civil.month,
                    city_civil.day,
                    city_offset,
                ) {
                    let strings = app.strings();
                    let part = |label: &str, minute: Option<f64>| match minute {
                        Some(m) => format!("{label} ~{}", format_sun_minute(m)),
                        None => format!("{label} --:--"),
                    };
                    let twilight_line = format!(
                        "{} · {} ~{} · {}",
                        part(strings.dawn, day.dawn_min),
                        strings.solar_noon,
                        format_sun_minute(day.solar_noon_min),
                        part(strings.dusk, day.dusk_min)
                    );
                    text.draw_center(
                        p,
                        &text.fit(&twilight_line, 12.0, left_w - 28.0),
                        x + left_w / 2.0,
                        dy + 60.0,
                        12.0,
                        pal.muted,
                        false,
                    );
                }
            }
        }
    }
    let toggle = Rect::new(x + left_w / 2.0 - 128.0, y + h - 52.0, 124.0, 34.0);
    suite::button(
        text,
        p,
        toggle,
        if app.hour12 {
            app.strings().hour12
        } else {
            app.strings().hour24
        },
        Btn::Normal,
        pal,
        toggle.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        toggle,
        "hour12",
        HitMeta::button(if app.hour12 {
            "12-hour clock"
        } else {
            "24-hour clock"
        })
        .role(ui::Role::ToggleButton)
        .checked(app.hour12),
    );
    let seconds_r = Rect::new(x + left_w / 2.0 + 4.0, y + h - 52.0, 124.0, 34.0);
    suite::button(
        text,
        p,
        seconds_r,
        if app.show_seconds {
            "Seconds on"
        } else {
            "Seconds off"
        },
        Btn::Normal,
        pal,
        seconds_r.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        seconds_r,
        "seconds-toggle",
        HitMeta::button("Show seconds hand")
            .role(ui::Role::ToggleButton)
            .checked(app.show_seconds),
    );

    end_surface_card(p, card_r, ctx);

    // World clock: two columns of city cards.
    let wx = x + left_w + 16.0;
    let ww = x + w - wx;
    suite::heading(text, p, app.strings().world_clock, wx, y + 18.0, pal);
    text.draw_right(
        p,
        app.strings().dst_note,
        x + w - 118.0,
        y + 18.0,
        12.0,
        pal.faint,
        false,
    );
    let sort_r = Rect::new(
        x + w - 108.0,
        y - 2.0,
        108.0,
        crabby_suite_ui::density_metrics()
            .control_h
            .clamp(26.0, 32.0),
    );
    suite::button(
        text,
        p,
        sort_r,
        if app.sort_by_offset {
            app.strings().curated
        } else {
            app.strings().sort_w_e
        },
        Btn::Normal,
        pal,
        sort_r.contains(app.hover),
        12.0,
    );
    app.hits.push_semantic(
        sort_r,
        "sort-offset",
        HitMeta::button(if app.sort_by_offset {
            "Curated city order"
        } else {
            "Sort cities west to east"
        })
        .role(ui::Role::ToggleButton)
        .checked(app.sort_by_offset),
    );
    // City search field (filters by name or country).
    let search_r = Rect::new(
        wx,
        y + 28.0,
        ww - if app.city_query.is_empty() { 0.0 } else { 84.0 },
        36.0,
    );
    draw_field(p, search_r, ctx, app.city_search_focus);
    let shown = if app.city_query.is_empty() {
        app.strings().search_placeholder.to_string()
    } else {
        format!(
            "{}{}",
            app.city_query,
            if app.city_search_focus { "|" } else { "" }
        )
    };
    text.draw(
        p,
        &text.fit(&shown, 13.5, search_r.width() - 28.0),
        search_r.x() + 14.0,
        search_r.center().y + 4.5,
        13.5,
        if app.city_query.is_empty() {
            pal.faint
        } else {
            pal.ink
        },
    );
    app.hits.push_semantic(
        search_r,
        "city-search",
        HitMeta::button("Search cities or countries").role(ui::Role::TextField),
    );
    if !app.city_query.is_empty() {
        let clear_r = Rect::new(search_r.right() + 8.0, y + 28.0, 76.0, 36.0);
        suite::button(
            text,
            p,
            clear_r,
            app.strings().clear,
            Btn::Normal,
            pal,
            clear_r.contains(app.hover),
            13.0,
        );
        app.hits.push_semantic(
            clear_r,
            "city-search-clear",
            HitMeta::button("Clear city search"),
        );
    }
    let ordered = app.visible_cities();
    if ordered.is_empty() {
        text.draw(
            p,
            &text.fit(
                &format!(
                    "No cities match {:?}.",
                    sanitize_display(&app.city_query, "")
                ),
                14.0,
                ww - 8.0,
            ),
            wx + 4.0,
            y + 104.0,
            14.0,
            pal.muted,
        );
        return;
    }
    let cols = 2usize;
    let gap = 10.0;
    let cw = (ww - gap) / cols as f32;
    // Fixed card height with paging: the full catalogue is
    // far taller than one screen, so page through it with
    // Prev/Next instead of shrinking cards off-screen.
    let chh = 62.0f32;
    let rows_fit = (((h - 74.0 - 44.0 + gap) / (chh + gap)).floor() as usize).max(1);
    let per_page = rows_fit * cols;
    let pages = ((ordered.len() + per_page - 1) / per_page).max(1);
    if app.city_page >= pages {
        app.city_page = pages - 1;
    }
    let page = app.city_page;
    let start = page * per_page;
    let end = (start + per_page).min(ordered.len());
    // Footer: page indicator + Prev/Next (always shown when
    // more than one page, so the rest of the catalogue is
    // discoverable; search narrows to fewer pages).
    {
        let fy = y + h - 38.0;
        let label = if app.city_query.trim().is_empty() {
            format!(
                "Page {} of {} \u{b7} {} cities \u{b7} {}-{} shown",
                page + 1,
                pages,
                ordered.len(),
                if ordered.is_empty() { 0 } else { start + 1 },
                end
            )
        } else {
            format!(
                "Page {} of {} \u{b7} {} of {} cities match \u{2014} Clear to see all",
                page + 1,
                pages,
                ordered.len(),
                WORLD_CITIES.len()
            )
        };
        text.draw(
            p,
            &text.fit(&label, 12.5, ww - 218.0),
            wx + 4.0,
            fy + 22.0,
            12.5,
            pal.muted,
        );
        if pages > 1 {
            let prev_r = Rect::new(x + w - 204.0, fy, 98.0, 34.0);
            let next_r = Rect::new(x + w - 98.0, fy, 98.0, 34.0);
            suite::button(
                text,
                p,
                prev_r,
                app.strings().prev,
                Btn::Normal,
                pal,
                prev_r.contains(app.hover),
                12.5,
            );
            suite::button(
                text,
                p,
                next_r,
                app.strings().next,
                Btn::Normal,
                pal,
                next_r.contains(app.hover),
                12.5,
            );
            app.hits.push_semantic(
                prev_r,
                "city-page-prev",
                HitMeta::button("Previous page of world cities"),
            );
            app.hits.push_semantic(
                next_r,
                "city-page-next",
                HitMeta::button("Next page of world cities"),
            );
        }
    }
    for (slot, (i, city)) in ordered[start..end].iter().enumerate() {
        let i = *i;
        let city = *city;
        let col = slot % cols;
        let row = slot / cols;
        let r = Rect::new(
            wx + col as f32 * (cw + gap),
            y + 74.0 + row as f32 * (chh + gap),
            cw,
            chh,
        );
        begin_surface_card(p, r, ctx);
        app.hits.push_semantic(
            r,
            format!("city:{i}"),
            HitMeta::button(format!("{}, {}", city.name, city.country))
                .role(ui::Role::ListItem)
                .selected(i == app.selected_city)
                .group("World clock cities"),
        );
        let (offset_min, is_dst) = effective_offset(city, now);
        let civil = civil_from_unix(now, offset_min);
        // Day/night marker from the solar estimate for this
        // city today, not a fixed hour bucket (a 17:00 winter
        // sunset and a 21:00 summer sunset differ).
        let minute_of_day = civil.hour as f64 * 60.0 + civil.minute as f64;
        let daylight = sun_times(city, civil.year, civil.month, civil.day, offset_min)
            .is_daylight(minute_of_day);
        let part = if daylight {
            match civil.hour {
                5..=10 => DayPart::Morning,
                11..=16 => DayPart::Afternoon,
                _ => DayPart::Evening,
            }
        } else {
            DayPart::Night
        };
        day_part_icon(p, Point::new(r.x() + 26.0, r.y() + chh / 2.0), part, ctx);
        let compact = chh < 58.0;
        text.draw_bold(
            p,
            city.name,
            r.x() + 48.0,
            r.y() + if compact { chh / 2.0 - 2.0 } else { 26.0 },
            if compact { 13.5 } else { 15.0 },
            pal.ink,
        );
        let country = match city.country {
            "New Zealand" => "NZ",
            "United Kingdom" => "UK",
            other => other,
        };
        let sub = format!(
            "{} · {}{} · {}",
            country,
            format_offset(offset_min),
            if is_dst { " DST" } else { "" },
            relative_day_label(now, app.offset_min, offset_min)
        );
        // Long country + DST + Tomorrow subs would truncate
        // against the time/pin column; drop the country segment
        // (still in the accessible name) instead of ellipsising.
        let sub = if text.width(&sub, 11.5) > cw - 196.0 {
            format!(
                "{}{} · {}",
                format_offset(offset_min),
                if is_dst { " DST" } else { "" },
                relative_day_label(now, app.offset_min, offset_min)
            )
        } else {
            sub
        };
        text.draw(
            p,
            &text.fit(&sub, 11.5, cw - 196.0),
            r.x() + 48.0,
            r.y() + if compact { chh / 2.0 + 14.0 } else { 46.0 },
            11.5,
            pal.muted,
        );
        text.draw_right(
            p,
            &format_time(&civil, app.hour12, false),
            r.x() + cw - 46.0,
            r.y() + chh / 2.0 + 8.0,
            21.0,
            pal.ink,
            true,
        );
        // Pin toggle: star at the card's right edge; pinned
        // cities stay at the top of the list (and in the store).
        let pinned = app.pinned_cities.iter().any(|name| name == city.name);
        let pin_r = Rect::new(r.x() + cw - 38.0, r.y() + chh / 2.0 - 15.0, 30.0, 30.0);
        if pin_r.contains(app.hover) || pinned {
            p.circle(pin_r.center(), 14.0, pal.chip);
        }
        pin_star(p, pin_r.center(), 9.0, pinned, ctx);
        app.hits.push_semantic(
            pin_r,
            format!("pin:{i}"),
            HitMeta::button(format!(
                "{} {} {}",
                if pinned { "Unpin" } else { "Pin" },
                city.name,
                city.country
            ))
            .role(ui::Role::ToggleButton)
            .checked(pinned),
        );
        end_surface_card(p, r, ctx);
        if i == app.selected_city {
            // Selection ring over the hairline, outside the clip.
            p.border(r, ctx.design.radius_card, 1.8, ctx.accent_ink());
        }
    }
}

/// Five-point star, filled when pinned, outlined otherwise.
/// Drawn vector shape, like the day-part icons (no emoji).
fn pin_star(p: &mut Painter, c: Point, radius: f32, filled: bool, ctx: &DrawCtx) {
    let pal = &ctx.pal;
    let mut points = Vec::with_capacity(10);
    for k in 0..10 {
        let r = if k % 2 == 0 { radius } else { radius * 0.45 };
        let a = -std::f32::consts::FRAC_PI_2 + k as f32 * std::f32::consts::TAU / 10.0;
        points.push(Point::new(c.x + a.cos() * r, c.y + a.sin() * r));
    }
    if filled {
        p.polygon(&points, ctx.accent_fill());
    } else {
        for k in 0..10 {
            p.line(points[k], points[(k + 1) % 10], 1.6, pal.faint);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_stopwatch_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    let now_ms = app.time.now_ms();
    let left_w = (w * 0.52).min(620.0);
    let card_r = Rect::new(x, y, left_w, h);
    begin_surface_card(p, card_r, ctx);
    let elapsed = app.stopwatch.elapsed_ms(now_ms);
    let label = format_duration_ms(elapsed, true);
    let mut size = 76.0;
    while size > 36.0 && text.width(&label, size) > left_w - 48.0 {
        size -= 4.0;
    }
    text.draw_center(
        p,
        &label,
        x + left_w / 2.0,
        y + h * 0.42,
        size,
        pal.ink,
        true,
    );
    let state = if app.stopwatch.is_running() {
        "Running"
    } else if elapsed > 0 {
        "Paused"
    } else {
        "Ready"
    };
    text.draw_center(
        p,
        state,
        x + left_w / 2.0,
        y + h * 0.42 + 34.0,
        14.0,
        pal.muted,
        false,
    );
    // Controls.
    let bw = 132.0;
    let by = y + h * 0.42 + 64.0;
    let start_r = Rect::new(x + left_w / 2.0 - bw - 12.0, by, bw, 46.0);
    suite::button(
        text,
        p,
        start_r,
        if app.stopwatch.is_running() {
            app.strings().pause
        } else if elapsed > 0 {
            app.strings().resume
        } else {
            app.strings().start
        },
        Btn::Accent,
        pal,
        start_r.contains(app.hover),
        16.0,
    );
    app.hits.push_semantic(
        start_r,
        "sw-toggle",
        HitMeta::button(if app.stopwatch.is_running() {
            "Pause stopwatch"
        } else if elapsed > 0 {
            "Resume stopwatch"
        } else {
            "Start stopwatch"
        })
        .shortcut("Space"),
    );
    let lap_r = Rect::new(x + left_w / 2.0 + 12.0, by, bw, 46.0);
    suite::button(
        text,
        p,
        lap_r,
        app.strings().lap,
        if elapsed > 0 {
            Btn::Normal
        } else {
            Btn::Disabled
        },
        pal,
        lap_r.contains(app.hover),
        16.0,
    );
    if elapsed > 0 {
        app.hits
            .push_semantic(lap_r, "sw-lap", HitMeta::button("Record lap").shortcut("L"));
    }
    let reset_r = Rect::new(x + left_w / 2.0 - 56.0, by + 58.0, 112.0, 36.0);
    suite::button(
        text,
        p,
        reset_r,
        app.strings().reset,
        Btn::Ghost,
        pal,
        reset_r.contains(app.hover),
        14.0,
    );
    app.hits
        .push_semantic(reset_r, "sw-reset", HitMeta::button("Reset stopwatch"));
    if let (Some(fast), Some(slow), Some(avg)) = (
        app.stopwatch.fastest_lap(),
        app.stopwatch.slowest_lap(),
        app.stopwatch.average_lap_ms(),
    ) {
        if app.stopwatch.laps.len() > 1 {
            let stats = format!(
                "Fastest lap {} · Slowest lap {} · Average {}",
                fast.index,
                slow.index,
                format_duration_ms(avg, true)
            );
            text.draw_center(
                p,
                &stats,
                x + left_w / 2.0,
                by + 126.0,
                13.0,
                pal.muted,
                false,
            );
            if let (Some((_, _, _, spread)), Some(projected)) = (
                app.stopwatch.lap_stats(),
                app.stopwatch.projected_total_ms(10),
            ) {
                text.draw_center(
                    p,
                    &format!(
                        "Spread (stdev) {} · Projected 10 laps {} at average pace",
                        format_duration_ms(spread, true),
                        format_duration_ms(projected, true)
                    ),
                    x + left_w / 2.0,
                    by + 150.0,
                    12.5,
                    pal.faint,
                    false,
                );
            }
            if let Some(insights) = app.stopwatch.lap_insights() {
                let trend = match insights.trend_ms {
                    Some(t) if t < 0 => format!(
                        "negative split (second half {} faster)",
                        format_duration_ms(-t, true)
                    ),
                    Some(t) if t > 0 => {
                        format!("second half {} slower", format_duration_ms(t, true))
                    }
                    _ => "even halves".to_string(),
                };
                text.draw_center(
                    p,
                    &format!(
                        "Median {} · Consistency {:.0}% · {}",
                        format_duration_ms(insights.median_ms, true),
                        insights.consistency_percent,
                        trend
                    ),
                    x + left_w / 2.0,
                    by + 174.0,
                    12.5,
                    pal.faint,
                    false,
                );
            }
        }
    }

    end_surface_card(p, card_r, ctx);

    // Laps panel.
    let lx = x + left_w + 16.0;
    let lw = x + w - lx;
    let panel = Rect::new(lx, y, lw, h);
    begin_surface_card(p, panel, ctx);
    suite::heading(text, p, app.strings().laps, lx + 16.0, y + 28.0, pal);
    if app.stopwatch.laps.is_empty() {
        let lines = text.wrap(app.strings().no_laps, 13.0, lw - 32.0, 4);
        for (i, line) in lines.iter().enumerate() {
            text.draw(
                p,
                line,
                lx + 16.0,
                y + 62.0 + i as f32 * 19.0,
                13.0,
                pal.muted,
            );
        }
        end_surface_card(p, panel, ctx);
        return;
    }
    let fastest = app.stopwatch.fastest_lap().map(|l| l.index);
    let slowest = app.stopwatch.slowest_lap().map(|l| l.index);
    text.draw(p, app.strings().lap, lx + 20.0, y + 56.0, 12.0, pal.faint);
    text.draw_right(p, "Split", lx + lw * 0.50, y + 56.0, 12.0, pal.faint, false);
    text.draw_right(
        p,
        "Vs fastest",
        lx + lw * 0.76,
        y + 56.0,
        12.0,
        pal.faint,
        false,
    );
    text.draw_right(p, "Total", lx + lw - 20.0, y + 56.0, 12.0, pal.faint, false);
    let deltas = app.stopwatch.lap_deltas_ms();
    let mut shown_laps = 0usize;
    let mut cy = y + 66.0;
    for lap in app.stopwatch.laps.iter().rev() {
        if cy + 36.0 > y + h - 8.0 {
            break;
        }
        let row = Rect::new(lx + 10.0, cy, lw - 20.0, 34.0);
        let tag = if Some(lap.index) == fastest && app.stopwatch.laps.len() > 1 {
            Some(("Fastest", pal.good))
        } else if Some(lap.index) == slowest && app.stopwatch.laps.len() > 1 {
            Some(("Slowest", pal.danger))
        } else {
            None
        };
        suite::list_row(p, row, pal, row.contains(app.hover), tag.is_some());
        text.draw_bold(
            p,
            &lap.index.to_string(),
            lx + 20.0,
            cy + 23.0,
            14.0,
            pal.ink,
        );
        if let Some((label, color)) = tag {
            text.draw(p, label, lx + 52.0, cy + 23.0, 12.0, color);
        }
        text.draw_right(
            p,
            &format_duration_ms(lap.lap_ms, true),
            lx + lw * 0.50,
            cy + 23.0,
            14.0,
            pal.ink,
            false,
        );
        // A forged index-0 lap underflowed lap.index - 1
        // (proof 23); it has no delta to show.
        let delta = lap
            .index
            .checked_sub(1)
            .and_then(|i| deltas.get(i).copied())
            .unwrap_or(0);
        text.draw_right(
            p,
            &if delta == 0 {
                "—".to_string()
            } else {
                format!("+{}", format_duration_ms(delta, true))
            },
            lx + lw * 0.76,
            cy + 23.0,
            13.0,
            if delta == 0 { pal.good } else { pal.muted },
            false,
        );
        text.draw_right(
            p,
            &format_duration_ms(lap.total_ms, true),
            lx + lw - 20.0,
            cy + 23.0,
            14.0,
            pal.muted,
            false,
        );
        cy += 38.0;
        shown_laps += 1;
    }
    if let Some(note) = hidden_note(shown_laps, app.stopwatch.laps.len(), "laps") {
        text.draw(p, &note, lx + 16.0, y + h - 14.0, 12.0, pal.muted);
    }
    end_surface_card(p, panel, ctx);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_timer_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    let now_ms = app.time.now_ms();
    suite::heading(text, p, app.strings().quick_timers, x, y + 18.0, pal);
    let mut cx = x;
    for (i, (label, _)) in TIMER_PRESETS.iter().enumerate() {
        let bw = text.width(label, 13.5) + 44.0;
        let r = Rect::new(cx, y + 30.0, bw, 36.0);
        suite::button(
            text,
            p,
            r,
            label,
            Btn::Normal,
            pal,
            r.contains(app.hover),
            13.5,
        );
        app.hits.push_semantic(
            r,
            format!("preset:{i}"),
            HitMeta::button(format!("Start {label} timer")),
        );
        cx += bw + 10.0;
    }
    // Custom timer row.
    let cy = y + 82.0;
    text.draw(p, "Custom:", x, cy + 24.0, 14.0, pal.muted);
    let mut cx = x + 76.0;
    for (label, step) in [("-10", -10i64), ("-1", -1), ("+1", 1), ("+10", 10)] {
        let r = Rect::new(cx, cy, 60.0, 36.0);
        suite::button(
            text,
            p,
            r,
            label,
            Btn::Normal,
            pal,
            r.contains(app.hover),
            13.5,
        );
        app.hits.push_semantic(
            r,
            format!("custom-step:{step}"),
            HitMeta::button(format!(
                "{} custom timer by {} minutes",
                if step < 0 { "Decrease" } else { "Increase" },
                step.unsigned_abs()
            )),
        );
        cx += 68.0;
    }
    let value = format!("{} min", app.custom_minutes);
    text.draw_bold(p, &value, cx + 6.0, cy + 24.0, 16.0, pal.ink);
    cx += text.width(&value, 16.0) + 26.0;
    let add_r = Rect::new(cx, cy, 110.0, 36.0);
    suite::button(
        text,
        p,
        add_r,
        "Add timer",
        Btn::Accent,
        pal,
        add_r.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        add_r,
        "custom-add",
        HitMeta::button(format!("Add {} minute timer", app.custom_minutes)),
    );
    // Typed duration / label / repeat cycles for the custom
    // timer (second row). Empty duration = stepper minutes;
    // empty label = auto label.
    let fy = cy + 44.0;
    let dur_r = Rect::new(x + 76.0, fy, 190.0, 36.0);
    draw_field(p, dur_r, ctx, app.custom_duration_focus);
    let dur_shown = if app.custom_duration.is_empty() {
        "Duration: 1h30m / 1:30".to_string()
    } else {
        format!(
            "{}{}",
            app.custom_duration,
            if app.custom_duration_focus { "|" } else { "" }
        )
    };
    text.draw(
        p,
        &text.fit(&dur_shown, 13.5, dur_r.width() - 24.0),
        dur_r.x() + 12.0,
        fy + 23.0,
        13.5,
        if app.custom_duration.is_empty() {
            pal.faint
        } else {
            pal.ink
        },
    );
    app.hits.push_semantic(
        dur_r,
        "custom-duration",
        HitMeta::button("Custom timer duration, like 1h30m or 1:30").role(ui::Role::TextField),
    );
    let label_r = Rect::new(x + 278.0, fy, 230.0, 36.0);
    draw_field(p, label_r, ctx, app.custom_label_focus);
    let label_shown = if app.custom_label.is_empty() {
        "Label (optional)".to_string()
    } else {
        format!(
            "{}{}",
            app.custom_label,
            if app.custom_label_focus { "|" } else { "" }
        )
    };
    text.draw(
        p,
        &text.fit(&label_shown, 13.5, label_r.width() - 24.0),
        label_r.x() + 12.0,
        fy + 23.0,
        13.5,
        if app.custom_label.is_empty() {
            pal.faint
        } else {
            pal.ink
        },
    );
    app.hits.push_semantic(
        label_r,
        "custom-label",
        HitMeta::button("Custom timer label").role(ui::Role::TextField),
    );
    let cycles_r = Rect::new(x + 520.0, fy, 150.0, 36.0);
    let cycles_label = if app.custom_cycles == 1 {
        "Repeat: once".to_string()
    } else {
        format!("Repeat: {} cycles", app.custom_cycles)
    };
    suite::button(
        text,
        p,
        cycles_r,
        &cycles_label,
        Btn::Normal,
        pal,
        cycles_r.contains(app.hover),
        13.5,
    );
    app.hits.push_semantic(
        cycles_r,
        "custom-cycles",
        HitMeta::button(format!(
            "Custom timer repeat cycles, currently {}",
            app.custom_cycles
        )),
    );

    // Timer cards grid.
    let gy = cy + 100.0;
    if app.timers.is_empty() {
        let lines = text.wrap(app.strings().no_timers, 14.0, w - 32.0, 3);
        for (i, line) in lines.iter().enumerate() {
            text.draw(p, line, x, gy + 24.0 + i as f32 * 21.0, 14.0, pal.muted);
        }
        return;
    }
    let cols = 3;
    let gap = 14.0;
    let cw = (w - gap * (cols as f32 - 1.0)) / cols as f32;
    let chh = 192.0;
    for (i, timer) in app.timers.iter().enumerate() {
        let col = i % cols;
        let row = i / cols;
        let r = Rect::new(
            x + col as f32 * (cw + gap),
            gy + row as f32 * (chh + gap),
            cw,
            chh,
        );
        if r.y() + chh > y + h {
            if let Some(note) = hidden_note(i, app.timers.len(), "timers") {
                text.draw(p, &note, x, y + h - 6.0, 12.5, pal.muted);
            }
            break;
        }
        begin_surface_card(p, r, ctx);
        text.draw_bold(
            p,
            &text.fit(&sanitize_display(&timer.label, "Timer"), 15.0, cw - 90.0),
            r.x() + 16.0,
            r.y() + 30.0,
            15.0,
            pal.ink,
        );
        let state_label = match timer.state {
            TimerState::Idle => "Ready".to_string(),
            TimerState::Running => "Running".to_string(),
            TimerState::Paused => "Paused".to_string(),
            TimerState::Finished => "Finished".to_string(),
        };
        let state_label = if timer.cycles_total > 1 {
            format!(
                "{state_label} · cycle {}/{}",
                timer.cycles_done.saturating_add(1).min(timer.cycles_total),
                timer.cycles_total
            )
        } else {
            state_label
        };
        text.draw_right(
            p,
            &state_label,
            r.x() + cw - 16.0,
            r.y() + 30.0,
            12.5,
            if timer.state == TimerState::Finished {
                ctx.accent_ink()
            } else {
                pal.muted
            },
            timer.state == TimerState::Finished,
        );
        let remaining = format_duration_ms(timer.remaining_ms(now_ms), false);
        text.draw_center(
            p,
            &remaining,
            r.x() + cw / 2.0,
            r.y() + 92.0,
            44.0,
            pal.ink,
            true,
        );
        // Progress bar.
        let bar = Rect::new(r.x() + 16.0, r.y() + 108.0, cw - 32.0, 8.0);
        p.rounded_rect(bar, 4.0, pal.chip);
        let frac = timer.progress(now_ms);
        if frac > 0.0 {
            p.rounded_rect(
                Rect::new(bar.x(), bar.y(), (bar.width() * frac).max(8.0), 8.0),
                4.0,
                ctx.accent_fill(),
            );
        }
        // Projected finish across all remaining cycles: exact
        // while running, labelled as a resume/start-now
        // projection otherwise.
        if let Some(finish_ms) = timer.projected_finish_ms(now_ms) {
            let finish = civil_from_unix(finish_ms.div_euclid(1000), app.offset_min);
            let day_note = if finish_ms - now_ms > 86_400_000 {
                format!(
                    "{} ",
                    ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][finish.weekday as usize]
                )
            } else {
                String::new()
            };
            let qualifier = match timer.state {
                TimerState::Running => String::new(),
                TimerState::Paused => " if resumed now".to_string(),
                _ => " if started now".to_string(),
            };
            text.draw_center(
                p,
                &text.fit(
                    &format!(
                        "{} {day_note}{} ({}){qualifier}",
                        app.strings().finishes,
                        format_time(&finish, app.hour12, false),
                        format_relative_secs((finish_ms - now_ms).div_euclid(1000))
                    ),
                    12.0,
                    cw - 32.0,
                ),
                r.x() + cw / 2.0,
                r.y() + 134.0,
                12.0,
                pal.muted,
                false,
            );
        }
        let bw = (cw - 32.0 - 24.0) / 4.0;
        let by = r.y() + chh - 48.0;
        let toggle_label = match timer.state {
            TimerState::Running => app.strings().pause,
            TimerState::Paused => app.strings().resume,
            TimerState::Finished => app.strings().restart,
            TimerState::Idle => app.strings().start,
        };
        for (j, (label, action, style)) in [
            (toggle_label, "toggle", Btn::Accent),
            ("+1 min", "extend", Btn::Normal),
            (app.strings().reset, "reset", Btn::Normal),
            ("Delete", "delete", Btn::Danger),
        ]
        .iter()
        .enumerate()
        {
            let br = Rect::new(r.x() + 16.0 + j as f32 * (bw + 8.0), by, bw, 34.0);
            suite::button(
                text,
                p,
                br,
                label,
                *style,
                pal,
                br.contains(app.hover),
                13.0,
            );
            app.hits.push_semantic(
                br,
                format!("timer-{action}:{}", timer.id),
                HitMeta::button(format!(
                    "{label} timer {}",
                    sanitize_display(&timer.label, "Timer")
                )),
            );
        }
        end_surface_card(p, r, ctx);
        if timer.state == TimerState::Finished {
            p.border(r, ctx.design.radius_card, 2.0, ctx.accent_ink());
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_focus_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    let now_ms = app.time.now_ms();
    let left_w = (w * 0.56).min(680.0);
    let card_r = Rect::new(x, y, left_w, h);
    begin_surface_card(p, card_r, ctx);
    let center = Point::new(x + left_w / 2.0, y + h * 0.40);
    let radius = (left_w / 2.0 - 70.0).min(h * 0.30).max(90.0);
    // Progress ring: track + elapsed arc (segmented polyline).
    p.circle_border(center, radius, 14.0, pal.chip);
    let frac = app.focus.progress(now_ms);
    if frac > 0.001 {
        let steps = 96;
        let mut prev: Option<Point> = None;
        for i in 0..=steps {
            let t = i as f32 / steps as f32 * frac;
            let a = -std::f32::consts::FRAC_PI_2 + t * std::f32::consts::TAU;
            let pt = Point::new(center.x + a.cos() * radius, center.y + a.sin() * radius);
            if let Some(prev) = prev {
                p.line(prev, pt, 14.0, ctx.accent_fill());
            }
            prev = Some(pt);
        }
    }
    let phase_color = match app.focus.phase {
        FocusPhase::Focus => ctx.accent_ink(),
        _ => ctx.teal_mark(),
    };
    text.draw_center(
        p,
        app.focus.phase.label(),
        center.x,
        center.y - 34.0,
        17.0,
        phase_color,
        true,
    );
    let remaining = format_duration_ms(app.focus.remaining_ms(now_ms), false);
    text.draw_center(
        p,
        &remaining,
        center.x,
        center.y + 22.0,
        56.0,
        pal.ink,
        true,
    );
    let state = match app.focus.state {
        TimerState::Running => "Running",
        TimerState::Paused => "Paused",
        TimerState::Finished => "Finished",
        TimerState::Idle => "Ready",
    };
    text.draw_center(p, state, center.x, center.y + 52.0, 14.0, pal.muted, false);
    // Cycle dots for the current set. A forged cycle count
    // drove an unbounded dot loop (proof 23); valid focus
    // configs cap at 12, so draw at most that many.
    let cycles = (app.focus.cycles_before_long as usize).min(12);
    let dot_gap = 26.0;
    let dots_x = center.x - (cycles.saturating_sub(1)) as f32 * dot_gap / 2.0;
    for i in 0..cycles {
        let c = Point::new(dots_x + i as f32 * dot_gap, y + h * 0.40 + radius + 42.0);
        if (i as u32) < app.focus.completed_in_set {
            p.circle(c, 7.0, ctx.accent_fill());
        } else {
            p.circle_border(c, 7.0, 2.0, pal.muted);
        }
    }
    text.draw_center(
        p,
        &format!(
            "Session {} of {} in this set",
            app.focus
                .completed_in_set
                .saturating_add(1)
                .min(app.focus.cycles_before_long),
            app.focus.cycles_before_long
        ),
        center.x,
        y + h * 0.40 + radius + 72.0,
        13.0,
        pal.muted,
        false,
    );
    // Controls.
    let by = y + h - 68.0;
    let toggle_label = match app.focus.state {
        TimerState::Running => app.strings().pause,
        TimerState::Paused => app.strings().resume,
        _ => app.strings().start,
    };
    let mut bx = center.x - 212.0;
    for (label, id, style, bw) in [
        (toggle_label, "focus-toggle", Btn::Accent, 150.0),
        (app.strings().skip_phase, "focus-skip", Btn::Normal, 132.0),
        (app.strings().reset_set, "focus-reset", Btn::Normal, 132.0),
    ] {
        let r = Rect::new(bx, by, bw, 42.0);
        suite::button(text, p, r, label, style, pal, r.contains(app.hover), 14.5);
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(match id {
                "focus-toggle" => format!("{label} focus session"),
                "focus-skip" => "Skip focus phase".to_string(),
                _ => "Reset focus set".to_string(),
            }),
        );
        bx += bw + 12.0;
    }

    end_surface_card(p, card_r, ctx);

    // Right: configuration + totals.
    let rx = x + left_w + 16.0;
    let rw = x + w - rx;
    let right = Rect::new(rx, y, rw, h);
    begin_surface_card(p, right, ctx);
    suite::heading(text, p, app.strings().focus_cycle, rx + 20.0, y + 32.0, pal);
    let mut cy = y + 56.0;
    for (label, value, key, step) in [
        (
            "Focus",
            format!("{} min", app.focus.focus_minutes),
            "focus",
            5i64,
        ),
        (
            "Short break",
            format!("{} min", app.focus.short_break_minutes),
            "short",
            1,
        ),
        (
            "Long break",
            format!("{} min", app.focus.long_break_minutes),
            "long",
            5,
        ),
        (
            "Sessions per set",
            format!("{}", app.focus.cycles_before_long),
            "cycles",
            1,
        ),
    ] {
        text.draw(p, label, rx + 20.0, cy + 22.0, 14.0, pal.muted);
        text.draw_bold(p, &value, rx + 170.0, cy + 22.0, 15.0, pal.ink);
        let mut bx = rx + rw - 96.0;
        for (sign, delta) in [("-", -step), ("+", step)] {
            let r = Rect::new(bx, cy, 40.0, 32.0);
            // Small custom button: chrome padding truncates +/-.
            p.rounded_rect(
                r,
                8.0,
                if r.contains(app.hover) {
                    pal.card_sel
                } else {
                    pal.key
                },
            );
            p.border(r, 8.0, 1.0, pal.border);
            text.draw_center(p, sign, bx + 20.0, cy + 21.0, 15.0, pal.ink, true);
            app.hits.push_semantic(
                r,
                format!("focus-step:{key}:{delta}"),
                HitMeta::button(format!(
                    "{} {label} (currently {value})",
                    if delta < 0 { "Decrease" } else { "Increase" }
                )),
            );
            bx += 46.0;
        }
        cy += 48.0;
    }
    cy += 10.0;
    p.line(
        Point::new(rx + 20.0, cy),
        Point::new(rx + rw - 20.0, cy),
        1.0,
        pal.border,
    );
    cy += 18.0;
    suite::heading(text, p, app.strings().totals, rx + 20.0, cy + 14.0, pal);
    cy += 34.0;
    let (today_done, today_ms) = app.focus.today_totals(app.local_day());
    for (label, value) in [
        (
            "Focus sessions completed",
            format!("{}", app.focus.completed_total),
        ),
        (
            "Focused time (completed)",
            format_duration_ms(app.focus.focused_ms_total, false),
        ),
        ("Completed today", format!("{today_done}")),
        ("Focused today", format_duration_ms(today_ms, false)),
    ] {
        text.draw(p, label, rx + 20.0, cy + 16.0, 13.5, pal.muted);
        text.draw_right(p, &value, rx + rw - 20.0, cy + 16.0, 15.0, pal.ink, true);
        cy += 36.0;
    }
    // Daily goal of two full sets, with the earliest-finish
    // ETA if phases run back to back.
    {
        let goal_sessions = app.focus.cycles_before_long.saturating_mul(2).max(1);
        let goal = app
            .focus
            .goal_progress(app.local_day(), goal_sessions, now_ms);
        let eta = match goal.eta_ms {
            Some(eta_ms) => format!(
                " · done by {} back to back",
                format_time(
                    &civil_from_unix(eta_ms.div_euclid(1000), app.offset_min),
                    app.hour12,
                    false
                )
            ),
            None => " · goal met".to_string(),
        };
        text.draw(
            p,
            &format!(
                "Daily goal ({goal_sessions} sessions): {:.0}%{eta}",
                goal.percent
            ),
            rx + 20.0,
            cy + 16.0,
            12.5,
            pal.muted,
        );
        cy += 30.0;
    }
    // Back-to-back plan for the next phases and the set finish:
    // an earliest-finish projection, since real phases wait to
    // be started.
    if cy + 150.0 < y + h {
        cy += 10.0;
        suite::heading(text, p, app.strings().plan, rx + 20.0, cy + 14.0, pal);
        cy += 34.0;
        let plan = app.focus.plan(now_ms, 3);
        let plan_line = plan
            .iter()
            .map(|entry| {
                format!(
                    "{} -> {}",
                    entry.phase.label(),
                    format_time(
                        &civil_from_unix(entry.ends_at_ms.div_euclid(1000), app.offset_min),
                        app.hour12,
                        false
                    )
                )
            })
            .collect::<Vec<_>>()
            .join(" · ");
        for line in text.wrap(&plan_line, 12.5, rw - 40.0, 3) {
            text.draw(p, &line, rx + 20.0, cy + 16.0, 12.5, pal.muted);
            cy += 20.0;
        }
        let set_finish = civil_from_unix(
            app.focus.set_finish_ms(now_ms).div_euclid(1000),
            app.offset_min,
        );
        text.draw(
            p,
            &format!(
                "Set finishes {} if phases run back to back",
                format_time(&set_finish, app.hour12, false)
            ),
            rx + 20.0,
            cy + 16.0,
            12.5,
            pal.muted,
        );
        cy += 26.0;
    }
    let note = text.wrap(
        "With --store, a running phase keeps counting across a restart and a paused phase keeps its remaining time. If a phase ends while Crabby Clock is closed, only that phase completes; the next waits for you to start it.",
        12.5,
        rw - 40.0,
        6,
    );
    for (i, line) in note.iter().enumerate() {
        text.draw(
            p,
            line,
            rx + 20.0,
            cy + 22.0 + i as f32 * 18.0,
            12.5,
            pal.faint,
        );
    }
    end_surface_card(p, right, ctx);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_alarms_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    let now = app.time.now_unix();
    let editor_w = 360.0;
    let list_w = w - editor_w - 16.0;
    suite::heading(text, p, app.strings().alarms, x, y + 18.0, pal);
    text.draw_right(
        p,
        "Ring only while the app runs",
        x + list_w,
        y + 18.0,
        12.0,
        pal.faint,
        false,
    );
    if app.alarms.is_empty() {
        let lines = text.wrap(app.strings().no_alarms, 14.0, list_w - 16.0, 3);
        for (i, line) in lines.iter().enumerate() {
            text.draw(p, line, x, y + 56.0 + i as f32 * 21.0, 14.0, pal.muted);
        }
    }
    let mut cy = y + 32.0;
    for (alarm_index, alarm) in app.alarms.clone().into_iter().enumerate() {
        let r = Rect::new(x, cy, list_w, 84.0);
        if cy + 84.0 > y + h {
            if let Some(note) = hidden_note(alarm_index, app.alarms.len(), "alarms") {
                text.draw(p, &note, x, y + h - 6.0, 12.5, pal.muted);
            }
            break;
        }
        begin_surface_card(p, r, ctx);
        let ink = if alarm.enabled { pal.ink } else { pal.faint };
        text.draw_bold(
            p,
            &alarm.time_label(),
            r.x() + 18.0,
            r.y() + 44.0,
            32.0,
            ink,
        );
        text.draw_bold(
            p,
            &text.fit(
                &sanitize_display(&alarm.label, "Alarm"),
                15.0,
                list_w - 320.0,
            ),
            r.x() + 140.0,
            r.y() + 34.0,
            15.0,
            ink,
        );
        let next = if alarm.enabled {
            match alarm.next_trigger(now, app.offset_min) {
                Some(t) => format!(
                    "{} · in {}",
                    alarm.repeat_label(),
                    format_remaining(t - now)
                ),
                None => alarm.repeat_label(),
            }
        } else {
            format!("{} · off", alarm.repeat_label())
        };
        text.draw(p, &next, r.x() + 140.0, r.y() + 58.0, 12.5, pal.muted);
        if alarm.snooze_until_unix.map(|s| s > now).unwrap_or(false) {
            let label = format!(
                "Snoozed until {}",
                format_time(
                    &civil_from_unix(alarm.snooze_until_unix.unwrap(), app.offset_min),
                    app.hour12,
                    false
                )
            );
            text.draw(
                p,
                &label,
                r.x() + 140.0,
                r.y() + 76.0,
                12.0,
                ctx.accent_ink(),
            );
        }
        // Toggle switch.
        let sw = Rect::new(r.x() + list_w - 232.0, r.y() + 26.0, 52.0, 30.0);
        p.rounded_rect(
            sw,
            15.0,
            if alarm.enabled {
                ctx.accent_fill()
            } else {
                pal.chip
            },
        );
        p.border(sw, 15.0, 1.0, pal.border);
        let knob_x = if alarm.enabled {
            sw.x() + sw.width() - 15.0
        } else {
            sw.x() + 15.0
        };
        p.circle(Point::new(knob_x, sw.y() + 15.0), 11.0, Color::WHITE);
        app.hits.push_semantic(
            sw,
            format!("alarm-toggle:{}", alarm.id),
            HitMeta::button(format!(
                "Alarm {} {}",
                alarm.time_label(),
                sanitize_display(&alarm.label, "Alarm")
            ))
            .role(ui::Role::ToggleButton)
            .checked(alarm.enabled),
        );
        let edit_r = Rect::new(r.x() + list_w - 172.0, r.y() + 24.0, 72.0, 34.0);
        suite::button(
            text,
            p,
            edit_r,
            "Edit",
            Btn::Normal,
            pal,
            edit_r.contains(app.hover),
            13.0,
        );
        app.hits.push_semantic(
            edit_r,
            format!("alarm-edit:{}", alarm.id),
            HitMeta::button(format!(
                "Edit alarm {} {}",
                alarm.time_label(),
                sanitize_display(&alarm.label, "Alarm")
            )),
        );
        let del_r = Rect::new(r.x() + list_w - 92.0, r.y() + 24.0, 84.0, 34.0);
        suite::button(
            text,
            p,
            del_r,
            "Delete",
            Btn::Danger,
            pal,
            del_r.contains(app.hover),
            13.0,
        );
        app.hits.push_semantic(
            del_r,
            format!("alarm-delete:{}", alarm.id),
            HitMeta::button(format!(
                "Delete alarm {} {}",
                alarm.time_label(),
                sanitize_display(&alarm.label, "Alarm")
            )),
        );
        end_surface_card(p, r, ctx);
        if app.edit_id == Some(alarm.id) {
            p.border(r, ctx.design.radius_card, 1.6, ctx.accent_ink());
        }
        cy += 96.0;
    }

    // Editor panel.
    let ex = x + list_w + 16.0;
    let panel = Rect::new(ex, y, editor_w, h);
    begin_surface_card(p, panel, ctx);
    suite::heading(
        text,
        p,
        if app.edit_id.is_some() {
            "Edit alarm"
        } else {
            "New alarm"
        },
        ex + 18.0,
        y + 30.0,
        pal,
    );
    // Time steppers.
    let time_label = format!("{:02}:{:02}", app.edit_hour, app.edit_minute);
    text.draw_center(
        p,
        &time_label,
        ex + editor_w / 2.0,
        y + 104.0,
        52.0,
        pal.ink,
        true,
    );
    for (label, id, dx) in [
        ("+1 h", "edit-hour-up", -162.0),
        ("-1 h", "edit-hour-down", -162.0),
        ("+5 min", "edit-min-up", 82.0),
        ("-5 min", "edit-min-down", 82.0),
    ] {
        let dy = if id.ends_with("up") { 52.0 } else { 94.0 };
        let r = Rect::new(ex + editor_w / 2.0 + dx, y + dy, 80.0, 36.0);
        suite::button(
            text,
            p,
            r,
            label,
            Btn::Normal,
            pal,
            r.contains(app.hover),
            13.0,
        );
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(match id {
                "edit-hour-up" => "Increase alarm hour",
                "edit-hour-down" => "Decrease alarm hour",
                "edit-min-up" => "Increase alarm minutes by 5",
                _ => "Decrease alarm minutes by 5",
            }),
        );
    }
    // Label field.
    text.draw(p, "Label", ex + 18.0, y + 168.0, 13.0, pal.muted);
    let field = Rect::new(ex + 18.0, y + 178.0, editor_w - 36.0, 40.0);
    draw_field(p, field, ctx, app.focus_label);
    let shown = if app.edit_label.is_empty() {
        "Alarm".to_string()
    } else {
        sanitize_display(&app.edit_label, "Alarm")
    };
    let shown = text.fit(&shown, 15.0, editor_w - 64.0);
    text.draw(
        p,
        &shown,
        field.x() + 14.0,
        field.y() + 26.0,
        15.0,
        if app.edit_label.is_empty() {
            pal.faint
        } else {
            pal.ink
        },
    );
    app.hits.push_semantic(
        field,
        "edit-label",
        HitMeta::button("Alarm label").role(ui::Role::TextField),
    );
    // Day toggles (Sunday first to match the model).
    text.draw(p, "Repeat", ex + 18.0, y + 250.0, 13.0, pal.muted);
    let day_labels = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];
    let dw = (editor_w - 36.0 - 36.0) / 7.0;
    for (i, label) in day_labels.iter().enumerate() {
        let r = Rect::new(ex + 18.0 + i as f32 * (dw + 6.0), y + 262.0, dw, 40.0);
        let on = app.edit_days[i];
        // Compact button: suite padding truncates 2-letter
        // labels; selected day is the accent fill.
        small_button(
            text,
            p,
            r,
            label,
            if on { Btn::Accent } else { Btn::Normal },
            pal,
            r.contains(app.hover),
        );
        app.hits.push_semantic(
            r,
            format!("edit-day:{i}"),
            HitMeta::button(format!(
                "Repeat on {}",
                [
                    "Sunday",
                    "Monday",
                    "Tuesday",
                    "Wednesday",
                    "Thursday",
                    "Friday",
                    "Saturday"
                ][i]
            ))
            .role(ui::Role::ToggleButton)
            .checked(on)
            .group("Repeat days"),
        );
    }
    let repeat_note = if app.edit_days.iter().all(|d| !d) {
        "One-shot: rings at the next occurrence, then turns off."
    } else {
        "Repeats on the selected days."
    };
    text.draw(p, repeat_note, ex + 18.0, y + 330.0, 12.5, pal.muted);
    // Next-up schedule: merged occurrences across enabled alarms.
    {
        let ny = y + 356.0;
        if ny + 120.0 < y + h - 104.0 {
            suite::heading(text, p, app.strings().next_up, ex + 18.0, ny, pal);
            let upcoming = app.upcoming_alarms();
            if upcoming.is_empty() {
                text.draw(
                    p,
                    app.strings().no_enabled_alarms,
                    ex + 18.0,
                    ny + 26.0,
                    12.5,
                    pal.muted,
                );
            }
            for (i, (when, label)) in upcoming.iter().take(4).enumerate() {
                let ry = ny + 28.0 + i as f32 * 30.0;
                let civil = civil_from_unix(*when, app.offset_min);
                text.draw_bold(
                    p,
                    &text.fit(label, 13.0, editor_w - 220.0),
                    ex + 18.0,
                    ry,
                    13.0,
                    pal.ink,
                );
                text.draw_right(
                    p,
                    &format!(
                        "{} {} · {}",
                        ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][civil.weekday as usize],
                        format_time(&civil, app.hour12, false),
                        format_relative_secs(when - now)
                    ),
                    ex + editor_w - 18.0,
                    ry,
                    12.0,
                    pal.muted,
                    false,
                );
            }
            // Warn about alarms due within 10 minutes of each
            // other in the next day (likely double bookings).
            let collisions = alarm_collisions(&app.alarms, now, app.offset_min, 86_400, 600);
            if let Some(collision) = collisions.first() {
                let label_of = |id: u64| {
                    app.alarms
                        .iter()
                        .find(|a| a.id == id)
                        .map(|a| sanitize_display(&a.label, "Alarm"))
                        .unwrap_or_else(|| "Alarm".to_string())
                };
                let warning = format!(
                    "{} and {} ring {} apart — double booking?",
                    label_of(collision.first_id),
                    label_of(collision.second_id),
                    format_remaining(collision.gap_secs)
                );
                for (i, line) in text
                    .wrap(&warning, 12.0, editor_w - 36.0, 2)
                    .iter()
                    .enumerate()
                {
                    text.draw(
                        p,
                        line,
                        ex + 18.0,
                        ny + 152.0 + i as f32 * 17.0,
                        12.0,
                        ctx.accent_ink(),
                    );
                }
            }
        }
    }
    let save_r = Rect::new(ex + 18.0, y + h - 104.0, editor_w - 36.0, 44.0);
    suite::button(
        text,
        p,
        save_r,
        if app.edit_id.is_some() {
            "Save alarm"
        } else {
            "Add alarm"
        },
        Btn::Accent,
        pal,
        save_r.contains(app.hover),
        15.0,
    );
    app.hits.push_semantic(
        save_r,
        "edit-save",
        HitMeta::button(if app.edit_id.is_some() {
            "Save alarm"
        } else {
            "Add alarm"
        }),
    );
    let new_r = Rect::new(ex + 18.0, y + h - 50.0, editor_w - 36.0, 36.0);
    suite::button(
        text,
        p,
        new_r,
        "New alarm",
        Btn::Ghost,
        pal,
        new_r.contains(app.hover),
        13.5,
    );
    app.hits
        .push_semantic(new_r, "edit-new", HitMeta::button("New alarm"));
    end_surface_card(p, panel, ctx);
}
