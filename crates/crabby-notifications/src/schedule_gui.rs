//! Focus-schedule management surface model (GUI dialog +
//! agent status share this): the schedule engine
//! ([`crate::schedule`]) was enforced by
//! [`crate::model::Center::effective_focus_at`], persisted in
//! the store, and reachable through agent
//! list/upsert/remove verbs, but the notification-center GUI
//! offered no way to see, create, edit, enable/disable or
//! delete a schedule — and its one status line attributed
//! every schedule-driven mode to "Quiet hours". This module
//! is the pure view/editor model behind the Schedules
//! dialog: rows with live active state, an honest
//! attribution/next-change status line, and a draft editor
//! whose save path refuses duplicates and invalid windows
//! by name instead of silently replacing another schedule.
//!
//! Everything here is caller-clocked through the center's
//! stored weekday/minute; no system time, no I/O. Saving a
//! draft only mutates the center — persistence stays with
//! the caller's normal store save, exactly like the quiet
//! hours toggle.

use crate::model::{sanitize_text, Center, FocusMode};
use crate::schedule::{
    days_label, schedule_name_key, FocusSchedule, DAYS_EVERY_DAY, DAYS_WEEKDAYS,
    MAX_SCHEDULE_NAME_CHARS, MINUTES_PER_DAY,
};

/// One schedule as the dialog lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleRow {
    pub name: String,
    pub mode: FocusMode,
    pub days: u8,
    pub start_min: u16,
    pub end_min: u16,
    pub enabled: bool,
    /// Window is in force at the center's current clock
    /// (enabled and covering now), regardless of whether a
    /// manual mode currently overrides it.
    pub active_now: bool,
    /// `Work - Focus, Weekdays 09:00-17:00` style label.
    pub label: String,
}

pub fn schedule_rows(center: &Center) -> Vec<ScheduleRow> {
    center
        .schedules
        .schedules()
        .iter()
        .map(|s| ScheduleRow {
            name: s.name.clone(),
            mode: s.mode,
            days: s.days,
            start_min: s.start_min,
            end_min: s.end_min,
            enabled: s.enabled,
            active_now: s.is_active(center.weekday, center.minute_of_day),
            label: s.label(),
        })
        .collect()
}

fn hhmm(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

/// Why the effective mode is what it is, and when it next
/// changes on its own. Attribution is exact: a manual mode,
/// the named active schedule(s), or quiet hours — never
/// "quiet hours" for a schedule (the old GUI line did that).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleStatus {
    pub effective: FocusMode,
    pub manual: FocusMode,
    /// Names of enabled windows covering now (insertion order).
    pub active_names: Vec<String>,
    pub quiet_hours_active: bool,
    /// Wall-clock minutes until the effective mode changes
    /// on its own and the mode it changes to; `None` when a
    /// manual mode is pinned or nothing ever changes.
    pub next_change: Option<(u32, FocusMode)>,
    pub total: usize,
    pub enabled: usize,
}

pub fn schedule_status(center: &Center) -> ScheduleStatus {
    ScheduleStatus {
        effective: center.effective_focus(),
        manual: center.focus,
        active_names: center
            .schedules
            .active_names(center.weekday, center.minute_of_day)
            .into_iter()
            .map(|n| sanitize_text(n, MAX_SCHEDULE_NAME_CHARS, false))
            .collect(),
        quiet_hours_active: center.quiet_hours.is_active(center.minute_of_day),
        next_change: center.next_focus_transition(),
        total: center.schedules.len(),
        enabled: center
            .schedules
            .schedules()
            .iter()
            .filter(|s| s.enabled)
            .count(),
    }
}

/// One-line status for the focus card / dialog header, e.g.
/// `Focus until 17:00 (Work)`, `Do not disturb starts 22:00
/// (Night)`, `Manual do not disturb; schedules paused`.
/// `minute_of_day` is the center clock the status was taken
/// at, used only to name the wall time of the next change.
pub fn status_line(center: &Center) -> String {
    let st = schedule_status(center);
    if st.manual != FocusMode::Off {
        return if st.total == 0 {
            format!("{} set manually.", st.manual.label())
        } else {
            format!(
                "{} set manually; schedules apply when it is Off.",
                st.manual.label()
            )
        };
    }
    let next_at = st
        .next_change
        .map(|(delta, _)| hhmm(((u32::from(center.minute_of_day) + delta) % 1440) as u16));
    if !st.active_names.is_empty() {
        let who = st.active_names.join(", ");
        return match next_at {
            Some(at) => format!("{} until {at} ({who}).", st.effective.label()),
            None => format!("{} on schedule ({who}).", st.effective.label()),
        };
    }
    if st.quiet_hours_active {
        return match next_at {
            Some(at) => format!("Quiet hours until {at}."),
            None => "Quiet hours are active right now.".into(),
        };
    }
    match (st.next_change, next_at) {
        (Some((_, mode)), Some(at)) if mode != FocusMode::Off => {
            // Name the window(s) that start then, if the next
            // change is a schedule starting (not quiet hours).
            let delta = st.next_change.map(|(d, _)| d).unwrap_or(0);
            let t = u32::from(center.weekday) * 1440 + u32::from(center.minute_of_day) + delta;
            let names = center
                .schedules
                .active_names(((t / 1440) % 7) as u8, (t % 1440) as u16);
            if names.is_empty() {
                format!("{} starts {at} (quiet hours).", mode.label())
            } else {
                let who = names
                    .iter()
                    .map(|n| sanitize_text(n, MAX_SCHEDULE_NAME_CHARS, false))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{} starts {at} ({who}).", mode.label())
            }
        }
        _ if st.total == 0 => "No focus schedules yet.".into(),
        _ if st.enabled == 0 => "All focus schedules are off.".into(),
        _ => "No schedule is active right now.".into(),
    }
}

/// The three presets the dialog offers, in display order.
/// Names match the engine presets, so adding one twice edits
/// the existing schedule instead of duplicating it.
pub fn presets() -> [FocusSchedule; 3] {
    [
        FocusSchedule::work_focus(),
        FocusSchedule::night_dnd(),
        FocusSchedule::weeknight_dnd(),
    ]
}

/// Editor draft. `original_name` is the schedule being
/// edited (`None` = new); renaming onto another existing
/// schedule is refused at save, never a silent replace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleDraft {
    pub original_name: Option<String>,
    pub name: String,
    pub mode: FocusMode,
    pub days: u8,
    pub start_min: u16,
    pub end_min: u16,
    pub enabled: bool,
}

impl ScheduleDraft {
    pub fn from_schedule(s: &FocusSchedule) -> Self {
        Self {
            original_name: Some(s.name.clone()),
            name: s.name.clone(),
            mode: s.mode,
            days: s.days,
            start_min: s.start_min,
            end_min: s.end_min,
            enabled: s.enabled,
        }
    }

    /// A fresh custom draft with a name that does not collide
    /// with an existing schedule (`Schedule`, `Schedule 2`, …).
    pub fn new_custom(center: &Center) -> Self {
        let taken = |name: &str| {
            let key = schedule_name_key(name);
            center
                .schedules
                .schedules()
                .iter()
                .any(|s| schedule_name_key(&s.name) == key)
        };
        let mut name = "Schedule".to_string();
        let mut n = 2;
        while taken(&name) {
            name = format!("Schedule {n}");
            n += 1;
        }
        Self {
            original_name: None,
            name,
            mode: FocusMode::Focus,
            days: DAYS_WEEKDAYS,
            start_min: 9 * 60,
            end_min: 17 * 60,
            enabled: true,
        }
    }

    pub fn toggle_day(&mut self, weekday: u8) {
        if weekday < 7 {
            self.days ^= 1 << weekday;
        }
    }

    /// Step a boundary by `delta` minutes, wrapping the day.
    /// Stepping onto the other boundary is left for
    /// validation to refuse by name (empty window), not
    /// silently nudged.
    pub fn step_start(&mut self, delta: i32) {
        self.start_min = wrap_minute(self.start_min, delta);
    }

    pub fn step_end(&mut self, delta: i32) {
        self.end_min = wrap_minute(self.end_min, delta);
    }

    /// Append committed text input to the name, bounded in
    /// both growth and scan work so a hostile paste cannot
    /// grow it or keep the editor busy without limit: at most
    /// a small multiple of the name cap is examined per call,
    /// so an all-control paste (which never pushes, and so
    /// never trips the length cap) still stops. Validity
    /// (controls, padding, length) is judged at save.
    pub fn push_name_text(&mut self, text: &str) {
        let mut count = self.name.chars().count();
        for c in text.chars().take(MAX_SCHEDULE_NAME_CHARS * 4) {
            if count >= MAX_SCHEDULE_NAME_CHARS {
                break;
            }
            if !c.is_control() {
                self.name.push(c);
                count += 1;
            }
        }
    }

    pub fn backspace_name(&mut self) {
        self.name.pop();
    }

    fn build(&self) -> Result<FocusSchedule, String> {
        let mut s = FocusSchedule::new(
            self.name.trim().to_string(),
            self.mode,
            self.days & DAYS_EVERY_DAY,
            self.start_min,
            self.end_min,
        )?;
        s.enabled = self.enabled;
        Ok(s)
    }

    /// Preview line for the draft as it would apply: its
    /// window, whether it covers now, and the manual-mode
    /// caveat when a pinned mode would override it.
    pub fn preview_line(&self, center: &Center) -> String {
        match self.build() {
            Err(e) => e,
            Ok(s) => {
                let active = s.is_active(center.weekday, center.minute_of_day);
                let mut line = format!(
                    "{} {}, {}-{}",
                    s.mode.label(),
                    days_label(s.days),
                    hhmm(s.start_min),
                    hhmm(s.end_min)
                );
                if !s.enabled {
                    line.push_str(" (off)");
                } else if active && center.focus == FocusMode::Off {
                    line.push_str(" — active now");
                } else if active {
                    line.push_str(" — covers now, manual mode wins");
                }
                line
            }
        }
    }

    /// Save into the center. Editing keeps the schedule's
    /// position; a rename onto a different existing schedule
    /// and a new schedule past the cap are refused with the
    /// state unchanged.
    pub fn save(&self, center: &mut Center) -> Result<String, String> {
        let schedule = self.build()?;
        let new_key = schedule_name_key(&schedule.name);
        let original_key = self.original_name.as_deref().map(schedule_name_key);
        let clash = center.schedules.schedules().iter().any(|s| {
            schedule_name_key(&s.name) == new_key && Some(&new_key) != original_key.as_ref()
        });
        if clash {
            return Err("a schedule with that name already exists".into());
        }
        match &self.original_name {
            Some(original) => {
                // Replace in place so editing keeps the
                // schedule's list position, rename included,
                // and the cap is never double-counted. If the
                // original vanished (external edit), fall back
                // to adding the edited schedule.
                if center
                    .schedules
                    .schedules()
                    .iter()
                    .any(|s| schedule_name_key(&s.name) == schedule_name_key(original))
                {
                    center.schedules.replace(original, schedule.clone())?;
                } else {
                    center.schedules.add(schedule.clone())?;
                }
            }
            None => center.schedules.add(schedule.clone())?,
        }
        Ok(schedule.label())
    }
}

fn wrap_minute(minute: u16, delta: i32) -> u16 {
    // Reduce the delta first: adding an extreme delta to the
    // minute overflowed i32 in debug builds (the GUI only
    // sends -60..=+60, but this is pub model API).
    let day = i32::from(MINUTES_PER_DAY);
    let m = i32::from(minute % MINUTES_PER_DAY) + delta.rem_euclid(day);
    m.rem_euclid(day) as u16
}

/// Enable/disable by name through the engine's own
/// `set_enabled` (previously test-only). Returns the row
/// label after the change, or `None` when no such schedule.
pub fn set_schedule_enabled(center: &mut Center, name: &str, enabled: bool) -> Option<String> {
    if !center.schedules.set_enabled(name, enabled) {
        return None;
    }
    center
        .schedules
        .schedules()
        .iter()
        .find(|s| schedule_name_key(&s.name) == schedule_name_key(name))
        .map(|s| s.label())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn center_at(weekday: u8, minute: u16) -> Center {
        let mut c = Center::default();
        c.weekday = weekday;
        c.minute_of_day = minute;
        c
    }

    #[test]
    fn status_attributes_schedule_not_quiet_hours() {
        // Tuesday 10:00, Work Focus active, quiet hours off:
        // the old GUI line said "Quiet hours are active".
        let mut c = center_at(1, 10 * 60);
        c.schedules.add(FocusSchedule::work_focus()).unwrap();
        assert_eq!(status_line(&c), "Focus until 17:00 (Work).");
        let st = schedule_status(&c);
        assert_eq!(st.active_names, vec!["Work".to_string()]);
        assert!(!st.quiet_hours_active);
        assert_eq!(st.next_change, Some((7 * 60, FocusMode::Off)));
        // Before the window: names the next start.
        c.minute_of_day = 8 * 60;
        assert_eq!(status_line(&c), "Focus starts 09:00 (Work).");
        // Manual mode pinned: schedules named as paused.
        c.focus = FocusMode::DoNotDisturb;
        c.minute_of_day = 10 * 60;
        assert_eq!(
            status_line(&c),
            "Do not disturb set manually; schedules apply when it is Off."
        );
        assert_eq!(schedule_status(&c).next_change, None);
    }

    #[test]
    fn status_quiet_hours_and_empty_states() {
        let mut c = center_at(2, 23 * 60);
        assert_eq!(status_line(&c), "No focus schedules yet.");
        c.quiet_hours.enabled = true; // 22:00-07:00
        assert_eq!(status_line(&c), "Quiet hours until 07:00.");
        c.minute_of_day = 12 * 60;
        assert_eq!(
            status_line(&c),
            "Do not disturb starts 22:00 (quiet hours)."
        );
        // Disabled schedule only.
        c.quiet_hours.enabled = false;
        let mut night = FocusSchedule::night_dnd();
        night.enabled = false;
        c.schedules.add(night).unwrap();
        assert_eq!(status_line(&c), "All focus schedules are off.");
        let rows = schedule_rows(&c);
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].active_now && !rows[0].enabled);
    }

    #[test]
    fn draft_save_edit_rename_and_refusals() {
        let mut c = center_at(0, 12 * 60);
        c.schedules.add(FocusSchedule::work_focus()).unwrap();
        c.schedules.add(FocusSchedule::night_dnd()).unwrap();
        // Edit in place keeps position and applies.
        let mut draft = ScheduleDraft::from_schedule(&c.schedules.schedules()[0]);
        draft.step_end(60);
        draft.toggle_day(5); // + Saturday
        let label = draft.save(&mut c).unwrap();
        assert!(label.contains("18:00"), "{label}");
        assert_eq!(c.schedules.schedules()[0].name, "Work");
        assert_eq!(c.schedules.schedules()[0].days, DAYS_WEEKDAYS | (1 << 5));
        // Rename onto an existing schedule refuses, unchanged.
        let mut clash = ScheduleDraft::from_schedule(&c.schedules.schedules()[0]);
        clash.name = "night".into();
        assert!(clash.save(&mut c).is_err());
        assert_eq!(c.schedules.schedules()[0].name, "Work");
        // Rename to a free name works, one row total per name,
        // and keeps the schedule's list position.
        clash.name = "Office".into();
        clash.save(&mut c).unwrap();
        assert_eq!(c.schedules.len(), 2);
        assert_eq!(c.schedules.schedules()[0].name, "Office");
        assert_eq!(c.schedules.schedules()[1].name, "Night");
        // Invalid windows refuse by name, state unchanged.
        let mut bad = ScheduleDraft::new_custom(&c);
        bad.days = 0;
        assert!(bad.save(&mut c).unwrap_err().contains("weekday"));
        bad.days = DAYS_WEEKDAYS;
        bad.end_min = bad.start_min;
        assert!(bad.save(&mut c).unwrap_err().contains("same minute"));
        assert_eq!(c.schedules.len(), 2);
        // Custom draft name avoids collisions.
        c.schedules
            .add(FocusSchedule::new("Schedule", FocusMode::Focus, 1, 60, 120).unwrap())
            .unwrap();
        assert_eq!(ScheduleDraft::new_custom(&c).name, "Schedule 2");
    }

    #[test]
    fn draft_text_input_and_steppers_are_bounded() {
        let c = center_at(0, 12 * 60);
        let mut draft = ScheduleDraft::new_custom(&c);
        draft.name.clear();
        draft.push_name_text("Deep\u{202e}work\n");
        // Control chars dropped at input; the bidi format
        // char survives input but validation refuses it.
        assert!(!draft.name.contains('\n'));
        assert!(draft.save(&mut c.clone()).is_err());
        draft.backspace_name();
        draft.backspace_name();
        draft.backspace_name();
        draft.backspace_name();
        assert_eq!(draft.name, "Deep\u{202e}");
        // Name input caps at the engine limit.
        draft.push_name_text(&"x".repeat(500));
        assert_eq!(draft.name.chars().count(), MAX_SCHEDULE_NAME_CHARS);
        // Steppers wrap the day.
        draft.start_min = 23 * 60 + 45;
        draft.step_start(30);
        assert_eq!(draft.start_min, 15);
        draft.step_end(-60 * 18);
        assert_eq!(draft.end_min, 23 * 60);
        // Extreme deltas wrap instead of overflowing.
        draft.start_min = 9 * 60;
        draft.step_start(i32::MAX);
        assert_eq!(draft.start_min, 667);
        draft.start_min = 9 * 60;
        draft.step_start(i32::MIN);
        assert_eq!(draft.start_min, 412);
        draft.end_min = 17 * 60;
        draft.step_end(i32::MAX);
        assert_eq!(draft.end_min, 1147);
        // Scan work is bounded too: a huge all-control paste
        // examines only a small multiple of the name cap, so
        // text after it is not reached in the same call, while
        // a benign paste within the budget lands exact.
        let mut draft = ScheduleDraft::new_custom(&c);
        draft.name.clear();
        draft.push_name_text(&format!("{}Work", "\u{0001}".repeat(1_000_000)));
        assert!(draft.name.is_empty(), "{:?}", draft.name);
        draft.push_name_text("\u{0001}\u{0002}Work");
        assert_eq!(draft.name, "Work");
    }

    #[test]
    fn set_enabled_and_preview() {
        let mut c = center_at(1, 10 * 60);
        c.schedules.add(FocusSchedule::work_focus()).unwrap();
        let draft = ScheduleDraft::from_schedule(&c.schedules.schedules()[0]);
        assert!(draft.preview_line(&c).contains("active now"));
        let label = set_schedule_enabled(&mut c, "WORK", false).unwrap();
        assert!(label.contains("(off)"), "{label}");
        assert_eq!(c.effective_focus(), FocusMode::Off);
        assert!(set_schedule_enabled(&mut c, "missing", true).is_none());
        assert!(set_schedule_enabled(&mut c, "work", true).is_some());
        assert_eq!(c.effective_focus(), FocusMode::Focus);
        // Presets are the engine presets.
        let names: Vec<String> = presets().iter().map(|p| p.name.clone()).collect();
        assert_eq!(names, vec!["Work", "Night", "Weeknights"]);
    }
}
