//! Leap-14: notification digest planner (shell side).
//!
//! Distinct from the neighbours, deliberately:
//! - `notification_center_model` groups what is ALREADY in the
//!   center for display and coalesces toast bursts. It has no
//!   notion of *when* a batch should be released.
//! - `settings_notifications` decides, per incoming
//!   notification, banner/sound/badge delivery and owns focus
//!   (DND) profiles/schedules. It never batches: a notification
//!   is shown now or suppressed now.
//! - This module is the missing third decision: hold
//!   non-urgent notifications and release them as one scheduled
//!   digest (e.g. 08:00 and 18:00 on weekdays), the way mobile
//!   scheduled-summary features do, with per-app overrides.
//!
//! What the planner decides, purely and deterministically:
//! - Schedule arithmetic in caller-supplied local wall-clock
//!   terms (weekday + minute of day, Monday = bit 0, matching
//!   `settings_notifications`): next release, whether a release
//!   is due inside the due window, and per-item hold time. No
//!   timezone database; the host supplies local time.
//! - Classification of every item exactly once: deliver now
//!   (critical bypass, per-app immediate rule, or digest
//!   disabled), include in the due digest, hold for the next
//!   digest, or exclude with a counted reason (read, transient,
//!   expired, future-dated beyond skew, per-app exclude rule,
//!   duplicate collapsed, over a cap).
//! - Digest composition when due: per-app sections ordered by
//!   size then name, items urgency-then-newest, per-app and
//!   total caps with honest overflow counts, duplicate
//!   (same app + normalised title) collapse with a repeat
//!   count instead of fifty identical rows.
//!
//! Fail-closed: an invalid policy (bad minute, empty weekday
//! mask, duplicate schedule, zero/over-bound caps, invalid
//! per-app rule) produces no digest sections at all; eligible
//! non-critical items are held with reason `PolicyInvalid`
//! and the errors are reported, never silently repaired.
//! Critical items still bypass — holding a critical alert
//! behind a broken digest config would be the unsafe failure.
//!
//! Honest planner only: nothing here shows a banner, marks
//! anything read, mutates the store, or arms a timer. The host
//! executes the plan and arms one timer for
//! `next_release_in_secs`. Bodies are never copied into the
//! plan (ids, app, and truncated titles only), so a digest
//! plan cannot leak more than the center list already shows.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::settings_notifications::Weekday;
use crate::{Notification, Urgency};

pub const MAX_SCHEDULES: usize = 8;
pub const MAX_APP_RULES: usize = 256;
pub const MAX_ITEMS: usize = 4_096;
pub const MAX_DIGEST_ITEMS: usize = 200;
pub const MAX_PER_APP_ITEMS: usize = 50;
pub const MAX_APP_CHARS: usize = 128;
pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_SCHEDULE_ID_CHARS: usize = 64;
/// A release this many minutes in the past still counts as due
/// (the shell may have been asleep at the exact minute).
pub const DEFAULT_DUE_WINDOW_MINS: u32 = 30;
pub const MAX_DUE_WINDOW_MINS: u32 = 240;
/// Items dated further than this into the future are not
/// trusted into a digest (clock skew / hostile producer).
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;
const MINUTES_PER_DAY: i64 = 1_440;

// ------------------------------------------------------------------ inputs

/// One scheduled release, local wall-clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestSchedule {
    pub id: String,
    /// 0..=1439.
    pub minute_of_day: u16,
    /// Monday = bit 0 .. Sunday = bit 6; must be non-zero.
    pub weekday_mask: u8,
    pub enabled: bool,
}

impl DigestSchedule {
    pub fn new(id: &str, hour: u16, minute: u16, weekday_mask: u8) -> Self {
        Self {
            id: id.to_string(),
            // Invalid components stay invalid (proof24):
            // 1:90 must not normalise to 02:30.
            minute_of_day: if hour > 23 || minute > 59 {
                1_440
            } else {
                hour * 60 + minute
            },
            weekday_mask,
            enabled: true,
        }
    }
    pub fn label(&self) -> String {
        // A forged minute is not a time of day (proof34).
        if self.minute_of_day >= 1_440 {
            return "invalid".to_string();
        }
        format!(
            "{:02}:{:02}",
            self.minute_of_day / 60,
            self.minute_of_day % 60
        )
    }
}

/// Caller-supplied local clock: no timezone database here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DigestClock {
    pub now_unix: i64,
    pub weekday: Weekday,
    /// 0..=1439; values outside are a policy/clock error.
    pub minute_of_day: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppDigestMode {
    /// Never hold this app; deliver as it arrives.
    Immediate,
    /// Hold for the digest even if the global default changes.
    Digest,
    /// Never put this app in a digest and do not deliver it
    /// from the digest path either; it stays in the center
    /// only (the center/focus policy still governs banners).
    Exclude,
}

impl AppDigestMode {
    pub fn id(self) -> &'static str {
        match self {
            AppDigestMode::Immediate => "immediate",
            AppDigestMode::Digest => "digest",
            AppDigestMode::Exclude => "exclude",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "immediate" => Some(AppDigestMode::Immediate),
            "digest" => Some(AppDigestMode::Digest),
            "exclude" => Some(AppDigestMode::Exclude),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppDigestRule {
    pub app: String,
    pub mode: AppDigestMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestPolicy {
    pub enabled: bool,
    pub schedules: Vec<DigestSchedule>,
    pub app_rules: Vec<AppDigestRule>,
    /// Critical notifications bypass the digest (default true;
    /// turning it off holds even critical items, which the
    /// plan summary calls out).
    pub critical_bypass: bool,
    pub include_read: bool,
    pub max_items: usize,
    pub max_per_app: usize,
    pub due_window_mins: u32,
}

impl Default for DigestPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            schedules: vec![
                DigestSchedule::new("morning", 8, 0, 0b0001_1111),
                DigestSchedule::new("evening", 18, 0, 0b0111_1111),
            ],
            app_rules: Vec::new(),
            critical_bypass: true,
            include_read: false,
            max_items: 50,
            max_per_app: 10,
            due_window_mins: DEFAULT_DUE_WINDOW_MINS,
        }
    }
}

// ------------------------------------------------------------------ outputs

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExcludeReason {
    Read,
    Transient,
    Expired,
    FutureDated,
    AppExcluded,
    DuplicateCollapsed,
    OverCap,
    PolicyInvalid,
    InvalidItem,
}

impl ExcludeReason {
    pub fn id(self) -> &'static str {
        match self {
            ExcludeReason::Read => "read",
            ExcludeReason::Transient => "transient",
            ExcludeReason::Expired => "expired",
            ExcludeReason::FutureDated => "future-dated",
            ExcludeReason::AppExcluded => "app-excluded",
            ExcludeReason::DuplicateCollapsed => "duplicate-collapsed",
            ExcludeReason::OverCap => "over-cap",
            ExcludeReason::PolicyInvalid => "policy-invalid",
            ExcludeReason::InvalidItem => "invalid-item",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestItem {
    pub id: u64,
    pub app: String,
    /// Truncated, control characters stripped. No body, ever.
    pub title: String,
    pub urgency: Urgency,
    pub created_unix: i64,
    /// Identical (app, normalised title) items folded into
    /// this row, not counting the row itself.
    pub repeats: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DigestSection {
    pub app: String,
    pub items: Vec<DigestItem>,
    /// Eligible items for this app that a cap kept out.
    pub overflow: usize,
}

impl DigestSection {
    pub fn summary(&self) -> String {
        // Forged counts saturate, never wrap (proof23).
        let n: usize = self.items.iter().fold(self.overflow, |acc, i| {
            acc.saturating_add(1usize.saturating_add(i.repeats))
        });
        if n == 1 {
            format!("{}: 1 notification", self.app)
        } else {
            format!("{}: {n} notifications", self.app)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldItem {
    pub id: u64,
    pub app: String,
    /// Seconds until the next scheduled release, if any
    /// enabled schedule exists.
    pub release_in_secs: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DigestPlan {
    pub valid: bool,
    pub errors: Vec<String>,
    /// A scheduled release is due inside the due window.
    pub due_now: bool,
    /// Schedule that made it due, when `due_now`.
    pub due_schedule: Option<String>,
    /// Seconds until the next release (None: no enabled
    /// schedule, digest disabled, or invalid policy/clock).
    pub next_release_in_secs: Option<i64>,
    /// Sections to present now; empty unless `due_now`.
    pub sections: Vec<DigestSection>,
    /// Ids the host should deliver immediately.
    pub deliver_now: Vec<u64>,
    pub held: Vec<HeldItem>,
    /// (reason, count) in a stable order, zero counts omitted.
    pub excluded: Vec<(ExcludeReason, usize)>,
    /// Input items beyond `MAX_ITEMS`, not classified.
    pub truncated_input: usize,
    pub critical_held: usize,
}

impl DigestPlan {
    pub fn digest_item_count(&self) -> usize {
        self.sections
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.items.len()))
    }
    pub fn excluded_count(&self, reason: ExcludeReason) -> usize {
        self.excluded
            .iter()
            .find(|(r, _)| *r == reason)
            .map(|(_, n)| *n)
            .unwrap_or(0)
    }
    pub fn summary(&self) -> String {
        if !self.valid {
            return format!(
                "digest policy invalid ({} error(s)); {} item(s) held, {} critical delivered",
                self.errors.len(),
                self.held.len(),
                self.deliver_now.len()
            );
        }
        let mut s = if self.due_now {
            format!(
                "digest due: {} item(s) in {} section(s)",
                self.digest_item_count(),
                self.sections.len()
            )
        } else {
            match self.next_release_in_secs {
                Some(secs) => format!(
                    "digest not due: {} item(s) held, next release in {} min",
                    self.held.len(),
                    secs / 60
                ),
                None => format!(
                    "no digest scheduled: {} item(s) held, {} to deliver now",
                    self.held.len(),
                    self.deliver_now.len()
                ),
            }
        };
        if self.critical_held > 0 {
            s.push_str(&format!(
                "; WARNING {} critical item(s) held (critical_bypass off)",
                self.critical_held
            ));
        }
        s
    }
}

// ------------------------------------------------------------------ validation

fn clean_label(raw: &str, max_chars: usize) -> String {
    // Spoof chars strip like the center banners (proof34);
    // controls become spaces so words stay separated.
    raw.chars()
        .filter(|c| !crate::notification_center_model::is_spoof_char(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(max_chars)
        .collect()
}

impl DigestPolicy {
    /// Bounded escaped-line persistence (shell-next13 wiring):
    /// the planner was model-only; the surface store is this
    /// text, written atomically 0600 by the caller. Parsing is
    /// fail-closed: unknown/corrupt lines are skipped, values
    /// are clamped to the validated bounds, and a policy that
    /// still fails validation is reported by the planner, not
    /// silently repaired here.
    pub fn to_text(&self) -> String {
        fn esc(v: &str) -> String {
            // Every control char escapes as %XX (proof34), so
            // no raw escape/control byte reaches the store.
            let mut out = String::new();
            for c in v.chars() {
                if c == '%' {
                    out.push_str("%25");
                } else if c.is_control() {
                    out.push_str(&format!("%{:02X}", c as u32));
                } else {
                    out.push(c);
                }
            }
            out
        }
        let mut out = String::from("crabby-notification-digest\t1\n");
        out.push_str(&format!(
            "policy\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.enabled as u8,
            self.critical_bypass as u8,
            self.include_read as u8,
            self.max_items,
            self.max_per_app,
            self.due_window_mins
        ));
        if self.schedules.is_empty() {
            // Explicit marker: deliberate zero schedules must
            // round-trip, distinct from corrupt input where
            // defaults are restored.
            out.push_str("schedules\t0\n");
        }
        for sc in self.schedules.iter().take(MAX_SCHEDULES) {
            out.push_str(&format!(
                "schedule\t{}\t{}\t{}\t{}\n",
                esc(&sc.id),
                sc.minute_of_day,
                sc.weekday_mask,
                sc.enabled as u8
            ));
        }
        for rule in self.app_rules.iter().take(MAX_APP_RULES) {
            out.push_str(&format!("rule\t{}\t{}\n", esc(&rule.app), rule.mode.id()));
        }
        out
    }
    pub fn from_text(text: &str) -> DigestPolicy {
        // Strict unescape (proof34): only %XX for '%' or a
        // control char is an escape; anything else refuses
        // the row instead of being kept verbatim.
        fn unesc(v: &str) -> Option<String> {
            let bytes = v.as_bytes();
            let mut out = String::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    let hex = v.get(i + 1..i + 3)?;
                    let byte = u8::from_str_radix(hex, 16).ok()?;
                    let c = char::from(byte);
                    if c != '%' && !c.is_control() {
                        return None;
                    }
                    out.push(c);
                    i += 3;
                } else {
                    let c = v[i..].chars().next()?;
                    out.push(c);
                    i += c.len_utf8();
                }
            }
            Some(out)
        }
        // Canonical decimal only (proof34): "+50"/"050" refuse.
        fn canonical_usize(v: &str) -> Option<usize> {
            if v.is_empty()
                || !v.bytes().all(|b| b.is_ascii_digit())
                || (v.len() > 1 && v.starts_with('0'))
            {
                return None;
            }
            v.parse().ok()
        }
        let mut policy = DigestPolicy {
            enabled: false,
            schedules: Vec::new(),
            app_rules: Vec::new(),
            ..DigestPolicy::default()
        };
        // ASCII-folded identity sets for the schedule/rule
        // duplicate checks below: `eq_ignore_ascii_case`
        // equality is exactly equality of the ASCII-lowercase
        // forms, so the sets answer the old linear scans.
        let mut seen_schedule_ids: HashSet<String> = HashSet::new();
        let mut seen_rule_apps: HashSet<String> = HashSet::new();
        let mut policy_seen = false;
        let mut schedules_explicitly_empty = false;
        let mut saw_schedule_line = false;
        // Exact v1 header first (proof14): a 999/headerless
        // store applied its policy line anyway.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-notification-digest\t1") {
            return DigestPolicy::surface_default();
        }
        // Junk must not crowd out the real policy (proof20,
        // proof34: relevant-looking junk counted too). Total
        // scan and per-line length stay bounded; accepted
        // rows are capped by their own limits below.
        for line in lines.take(100_000) {
            if line.len() > 4_096 {
                continue;
            }
            if line.split('\t').next() == Some("schedule") {
                saw_schedule_line = true;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["schedules", "0"] => {
                    schedules_explicitly_empty = true;
                }
                // First policy line wins: an appended duplicate
                // must not flip enabled/bypass/caps.
                ["policy", enabled, critical, read, max_items, max_per_app, due]
                    if !policy_seen =>
                {
                    policy_seen = true;
                    // Canonical booleans and in-range caps only
                    // (proof14): non-"1" silently became false
                    // and caps clamped instead of refusing.
                    let flag = |v: &str| match v {
                        "0" => Some(false),
                        "1" => Some(true),
                        _ => None,
                    };
                    let parsed = (
                        flag(enabled),
                        flag(critical),
                        flag(read),
                        canonical_usize(max_items).filter(|v| (1..=MAX_DIGEST_ITEMS).contains(v)),
                        canonical_usize(max_per_app)
                            .filter(|v| (1..=MAX_PER_APP_ITEMS).contains(v)),
                        canonical_usize(due)
                            .and_then(|v| u32::try_from(v).ok())
                            .filter(|v| *v <= MAX_DUE_WINDOW_MINS),
                    );
                    // max_per_app past max_items is invalid
                    // (proof32): refuse the policy line whole
                    // instead of keeping a policy validate()
                    // would flag.
                    let parsed = match parsed {
                        (Some(e), Some(c), Some(r), Some(mi), Some(mpa), Some(d)) if mpa <= mi => {
                            (Some(e), Some(c), Some(r), Some(mi), Some(mpa), Some(d))
                        }
                        _ => (None, None, None, None, None, None),
                    };
                    if let (Some(e), Some(c), Some(r), Some(mi), Some(mpa), Some(d)) = parsed {
                        policy.enabled = e;
                        policy.critical_bypass = c;
                        policy.include_read = r;
                        policy.max_items = mi;
                        policy.max_per_app = mpa;
                        policy.due_window_mins = d;
                    }
                }
                ["schedule", id, minute, mask, enabled]
                    if policy.schedules.len() < MAX_SCHEDULES =>
                {
                    let parsed = (
                        canonical_usize(minute).filter(|v| *v < 1440),
                        canonical_usize(mask).filter(|v| (1..=0x7f).contains(v)),
                        unesc(id),
                    );
                    if let (Some(minute), Some(mask), Some(id)) = parsed {
                        // Canonical identity (proof34): trimmed,
                        // no control/spoof chars, trimmed
                        // case-insensitive duplicates refuse.
                        let id = id.trim().to_string();
                        // Fold once + insert-as-test (chief0211):
                        // contains+insert folded the id twice.
                        // The insert still runs only after every
                        // earlier check passes (&& short-circuit).
                        if !id.is_empty()
                            && id.chars().count() <= MAX_SCHEDULE_ID_CHARS
                            && !id.chars().any(|c| {
                                c.is_control() || crate::notification_center_model::is_spoof_char(c)
                            })
                            && matches!(*enabled, "0" | "1")
                            && seen_schedule_ids.insert(id.to_ascii_lowercase())
                        {
                            policy.schedules.push(DigestSchedule {
                                id,
                                minute_of_day: minute as u16,
                                weekday_mask: mask as u8,
                                enabled: *enabled == "1",
                            });
                        }
                    }
                }
                ["rule", app, mode] if policy.app_rules.len() < MAX_APP_RULES => {
                    if let (Some(app), Some(mode)) = (unesc(app), AppDigestMode::from_id(mode)) {
                        // Trimmed case-insensitive identity
                        // (proof32/proof34), matching validate();
                        // escaped control chars round-trip by
                        // design and stay legal, spoof chars do
                        // not.
                        let app = app.trim().to_string();
                        if !app.is_empty()
                            && app.chars().count() <= MAX_APP_CHARS
                            && !app
                                .chars()
                                .any(crate::notification_center_model::is_spoof_char)
                            && seen_rule_apps.insert(app.to_ascii_lowercase())
                        {
                            policy.app_rules.push(AppDigestRule { app, mode });
                        }
                    }
                }
                _ => {}
            }
        }
        // The explicit-empty marker wins over schedule
        // lines in either order (proof32): a contradiction
        // never resurrects releases the marker cancelled.
        if schedules_explicitly_empty {
            policy.schedules.clear();
        } else if policy.schedules.is_empty() && !saw_schedule_line {
            // Only a file with no schedule lines at all (legacy
            // policy-only store) restores defaults; schedule
            // lines that all refused stay empty (proof34)
            // instead of resurrecting default releases.
            policy.schedules = DigestPolicy::default().schedules;
        }
        policy
    }
    /// Surface default before the user opts in: schedules are
    /// the planner defaults, holding is off.
    pub fn surface_default() -> DigestPolicy {
        DigestPolicy {
            enabled: false,
            ..DigestPolicy::default()
        }
    }
}

pub fn digest_policy_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("notification-digest.txt")
}

/// All policy/clock problems at once, so a settings UI can
/// show them together. Empty = valid.
pub fn validate_digest_policy(policy: &DigestPolicy, clock: &DigestClock) -> Vec<String> {
    let mut errors = Vec::new();
    if clock.minute_of_day >= 1_440 {
        errors.push(format!(
            "clock minute_of_day {} is out of range 0..1440",
            clock.minute_of_day
        ));
    }
    if policy.schedules.len() > MAX_SCHEDULES {
        errors.push(format!(
            "too many schedules: {} (max {MAX_SCHEDULES})",
            policy.schedules.len()
        ));
    }
    if policy.app_rules.len() > MAX_APP_RULES {
        errors.push(format!(
            "too many app rules: {} (max {MAX_APP_RULES})",
            policy.app_rules.len()
        ));
    }
    // ASCII-folded seen sets: `eq_ignore_ascii_case`
    // equality is exactly equality of the ASCII-lowercase
    // forms. Only ids/apps that pass the earlier checks are
    // inserted, as before.
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_slots: HashSet<(u16, u8)> = HashSet::new();
    for s in &policy.schedules {
        let id = s.id.trim();
        if id.is_empty() || id.chars().count() > MAX_SCHEDULE_ID_CHARS {
            errors.push(format!(
                "schedule id {id:?} is empty or too long",
                id = crate::core::bounded_echo(&id)
            ));
        } else if s.id != id {
            errors.push(format!(
                "schedule id {:?} is padded",
                crate::core::bounded_echo(&s.id)
            ));
        } else if id
            .chars()
            .any(|c| c.is_control() || crate::notification_center_model::is_spoof_char(c))
        {
            errors.push(format!(
                "schedule id {id:?} contains control or spoof characters",
                id = crate::core::bounded_echo(&id)
            ));
        } else if !seen_ids.insert(id.to_ascii_lowercase()) {
            // Insert-as-test folds once (chief0211); a
            // duplicate still reports and stays in the set,
            // exactly as contains+insert behaved.
            errors.push(format!(
                "duplicate schedule id {id:?}",
                id = crate::core::bounded_echo(&id)
            ));
        }
        if s.minute_of_day >= 1_440 {
            errors.push(format!(
                "schedule {id:?} minute_of_day {} is out of range 0..1440",
                s.minute_of_day,
                id = crate::core::bounded_echo(&id)
            ));
        }
        if s.weekday_mask == 0 || s.weekday_mask & !0b0111_1111 != 0 {
            errors.push(format!(
                "schedule {id:?} weekday_mask {:#010b} must select 1-7 weekdays",
                s.weekday_mask,
                id = crate::core::bounded_echo(&id)
            ));
        }
        if s.enabled {
            let slot = (s.minute_of_day, s.weekday_mask);
            if !seen_slots.insert(slot) {
                errors.push(format!(
                    "schedule {id:?} duplicates another enabled release slot",
                    id = crate::core::bounded_echo(&id)
                ));
            }
        }
    }
    let mut seen_apps: HashSet<String> = HashSet::new();
    for r in &policy.app_rules {
        let app = r.app.trim();
        if app.is_empty() || app.chars().count() > MAX_APP_CHARS {
            errors.push(format!(
                "app rule {app:?} is empty or too long",
                app = crate::core::bounded_echo(&app)
            ));
        } else if r.app != app {
            errors.push(format!(
                "app rule {:?} is padded",
                crate::core::bounded_echo(&r.app)
            ));
        } else if app
            .chars()
            .any(crate::notification_center_model::is_spoof_char)
        {
            // Escaped control chars in an app name round-trip
            // by design (proof32) and stay legal; invisible
            // spoof chars never do (proof34).
            errors.push(format!(
                "app rule {app:?} contains spoof characters",
                app = crate::core::bounded_echo(&app)
            ));
        } else if !seen_apps.insert(app.to_ascii_lowercase()) {
            errors.push(format!(
                "duplicate app rule for {app:?}",
                app = crate::core::bounded_echo(&app)
            ));
        }
    }
    if policy.max_items == 0 || policy.max_items > MAX_DIGEST_ITEMS {
        errors.push(format!(
            "max_items {} is out of range 1..={MAX_DIGEST_ITEMS}",
            policy.max_items
        ));
    }
    if policy.max_per_app == 0 || policy.max_per_app > MAX_PER_APP_ITEMS {
        errors.push(format!(
            "max_per_app {} is out of range 1..={MAX_PER_APP_ITEMS}",
            policy.max_per_app
        ));
    }
    if policy.max_per_app > policy.max_items {
        errors.push("max_per_app exceeds max_items".to_string());
    }
    if policy.due_window_mins > MAX_DUE_WINDOW_MINS {
        errors.push(format!(
            "due_window_mins {} exceeds {MAX_DUE_WINDOW_MINS}",
            policy.due_window_mins
        ));
    }
    errors
}

// ------------------------------------------------------------------ schedule math

fn mask_has(mask: u8, weekday_index: usize) -> bool {
    mask & (1u8 << (weekday_index % 7)) != 0
}

/// Seconds until the next enabled release strictly after the
/// current minute, plus that schedule's id. A release in the
/// current minute is "due", not "next" (see `due_schedule`).
pub fn next_release(policy: &DigestPolicy, clock: &DigestClock) -> Option<(i64, String)> {
    // Schedule math validates the whole policy (proof24).
    if !policy.enabled
        || clock.minute_of_day >= 1_440
        || !validate_digest_policy(policy, clock).is_empty()
    {
        return None;
    }
    let today = clock.weekday.index();
    let now_min = i64::from(clock.minute_of_day);
    let mut best: Option<(i64, String)> = None;
    for s in policy.schedules.iter().filter(|s| s.enabled) {
        if s.minute_of_day >= 1_440 || s.weekday_mask == 0 {
            continue;
        }
        for offset in 0..8i64 {
            if !mask_has(s.weekday_mask, today + offset as usize) {
                continue;
            }
            let diff_mins = offset * MINUTES_PER_DAY + i64::from(s.minute_of_day) - now_min;
            if diff_mins <= 0 {
                continue;
            }
            let secs = diff_mins * 60;
            // Ties break by schedule id (proof34), like
            // due_schedule, not by list order.
            if best
                .as_ref()
                .is_none_or(|(b, bid)| secs < *b || (secs == *b && s.id < *bid))
            {
                best = Some((secs, s.id.clone()));
            }
            break; // first future occurrence of this schedule
        }
    }
    best
}

/// The schedule whose release fell inside
/// `[now - due_window, now]`, most recent first; ties break
/// by schedule id so the result is deterministic.
pub fn due_schedule(policy: &DigestPolicy, clock: &DigestClock) -> Option<String> {
    if !policy.enabled
        || clock.minute_of_day >= 1_440
        || !validate_digest_policy(policy, clock).is_empty()
    {
        return None;
    }
    let today = clock.weekday.index();
    let now_min = i64::from(clock.minute_of_day);
    let window = i64::from(policy.due_window_mins.min(MAX_DUE_WINDOW_MINS));
    let mut best: Option<(i64, String)> = None; // (minutes ago, id)
    for s in policy.schedules.iter().filter(|s| s.enabled) {
        if s.minute_of_day >= 1_440 || s.weekday_mask == 0 {
            continue;
        }
        for back in 0..8i64 {
            let weekday = (today + 7 - (back as usize % 7)) % 7;
            if !mask_has(s.weekday_mask, weekday) {
                continue;
            }
            let ago = back * MINUTES_PER_DAY + now_min - i64::from(s.minute_of_day);
            if ago < 0 {
                continue;
            }
            if ago <= window {
                let cand = (ago, s.id.clone());
                let better = match &best {
                    None => true,
                    Some((b_ago, b_id)) => ago < *b_ago || (ago == *b_ago && cand.1 < *b_id),
                };
                if better {
                    best = Some(cand);
                }
            }
            break; // most recent occurrence of this schedule
        }
    }
    best.map(|(_, id)| id)
}

// ------------------------------------------------------------------ planner

fn urgency_rank(u: Urgency) -> u8 {
    match u {
        Urgency::Critical => 2,
        Urgency::Normal => 1,
        Urgency::Low => 0,
    }
}

fn normalised_title(title: &str) -> String {
    clean_label(title, MAX_TITLE_CHARS).to_ascii_lowercase()
}

/// Plan one digest decision over the center's items. Every
/// input item (up to `MAX_ITEMS`) is classified exactly once
/// across `sections` / `deliver_now` / `held` / `excluded`
/// (collapsed duplicates count under `DuplicateCollapsed` and
/// also appear as `repeats` on the surviving row).
pub fn plan_notification_digest(
    items: &[Notification],
    policy: &DigestPolicy,
    clock: &DigestClock,
) -> DigestPlan {
    let errors = validate_digest_policy(policy, clock);
    let valid = errors.is_empty();
    let truncated_input = items.len().saturating_sub(MAX_ITEMS);
    let items = &items[..items.len().min(MAX_ITEMS)];

    let due = if valid {
        due_schedule(policy, clock)
    } else {
        None
    };
    let next = if valid {
        next_release(policy, clock).map(|(secs, _)| secs)
    } else {
        None
    };

    let mut plan = DigestPlan {
        valid,
        errors,
        due_now: due.is_some(),
        due_schedule: due,
        next_release_in_secs: next,
        truncated_input,
        ..DigestPlan::default()
    };
    let mut excluded: BTreeMap<&'static str, (ExcludeReason, usize)> = BTreeMap::new();
    let bump = |reason: ExcludeReason, excluded: &mut BTreeMap<_, _>| {
        excluded.entry(reason.id()).or_insert((reason, 0)).1 += 1;
    };
    let bump_n = |reason: ExcludeReason,
                  n: usize,
                  excluded: &mut BTreeMap<&'static str, (ExcludeReason, usize)>| {
        let entry = excluded.entry(reason.id()).or_insert((reason, 0));
        entry.1 = entry.1.saturating_add(n);
    };

    // First app rule per ASCII-folded trimmed app name:
    // the old per-item linear find returned the first rule
    // whose trimmed app eq_ignore_ascii_case-matched, which
    // is exactly this map's first-inserted entry.
    let mut rule_by_app: HashMap<String, AppDigestMode> = HashMap::new();
    for r in &policy.app_rules {
        rule_by_app
            .entry(r.app.trim().to_ascii_lowercase())
            .or_insert(r.mode);
    }
    // Eligible digest candidates, before collapse/caps.
    let mut candidates: Vec<&Notification> = Vec::new();
    let mut seen_ids: HashSet<u64> = HashSet::new();
    for n in items {
        let app = n.app.trim();
        // Blank/spoof-only app or title is invalid (proof34):
        // a digest row must say something.
        if app.is_empty()
            || app.chars().count() > MAX_APP_CHARS
            || clean_label(app, MAX_APP_CHARS).is_empty()
            || clean_label(&n.title, MAX_TITLE_CHARS).is_empty()
        {
            bump(ExcludeReason::InvalidItem, &mut excluded);
            continue;
        }
        if n.transient {
            bump(ExcludeReason::Transient, &mut excluded);
            continue;
        }
        if let Some(exp_ms) = n.expires_at_ms {
            if exp_ms <= clock.now_unix.saturating_mul(1_000) {
                bump(ExcludeReason::Expired, &mut excluded);
                continue;
            }
        }
        if n.created_unix > clock.now_unix.saturating_add(MAX_FUTURE_SKEW_SECS) {
            bump(ExcludeReason::FutureDated, &mut excluded);
            continue;
        }
        if n.read && !policy.include_read {
            bump(ExcludeReason::Read, &mut excluded);
            continue;
        }
        // Duplicate ids collapse first-wins among classifiable
        // items (proof24/proof34): an excluded replay (read,
        // transient, expired, future, invalid) must not block
        // a later live copy of the same id.
        if !seen_ids.insert(n.id) {
            bump(ExcludeReason::DuplicateCollapsed, &mut excluded);
            continue;
        }
        let rule = rule_by_app.get(&app.to_ascii_lowercase()).copied();
        if rule == Some(AppDigestMode::Exclude) {
            bump(ExcludeReason::AppExcluded, &mut excluded);
            continue;
        }
        // Read items are never re-delivered now (proof34),
        // even with include_read: they belong in the digest
        // body, not back on the banner path.
        let critical_bypass = n.urgency == Urgency::Critical && policy.critical_bypass;
        if !n.read && (critical_bypass || rule == Some(AppDigestMode::Immediate)) {
            plan.deliver_now.push(n.id);
            continue;
        }
        if !n.read && !policy.enabled && rule != Some(AppDigestMode::Digest) {
            plan.deliver_now.push(n.id);
            continue;
        }
        if !valid {
            // Fail closed: no digest is composed from a broken
            // policy, and held items say why.
            bump(ExcludeReason::PolicyInvalid, &mut excluded);
            plan.held.push(HeldItem {
                id: n.id,
                app: clean_label(app, MAX_APP_CHARS),
                release_in_secs: None,
            });
            if n.urgency == Urgency::Critical {
                plan.critical_held += 1;
            }
            continue;
        }
        candidates.push(n);
    }

    if valid && !plan.due_now {
        for n in candidates {
            if n.urgency == Urgency::Critical {
                plan.critical_held += 1;
            }
            plan.held.push(HeldItem {
                id: n.id,
                app: clean_label(n.app.trim(), MAX_APP_CHARS),
                release_in_secs: next,
            });
        }
    } else if valid && plan.due_now {
        // Collapse duplicates, keeping the newest copy.
        candidates.sort_by(|a, b| {
            b.created_unix
                .cmp(&a.created_unix)
                .then_with(|| b.id.cmp(&a.id))
        });
        let mut rows: Vec<DigestItem> = Vec::new();
        let mut row_index: HashMap<(String, String), usize> = HashMap::new();
        for n in candidates {
            let app = clean_label(n.app.trim(), MAX_APP_CHARS);
            let key = (app.to_ascii_lowercase(), normalised_title(&n.title));
            if let Some(&idx) = row_index.get(&key) {
                rows[idx].repeats += 1;
                bump(ExcludeReason::DuplicateCollapsed, &mut excluded);
                continue;
            }
            row_index.insert(key, rows.len());
            rows.push(DigestItem {
                id: n.id,
                app,
                title: clean_label(&n.title, MAX_TITLE_CHARS),
                urgency: n.urgency,
                created_unix: n.created_unix,
                repeats: 0,
            });
        }
        // Order rows urgency-then-newest, then apply caps
        // per app and in total; overflow is counted, and
        // over-cap rows are reported, not silently dropped.
        rows.sort_by(|a, b| {
            urgency_rank(b.urgency)
                .cmp(&urgency_rank(a.urgency))
                .then_with(|| b.created_unix.cmp(&a.created_unix))
                .then_with(|| a.app.cmp(&b.app))
                .then_with(|| b.id.cmp(&a.id))
        });
        let mut sections: Vec<DigestSection> = Vec::new();
        // First section per ASCII-folded app name, exactly
        // the old eq_ignore_ascii_case position scan.
        let mut section_by_app: HashMap<String, usize> = HashMap::new();
        let mut total = 0usize;
        for row in rows {
            let folded_app = row.app.to_ascii_lowercase();
            let idx = match section_by_app.get(&folded_app) {
                Some(&i) => i,
                None => {
                    section_by_app.insert(folded_app, sections.len());
                    sections.push(DigestSection {
                        app: row.app.clone(),
                        items: Vec::new(),
                        overflow: 0,
                    });
                    sections.len() - 1
                }
            };
            if total >= policy.max_items || sections[idx].items.len() >= policy.max_per_app {
                // Collapsed repeats count too (proof34): an
                // over-cap row of 1+repeats is that many
                // notifications kept out, not one.
                let kept_out = 1usize.saturating_add(row.repeats);
                sections[idx].overflow = sections[idx].overflow.saturating_add(kept_out);
                bump_n(ExcludeReason::OverCap, kept_out, &mut excluded);
                continue;
            }
            if row.urgency == Urgency::Critical && !policy.critical_bypass {
                // Due digest containing a held critical (bypass
                // off) still counts as critical-held until the
                // host actually presents it. A read critical in
                // the digest (include_read, bypass on) is not
                // held back from anyone (proof34).
                plan.critical_held += 1;
            }
            sections[idx].items.push(row);
            total += 1;
        }
        sections.retain(|s| !s.items.is_empty() || s.overflow > 0);
        // Cached key: each section's count is summed once,
        // not per comparison. Count descending, then app
        // ascending, stable among full ties, as before.
        sections.sort_by_cached_key(|s| {
            let count = s.items.iter().fold(s.overflow, |acc, i| {
                acc.saturating_add(1usize.saturating_add(i.repeats))
            });
            (std::cmp::Reverse(count), s.app.clone())
        });
        plan.sections = sections;
    }

    // Stable reason order for display/tests.
    const ORDER: [ExcludeReason; 9] = [
        ExcludeReason::Read,
        ExcludeReason::Transient,
        ExcludeReason::Expired,
        ExcludeReason::FutureDated,
        ExcludeReason::AppExcluded,
        ExcludeReason::DuplicateCollapsed,
        ExcludeReason::OverCap,
        ExcludeReason::PolicyInvalid,
        ExcludeReason::InvalidItem,
    ];
    plan.excluded = ORDER
        .iter()
        .filter_map(|r| excluded.get(r.id()).copied())
        .collect();
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_notifications::{EVERY_DAY_MASK, WEEKDAYS_MASK, WEEKEND_MASK};

    const NOW: i64 = 1_700_000_000;

    fn notif(id: u64, app: &str, title: &str, urgency: Urgency, created: i64) -> Notification {
        Notification::new(id, app, title, "body that must not leak", urgency, created)
    }

    fn clock(weekday: Weekday, hour: u16, minute: u16) -> DigestClock {
        DigestClock {
            now_unix: NOW,
            weekday,
            minute_of_day: hour * 60 + minute,
        }
    }

    fn policy() -> DigestPolicy {
        DigestPolicy {
            schedules: vec![DigestSchedule::new("morning", 8, 0, WEEKDAYS_MASK)],
            ..DigestPolicy::default()
        }
    }

    #[test]
    fn default_policy_is_valid_and_next_release_is_tomorrow_morning() {
        let p = DigestPolicy::default();
        // Monday 09:00: morning (weekday 08:00) passed, evening
        // 18:00 today is next.
        let c = clock(Weekday::Monday, 9, 0);
        assert!(validate_digest_policy(&p, &c).is_empty());
        assert_eq!(next_release(&p, &c), Some((9 * 3600, "evening".into())));
    }

    #[test]
    fn next_release_wraps_over_weekend() {
        let p = policy();
        // Friday 09:00 -> Monday 08:00 = 2d 23h.
        let c = clock(Weekday::Friday, 9, 0);
        assert_eq!(
            next_release(&p, &c).map(|(s, _)| s),
            Some((2 * 24 + 23) * 3600)
        );
        // Saturday: no weekday release today/tomorrow.
        let c = clock(Weekday::Saturday, 7, 0);
        assert_eq!(
            next_release(&p, &c).map(|(s, _)| s),
            Some((2 * 24 + 1) * 3600)
        );
    }

    #[test]
    fn due_window_includes_recent_release_and_yesterday() {
        let mut p = policy();
        p.due_window_mins = 30;
        assert_eq!(
            due_schedule(&p, &clock(Weekday::Monday, 8, 0)).as_deref(),
            Some("morning")
        );
        assert_eq!(
            due_schedule(&p, &clock(Weekday::Monday, 8, 30)).as_deref(),
            Some("morning")
        );
        assert_eq!(due_schedule(&p, &clock(Weekday::Monday, 8, 31)), None);
        assert_eq!(due_schedule(&p, &clock(Weekday::Monday, 7, 59)), None);
        // Late-night schedule due just after midnight: Sunday
        // 23:50 release, Monday 00:10 is 20 minutes later.
        p.schedules = vec![DigestSchedule::new("night", 23, 50, WEEKEND_MASK)];
        assert_eq!(
            due_schedule(&p, &clock(Weekday::Monday, 0, 10)).as_deref(),
            Some("night")
        );
    }

    #[test]
    fn disabled_schedule_and_disabled_policy_never_due() {
        let mut p = policy();
        p.schedules[0].enabled = false;
        assert_eq!(due_schedule(&p, &clock(Weekday::Monday, 8, 0)), None);
        assert_eq!(next_release(&p, &clock(Weekday::Monday, 7, 0)), None);
        let mut p = policy();
        p.enabled = false;
        assert_eq!(due_schedule(&p, &clock(Weekday::Monday, 8, 0)), None);
        assert_eq!(next_release(&p, &clock(Weekday::Monday, 7, 0)), None);
    }

    #[test]
    fn held_when_not_due_with_release_time() {
        let items = vec![
            notif(1, "Mail", "Hello", Urgency::Normal, NOW - 60),
            notif(2, "Chat", "Ping", Urgency::Low, NOW - 30),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 7, 0));
        assert!(plan.valid && !plan.due_now);
        assert_eq!(plan.held.len(), 2);
        assert_eq!(plan.held[0].release_in_secs, Some(3600));
        assert_eq!(plan.next_release_in_secs, Some(3600));
        assert!(plan.sections.is_empty() && plan.deliver_now.is_empty());
        assert!(plan.summary().contains("next release in 60 min"));
    }

    #[test]
    fn due_digest_groups_collapses_and_orders() {
        let items = vec![
            notif(1, "Mail", "Invoice", Urgency::Normal, NOW - 300),
            notif(2, "Mail", "invoice", Urgency::Normal, NOW - 200),
            notif(3, "Mail", "Invoice", Urgency::Normal, NOW - 100),
            notif(4, "Chat", "Standup moved", Urgency::Normal, NOW - 50),
            notif(5, "News", "Headline", Urgency::Low, NOW - 10),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 8, 5));
        assert!(plan.due_now);
        assert_eq!(plan.due_schedule.as_deref(), Some("morning"));
        assert_eq!(plan.sections.len(), 3);
        // Mail first (3 notifications after collapse), then
        // Chat/News by name.
        assert_eq!(plan.sections[0].app, "Mail");
        assert_eq!(plan.sections[0].items.len(), 1);
        assert_eq!(plan.sections[0].items[0].id, 3, "newest copy survives");
        assert_eq!(plan.sections[0].items[0].repeats, 2);
        assert_eq!(plan.sections[0].summary(), "Mail: 3 notifications");
        assert_eq!(plan.excluded_count(ExcludeReason::DuplicateCollapsed), 2);
        assert!(plan.held.is_empty());
        // Bodies never enter the plan.
        assert!(!format!("{plan:?}").contains("must not leak"));
    }

    #[test]
    fn critical_bypasses_and_app_rules_route() {
        let mut p = policy();
        p.app_rules = vec![
            AppDigestRule {
                app: "Pager".into(),
                mode: AppDigestMode::Immediate,
            },
            AppDigestRule {
                app: "Ads".into(),
                mode: AppDigestMode::Exclude,
            },
        ];
        let items = vec![
            notif(1, "Bank", "Fraud alert", Urgency::Critical, NOW - 10),
            notif(2, "pager", "On call", Urgency::Normal, NOW - 10),
            notif(3, "Ads", "Sale", Urgency::Low, NOW - 10),
            notif(4, "Mail", "Hello", Urgency::Normal, NOW - 10),
        ];
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 7, 0));
        assert_eq!(plan.deliver_now, vec![1, 2], "case-insensitive app rule");
        assert_eq!(plan.excluded_count(ExcludeReason::AppExcluded), 1);
        assert_eq!(plan.held.len(), 1);
        assert_eq!(plan.critical_held, 0);
    }

    #[test]
    fn critical_held_only_when_bypass_off_and_summary_warns() {
        let mut p = policy();
        p.critical_bypass = false;
        let items = vec![notif(1, "Bank", "Alert", Urgency::Critical, NOW - 10)];
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 7, 0));
        assert_eq!(plan.critical_held, 1);
        assert!(plan.deliver_now.is_empty());
        assert!(plan.summary().contains("WARNING"));
    }

    #[test]
    fn read_transient_expired_future_and_invalid_excluded_with_reasons() {
        let mut read = notif(1, "Mail", "Old", Urgency::Normal, NOW - 10);
        read.read = true;
        let mut transient = notif(2, "Mail", "Temp", Urgency::Normal, NOW - 10);
        transient.transient = true;
        let mut expired = notif(3, "Mail", "Gone", Urgency::Normal, NOW - 10);
        expired.expires_at_ms = Some(NOW * 1000);
        let future = notif(4, "Mail", "Tomorrow", Urgency::Normal, NOW + 3600);
        let invalid = notif(5, "  ", "No app", Urgency::Normal, NOW - 10);
        let ok = notif(6, "Mail", "Fine", Urgency::Normal, NOW - 10);
        // Slight future skew is tolerated.
        let skewed = notif(7, "Mail", "Skew", Urgency::Normal, NOW + 60);
        let items = vec![read, transient, expired, future, invalid, ok, skewed];
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 8, 0));
        assert_eq!(plan.excluded_count(ExcludeReason::Read), 1);
        assert_eq!(plan.excluded_count(ExcludeReason::Transient), 1);
        assert_eq!(plan.excluded_count(ExcludeReason::Expired), 1);
        assert_eq!(plan.excluded_count(ExcludeReason::FutureDated), 1);
        assert_eq!(plan.excluded_count(ExcludeReason::InvalidItem), 1);
        assert_eq!(plan.digest_item_count(), 2);
        // include_read flips exactly the read item.
        let mut p = policy();
        p.include_read = true;
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 8, 0));
        assert_eq!(plan.excluded_count(ExcludeReason::Read), 0);
        assert_eq!(plan.digest_item_count(), 3);
    }

    #[test]
    fn caps_overflow_is_counted_per_app_and_total() {
        let mut p = policy();
        p.max_items = 3;
        p.max_per_app = 2;
        let items: Vec<_> = (0..5)
            .map(|i| {
                notif(
                    i,
                    if i < 4 { "Mail" } else { "Chat" },
                    &format!("Item {i}"),
                    Urgency::Normal,
                    NOW - i as i64,
                )
            })
            .collect();
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 8, 0));
        assert_eq!(plan.digest_item_count(), 3);
        assert_eq!(plan.excluded_count(ExcludeReason::OverCap), 2);
        let mail = plan.sections.iter().find(|s| s.app == "Mail").unwrap();
        assert_eq!(mail.items.len(), 2);
        assert_eq!(mail.overflow, 2);
    }

    #[test]
    fn invalid_policy_fails_closed_but_critical_still_delivers() {
        let mut p = policy();
        p.schedules.push(DigestSchedule {
            id: "morning".into(), // duplicate id
            minute_of_day: 1500,  // out of range
            weekday_mask: 0,      // selects nothing
            enabled: true,
        });
        p.max_items = 0;
        let items = vec![
            notif(1, "Mail", "Hello", Urgency::Normal, NOW - 10),
            notif(2, "Bank", "Alert", Urgency::Critical, NOW - 10),
        ];
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 8, 0));
        assert!(!plan.valid);
        assert!(plan.errors.len() >= 4, "{:?}", plan.errors);
        assert!(!plan.due_now && plan.sections.is_empty());
        assert_eq!(plan.deliver_now, vec![2]);
        assert_eq!(plan.held.len(), 1);
        assert_eq!(plan.held[0].release_in_secs, None);
        assert_eq!(plan.excluded_count(ExcludeReason::PolicyInvalid), 1);
        assert_eq!(plan.next_release_in_secs, None);
    }

    #[test]
    fn validation_catches_each_bad_field() {
        let c = clock(Weekday::Monday, 8, 0);
        let mut p = policy();
        p.max_per_app = 60; // over bound and over max_items
        p.due_window_mins = 999;
        p.app_rules = vec![
            AppDigestRule {
                app: "Mail".into(),
                mode: AppDigestMode::Digest,
            },
            AppDigestRule {
                app: "mail".into(),
                mode: AppDigestMode::Immediate,
            },
            AppDigestRule {
                app: "".into(),
                mode: AppDigestMode::Exclude,
            },
        ];
        let errors = validate_digest_policy(&p, &c);
        assert!(
            errors.iter().any(|e| e.contains("max_per_app")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("due_window")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("duplicate app rule")),
            "{errors:?}"
        );
        // Bad clock is an error too, not a panic.
        let bad_clock = DigestClock {
            minute_of_day: 1440,
            ..c
        };
        assert!(!validate_digest_policy(&policy(), &bad_clock).is_empty());
        // Duplicate enabled slot under different ids.
        let mut p = policy();
        p.schedules
            .push(DigestSchedule::new("also-morning", 8, 0, WEEKDAYS_MASK));
        assert!(validate_digest_policy(&p, &c)
            .iter()
            .any(|e| e.contains("duplicates another enabled")));
        // Same slot disabled is fine.
        p.schedules[1].enabled = false;
        assert!(validate_digest_policy(&p, &c).is_empty());
    }

    #[test]
    fn digest_disabled_delivers_now_unless_app_forces_digest() {
        let mut p = policy();
        p.enabled = false;
        p.app_rules = vec![AppDigestRule {
            app: "News".into(),
            mode: AppDigestMode::Digest,
        }];
        let items = vec![
            notif(1, "Mail", "Hello", Urgency::Normal, NOW - 10),
            notif(2, "News", "Headline", Urgency::Low, NOW - 10),
        ];
        let plan = plan_notification_digest(&items, &p, &clock(Weekday::Monday, 8, 0));
        assert_eq!(plan.deliver_now, vec![1]);
        assert_eq!(
            plan.held.len(),
            1,
            "forced-digest app held, no schedule armed"
        );
        assert_eq!(plan.held[0].release_in_secs, None);
        assert!(!plan.due_now);
    }

    #[test]
    fn titles_and_apps_are_sanitised_and_bounded() {
        let long_title = format!("Hi\nthere\t{}", "x".repeat(500));
        let items = vec![notif(1, "Mail", &long_title, Urgency::Normal, NOW - 10)];
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 8, 0));
        let item = &plan.sections[0].items[0];
        assert!(item.title.chars().count() <= MAX_TITLE_CHARS);
        assert!(!item.title.chars().any(|c| c.is_control()));
    }

    #[test]
    fn input_is_bounded_and_truncation_reported() {
        let items: Vec<_> = (0..(MAX_ITEMS as u64 + 5))
            .map(|i| notif(i, "Mail", &format!("T{i}"), Urgency::Low, NOW - 10))
            .collect();
        let plan = plan_notification_digest(&items, &policy(), &clock(Weekday::Monday, 7, 0));
        assert_eq!(plan.truncated_input, 5);
        assert_eq!(plan.held.len(), MAX_ITEMS);
    }

    #[test]
    fn every_day_schedule_and_mode_ids_round_trip() {
        let mut p = policy();
        p.schedules = vec![DigestSchedule::new("daily", 9, 30, EVERY_DAY_MASK)];
        assert_eq!(p.schedules[0].label(), "09:30");
        assert_eq!(
            next_release(&p, &clock(Weekday::Sunday, 10, 0)).map(|(s, _)| s),
            Some(23 * 3600 + 30 * 60)
        );
        for mode in [
            AppDigestMode::Immediate,
            AppDigestMode::Digest,
            AppDigestMode::Exclude,
        ] {
            assert_eq!(AppDigestMode::from_id(mode.id()), Some(mode));
        }
        assert_eq!(AppDigestMode::from_id("bogus"), None);
    }

    #[test]
    fn empty_input_is_a_quiet_valid_plan() {
        let plan = plan_notification_digest(&[], &policy(), &clock(Weekday::Monday, 8, 0));
        assert!(plan.valid && plan.due_now);
        assert_eq!(plan.digest_item_count(), 0);
        assert!(plan.excluded.is_empty());
    }

    #[test]
    fn digest_policy_text_round_trip_and_corrupt_lines() {
        let mut policy = DigestPolicy::surface_default();
        assert!(!policy.enabled);
        policy.enabled = true;
        policy.app_rules.push(AppDigestRule {
            app: "Mail\tApp".into(),
            mode: AppDigestMode::Immediate,
        });
        let back = DigestPolicy::from_text(&policy.to_text());
        assert_eq!(back, policy);
        // Headerless/out-of-range store: safe default, no
        // clamp-repair (proof14).
        let corrupt = DigestPolicy::from_text(
            "garbage\nschedule\t\t9999\t0\t1\nrule\t\timmediate\npolicy\t1\t1\t0\t99999\t999\t9999\n",
        );
        assert!(!corrupt.enabled);
        assert_eq!(corrupt.max_items, DigestPolicy::default().max_items);
        assert!(!corrupt.schedules.is_empty(), "defaults restored");
        assert!(corrupt.app_rules.is_empty());
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_empty_schedules_round_trip_and_duplicate_policy_first_wins() {
        let mut policy = DigestPolicy::surface_default();
        policy.enabled = true;
        policy.schedules = Vec::new();
        let back = DigestPolicy::from_text(&policy.to_text());
        assert!(
            back.schedules.is_empty(),
            "deliberate empty schedules resurrected"
        );
        let dup = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t0\t0\t0\t10\t5\t60\npolicy\t1\t1\t1\t10\t5\t60\n",
        );
        assert!(
            !dup.enabled && !dup.critical_bypass,
            "appended policy line won"
        );
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_digest_header_booleans_caps_and_mask_not_repaired() {
        // Wrong version header: nothing applies.
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t999\npolicy\t1\t0\t1\t10\t5\t60\n",
        );
        assert!(!p.enabled, "999 header applied: {p:?}");
        // Non-canonical booleans / out-of-range caps: policy line refused whole.
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t2\ttrue\tyes\t99999\t0\t999999\n",
        );
        assert!(
            !p.enabled && p.max_items <= MAX_DIGEST_ITEMS && p.max_per_app >= 1,
            "{p:?}"
        );
        assert_eq!(
            p.max_items,
            DigestPolicy::default().max_items,
            "cap clamped instead of refused: {p:?}"
        );
        // Mask bits above 0x7f and non-canonical schedule enabled: row refused.
        let p = DigestPolicy::from_text("crabby-notification-digest\t1\npolicy\t1\t1\t0\t10\t5\t60\nschedules\t0\nschedule\tbad\t480\t129\t1\nschedule\tok\t480\t31\t2\n");
        assert!(
            p.schedules.is_empty(),
            "mask/enabled repaired: {:?}",
            p.schedules
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_digest_junk_prefix_does_not_crowd_out_policy() {
        let mut text = String::from("crabby-notification-digest\t1\n");
        for i in 0..400 {
            text.push_str(&format!("junk{i}\n"));
        }
        text.push_str("policy\t1\t1\t0\t50\t10\t30\nschedule\tcustom\t600\t127\t1\n");
        let p = DigestPolicy::from_text(&text);
        assert!(p.enabled, "policy crowded out by junk prefix");
        assert_eq!(p.schedules.len(), 1);
        assert_eq!(p.schedules[0].id, "custom");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_digest_summary_count_saturates() {
        let section = DigestSection {
            app: "Mail".into(),
            items: vec![DigestItem {
                id: 1,
                app: "Mail".into(),
                title: "Hi".into(),
                urgency: Urgency::Normal,
                created_unix: 0,
                repeats: usize::MAX,
            }],
            overflow: usize::MAX,
        };
        assert!(
            section.summary().contains(&usize::MAX.to_string()),
            "digest count wrapped: {}",
            section.summary()
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    fn proof24_clock() -> DigestClock {
        DigestClock {
            now_unix: 1_000_000,
            weekday: Weekday::Monday,
            minute_of_day: 9 * 60,
        }
    }
    #[test]
    fn proof24_schedule_math_validates_and_dup_ids_collapse() {
        assert!(
            DigestSchedule::new("x", 1, 90, 0b1_1111).minute_of_day >= 1_440,
            "1:90 normalised to 02:30"
        );
        assert!(DigestSchedule::new("x", 24, 0, 0b1_1111).minute_of_day >= 1_440);
        let mut p = DigestPolicy::default();
        p.schedules = vec![DigestSchedule::new("morning", 8, 0, 0xFF)];
        p.due_window_mins = 9_999;
        assert_eq!(
            next_release(&p, &proof24_clock()),
            None,
            "mask 0xFF treated as every day"
        );
        assert_eq!(
            due_schedule(&p, &proof24_clock()),
            None,
            "huge due window clamped"
        );
        // Duplicate notification ids appear once.
        let p = DigestPolicy::default();
        let items = vec![
            Notification::new(7, "Mail", "Hi", "b", Urgency::Critical, 999_000),
            Notification::new(7, "Mail", "Hi again", "b", Urgency::Critical, 999_100),
        ];
        let plan = plan_notification_digest(&items, &p, &proof24_clock());
        assert_eq!(plan.deliver_now, vec![7], "duplicate id delivered twice");
    }
}

#[cfg(test)]
mod proof32_tests {
    use super::*;

    #[test]
    fn proof32_digest_explicit_empty_schedules_not_overridden() {
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t0\t0\t10\t5\t60\nschedules\t0\nschedule\tcustom\t600\t127\t1\n",
        );
        assert!(
            p.schedules.is_empty(),
            "schedule line overrode the explicit empty marker: {:?}",
            p.schedules
        );
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t0\t0\t10\t5\t60\nschedule\tcustom\t600\t127\t1\nschedules\t0\n",
        );
        assert!(
            p.schedules.is_empty(),
            "explicit empty marker after schedules ignored: {:?}",
            p.schedules
        );
    }

    #[test]
    fn proof32_digest_case_duplicate_rules_and_incoherent_caps_not_kept() {
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t0\t0\t2\t5\t60\nschedule\tbad%09id\t600\t127\t1\nrule\tMail\timmediate\nrule\tmail\tdigest\nrule\tbad%0Aapp\timmediate\n",
        );
        assert_eq!(
            p.app_rules.len(),
            2,
            "case-duplicate app rule kept: {:?}",
            p.app_rules
        );
        assert!(
            p.max_per_app <= p.max_items,
            "max_per_app > max_items kept: {p:?}"
        );
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    const NOW: i64 = 1_700_000_000;
    fn clock() -> DigestClock {
        DigestClock {
            now_unix: NOW,
            weekday: Weekday::Monday,
            minute_of_day: 8 * 60,
        }
    }
    fn policy() -> DigestPolicy {
        DigestPolicy {
            schedules: vec![DigestSchedule::new("morning", 8, 0, 0b0001_1111)],
            ..DigestPolicy::default()
        }
    }
    fn item(id: u64, app: &str, title: &str, urgency: Urgency) -> Notification {
        Notification::new(id, app, title, "body", urgency, NOW - 10)
    }
    #[test]
    fn proof34_digest_spoof_text_and_blank_title_not_presented() {
        let items = vec![
            item(1, "Mail\u{202e}evil", "Hi\u{200b} there", Urgency::Normal),
            item(2, "Chat", "\u{202e}\u{200b}", Urgency::Normal),
            item(3, "\u{202e}", "Hello", Urgency::Normal),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock());
        assert_eq!(plan.digest_item_count(), 1, "{plan:?}");
        let section = &plan.sections[0];
        assert!(
            !section.app.contains('\u{202e}') && !section.items[0].title.contains('\u{200b}'),
            "spoof chars in digest: {section:?}"
        );
        assert_eq!(
            plan.excluded_count(ExcludeReason::InvalidItem),
            2,
            "blank/spoof rows not counted invalid: {plan:?}"
        );
    }
    #[test]
    fn proof34_digest_over_cap_repeats_counted_honestly() {
        let mut p = policy();
        p.max_items = 1;
        p.max_per_app = 1;
        let mut items = Vec::new();
        for id in 1..=3 {
            items.push(item(id, "Mail", "Invoice", Urgency::Normal));
        }
        for id in 4..=6 {
            let mut v = item(id, "Chat", "Ping", Urgency::Normal);
            v.created_unix = NOW - 100;
            items.push(v);
        }
        let plan = plan_notification_digest(&items, &p, &clock());
        assert_eq!(plan.digest_item_count(), 1);
        assert_eq!(
            plan.excluded_count(ExcludeReason::OverCap),
            3,
            "collapsed repeats vanished from over-cap count: {plan:?}"
        );
        let chat = plan.sections.iter().find(|s| s.app == "Chat").unwrap();
        assert_eq!(chat.summary(), "Chat: 3 notifications");
    }
    #[test]
    fn proof34_digest_from_text_canonical_numbers_and_identities() {
        // Non-canonical numbers refuse the policy line whole.
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t1\t0\t+50\t010\t30\n",
        );
        assert!(!p.enabled, "non-canonical caps accepted: {p:?}");
        // Padded duplicate identities do not both survive into
        // a policy validate() then rejects; control-char
        // schedule ids are refused, while an escaped-tab app
        // rule (round-trip contract) stays valid.
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t1\t0\t50\t10\t30\nschedule\tmorning\t480\t31\t1\nschedule\t morning \t600\t31\t1\nschedule\tbad%09id\t700\t31\t1\nrule\tMail\timmediate\nrule\t mail \tdigest\nrule\tMail%09App\timmediate\n",
        );
        assert_eq!(p.schedules.len(), 1, "{:?}", p.schedules);
        assert_eq!(p.app_rules.len(), 2, "{:?}", p.app_rules);
        assert!(
            validate_digest_policy(&p, &clock()).is_empty(),
            "loaded policy invalid: {:?}",
            validate_digest_policy(&p, &clock())
        );
    }
    #[test]
    fn proof34_digest_invalid_schedules_do_not_resurrect_defaults() {
        let p = DigestPolicy::from_text(
            "crabby-notification-digest\t1\npolicy\t1\t1\t0\t50\t10\t30\nschedule\tbroken\t480\t0\t1\n",
        );
        assert!(
            p.schedules.is_empty(),
            "default releases resurrected: {:?}",
            p.schedules
        );
        // Relevant-looking junk must not crowd out the real
        // policy/schedule later in the file.
        let mut text = String::from("crabby-notification-digest\t1\n");
        for i in 0..400 {
            text.push_str(&format!("rule\tjunk{i}\tbogus-mode\n"));
        }
        text.push_str("policy\t1\t1\t0\t50\t10\t30\nschedule\tcustom\t600\t127\t1\n");
        let p = DigestPolicy::from_text(&text);
        assert!(p.enabled, "policy crowded out by junk rules");
        assert_eq!(p.schedules.len(), 1);
        assert_eq!(p.schedules[0].id, "custom");
    }
    #[test]
    fn proof34_digest_label_and_validate_spoof_identity() {
        let forged = DigestSchedule {
            id: "x".into(),
            minute_of_day: 1500,
            weekday_mask: 31,
            enabled: true,
        };
        assert_eq!(
            forged.label(),
            "invalid",
            "forged minute labelled as a time"
        );
        let mut p = policy();
        p.schedules[0].id = "morn\u{202e}ing".into();
        p.app_rules.push(AppDigestRule {
            app: "Ma\u{200b}il".into(),
            mode: AppDigestMode::Immediate,
        });
        let errors = validate_digest_policy(&p, &clock());
        assert!(errors.len() >= 2, "spoof identities valid: {errors:?}");
    }
    #[test]
    fn proof34_digest_read_first_duplicate_does_not_block_critical() {
        let mut read = item(7, "Mail", "old", Urgency::Normal);
        read.read = true;
        let critical = item(7, "Bank", "alert", Urgency::Critical);
        let plan = plan_notification_digest(&[read, critical], &policy(), &clock());
        assert_eq!(
            plan.deliver_now,
            vec![7],
            "read replay blocked critical: {plan:?}"
        );
        // include_read must not re-deliver a read critical now.
        let mut p = policy();
        p.include_read = true;
        let mut read_critical = item(8, "Bank", "alert", Urgency::Critical);
        read_critical.read = true;
        let plan = plan_notification_digest(&[read_critical], &p, &clock());
        assert!(
            plan.deliver_now.is_empty(),
            "read critical re-delivered: {plan:?}"
        );
    }
    #[test]
    fn proof34_digest_next_release_tie_breaks_by_id() {
        // Both fire Monday 09:00 (different masks, so no
        // duplicate-slot error); list order must not decide.
        let mut p = policy();
        p.schedules = vec![
            DigestSchedule::new("zeta", 9, 0, 0b0000_0011),
            DigestSchedule::new("alpha", 9, 0, 0b0000_0001),
        ];
        assert_eq!(
            next_release(&p, &clock()),
            Some((3600, "alpha".to_string())),
            "tie broke by list order, not id"
        );
    }
}

#[cfg(test)]
mod chief2141_lane3_tests {
    use super::*;
    use crate::settings_notifications::{Weekday, WEEKDAYS_MASK};

    const NOW: i64 = 1_700_000_000;

    fn notif(id: u64, app: &str, title: &str, created: i64) -> Notification {
        Notification::new(id, app, title, "body", Urgency::Normal, created)
    }
    fn clock() -> DigestClock {
        DigestClock {
            now_unix: NOW,
            weekday: Weekday::Monday,
            minute_of_day: 8 * 60 + 5,
        }
    }
    fn policy() -> DigestPolicy {
        DigestPolicy {
            schedules: vec![DigestSchedule::new("morning", 8, 0, WEEKDAYS_MASK)],
            ..DigestPolicy::default()
        }
    }

    #[test]
    fn duplicate_case_variants_rejected_first_wins() {
        let mut p = policy();
        p.schedules
            .push(DigestSchedule::new("MORNING", 9, 0, WEEKDAYS_MASK));
        p.app_rules = vec![
            AppDigestRule {
                app: "Mail".into(),
                mode: AppDigestMode::Immediate,
            },
            AppDigestRule {
                app: "MAIL".into(),
                mode: AppDigestMode::Exclude,
            },
        ];
        let errors = validate_digest_policy(&p, &clock());
        assert!(
            errors.iter().any(|e| e.contains("duplicate schedule id")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("duplicate app rule")),
            "{errors:?}"
        );
        // The planner's rule lookup is first-rule-wins even
        // for a (separately invalid) duplicate rule list:
        // Immediate delivers, Exclude would have excluded.
        let plan = plan_notification_digest(&[notif(1, "mail", "Hi", NOW - 10)], &p, &clock());
        assert_eq!(plan.deliver_now, [1]);
        assert_eq!(plan.excluded_count(ExcludeReason::AppExcluded), 0);

        // A padded first entry is invalid on its own and is
        // not remembered as seen, so the clean case variant
        // after it is not also a duplicate.
        let mut p = policy();
        p.app_rules = vec![
            AppDigestRule {
                app: " Mail".into(),
                mode: AppDigestMode::Immediate,
            },
            AppDigestRule {
                app: "mail".into(),
                mode: AppDigestMode::Exclude,
            },
        ];
        let errors = validate_digest_policy(&p, &clock());
        assert!(errors.iter().any(|e| e.contains("padded")), "{errors:?}");
        assert!(
            !errors.iter().any(|e| e.contains("duplicate app rule")),
            "{errors:?}"
        );
    }

    #[test]
    fn from_text_duplicate_case_variants_first_wins() {
        let text = "crabby-notification-digest\t1\n\
                    policy\t1\t1\t0\t50\t10\t30\n\
                    schedule\tMorning\t480\t31\t1\n\
                    schedule\tMORNING\t540\t31\t1\n\
                    rule\tMail\timmediate\n\
                    rule\tMAIL\texclude\n";
        let p = DigestPolicy::from_text(text);
        assert_eq!(p.schedules.len(), 1);
        assert_eq!(p.schedules[0].minute_of_day, 480);
        assert_eq!(p.app_rules.len(), 1);
        assert_eq!(p.app_rules[0].mode, AppDigestMode::Immediate);
    }

    #[test]
    fn sections_merge_case_variants_keeping_first_app_spelling() {
        let items = vec![
            notif(1, "Mail", "Alpha", NOW - 10),
            notif(2, "MAIL", "Beta", NOW - 20),
            notif(3, "mail", "Gamma", NOW - 30),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock());
        assert_eq!(plan.sections.len(), 1);
        assert_eq!(plan.sections[0].app, "Mail");
        let titles: Vec<&str> = plan.sections[0]
            .items
            .iter()
            .map(|i| i.title.as_str())
            .collect();
        assert_eq!(titles, ["Alpha", "Beta", "Gamma"]);
    }

    #[test]
    fn section_order_by_count_with_repeats_overflow_and_name_ties() {
        // Repeats count: Alpha has one row with two repeats
        // (3 notifications) and leads Beta/Chat (2 each,
        // name order on the tie).
        let items = vec![
            notif(1, "Alpha", "Same", NOW - 10),
            notif(2, "Alpha", "same", NOW - 20),
            notif(3, "Alpha", "SAME", NOW - 30),
            notif(4, "Chat", "One", NOW - 10),
            notif(5, "Chat", "Two", NOW - 20),
            notif(6, "Beta", "One", NOW - 10),
            notif(7, "Beta", "Two", NOW - 20),
        ];
        let plan = plan_notification_digest(&items, &policy(), &clock());
        let apps: Vec<&str> = plan.sections.iter().map(|s| s.app.as_str()).collect();
        assert_eq!(apps, ["Alpha", "Beta", "Chat"]);
        assert_eq!(plan.sections[0].items[0].repeats, 2);

        // Overflow counts too: Zed keeps 1 row and overflows
        // 2 (count 3), ahead of Alpha's 1 + 1 (count 2),
        // despite the name order.
        let mut p = policy();
        p.max_per_app = 1;
        let items = vec![
            notif(1, "Zed", "One", NOW - 10),
            notif(2, "Zed", "Two", NOW - 20),
            notif(3, "Zed", "Three", NOW - 30),
            notif(4, "Alpha", "One", NOW - 10),
            notif(5, "Alpha", "Two", NOW - 20),
        ];
        let plan = plan_notification_digest(&items, &p, &clock());
        let apps: Vec<&str> = plan.sections.iter().map(|s| s.app.as_str()).collect();
        assert_eq!(apps, ["Zed", "Alpha"]);
        assert_eq!(plan.sections[0].overflow, 2);
        assert_eq!(plan.sections[1].overflow, 1);
    }

    #[test]
    fn chief0211_digest_duplicate_fold_semantics() {
        // Case-variant duplicate schedule/rule rows: first
        // wins, later rows refuse (parse) / report (validate).
        let text = "crabby-notification-digest\t1\n\
                    schedule\tMorning\t480\t31\t1\n\
                    schedule\tMORNING\t540\t31\t1\n\
                    rule\tMail\tdigest\n\
                    rule\tMAIL\timmediate\n";
        let p = DigestPolicy::from_text(text);
        assert_eq!(p.schedules.len(), 1);
        assert_eq!(p.schedules[0].id, "Morning");
        assert_eq!(p.app_rules.len(), 1);
        assert_eq!(p.app_rules[0].app, "Mail");
        let mut forged = p.clone();
        forged
            .schedules
            .push(DigestSchedule::new("morning", 9, 0, WEEKDAYS_MASK));
        forged.app_rules.push(AppDigestRule {
            app: "mail".into(),
            mode: AppDigestMode::Immediate,
        });
        let errors = validate_digest_policy(&forged, &clock());
        assert!(
            errors.iter().any(|e| e.contains("duplicate schedule id")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("duplicate app rule")),
            "{errors:?}"
        );
    }
}

// ------------------------------------------------------------------
// Attention digest (planning only, counts only).
//
// `plan_notification_digest` decides release timing and
// carries app names and truncated titles. This companion
// answers the badge/summary question that must be safe on
// any surface: how much is waiting, how urgent and how old
// is it, is one app flooding the center, and does anything
// need attention now versus at the next digest? It copies
// no app, title, body, category, or sender text into the
// result — counts, age buckets, and a tier only — so a
// forged producer cannot smuggle free text into a summary
// through this path.
//
// Fail-closed and bounded: at most `MAX_ITEMS` items are
// examined, distinct-app tracking is capped, blank or
// oversize app/title rows are malformed and never counted
// as deliverable attention (a malformed critical is still
// counted separately so it cannot hide), and everything
// past a cap is reported as omitted rather than dropped.

/// Distinct apps tracked exactly by the attention digest.
pub const MAX_ATTENTION_DISTINCT_APPS: usize = 128;
/// Unread arrivals inside this window count as a burst
/// candidate; see `DigestAttention::burst`.
pub const ATTENTION_BURST_WINDOW_SECS: i64 = 600;
/// Burst threshold: at least this many unread arrivals in
/// the burst window.
pub const ATTENTION_BURST_MIN: usize = 20;

/// How much attention the waiting set needs, worst first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AttentionTier {
    #[default]
    None,
    /// Unread items exist; the next digest covers them.
    Routine,
    /// A burst, a flooding app, stale unread items, or
    /// malformed rows: worth surfacing before the digest.
    Elevated,
    /// Unread critical items (including malformed ones):
    /// do not wait for a scheduled digest.
    Urgent,
}

impl AttentionTier {
    pub fn id(self) -> &'static str {
        match self {
            AttentionTier::None => "none",
            AttentionTier::Routine => "routine",
            AttentionTier::Elevated => "elevated",
            AttentionTier::Urgent => "urgent",
        }
    }
}

/// Counts-only attention report over waiting notifications.
/// Contains no strings: safe to log or render verbatim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DigestAttention {
    pub tier: AttentionTier,
    /// Items examined (at most `MAX_ITEMS`).
    pub scanned: usize,
    /// Items past the scan cap, not examined.
    pub omitted_items: usize,
    /// Blank/oversize app or title rows. Excluded from the
    /// urgency/age counts below.
    pub malformed_items: usize,
    /// Malformed rows claiming critical urgency.
    pub malformed_critical: usize,
    /// Repeated ids among well-formed rows (first wins for
    /// the counts below, mirroring the digest planner).
    pub duplicate_ids: usize,
    pub unread: usize,
    pub read: usize,
    pub unread_low: usize,
    pub unread_normal: usize,
    pub unread_critical: usize,
    /// Unread age buckets, seconds since creation.
    pub unread_under_hour: usize,
    pub unread_hours_to_day: usize,
    /// Unread for over a day: the digest is not keeping up.
    pub unread_over_day: usize,
    /// Dated beyond the future-skew allowance.
    pub future_dated: usize,
    pub transient_items: usize,
    /// Expiry already passed at `now_unix`.
    pub expired_items: usize,
    /// Unread arrivals inside the burst window.
    pub burst_window_unread: usize,
    pub burst: bool,
    /// Distinct well-formed apps tracked exactly.
    pub distinct_apps: usize,
    pub distinct_apps_capped: bool,
    /// Well-formed items from apps past the distinct cap.
    pub untracked_app_items: usize,
    /// Items from the single largest tracked app (a lower
    /// bound when `distinct_apps_capped`).
    pub largest_app_items: usize,
    /// One app holds at least half the well-formed items
    /// (and at least the burst threshold): a flood, not a
    /// digest.
    pub single_app_flood: bool,
}

impl DigestAttention {
    /// One-line counts-only summary; echoes no input text.
    pub fn summary(&self) -> String {
        format!(
            "notification attention ({}): {} unread ({} critical), \
             {} over a day old, {} malformed, {} omitted",
            self.tier.id(),
            self.unread,
            self.unread_critical,
            self.unread_over_day,
            self.malformed_items,
            self.omitted_items,
        )
    }
}

/// A label is well-formed for attention purposes when it is
/// non-blank after trimming and within its char cap. Byte
/// length is checked first so a forged megabyte label is
/// refused without a full char scan: `max_chars` chars can
/// occupy at most `4 * max_chars` bytes.
fn attention_label_ok(raw: &str, max_chars: usize) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= max_chars.saturating_mul(4)
        && trimmed.chars().count() <= max_chars
        && !clean_label(trimmed, max_chars).is_empty()
}

/// Build the attention digest at `now_unix`. Pure and
/// planning-only: mutates nothing, shows nothing, marks
/// nothing read.
pub fn plan_digest_attention(items: &[Notification], now_unix: i64) -> DigestAttention {
    let mut out = DigestAttention {
        scanned: items.len().min(MAX_ITEMS),
        omitted_items: items.len().saturating_sub(MAX_ITEMS),
        ..DigestAttention::default()
    };
    let mut seen_ids: HashSet<u64> = HashSet::new();
    let mut per_app: BTreeMap<&str, usize> = BTreeMap::new();
    let mut well_formed = 0usize;
    for item in items.iter().take(MAX_ITEMS) {
        if !attention_label_ok(&item.app, MAX_APP_CHARS)
            || !attention_label_ok(&item.title, MAX_TITLE_CHARS)
        {
            out.malformed_items += 1;
            if item.urgency == Urgency::Critical {
                out.malformed_critical += 1;
            }
            continue;
        }
        if !seen_ids.insert(item.id) {
            out.duplicate_ids += 1;
            continue;
        }
        well_formed += 1;
        if let Some(count) = per_app.get_mut(item.app.trim()) {
            *count += 1;
        } else if per_app.len() < MAX_ATTENTION_DISTINCT_APPS {
            per_app.insert(item.app.trim(), 1);
        } else {
            out.distinct_apps_capped = true;
            out.untracked_app_items += 1;
        }
        if item.transient {
            out.transient_items += 1;
        }
        if let Some(exp_ms) = item.expires_at_ms {
            if exp_ms <= now_unix.saturating_mul(1_000) {
                out.expired_items += 1;
            }
        }
        if item.read {
            out.read += 1;
            continue;
        }
        out.unread += 1;
        match item.urgency {
            Urgency::Low => out.unread_low += 1,
            Urgency::Normal => out.unread_normal += 1,
            Urgency::Critical => out.unread_critical += 1,
        }
        let age = now_unix.saturating_sub(item.created_unix);
        if age < -MAX_FUTURE_SKEW_SECS {
            out.future_dated += 1;
        } else if age < 3_600 {
            out.unread_under_hour += 1;
        } else if age < 86_400 {
            out.unread_hours_to_day += 1;
        } else {
            out.unread_over_day += 1;
        }
        if (0..=ATTENTION_BURST_WINDOW_SECS).contains(&age) {
            out.burst_window_unread += 1;
        }
    }
    out.distinct_apps = per_app.len();
    out.largest_app_items = per_app.values().copied().max().unwrap_or(0);
    out.burst = out.burst_window_unread >= ATTENTION_BURST_MIN;
    out.single_app_flood = out.largest_app_items >= ATTENTION_BURST_MIN
        && out.largest_app_items.saturating_mul(2) >= well_formed;
    out.tier = if out.unread_critical > 0 || out.malformed_critical > 0 {
        AttentionTier::Urgent
    } else if out.burst
        || out.single_app_flood
        || out.unread_over_day > 0
        || out.malformed_items > 0
        || out.omitted_items > 0
    {
        AttentionTier::Elevated
    } else if out.unread > 0 {
        AttentionTier::Routine
    } else {
        AttentionTier::None
    };
    out
}

#[cfg(test)]
mod attention_digest_tests {
    use super::*;

    fn n(id: u64, app: &str, urgency: Urgency, created: i64, read: bool) -> Notification {
        let mut item = Notification::new(id, app, "title", "body", urgency, created);
        item.read = read;
        item
    }

    #[test]
    fn attention_benign_exact_counts_and_tier() {
        let now = 1_000_000;
        let items = vec![
            n(1, "mail", Urgency::Normal, now - 60, false),
            n(2, "mail", Urgency::Low, now - 7_200, false),
            n(3, "chat", Urgency::Normal, now - 90_000, false),
            n(4, "chat", Urgency::Critical, now - 60, true),
            n(2, "mail", Urgency::Normal, now - 60, false),
        ];
        let a = plan_digest_attention(&items, now);
        assert_eq!(a.scanned, 5);
        assert_eq!(a.omitted_items, 0);
        assert_eq!(a.duplicate_ids, 1);
        assert_eq!(a.unread, 3);
        assert_eq!(a.read, 1);
        assert_eq!(a.unread_low, 1);
        assert_eq!(a.unread_normal, 2);
        assert_eq!(a.unread_critical, 0);
        assert_eq!(a.unread_under_hour, 1);
        assert_eq!(a.unread_hours_to_day, 1);
        assert_eq!(a.unread_over_day, 1);
        assert_eq!(a.distinct_apps, 2);
        assert_eq!(a.largest_app_items, 2);
        assert!(!a.burst);
        assert!(!a.single_app_flood);
        // Stale unread elevates even without a critical.
        assert_eq!(a.tier, AttentionTier::Elevated);

        let urgent = plan_digest_attention(&[n(9, "mail", Urgency::Critical, now, false)], now);
        assert_eq!(urgent.tier, AttentionTier::Urgent);
        assert_eq!(plan_digest_attention(&[], now).tier, AttentionTier::None);
    }

    #[test]
    fn attention_forged_oversized_burst_and_malformed_critical() {
        let now = 2_000_000;
        let mut items: Vec<Notification> = (0..MAX_ITEMS + 10)
            .map(|i| {
                n(
                    i as u64,
                    &format!("app{}", i % (MAX_ATTENTION_DISTINCT_APPS + 5)),
                    Urgency::Normal,
                    now - 30,
                    false,
                )
            })
            .collect();
        items[0] = n(9_999_001, "  ", Urgency::Critical, now, false);
        items[1] = n(
            9_999_002,
            &"x".repeat(MAX_APP_CHARS * 8),
            Urgency::Normal,
            now,
            false,
        );
        let a = plan_digest_attention(&items, now);
        assert_eq!(a.scanned, MAX_ITEMS);
        assert_eq!(a.omitted_items, 10);
        assert_eq!(a.malformed_items, 2);
        assert_eq!(a.malformed_critical, 1);
        assert_eq!(a.distinct_apps, MAX_ATTENTION_DISTINCT_APPS);
        assert!(a.distinct_apps_capped);
        assert!(a.untracked_app_items > 0);
        assert!(a.burst);
        // A malformed critical cannot hide below urgent.
        assert_eq!(a.tier, AttentionTier::Urgent);
    }

    #[test]
    fn attention_never_echoes_sensitive_text() {
        let marker = "sensitive-marker-9b1c";
        let mut item = n(1, marker, Urgency::Normal, 100, false);
        item.title = marker.into();
        item.body = marker.into();
        item.category = marker.into();
        item.sender = marker.into();
        let a = plan_digest_attention(&[item], 200);
        assert!(!format!("{a:?}").contains(marker));
        assert!(!a.summary().contains(marker));
        assert_eq!(a.unread, 1);
    }
}

// ------------------------------------------------------------------
// Policy coverage digest and plan release audit (additive model
// depth). Both are counts-only: schedule ids, app names, and
// item titles are never copied out, so either report is safe to
// log or render on a panel verbatim. Neither mutates a policy
// or a plan, shows a banner, nor arms a timer.

/// Counts-only coverage report over a [`DigestPolicy`]: which
/// weekdays have an enabled release, how often releases fire,
/// and how the per-app rules break down. At most
/// [`MAX_SCHEDULES`] schedules and [`MAX_APP_RULES`] rules are
/// scanned; anything past those caps is reported as omitted
/// rather than scanned, so a forged policy cannot make this
/// walk an unbounded vector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DigestCoverage {
    pub enabled: bool,
    pub critical_bypass: bool,
    pub include_read: bool,
    pub schedules_considered: usize,
    pub schedules_omitted: usize,
    pub enabled_schedules: usize,
    pub disabled_schedules: usize,
    /// Schedules whose minute is not a time of day or whose
    /// weekday mask selects no day / bits outside Mon..Sun.
    /// Counted whether enabled or not; excluded from the
    /// coverage fields below.
    pub invalid_schedules: usize,
    /// Enabled, valid schedules duplicating an earlier enabled
    /// valid schedule's (minute, mask) release slot.
    pub duplicate_release_slots: usize,
    /// Union of weekday masks (Mon = bit 0) over enabled,
    /// valid schedules.
    pub covered_weekday_mask: u8,
    /// Weekdays with no enabled, valid release (0..=7).
    pub uncovered_weekdays: usize,
    /// Releases per week: sum of selected weekdays over
    /// enabled, valid, non-duplicate-slot schedules.
    pub releases_per_week: usize,
    /// Earliest / latest enabled, valid release minute of
    /// day (0..=1439), when any exists.
    pub earliest_release_minute: Option<u16>,
    pub latest_release_minute: Option<u16>,
    pub app_rules_considered: usize,
    pub app_rules_omitted: usize,
    pub immediate_rules: usize,
    pub digest_rules: usize,
    pub exclude_rules: usize,
    /// Rules whose app duplicates an earlier rule's app under
    /// ASCII case folding (the planner's first-wins rule).
    pub duplicate_app_rules: usize,
    /// Rules with a blank or over-cap app label.
    pub invalid_app_rules: usize,
}

impl DigestCoverage {
    /// One-line counts-only summary; echoes no input text.
    pub fn summary(&self) -> String {
        format!(
            "digest coverage: {} release(s)/week over {} weekday(s), \
             {} app rule(s), {} invalid schedule(s)",
            self.releases_per_week,
            7usize.saturating_sub(self.uncovered_weekdays),
            self.app_rules_considered,
            self.invalid_schedules,
        )
    }
}

/// Build the coverage report for `policy`. Pure planning: it
/// validates nothing into existence and repairs nothing — an
/// invalid schedule is counted and left out of coverage, never
/// normalised into a release.
pub fn plan_digest_coverage(policy: &DigestPolicy) -> DigestCoverage {
    let mut out = DigestCoverage {
        enabled: policy.enabled,
        critical_bypass: policy.critical_bypass,
        include_read: policy.include_read,
        schedules_considered: policy.schedules.len().min(MAX_SCHEDULES),
        schedules_omitted: policy.schedules.len().saturating_sub(MAX_SCHEDULES),
        app_rules_considered: policy.app_rules.len().min(MAX_APP_RULES),
        app_rules_omitted: policy.app_rules.len().saturating_sub(MAX_APP_RULES),
        uncovered_weekdays: 7,
        ..DigestCoverage::default()
    };
    // Bounded by MAX_SCHEDULES, so a linear slot scan is fine
    // and allocates nothing.
    let mut seen_slots: [(u16, u8); MAX_SCHEDULES] = [(0, 0); MAX_SCHEDULES];
    let mut seen_slot_count = 0usize;
    for schedule in policy.schedules.iter().take(MAX_SCHEDULES) {
        let valid = schedule.minute_of_day < 1_440
            && schedule.weekday_mask != 0
            && schedule.weekday_mask & !0b0111_1111 == 0;
        if !valid {
            out.invalid_schedules += 1;
        }
        if schedule.enabled {
            out.enabled_schedules += 1;
        } else {
            out.disabled_schedules += 1;
        }
        if !valid || !schedule.enabled {
            continue;
        }
        let slot = (schedule.minute_of_day, schedule.weekday_mask);
        if seen_slots[..seen_slot_count].contains(&slot) {
            out.duplicate_release_slots += 1;
            continue;
        }
        if seen_slot_count < MAX_SCHEDULES {
            seen_slots[seen_slot_count] = slot;
            seen_slot_count += 1;
        }
        out.covered_weekday_mask |= schedule.weekday_mask;
        out.releases_per_week += schedule.weekday_mask.count_ones() as usize;
        out.earliest_release_minute = Some(
            out.earliest_release_minute
                .map_or(schedule.minute_of_day, |m| m.min(schedule.minute_of_day)),
        );
        out.latest_release_minute = Some(
            out.latest_release_minute
                .map_or(schedule.minute_of_day, |m| m.max(schedule.minute_of_day)),
        );
    }
    out.uncovered_weekdays = 7 - out.covered_weekday_mask.count_ones() as usize;
    // Duplicate detection over at most MAX_APP_RULES labels:
    // keep folded copies of valid labels only, first wins.
    let mut seen_apps: Vec<String> = Vec::new();
    for rule in policy.app_rules.iter().take(MAX_APP_RULES) {
        match rule.mode {
            AppDigestMode::Immediate => out.immediate_rules += 1,
            AppDigestMode::Digest => out.digest_rules += 1,
            AppDigestMode::Exclude => out.exclude_rules += 1,
        }
        if !attention_label_ok(&rule.app, MAX_APP_CHARS) {
            out.invalid_app_rules += 1;
            continue;
        }
        let folded = rule.app.trim().to_ascii_lowercase();
        if seen_apps.contains(&folded) {
            out.duplicate_app_rules += 1;
        } else {
            seen_apps.push(folded);
        }
    }
    out
}

/// Most sections one release audit scans.
pub const MAX_AUDIT_SECTIONS: usize = 256;
/// Most digest items / held items one release audit scans.
pub const MAX_AUDIT_ITEMS: usize = 4_096;
/// Most exclusion rows one release audit scans.
pub const MAX_AUDIT_EXCLUSION_ROWS: usize = 64;

/// What a host should do with a [`DigestPlan`], worst first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DigestReleaseReadiness {
    /// Invalid policy: present nothing from the digest path;
    /// only critical bypass items in `deliver_now` may go out.
    InvalidPolicy,
    /// Critical items are being held (bypass off): surface
    /// that before anything else in the plan.
    CriticalHeld,
    /// A digest is due and has sections to present.
    ReadyToPresent,
    /// A digest is due but composed no sections.
    DueButEmpty,
    /// Nothing due; items are held for a later release.
    HeldForLater,
    /// Nothing due, nothing held: deliver-now items only, or
    /// a completely quiet plan.
    #[default]
    NothingDue,
}

impl DigestReleaseReadiness {
    pub fn id(self) -> &'static str {
        match self {
            DigestReleaseReadiness::InvalidPolicy => "invalid-policy",
            DigestReleaseReadiness::CriticalHeld => "critical-held",
            DigestReleaseReadiness::ReadyToPresent => "ready-to-present",
            DigestReleaseReadiness::DueButEmpty => "due-but-empty",
            DigestReleaseReadiness::HeldForLater => "held-for-later",
            DigestReleaseReadiness::NothingDue => "nothing-due",
        }
    }
}

/// Counts-only audit of a [`DigestPlan`], including forged-plan
/// inconsistencies a host should not silently act on (sections
/// composed while not due, held items with no release time).
/// Scans are bounded; unscanned rows are reported as omitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DigestReleaseAudit {
    pub readiness: DigestReleaseReadiness,
    pub valid: bool,
    pub due_now: bool,
    pub error_count: usize,
    pub sections_considered: usize,
    pub sections_omitted: usize,
    /// Digest rows scanned across considered sections.
    pub digest_items: usize,
    /// Rows past the item scan bound, counted by length only.
    pub digest_items_omitted: usize,
    /// Collapsed repeats folded into scanned rows, saturating.
    pub collapsed_repeats: usize,
    /// Per-app cap overflow over considered sections,
    /// saturating.
    pub section_overflow: usize,
    pub deliver_now: usize,
    pub held_considered: usize,
    pub held_omitted: usize,
    /// Held items with no scheduled release time.
    pub held_without_release: usize,
    /// Soonest held release, seconds from plan time.
    pub soonest_held_release_in_secs: Option<i64>,
    pub excluded_total: usize,
    pub exclusion_rows_omitted: usize,
    pub truncated_input: usize,
    pub critical_held: usize,
    /// Sections exist although the plan is not due: a forged
    /// or stale plan a host must not present as a digest.
    pub sections_without_due: bool,
    pub next_release_in_secs: Option<i64>,
}

impl DigestReleaseAudit {
    /// One-line counts-only summary; echoes no input text.
    pub fn summary(&self) -> String {
        format!(
            "digest release audit ({}): {} item(s) in {} section(s), \
             {} held, {} to deliver now, {} excluded",
            self.readiness.id(),
            self.digest_items,
            self.sections_considered,
            self.held_considered,
            self.deliver_now,
            self.excluded_total,
        )
    }
}

/// Audit `plan` for release readiness. Pure and read-only:
/// app names and titles inside sections/held rows are never
/// read, only counts and release times.
pub fn plan_digest_release_audit(plan: &DigestPlan) -> DigestReleaseAudit {
    let mut out = DigestReleaseAudit {
        valid: plan.valid,
        due_now: plan.due_now,
        error_count: plan.errors.len(),
        sections_considered: plan.sections.len().min(MAX_AUDIT_SECTIONS),
        sections_omitted: plan.sections.len().saturating_sub(MAX_AUDIT_SECTIONS),
        deliver_now: plan.deliver_now.len(),
        held_considered: plan.held.len().min(MAX_AUDIT_ITEMS),
        held_omitted: plan.held.len().saturating_sub(MAX_AUDIT_ITEMS),
        truncated_input: plan.truncated_input,
        critical_held: plan.critical_held,
        sections_without_due: !plan.due_now && !plan.sections.is_empty(),
        next_release_in_secs: plan.next_release_in_secs,
        ..DigestReleaseAudit::default()
    };
    let mut item_budget = MAX_AUDIT_ITEMS;
    for section in plan.sections.iter().take(MAX_AUDIT_SECTIONS) {
        out.section_overflow = out.section_overflow.saturating_add(section.overflow);
        let scan = section.items.len().min(item_budget);
        out.digest_items_omitted = out
            .digest_items_omitted
            .saturating_add(section.items.len() - scan);
        item_budget -= scan;
        for item in section.items.iter().take(scan) {
            out.digest_items += 1;
            out.collapsed_repeats = out.collapsed_repeats.saturating_add(item.repeats);
        }
    }
    for held in plan.held.iter().take(MAX_AUDIT_ITEMS) {
        match held.release_in_secs {
            Some(secs) => {
                out.soonest_held_release_in_secs = Some(
                    out.soonest_held_release_in_secs
                        .map_or(secs, |m| m.min(secs)),
                );
            }
            None => out.held_without_release += 1,
        }
    }
    out.exclusion_rows_omitted = plan.excluded.len().saturating_sub(MAX_AUDIT_EXCLUSION_ROWS);
    for (_, count) in plan.excluded.iter().take(MAX_AUDIT_EXCLUSION_ROWS) {
        out.excluded_total = out.excluded_total.saturating_add(*count);
    }
    out.readiness = if !plan.valid {
        DigestReleaseReadiness::InvalidPolicy
    } else if plan.critical_held > 0 {
        DigestReleaseReadiness::CriticalHeld
    } else if plan.due_now && !plan.sections.is_empty() {
        DigestReleaseReadiness::ReadyToPresent
    } else if plan.due_now {
        DigestReleaseReadiness::DueButEmpty
    } else if !plan.held.is_empty() {
        DigestReleaseReadiness::HeldForLater
    } else {
        DigestReleaseReadiness::NothingDue
    };
    out
}

#[cfg(test)]
mod coverage_audit_tests {
    use super::*;

    fn schedule(id: &str, minute: u16, mask: u8, enabled: bool) -> DigestSchedule {
        DigestSchedule {
            id: id.into(),
            minute_of_day: minute,
            weekday_mask: mask,
            enabled,
        }
    }

    #[test]
    fn coverage_counts_releases_weekdays_and_rules() {
        let mut policy = DigestPolicy::default();
        // Default: weekday mornings + daily evenings.
        policy.app_rules = vec![
            AppDigestRule {
                app: "Mail".into(),
                mode: AppDigestMode::Immediate,
            },
            AppDigestRule {
                app: "mail".into(),
                mode: AppDigestMode::Digest,
            },
            AppDigestRule {
                app: "  ".into(),
                mode: AppDigestMode::Exclude,
            },
            AppDigestRule {
                app: "chat".into(),
                mode: AppDigestMode::Exclude,
            },
        ];
        let coverage = plan_digest_coverage(&policy);
        assert!(coverage.enabled);
        assert!(coverage.critical_bypass);
        assert_eq!(coverage.schedules_considered, 2);
        assert_eq!(coverage.enabled_schedules, 2);
        assert_eq!(coverage.invalid_schedules, 0);
        assert_eq!(coverage.covered_weekday_mask, 0b0111_1111);
        assert_eq!(coverage.uncovered_weekdays, 0);
        assert_eq!(coverage.releases_per_week, 5 + 7);
        assert_eq!(coverage.earliest_release_minute, Some(8 * 60));
        assert_eq!(coverage.latest_release_minute, Some(18 * 60));
        assert_eq!(coverage.immediate_rules, 1);
        assert_eq!(coverage.digest_rules, 1);
        assert_eq!(coverage.exclude_rules, 2);
        assert_eq!(coverage.duplicate_app_rules, 1);
        assert_eq!(coverage.invalid_app_rules, 1);
        assert!(!coverage.summary().contains("Mail"));
    }

    #[test]
    fn coverage_invalid_disabled_and_duplicate_slots() {
        let policy = DigestPolicy {
            schedules: vec![
                schedule("a", 480, 0b000_0001, true),
                schedule("b", 480, 0b000_0001, true), // duplicate slot
                schedule("c", 1_440, 0b000_0010, true), // invalid minute
                schedule("d", 600, 0, true),          // invalid mask
                schedule("e", 600, 0b1000_0000, true), // mask bit outside
                schedule("f", 700, 0b000_0100, false), // disabled
            ],
            ..DigestPolicy::default()
        };
        let coverage = plan_digest_coverage(&policy);
        assert_eq!(coverage.enabled_schedules, 5);
        assert_eq!(coverage.disabled_schedules, 1);
        assert_eq!(coverage.invalid_schedules, 3);
        assert_eq!(coverage.duplicate_release_slots, 1);
        // Only schedule "a" contributes coverage.
        assert_eq!(coverage.covered_weekday_mask, 0b000_0001);
        assert_eq!(coverage.uncovered_weekdays, 6);
        assert_eq!(coverage.releases_per_week, 1);
        assert_eq!(coverage.earliest_release_minute, Some(480));
        assert_eq!(coverage.latest_release_minute, Some(480));
    }

    #[test]
    fn coverage_caps_forged_policy_vectors() {
        let policy = DigestPolicy {
            schedules: (0..MAX_SCHEDULES + 4)
                .map(|i| schedule("s", (i * 60) as u16, 0b000_0001, true))
                .collect(),
            app_rules: (0..MAX_APP_RULES + 2)
                .map(|i| AppDigestRule {
                    app: format!("app{i}"),
                    mode: AppDigestMode::Digest,
                })
                .collect(),
            ..DigestPolicy::default()
        };
        let coverage = plan_digest_coverage(&policy);
        assert_eq!(coverage.schedules_considered, MAX_SCHEDULES);
        assert_eq!(coverage.schedules_omitted, 4);
        assert_eq!(coverage.app_rules_considered, MAX_APP_RULES);
        assert_eq!(coverage.app_rules_omitted, 2);
        assert_eq!(coverage.digest_rules, MAX_APP_RULES);
    }

    fn item(id: u64, repeats: usize) -> DigestItem {
        DigestItem {
            id,
            app: "secret-app".into(),
            title: "secret-title".into(),
            urgency: Urgency::Normal,
            created_unix: 0,
            repeats,
        }
    }

    #[test]
    fn audit_readiness_counts_and_no_echo() {
        let plan = DigestPlan {
            valid: true,
            due_now: true,
            sections: vec![
                DigestSection {
                    app: "secret-app".into(),
                    items: vec![item(1, 2), item(2, 0)],
                    overflow: 3,
                },
                DigestSection {
                    app: "other".into(),
                    items: vec![item(3, 1)],
                    overflow: 0,
                },
            ],
            deliver_now: vec![9],
            held: vec![
                HeldItem {
                    id: 4,
                    app: "secret-app".into(),
                    release_in_secs: Some(3_600),
                },
                HeldItem {
                    id: 5,
                    app: "other".into(),
                    release_in_secs: None,
                },
            ],
            excluded: vec![(ExcludeReason::Read, 2), (ExcludeReason::OverCap, 1)],
            truncated_input: 7,
            ..DigestPlan::default()
        };
        let audit = plan_digest_release_audit(&plan);
        assert_eq!(audit.readiness, DigestReleaseReadiness::ReadyToPresent);
        assert_eq!(audit.digest_items, 3);
        assert_eq!(audit.collapsed_repeats, 3);
        assert_eq!(audit.section_overflow, 3);
        assert_eq!(audit.deliver_now, 1);
        assert_eq!(audit.held_considered, 2);
        assert_eq!(audit.held_without_release, 1);
        assert_eq!(audit.soonest_held_release_in_secs, Some(3_600));
        assert_eq!(audit.excluded_total, 3);
        assert_eq!(audit.truncated_input, 7);
        assert!(!audit.sections_without_due);
        let text = format!("{audit:?} {}", audit.summary());
        assert!(!text.contains("secret"));
    }

    #[test]
    fn audit_readiness_priority_and_forged_plan_flags() {
        // Invalid beats critical-held; critical-held beats due.
        let invalid = DigestPlan {
            valid: false,
            errors: vec!["bad".into()],
            critical_held: 1,
            due_now: true,
            ..DigestPlan::default()
        };
        let audit = plan_digest_release_audit(&invalid);
        assert_eq!(audit.readiness, DigestReleaseReadiness::InvalidPolicy);
        assert_eq!(audit.error_count, 1);

        let critical = DigestPlan {
            valid: true,
            due_now: true,
            critical_held: 2,
            sections: vec![DigestSection {
                app: "a".into(),
                items: vec![item(1, 0)],
                overflow: 0,
            }],
            ..DigestPlan::default()
        };
        assert_eq!(
            plan_digest_release_audit(&critical).readiness,
            DigestReleaseReadiness::CriticalHeld
        );

        let due_empty = DigestPlan {
            valid: true,
            due_now: true,
            ..DigestPlan::default()
        };
        assert_eq!(
            plan_digest_release_audit(&due_empty).readiness,
            DigestReleaseReadiness::DueButEmpty
        );

        // Sections composed while not due are flagged, and the
        // plan still reads as held-for-later, never presentable.
        let forged = DigestPlan {
            valid: true,
            due_now: false,
            sections: vec![DigestSection {
                app: "a".into(),
                items: vec![item(1, 0)],
                overflow: 0,
            }],
            held: vec![HeldItem {
                id: 2,
                app: "a".into(),
                release_in_secs: Some(60),
            }],
            next_release_in_secs: Some(60),
            ..DigestPlan::default()
        };
        let audit = plan_digest_release_audit(&forged);
        assert!(audit.sections_without_due);
        assert_eq!(audit.readiness, DigestReleaseReadiness::HeldForLater);
        assert_eq!(audit.next_release_in_secs, Some(60));

        let quiet = DigestPlan {
            valid: true,
            ..DigestPlan::default()
        };
        assert_eq!(
            plan_digest_release_audit(&quiet).readiness,
            DigestReleaseReadiness::NothingDue
        );
    }

    #[test]
    fn audit_bounds_forged_vectors_and_saturates() {
        let plan = DigestPlan {
            valid: true,
            due_now: true,
            sections: (0..MAX_AUDIT_SECTIONS + 1)
                .map(|_| DigestSection {
                    app: "a".into(),
                    items: vec![item(1, usize::MAX)],
                    overflow: usize::MAX,
                })
                .collect(),
            held: (0..MAX_AUDIT_ITEMS + 5)
                .map(|i| HeldItem {
                    id: i as u64,
                    app: "a".into(),
                    release_in_secs: Some(-(i as i64)),
                })
                .collect(),
            excluded: (0..MAX_AUDIT_EXCLUSION_ROWS + 1)
                .map(|_| (ExcludeReason::Read, usize::MAX))
                .collect(),
            ..DigestPlan::default()
        };
        let audit = plan_digest_release_audit(&plan);
        assert_eq!(audit.sections_considered, MAX_AUDIT_SECTIONS);
        assert_eq!(audit.sections_omitted, 1);
        assert_eq!(audit.digest_items, MAX_AUDIT_SECTIONS);
        assert_eq!(audit.collapsed_repeats, usize::MAX);
        assert_eq!(audit.section_overflow, usize::MAX);
        assert_eq!(audit.held_considered, MAX_AUDIT_ITEMS);
        assert_eq!(audit.held_omitted, 5);
        assert_eq!(
            audit.soonest_held_release_in_secs,
            Some(-((MAX_AUDIT_ITEMS - 1) as i64))
        );
        assert_eq!(audit.exclusion_rows_omitted, 1);
        assert_eq!(audit.excluded_total, usize::MAX);
    }
}
