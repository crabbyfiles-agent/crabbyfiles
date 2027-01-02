//! Settings complete-OS depth: Task Scheduler model.
//!
//! The classic `taskschd.msc` surface as a pure model: named
//! tasks, each a program + fixed argv (never a shell string),
//! a trigger (daily / weekly / monthly / interval / at logon /
//! at boot), an enabled flag, and a missed-run policy. The
//! model computes next-run times with its own civil-date math
//! (proleptic Gregorian, local naive time — timezone/DST
//! application is the integrator's job and is stated as such),
//! decides which tasks are due, and serializes to bounded text.
//! Nothing here executes anything: a due task is a *plan* the
//! integrator runs through the normal confirmation path.

pub const MAX_TASKS: usize = 256;
pub const MAX_ARGS: usize = 32;
pub const MAX_ARG_LEN: usize = 512;
pub const MAX_TEXT_BYTES: usize = 128 * 1024;

// ------------------------------------------------------------ civil time

/// Naive local date-time, minute resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime {
    pub year: i32,
    pub month: u32, // 1..=12
    pub day: u32,   // 1..=31
    pub hour: u32,  // 0..=23
    pub min: u32,   // 0..=59
}

/// Days from civil date (Howard Hinnant's algorithm), epoch
/// 1970-01-01 = 0.
pub fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    // i64 throughout with saturating ops: extreme years
    // (i32::MIN with m <= 2) must not overflow-panic in debug
    // or wrap in release.
    let y = i64::from(y) - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((m % 12 + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(146097)
        .saturating_add(doe)
        .saturating_sub(719468)
}

pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z.saturating_add(719468);
    let era = if z >= 0 { z } else { z.saturating_sub(146096) } / 146097;
    let doe = z.saturating_sub(era.saturating_mul(146097));
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1).clamp(1, 31) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 }.clamp(1, 12) as u32;
    let year = y
        .saturating_add(if m <= 2 { 1 } else { 0 })
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    (year, m, d)
}

pub fn is_leap(year: i32) -> bool {
    foundation::time::days_in_month(i64::from(year), 2) == 29
}

pub fn days_in_month(year: i32, month: u32) -> u32 {
    foundation::time::days_in_month(i64::from(year), month)
}

/// Weekday 0 = Sunday .. 6 = Saturday. 1970-01-01 was Thursday.
pub fn weekday_of_days(days: i64) -> u32 {
    days.saturating_add(4).rem_euclid(7) as u32
}

impl DateTime {
    pub fn new(year: i32, month: u32, day: u32, hour: u32, min: u32) -> Option<DateTime> {
        if !(1..=12).contains(&month)
            || day < 1
            || day > days_in_month(year, month)
            || hour > 23
            || min > 59
        {
            return None;
        }
        Some(DateTime {
            year,
            month,
            day,
            hour,
            min,
        })
    }

    /// Struct-literal dates can bypass `new`; consumers that
    /// schedule from a date must check it is a real one.
    pub fn is_valid(self) -> bool {
        DateTime::new(self.year, self.month, self.day, self.hour, self.min) == Some(self)
    }

    pub fn to_minutes(self) -> i64 {
        days_from_civil(self.year, self.month, self.day)
            .saturating_mul(1440)
            .saturating_add(i64::from(self.hour).saturating_mul(60))
            .saturating_add(i64::from(self.min))
    }

    pub fn from_minutes(minutes: i64) -> DateTime {
        let days = minutes.div_euclid(1440);
        let rem = minutes.rem_euclid(1440);
        let (year, month, day) = civil_from_days(days);
        DateTime {
            year,
            month,
            day,
            hour: (rem / 60) as u32,
            min: (rem % 60) as u32,
        }
    }

    pub fn add_minutes(self, delta: i64) -> DateTime {
        DateTime::from_minutes(self.to_minutes().saturating_add(delta))
    }

    pub fn weekday(self) -> u32 {
        weekday_of_days(days_from_civil(self.year, self.month, self.day))
    }

    fn at(self, hour: u32, min: u32) -> DateTime {
        DateTime { hour, min, ..self }
    }

    fn add_days(self, days: i64) -> DateTime {
        DateTime::from_minutes(self.to_minutes().saturating_add(days.saturating_mul(1440)))
    }
}

impl std::fmt::Display for DateTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.min
        )
    }
}

// ------------------------------------------------------------ triggers

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    Daily {
        hour: u32,
        min: u32,
    },
    /// Bitmask of weekdays, bit 0 = Sunday.
    Weekly {
        days: u8,
        hour: u32,
        min: u32,
    },
    /// Day-of-month, clamped to the month's last day.
    Monthly {
        day: u32,
        hour: u32,
        min: u32,
    },
    /// Every `minutes` from `anchor` (anchor itself is a run).
    Interval {
        minutes: u32,
        anchor: DateTime,
    },
    AtLogon,
    AtBoot,
}

impl Trigger {
    pub fn validate(&self) -> Result<(), SchedulerError> {
        let bad_time = |h: u32, m: u32| h > 23 || m > 59;
        match *self {
            Trigger::Daily { hour, min } if bad_time(hour, min) => Err(
                SchedulerError::InvalidTrigger("daily time out of range".into()),
            ),
            Trigger::Weekly { days, hour, min } => {
                if days == 0 || days & !0x7f != 0 {
                    Err(SchedulerError::InvalidTrigger(
                        "weekly trigger needs at least one weekday".into(),
                    ))
                } else if bad_time(hour, min) {
                    Err(SchedulerError::InvalidTrigger(
                        "weekly time out of range".into(),
                    ))
                } else {
                    Ok(())
                }
            }
            Trigger::Monthly { day, hour, min } => {
                if !(1..=31).contains(&day) {
                    Err(SchedulerError::InvalidTrigger(
                        "monthly day must be 1..=31".into(),
                    ))
                } else if bad_time(hour, min) {
                    Err(SchedulerError::InvalidTrigger(
                        "monthly time out of range".into(),
                    ))
                } else {
                    Ok(())
                }
            }
            Trigger::Interval { minutes, anchor } => {
                if !anchor.is_valid() {
                    Err(SchedulerError::InvalidTrigger(
                        "interval anchor is not a real date".into(),
                    ))
                } else if minutes == 0 || minutes > 60 * 24 * 366 {
                    Err(SchedulerError::InvalidTrigger(
                        "interval must be 1 minute to 1 year".into(),
                    ))
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }

    pub fn describe(&self) -> String {
        match *self {
            Trigger::Daily { hour, min } => format!("Daily at {hour:02}:{min:02}"),
            Trigger::Weekly { days, hour, min } => {
                const NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
                let list: Vec<&str> = (0..7)
                    .filter(|d| days & (1 << d) != 0)
                    .map(|d| NAMES[d])
                    .collect();
                format!("Weekly {} at {hour:02}:{min:02}", list.join(", "))
            }
            Trigger::Monthly { day, hour, min } => {
                format!("Monthly on day {day} at {hour:02}:{min:02}")
            }
            Trigger::Interval { minutes, anchor } => {
                format!("Every {minutes} min from {anchor}")
            }
            Trigger::AtLogon => "At logon".into(),
            Trigger::AtBoot => "At boot".into(),
        }
    }

    /// First run strictly after `after`. `None` for event
    /// triggers (logon/boot), which have no clock schedule.
    pub fn next_run(&self, after: DateTime) -> Option<DateTime> {
        // A struct-literal trigger can bypass validate()
        // (Interval{minutes:0} would divide by zero below);
        // an invalid trigger simply has no next run.
        if self.validate().is_err() || !after.is_valid() {
            return None;
        }
        match *self {
            Trigger::Daily { hour, min } => {
                let today = after.at(hour, min);
                Some(if today > after {
                    today
                } else {
                    today.add_days(1)
                })
            }
            Trigger::Weekly { days, hour, min } => {
                for offset in 0..8 {
                    let cand = after.add_days(offset).at(hour, min);
                    if cand > after && days & (1 << cand.weekday()) != 0 {
                        return Some(cand);
                    }
                }
                None // unreachable for a validated mask
            }
            Trigger::Monthly { day, hour, min } => {
                let (mut y, mut m) = (after.year, after.month);
                for _ in 0..14 {
                    let clamped = day.min(days_in_month(y, m));
                    let cand = DateTime {
                        year: y,
                        month: m,
                        day: clamped,
                        hour,
                        min,
                    };
                    if cand > after {
                        return Some(cand);
                    }
                    m += 1;
                    if m > 12 {
                        m = 1;
                        y = y.checked_add(1)?;
                    }
                }
                None
            }
            Trigger::Interval { minutes, anchor } => {
                let step = i64::from(minutes);
                if step <= 0 {
                    return None;
                }
                let diff = after.to_minutes().saturating_sub(anchor.to_minutes());
                let k = if diff < 0 {
                    0
                } else {
                    (diff / step).saturating_add(1)
                };
                Some(anchor.add_minutes(k.saturating_mul(step)))
            }
            Trigger::AtLogon | Trigger::AtBoot => None,
        }
    }

    /// Most recent scheduled run at or before `now`, if any —
    /// the basis for missed-run detection.
    pub fn previous_run(&self, now: DateTime) -> Option<DateTime> {
        // Step back from just after `now` by searching forward
        // from a bounded lookback window per trigger kind.
        let lookback_min: i64 = match *self {
            Trigger::Daily { .. } => 2 * 1440,
            Trigger::Weekly { .. } => 8 * 1440,
            Trigger::Monthly { .. } => 62 * 1440,
            Trigger::Interval { minutes, .. } => minutes as i64 + 1,
            Trigger::AtLogon | Trigger::AtBoot => return None,
        };
        if self.validate().is_err() || !now.is_valid() {
            return None;
        }
        let mut cursor = now.add_minutes(-lookback_min);
        let mut last = None;
        // Bounded search: lookback/step already bounds this,
        // but never loop unboundedly on a hostile trigger.
        for _ in 0..10_000 {
            let Some(next) = self.next_run(cursor) else {
                break;
            };
            if next > now {
                break;
            }
            last = Some(next);
            cursor = next;
        }
        last
    }
}

// ------------------------------------------------------------ tasks

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissedPolicy {
    /// A run missed while the machine was off is dropped.
    Skip,
    /// Run once as soon as possible after a missed slot.
    RunOnce,
}

impl MissedPolicy {
    pub fn slug(self) -> &'static str {
        match self {
            MissedPolicy::Skip => "skip",
            MissedPolicy::RunOnce => "run-once",
        }
    }
    pub fn from_slug(s: &str) -> Option<MissedPolicy> {
        match s {
            "skip" => Some(MissedPolicy::Skip),
            "run-once" => Some(MissedPolicy::RunOnce),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Task {
    pub id: String,
    pub name: String,
    /// Bare program name or absolute path; never a shell string.
    pub program: String,
    pub args: Vec<String>,
    pub trigger: Trigger,
    pub enabled: bool,
    pub missed: MissedPolicy,
    pub last_run: Option<DateTime>,
    pub last_result: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchedulerError {
    InvalidId(String),
    InvalidName,
    InvalidProgram(String),
    TooManyArgs,
    ArgTooLong,
    InvalidTrigger(String),
    DuplicateId(String),
    NotFound(String),
    Full,
}

impl std::fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchedulerError::InvalidId(id) => write!(
                f,
                "invalid task id: {id:?}",
                id = crate::core::bounded_echo(&id)
            ),
            SchedulerError::InvalidName => write!(f, "task name must be 1..=80 visible chars"),
            SchedulerError::InvalidProgram(p) => write!(
                f,
                "invalid program: {p:?}",
                p = crate::core::bounded_echo(&p)
            ),
            SchedulerError::TooManyArgs => write!(f, "at most {MAX_ARGS} arguments"),
            SchedulerError::ArgTooLong => write!(f, "argument over {MAX_ARG_LEN} bytes"),
            SchedulerError::InvalidTrigger(why) => write!(f, "invalid trigger: {why}"),
            SchedulerError::DuplicateId(id) => write!(
                f,
                "task id already exists: {id:?}",
                id = crate::core::bounded_echo(&id)
            ),
            SchedulerError::NotFound(id) => write!(
                f,
                "no task with id {id:?}",
                id = crate::core::bounded_echo(&id)
            ),
            SchedulerError::Full => write!(f, "at most {MAX_TASKS} tasks"),
        }
    }
}
impl std::error::Error for SchedulerError {}

pub fn valid_task_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

/// Program must be a bare name or absolute path with no shell
/// metacharacters or whitespace — argv is passed directly.
pub fn valid_program(program: &str) -> bool {
    // Bare name or absolute path only: a relative path
    // (`./evil`, `bin/evil`) resolves against whatever cwd
    // the integrator happens to have, and a leading dash
    // reads as an option to anything that re-parses argv.
    !program.is_empty()
        && program.len() <= 512
        && !program.starts_with('-')
        && (program.starts_with('/') || !program.contains('/'))
        && !program.starts_with("//")
        && !program
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || ";|&$`\"'<>*?~#(){}\\:".contains(c))
        && !program.contains("..")
}

impl Task {
    pub fn validate(&self) -> Result<(), SchedulerError> {
        if !valid_task_id(&self.id) {
            return Err(SchedulerError::InvalidId(self.id.clone()));
        }
        let name = self.name.trim();
        if name.is_empty()
            || name.chars().count() > 80
            || name.chars().any(|c| {
                c.is_control()
                    || matches!(c,
                        '\u{00ad}' | '\u{061c}' | '\u{180e}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}'
                        | '\u{feff}' | '\u{fe00}'..='\u{fe0f}')
            })
        {
            return Err(SchedulerError::InvalidName);
        }
        if !valid_program(&self.program) {
            return Err(SchedulerError::InvalidProgram(self.program.clone()));
        }
        if self.args.len() > MAX_ARGS {
            return Err(SchedulerError::TooManyArgs);
        }
        if self
            .args
            .iter()
            .any(|a| a.len() > MAX_ARG_LEN || a.chars().any(|c| c.is_control()))
        {
            return Err(SchedulerError::ArgTooLong);
        }
        self.trigger.validate()
    }

    pub fn next_run(&self, after: DateTime) -> Option<DateTime> {
        if self.enabled {
            self.trigger.next_run(after)
        } else {
            None
        }
    }
}

/// Why a task is due at `now`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DueReason {
    /// A scheduled slot passed since the last recorded run and
    /// the policy is to catch up once.
    MissedSlot { slot: DateTime },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scheduler {
    pub tasks: Vec<Task>,
    /// Master switch; off = nothing is due.
    pub enabled: bool,
}

impl Scheduler {
    pub fn add(&mut self, task: Task) -> Result<(), SchedulerError> {
        task.validate()?;
        if self.tasks.iter().any(|t| t.id == task.id) {
            return Err(SchedulerError::DuplicateId(task.id.clone()));
        }
        if self.tasks.len() >= MAX_TASKS {
            return Err(SchedulerError::Full);
        }
        self.tasks.push(task);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Result<Task, SchedulerError> {
        match self.tasks.iter().position(|t| t.id == id) {
            Some(i) => {
                let removed = self.tasks.remove(i);
                // Consume forged duplicate twins too (proof23):
                // the enabled twin must not resurrect as due.
                self.tasks.retain(|t| t.id != id);
                Ok(removed)
            }
            None => Err(SchedulerError::NotFound(id.to_string())),
        }
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), SchedulerError> {
        // All copies (proof23): a forged twin must not keep
        // the old enabled state.
        let mut found = false;
        for t in self.tasks.iter_mut().filter(|t| t.id == id) {
            t.enabled = enabled;
            found = true;
        }
        if found {
            Ok(())
        } else {
            Err(SchedulerError::NotFound(id.to_string()))
        }
    }

    /// Record a completed run (integrator reports the result).
    pub fn record_run(
        &mut self,
        id: &str,
        when: DateTime,
        result: i32,
    ) -> Result<(), SchedulerError> {
        // An impossible time is not a run (proof20): it
        // suppressed due slots lexicographically and
        // round-tripped as a different real time.
        if !when.is_valid() {
            return Err(SchedulerError::InvalidTrigger(format!(
                "invalid run time {when:?}"
            )));
        }
        let mut found = false;
        for t in self.tasks.iter_mut().filter(|t| t.id == id) {
            t.last_run = Some(when);
            t.last_result = Some(result);
            found = true;
        }
        if found {
            Ok(())
        } else {
            Err(SchedulerError::NotFound(id.to_string()))
        }
    }

    /// Tasks whose most recent slot is after their last recorded
    /// run and whose policy catches up. `Skip` tasks are never
    /// due this way — their next slot is in the future by
    /// construction. Event triggers are due via
    /// [`Self::event_tasks`] instead.
    pub fn due_tasks(&self, now: DateTime) -> Vec<(&Task, DueReason)> {
        if !self.enabled {
            return Vec::new();
        }
        // Forged task lists bypass add(): invalid tasks are
        // never due, and a duplicate id's later copy cannot
        // shadow the first (e.g. re-enable a disabled task).
        // Hash set (chief1111): forged task lists bypass
        // the add() cap, so the Vec scan was quadratic.
        // Insert timing unchanged: an invalid first copy
        // still claims the id.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        self.tasks
            .iter()
            .filter(|t| {
                let first = seen.insert(t.id.as_str());
                first && t.validate().is_ok()
            })
            .filter(|t| t.enabled && t.missed == MissedPolicy::RunOnce)
            .filter_map(|t| {
                let slot = t.trigger.previous_run(now)?;
                // A future last_run is poison, not proof of a
                // run: it must not suppress due slots forever.
                let already_ran = t
                    .last_run
                    .map(|lr| lr.is_valid() && lr >= slot && lr <= now)
                    .unwrap_or(false);
                if already_ran {
                    None
                } else {
                    Some((t, DueReason::MissedSlot { slot }))
                }
            })
            .collect()
    }

    pub fn event_tasks(&self, trigger: Trigger) -> Vec<&Task> {
        if !self.enabled {
            return Vec::new();
        }
        // Hash set (chief1111): forged task lists bypass
        // the add() cap, so the Vec scan was quadratic.
        // Insert timing unchanged: an invalid first copy
        // still claims the id.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        self.tasks
            .iter()
            .filter(|t| {
                let first = seen.insert(t.id.as_str());
                first && t.validate().is_ok()
            })
            .filter(|t| t.enabled && t.trigger == trigger)
            .collect()
    }

    /// Soonest upcoming run across enabled clock tasks.
    pub fn next_upcoming(&self, after: DateTime) -> Option<(&Task, DateTime)> {
        if !self.enabled {
            return None;
        }
        // Hash set (chief1111): forged task lists bypass
        // the add() cap, so the Vec scan was quadratic.
        // Insert timing unchanged: an invalid first copy
        // still claims the id.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        self.tasks
            .iter()
            .filter(|t| {
                let first = seen.insert(t.id.as_str());
                first && t.validate().is_ok()
            })
            .filter_map(|t| t.next_run(after).map(|when| (t, when)))
            .min_by_key(|(_, when)| when.to_minutes())
    }

    // -------------------------------------------------- text form

    pub fn to_text(&self) -> String {
        let mut lines = vec![format!("scheduler.enabled={}", self.enabled)];
        // Forged lists must not inject lines or duplicate
        // ids into the file: write only valid tasks, first
        // copy of an id wins, capped like add().
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for t in self
            .tasks
            .iter()
            .filter(|t| {
                let first = seen.insert(t.id.as_str());
                first && t.validate().is_ok()
            })
            .take(MAX_TASKS)
        {
            lines.push(format!("task.{}.name={}", t.id, esc(&t.name)));
            lines.push(format!("task.{}.program={}", t.id, esc(&t.program)));
            for (i, a) in t.args.iter().enumerate() {
                lines.push(format!("task.{}.arg{i}={}", t.id, esc(a)));
            }
            lines.push(format!(
                "task.{}.trigger={}",
                t.id,
                trigger_to_text(t.trigger)
            ));
            lines.push(format!("task.{}.enabled={}", t.id, t.enabled));
            lines.push(format!("task.{}.missed={}", t.id, t.missed.slug()));
            if let Some(lr) = t.last_run {
                lines.push(format!("task.{}.last_run={}", t.id, lr.to_minutes()));
            }
            if let Some(rc) = t.last_result {
                lines.push(format!("task.{}.last_result={rc}", t.id));
            }
        }
        lines.join("\n")
    }

    /// Bounded parse; corrupt/invalid tasks are dropped and
    /// counted, never half-applied. Oversize text sets
    /// `oversize` (and counts as dropped) instead of silently
    /// yielding an empty, enabled scheduler.
    pub fn from_text(text: &str) -> ParsedScheduler {
        // Master switch defaults OFF when absent (proof18):
        // to_text always writes it, so a missing line is a
        // deleted/corrupt field, not consent to run tasks.
        let mut sched = Scheduler {
            tasks: Vec::new(),
            enabled: false,
        };
        let mut dropped = 0usize;
        if text.len() > MAX_TEXT_BYTES {
            return ParsedScheduler {
                scheduler: sched,
                dropped: 1,
                oversize: true,
            };
        }
        // Group fields by task id, preserving first-seen order.
        let mut seen_enabled = false;
        let mut order: Vec<String> = Vec::new();
        // Indexed grouping: the order scan per line and the
        // per-task field rescan were fields x tasks within
        // the parse budget. First-seen id order, first field
        // per name, and dropped counts are unchanged.
        let mut order_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut fields: Vec<(String, String, String)> = Vec::new();
        let mut field_count = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                dropped += 1;
                continue;
            };
            if key == "scheduler.enabled" {
                // First line wins like duplicate task fields:
                // an appended second line must not re-enable a
                // scheduler the file first disabled. Garbage
                // is counted, never guessed.
                if seen_enabled {
                    dropped += 1;
                } else {
                    seen_enabled = true;
                    match parse_bool(value.trim()) {
                        Some(b) => sched.enabled = b,
                        None => dropped += 1,
                    }
                }
                continue;
            }
            let Some(rest) = key.strip_prefix("task.") else {
                dropped += 1;
                continue;
            };
            let Some((id, field)) = rest.split_once('.') else {
                dropped += 1;
                continue;
            };
            // Parse budget: grouping is per-id scans, so cap
            // distinct ids and total fields well above any
            // legitimate file (256 tasks x 39 fields) instead
            // of letting 128 KiB of tiny lines go quadratic.
            if field_count >= 16_384 {
                dropped += 1;
                continue;
            }
            if !order_seen.contains(id) {
                if order.len() >= MAX_TASKS * 2 {
                    dropped += 1;
                    continue;
                }
                order_seen.insert(id.to_string());
                order.push(id.to_string());
            }
            field_count += 1;
            fields.push((id.to_string(), field.to_string(), unesc(value)));
        }
        let mut by_id: std::collections::HashMap<String, Vec<(String, String)>> =
            std::collections::HashMap::new();
        for (id, field, value) in fields {
            by_id.entry(id).or_default().push((field, value));
        }
        for id in order {
            let task_fields: &[(String, String)] =
                by_id.get(&id).map(|v| v.as_slice()).unwrap_or(&[]);
            let get = |field: &str| {
                task_fields
                    .iter()
                    .find(|(f, _)| f == field)
                    .map(|(_, v)| v.clone())
            };
            // Unknown or duplicated fields for this task are
            // corrupt lines, counted rather than ignored.
            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            let mut bad_arg_field = false;
            for (f, _) in task_fields {
                let known = matches!(
                    f.as_str(),
                    "name"
                        | "program"
                        | "trigger"
                        | "enabled"
                        | "missed"
                        | "last_run"
                        | "last_result"
                ) || f.strip_prefix("arg").is_some_and(|n| {
                    // Canonical arg{n} only (proof18):
                    // arg01/arg+1 were "known" but never
                    // assembled, silently changing argv.
                    n.parse::<usize>()
                        .is_ok_and(|v| v < MAX_ARGS && n == v.to_string())
                });
                if !known || seen.contains(f.as_str()) {
                    dropped += 1;
                }
                // Arg-shaped but non-canonical: the argv in
                // the file is not the argv we would run, so
                // the whole task drops (proof18).
                if f.starts_with("arg") && !known {
                    bad_arg_field = true;
                }
                seen.insert(f.as_str());
            }
            // Args must be contiguous arg0..argN; a gap means
            // the argv in the file is not the argv recorded.
            let mut args = Vec::new();
            let mut arg_gap = false;
            for i in 0..MAX_ARGS {
                match get(&format!("arg{i}")) {
                    Some(a) => {
                        if arg_gap {
                            break;
                        }
                        args.push(a);
                    }
                    None => arg_gap = true,
                }
            }
            let has_orphan_arg = (args.len()..MAX_ARGS).any(|i| get(&format!("arg{i}")).is_some());
            let task = (|| {
                if has_orphan_arg || bad_arg_field {
                    return None;
                }
                Some(Task {
                    id: id.clone(),
                    name: get("name")?,
                    program: get("program")?,
                    args,
                    trigger: trigger_from_text(&get("trigger")?)?,
                    // Present-but-garbage enabled/missed/
                    // last_run/last_result drops the task
                    // (counted) instead of guessing a default
                    // that could enable or misreport it.
                    // Missing enabled drops the task
                    // (proof18): deleting the line must not
                    // re-enable a disabled task.
                    enabled: parse_bool(&get("enabled")?)?,
                    missed: match get("missed") {
                        Some(v) => MissedPolicy::from_slug(&v)?,
                        None => MissedPolicy::Skip,
                    },
                    last_run: match get("last_run") {
                        Some(v) => Some(minutes_to_datetime(v.parse::<i64>().ok()?)?),
                        None => None,
                    },
                    last_result: match get("last_result") {
                        Some(v) => Some(v.parse::<i32>().ok()?),
                        None => None,
                    },
                })
            })();
            match task {
                Some(t) => {
                    if sched.add(t).is_err() {
                        dropped += 1;
                    }
                }
                None => dropped += 1,
            }
        }
        ParsedScheduler {
            scheduler: sched,
            dropped,
            oversize: false,
        }
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    foundation::text::parse_bool(s)
}

/// Minutes-since-epoch must land in a sane civil range
/// (years 1..=9999) so it round-trips through `to_minutes`
/// instead of saturating into a different instant.
fn minutes_to_datetime(minutes: i64) -> Option<DateTime> {
    const MIN_MINUTES: i64 = -719_162 * 1440; // 0001-01-01
    const MAX_MINUTES: i64 = 2_932_897 * 1440; // 10000-01-01
    if !(MIN_MINUTES..MAX_MINUTES).contains(&minutes) {
        return None;
    }
    Some(DateTime::from_minutes(minutes))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedScheduler {
    pub scheduler: Scheduler,
    pub dropped: usize,
    /// Text exceeded `MAX_TEXT_BYTES` and was refused whole.
    pub oversize: bool,
}

fn trigger_to_text(t: Trigger) -> String {
    match t {
        Trigger::Daily { hour, min } => format!("daily:{hour:02}:{min:02}"),
        Trigger::Weekly { days, hour, min } => format!("weekly:{days}:{hour:02}:{min:02}"),
        Trigger::Monthly { day, hour, min } => format!("monthly:{day}:{hour:02}:{min:02}"),
        Trigger::Interval { minutes, anchor } => {
            format!("interval:{minutes}:{}", anchor.to_minutes())
        }
        Trigger::AtLogon => "logon".into(),
        Trigger::AtBoot => "boot".into(),
    }
}

fn trigger_from_text(s: &str) -> Option<Trigger> {
    let parts: Vec<&str> = s.split(':').collect();
    let num = |i: usize| parts.get(i).and_then(|p| p.parse::<u32>().ok());
    // Exact arity: trailing fields are not our format and
    // must not be silently ignored (`logon:evil`).
    let t = match (parts.first().copied()?, parts.len()) {
        ("daily", 3) => Trigger::Daily {
            hour: num(1)?,
            min: num(2)?,
        },
        ("weekly", 4) => Trigger::Weekly {
            days: u8::try_from(num(1)?).ok()?,
            hour: num(2)?,
            min: num(3)?,
        },
        ("monthly", 4) => Trigger::Monthly {
            day: num(1)?,
            hour: num(2)?,
            min: num(3)?,
        },
        ("interval", 3) => Trigger::Interval {
            minutes: num(1)?,
            anchor: minutes_to_datetime(parts.get(2)?.parse::<i64>().ok()?)?,
        },
        ("logon", 1) => Trigger::AtLogon,
        ("boot", 1) => Trigger::AtBoot,
        _ => return None,
    };
    t.validate().ok()?;
    Some(t)
}

fn esc(s: &str) -> String {
    // Spaces escape too (proof26): the parser trims each line, so
    // a trailing-space argv/name silently mutated on reload.
    s.replace('%', "%25")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('\t', "%09")
        .replace('=', "%3D")
        .replace(' ', "%20")
}

fn unesc(s: &str) -> String {
    s.replace("%3D", "=")
        .replace("%20", " ")
        .replace("%09", "\t")
        .replace("%0D", "\r")
        .replace("%0A", "\n")
        .replace("%25", "%")
}

/// Page preferences + the task list, rendered as Scheduler rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulerSettings {
    pub scheduler: Scheduler,
}

impl Default for SchedulerSettings {
    fn default() -> Self {
        SchedulerSettings {
            scheduler: Scheduler {
                tasks: Vec::new(),
                enabled: true,
            },
        }
    }
}

impl SchedulerSettings {
    pub fn to_text(&self) -> String {
        self.scheduler.to_text()
    }
    /// Counted parse for the backend boundary: oversize is
    /// an error, corrupt lines/tasks are counted.
    pub fn from_text_counted(text: &str) -> Result<(SchedulerSettings, usize), String> {
        let parsed = Scheduler::from_text(text);
        if parsed.oversize {
            return Err(format!(
                "scheduler settings text is {} bytes (max {MAX_TEXT_BYTES})",
                text.len()
            ));
        }
        Ok((
            SchedulerSettings {
                scheduler: parsed.scheduler,
            },
            parsed.dropped,
        ))
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> SchedulerSettings {
        SchedulerSettings {
            scheduler: Scheduler::from_text(text).scheduler,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_duplicate_enabled_line_cannot_reenable() {
        let text = "scheduler.enabled=false\nscheduler.enabled=true\n";
        let parsed = Scheduler::from_text(text);
        assert!(!parsed.scheduler.enabled);
        assert!(parsed.dropped >= 1);
    }

    #[test]
    fn proof8_trigger_extra_fields_refused() {
        for bad in [
            "daily:9:00:extra",
            "logon:evil",
            "weekly:2:9:00:9",
            "interval:60:0:1",
        ] {
            assert_eq!(trigger_from_text(bad), None, "{bad}");
        }
        assert!(trigger_from_text("daily:9:00").is_some());
    }

    #[test]
    fn proof8_forged_tasks_never_due_and_duplicates_shadow_nothing() {
        let now = dt(2026, 12, 18, 10, 0);
        let mut bad = task(
            "bad",
            Trigger::Daily { hour: 9, min: 0 },
            MissedPolicy::RunOnce,
        );
        bad.program = "evil;rm".into();
        let mut disabled = task("dup", Trigger::AtLogon, MissedPolicy::RunOnce);
        disabled.enabled = false;
        let shadow = task("dup", Trigger::AtLogon, MissedPolicy::RunOnce);
        let sched = Scheduler {
            tasks: vec![bad, disabled, shadow],
            enabled: true,
        };
        assert!(sched.due_tasks(now).is_empty());
        assert!(sched.event_tasks(Trigger::AtLogon).is_empty());
        assert!(sched.next_upcoming(now).is_none());
    }

    #[test]
    fn proof8_future_last_run_does_not_suppress_due() {
        let now = dt(2026, 12, 18, 10, 0);
        let mut t = task(
            "job",
            Trigger::Daily { hour: 9, min: 0 },
            MissedPolicy::RunOnce,
        );
        t.last_run = Some(dt(2030, 1, 1, 0, 0));
        let sched = Scheduler {
            tasks: vec![t],
            enabled: true,
        };
        assert_eq!(sched.due_tasks(now).len(), 1);
    }

    #[test]
    fn proof8_invalid_anchor_and_invalid_after_have_no_next_run() {
        let anchor = DateTime {
            year: 2026,
            month: 13,
            day: 40,
            hour: 99,
            min: 99,
        };
        let iv = Trigger::Interval {
            minutes: 60,
            anchor,
        };
        assert!(iv.validate().is_err());
        assert_eq!(iv.next_run(dt(2026, 12, 18, 10, 0)), None);
        let bad_after = DateTime {
            year: 2026,
            month: 2,
            day: 30,
            hour: 0,
            min: 0,
        };
        assert_eq!(Trigger::Daily { hour: 9, min: 0 }.next_run(bad_after), None);
        assert_eq!(
            Trigger::Daily { hour: 9, min: 0 }.previous_run(bad_after),
            None
        );
    }

    #[test]
    fn proof8_to_text_forged_task_cannot_inject() {
        let mut evil = task("ok", Trigger::AtLogon, MissedPolicy::Skip);
        evil.id = "x.name=pwned\ntask.y".into();
        let good = task("good", Trigger::AtLogon, MissedPolicy::Skip);
        let dup = task(
            "good",
            Trigger::Daily { hour: 1, min: 0 },
            MissedPolicy::Skip,
        );
        let sched = Scheduler {
            tasks: vec![evil, good, dup],
            enabled: true,
        };
        let parsed = Scheduler::from_text(&sched.to_text());
        assert_eq!(parsed.scheduler.tasks.len(), 1);
        assert_eq!(parsed.scheduler.tasks[0].id, "good");
        assert_eq!(parsed.scheduler.tasks[0].trigger, Trigger::AtLogon);
    }

    #[test]
    fn proof8_program_and_name_spoof_refused() {
        assert!(!valid_program("./evil"));
        assert!(!valid_program("bin/evil"));
        assert!(!valid_program("-rf"));
        assert!(valid_program("crabby-backup"));
        assert!(valid_program("/usr/bin/crabby-backup"));
        let mut t = task("job", Trigger::AtLogon, MissedPolicy::Skip);
        t.name = "Backup\u{202e}evil".into();
        assert!(t.validate().is_err());
    }
    use super::*;

    fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime {
        DateTime::new(y, mo, d, h, mi).unwrap()
    }

    #[test]
    fn civil_math_round_trips_and_weekdays() {
        for (y, m, d) in [(1970, 1, 1), (2026, 12, 18), (2024, 2, 29), (1900, 3, 1)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(dt(1970, 1, 1, 0, 0).weekday(), 4); // Thursday
        assert_eq!(dt(2026, 12, 18, 9, 0).weekday(), 5); // Friday
        assert_eq!(
            DateTime::from_minutes(dt(2026, 12, 18, 9, 30).to_minutes()),
            dt(2026, 12, 18, 9, 30)
        );
        assert!(DateTime::new(2026, 2, 29, 0, 0).is_none());
        assert!(DateTime::new(2024, 2, 29, 0, 0).is_some());
    }

    #[test]
    fn next_run_daily_weekly_monthly_interval() {
        let fri = dt(2026, 12, 18, 10, 0);
        assert_eq!(
            Trigger::Daily { hour: 9, min: 0 }.next_run(fri),
            Some(dt(2026, 12, 19, 9, 0))
        );
        // Mon+Wed mask: next after Friday is Monday 2026-12-21.
        let mw = Trigger::Weekly {
            days: (1 << 1) | (1 << 3),
            hour: 8,
            min: 30,
        };
        assert_eq!(mw.next_run(fri), Some(dt(2026, 12, 21, 8, 30)));
        // Monthly day 31 clamps to Feb 28 in 2027.
        let m31 = Trigger::Monthly {
            day: 31,
            hour: 0,
            min: 0,
        };
        assert_eq!(
            m31.next_run(dt(2027, 2, 1, 0, 0)),
            Some(dt(2027, 2, 28, 0, 0))
        );
        let iv = Trigger::Interval {
            minutes: 90,
            anchor: dt(2026, 12, 18, 9, 0),
        };
        assert_eq!(
            iv.next_run(dt(2026, 12, 18, 9, 0)),
            Some(dt(2026, 12, 18, 10, 30))
        );
        assert_eq!(
            iv.next_run(dt(2026, 12, 18, 8, 0)),
            Some(dt(2026, 12, 18, 9, 0))
        );
        assert_eq!(Trigger::AtLogon.next_run(fri), None);
    }

    fn task(id: &str, trigger: Trigger, missed: MissedPolicy) -> Task {
        Task {
            id: id.into(),
            name: format!("Task {id}"),
            program: "crabby-backup".into(),
            args: vec!["--quiet".into()],
            trigger,
            enabled: true,
            missed,
            last_run: None,
            last_result: None,
        }
    }

    #[test]
    fn validation_and_due_policy() {
        let mut s = Scheduler {
            tasks: Vec::new(),
            enabled: true,
        };
        let mut bad = task("Bad Id", Trigger::AtLogon, MissedPolicy::Skip);
        assert!(s.add(bad.clone()).is_err());
        bad.id = "ok".into();
        bad.program = "rm -rf /".into();
        assert!(matches!(s.add(bad), Err(SchedulerError::InvalidProgram(_))));

        s.add(task(
            "nightly",
            Trigger::Daily { hour: 2, min: 0 },
            MissedPolicy::RunOnce,
        ))
        .unwrap();
        s.add(task(
            "skipped",
            Trigger::Daily { hour: 2, min: 0 },
            MissedPolicy::Skip,
        ))
        .unwrap();
        let now = dt(2026, 12, 18, 9, 0);
        let due = s.due_tasks(now);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0.id, "nightly");
        // After recording the run it is no longer due.
        s.record_run("nightly", now, 0).unwrap();
        assert!(s.due_tasks(now).is_empty());
        // Master switch off: nothing due, nothing upcoming.
        s.enabled = false;
        assert!(s.next_upcoming(now).is_none());
    }

    #[test]
    fn text_round_trip_and_corrupt_drop() {
        let mut s = Scheduler {
            tasks: Vec::new(),
            enabled: true,
        };
        s.add(task(
            "weekly-backup",
            Trigger::Weekly {
                days: 1 << 1,
                hour: 3,
                min: 15,
            },
            MissedPolicy::RunOnce,
        ))
        .unwrap();
        s.add(task("on-logon", Trigger::AtLogon, MissedPolicy::Skip))
            .unwrap();
        let parsed = Scheduler::from_text(&s.to_text());
        assert_eq!(parsed.scheduler, s);
        assert_eq!(parsed.dropped, 0);
        let messy = Scheduler::from_text(
            "scheduler.enabled=true\ntask.broken.name=X\nnonsense\ntask.also-broken.program=evil;cmd\ntask.also-broken.name=Y\ntask.also-broken.trigger=daily:01:00\n",
        );
        assert_eq!(messy.scheduler.tasks.len(), 0);
        assert!(messy.dropped >= 3);
    }
}

// ------------------------------------------------------------ native rows

impl SchedulerSettings {
    /// Native Settings rows. The master-switch id matches the
    /// serialized text key; tasks render as info rows (running
    /// one is a confirmation-gated integrator action, never a
    /// row toggle).
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let mut rows = vec![
            row_toggle(
                "scheduler.enabled",
                "Task Scheduler",
                "Master switch; off means nothing is due. Stored preference until the scheduler backend applies it",
                self.scheduler.enabled,
            ),
            row_info(
                "scheduler.task_count",
                "Scheduled tasks",
                "Tasks are plans (program + fixed arguments, never a shell string)",
                format!(
                    "{} total, {} enabled",
                    self.scheduler.tasks.len(),
                    self.scheduler.tasks.iter().filter(|t| t.enabled).count()
                ),
            ),
        ];
        for task in self.scheduler.tasks.iter().take(32) {
            rows.push(row_info(
                &format!("scheduler.task.{}", task.id),
                &task.name,
                &format!("{} — {}", task.program, task.trigger.describe()),
                if task.enabled {
                    "Enabled".into()
                } else {
                    "Disabled".into()
                },
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_master_switch_key() {
        let rows = SchedulerSettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "scheduler.enabled"));
        assert!(rows.iter().any(|r| r.id == "scheduler.task_count"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn interval_zero_and_invalid_triggers_have_no_next_run() {
        let anchor = DateTime::new(2026, 12, 18, 9, 0).unwrap();
        let zero = Trigger::Interval { minutes: 0, anchor };
        assert_eq!(zero.next_run(anchor), None);
        assert_eq!(zero.previous_run(anchor), None);
        assert_eq!(Trigger::Daily { hour: 99, min: 0 }.next_run(anchor), None);
        assert_eq!(
            Trigger::Monthly {
                day: 0,
                hour: 1,
                min: 0
            }
            .next_run(anchor),
            None
        );
    }

    #[test]
    fn civil_helpers_saturate_at_extremes() {
        // Must not panic/wrap in debug or release.
        let _ = days_from_civil(i32::MIN, 1, 1);
        let _ = days_from_civil(i32::MAX, 12, 31);
        let (y, m, d) = civil_from_days(i64::MAX);
        assert!((1..=12).contains(&m) && (1..=31).contains(&d) && y == i32::MAX);
        let (y, m, d) = civil_from_days(i64::MIN);
        assert!((1..=12).contains(&m) && (1..=31).contains(&d) && y == i32::MIN);
        let _ = weekday_of_days(i64::MAX);
        let dt = DateTime::from_minutes(i64::MAX);
        let _ = dt.to_minutes();
        let _ = dt.add_minutes(i64::MAX);
        let _ = DateTime::from_minutes(i64::MIN).add_minutes(i64::MIN);
    }

    #[test]
    fn counted_parse_garbage_bool_oversize_and_bad_task_fields() {
        let (s, skipped) =
            SchedulerSettings::from_text_counted("scheduler.enabled=banana\n").unwrap();
        assert_eq!(skipped, 1);
        assert!(
            !s.scheduler.enabled,
            "garbage master switch fails closed, counted"
        );
        assert!(SchedulerSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        // Garbage task enabled drops the task instead of
        // guessing enabled=true.
        let text = "scheduler.enabled=true\n\
                    task.a.name=A\ntask.a.program=/bin/true\n\
                    task.a.trigger=daily:09:00\ntask.a.enabled=banana\n";
        let (s, skipped) = SchedulerSettings::from_text_counted(text).unwrap();
        assert!(s.scheduler.tasks.is_empty());
        assert!(skipped >= 1);
        // Arg gap drops the task.
        let text = "task.a.name=A\ntask.a.program=/bin/true\n\
                    task.a.trigger=daily:09:00\ntask.a.arg1=orphan\n";
        let (s, skipped) = SchedulerSettings::from_text_counted(text).unwrap();
        assert!(s.scheduler.tasks.is_empty());
        assert!(skipped >= 1);
        // Extreme last_run drops the task.
        let text = format!(
            "task.a.name=A\ntask.a.program=/bin/true\n\
             task.a.trigger=daily:09:00\ntask.a.last_run={}\n",
            i64::MAX
        );
        let (s, _) = SchedulerSettings::from_text_counted(&text).unwrap();
        assert!(s.scheduler.tasks.is_empty());
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_noncanonical_arg_field_drops_task_counted() {
        // arg01/arg+1 are known-shaped but never assembled:
        // the task must not run with a silently different argv.
        for field in ["arg01", "arg+1", "arg00"] {
            let text = format!(
                "scheduler.enabled=true\ntask.a.name=A\ntask.a.program=/bin/true\n\
                 task.a.trigger=daily:09:00\ntask.a.enabled=true\ntask.a.{field}=x\n"
            );
            let parsed = Scheduler::from_text(&text);
            assert!(
                parsed.scheduler.tasks.is_empty(),
                "{field}: {:?}",
                parsed.scheduler.tasks
            );
            assert!(parsed.dropped >= 1, "{field} dropped={}", parsed.dropped);
        }
    }

    #[test]
    fn proof18_missing_enabled_never_reenables() {
        // to_text always writes both enabled fields; deleting
        // one must not resurrect a disabled task/scheduler.
        let text = "scheduler.enabled=true\ntask.a.name=A\ntask.a.program=/bin/true\n\
                    task.a.trigger=daily:09:00\n";
        let parsed = Scheduler::from_text(text);
        assert!(
            parsed.scheduler.tasks.is_empty(),
            "{:?}",
            parsed.scheduler.tasks
        );
        assert!(parsed.dropped >= 1);
        let text = "task.a.name=A\ntask.a.program=/bin/true\n\
                    task.a.trigger=daily:09:00\ntask.a.enabled=true\n";
        let parsed = Scheduler::from_text(text);
        assert!(
            !parsed.scheduler.enabled,
            "missing master switch defaulted on"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_scheduler_record_run_invalid_time_refused() {
        let mut sched = Scheduler {
            tasks: vec![Task {
                id: "job".into(),
                name: "Job".into(),
                program: "crabby-backup".into(),
                args: vec![],
                trigger: Trigger::Daily { hour: 9, min: 0 },
                enabled: true,
                missed: MissedPolicy::RunOnce,
                last_run: None,
                last_result: None,
            }],
            enabled: true,
        };
        let bad = DateTime {
            year: 2026,
            month: 12,
            day: 18,
            hour: 9,
            min: 60,
        };
        assert!(
            sched.record_run("job", bad, 0).is_err(),
            "impossible run time accepted"
        );
        let now = DateTime::new(2026, 12, 18, 10, 0).unwrap();
        assert_eq!(
            sched.due_tasks(now).len(),
            1,
            "invalid last_run suppressed due task"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    fn mk(id: &str, enabled: bool) -> Task {
        Task {
            id: id.into(),
            name: format!("Task {id}"),
            program: "crabby-backup".into(),
            args: vec![],
            trigger: Trigger::Daily { hour: 2, min: 0 },
            enabled,
            missed: MissedPolicy::RunOnce,
            last_run: None,
            last_result: None,
        }
    }
    #[test]
    fn proof23_remove_consumes_forged_duplicate_twin() {
        let now = DateTime::new(2026, 12, 18, 9, 0).unwrap();
        let mut s = Scheduler {
            tasks: vec![mk("x", false), mk("x", true)],
            enabled: true,
        };
        assert!(s.due_tasks(now).is_empty());
        s.remove("x").unwrap();
        assert!(
            s.due_tasks(now).is_empty(),
            "enabled twin resurrected after remove"
        );
        assert!(s.tasks.iter().all(|t| t.id != "x"));
        let mut s = Scheduler {
            tasks: vec![mk("x", true), mk("x", true)],
            enabled: true,
        };
        s.set_enabled("x", false).unwrap();
        assert!(
            s.due_tasks(now).is_empty(),
            "set_enabled touched only first twin"
        );
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_argv_trailing_space_roundtrips_identically() {
        let mut s = Scheduler {
            tasks: Vec::new(),
            enabled: true,
        };
        s.add(Task {
            id: "backup".into(),
            name: "Backup ".into(),
            program: "crabby-backup".into(),
            args: vec!["foo ".into(), " ".into(), "a b".into()],
            trigger: Trigger::AtLogon,
            enabled: true,
            missed: MissedPolicy::Skip,
            last_run: None,
            last_result: None,
        })
        .unwrap();
        let parsed = Scheduler::from_text(&s.to_text());
        assert_eq!(parsed.dropped, 0, "round-trip counted drops");
        assert_eq!(parsed.scheduler.tasks.len(), 1);
        assert_eq!(
            parsed.scheduler.tasks[0].args,
            vec!["foo ".to_string(), " ".to_string(), "a b".to_string()],
            "argv silently mutated by export/reload"
        );
        assert_eq!(parsed.scheduler.tasks[0].name, "Backup ");
    }
}

#[cfg(test)]
mod chief1011_tests {
    use super::*;

    #[test]
    fn chief1011_grouped_fields_first_wins_and_dropped_counts() {
        // Interleaved tasks group by id in first-seen order;
        // duplicate fields count as dropped and the first
        // value wins; unknown fields count too.
        let mut text = String::from("scheduler.enabled=true\n");
        for i in 0..200 {
            text.push_str(&format!(
                "task.t{i}.name=T{i}\ntask.t{i}.program=/bin/true\n"
            ));
        }
        for i in 0..200 {
            text.push_str(&format!(
                "task.t{i}.trigger=daily:09:00\ntask.t{i}.enabled=true\ntask.t{i}.name=Evil\ntask.t{i}.bogus=x\n"
            ));
        }
        let parsed = Scheduler::from_text(&text);
        assert_eq!(parsed.scheduler.tasks.len(), 200);
        assert_eq!(parsed.scheduler.tasks[0].name, "T0");
        assert_eq!(parsed.scheduler.tasks[199].name, "T199");
        assert_eq!(parsed.dropped, 400);
        assert!(!parsed.oversize);
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    fn task(id: &str, enabled: bool) -> Task {
        Task {
            id: id.into(),
            name: id.into(),
            program: "true".into(),
            args: Vec::new(),
            trigger: Trigger::Daily { hour: 9, min: 0 },
            enabled,
            missed: MissedPolicy::Skip,
            last_run: None,
            last_result: None,
        }
    }

    #[test]
    fn chief1111_forged_duplicate_tasks_first_wins() {
        // Disabled first copy claims the id: an enabled
        // duplicate later cannot shadow it, at scale.
        let mut tasks = vec![task("a", false)];
        for _ in 0..5000 {
            tasks.push(task("a", true));
        }
        tasks.push(task("b", true));
        let scheduler = Scheduler {
            tasks,
            enabled: true,
        };
        let text = scheduler.to_text();
        assert_eq!(text.matches("task.a.name=").count(), 1);
        assert!(text.contains("task.a.enabled=false"));
        assert_eq!(text.matches("task.b.name=").count(), 1);
    }
}

/// Additive scheduler digest, diff, and upcoming-run
/// planners.
///
/// These planners only read a [`Scheduler`]; they never run
/// anything and never echo a task name, program, or
/// argument. Output is counts, trigger-kind tokens, valid
/// task ids, and run times only, so a forged task list
/// carrying secret-like arguments or control-laden names
/// cannot leak or inject into a log or announcement
/// surface through this module. The task slice is
/// truncated to [`scheduler_digest_planners::MAX_SCANNED_TASKS`]
/// entries before it is scanned, every text field is
/// length-judged before validation can walk it, the first
/// copy of an id claims it (matching the due/upcoming
/// judgement), and membership is hash-based, so hostile
/// input cannot force quadratic work or an unbounded scan.
pub mod scheduler_digest_planners {
    use std::collections::{HashMap, HashSet};

    use super::{
        DateTime, MissedPolicy, Scheduler, Task, Trigger, MAX_ARGS, MAX_ARG_LEN, MAX_TASKS,
    };

    /// Most tasks scanned from any one list.
    pub const MAX_SCANNED_TASKS: usize = MAX_TASKS;
    /// Longest name judged before a task counts as invalid
    /// without validation walking it (80 visible chars at
    /// most 4 bytes each, plus slack).
    pub const MAX_JUDGED_NAME_BYTES: usize = 512;
    /// Most ids kept in any one diff sample list.
    pub const MAX_DIFF_IDS: usize = 32;
    /// Most upcoming runs ever planned.
    pub const MAX_UPCOMING_RUNS: usize = 32;
    /// Most announcement lines ever planned.
    pub const MAX_ANNOUNCEMENT_LINES: usize = 8;

    fn capped(tasks: &[Task]) -> &[Task] {
        &tasks[..tasks.len().min(MAX_SCANNED_TASKS)]
    }

    /// Cheap shape gate before `Task::validate`: every
    /// length is O(1), so a flood name/program/argument is
    /// refused by length alone and validation never walks
    /// it. Argument count is judged before any argument.
    fn shape_plausible(task: &Task) -> bool {
        task.id.len() <= 64
            && task.name.len() <= MAX_JUDGED_NAME_BYTES
            && task.program.len() <= 512
            && task.args.len() <= MAX_ARGS
            && task.args.iter().all(|arg| arg.len() <= MAX_ARG_LEN)
    }

    fn trigger_token(trigger: Trigger) -> &'static str {
        match trigger {
            Trigger::Daily { .. } => "daily",
            Trigger::Weekly { .. } => "weekly",
            Trigger::Monthly { .. } => "monthly",
            Trigger::Interval { .. } => "interval",
            Trigger::AtLogon => "logon",
            Trigger::AtBoot => "boot",
        }
    }

    const TRIGGER_TOKENS: [&str; 6] = ["daily", "weekly", "monthly", "interval", "logon", "boot"];

    /// Valid first-copy tasks, in list order. An invalid or
    /// implausible first copy still claims its id, so a
    /// later enabled twin cannot shadow it.
    fn valid_first_tasks(scheduler: &Scheduler) -> Vec<&Task> {
        let mut seen: HashSet<&str> = HashSet::new();
        capped(&scheduler.tasks)
            .iter()
            .filter(|task| {
                let first = task.id.len() <= 64 && seen.insert(task.id.as_str());
                first && shape_plausible(task) && task.validate().is_ok()
            })
            .collect()
    }

    /// Counts-only digest of one scheduler at `now`.
    /// `truncated` records that the list exceeded the scan
    /// cap, so the counts are a bounded prefix rather than
    /// the whole forged input. Due judgement mirrors
    /// `due_tasks`: master switch on, task enabled, policy
    /// catches up, and no valid recorded run covers the
    /// most recent slot.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct SchedulerDigest {
        pub scanned: usize,
        pub valid: usize,
        pub enabled: usize,
        pub disabled: usize,
        pub invalid: usize,
        pub duplicates: usize,
        pub due: usize,
        pub event_tasks: usize,
        pub failed_last_runs: usize,
        pub trigger_counts: [usize; 6],
        pub master_enabled: bool,
        pub truncated: bool,
    }

    impl SchedulerDigest {
        /// Count for one trigger-kind token, 0 for unknown.
        pub fn trigger_count(&self, token: &str) -> usize {
            TRIGGER_TOKENS
                .iter()
                .position(|known| *known == token)
                .map(|index| self.trigger_counts[index])
                .unwrap_or(0)
        }

        /// One counts-only line; no task text is echoed.
        pub fn summary_line(&self) -> String {
            format!(
                "scheduler scanned={} valid={} enabled={} disabled={} \
                 invalid={} duplicates={} due={} event={} \
                 failed-last={} master={} truncated={}",
                self.scanned,
                self.valid,
                self.enabled,
                self.disabled,
                self.invalid,
                self.duplicates,
                self.due,
                self.event_tasks,
                self.failed_last_runs,
                u8::from(self.master_enabled),
                u8::from(self.truncated),
            )
        }
    }

    /// Digest a scheduler under the caps above.
    pub fn digest_scheduler(scheduler: &Scheduler, now: DateTime) -> SchedulerDigest {
        let tasks = capped(&scheduler.tasks);
        let mut seen: HashSet<&str> = HashSet::new();
        let mut digest = SchedulerDigest {
            scanned: tasks.len(),
            master_enabled: scheduler.enabled,
            truncated: scheduler.tasks.len() > MAX_SCANNED_TASKS,
            ..SchedulerDigest::default()
        };
        for task in tasks {
            if task.id.len() > 64 || !seen.insert(task.id.as_str()) {
                if task.id.len() <= 64 {
                    digest.duplicates += 1;
                } else {
                    digest.invalid += 1;
                }
                continue;
            }
            if !shape_plausible(task) || task.validate().is_err() {
                digest.invalid += 1;
                continue;
            }
            digest.valid += 1;
            if task.enabled {
                digest.enabled += 1;
            } else {
                digest.disabled += 1;
            }
            if let Some(index) = TRIGGER_TOKENS
                .iter()
                .position(|token| *token == trigger_token(task.trigger))
            {
                digest.trigger_counts[index] += 1;
            }
            if matches!(task.trigger, Trigger::AtLogon | Trigger::AtBoot) {
                if task.enabled {
                    digest.event_tasks += 1;
                }
            }
            if task.last_result.is_some_and(|code| code != 0) {
                digest.failed_last_runs += 1;
            }
            if scheduler.enabled
                && task.enabled
                && task.missed == MissedPolicy::RunOnce
                && now.is_valid()
            {
                if let Some(slot) = task.trigger.previous_run(now) {
                    let already_ran = task
                        .last_run
                        .is_some_and(|run| run.is_valid() && run >= slot && run <= now);
                    if !already_ran {
                        digest.due += 1;
                    }
                }
            }
        }
        digest
    }

    /// One planned upcoming run: valid id, trigger token,
    /// and time only.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UpcomingRun {
        pub id: String,
        pub trigger: &'static str,
        pub when: DateTime,
    }

    /// Plan the soonest upcoming clock runs after `after`,
    /// soonest first with id as the tiebreak. The limit is
    /// capped before any list is materialized; event
    /// triggers have no clock run and never appear. A
    /// disabled master switch plans nothing.
    pub fn plan_upcoming(scheduler: &Scheduler, after: DateTime, limit: usize) -> Vec<UpcomingRun> {
        if !scheduler.enabled || !after.is_valid() {
            return Vec::new();
        }
        let limit = limit.min(MAX_UPCOMING_RUNS);
        let mut runs: Vec<UpcomingRun> = valid_first_tasks(scheduler)
            .into_iter()
            .filter_map(|task| {
                task.next_run(after).map(|when| UpcomingRun {
                    id: task.id.clone(),
                    trigger: trigger_token(task.trigger),
                    when,
                })
            })
            .collect();
        runs.sort_by(|a, b| {
            a.when
                .to_minutes()
                .cmp(&b.when.to_minutes())
                .then_with(|| a.id.cmp(&b.id))
        });
        runs.truncate(limit);
        runs
    }

    /// Valid-task diff of two schedulers. Sample lists hold
    /// valid ids only, sorted and capped; the totals are
    /// exact within the scan caps. A task counts as changed
    /// when its enabled flag, trigger, missed policy,
    /// program, or arguments differ — last-run bookkeeping
    /// alone is not a plan change. Invalid and duplicate
    /// copies take no part, matching the digest.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct SchedulerDiff {
        pub added: Vec<String>,
        pub removed: Vec<String>,
        pub changed: Vec<String>,
        pub added_total: usize,
        pub removed_total: usize,
        pub changed_total: usize,
        pub unchanged: usize,
        pub master_changed: bool,
    }

    impl SchedulerDiff {
        pub fn is_empty(&self) -> bool {
            self.added_total == 0
                && self.removed_total == 0
                && self.changed_total == 0
                && !self.master_changed
        }
    }

    fn sample(ids: &mut Vec<&str>) -> Vec<String> {
        ids.sort_unstable();
        ids.iter()
            .take(MAX_DIFF_IDS)
            .map(|id| (*id).to_string())
            .collect()
    }

    fn plan_changed(before: &Task, after: &Task) -> bool {
        before.enabled != after.enabled
            || before.trigger != after.trigger
            || before.missed != after.missed
            || before.program != after.program
            || before.args != after.args
    }

    /// Diff the valid first-copy tasks of two schedulers.
    pub fn diff_schedulers(before: &Scheduler, after: &Scheduler) -> SchedulerDiff {
        let before_map: HashMap<&str, &Task> = valid_first_tasks(before)
            .into_iter()
            .map(|task| (task.id.as_str(), task))
            .collect();
        let after_map: HashMap<&str, &Task> = valid_first_tasks(after)
            .into_iter()
            .map(|task| (task.id.as_str(), task))
            .collect();
        let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
        let mut unchanged = 0usize;
        for (id, task) in &after_map {
            match before_map.get(id) {
                None => added.push(*id),
                Some(old) if plan_changed(old, task) => changed.push(*id),
                Some(_) => unchanged += 1,
            }
        }
        for id in before_map.keys() {
            if !after_map.contains_key(id) {
                removed.push(*id);
            }
        }
        SchedulerDiff {
            added_total: added.len(),
            removed_total: removed.len(),
            changed_total: changed.len(),
            added: sample(&mut added),
            removed: sample(&mut removed),
            changed: sample(&mut changed),
            unchanged,
            master_changed: before.enabled != after.enabled,
        }
    }

    /// Bounded announcement lines for a digest: the summary
    /// plus one line per condition a reviewer should see.
    /// Counts and fixed labels only.
    pub fn announcement_lines(digest: &SchedulerDigest) -> Vec<String> {
        let mut lines = vec![digest.summary_line()];
        if !digest.master_enabled && digest.enabled > 0 {
            lines.push(format!(
                "master switch is off; {} enabled tasks will not run",
                digest.enabled
            ));
        }
        if digest.due > 0 {
            lines.push(format!("{} tasks are due to catch up", digest.due));
        }
        if digest.failed_last_runs > 0 {
            lines.push(format!(
                "{} tasks last finished with a failure",
                digest.failed_last_runs
            ));
        }
        if digest.invalid > 0 || digest.duplicates > 0 {
            lines.push(format!(
                "{} invalid and {} duplicate tasks were ignored",
                digest.invalid, digest.duplicates
            ));
        }
        if digest.truncated {
            lines.push("counts cover a bounded prefix of the input".into());
        }
        lines.truncate(MAX_ANNOUNCEMENT_LINES);
        lines
    }

    #[cfg(test)]
    mod tests {
        use super::super::{DateTime, MissedPolicy, Scheduler, Task, Trigger};
        use super::*;

        fn task(id: &str, trigger: Trigger, enabled: bool) -> Task {
            Task {
                id: id.into(),
                name: format!("Task {id}"),
                program: "crabby-backup".into(),
                args: vec!["--quiet".into()],
                trigger,
                enabled,
                missed: MissedPolicy::RunOnce,
                last_run: None,
                last_result: None,
            }
        }

        #[test]
        fn digest_counts_due_event_and_trigger_kinds() {
            let now = DateTime::new(2026, 12, 18, 10, 0).unwrap();
            let mut failed = task("failed", Trigger::Daily { hour: 2, min: 0 }, true);
            failed.last_run = Some(DateTime::new(2026, 12, 18, 2, 0).unwrap());
            failed.last_result = Some(3);
            let scheduler = Scheduler {
                tasks: vec![
                    task("backup", Trigger::Daily { hour: 9, min: 0 }, true),
                    task("logon", Trigger::AtLogon, true),
                    task("off", Trigger::Daily { hour: 9, min: 0 }, false),
                    task("backup", Trigger::Daily { hour: 9, min: 0 }, true),
                    failed,
                ],
                enabled: true,
            };
            let digest = digest_scheduler(&scheduler, now);
            assert_eq!(digest.scanned, 5);
            assert_eq!(digest.valid, 4);
            assert_eq!(digest.enabled, 3);
            assert_eq!(digest.disabled, 1);
            assert_eq!(digest.duplicates, 1);
            assert_eq!(digest.due, 1, "only the missed backup is due");
            assert_eq!(digest.event_tasks, 1);
            assert_eq!(digest.failed_last_runs, 1);
            assert_eq!(digest.trigger_count("daily"), 3);
            assert_eq!(digest.trigger_count("logon"), 1);
            assert_eq!(digest.trigger_count("bogus"), 0);
            assert!(!digest.truncated);
            let lines = announcement_lines(&digest);
            assert!(lines.len() <= MAX_ANNOUNCEMENT_LINES);
            assert!(!format!("{lines:?}").contains("crabby-backup"));
        }

        #[test]
        fn upcoming_and_diff_plan_only_valid_first_copies() {
            let after = DateTime::new(2026, 12, 18, 10, 0).unwrap();
            let before = Scheduler {
                tasks: vec![
                    task("later", Trigger::Daily { hour: 18, min: 0 }, true),
                    task("soon", Trigger::Daily { hour: 11, min: 0 }, true),
                    task("gone", Trigger::Daily { hour: 12, min: 0 }, true),
                    task("logon", Trigger::AtLogon, true),
                ],
                enabled: true,
            };
            let runs = plan_upcoming(&before, after, usize::MAX);
            assert_eq!(
                runs.iter().map(|run| run.id.as_str()).collect::<Vec<_>>(),
                vec!["soon", "gone", "later"],
                "event tasks never plan a clock run"
            );
            assert_eq!(runs[0].trigger, "daily");
            assert_eq!(plan_upcoming(&before, after, 2).len(), 2);
            let mut changed_soon = task("soon", Trigger::Daily { hour: 11, min: 30 }, true);
            changed_soon.last_run = Some(after);
            let after_sched = Scheduler {
                tasks: vec![
                    task("later", Trigger::Daily { hour: 18, min: 0 }, true),
                    changed_soon,
                    task("new", Trigger::AtBoot, true),
                    task("logon", Trigger::AtLogon, true),
                ],
                enabled: false,
            };
            let diff = diff_schedulers(&before, &after_sched);
            assert_eq!(diff.added, vec!["new".to_string()]);
            assert_eq!(diff.removed, vec!["gone".to_string()]);
            assert_eq!(diff.changed, vec!["soon".to_string()]);
            assert_eq!(diff.unchanged, 2);
            assert!(diff.master_changed && !diff.is_empty());
            assert!(plan_upcoming(&after_sched, after, 8).is_empty());
            assert!(diff_schedulers(&before, &before).is_empty());
        }

        #[test]
        fn flood_forged_tasks_are_capped_and_never_echoed() {
            let now = DateTime::new(2026, 12, 18, 10, 0).unwrap();
            let mut secret = task("secret", Trigger::Daily { hour: 9, min: 0 }, true);
            secret.args = vec![format!("token={}", "x".repeat(100_000))];
            let mut flood_name = task("flood", Trigger::Daily { hour: 9, min: 0 }, true);
            flood_name.name = "n".repeat(100_000);
            let mut tasks = vec![
                task("good", Trigger::Daily { hour: 9, min: 0 }, true),
                secret,
                flood_name,
            ];
            for _ in 0..20_000 {
                tasks.push(task("good", Trigger::Daily { hour: 9, min: 0 }, true));
            }
            let scheduler = Scheduler {
                tasks,
                enabled: true,
            };
            let digest = digest_scheduler(&scheduler, now);
            assert_eq!(digest.scanned, MAX_SCANNED_TASKS);
            assert!(digest.truncated);
            assert_eq!(digest.valid, 1);
            assert_eq!(digest.invalid, 2);
            assert_eq!(digest.duplicates, MAX_SCANNED_TASKS - 3);
            let summary = digest.summary_line();
            assert!(summary.len() < 200, "{summary}");
            assert!(!summary.contains("token"));
            assert!(!format!("{:?}", announcement_lines(&digest)).contains("token"));
            assert_eq!(plan_upcoming(&scheduler, now, usize::MAX).len(), 1);
        }
    }
}
