//! Idle watcher model: turns power-plan timeouts plus the lock
//! policy's idle timeout into deadline-ordered action requests
//! the shell session loop can drive.
//!
//! The loop feeds it activity (`note_activity`), power-source
//! changes (`set_on_ac`), and periodic `tick`s; each tick returns
//! the actions whose deadline has passed since the last activity
//! and that have not already fired in this idle period.
//! `next_deadline_secs` tells the loop how long it may sleep
//! before the next tick is due.
//!
//! Honest limits: this is a model only. It does not blank the
//! display, lock the session, or suspend/hibernate the machine —
//! `IdleAction`s are requests, and the real actuators (compositor
//! blanking, `LockSession` wiring, logind suspend/hibernate) plus
//! live-session proof that they fire in a running shell are still
//! owed. Lid-close, power-button, and processor power actions are
//! not applied here either; they need a privileged helper, as the
//! power-plans consumer already reports. Activity detection itself
//! (input events, inhibitors such as video playback or a held
//! wake lock) is the loop's job: this module only believes what
//! `note_activity` tells it.

use crate::lock_screen_policy::LockPolicy;
use crate::settings_applet_backends::BackendRoots;
use crate::settings_applet_consumers::effective_timeouts_now;
use crate::settings_power_plans::EffectiveTimeouts;

/// One idle action the session loop is asked to perform.
///
/// These are requests, not effects: the watcher never blanks,
/// locks, or suspends anything itself. Declaration order is the
/// tie-break order when two deadlines coincide (display first,
/// hibernate last).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdleAction {
    /// Blank the display.
    DisplayOff,
    /// Lock the session (idle timeout from the lock policy).
    Lock,
    /// Ask the platform to sleep (suspend).
    SleepRequest,
    /// Ask the platform to hibernate.
    HibernateRequest,
}

/// Every action, in tie-break order.
const ACTIONS: [IdleAction; 4] = [
    IdleAction::DisplayOff,
    IdleAction::Lock,
    IdleAction::SleepRequest,
    IdleAction::HibernateRequest,
];

/// Idle deadline tracker for one session.
///
/// Deadlines are always derived from the last recorded activity
/// plus the current timeouts, so a power-source switch re-derives
/// them without any stored deadline going stale. A timeout of 0
/// (or, for the lock timeout, negative) means "never".
#[derive(Clone, Debug)]
pub struct IdleWatcher {
    timeouts: EffectiveTimeouts,
    lock_idle_timeout_secs: i64,
    on_ac: bool,
    /// `None` until the first activity (or first tick, which
    /// seeds the baseline): a watcher that has seen no activity
    /// must not fire against an epoch it knows nothing about.
    last_activity_secs: Option<i64>,
    /// Per-action "already fired in this idle period" flags,
    /// indexed like `ACTIONS`.
    fired: [bool; 4],
    /// Per-action earliest retry time after a rearmed
    /// failure, indexed like `ACTIONS`.
    retry_not_before: [i64; 4],
}

/// How long a failed idle action waits before the watcher
/// offers it again. Long enough not to spin a broken
/// actuator every loop tick, short enough that a transient
/// lock/sleep failure still lands while the user is away.
pub const IDLE_RETRY_BACKOFF_SECS: i64 = 60;

impl IdleWatcher {
    /// A watcher for the given power-plan timeouts (minutes,
    /// 0 = never), lock idle timeout (seconds, 0 = never), and
    /// current power source. No activity is recorded yet; the
    /// loop should call `note_activity` at startup/unlock (a
    /// first `tick` also seeds the baseline and fires nothing).
    pub fn new(
        timeouts: EffectiveTimeouts,
        lock_idle_timeout_secs: i64,
        on_ac: bool,
    ) -> IdleWatcher {
        IdleWatcher {
            timeouts,
            lock_idle_timeout_secs,
            on_ac,
            last_activity_secs: None,
            fired: [false; 4],
            retry_not_before: [i64::MIN; 4],
        }
    }

    /// Load from the synced power plan for the current power
    /// source (falling back to backend state, then Balanced
    /// defaults, exactly as `effective_timeouts_now` does) plus
    /// the lock policy's idle timeout.
    pub fn load(roots: &BackendRoots, on_ac: bool, lock_policy: &LockPolicy) -> IdleWatcher {
        IdleWatcher::new(
            effective_timeouts_now(roots, on_ac),
            lock_policy.idle_timeout_secs,
            on_ac,
        )
    }

    pub fn timeouts(&self) -> EffectiveTimeouts {
        self.timeouts
    }

    pub fn lock_idle_timeout_secs(&self) -> i64 {
        self.lock_idle_timeout_secs
    }

    pub fn on_ac(&self) -> bool {
        self.on_ac
    }

    pub fn last_activity_secs(&self) -> Option<i64> {
        self.last_activity_secs
    }

    /// Record user activity at `now_secs`: a new idle period
    /// starts, so every fired flag resets. Activity always
    /// rebases the anchor to `now_secs`, even if the clock has
    /// moved backwards since the previous activity — the input
    /// happened at the clock's current reading.
    pub fn note_activity(&mut self, now_secs: i64) {
        self.last_activity_secs = Some(now_secs);
        self.fired = [false; 4];
        self.retry_not_before = [i64::MIN; 4];
    }

    /// Re-arm an action whose actuator failed, so a transient
    /// lock/sleep/display failure is retried (after
    /// [`IDLE_RETRY_BACKOFF_SECS`]) instead of leaving the
    /// session unlocked for the whole idle period. Returns
    /// false when the action had not fired (nothing to
    /// re-arm). Success needs no call: fired stays fired.
    pub fn rearm(&mut self, action: IdleAction, now_secs: i64) -> bool {
        let Some(i) = ACTIONS.iter().position(|a| *a == action) else {
            return false;
        };
        if !self.fired[i] {
            return false;
        }
        self.fired[i] = false;
        self.retry_not_before[i] = now_secs.saturating_add(IDLE_RETRY_BACKOFF_SECS);
        true
    }

    /// Switch power source, adopting the timeouts effective on
    /// the new source (the caller re-reads them, e.g. via
    /// `effective_timeouts_now`). Deadlines re-derive from the
    /// last activity, and fired flags are kept: an action that
    /// already fired this idle period does not fire again just
    /// because the plug moved. If the new source's timeout is
    /// shorter and its deadline has already passed, the action
    /// fires on the next tick — that is the honest reading of
    /// "idle longer than the battery timeout", not a spurious
    /// fire to suppress.
    pub fn set_on_ac(&mut self, on_ac: bool, timeouts: EffectiveTimeouts) {
        self.on_ac = on_ac;
        self.timeouts = timeouts;
    }

    /// Idle timeout for one action in seconds; `None` = never.
    fn timeout_secs(&self, action: IdleAction) -> Option<i64> {
        let mins = match action {
            IdleAction::DisplayOff => self.timeouts.display_mins,
            IdleAction::SleepRequest => self.timeouts.sleep_mins,
            IdleAction::HibernateRequest => self.timeouts.hibernate_mins,
            IdleAction::Lock => {
                return (self.lock_idle_timeout_secs > 0).then_some(self.lock_idle_timeout_secs);
            }
        };
        (mins > 0).then(|| i64::from(mins) * 60)
    }

    /// Seconds idle at `now_secs`, or `None` before any activity
    /// is recorded. A clock reading earlier than the last
    /// activity (backwards step) counts as no elapsed time:
    /// deadlines stay anchored to the recorded activity, so a
    /// backwards jump can neither fire an action early nor make
    /// a fired action fire again when the clock recovers. The
    /// cost is that a permanent backwards correction delays
    /// pending actions by the size of the step until the loop
    /// rebases with `note_activity` (e.g. on unlock or a
    /// clock-change event); delaying is the safe direction for
    /// sleep/hibernate requests.
    fn idle_secs(&self, now_secs: i64) -> Option<i64> {
        self.last_activity_secs
            .map(|last| now_secs.saturating_sub(last).max(0))
    }

    /// Activity/retry stamps absurdly far in the future are
    /// poison (or a clock that was wrong when stamped), not
    /// a small backwards step: beyond this skew they stop
    /// suppressing lock/sleep actions.
    const MAX_FUTURE_SKEW_SECS: i64 = 7 * 24 * 3600;

    /// Advance the watcher to `now_secs`, returning every action
    /// whose deadline has passed and that has not yet fired in
    /// this idle period, in deadline order (ties break by
    /// `IdleAction` declaration order). Each action fires at
    /// most once per idle period; `note_activity` re-arms all.
    /// The first tick before any recorded activity only seeds
    /// the baseline and returns nothing.
    pub fn tick(&mut self, now_secs: i64) -> Vec<IdleAction> {
        if let Some(last) = self.last_activity_secs {
            if last > now_secs.saturating_add(Self::MAX_FUTURE_SKEW_SECS) {
                self.last_activity_secs = Some(now_secs);
            }
        }
        for retry in &mut self.retry_not_before {
            if *retry
                > now_secs.saturating_add(Self::MAX_FUTURE_SKEW_SECS + IDLE_RETRY_BACKOFF_SECS)
            {
                *retry = i64::MIN;
            }
        }
        let Some(idle) = self.idle_secs(now_secs) else {
            self.last_activity_secs = Some(now_secs);
            return Vec::new();
        };
        let mut due: Vec<(i64, IdleAction)> = ACTIONS
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.fired[*i] && now_secs >= self.retry_not_before[*i])
            .filter_map(|(_, action)| {
                self.timeout_secs(*action)
                    .filter(|timeout| idle >= *timeout)
                    .map(|timeout| (timeout, *action))
            })
            .collect();
        due.sort();
        for (_, action) in &due {
            if let Some(i) = ACTIONS.iter().position(|a| a == action) {
                self.fired[i] = true;
            }
        }
        due.into_iter().map(|(_, action)| action).collect()
    }

    /// Seconds from `now_secs` until the next unfired deadline —
    /// how long the loop may sleep before ticking again. `Some(0)`
    /// means an action is already due: tick now. `None` means
    /// nothing is pending (no activity recorded yet, every
    /// timeout is "never", or everything already fired), so the
    /// loop need not wake for the watcher at all.
    pub fn next_deadline_secs(&self, now_secs: i64) -> Option<i64> {
        // Poison stamps must agree with tick (proof20): a
        // far-future activity/retry stamp is due now, not a
        // sleep of centuries that never reaches tick.
        if self
            .last_activity_secs
            .is_some_and(|last| last > now_secs.saturating_add(Self::MAX_FUTURE_SKEW_SECS))
        {
            return ACTIONS
                .iter()
                .enumerate()
                .any(|(i, action)| !self.fired[i] && self.timeout_secs(*action).is_some())
                .then_some(0);
        }
        let idle = self.idle_secs(now_secs)?;
        ACTIONS
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.fired[*i])
            .filter_map(|(i, action)| {
                self.timeout_secs(*action).map(|timeout| {
                    let retry = self.retry_not_before[i];
                    let retry_wait = if retry
                        > now_secs
                            .saturating_add(Self::MAX_FUTURE_SKEW_SECS + IDLE_RETRY_BACKOFF_SECS)
                    {
                        0
                    } else {
                        retry.saturating_sub(now_secs)
                    };
                    timeout.saturating_sub(idle).max(retry_wait).max(0)
                })
            })
            .min()
    }
}

impl IdleAction {
    /// Short user-facing label for status surfaces (for
    /// example a power-settings "what happens when idle"
    /// preview). Labels only; performing the action remains
    /// the actuator's job.
    pub fn label(self) -> &'static str {
        match self {
            IdleAction::DisplayOff => "Display off",
            IdleAction::Lock => "Lock",
            IdleAction::SleepRequest => "Sleep",
            IdleAction::HibernateRequest => "Hibernate",
        }
    }

    /// Whether failing to perform this action leaves the
    /// session exposed. Only locking is security-relevant in
    /// that sense; a missed display-off/sleep is a power
    /// concern, not an unlocked session. Status surfaces use
    /// this to escalate a failed lock above other failures —
    /// it never suppresses or reorders the action itself.
    pub fn is_security_relevant(self) -> bool {
        matches!(self, IdleAction::Lock)
    }
}

/// Format a delay for a status surface: `due now`,
/// `in 45s`, `in 5m`, `in 1h 5m`, `in 2d 3h`. Negative
/// delays read as due now. The output is bounded (at most a
/// day count plus one smaller unit) however large `secs`
/// is, so a hostile timeout cannot produce an unbounded
/// string.
pub fn format_idle_delay(secs: i64) -> String {
    if secs <= 0 {
        return "due now".to_string();
    }
    if secs > 365 * 86_400 {
        // Beyond a year the exact count is noise on a
        // status surface (and a hostile timeout would
        // otherwise print a 12-digit day count).
        return "in over a year".to_string();
    }
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rest = secs % 60;
    if days > 0 {
        if hours > 0 {
            format!("in {days}d {hours}h")
        } else {
            format!("in {days}d")
        }
    } else if hours > 0 {
        if mins > 0 {
            format!("in {hours}h {mins}m")
        } else {
            format!("in {hours}h")
        }
    } else if mins > 0 {
        if rest > 0 {
            format!("in {mins}m {rest}s")
        } else {
            format!("in {mins}m")
        }
    } else {
        format!("in {secs}s")
    }
}

/// Where one action stands in an [`IdlePreview`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleActionState {
    /// Timeout is "never" for this action.
    Disabled,
    /// Already fired in this idle period.
    Fired,
    /// Deadline (and any retry backoff) has passed: the next
    /// tick offers it.
    Due,
    /// Deadline has passed but a failed attempt is inside
    /// its retry backoff; offered again after the wait.
    RetryWait {
        /// Seconds until the retry may be offered.
        wait_secs: i64,
    },
    /// Armed and counting down (or waiting for a first
    /// activity baseline, when no countdown exists yet).
    Pending,
}

/// One action's row in an [`IdlePreview`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdlePreviewEntry {
    pub action: IdleAction,
    pub state: IdleActionState,
    /// Configured idle timeout; `None` = never.
    pub timeout_secs: Option<i64>,
    /// Seconds from the preview instant until the action is
    /// offered, when that is known: `Some(0)` when due.
    /// `None` when disabled, already fired, or no activity
    /// baseline exists yet.
    pub fires_in_secs: Option<i64>,
}

/// A read-only snapshot of what the watcher will do next,
/// for a status/power surface: every action in the order it
/// will be offered (actionable first by firing time, then
/// already-fired, then disabled), how long the session has
/// been idle, and which action is next.
///
/// Honest limits: a preview is a projection of the current
/// timeouts, power source, and activity anchor only. New
/// activity, a power-source switch, or a settings refresh
/// re-derives every deadline, so a surface must re-preview
/// rather than count down a stale snapshot; and previewing
/// performs nothing — the actuators are still owed exactly
/// as the module docs say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdlePreview {
    /// Seconds idle at the preview instant; `None` before
    /// any activity baseline exists.
    pub idle_secs: Option<i64>,
    pub on_ac: bool,
    /// The recorded activity anchor was implausibly far in
    /// the future (see the poison rule in `tick`): the next
    /// tick rebases it, so countdowns here are computed
    /// from a zero idle time and the loop should tick now
    /// rather than sleep on them.
    pub anchor_untrusted: bool,
    pub entries: Vec<IdlePreviewEntry>,
    /// The next action to be offered, if any is armed.
    pub next_action: Option<IdleAction>,
    /// Seconds until `next_action` is offered; mirrors
    /// `next_deadline_secs` except that an untrusted anchor
    /// reports the rebase tick as due now.
    pub next_fires_in_secs: Option<i64>,
}

impl IdlePreview {
    /// One bounded line for a status surface, e.g.
    /// `On AC · idle 5m · next: Lock in 10m · then Display
    /// off in 25m`, or `On battery · no idle actions
    /// pending`. At most four actions exist, so the line
    /// stays short however hostile the timeouts are.
    pub fn summary_line(&self) -> String {
        let source = if self.on_ac { "On AC" } else { "On battery" };
        let mut line = source.to_string();
        if self.anchor_untrusted {
            line.push_str(" · activity anchor untrusted, rechecking now");
            return line;
        }
        match self.idle_secs {
            Some(idle) if idle > 0 => {
                // Reuse the delay formatter without its "in".
                let idle_text = format_idle_delay(idle);
                line.push_str(" · idle ");
                line.push_str(idle_text.strip_prefix("in ").unwrap_or(&idle_text));
            }
            Some(_) => line.push_str(" · active"),
            None => line.push_str(" · no activity baseline yet"),
        }
        let mut upcoming = self
            .entries
            .iter()
            .filter(|entry| entry.fires_in_secs.is_some());
        match upcoming.next() {
            None => line.push_str(" · no idle actions pending"),
            Some(first) => {
                line.push_str(&format!(
                    " · next: {} {}",
                    first.action.label(),
                    format_idle_delay(first.fires_in_secs.unwrap_or(0))
                ));
                for entry in upcoming {
                    line.push_str(&format!(
                        " · then {} {}",
                        entry.action.label(),
                        format_idle_delay(entry.fires_in_secs.unwrap_or(0))
                    ));
                }
            }
        }
        line
    }
}

impl IdleWatcher {
    /// Project what will fire, in what order, and in how
    /// long, without mutating the watcher: previewing never
    /// fires, rearms, or rebases anything, and agrees with
    /// `tick`/`next_deadline_secs` on due, retry-backoff,
    /// fired, disabled, and poisoned-stamp handling, so a
    /// surface cannot promise a lock the tick would not
    /// offer (or hide one it would).
    pub fn preview(&self, now_secs: i64) -> IdlePreview {
        let anchor_untrusted = self
            .last_activity_secs
            .is_some_and(|last| last > now_secs.saturating_add(Self::MAX_FUTURE_SKEW_SECS));
        // A poisoned anchor rebases to `now` on the next
        // tick, so idle time restarts from zero there.
        let idle_secs = if anchor_untrusted {
            Some(0)
        } else {
            self.idle_secs(now_secs)
        };
        let mut entries: Vec<IdlePreviewEntry> = ACTIONS
            .iter()
            .enumerate()
            .map(|(i, action)| {
                let timeout_secs = self.timeout_secs(*action);
                let Some(timeout) = timeout_secs else {
                    return IdlePreviewEntry {
                        action: *action,
                        state: IdleActionState::Disabled,
                        timeout_secs: None,
                        fires_in_secs: None,
                    };
                };
                if self.fired[i] {
                    return IdlePreviewEntry {
                        action: *action,
                        state: IdleActionState::Fired,
                        timeout_secs,
                        fires_in_secs: None,
                    };
                }
                let Some(idle) = idle_secs else {
                    return IdlePreviewEntry {
                        action: *action,
                        state: IdleActionState::Pending,
                        timeout_secs,
                        fires_in_secs: None,
                    };
                };
                let retry = self.retry_not_before[i];
                let retry_wait = if retry
                    > now_secs.saturating_add(Self::MAX_FUTURE_SKEW_SECS + IDLE_RETRY_BACKOFF_SECS)
                {
                    0
                } else {
                    retry.saturating_sub(now_secs).max(0)
                };
                let remaining = timeout.saturating_sub(idle);
                let fires_in = remaining.max(retry_wait).max(0);
                let state = if fires_in == 0 {
                    IdleActionState::Due
                } else if remaining <= 0 {
                    IdleActionState::RetryWait {
                        wait_secs: retry_wait,
                    }
                } else {
                    IdleActionState::Pending
                };
                IdlePreviewEntry {
                    action: *action,
                    state,
                    timeout_secs,
                    fires_in_secs: Some(fires_in),
                }
            })
            .collect();
        // Actionable first in firing order (ties by action
        // declaration order, as `tick` fires them), then
        // fired, then disabled.
        entries.sort_by_key(|entry| {
            let rank = match entry.state {
                IdleActionState::Due
                | IdleActionState::RetryWait { .. }
                | IdleActionState::Pending => 0,
                IdleActionState::Fired => 1,
                IdleActionState::Disabled => 2,
            };
            (rank, entry.fires_in_secs.unwrap_or(i64::MAX), entry.action)
        });
        let next = entries.iter().find(|entry| entry.fires_in_secs.is_some());
        IdlePreview {
            idle_secs,
            on_ac: self.on_ac,
            anchor_untrusted,
            next_action: next.map(|entry| entry.action),
            next_fires_in_secs: if anchor_untrusted && next.is_some() {
                Some(0)
            } else {
                next.and_then(|entry| entry.fires_in_secs)
            },
            entries,
        }
    }
}

// ------------------------------------------------------------------
// Idle timeline planning + policy digest
// ------------------------------------------------------------------

/// Longest horizon a timeline plan looks ahead, in seconds
/// (one week). A larger caller horizon clamps to this: a
/// status surface promising an action months out is noise,
/// and the clamp keeps gap arithmetic far from overflow.
pub const MAX_IDLE_TIMELINE_HORIZON_SECS: i64 = 7 * 24 * 3600;

/// One scheduled point on an [`IdleTimelinePlan`]: an action,
/// when it fires relative to the plan instant, and the gap
/// since the previous milestone (so a surface can render
/// "Lock in 10m, then Sleep 5m later" without recomputing).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleMilestone {
    pub action: IdleAction,
    pub fires_in_secs: i64,
    pub gap_from_previous_secs: i64,
    pub security_relevant: bool,
}

/// The watcher's future as an ordered timeline within a
/// horizon, derived from [`IdleWatcher::preview`] so it
/// agrees with `tick` on due/retry/fired/disabled handling.
/// Planning performs nothing; new activity or a power-source
/// switch re-derives every milestone, so surfaces re-plan
/// rather than counting down a stale timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdleTimelinePlan {
    pub milestones: Vec<IdleMilestone>,
    /// Armed actions firing beyond the horizon.
    pub beyond_horizon: usize,
    /// Actions already fired in this idle period.
    pub fired: usize,
    /// Actions whose timeout is "never".
    pub disabled: usize,
    /// When the security-relevant action (lock) fires, if it
    /// is armed at all — even beyond the horizon, so a
    /// surface can always answer "when does it lock?".
    pub lock_fires_in_secs: Option<i64>,
    pub horizon_secs: i64,
    pub anchor_untrusted: bool,
}

impl IdleTimelinePlan {
    /// One bounded line, e.g. `Lock in 10m · Sleep 5m later ·
    /// 1 more beyond the horizon`, or `No idle actions
    /// scheduled`. At most four actions exist, so the line
    /// stays short however hostile the timeouts are.
    pub fn summary_line(&self) -> String {
        if self.anchor_untrusted {
            return "Activity anchor untrusted, rechecking now".to_string();
        }
        if self.milestones.is_empty() {
            return match self.lock_fires_in_secs {
                Some(secs) => format!("Lock {}", format_idle_delay(secs)),
                None => "No idle actions scheduled".to_string(),
            };
        }
        let mut parts: Vec<String> = Vec::new();
        for (i, milestone) in self.milestones.iter().enumerate() {
            if i == 0 {
                parts.push(format!(
                    "{} {}",
                    milestone.action.label(),
                    format_idle_delay(milestone.fires_in_secs)
                ));
            } else if milestone.gap_from_previous_secs <= 0 {
                parts.push(format!("{} at the same time", milestone.action.label()));
            } else {
                let gap = format_idle_delay(milestone.gap_from_previous_secs);
                let gap = gap.strip_prefix("in ").unwrap_or(&gap);
                parts.push(format!("{} {gap} later", milestone.action.label()));
            }
        }
        if self.beyond_horizon > 0 {
            parts.push(format!("{} more beyond the horizon", self.beyond_horizon));
        }
        parts.join(" · ")
    }
}

impl IdleWatcher {
    /// Plan the idle timeline from `now_secs`, looking ahead
    /// at most `horizon_secs` (clamped to
    /// `0..=MAX_IDLE_TIMELINE_HORIZON_SECS`). Milestones are
    /// in firing order — the preview's order, which is the
    /// order `tick` offers them.
    pub fn timeline_plan(&self, now_secs: i64, horizon_secs: i64) -> IdleTimelinePlan {
        let horizon_secs = horizon_secs.clamp(0, MAX_IDLE_TIMELINE_HORIZON_SECS);
        let preview = self.preview(now_secs);
        let mut milestones: Vec<IdleMilestone> = Vec::new();
        let mut beyond_horizon = 0usize;
        let mut fired = 0usize;
        let mut disabled = 0usize;
        let mut lock_fires_in_secs = None;
        for entry in &preview.entries {
            match entry.state {
                IdleActionState::Fired => fired += 1,
                IdleActionState::Disabled => disabled += 1,
                _ => {}
            }
            let Some(fires_in) = entry.fires_in_secs else {
                continue;
            };
            if entry.action.is_security_relevant() {
                lock_fires_in_secs = Some(fires_in.max(0));
            }
            if fires_in > horizon_secs {
                beyond_horizon += 1;
                continue;
            }
            let previous = milestones.last().map(|m| m.fires_in_secs).unwrap_or(0);
            milestones.push(IdleMilestone {
                action: entry.action,
                fires_in_secs: fires_in.max(0),
                gap_from_previous_secs: fires_in.saturating_sub(previous).max(0),
                security_relevant: entry.action.is_security_relevant(),
            });
        }
        IdleTimelinePlan {
            milestones,
            beyond_horizon,
            fired,
            disabled,
            lock_fires_in_secs,
            horizon_secs,
            anchor_untrusted: preview.anchor_untrusted,
        }
    }
}

/// A risky ordering in an idle policy. These never change
/// what the watcher does; a settings surface shows them so
/// the user sees, for example, that the machine sleeps
/// before it ever locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdlePolicyWarning {
    /// No idle lock: the session stays unlocked however long
    /// it sits, unless another action intervenes.
    LockDisabled,
    /// Sleep fires before lock, so the session can suspend
    /// unlocked (wake may still require sign-in, but the
    /// idle lock itself never lands first).
    SleepBeforeLock,
    /// Hibernate fires before sleep, skipping the lighter
    /// state the user probably expected first.
    HibernateBeforeSleep,
    /// The display stays on past sleep, so "display off"
    /// can never be observed before the machine suspends.
    DisplayAfterSleep,
    /// Every action is "never": idling changes nothing.
    NoActionsEnabled,
}

impl IdlePolicyWarning {
    pub fn label(self) -> &'static str {
        match self {
            IdlePolicyWarning::LockDisabled => "Idle lock is off",
            IdlePolicyWarning::SleepBeforeLock => "Sleep happens before lock",
            IdlePolicyWarning::HibernateBeforeSleep => "Hibernate happens before sleep",
            IdlePolicyWarning::DisplayAfterSleep => "Display off is after sleep",
            IdlePolicyWarning::NoActionsEnabled => "No idle actions are enabled",
        }
    }
}

/// A digest of one idle policy (power-plan timeouts plus the
/// lock timeout): what is enabled, what fires first, and
/// which orderings look wrong. Pure over the timeout values,
/// so a settings surface can digest a *proposed* policy
/// before applying it, on either power source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdlePolicyDigest {
    pub enabled_count: usize,
    pub disabled_count: usize,
    /// Earliest enabled action and its timeout in seconds;
    /// ties break by action declaration order, as `tick`
    /// fires them.
    pub earliest: Option<(IdleAction, i64)>,
    /// The lock timeout in seconds; `None` = never locks.
    pub lock_timeout_secs: Option<i64>,
    pub warnings: Vec<IdlePolicyWarning>,
}

impl IdlePolicyDigest {
    /// One bounded line, e.g. `3 idle actions on, first: Lock
    /// after 10m`, plus a warning count when any apply.
    pub fn summary_line(&self) -> String {
        let mut line = match self.earliest {
            Some((action, secs)) => {
                let delay = format_idle_delay(secs);
                let delay = delay.strip_prefix("in ").unwrap_or(&delay);
                format!(
                    "{} idle actions on, first: {} after {delay}",
                    self.enabled_count,
                    action.label()
                )
            }
            None => "No idle actions on".to_string(),
        };
        if !self.warnings.is_empty() {
            line.push_str(&format!(" ({} warning(s))", self.warnings.len()));
        }
        line
    }
}

/// Digest `timeouts` (minutes, 0 = never) plus
/// `lock_idle_timeout_secs` (seconds, 0 or negative = never,
/// matching [`IdleWatcher`]). Hostile magnitudes are safe:
/// minute timeouts widen to `i64` before scaling, so even
/// `u32::MAX` minutes cannot overflow.
pub fn idle_policy_digest(
    timeouts: EffectiveTimeouts,
    lock_idle_timeout_secs: i64,
) -> IdlePolicyDigest {
    let mins = |m: u32| (m > 0).then(|| i64::from(m) * 60);
    let table: [(IdleAction, Option<i64>); 4] = [
        (IdleAction::DisplayOff, mins(timeouts.display_mins)),
        (
            IdleAction::Lock,
            (lock_idle_timeout_secs > 0).then_some(lock_idle_timeout_secs),
        ),
        (IdleAction::SleepRequest, mins(timeouts.sleep_mins)),
        (IdleAction::HibernateRequest, mins(timeouts.hibernate_mins)),
    ];
    let enabled: Vec<(IdleAction, i64)> = table
        .iter()
        .filter_map(|(action, secs)| secs.map(|s| (*action, s)))
        .collect();
    let earliest = enabled
        .iter()
        .min_by_key(|(action, secs)| (*secs, *action))
        .copied();
    let get = |want: IdleAction| table.iter().find(|(a, _)| *a == want).and_then(|(_, s)| *s);
    let lock = get(IdleAction::Lock);
    let sleep = get(IdleAction::SleepRequest);
    let mut warnings = Vec::new();
    if enabled.is_empty() {
        warnings.push(IdlePolicyWarning::NoActionsEnabled);
    }
    if lock.is_none() {
        warnings.push(IdlePolicyWarning::LockDisabled);
    }
    if let (Some(sleep), Some(lock)) = (sleep, lock) {
        if sleep < lock {
            warnings.push(IdlePolicyWarning::SleepBeforeLock);
        }
    }
    if let (Some(hibernate), Some(sleep)) = (get(IdleAction::HibernateRequest), sleep) {
        if hibernate < sleep {
            warnings.push(IdlePolicyWarning::HibernateBeforeSleep);
        }
    }
    if let (Some(display), Some(sleep)) = (get(IdleAction::DisplayOff), sleep) {
        if display > sleep {
            warnings.push(IdlePolicyWarning::DisplayAfterSleep);
        }
    }
    IdlePolicyDigest {
        enabled_count: enabled.len(),
        disabled_count: table.len() - enabled.len(),
        earliest,
        lock_timeout_secs: lock,
        warnings,
    }
}

#[cfg(test)]
mod shell_scope_idle_tests {
    use super::*;

    fn timeouts(display_mins: u32, sleep_mins: u32, hibernate_mins: u32) -> EffectiveTimeouts {
        EffectiveTimeouts {
            display_mins,
            sleep_mins,
            hibernate_mins,
        }
    }

    #[test]
    fn timeline_orders_milestones_with_gaps_and_horizon() {
        let mut w = IdleWatcher::new(timeouts(30, 15, 0), 600, true);
        w.note_activity(1_000);
        let plan = w.timeline_plan(1_000, 1_200);
        assert_eq!(
            plan.milestones
                .iter()
                .map(|m| (m.action, m.fires_in_secs, m.gap_from_previous_secs))
                .collect::<Vec<_>>(),
            vec![
                (IdleAction::Lock, 600, 600),
                (IdleAction::SleepRequest, 900, 300),
            ]
        );
        assert!(plan.milestones[0].security_relevant);
        assert_eq!(plan.beyond_horizon, 1, "display off is past the horizon");
        assert_eq!(plan.disabled, 1, "hibernate is never");
        assert_eq!(plan.fired, 0);
        assert_eq!(plan.lock_fires_in_secs, Some(600));
        assert!(plan.summary_line().contains("Lock in 10m"));
        assert!(plan.summary_line().contains("Sleep 5m later"));
        assert!(plan.summary_line().contains("1 more beyond the horizon"));
        // Planning fired nothing.
        assert_eq!(w.tick(1_600), vec![IdleAction::Lock]);
    }

    #[test]
    fn timeline_counts_fired_and_clamps_horizon() {
        let mut w = IdleWatcher::new(timeouts(5, 0, 0), 60, false);
        w.note_activity(0);
        assert_eq!(w.tick(300), vec![IdleAction::Lock, IdleAction::DisplayOff]);
        let plan = w.timeline_plan(300, i64::MAX);
        assert_eq!(plan.horizon_secs, MAX_IDLE_TIMELINE_HORIZON_SECS);
        assert_eq!(plan.fired, 2);
        assert_eq!(plan.disabled, 2);
        assert!(plan.milestones.is_empty());
        assert_eq!(plan.lock_fires_in_secs, None, "lock already fired");
        assert_eq!(plan.summary_line(), "No idle actions scheduled");
        // Negative horizon clamps to zero; due actions still show.
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 60, true);
        w.note_activity(0);
        let plan = w.timeline_plan(120, -5);
        assert_eq!(plan.horizon_secs, 0);
        assert_eq!(plan.milestones.len(), 1);
        assert_eq!(plan.milestones[0].fires_in_secs, 0);
    }

    #[test]
    fn policy_digest_flags_sleep_before_lock() {
        // Sleep at 5m, lock at 10m: suspends unlocked.
        let digest = idle_policy_digest(timeouts(2, 5, 3), 600);
        assert_eq!(digest.enabled_count, 4);
        assert_eq!(digest.disabled_count, 0);
        assert_eq!(digest.earliest, Some((IdleAction::DisplayOff, 120)));
        assert_eq!(digest.lock_timeout_secs, Some(600));
        assert!(digest
            .warnings
            .contains(&IdlePolicyWarning::SleepBeforeLock));
        assert!(digest
            .warnings
            .contains(&IdlePolicyWarning::HibernateBeforeSleep));
        assert!(!digest
            .warnings
            .contains(&IdlePolicyWarning::DisplayAfterSleep));
        assert!(digest
            .summary_line()
            .contains("first: Display off after 2m"));
        // Equal timeouts are not "before": tick order decides.
        let digest = idle_policy_digest(timeouts(0, 10, 0), 600);
        assert!(!digest
            .warnings
            .contains(&IdlePolicyWarning::SleepBeforeLock));
        assert_eq!(digest.earliest, Some((IdleAction::Lock, 600)));
    }

    #[test]
    fn policy_digest_handles_disabled_and_hostile_values() {
        let digest = idle_policy_digest(timeouts(0, 0, 0), 0);
        assert_eq!(digest.enabled_count, 0);
        assert_eq!(digest.earliest, None);
        assert_eq!(digest.lock_timeout_secs, None);
        assert!(digest
            .warnings
            .contains(&IdlePolicyWarning::NoActionsEnabled));
        assert!(digest.warnings.contains(&IdlePolicyWarning::LockDisabled));
        assert!(digest.summary_line().contains("No idle actions on"));
        // Negative lock timeout is "never", as in the watcher.
        let digest = idle_policy_digest(timeouts(1, 0, 0), -30);
        assert_eq!(digest.lock_timeout_secs, None);
        assert!(digest.warnings.contains(&IdlePolicyWarning::LockDisabled));
        // Hostile magnitudes neither overflow nor unbound output.
        let digest = idle_policy_digest(timeouts(u32::MAX, u32::MAX, u32::MAX), i64::MAX);
        assert_eq!(digest.enabled_count, 4);
        assert!(digest.summary_line().len() < 120);
        for warning in &digest.warnings {
            assert!(!warning.label().is_empty());
        }
    }
}
#[cfg(test)]
mod preview_tests {
    use super::*;

    fn timeouts(display_mins: u32, sleep_mins: u32, hibernate_mins: u32) -> EffectiveTimeouts {
        EffectiveTimeouts {
            display_mins,
            sleep_mins,
            hibernate_mins,
        }
    }

    #[test]
    fn preview_orders_by_firing_time_and_agrees_with_tick() {
        let mut w = IdleWatcher::new(timeouts(30, 10, 0), 120, true);
        w.note_activity(1_000);
        let preview = w.preview(1_060);
        assert_eq!(preview.idle_secs, Some(60));
        assert_eq!(preview.next_action, Some(IdleAction::Lock));
        assert_eq!(preview.next_fires_in_secs, Some(60));
        assert_eq!(preview.next_fires_in_secs, w.next_deadline_secs(1_060));
        let order: Vec<IdleAction> = preview.entries.iter().map(|e| e.action).collect();
        assert_eq!(
            order,
            vec![
                IdleAction::Lock,
                IdleAction::SleepRequest,
                IdleAction::DisplayOff,
                IdleAction::HibernateRequest,
            ],
            "actionable by firing time, disabled last"
        );
        assert_eq!(preview.entries[3].state, IdleActionState::Disabled);
        // Previewing mutated nothing: the tick still fires.
        assert_eq!(w.tick(1_120), vec![IdleAction::Lock]);
        let after = w.preview(1_120);
        assert_eq!(after.next_action, Some(IdleAction::SleepRequest));
        assert!(after
            .entries
            .iter()
            .any(|e| e.action == IdleAction::Lock && e.state == IdleActionState::Fired));
        assert!(preview.summary_line().contains("next: Lock in 1m"));
    }

    #[test]
    fn preview_shows_due_and_retry_wait() {
        let mut w = IdleWatcher::new(timeouts(5, 0, 0), 60, false);
        w.note_activity(0);
        assert_eq!(w.tick(300), vec![IdleAction::Lock, IdleAction::DisplayOff]);
        assert!(w.rearm(IdleAction::Lock, 300));
        let preview = w.preview(330);
        let lock = preview
            .entries
            .iter()
            .find(|e| e.action == IdleAction::Lock)
            .unwrap();
        assert_eq!(
            lock.state,
            IdleActionState::RetryWait {
                wait_secs: IDLE_RETRY_BACKOFF_SECS - 30
            }
        );
        assert_eq!(lock.fires_in_secs, Some(30));
        assert_eq!(preview.next_action, Some(IdleAction::Lock));
        // Once the backoff passes the preview says due, and
        // the tick agrees.
        assert_eq!(w.preview(360).entries[0].state, IdleActionState::Due);
        assert_eq!(w.tick(360), vec![IdleAction::Lock]);
    }

    #[test]
    fn preview_without_baseline_or_pending_actions() {
        let w = IdleWatcher::new(timeouts(5, 0, 0), 60, true);
        let preview = w.preview(10_000);
        assert_eq!(preview.idle_secs, None);
        assert_eq!(preview.next_action, None);
        assert!(preview.entries.iter().all(|e| e.fires_in_secs.is_none()));
        assert!(preview.summary_line().contains("no activity baseline"));

        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 0, false);
        w.note_activity(0);
        let preview = w.preview(999_999);
        assert_eq!(preview.next_action, None);
        assert!(preview
            .entries
            .iter()
            .all(|e| e.state == IdleActionState::Disabled));
        assert!(preview.summary_line().contains("no idle actions pending"));
    }

    #[test]
    fn preview_hostile_values_never_panic_or_unbound() {
        // Absurd timeouts and clock readings at both ends.
        let mut w = IdleWatcher::new(timeouts(u32::MAX, u32::MAX, u32::MAX), i64::MAX, true);
        w.note_activity(i64::MIN);
        let preview = w.preview(i64::MAX);
        assert!(preview.summary_line().len() < 200);
        assert_eq!(format_idle_delay(i64::MAX).len() < 24, true);
        assert_eq!(format_idle_delay(-5), "due now");
        assert_eq!(format_idle_delay(3_661), "in 1h 1m");
        // Poisoned anchor: flagged, recheck due now, and the
        // following tick rebases instead of firing blind.
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 300, true);
        w.note_activity(10_000_000_000);
        let preview = w.preview(1_000);
        assert!(preview.anchor_untrusted);
        assert_eq!(preview.next_fires_in_secs, Some(0));
        assert!(w.tick(1_000).is_empty());
        assert!(!w.preview(1_000).anchor_untrusted);
        assert!(IdleAction::Lock.is_security_relevant());
        assert!(!IdleAction::SleepRequest.is_security_relevant());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_future_poisoned_activity_still_locks() {
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 300, true);
        w.note_activity(10_000_000_000);
        // Wall clock is far behind the recorded activity: the
        // anchor is poison, not a small clock step, so idle
        // time accrues from now instead of never.
        assert!(w.tick(1_000).is_empty());
        assert_eq!(w.tick(1_300), vec![IdleAction::Lock]);
    }

    #[test]
    fn proof8_future_poisoned_retry_still_retries() {
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 300, true);
        w.note_activity(0);
        assert_eq!(w.tick(300), vec![IdleAction::Lock]);
        assert!(w.rearm(IdleAction::Lock, 10_000_000_000));
        assert_eq!(w.tick(400), vec![IdleAction::Lock]);
    }
    use super::*;

    fn timeouts(display_mins: u32, sleep_mins: u32, hibernate_mins: u32) -> EffectiveTimeouts {
        EffectiveTimeouts {
            display_mins,
            sleep_mins,
            hibernate_mins,
        }
    }

    #[test]
    fn fires_in_deadline_order_not_declaration_order() {
        // Lock 60s, hibernate 5m, sleep 10m, display 30m: one
        // long jump returns all four sorted by deadline.
        let mut w = IdleWatcher::new(timeouts(30, 10, 5), 60, true);
        w.note_activity(1_000);
        assert_eq!(
            w.tick(1_000 + 31 * 60),
            vec![
                IdleAction::Lock,
                IdleAction::HibernateRequest,
                IdleAction::SleepRequest,
                IdleAction::DisplayOff,
            ]
        );
    }

    #[test]
    fn stepwise_ticks_and_tie_break() {
        // Display and lock share a 300s deadline: display first.
        let mut w = IdleWatcher::new(timeouts(5, 10, 20), 300, false);
        w.note_activity(0);
        assert!(w.tick(299).is_empty());
        assert_eq!(w.tick(300), vec![IdleAction::DisplayOff, IdleAction::Lock]);
        assert!(w.tick(599).is_empty());
        assert_eq!(w.tick(600), vec![IdleAction::SleepRequest]);
        assert_eq!(w.tick(1200), vec![IdleAction::HibernateRequest]);
    }

    #[test]
    fn each_action_fires_once_per_idle_period() {
        let mut w = IdleWatcher::new(timeouts(5, 10, 0), 0, true);
        w.note_activity(0);
        assert_eq!(w.tick(600).len(), 2);
        assert!(w.tick(601).is_empty());
        assert!(w.tick(1_000_000).is_empty());
    }

    #[test]
    fn activity_resets_fired_flags_and_anchor() {
        let mut w = IdleWatcher::new(timeouts(5, 0, 0), 120, true);
        w.note_activity(0);
        assert_eq!(w.tick(300), vec![IdleAction::Lock, IdleAction::DisplayOff]);
        w.note_activity(10_000);
        assert!(w.tick(10_119).is_empty());
        assert_eq!(w.tick(10_120), vec![IdleAction::Lock]);
        assert_eq!(w.tick(10_300), vec![IdleAction::DisplayOff]);
    }

    #[test]
    fn zero_timeouts_never_fire() {
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 0, true);
        w.note_activity(0);
        assert!(w.tick(i64::MAX / 2).is_empty());
        assert_eq!(w.next_deadline_secs(0), None);
        // A negative lock timeout (hand-built policy) is "never"
        // too, and a lone enabled action still fires.
        let mut w = IdleWatcher::new(timeouts(0, 1, 0), -5, false);
        w.note_activity(0);
        assert_eq!(w.tick(60), vec![IdleAction::SleepRequest]);
        assert_eq!(w.next_deadline_secs(60), None);
    }

    #[test]
    fn ac_dc_switch_shorter_deadline_fires_on_next_tick() {
        // On AC the display timeout is 30m; unplugged at 10m
        // idle, the 5m battery deadline is already passed, so
        // the next tick fires it (documented, honest behaviour).
        let mut w = IdleWatcher::new(timeouts(30, 0, 0), 0, true);
        w.note_activity(0);
        assert!(w.tick(600).is_empty());
        w.set_on_ac(false, timeouts(5, 0, 0));
        assert!(!w.on_ac());
        assert_eq!(w.next_deadline_secs(600), Some(0));
        assert_eq!(w.tick(600), vec![IdleAction::DisplayOff]);
        // Switching back does not refire within the idle period.
        w.set_on_ac(true, timeouts(30, 0, 0));
        assert!(w.tick(3600).is_empty());
    }

    #[test]
    fn ac_dc_switch_longer_deadline_delays() {
        let mut w = IdleWatcher::new(timeouts(5, 0, 0), 0, false);
        w.note_activity(0);
        assert!(w.tick(240).is_empty());
        w.set_on_ac(true, timeouts(30, 0, 0));
        assert!(w.tick(300).is_empty(), "AC deadline not reached");
        assert_eq!(w.next_deadline_secs(300), Some(1500));
        assert_eq!(w.tick(1800), vec![IdleAction::DisplayOff]);
    }

    #[test]
    fn backwards_clock_neither_fires_nor_refires() {
        let mut w = IdleWatcher::new(timeouts(5, 10, 0), 0, true);
        w.note_activity(10_000);
        assert!(w.tick(5_000).is_empty(), "backwards step: no fire");
        assert_eq!(
            w.next_deadline_secs(5_000),
            Some(300),
            "elapsed clamps to zero"
        );
        assert_eq!(w.tick(10_300), vec![IdleAction::DisplayOff]);
        // Another backwards step, then recovery past both
        // deadlines: only the unfired action fires.
        assert!(w.tick(0).is_empty());
        assert_eq!(w.tick(10_600), vec![IdleAction::SleepRequest]);
        // Activity itself rebases even onto a backwards clock.
        w.note_activity(100);
        assert_eq!(w.last_activity_secs(), Some(100));
        assert_eq!(
            w.tick(400),
            vec![IdleAction::DisplayOff],
            "re-armed from the rebased anchor"
        );
    }

    #[test]
    fn first_tick_seeds_baseline_without_firing() {
        let mut w = IdleWatcher::new(timeouts(5, 0, 0), 60, true);
        assert_eq!(w.next_deadline_secs(1_000_000), None);
        assert!(w.tick(1_000_000).is_empty());
        assert_eq!(w.last_activity_secs(), Some(1_000_000));
        assert_eq!(w.tick(1_000_060), vec![IdleAction::Lock]);
    }

    #[test]
    fn next_deadline_tracks_nearest_unfired() {
        let mut w = IdleWatcher::new(timeouts(10, 30, 0), 120, true);
        w.note_activity(1_000);
        assert_eq!(w.next_deadline_secs(1_000), Some(120));
        assert_eq!(w.next_deadline_secs(1_060), Some(60));
        assert_eq!(w.tick(1_120), vec![IdleAction::Lock]);
        assert_eq!(w.next_deadline_secs(1_120), Some(480));
        // Overdue but not yet ticked: wake immediately.
        assert_eq!(w.next_deadline_secs(5_000), Some(0));
        assert_eq!(
            w.tick(5_000),
            vec![IdleAction::DisplayOff, IdleAction::SleepRequest]
        );
        assert_eq!(w.next_deadline_secs(5_000), None, "all fired");
    }

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-idlewatcher-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    #[test]
    fn loader_reads_synced_plan_and_lock_policy() {
        let r = roots("load");
        let plan_file = crate::settings_applet_consumers::power_plan_file(&r);
        std::fs::create_dir_all(plan_file.parent().unwrap()).unwrap();
        std::fs::write(
            &plan_file,
            "plan.id=test\nac.display_mins=7\nac.sleep_mins=0\nac.hibernate_mins=0\n\
             dc.display_mins=2\ndc.sleep_mins=3\ndc.hibernate_mins=0\n",
        )
        .unwrap();
        let mut policy = LockPolicy::default();
        policy.idle_timeout_secs = 90;

        let mut w = IdleWatcher::load(&r, false, &policy);
        assert!(!w.on_ac());
        assert_eq!(w.timeouts(), timeouts(2, 3, 0));
        assert_eq!(w.lock_idle_timeout_secs(), 90);
        w.note_activity(0);
        assert_eq!(w.tick(90), vec![IdleAction::Lock]);
        assert_eq!(w.tick(120), vec![IdleAction::DisplayOff]);
        assert_eq!(w.tick(180), vec![IdleAction::SleepRequest]);

        let w_ac = IdleWatcher::load(&r, true, &policy);
        assert_eq!(w_ac.timeouts(), timeouts(7, 0, 0));

        // Empty roots fall back exactly as effective_timeouts_now
        // does (Balanced defaults), never to invented values.
        let empty = roots("empty");
        let w = IdleWatcher::load(&empty, true, &policy);
        assert_eq!(w.timeouts(), effective_timeouts_now(&empty, true));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn failed_action_can_be_rearmed_and_refires() {
        let timeouts = EffectiveTimeouts {
            display_mins: 0,
            sleep_mins: 0,
            hibernate_mins: 0,
        };
        let mut w = IdleWatcher::new(timeouts, 60, true);
        w.note_activity(1_000);
        assert_eq!(w.tick(1_061), vec![IdleAction::Lock]);
        // Actuator failed: rearm, next tick offers Lock again.
        assert!(w.rearm(IdleAction::Lock, 1_061));
        // Backoff: not offered again immediately...
        assert!(w.tick(1_062).is_empty());
        // ...but retries after the backoff window.
        assert_eq!(
            w.tick(1_061 + IDLE_RETRY_BACKOFF_SECS),
            vec![IdleAction::Lock]
        );
        // Without rearm it does not refire this idle period.
        assert!(w.tick(1_200).is_empty());
        // Rearming an action that never fired is a no-op.
        assert!(!w.rearm(IdleAction::SleepRequest, 1_200));
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    fn timeouts(display_mins: u32, sleep_mins: u32, hibernate_mins: u32) -> EffectiveTimeouts {
        EffectiveTimeouts {
            display_mins,
            sleep_mins,
            hibernate_mins,
        }
    }
    #[test]
    fn proof20_next_deadline_retry_poison_is_due_now() {
        let mut w = IdleWatcher::new(timeouts(0, 0, 0), 300, true);
        w.note_activity(0);
        assert_eq!(w.tick(300), vec![IdleAction::Lock]);
        assert!(w.rearm(IdleAction::Lock, 10_000_000_000));
        // tick() treats the far-future retry stamp as poison and
        // refires; the sleep deadline must agree, not park the
        // loop for ~317 years so tick is never called again.
        assert_eq!(w.next_deadline_secs(400), Some(0));
    }
}
