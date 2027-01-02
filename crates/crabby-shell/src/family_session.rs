//! Session watcher model over [`crate::family_usage`].
//!
//! [`FamilySessionWatcher`] is the ticking half the usage
//! accounting module left owed: a caller that believes a
//! child's session is active calls [`FamilySessionWatcher::tick`]
//! periodically with the current time, and the watcher accrues
//! the elapsed seconds, records whole minutes through
//! `family_usage::record_usage` (at most one guarded write per
//! minute of session time, remainder carried), and reports the
//! current [`FamilyDecision`] plus the events a shell would
//! surface: decision-kind transitions, once-per-threshold
//! low-remaining-time warnings, and entry into a blocked state.
//!
//! Semantics worth knowing:
//!
//! * The first tick only seeds the baseline; it records
//!   nothing. Time before the watcher starts is not counted.
//! * A backwards clock step accrues nothing and rebases the
//!   baseline, so a later tick measures from the stepped-to
//!   time rather than double-counting or going negative.
//! * Minutes are attributed to the `date` of the tick that
//!   records them; a session spanning midnight books the
//!   whole recorded chunk to the later date. The caller owns
//!   the calendar (this module never reads a clock).
//! * Usage keeps accruing and recording while the decision is
//!   blocked: the accounting records time actually spent, and
//!   ending the session is the enforcer's job, not the
//!   watcher's.
//! * If recording fails (corrupt or hostile usage state), the
//!   error propagates, the accrued seconds are kept for retry
//!   on the next tick or [`FamilySessionWatcher::flush`], and
//!   the decision is still computed fail-closed via
//!   `family_decision_now`; its events are queued and delivered
//!   with the next successful tick, so a blocked transition
//!   during an outage is not silently swallowed.
//!
//! App identity: a watcher may carry the exact app being
//! launched/foregrounded ([`FamilySessionWatcher::new_with_app`]
//! / [`FamilySessionWatcher::set_app`]; the session-services
//! tick refreshes it each tick from the foreground-app feed
//! seam, [`crate::foreground_app`]). Ticks then consult
//! the allowed-apps list via `family_launch_decision_now` and
//! surface the full [`FamilyLaunchDecision`] in
//! [`SessionTick::launch_decision`]; the legacy `decision`
//! field is its lossy mapping (app refusal reads as
//! `CategoryBlocked(app)`, corrupt state as `Bedtime`), so
//! existing event consumers keep working. With no app
//! identity configured, `launch_decision` is `None` — the
//! allowlist was not consulted and no pass is fabricated.
//!
//! Honest limits: this is a model, not a session observer.
//! Nothing here watches a live login session, proves the child
//! is the one at the keyboard, notices idle/lock/switch-user,
//! or enforces anything at login or lock. A caller must decide
//! when a session is active, tick while it is, and act on the
//! decision and events; that live wiring and the login/lock
//! enforcement are still owed. Minutes between the last tick
//! and a crash are simply not counted.

use std::io;

use crate::family_usage::{
    family_decision_now, family_launch_decision_now, legacy_decision, record_usage,
};
use crate::settings_applet_backends::BackendRoots;
use crate::settings_applet_consumers::{FamilyDecision, FamilyLaunchDecision};

/// Remaining-minutes thresholds that raise a one-shot
/// [`SessionEvent::Warning`], highest first. A warning re-arms
/// when the remaining time rises back above its threshold
/// (for example on a new date), so it can fire again.
pub const WARNING_THRESHOLDS_MINS: [u32; 2] = [15, 5];

/// Most screen time one tick may accrue (15 minutes): gaps
/// longer than this are sleep/clock jumps, not usage.
pub const MAX_ACCRUE_PER_TICK_SECS: u64 = 15 * 60;

/// Most events queued during a recording outage (proof36):
/// a long outage with a toggling decision must not grow the
/// queue without bound. Oldest non-Blocked events drop
/// first, so the latest Blocked transition survives.
pub const MAX_PENDING_EVENTS: usize = 64;

/// Identity rules mirroring the gate seam / family model
/// (proof36): a junk child/category/app identity must be
/// refused before accruing, not ticked as a ready watcher
/// whose gate publish then fails against a stale seam.
fn validate_identity(child: &str, category: Option<&str>, app: Option<&str>) -> io::Result<()> {
    fn clean(what: &str, value: &str, max: usize) -> io::Result<()> {
        if value.is_empty()
            || value.len() > max
            || value.trim() != value
            || value.eq_ignore_ascii_case("none")
            || value.chars().any(|c| {
                c.is_control()
                    || crate::settings_bundle::is_bidi_or_zero_width(c)
                    || matches!(c, '\u{2028}' | '\u{2029}')
                    || (c.is_whitespace() && c != ' ')
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid {what} identity: {value:?}",
                    value = crate::core::bounded_echo(value)
                ),
            ));
        }
        Ok(())
    }
    clean("child", child, 64)?;
    if child.contains(['=', ':']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid child identity: {child:?}",
                child = crate::core::bounded_echo(&child)
            ),
        ));
    }
    if let Some(category) = category {
        clean("category", category, 64)?;
    }
    if let Some(app) = app {
        clean("app", app, 96)?;
    }
    Ok(())
}

/// Something a shell would surface to the child or parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// The decision *kind* changed (for example `Allowed` to
    /// `Bedtime`). A change in `remaining_mins` alone, or in
    /// which category is blocked, is not a kind change and
    /// does not raise this.
    DecisionChanged {
        from: FamilyDecision,
        to: FamilyDecision,
    },
    /// Remaining screen time crossed a warning threshold
    /// downwards. Carries the remaining minutes at crossing;
    /// a jump across both thresholds in one tick raises a
    /// single warning with the current remainder.
    Warning { remaining_mins: u32 },
    /// The decision entered a blocked state (`Bedtime`,
    /// `ScreenTimeExhausted`, or `CategoryBlocked`), including
    /// a watcher whose very first tick is already blocked.
    Blocked(FamilyDecision),
}

/// Outcome of one [`FamilySessionWatcher::tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionTick {
    /// Decision after any minutes recorded by this tick.
    /// Legacy enum: when an app identity is configured this
    /// is the lossy mapping of `launch_decision`.
    pub decision: FamilyDecision,
    /// Full launch decision for the configured app identity,
    /// or `None` when no app identity is configured (the
    /// allowed-apps list was not consulted this tick).
    pub launch_decision: Option<FamilyLaunchDecision>,
    /// Whole minutes this tick wrote to the usage state.
    pub recorded_mins: u32,
    /// Events raised by this tick (plus any queued during an
    /// earlier recording outage), in the order they arose.
    pub events: Vec<SessionEvent>,
}

/// Decision kind for transition detection: payloads
/// (`remaining_mins`, blocked category) do not count.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DecisionKind {
    NoProfile,
    Allowed,
    Bedtime,
    ScreenTimeExhausted,
    CategoryBlocked,
}

fn kind(decision: &FamilyDecision) -> DecisionKind {
    match decision {
        FamilyDecision::NoProfile => DecisionKind::NoProfile,
        FamilyDecision::Allowed { .. } => DecisionKind::Allowed,
        FamilyDecision::Bedtime => DecisionKind::Bedtime,
        FamilyDecision::ScreenTimeExhausted => DecisionKind::ScreenTimeExhausted,
        FamilyDecision::CategoryBlocked(_) => DecisionKind::CategoryBlocked,
    }
}

fn is_blocked(decision: &FamilyDecision) -> bool {
    // NoProfile is blocked too: a profile deleted or renamed
    // mid-session must raise the same lock signal as bedtime,
    // not silently stop enforcing.
    matches!(
        kind(decision),
        DecisionKind::Bedtime
            | DecisionKind::ScreenTimeExhausted
            | DecisionKind::CategoryBlocked
            | DecisionKind::NoProfile
    )
}

/// Watcher for one child's session. See the module docs for
/// the accrual, warning, and failure semantics.
#[derive(Clone, Debug)]
pub struct FamilySessionWatcher {
    child: String,
    category: Option<String>,
    /// Exact app identity being launched/foregrounded, when
    /// the caller knows it; `None` = identity unknown, so no
    /// allowed-apps check is claimed.
    app: Option<String>,
    last_launch_decision: Option<FamilyLaunchDecision>,
    last_tick_secs: Option<i64>,
    accrued_unrecorded_secs: u64,
    last_decision: Option<FamilyDecision>,
    warned: [bool; WARNING_THRESHOLDS_MINS.len()],
    pending_events: Vec<SessionEvent>,
}

impl FamilySessionWatcher {
    /// A watcher for `child`, optionally launching `category`
    /// (checked against the profile's blocked categories).
    /// No time is counted until the first tick seeds the
    /// baseline.
    pub fn new(child: &str, category: Option<&str>) -> Self {
        Self::new_with_app(child, category, None)
    }

    /// A watcher for `child` launching exactly `app` (checked
    /// against the profile's allowed-apps list each tick), or
    /// `None` when the app identity is genuinely unknown.
    pub fn new_with_app(child: &str, category: Option<&str>, app: Option<&str>) -> Self {
        Self {
            child: child.to_string(),
            category: category.map(str::to_string),
            app: app.map(str::to_string),
            last_launch_decision: None,
            last_tick_secs: None,
            accrued_unrecorded_secs: 0,
            last_decision: None,
            warned: [false; WARNING_THRESHOLDS_MINS.len()],
            pending_events: Vec::new(),
        }
    }

    pub fn child(&self) -> &str {
        &self.child
    }

    pub fn category(&self) -> Option<&str> {
        self.category.as_deref()
    }

    /// The configured app identity, if any.
    pub fn app(&self) -> Option<&str> {
        self.app.as_deref()
    }

    /// Switch the app identity being checked (foreground app
    /// changed). Decision history is kept, so a switch from
    /// an allowed to a refused app raises the blocked
    /// transition on the next tick; `None` clears the
    /// identity and stops claiming an allowed-apps check.
    pub fn set_app(&mut self, app: Option<&str>) {
        // Any identity change clears the stale decision
        // (proof24), not only clearing to None.
        if self.app.as_deref() != app {
            self.last_launch_decision = None;
            self.last_decision = None;
        }
        self.app = app.map(str::to_string);
    }

    /// Most recently computed launch decision, when an app
    /// identity is configured and a tick ran.
    pub fn last_launch_decision(&self) -> Option<&FamilyLaunchDecision> {
        self.last_launch_decision.as_ref()
    }

    /// Compute the current decision(s) for `date`/`hour`:
    /// with an app identity, the launch decision (allowlist
    /// consulted) plus its legacy mapping; without one, the
    /// legacy session decision and no launch decision.
    fn decide(
        &mut self,
        roots: &BackendRoots,
        date: &str,
        hour: u8,
    ) -> (FamilyDecision, Option<FamilyLaunchDecision>) {
        match &self.app {
            Some(app) => {
                let launch = family_launch_decision_now(
                    roots,
                    &self.child,
                    hour,
                    date,
                    self.category(),
                    app,
                );
                let legacy = legacy_decision(&launch);
                self.last_launch_decision = Some(launch.clone());
                (legacy, Some(launch))
            }
            None => {
                self.last_launch_decision = None;
                (
                    family_decision_now(roots, &self.child, hour, date, self.category()),
                    None,
                )
            }
        }
    }

    /// Seconds accrued but not yet recorded as whole minutes
    /// (the sub-minute remainder, plus whole minutes whose
    /// recording is waiting on a retry after an error).
    pub fn accrued_unrecorded_secs(&self) -> u64 {
        self.accrued_unrecorded_secs
    }

    /// Most recently computed decision, if any tick ran.
    pub fn last_decision(&self) -> Option<&FamilyDecision> {
        self.last_decision.as_ref()
    }

    /// Accrue elapsed time up to `now_secs` into the
    /// unrecorded balance. The first call seeds the baseline
    /// and accrues nothing; a backwards step accrues nothing
    /// and rebases.
    fn accrue_to(&mut self, now_secs: i64) {
        if let Some(prev) = self.last_tick_secs {
            // Cap one tick's accrual: the gap since the last
            // tick includes sleep/suspend and wall-clock
            // jumps, which are not screen time. Charging an
            // overnight sleep (~480 min) against the new
            // date would exhaust the child before breakfast;
            // the cap bounds that to a quarter hour while
            // staying far above the loop's tick cadence.
            let elapsed = now_secs
                .saturating_sub(prev)
                .clamp(0, MAX_ACCRUE_PER_TICK_SECS as i64);
            self.accrued_unrecorded_secs =
                self.accrued_unrecorded_secs.saturating_add(elapsed as u64);
        }
        self.last_tick_secs = Some(now_secs);
    }

    /// Record the whole minutes in the accrued balance for
    /// `date`, keeping the sub-minute remainder. On error the
    /// balance is untouched, so a retry records the same
    /// minutes. Recording zero minutes writes nothing.
    fn record_accrued(&mut self, roots: &BackendRoots, date: &str) -> io::Result<u32> {
        let whole = (self.accrued_unrecorded_secs / 60).min(u64::from(u32::MAX)) as u32;
        if whole == 0 {
            return Ok(0);
        }
        record_usage(roots, &self.child, date, whole)?;
        self.accrued_unrecorded_secs -= u64::from(whole) * 60;
        Ok(whole)
    }

    /// Fold a freshly computed decision into the transition
    /// and warning state, returning the events it raises.
    fn observe(&mut self, decision: &FamilyDecision) -> Vec<SessionEvent> {
        let mut events = Vec::new();
        match &self.last_decision {
            Some(prev) if kind(prev) != kind(decision) => {
                events.push(SessionEvent::DecisionChanged {
                    from: prev.clone(),
                    to: decision.clone(),
                });
                if is_blocked(decision) {
                    events.push(SessionEvent::Blocked(decision.clone()));
                }
            }
            // A watcher that starts already blocked still
            // reports it; there is just no `from` to name.
            None if is_blocked(decision) => {
                events.push(SessionEvent::Blocked(decision.clone()));
            }
            _ => {}
        }
        match decision {
            FamilyDecision::Allowed {
                remaining_mins: Some(remaining),
            } => {
                // Re-arm thresholds the remainder has risen
                // back above; fire once for the lowest
                // threshold newly crossed downwards.
                let mut crossed = false;
                for (i, threshold) in WARNING_THRESHOLDS_MINS.iter().enumerate() {
                    if remaining > threshold {
                        self.warned[i] = false;
                    } else if !self.warned[i] {
                        self.warned[i] = true;
                        crossed = true;
                    }
                }
                if crossed {
                    events.push(SessionEvent::Warning {
                        remaining_mins: *remaining,
                    });
                }
            }
            // No cap (or no profile): nothing to warn about,
            // and any earlier warnings re-arm.
            FamilyDecision::Allowed {
                remaining_mins: None,
            }
            | FamilyDecision::NoProfile => {
                self.warned = [false; WARNING_THRESHOLDS_MINS.len()];
            }
            // Blocked: keep warning state as-is; the Blocked
            // event above is the signal that matters.
            _ => {}
        }
        self.last_decision = Some(decision.clone());
        events
    }

    /// Advance the watcher to `now_secs` (epoch seconds, the
    /// caller's clock) on local `date` at local `hour`.
    ///
    /// Accrues the elapsed time, records whole minutes when
    /// at least 60 unrecorded seconds have built up, then
    /// computes the decision from the updated usage. A
    /// recording error propagates with the accrued seconds
    /// retained and the fail-closed decision's events queued
    /// for the next successful tick (see module docs).
    pub fn tick(
        &mut self,
        roots: &BackendRoots,
        now_secs: i64,
        date: &str,
        hour: u8,
    ) -> io::Result<SessionTick> {
        // An out-of-range hour is not "not bedtime": refuse
        // before accruing or deciding, never allow.
        if hour > 23 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid hour {hour}: must be 0..=23"),
            ));
        }
        validate_identity(&self.child, self.category(), self.app())?;
        self.accrue_to(now_secs);
        let recorded = match self.record_accrued(roots, date) {
            Ok(recorded) => recorded,
            Err(e) => {
                let (decision, _launch) = self.decide(roots, date, hour);
                let events = self.observe(&decision);
                self.pending_events.extend(events);
                while self.pending_events.len() > MAX_PENDING_EVENTS {
                    let drop = self
                        .pending_events
                        .iter()
                        .position(|e| !matches!(e, SessionEvent::Blocked(_)))
                        .unwrap_or(0);
                    self.pending_events.remove(drop);
                }
                return Err(e);
            }
        };
        let (decision, launch_decision) = self.decide(roots, date, hour);
        let mut events = std::mem::take(&mut self.pending_events);
        events.extend(self.observe(&decision));
        Ok(SessionTick {
            decision,
            launch_decision,
            recorded_mins: recorded,
            events,
        })
    }

    /// Record any accrued whole minutes for `date` without
    /// accruing new time (tick first to count up to now).
    /// Returns the minutes recorded; a second flush with only
    /// a sub-minute remainder records nothing and writes
    /// nothing. On error the balance is retained for retry.
    pub fn flush(&mut self, roots: &BackendRoots, date: &str) -> io::Result<u32> {
        self.record_accrued(roots, date)
    }

    /// Switch the watcher to another child and/or category at
    /// `now_secs`: accrues up to now, flushes the old child's
    /// accrued whole minutes for `date`, then resets the
    /// baseline, warnings, and decision history for the new
    /// child. Returns the minutes flushed to the old child.
    ///
    /// The old child's sub-minute remainder is discarded
    /// (under 60 seconds, never attributed to the new child).
    /// If the flush fails the error propagates and the switch
    /// does not happen: the watcher still belongs to the old
    /// child with its accrued balance retained for retry.
    pub fn switch(
        &mut self,
        roots: &BackendRoots,
        now_secs: i64,
        date: &str,
        child: &str,
        category: Option<&str>,
    ) -> io::Result<u32> {
        // No app identity supplied for the new child: clear
        // it rather than carry the old child's checked app
        // across accounts.
        self.switch_with_app(roots, now_secs, date, child, category, None)
    }

    /// [`Self::switch`] with the new child's app identity.
    pub fn switch_with_app(
        &mut self,
        roots: &BackendRoots,
        now_secs: i64,
        date: &str,
        child: &str,
        category: Option<&str>,
        app: Option<&str>,
    ) -> io::Result<u32> {
        // A junk target identity refuses before accruing or
        // flushing, leaving the watcher untouched (proof36).
        validate_identity(child, category, app)?;
        self.accrue_to(now_secs);
        let flushed = self.record_accrued(roots, date)?;
        // Switching to the identical child/category/app is a
        // no-op, not a reset: the sub-minute remainder,
        // decision history, warnings and queued events all
        // survive, so ping-ponging switch cannot discard
        // accrual and evade the cap.
        if self.child == child && self.category.as_deref() == category && self.app.as_deref() == app
        {
            return Ok(flushed);
        }
        self.child = child.to_string();
        self.category = category.map(str::to_string);
        self.app = app.map(str::to_string);
        self.last_launch_decision = None;
        self.last_tick_secs = Some(now_secs);
        self.accrued_unrecorded_secs = 0;
        self.last_decision = None;
        self.warned = [false; WARNING_THRESHOLDS_MINS.len()];
        // Queued events are NOT cleared (proof36): flush()
        // cannot deliver them, so clearing here would drop a
        // Blocked transition silently. They deliver ahead of
        // the new child's first tick events.
        Ok(flushed)
    }
}

/// Most events one digest folds in; extra input is
/// reported through `truncated`, never silently dropped.
pub const MAX_SESSION_DIGEST_EVENTS: usize = 256;

/// Static kind label for a decision, payload-free: a
/// blocked category name is never echoed through a digest.
fn decision_label(decision: &FamilyDecision) -> &'static str {
    match decision {
        FamilyDecision::NoProfile => "no-profile",
        FamilyDecision::Allowed { .. } => "allowed",
        FamilyDecision::Bedtime => "bedtime",
        FamilyDecision::ScreenTimeExhausted => "screen-time-exhausted",
        FamilyDecision::CategoryBlocked(_) => "category-blocked",
    }
}

/// Counts-only digest of session events, for panel/log
/// surfaces that must not echo child/category/app names.
/// Pure and additive: it surfaces nothing itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilySessionEventDigest {
    pub considered: u32,
    pub truncated: bool,
    pub decision_changed: u32,
    pub warnings: u32,
    pub blocked_events: u32,
    /// Transitions into a blocked kind, from the
    /// `DecisionChanged` events alone.
    pub entered_blocked: u32,
    /// Transitions out of a blocked kind into `Allowed`.
    pub left_blocked: u32,
    /// Lowest remaining minutes any warning carried.
    pub min_warning_remaining_mins: Option<u32>,
    /// Kind label of the last event's decision, if any
    /// event carried one (warnings carry none).
    pub last_decision_label: Option<&'static str>,
}

/// Fold `events` into a [`FamilySessionEventDigest`]. At
/// most [`MAX_SESSION_DIGEST_EVENTS`] are considered, in
/// the order given; payload strings are never copied out.
pub fn family_session_event_digest(events: &[SessionEvent]) -> FamilySessionEventDigest {
    let mut digest = FamilySessionEventDigest {
        truncated: events.len() > MAX_SESSION_DIGEST_EVENTS,
        ..Default::default()
    };
    for event in events.iter().take(MAX_SESSION_DIGEST_EVENTS) {
        digest.considered = digest.considered.saturating_add(1);
        match event {
            SessionEvent::DecisionChanged { from, to } => {
                digest.decision_changed = digest.decision_changed.saturating_add(1);
                if is_blocked(to) && !is_blocked(from) {
                    digest.entered_blocked = digest.entered_blocked.saturating_add(1);
                }
                if is_blocked(from) && !is_blocked(to) {
                    digest.left_blocked = digest.left_blocked.saturating_add(1);
                }
                digest.last_decision_label = Some(decision_label(to));
            }
            SessionEvent::Warning { remaining_mins } => {
                digest.warnings = digest.warnings.saturating_add(1);
                digest.min_warning_remaining_mins = Some(
                    digest
                        .min_warning_remaining_mins
                        .map_or(*remaining_mins, |m| m.min(*remaining_mins)),
                );
            }
            SessionEvent::Blocked(decision) => {
                digest.blocked_events = digest.blocked_events.saturating_add(1);
                digest.last_decision_label = Some(decision_label(decision));
            }
        }
    }
    digest
}

/// What a decision change would surface, planned purely
/// from the previous and next decisions; planning raises
/// no event and mutates no watcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FamilySessionTransitionPlan {
    pub kind_changed: bool,
    pub enters_blocked: bool,
    pub leaves_blocked: bool,
    /// Lowest warning threshold the next remainder sits
    /// at or below, when the next decision is `Allowed`
    /// with a known remainder; `None` otherwise.
    pub warning_threshold_mins: Option<u32>,
    pub from_label: Option<&'static str>,
    pub to_label: &'static str,
}

/// Plan the transition from `previous` (`None` = first
/// tick, which still enters blocked when blocked) to
/// `next`, mirroring the watcher's kind/blocked/warning
/// judgement without its once-per-threshold state.
pub fn family_session_transition_plan(
    previous: Option<&FamilyDecision>,
    next: &FamilyDecision,
) -> FamilySessionTransitionPlan {
    let kind_changed = previous.is_some_and(|prev| kind(prev) != kind(next));
    let was_blocked = previous.is_some_and(is_blocked);
    let warning_threshold_mins = match next {
        FamilyDecision::Allowed {
            remaining_mins: Some(remaining),
        } => WARNING_THRESHOLDS_MINS
            .iter()
            .copied()
            .filter(|threshold| remaining <= threshold)
            .min(),
        _ => None,
    };
    FamilySessionTransitionPlan {
        kind_changed,
        enters_blocked: is_blocked(next) && !was_blocked,
        leaves_blocked: was_blocked && !is_blocked(next),
        warning_threshold_mins,
        from_label: previous.map(decision_label),
        to_label: decision_label(next),
    }
}

/// Planned accrual for one tick, mirroring the watcher's
/// cap/backwards-clock rules without recording anything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FamilySessionAccrualPlan {
    /// Seconds this tick would accrue (capped per tick).
    pub accrue_secs: u64,
    /// True when there is no baseline yet: the tick only
    /// seeds it and accrues nothing.
    pub seeds_baseline: bool,
    /// True when the clock stepped backwards: accrue
    /// nothing and rebase.
    pub backwards_step: bool,
    /// True when the raw gap exceeded the per-tick cap
    /// (sleep/clock jump rather than screen time).
    pub capped: bool,
    /// Whole minutes recordable after this accrual, given
    /// the caller's unrecorded balance.
    pub whole_mins_recordable: u32,
    /// Sub-minute remainder kept after recording those.
    pub remainder_secs: u64,
}

/// Plan accrual from `last_tick_secs` to `now_secs` on top
/// of `accrued_unrecorded_secs`. Saturating throughout:
/// hostile timestamps and balances cannot panic or wrap.
pub fn family_session_accrual_plan(
    last_tick_secs: Option<i64>,
    now_secs: i64,
    accrued_unrecorded_secs: u64,
) -> FamilySessionAccrualPlan {
    let mut plan = FamilySessionAccrualPlan::default();
    match last_tick_secs {
        None => plan.seeds_baseline = true,
        Some(prev) if now_secs < prev => plan.backwards_step = true,
        Some(prev) => {
            let elapsed = now_secs.saturating_sub(prev);
            plan.capped = elapsed > MAX_ACCRUE_PER_TICK_SECS as i64;
            plan.accrue_secs = elapsed.clamp(0, MAX_ACCRUE_PER_TICK_SECS as i64) as u64;
        }
    }
    let balance = accrued_unrecorded_secs.saturating_add(plan.accrue_secs);
    plan.whole_mins_recordable = (balance / 60).min(u64::from(u32::MAX)) as u32;
    plan.remainder_secs = balance.saturating_sub(u64::from(plan.whole_mins_recordable) * 60);
    plan
}

#[cfg(test)]
mod family_scope_tests {
    use super::*;

    #[test]
    fn digest_empty_and_counts_without_payload_echo() {
        let empty = family_session_event_digest(&[]);
        assert_eq!(empty.considered, 0);
        assert_eq!(empty.last_decision_label, None);
        let allowed = FamilyDecision::Allowed {
            remaining_mins: Some(20),
        };
        let digest = family_session_event_digest(&[
            SessionEvent::Warning { remaining_mins: 15 },
            SessionEvent::DecisionChanged {
                from: allowed.clone(),
                to: FamilyDecision::CategoryBlocked("games".into()),
            },
            SessionEvent::Blocked(FamilyDecision::CategoryBlocked("games".into())),
            SessionEvent::DecisionChanged {
                from: FamilyDecision::Bedtime,
                to: allowed,
            },
            SessionEvent::Warning { remaining_mins: 5 },
        ]);
        assert_eq!(digest.considered, 5);
        assert_eq!(digest.decision_changed, 2);
        assert_eq!(digest.warnings, 2);
        assert_eq!(digest.blocked_events, 1);
        assert_eq!(digest.entered_blocked, 1);
        assert_eq!(digest.left_blocked, 1);
        assert_eq!(digest.min_warning_remaining_mins, Some(5));
        assert_eq!(digest.last_decision_label, Some("allowed"));
    }

    #[test]
    fn digest_caps_input() {
        let many = vec![SessionEvent::Warning { remaining_mins: 5 }; 300];
        let digest = family_session_event_digest(&many);
        assert!(digest.truncated);
        assert_eq!(digest.considered as usize, MAX_SESSION_DIGEST_EVENTS);
        assert_eq!(digest.warnings as usize, MAX_SESSION_DIGEST_EVENTS);
    }

    #[test]
    fn transition_plan_covers_first_tick_and_kind_changes() {
        let first_blocked = family_session_transition_plan(None, &FamilyDecision::Bedtime);
        assert!(!first_blocked.kind_changed);
        assert!(first_blocked.enters_blocked);
        assert_eq!(first_blocked.from_label, None);
        assert_eq!(first_blocked.to_label, "bedtime");
        let same_kind = family_session_transition_plan(
            Some(&FamilyDecision::Allowed {
                remaining_mins: Some(30),
            }),
            &FamilyDecision::Allowed {
                remaining_mins: Some(4),
            },
        );
        assert!(!same_kind.kind_changed);
        assert!(!same_kind.enters_blocked);
        assert_eq!(same_kind.warning_threshold_mins, Some(5));
        let recovered = family_session_transition_plan(
            Some(&FamilyDecision::NoProfile),
            &FamilyDecision::Allowed {
                remaining_mins: None,
            },
        );
        assert!(recovered.kind_changed);
        assert!(recovered.leaves_blocked);
        assert_eq!(recovered.warning_threshold_mins, None);
    }

    #[test]
    fn accrual_plan_seeds_caps_and_rebases() {
        let seed = family_session_accrual_plan(None, 1_000, 90);
        assert!(seed.seeds_baseline);
        assert_eq!(seed.accrue_secs, 0);
        assert_eq!(seed.whole_mins_recordable, 1);
        assert_eq!(seed.remainder_secs, 30);
        let capped = family_session_accrual_plan(Some(0), 86_400, 0);
        assert!(capped.capped);
        assert_eq!(capped.accrue_secs, MAX_ACCRUE_PER_TICK_SECS);
        assert_eq!(capped.whole_mins_recordable, 15);
        let backwards = family_session_accrual_plan(Some(1_000), 10, 61);
        assert!(backwards.backwards_step);
        assert_eq!(backwards.accrue_secs, 0);
        assert_eq!(backwards.whole_mins_recordable, 1);
    }

    #[test]
    fn accrual_plan_saturates_on_hostile_inputs() {
        let plan = family_session_accrual_plan(Some(i64::MIN), i64::MAX, u64::MAX);
        assert!(plan.capped);
        assert_eq!(plan.whole_mins_recordable, u32::MAX);
        let plan = family_session_accrual_plan(Some(i64::MAX), i64::MIN, 0);
        assert!(plan.backwards_step);
        assert_eq!(plan.remainder_secs, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family_usage::{record_usage, usage_file, used_minutes};

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-familysession-{tag}-{}-{}",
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

    /// Kid: 60-minute cap, bedtime 20:00-07:00, games blocked
    /// (unless `block_games` is false). Teen: unlimited, games
    /// blocked. Jo: 15-minute cap.
    fn seed_family(r: &BackendRoots, block_games: bool) {
        let mut s = crate::settings_family::FamilySettings::default();
        let mut kid = crate::settings_family::ChildProfile::new(
            "Kid",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.bedtime = Some(crate::settings_family::BedtimeWindow::new(20, 7).unwrap());
        if block_games {
            kid.blocked_categories = vec!["games".into()];
        }
        s.add_child(kid).unwrap();
        let mut teen = crate::settings_family::ChildProfile::new(
            "Teen",
            crate::settings_family::AgeBand::Teen,
        )
        .unwrap();
        teen.blocked_categories = vec!["games".into()];
        s.add_child(teen).unwrap();
        let mut jo = crate::settings_family::ChildProfile::new(
            "Jo",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        jo.screen_time_daily_limit_mins = Some(15);
        s.add_child(jo).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "family"),
            s.to_text(),
        )
        .unwrap();
    }

    const DATE: &str = "2026-12-18";

    #[test]
    fn seed_tick_records_nothing_and_raises_no_events() {
        let r = roots("seed");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        let t = w.tick(&r, 1_000, DATE, 12).unwrap();
        assert_eq!(
            t.decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        assert_eq!(t.recorded_mins, 0);
        assert!(t.events.is_empty());
        // Same instant again: still nothing accrued.
        let t = w.tick(&r, 1_000, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 0);
        assert!(t.events.is_empty());
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 0);
        assert_eq!(w.accrued_unrecorded_secs(), 0);
    }

    #[test]
    fn minute_accrual_cadence_and_remainder() {
        let r = roots("cadence");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 0, DATE, 12).unwrap();
        // 30s: below the write cadence, nothing recorded.
        let t = w.tick(&r, 30, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 0);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 0);
        // 60s total: one whole minute lands; remaining drops
        // but that alone is not a DecisionChanged.
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(
            t.decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(59)
            }
        );
        assert!(t.events.is_empty());
        // +119s: one more minute, 59s remainder carried.
        let t = w.tick(&r, 179, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(w.accrued_unrecorded_secs(), 59);
        assert_eq!(w.flush(&r, DATE).unwrap(), 0);
        // The carried remainder completes the next minute.
        let t = w.tick(&r, 180, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 3);
        assert_eq!(w.accrued_unrecorded_secs(), 0);
    }

    #[test]
    fn backwards_clock_clamps_and_rebases() {
        let r = roots("backwards");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 1_000, DATE, 12).unwrap();
        w.tick(&r, 1_030, DATE, 12).unwrap();
        assert_eq!(w.accrued_unrecorded_secs(), 30);
        // Clock steps back: no negative accrual, no recording.
        let t = w.tick(&r, 500, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 0);
        assert_eq!(w.accrued_unrecorded_secs(), 30);
        // Baseline rebased to 500, so +60s from there accrues
        // a full minute on top of the carried 30s.
        let t = w.tick(&r, 560, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(w.accrued_unrecorded_secs(), 30);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 1);
    }

    #[test]
    fn warning_thresholds_fire_once_and_rearm() {
        let r = roots("warnings");
        seed_family(&r, true);
        record_usage(&r, "Kid", DATE, 44).unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        // 16 remaining: above both thresholds, no warning.
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert!(t.events.is_empty());
        // Cross to 15: one warning.
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 15 }]);
        // 14: already warned at this threshold, silent.
        let t = w.tick(&r, 120, DATE, 12).unwrap();
        assert!(t.events.is_empty());
        // Jump straight to 5: the second threshold fires once.
        let t = w.tick(&r, 120 + 9 * 60, DATE, 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 5 }]);
        let t = w.tick(&r, 120 + 10 * 60, DATE, 12).unwrap();
        assert!(t.events.is_empty());
        // New date: remainder rises above the thresholds,
        // re-arming them.
        let t = w.tick(&r, 120 + 11 * 60, "2026-12-19", 12).unwrap();
        assert_eq!(
            t.decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(59)
            }
        );
        assert!(t.events.is_empty());
        record_usage(&r, "Kid", "2026-12-19", 44).unwrap();
        let t = w.tick(&r, 120 + 11 * 60, "2026-12-19", 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 15 }]);
    }

    #[test]
    fn bedtime_transition_events() {
        let r = roots("bedtime");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        let t = w.tick(&r, 0, DATE, 19).unwrap();
        assert!(matches!(t.decision, FamilyDecision::Allowed { .. }));
        assert!(t.events.is_empty());
        let t = w.tick(&r, 60, DATE, 20).unwrap();
        assert_eq!(t.decision, FamilyDecision::Bedtime);
        assert_eq!(
            t.events,
            vec![
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::Allowed {
                        remaining_mins: Some(60)
                    },
                    to: FamilyDecision::Bedtime,
                },
                SessionEvent::Blocked(FamilyDecision::Bedtime),
            ]
        );
        // Staying in bedtime raises nothing further.
        let t = w.tick(&r, 120, DATE, 21).unwrap();
        assert_eq!(t.decision, FamilyDecision::Bedtime);
        assert!(t.events.is_empty());
        // Morning: kind change back, no Blocked.
        let t = w.tick(&r, 180, DATE, 8).unwrap();
        assert_eq!(
            t.events,
            vec![SessionEvent::DecisionChanged {
                from: FamilyDecision::Bedtime,
                to: FamilyDecision::Allowed {
                    remaining_mins: Some(57)
                },
            }]
        );
    }

    #[test]
    fn exhausted_transition_and_first_tick_warning_coalesces() {
        let r = roots("exhausted");
        seed_family(&r, true);
        record_usage(&r, "Kid", DATE, 59).unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        // First tick already below both thresholds: a single
        // warning with the current remainder.
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 1 }]);
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(t.decision, FamilyDecision::ScreenTimeExhausted);
        assert_eq!(
            t.events,
            vec![
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::Allowed {
                        remaining_mins: Some(1)
                    },
                    to: FamilyDecision::ScreenTimeExhausted,
                },
                SessionEvent::Blocked(FamilyDecision::ScreenTimeExhausted),
            ]
        );
        // Time spent while blocked is still accounted, with
        // no repeat events.
        let t = w.tick(&r, 120, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert!(t.events.is_empty());
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 61);
    }

    #[test]
    fn category_blocked_first_tick_and_transition() {
        let r = roots("category");
        seed_family(&r, false);
        let mut w = FamilySessionWatcher::new("Kid", Some("games"));
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert!(matches!(t.decision, FamilyDecision::Allowed { .. }));
        assert!(t.events.is_empty());
        // Profile gains the block mid-session.
        seed_family(&r, true);
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(t.decision, FamilyDecision::CategoryBlocked("games".into()));
        assert_eq!(
            t.events,
            vec![
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::Allowed {
                        remaining_mins: Some(60)
                    },
                    to: FamilyDecision::CategoryBlocked("games".into()),
                },
                SessionEvent::Blocked(FamilyDecision::CategoryBlocked("games".into())),
            ]
        );
        // A watcher starting inside the block reports Blocked
        // with no DecisionChanged (no previous decision).
        let mut w2 = FamilySessionWatcher::new("Teen", Some("games"));
        let t = w2.tick(&r, 0, DATE, 12).unwrap();
        assert_eq!(
            t.events,
            vec![SessionEvent::Blocked(FamilyDecision::CategoryBlocked(
                "games".into()
            ))]
        );
    }

    #[test]
    fn switch_flushes_old_child_and_resets_warnings() {
        let r = roots("switch");
        seed_family(&r, true);
        record_usage(&r, "Kid", DATE, 45).unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        // 15 remaining: warning fires for Kid.
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 15 }]);
        w.tick(&r, 30, DATE, 12).unwrap();
        // Switch at +90s: 90s accrued for Kid, one whole
        // minute flushed, 30s remainder discarded.
        let flushed = w.switch(&r, 90, DATE, "Jo", None).unwrap();
        assert_eq!(flushed, 1);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 46);
        assert_eq!(w.child(), "Jo");
        assert_eq!(w.accrued_unrecorded_secs(), 0);
        assert_eq!(w.last_decision(), None);
        // Jo's cap is 15, so the first tick warns afresh:
        // warnings were reset by the switch, and no
        // DecisionChanged is raised against Kid's decision.
        let t = w.tick(&r, 90, DATE, 12).unwrap();
        assert_eq!(
            t.decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(15)
            }
        );
        assert_eq!(t.events, vec![SessionEvent::Warning { remaining_mins: 15 }]);
        // Further time accrues to Jo, not Kid.
        let t = w.tick(&r, 150, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 1);
        assert_eq!(used_minutes(&r, "Jo", DATE).unwrap(), 1);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 46);
    }

    #[test]
    fn corrupt_state_retains_accrual_fails_closed_and_queues_events() {
        let r = roots("corrupt");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert!(matches!(t.decision, FamilyDecision::Allowed { .. }));
        std::fs::write(usage_file(&r), "garbage\n").unwrap();
        // Recording fails and propagates; accrued minutes are
        // not dropped.
        assert!(w.tick(&r, 120, DATE, 12).is_err());
        assert_eq!(w.accrued_unrecorded_secs(), 120);
        // The decision was still computed fail-closed.
        assert_eq!(
            w.last_decision(),
            Some(&FamilyDecision::ScreenTimeExhausted)
        );
        assert!(w.tick(&r, 180, DATE, 12).is_err());
        assert_eq!(w.accrued_unrecorded_secs(), 180);
        // Corrupt state was never overwritten.
        assert_eq!(
            std::fs::read_to_string(usage_file(&r)).unwrap(),
            "garbage\n"
        );
        // Human repairs the state; the retry records all three
        // retained minutes and delivers the queued blocked
        // transition ahead of the recovery transition.
        std::fs::remove_file(usage_file(&r)).unwrap();
        let t = w.tick(&r, 180, DATE, 12).unwrap();
        assert_eq!(t.recorded_mins, 3);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 3);
        assert_eq!(
            t.events,
            vec![
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::Allowed {
                        remaining_mins: Some(60)
                    },
                    to: FamilyDecision::ScreenTimeExhausted,
                },
                SessionEvent::Blocked(FamilyDecision::ScreenTimeExhausted),
                SessionEvent::DecisionChanged {
                    from: FamilyDecision::ScreenTimeExhausted,
                    to: FamilyDecision::Allowed {
                        remaining_mins: Some(57)
                    },
                },
            ]
        );
    }

    #[test]
    fn flush_is_idempotent_and_retains_on_error() {
        let r = roots("flush");
        seed_family(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 0, DATE, 12).unwrap();
        std::fs::write(usage_file(&r), "garbage\n").unwrap();
        assert!(w.tick(&r, 120, DATE, 12).is_err());
        // Flush against corrupt state fails the same way and
        // keeps the balance.
        assert!(w.flush(&r, DATE).is_err());
        assert_eq!(w.accrued_unrecorded_secs(), 120);
        std::fs::remove_file(usage_file(&r)).unwrap();
        assert_eq!(w.flush(&r, DATE).unwrap(), 2);
        // Idempotent: nothing left, nothing written.
        assert_eq!(w.flush(&r, DATE).unwrap(), 0);
        assert_eq!(used_minutes(&r, "Kid", DATE).unwrap(), 2);
        // Switch against corrupt state does not switch.
        std::fs::write(usage_file(&r), "garbage\n").unwrap();
        assert!(w.tick(&r, 180, DATE, 12).is_err());
        assert!(w.switch(&r, 240, DATE, "Jo", None).is_err());
        assert_eq!(w.child(), "Kid");
        assert_eq!(w.accrued_unrecorded_secs(), 120);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_usage_state_refused_victim_intact() {
        let r = roots("symlink");
        seed_family(&r, true);
        let victim = r.state_dir.parent().unwrap().join("victim.txt");
        std::fs::write(&victim, "Kid\t2026-12-18\t999\n").unwrap();
        std::os::unix::fs::symlink(&victim, usage_file(&r)).unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        // Seed tick records nothing; the decision fails closed
        // rather than trusting the planted file.
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert_eq!(t.decision, FamilyDecision::ScreenTimeExhausted);
        assert_eq!(
            t.events,
            vec![SessionEvent::Blocked(FamilyDecision::ScreenTimeExhausted)]
        );
        // Recording refuses to write through the link and the
        // accrued minute is retained.
        assert!(w.tick(&r, 60, DATE, 12).is_err());
        assert_eq!(w.accrued_unrecorded_secs(), 60);
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "Kid\t2026-12-18\t999\n"
        );
    }
    #[test]
    fn app_identity_threads_through_ticks_and_switches() {
        let r = roots("app-identity");
        let mut s = crate::settings_family::FamilySettings::default();
        let mut kid = crate::settings_family::ChildProfile::new(
            "Kid",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            s.to_text(),
        )
        .unwrap();

        // No identity: no launch decision is fabricated.
        let mut w = FamilySessionWatcher::new("Kid", None);
        let t = w.tick(&r, 1_000, DATE, 12).unwrap();
        assert_eq!(t.launch_decision, None);
        assert!(matches!(t.decision, FamilyDecision::Allowed { .. }));

        // Allowed app passes end to end.
        w.set_app(Some("Paint"));
        let t = w.tick(&r, 1_060, DATE, 12).unwrap();
        assert_eq!(
            t.launch_decision,
            Some(FamilyLaunchDecision::Allowed {
                remaining_mins: None
            })
        );
        assert_eq!(w.app(), Some("Paint"));

        // Switching foreground identity to a refused app
        // raises the blocked transition (legacy mapping) and
        // carries the exact refusal in the launch decision.
        w.set_app(Some("Browser"));
        let t = w.tick(&r, 1_120, DATE, 12).unwrap();
        assert_eq!(
            t.launch_decision,
            Some(FamilyLaunchDecision::AppNotAllowed("Browser".into()))
        );
        assert_eq!(
            t.decision,
            FamilyDecision::CategoryBlocked("Browser".into())
        );
        assert!(t
            .events
            .contains(&SessionEvent::Blocked(FamilyDecision::CategoryBlocked(
                "Browser".into()
            ))));
        assert_eq!(
            w.last_launch_decision(),
            Some(&FamilyLaunchDecision::AppNotAllowed("Browser".into()))
        );

        // Corrupt family state fails closed as CorruptState,
        // mapped to a blocked legacy decision.
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            "family.child=garbage\n",
        )
        .unwrap();
        let t = w.tick(&r, 1_180, DATE, 12).unwrap();
        assert!(matches!(
            t.launch_decision,
            Some(FamilyLaunchDecision::CorruptState(_))
        ));
        assert_eq!(t.decision, FamilyDecision::Bedtime);

        // Clearing identity stops claiming an allowlist check.
        w.set_app(None);
        assert_eq!(w.last_launch_decision(), None);
        let t = w.tick(&r, 1_240, DATE, 12).unwrap();
        assert_eq!(t.launch_decision, None);
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn sleep_or_clock_jump_gap_accrual_is_capped() {
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.accrue_to(1_000);
        // 8h sleep / forward clock jump: at most the per-tick cap
        // is charged, never 480 minutes against the new date.
        w.accrue_to(1_000 + 8 * 3600);
        assert!(w.accrued_unrecorded_secs() <= MAX_ACCRUE_PER_TICK_SECS);
        assert!(w.accrued_unrecorded_secs() > 0);
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_set_app_clears_stale_launch_decision() {
        let base =
            std::env::temp_dir().join(format!("crabby-proof24-famsess-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let r = crate::settings_applet_backends::BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        };
        let mut s = crate::settings_family::FamilySettings::default();
        let mut kid = crate::settings_family::ChildProfile::new(
            "Kid",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            s.to_text(),
        )
        .unwrap();
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.set_app(Some("Paint"));
        w.tick(&r, 1_000, "2026-12-23", 12).unwrap();
        assert!(w.last_launch_decision().is_some());
        w.set_app(Some("Browser"));
        assert_eq!(
            w.last_launch_decision(),
            None,
            "stale Allowed survived app switch"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof35_tests {
    use super::*;
    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-proof35-famsess-{tag}-{}-{}",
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
    fn seed_kid(r: &BackendRoots, with_kid: bool) {
        let mut s = crate::settings_family::FamilySettings::default();
        if with_kid {
            let mut kid = crate::settings_family::ChildProfile::new(
                "Kid",
                crate::settings_family::AgeBand::Under13,
            )
            .unwrap();
            kid.screen_time_daily_limit_mins = Some(60);
            kid.bedtime = Some(crate::settings_family::BedtimeWindow::new(20, 7).unwrap());
            s.add_child(kid).unwrap();
        }
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "family"),
            s.to_text(),
        )
        .unwrap();
    }
    const DATE: &str = "2026-12-18";
    #[test]
    fn proof35_tick_invalid_hour_never_allowed() {
        let r = roots("hour");
        seed_kid(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        // 21:00 is inside bedtime; hour 24/255 must not read
        // as "not bedtime" and allow.
        assert!(w.tick(&r, 1_000, DATE, 24).is_err());
        assert!(w.tick(&r, 1_060, DATE, 255).is_err());
        assert_eq!(w.accrued_unrecorded_secs(), 0);
    }
    #[test]
    fn proof35_same_child_switch_keeps_remainder_and_history() {
        let r = roots("switch");
        seed_kid(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 0, DATE, 12).unwrap();
        w.tick(&r, 59, DATE, 12).unwrap();
        w.switch(&r, 59, DATE, "Kid", None).unwrap();
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(
            t.recorded_mins, 1,
            "same-child switch discarded the sub-minute remainder"
        );
        assert!(w.last_decision().is_some());
    }
    #[test]
    fn proof35_set_app_clears_legacy_decision_too() {
        let r = roots("setapp");
        seed_kid(&r, true);
        let mut w = FamilySessionWatcher::new_with_app("Kid", None, Some("Paint"));
        w.tick(&r, 1_000, DATE, 12).unwrap();
        assert!(matches!(
            w.last_decision(),
            Some(FamilyDecision::Allowed { .. })
        ));
        w.set_app(Some("Browser"));
        assert_eq!(w.last_decision(), None, "stale legacy Allowed survived");
        assert_eq!(w.last_launch_decision(), None);
    }
    #[test]
    fn proof35_profile_removed_raises_blocked() {
        let r = roots("noprofile");
        seed_kid(&r, true);
        let mut w = FamilySessionWatcher::new("Kid", None);
        let t = w.tick(&r, 0, DATE, 12).unwrap();
        assert!(matches!(t.decision, FamilyDecision::Allowed { .. }));
        seed_kid(&r, false);
        let t = w.tick(&r, 60, DATE, 12).unwrap();
        assert_eq!(t.decision, FamilyDecision::NoProfile);
        assert!(
            t.events
                .iter()
                .any(|e| matches!(e, SessionEvent::Blocked(_))),
            "profile removal raised no Blocked event: {:?}",
            t.events
        );
    }
}

#[cfg(test)]
mod proof36_tests {
    use super::*;
    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-proof36-famsess-{tag}-{}-{}",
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
    fn seed_kid(r: &BackendRoots) {
        let mut s = crate::settings_family::FamilySettings::default();
        let mut kid = crate::settings_family::ChildProfile::new(
            "Kid",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.bedtime = Some(crate::settings_family::BedtimeWindow::new(20, 7).unwrap());
        s.add_child(kid).unwrap();
        let mut jo = crate::settings_family::ChildProfile::new(
            "Jo",
            crate::settings_family::AgeBand::Under13,
        )
        .unwrap();
        jo.screen_time_daily_limit_mins = Some(60);
        s.add_child(jo).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "family"),
            s.to_text(),
        )
        .unwrap();
    }
    const DATE: &str = "2026-12-18";
    #[test]
    fn proof36_watcher_junk_identity_refused_before_accrual() {
        let r = roots("junk");
        seed_kid(&r);
        for child in [
            "",
            " Kid",
            "Kid ",
            "Kid\u{202e}",
            "a=b",
            "a:b",
            "Kid\u{2028}x",
        ] {
            let mut w = FamilySessionWatcher::new(child, None);
            assert!(
                w.tick(&r, 1_000, DATE, 12).is_err(),
                "junk child identity ticked ready: {child:?}"
            );
            assert_eq!(w.accrued_unrecorded_secs(), 0);
        }
        // Junk category/app identities are refused too, and a
        // switch to a junk child leaves the watcher untouched.
        let mut w = FamilySessionWatcher::new_with_app("Kid", Some(" games"), None);
        assert!(w.tick(&r, 1_000, DATE, 12).is_err());
        let mut w = FamilySessionWatcher::new_with_app("Kid", None, Some("none"));
        assert!(w.tick(&r, 1_000, DATE, 12).is_err());
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 0, DATE, 12).unwrap();
        assert!(w.switch(&r, 30, DATE, " Jo", None).is_err());
        assert_eq!(w.child(), "Kid");
    }
    #[test]
    fn proof36_pending_events_bounded_during_outage() {
        let r = roots("pending-bound");
        seed_kid(&r);
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 0, DATE, 12).unwrap();
        std::fs::write(crate::family_usage::usage_file(&r), "garbage\n").unwrap();
        // Flip allowed<->bedtime every minute while recording
        // fails: queued events must stay bounded, not grow
        // with the outage length.
        for i in 1..=200i64 {
            let hour = if i % 2 == 0 { 12 } else { 21 };
            assert!(w.tick(&r, i * 60, DATE, hour).is_err());
        }
        std::fs::remove_file(crate::family_usage::usage_file(&r)).unwrap();
        let t = w.tick(&r, 200 * 60, DATE, 21).unwrap();
        // Queued events are capped; the recovery tick's own
        // transition adds at most DecisionChanged+Blocked.
        assert!(
            t.events.len() <= MAX_PENDING_EVENTS + 2,
            "pending events unbounded: {} delivered",
            t.events.len()
        );
        assert!(
            t.events
                .iter()
                .any(|e| matches!(e, SessionEvent::Blocked(_))),
            "latest blocked transition lost in the bound: {:?}",
            t.events
        );
    }
    #[test]
    fn proof36_pending_blocked_not_lost_on_flush_and_switch() {
        let r = roots("pending-switch");
        seed_kid(&r);
        let mut w = FamilySessionWatcher::new("Kid", None);
        w.tick(&r, 0, DATE, 12).unwrap();
        std::fs::write(crate::family_usage::usage_file(&r), "garbage\n").unwrap();
        assert!(w.tick(&r, 120, DATE, 21).is_err());
        std::fs::remove_file(crate::family_usage::usage_file(&r)).unwrap();
        // Flush records the minutes but cannot deliver events;
        // switching child must not silently drop the queued
        // Blocked transition.
        assert_eq!(w.flush(&r, DATE).unwrap(), 2);
        w.switch(&r, 120, DATE, "Jo", None).unwrap();
        let t = w.tick(&r, 120, DATE, 12).unwrap();
        assert!(
            t.events
                .iter()
                .any(|e| matches!(e, SessionEvent::Blocked(_))),
            "queued Blocked lost across flush+switch: {:?}",
            t.events
        );
    }
}

// ------------------------------------------------------------------
// Tick-sequence digest and warning planner (additive model depth).
//
// Both helpers are pure: they fold already-computed ticks / a
// decision plus warning state into counts and plans for panel or
// log surfaces. Neither ticks a watcher, records usage, nor echoes
// any child, category, or app payload string.

/// Most ticks one tick digest folds in.
pub const MAX_SESSION_TICK_DIGEST_TICKS: usize = 256;
/// Most events scanned across all ticks in one tick digest, so a
/// forged tick carrying a huge event vector cannot make the
/// digest scan without bound. Unscanned events are reported.
pub const MAX_SESSION_TICK_DIGEST_EVENTS: usize = 1_024;

/// Counts-only digest of a sequence of [`SessionTick`]s, in the
/// order given. Payload strings inside decisions and events are
/// never copied out; only static kind labels and counts appear.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilySessionTickDigest {
    pub considered: u32,
    /// Input ticks past [`MAX_SESSION_TICK_DIGEST_TICKS`].
    pub truncated: bool,
    pub total_recorded_mins: u64,
    pub max_recorded_mins: u32,
    pub ticks_with_recorded_mins: u32,
    pub allowed_ticks: u32,
    pub blocked_ticks: u32,
    pub no_profile_ticks: u32,
    /// Ticks whose launch decision was consulted at all.
    pub launch_decision_ticks: u32,
    /// Launch ticks refused by the allowed-apps list.
    pub app_not_allowed_ticks: u32,
    /// Launch ticks that failed closed on corrupt family state.
    pub corrupt_state_ticks: u32,
    /// Lowest known remaining minutes on an `Allowed` tick.
    pub min_remaining_mins: Option<u32>,
    pub ticks_with_events: u32,
    /// Events actually scanned (bounded); see `events_omitted`.
    pub events_considered: u32,
    /// Events past the scan bound, counted by length only.
    pub events_omitted: u64,
    pub warning_events: u32,
    pub blocked_events: u32,
    pub decision_changed_events: u32,
    /// Longest run of consecutive blocked ticks considered.
    pub longest_blocked_streak: u32,
    /// Blocked run ending at the last considered tick (0 when
    /// the last considered tick was not blocked).
    pub trailing_blocked_streak: u32,
    /// Static label of the last considered tick's decision.
    pub last_decision_label: Option<&'static str>,
}

impl FamilySessionTickDigest {
    /// One-line counts-only summary; echoes no input text.
    pub fn summary(&self) -> String {
        format!(
            "family session ticks: {} considered, {} recorded min, \
             {} blocked, {} warning(s){}",
            self.considered,
            self.total_recorded_mins,
            self.blocked_ticks,
            self.warning_events,
            if self.truncated || self.events_omitted > 0 {
                " (truncated)"
            } else {
                ""
            }
        )
    }
}

/// Fold `ticks` into a [`FamilySessionTickDigest`]. At most
/// [`MAX_SESSION_TICK_DIGEST_TICKS`] ticks and
/// [`MAX_SESSION_TICK_DIGEST_EVENTS`] events are scanned; totals
/// saturate instead of wrapping.
pub fn family_session_tick_digest(ticks: &[SessionTick]) -> FamilySessionTickDigest {
    let mut digest = FamilySessionTickDigest {
        truncated: ticks.len() > MAX_SESSION_TICK_DIGEST_TICKS,
        ..Default::default()
    };
    let mut event_budget = MAX_SESSION_TICK_DIGEST_EVENTS;
    let mut blocked_streak: u32 = 0;
    for tick in ticks.iter().take(MAX_SESSION_TICK_DIGEST_TICKS) {
        digest.considered = digest.considered.saturating_add(1);
        digest.total_recorded_mins = digest
            .total_recorded_mins
            .saturating_add(u64::from(tick.recorded_mins));
        digest.max_recorded_mins = digest.max_recorded_mins.max(tick.recorded_mins);
        if tick.recorded_mins > 0 {
            digest.ticks_with_recorded_mins = digest.ticks_with_recorded_mins.saturating_add(1);
        }
        match &tick.decision {
            FamilyDecision::Allowed { remaining_mins } => {
                digest.allowed_ticks = digest.allowed_ticks.saturating_add(1);
                if let Some(remaining) = remaining_mins {
                    digest.min_remaining_mins = Some(
                        digest
                            .min_remaining_mins
                            .map_or(*remaining, |m| m.min(*remaining)),
                    );
                }
            }
            FamilyDecision::NoProfile => {
                digest.no_profile_ticks = digest.no_profile_ticks.saturating_add(1);
            }
            _ => {}
        }
        if is_blocked(&tick.decision) {
            digest.blocked_ticks = digest.blocked_ticks.saturating_add(1);
            blocked_streak = blocked_streak.saturating_add(1);
            digest.longest_blocked_streak = digest.longest_blocked_streak.max(blocked_streak);
        } else {
            blocked_streak = 0;
        }
        digest.last_decision_label = Some(decision_label(&tick.decision));
        match &tick.launch_decision {
            None => {}
            Some(FamilyLaunchDecision::AppNotAllowed(_)) => {
                digest.launch_decision_ticks = digest.launch_decision_ticks.saturating_add(1);
                digest.app_not_allowed_ticks = digest.app_not_allowed_ticks.saturating_add(1);
            }
            Some(FamilyLaunchDecision::CorruptState(_)) => {
                digest.launch_decision_ticks = digest.launch_decision_ticks.saturating_add(1);
                digest.corrupt_state_ticks = digest.corrupt_state_ticks.saturating_add(1);
            }
            Some(_) => {
                digest.launch_decision_ticks = digest.launch_decision_ticks.saturating_add(1);
            }
        }
        if !tick.events.is_empty() {
            digest.ticks_with_events = digest.ticks_with_events.saturating_add(1);
        }
        let scan = tick.events.len().min(event_budget);
        digest.events_omitted = digest
            .events_omitted
            .saturating_add((tick.events.len() - scan) as u64);
        event_budget -= scan;
        for event in tick.events.iter().take(scan) {
            digest.events_considered = digest.events_considered.saturating_add(1);
            match event {
                SessionEvent::Warning { .. } => {
                    digest.warning_events = digest.warning_events.saturating_add(1);
                }
                SessionEvent::Blocked(_) => {
                    digest.blocked_events = digest.blocked_events.saturating_add(1);
                }
                SessionEvent::DecisionChanged { .. } => {
                    digest.decision_changed_events =
                        digest.decision_changed_events.saturating_add(1);
                }
            }
        }
    }
    digest.trailing_blocked_streak = blocked_streak;
    digest
}

/// Planned warning behaviour for one decision, mirroring the
/// watcher's once-per-threshold state without mutating it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FamilySessionWarningPlan {
    /// A `Warning` event would fire for this decision.
    pub fires_warning: bool,
    /// Remaining minutes the warning would carry, when firing.
    pub warning_remaining_mins: Option<u32>,
    /// Warning state after this decision, per
    /// [`WARNING_THRESHOLDS_MINS`] entry.
    pub warned_after: [bool; WARNING_THRESHOLDS_MINS.len()],
    /// Thresholds this decision re-arms (were warned, now not).
    pub rearmed_thresholds: u32,
    /// Highest threshold strictly below the current remainder:
    /// the next warning boundary as time is used up. `None`
    /// when unlimited, blocked, or already at/below every
    /// threshold.
    pub next_threshold_mins: Option<u32>,
    /// Minutes of use until the remainder reaches
    /// `next_threshold_mins`; `None` with no next threshold.
    pub mins_until_next_threshold: Option<u32>,
    pub decision_label: &'static str,
}

/// Plan warnings for `decision` given the current `warned`
/// state, exactly as the watcher's observe step judges it:
/// `Allowed` with a known remainder re-arms thresholds the
/// remainder rose above and fires once for newly crossed
/// thresholds; unlimited `Allowed` and `NoProfile` re-arm
/// everything; blocked decisions keep the state as-is.
pub fn family_session_warning_plan(
    decision: &FamilyDecision,
    warned: [bool; WARNING_THRESHOLDS_MINS.len()],
) -> FamilySessionWarningPlan {
    let mut plan = FamilySessionWarningPlan {
        fires_warning: false,
        warning_remaining_mins: None,
        warned_after: warned,
        rearmed_thresholds: 0,
        next_threshold_mins: None,
        mins_until_next_threshold: None,
        decision_label: decision_label(decision),
    };
    match decision {
        FamilyDecision::Allowed {
            remaining_mins: Some(remaining),
        } => {
            for (i, threshold) in WARNING_THRESHOLDS_MINS.iter().enumerate() {
                if remaining > threshold {
                    if plan.warned_after[i] {
                        plan.rearmed_thresholds = plan.rearmed_thresholds.saturating_add(1);
                    }
                    plan.warned_after[i] = false;
                } else if !plan.warned_after[i] {
                    plan.warned_after[i] = true;
                    plan.fires_warning = true;
                }
            }
            if plan.fires_warning {
                plan.warning_remaining_mins = Some(*remaining);
            }
            plan.next_threshold_mins = WARNING_THRESHOLDS_MINS
                .iter()
                .copied()
                .filter(|threshold| threshold < remaining)
                .max();
            plan.mins_until_next_threshold = plan
                .next_threshold_mins
                .map(|threshold| remaining.saturating_sub(threshold));
        }
        FamilyDecision::Allowed {
            remaining_mins: None,
        }
        | FamilyDecision::NoProfile => {
            plan.rearmed_thresholds =
                warned.iter().filter(|w| **w).count().min(u32::MAX as usize) as u32;
            plan.warned_after = [false; WARNING_THRESHOLDS_MINS.len()];
        }
        _ => {}
    }
    plan
}

#[cfg(test)]
mod family_tick_warning_tests {
    use super::*;

    fn tick(
        decision: FamilyDecision,
        launch_decision: Option<FamilyLaunchDecision>,
        recorded_mins: u32,
        events: Vec<SessionEvent>,
    ) -> SessionTick {
        SessionTick {
            decision,
            launch_decision,
            recorded_mins,
            events,
        }
    }

    #[test]
    fn tick_digest_counts_streaks_and_launch_refusals() {
        let allowed = |remaining| FamilyDecision::Allowed {
            remaining_mins: Some(remaining),
        };
        let digest = family_session_tick_digest(&[
            tick(allowed(20), None, 1, vec![]),
            tick(
                allowed(4),
                Some(FamilyLaunchDecision::Allowed {
                    remaining_mins: Some(4),
                }),
                2,
                vec![SessionEvent::Warning { remaining_mins: 4 }],
            ),
            tick(
                FamilyDecision::CategoryBlocked("games".into()),
                Some(FamilyLaunchDecision::AppNotAllowed("secret-app".into())),
                1,
                vec![SessionEvent::Blocked(FamilyDecision::CategoryBlocked(
                    "games".into(),
                ))],
            ),
            tick(
                FamilyDecision::Bedtime,
                Some(FamilyLaunchDecision::CorruptState("secret".into())),
                0,
                vec![],
            ),
            tick(FamilyDecision::NoProfile, None, 0, vec![]),
            tick(allowed(30), None, 1, vec![]),
            tick(FamilyDecision::Bedtime, None, 1, vec![]),
        ]);
        assert_eq!(digest.considered, 7);
        assert!(!digest.truncated);
        assert_eq!(digest.total_recorded_mins, 6);
        assert_eq!(digest.max_recorded_mins, 2);
        assert_eq!(digest.ticks_with_recorded_mins, 5);
        assert_eq!(digest.allowed_ticks, 3);
        // CategoryBlocked, Bedtime x2, and NoProfile are blocked.
        assert_eq!(digest.blocked_ticks, 4);
        assert_eq!(digest.no_profile_ticks, 1);
        assert_eq!(digest.launch_decision_ticks, 3);
        assert_eq!(digest.app_not_allowed_ticks, 1);
        assert_eq!(digest.corrupt_state_ticks, 1);
        assert_eq!(digest.min_remaining_mins, Some(4));
        assert_eq!(digest.ticks_with_events, 2);
        assert_eq!(digest.events_considered, 2);
        assert_eq!(digest.warning_events, 1);
        assert_eq!(digest.blocked_events, 1);
        assert_eq!(digest.longest_blocked_streak, 3);
        assert_eq!(digest.trailing_blocked_streak, 1);
        assert_eq!(digest.last_decision_label, Some("bedtime"));
        let text = format!("{digest:?} {}", digest.summary());
        assert!(!text.contains("games"));
        assert!(!text.contains("secret"));
    }

    #[test]
    fn tick_digest_empty_caps_and_bounds_event_scan() {
        let empty = family_session_tick_digest(&[]);
        assert_eq!(empty.considered, 0);
        assert_eq!(empty.last_decision_label, None);
        assert_eq!(empty.min_remaining_mins, None);

        let huge_events =
            vec![SessionEvent::Warning { remaining_mins: 1 }; MAX_SESSION_TICK_DIGEST_EVENTS + 7];
        let mut ticks = vec![tick(
            FamilyDecision::Allowed {
                remaining_mins: None,
            },
            None,
            u32::MAX,
            huge_events,
        )];
        ticks.extend(
            (0..MAX_SESSION_TICK_DIGEST_TICKS)
                .map(|_| tick(FamilyDecision::Bedtime, None, u32::MAX, vec![])),
        );
        let digest = family_session_tick_digest(&ticks);
        assert!(digest.truncated);
        assert_eq!(digest.considered as usize, MAX_SESSION_TICK_DIGEST_TICKS);
        assert_eq!(
            digest.events_considered as usize,
            MAX_SESSION_TICK_DIGEST_EVENTS
        );
        assert_eq!(digest.events_omitted, 7);
        assert_eq!(
            digest.total_recorded_mins,
            u64::from(u32::MAX) * MAX_SESSION_TICK_DIGEST_TICKS as u64
        );
    }

    #[test]
    fn warning_plan_fires_once_rearms_and_projects_next() {
        let at = |remaining| FamilyDecision::Allowed {
            remaining_mins: Some(remaining),
        };
        // Above every threshold: nothing fires, 15 is next.
        let plan = family_session_warning_plan(&at(20), [true, false]);
        assert!(!plan.fires_warning);
        assert_eq!(plan.warned_after, [false, false]);
        assert_eq!(plan.rearmed_thresholds, 1);
        assert_eq!(plan.next_threshold_mins, Some(15));
        assert_eq!(plan.mins_until_next_threshold, Some(5));

        // Crossing both thresholds at once fires a single warning.
        let plan = family_session_warning_plan(&at(5), [false, false]);
        assert!(plan.fires_warning);
        assert_eq!(plan.warning_remaining_mins, Some(5));
        assert_eq!(plan.warned_after, [true, true]);
        assert_eq!(plan.next_threshold_mins, None);

        // Already warned at this level: no repeat warning.
        let plan = family_session_warning_plan(&at(4), [true, true]);
        assert!(!plan.fires_warning);
        assert_eq!(plan.warning_remaining_mins, None);

        // Between thresholds, the lower one is next.
        let plan = family_session_warning_plan(&at(10), [true, false]);
        assert!(!plan.fires_warning);
        assert_eq!(plan.next_threshold_mins, Some(5));
        assert_eq!(plan.mins_until_next_threshold, Some(5));
    }

    #[test]
    fn warning_plan_unlimited_and_blocked_states() {
        let unlimited = family_session_warning_plan(
            &FamilyDecision::Allowed {
                remaining_mins: None,
            },
            [true, true],
        );
        assert!(!unlimited.fires_warning);
        assert_eq!(unlimited.warned_after, [false, false]);
        assert_eq!(unlimited.rearmed_thresholds, 2);
        assert_eq!(unlimited.decision_label, "allowed");

        let no_profile = family_session_warning_plan(&FamilyDecision::NoProfile, [true, false]);
        assert_eq!(no_profile.warned_after, [false, false]);
        assert_eq!(no_profile.rearmed_thresholds, 1);

        // Blocked keeps warning state untouched, payload-free.
        let blocked = family_session_warning_plan(
            &FamilyDecision::CategoryBlocked("games".into()),
            [true, false],
        );
        assert!(!blocked.fires_warning);
        assert_eq!(blocked.warned_after, [true, false]);
        assert_eq!(blocked.rearmed_thresholds, 0);
        assert_eq!(blocked.decision_label, "category-blocked");
        assert!(!format!("{blocked:?}").contains("games"));
    }
}
