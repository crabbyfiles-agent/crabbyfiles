//! Leap-13: login / crash session-restore planner.
//!
//! Distinct from the neighbours, deliberately:
//! - `workspace_layouts` is a library of NAMED arrangements a
//!   user applies on demand (`plan_restore` moves/launches to
//!   match one layout). This module plans restoring the ONE
//!   previous session at login: what was open when the shell
//!   last stopped, in what order it may come back, and what
//!   must NOT come back automatically.
//! - `crabby_wm::persist` serializes the live WM model. This
//!   module consumes an already-loaded snapshot value and
//!   decides; it reads and writes no files.
//! - `workspaces` is the live Alt-Tab/workspace adapter; it
//!   has no notion of a previous session, crash history, or
//!   relaunch pacing.
//!
//! What the planner decides, purely and deterministically:
//! - Session freshness: a snapshot older than the policy age
//!   cap, or saved implausibly in the future, restores
//!   nothing (reported, never silently applied).
//! - Crash-loop quarantine: an app that crashed repeatedly
//!   inside the policy window is not relaunched
//!   automatically after an unclean shutdown; it is skipped
//!   with a user-facing reason. A clean shutdown clears the
//!   quarantine (the user closed things deliberately).
//! - Relaunch ordering: `depends_on` edges (e.g. a terminal
//!   session after its VPN client) are topologically sorted
//!   into waves; cycles are broken deterministically with a
//!   warning instead of deadlocking the login. Waves are
//!   chunked by the parallel-launch cap and paced by a
//!   stagger delay so login does not fork-bomb the machine.
//! - Monitor topology change: windows saved on a monitor
//!   that is no longer connected fall back to the primary
//!   monitor, geometry stays monitor-relative (per-mille, via
//!   `workspace_layouts::RelativeGeo`), and a scale-factor
//!   change is reported per window so the host can re-render
//!   at the new DPI instead of stretching.
//! - Workspace reconciliation: saved workspace indexes clamp
//!   to the workspaces that exist now; the active workspace
//!   and the focus target (lowest saved focus rank among
//!   windows that actually restore) are planned explicitly.
//! - Already-running and not-installed apps: running apps
//!   get a place-existing step (never a second launch),
//!   missing apps are skipped with a reason.
//!
//! Honest planner only: nothing here spawns processes, talks
//! to a compositor, or moves real windows. The host executes
//! the waves and reports outcomes back; a step is a request,
//! not a claim that a window appeared. No telemetry; titles
//! are caller-supplied snapshot data, truncated in labels.

use std::collections::{BTreeMap, BTreeSet};

use crabby_wm::model::Geo;

use crate::workspace_layouts::{LayoutWindowState, MonitorProfile, RelativeGeo};

pub const MAX_SAVED_WINDOWS: usize = 256;
pub const MAX_APP_ID_CHARS: usize = 128;
pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_DEPENDS_ON: usize = 8;
pub const MAX_MONITORS: usize = 16;
pub const MAX_WORKSPACES: usize = 32;
/// Default snapshot age cap: a week-old session is history,
/// not something to resurrect at login unasked.
pub const DEFAULT_MAX_AGE_SECS: i64 = 7 * 24 * 3600;
/// Clock-skew allowance for a snapshot timestamped slightly
/// in the future (NTP step at boot); beyond it, distrust.
pub const MAX_FUTURE_SKEW_SECS: i64 = 300;

// ---------------------------------------------------------------- snapshot

/// One window as saved at the end of the previous session.
#[derive(Clone, Debug, PartialEq)]
pub struct SavedWindow {
    pub app_id: String,
    pub title: String,
    /// Workspace index at save time (clamped at plan time).
    pub workspace: usize,
    /// Monitor name at save time; empty = primary.
    pub monitor_name: String,
    /// Scale factor at save time, per-mille (1000 = 100%).
    pub scale_milli: u32,
    pub geometry: RelativeGeo,
    pub state: LayoutWindowState,
    pub sticky: bool,
    /// 0 = was focused; higher = less recently focused.
    /// `u32::MAX` = unknown / never focused.
    pub focus_rank: u32,
    /// App ids that must be launched in an earlier wave.
    pub depends_on: Vec<String>,
    /// Crashes attributed to this app in the recent past.
    pub crash_count: u32,
    /// Unix seconds of the most recent crash, if any.
    pub last_crash_at: Option<i64>,
}

impl SavedWindow {
    pub fn new(app_id: &str, workspace: usize, geometry: RelativeGeo) -> Self {
        Self {
            app_id: app_id.to_string(),
            title: String::new(),
            workspace,
            monitor_name: String::new(),
            scale_milli: 1000,
            geometry,
            state: LayoutWindowState::Normal,
            sticky: false,
            focus_rank: u32::MAX,
            depends_on: Vec::new(),
            crash_count: 0,
            last_crash_at: None,
        }
    }
}

/// The previous session as loaded by the host.
#[derive(Clone, Debug, PartialEq)]
pub struct SavedSession {
    pub saved_at: i64,
    /// True when the shell shut down deliberately; false
    /// after a crash / power loss (enables quarantine).
    pub clean_shutdown: bool,
    pub active_workspace: usize,
    pub windows: Vec<SavedWindow>,
    /// App ids, most-recently-used first, for Alt-Tab order.
    pub mru_apps: Vec<String>,
}

impl SavedSession {
    pub fn new(saved_at: i64, clean_shutdown: bool) -> Self {
        Self {
            saved_at,
            clean_shutdown,
            active_workspace: 0,
            windows: Vec::new(),
            mru_apps: Vec::new(),
        }
    }
}

/// The machine as it is now, at login.
#[derive(Clone, Debug, PartialEq)]
pub struct RestoreEnvironment {
    pub monitors: Vec<MonitorInfo>,
    pub workspace_count: usize,
    pub installed_apps: BTreeSet<String>,
    /// Apps already running (autostart beat us to it).
    pub running_apps: BTreeSet<String>,
    pub now: i64,
}

/// A currently-connected monitor.
#[derive(Clone, Debug, PartialEq)]
pub struct MonitorInfo {
    pub profile: MonitorProfile,
    /// Current scale factor, per-mille (1000 = 100%).
    pub scale_milli: u32,
}

impl MonitorInfo {
    pub fn new(name: &str, work_area: Geo, primary: bool, scale_milli: u32) -> Self {
        Self {
            profile: MonitorProfile::new(name, work_area, primary),
            scale_milli: scale_milli.clamp(500, 4000),
        }
    }
}

// ---------------------------------------------------------------- policy

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRestorePolicy {
    /// Snapshots older than this restore nothing.
    pub max_age_secs: i64,
    /// Delay added per wave, milliseconds.
    pub stagger_ms: u32,
    /// Max launches started in one wave.
    pub max_parallel_launches: usize,
    /// Crashes at/above this count inside the window
    /// quarantine the app after an unclean shutdown.
    pub crash_loop_threshold: u32,
    pub crash_loop_window_secs: i64,
    /// Restore minimized windows (as minimized) or skip.
    pub restore_minimized: bool,
    /// Plan a final focus step for the previously focused app.
    pub restore_focus: bool,
}

impl Default for SessionRestorePolicy {
    fn default() -> Self {
        Self {
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            stagger_ms: 400,
            max_parallel_launches: 4,
            crash_loop_threshold: 3,
            crash_loop_window_secs: 3600,
            restore_minimized: true,
            restore_focus: true,
        }
    }
}

// ---------------------------------------------------------------- plan

#[derive(Clone, Debug, PartialEq)]
pub enum SessionStep {
    /// Host should launch the app, then place its window.
    Launch {
        app_id: String,
        title: String,
        workspace: usize,
        monitor_index: usize,
        target: Geo,
        state: LayoutWindowState,
        sticky: bool,
        /// Saved monitor is gone; placed on primary instead.
        monitor_fallback: bool,
        /// Scale changed since save; host must re-render.
        scale_changed: bool,
    },
    /// App already running; host only places its window.
    PlaceExisting {
        app_id: String,
        title: String,
        workspace: usize,
        monitor_index: usize,
        target: Geo,
        state: LayoutWindowState,
        sticky: bool,
        monitor_fallback: bool,
        scale_changed: bool,
    },
    /// Window will not come back automatically; reason is
    /// user-facing and safe to show verbatim.
    Skip { app_id: String, reason: String },
}

impl SessionStep {
    pub fn app_id(&self) -> &str {
        match self {
            Self::Launch { app_id, .. }
            | Self::PlaceExisting { app_id, .. }
            | Self::Skip { app_id, .. } => app_id,
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Launch {
                app_id,
                workspace,
                monitor_fallback,
                ..
            } => format!(
                "launch {app_id} on workspace {workspace}{}",
                if *monitor_fallback {
                    " (saved monitor gone; primary)"
                } else {
                    ""
                }
            ),
            Self::PlaceExisting {
                app_id, workspace, ..
            } => format!("place running {app_id} on workspace {workspace}"),
            Self::Skip { app_id, reason } => format!("skip {app_id}: {reason}"),
        }
    }
}

/// One paced batch of steps. Waves run in order; steps
/// inside a wave may start together.
#[derive(Clone, Debug, PartialEq)]
pub struct LaunchWave {
    /// Delay after login (or after the previous wave's
    /// start) before this wave may start, milliseconds.
    pub delay_ms: u32,
    pub steps: Vec<SessionStep>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionVerdict {
    /// Everything restorable is planned.
    Full,
    /// Some windows skipped (quarantine/missing/etc.).
    Partial,
    /// Nothing restores (stale/untrusted/empty snapshot).
    None,
}

impl SessionVerdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SessionRestorePlan {
    pub verdict: SessionVerdict,
    pub waves: Vec<LaunchWave>,
    /// Skips are kept out of waves: they need no pacing and
    /// the host shows them as one report, not timed steps.
    pub skips: Vec<SessionStep>,
    pub warnings: Vec<String>,
    /// Workspace to show first, clamped to what exists.
    pub active_workspace: usize,
    /// App to focus after the last wave, if any restores.
    pub focus_app: Option<String>,
    /// MRU order restricted to apps that actually restore.
    pub mru_apps: Vec<String>,
    /// Snapshot age at plan time, seconds (negative = skew).
    pub session_age_secs: i64,
    pub clean_shutdown: bool,
}

impl SessionRestorePlan {
    pub fn launches(&self) -> usize {
        self.waves
            .iter()
            .flat_map(|w| &w.steps)
            .filter(|s| matches!(s, SessionStep::Launch { .. }))
            .count()
    }
    pub fn placements(&self) -> usize {
        self.waves
            .iter()
            .flat_map(|w| &w.steps)
            .filter(|s| matches!(s, SessionStep::PlaceExisting { .. }))
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "session restore ({}): {} launch(es) in {} wave(s), {} placement(s), {} skip(s), {} warning(s)",
            self.verdict.label(),
            self.launches(),
            self.waves.len(),
            self.placements(),
            self.skips.len(),
            self.warnings.len()
        )
    }
    /// Total pacing span, first wave start to last wave start.
    pub fn total_stagger_ms(&self) -> u32 {
        // Forged waves saturate, never wrap (proof23).
        self.waves
            .iter()
            .fold(0u32, |acc, w| acc.saturating_add(w.delay_ms))
    }
}

// ---------------------------------------------------------------- health

/// Snapshot health, independent of the current machine:
/// how much of the saved session is even a candidate.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionHealth {
    /// 0..=100. 100 = fresh, clean, no crash history.
    pub score: u32,
    pub age_secs: i64,
    pub stale: bool,
    pub future_dated: bool,
    pub crash_loop_apps: Vec<String>,
    pub duplicate_windows: usize,
    pub notes: Vec<String>,
}

fn quarantined(w: &SavedWindow, clean: bool, policy: &SessionRestorePolicy, now: i64) -> bool {
    if clean || policy.crash_loop_threshold == 0 {
        return false;
    }
    if w.crash_count < policy.crash_loop_threshold {
        return false;
    }
    match w.last_crash_at {
        Some(at) => now.saturating_sub(at) <= policy.crash_loop_window_secs.max(0),
        // Count without a timestamp: treat as recent. A
        // snapshot that lost the timestamp must not lose the
        // quarantine with it.
        None => true,
    }
}

pub fn assess_session_health(
    session: &SavedSession,
    policy: &SessionRestorePolicy,
    now: i64,
) -> SessionHealth {
    let age = now.saturating_sub(session.saved_at);
    let future = age < -MAX_FUTURE_SKEW_SECS;
    let stale = age > policy.max_age_secs.max(0);
    let mut notes = Vec::new();
    let mut score: i64 = 100;
    if future {
        score = 0;
        notes.push("snapshot is dated in the future; not trusted".into());
    } else if stale {
        score -= 60;
        notes.push(format!(
            "snapshot is {age}s old, beyond the {}s restore window",
            policy.max_age_secs.max(0)
        ));
    } else if age > policy.max_age_secs.max(0) / 2 {
        score -= 15;
        notes.push("snapshot is more than half the restore window old".into());
    }
    if !session.clean_shutdown {
        score -= 10;
        notes.push("previous session ended uncleanly".into());
    }
    let mut crash_loop_apps: Vec<String> = Vec::new();
    let mut crash_seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for w in &session.windows {
        if quarantined(w, session.clean_shutdown, policy, now)
            && crash_seen.insert(w.app_id.as_str())
        {
            crash_loop_apps.push(w.app_id.clone());
        }
    }
    score -= (crash_loop_apps.len() as i64 * 10).min(40);
    if !crash_loop_apps.is_empty() {
        notes.push(format!(
            "{} app(s) in a crash loop: {}",
            crash_loop_apps.len(),
            crash_loop_apps.join(", ")
        ));
    }
    // Title borrowed in the key: cloning every title into
    // the seen-set retained a second copy of all titles.
    let mut seen: std::collections::HashSet<(String, &str)> = std::collections::HashSet::new();
    let mut duplicates = 0usize;
    for w in &session.windows {
        if !seen.insert((w.app_id.to_ascii_lowercase(), w.title.as_str())) {
            duplicates += 1;
        }
    }
    score -= (duplicates as i64 * 2).min(10);
    if session.windows.len() > MAX_SAVED_WINDOWS {
        score -= 10;
        notes.push(format!(
            "snapshot lists {} windows; only the first {MAX_SAVED_WINDOWS} are considered",
            session.windows.len()
        ));
    }
    SessionHealth {
        score: score.clamp(0, 100) as u32,
        age_secs: age,
        stale,
        future_dated: future,
        crash_loop_apps,
        duplicate_windows: duplicates,
        notes,
    }
}

// ---------------------------------------------------------------- planner

fn sanitize_id(raw: &str) -> String {
    raw.trim().chars().take(MAX_APP_ID_CHARS).collect()
}

fn truncate_title(raw: &str) -> String {
    raw.chars().take(MAX_TITLE_CHARS).collect()
}

/// Plan restoring `session` onto `env` under `policy`.
/// Pure and deterministic: equal inputs give equal plans,
/// ordering ties break on (focus_rank, app_id, title).
pub fn plan_session_restore(
    session: &SavedSession,
    env: &RestoreEnvironment,
    policy: &SessionRestorePolicy,
) -> SessionRestorePlan {
    let workspace_count = env.workspace_count.clamp(1, MAX_WORKSPACES);
    let health = assess_session_health(session, policy, env.now);
    let mut plan = SessionRestorePlan {
        verdict: SessionVerdict::None,
        waves: Vec::new(),
        skips: Vec::new(),
        warnings: Vec::new(),
        active_workspace: session.active_workspace.min(workspace_count - 1),
        focus_app: None,
        mru_apps: Vec::new(),
        session_age_secs: health.age_secs,
        clean_shutdown: session.clean_shutdown,
    };
    if session.active_workspace >= workspace_count {
        plan.warnings.push(format!(
            "saved active workspace {} no longer exists; using workspace {}",
            session.active_workspace,
            workspace_count - 1
        ));
    }

    // Untrusted / stale snapshot: restore nothing, say why.
    // Every saved window is reported as a skip so the user
    // sees what was NOT resurrected, not a silent no-op.
    if health.future_dated || health.stale {
        let reason = if health.future_dated {
            "saved session is dated in the future and is not trusted".to_string()
        } else {
            format!(
                "saved session is {}s old, beyond the {}s restore window",
                health.age_secs,
                policy.max_age_secs.max(0)
            )
        };
        plan.warnings.push(reason.clone());
        for w in session.windows.iter().take(MAX_SAVED_WINDOWS) {
            plan.skips.push(SessionStep::Skip {
                app_id: sanitize_id(&w.app_id),
                reason: reason.clone(),
            });
        }
        return plan;
    }
    if env.monitors.is_empty() {
        plan.warnings
            .push("no monitors reported; nothing can be placed".into());
        for w in session.windows.iter().take(MAX_SAVED_WINDOWS) {
            plan.skips.push(SessionStep::Skip {
                app_id: sanitize_id(&w.app_id),
                reason: "no monitors available".into(),
            });
        }
        return plan;
    }
    let monitors: Vec<&MonitorInfo> = env.monitors.iter().take(MAX_MONITORS).collect();
    let primary = monitors.iter().position(|m| m.profile.primary).unwrap_or(0);
    // Folded app sets + monitor-name index, built once:
    // per window the planner rescanned both app sets with
    // eq_ignore_ascii_case and the monitor list by name.
    // ASCII folding is eq_ignore_ascii_case equivalence;
    // first named monitor wins, as with position().
    let running_folded: std::collections::HashSet<String> = env
        .running_apps
        .iter()
        .map(|a| a.to_ascii_lowercase())
        .collect();
    let installed_folded: std::collections::HashSet<String> = env
        .installed_apps
        .iter()
        .map(|a| a.to_ascii_lowercase())
        .collect();
    let mut monitor_by_name: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::new();
    for (i, m) in monitors.iter().enumerate() {
        monitor_by_name.entry(m.profile.name.as_str()).or_insert(i);
    }

    // Deduplicate identical (app, title) windows, keeping
    // the best (lowest) focus rank; a snapshot written twice
    // must not launch everything twice.
    let mut by_key: BTreeMap<(String, String), SavedWindow> = BTreeMap::new();
    for w in session.windows.iter().take(MAX_SAVED_WINDOWS) {
        let mut w = w.clone();
        w.app_id = sanitize_id(&w.app_id);
        w.title = truncate_title(&w.title);
        w.depends_on = w
            .depends_on
            .iter()
            .take(MAX_DEPENDS_ON)
            .map(|d| sanitize_id(d))
            .filter(|d| !d.is_empty() && !d.eq_ignore_ascii_case(&w.app_id))
            .collect();
        if w.app_id.is_empty() {
            plan.skips.push(SessionStep::Skip {
                app_id: String::new(),
                reason: "saved window has no app id".into(),
            });
            continue;
        }
        let key = (w.app_id.to_ascii_lowercase(), w.title.clone());
        // Merge crash metadata across duplicates (worst
        // wins): keeping only the clean better-ranked copy
        // let it bypass crash-loop quarantine that the
        // health assessment still reported.
        match by_key.get_mut(&key) {
            Some(existing) if existing.focus_rank <= w.focus_rank => {
                existing.crash_count = existing.crash_count.max(w.crash_count);
                existing.last_crash_at = match (existing.last_crash_at, w.last_crash_at) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                };
                plan.warnings.push(format!(
                    "duplicate saved window for {:?} ignored",
                    crate::core::bounded_echo(&w.app_id)
                ));
            }
            _ => {
                if let Some(old) = by_key.get(&key) {
                    w.crash_count = w.crash_count.max(old.crash_count);
                    w.last_crash_at = match (w.last_crash_at, old.last_crash_at) {
                        (Some(a), Some(b)) => Some(a.max(b)),
                        (a, b) => a.or(b),
                    };
                }
                if by_key.insert(key, w).is_some() {
                    plan.warnings
                        .push("duplicate saved window replaced by better-ranked copy".into());
                }
            }
        }
    }
    let mut windows: Vec<SavedWindow> = by_key.into_values().collect();
    windows.sort_by(|a, b| {
        a.focus_rank
            .cmp(&b.focus_rank)
            .then_with(|| a.app_id.cmp(&b.app_id))
            .then_with(|| a.title.cmp(&b.title))
    });

    // Per-window eligibility, before ordering.
    #[derive(Clone)]
    struct Candidate {
        window: SavedWindow,
        step: SessionStep,
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    for w in windows {
        let skip = |plan: &mut SessionRestorePlan, reason: String| {
            plan.skips.push(SessionStep::Skip {
                app_id: w.app_id.clone(),
                reason,
            });
        };
        if quarantined(&w, session.clean_shutdown, policy, env.now) {
            skip(
                &mut plan,
                format!(
                    "crashed {} time(s) recently; not relaunched automatically after an unclean shutdown",
                    w.crash_count
                ),
            );
            continue;
        }
        if w.state == LayoutWindowState::Minimized && !policy.restore_minimized {
            skip(
                &mut plan,
                "was minimized and minimized restore is off".into(),
            );
            continue;
        }
        let app_folded = w.app_id.to_ascii_lowercase();
        let running = running_folded.contains(&app_folded);
        let installed = installed_folded.contains(&app_folded);
        if !running && !installed {
            skip(&mut plan, "app is not installed".into());
            continue;
        }
        let (monitor_index, monitor_fallback) = if w.monitor_name.is_empty() {
            (primary, false)
        } else {
            match monitor_by_name.get(w.monitor_name.as_str()) {
                Some(&i) => (i, false),
                None => (primary, true),
            }
        };
        if monitor_fallback {
            plan.warnings.push(format!(
                "{:?} was on monitor {:?}, which is not connected; using the primary monitor",
                crate::core::bounded_echo(&w.app_id),
                crate::core::bounded_echo(&w.monitor_name)
            ));
        }
        let monitor = monitors[monitor_index];
        let scale_changed = w.scale_milli != 0 && w.scale_milli != monitor.scale_milli;
        if scale_changed {
            plan.warnings.push(format!(
                "{:?} was saved at {}% scale, monitor is now {}%; geometry rescaled",
                crate::core::bounded_echo(&w.app_id),
                w.scale_milli / 10,
                monitor.scale_milli / 10
            ));
        }
        let workspace = if w.sticky {
            plan.active_workspace
        } else if w.workspace >= workspace_count {
            plan.warnings.push(format!(
                "{:?} targets workspace {} but only {workspace_count} exist; using workspace {}",
                crate::core::bounded_echo(&w.app_id),
                w.workspace,
                workspace_count - 1
            ));
            workspace_count - 1
        } else {
            w.workspace
        };
        let target = w.geometry.to_absolute(monitor.profile.work_area);
        let step = if running {
            SessionStep::PlaceExisting {
                app_id: w.app_id.clone(),
                title: w.title.clone(),
                workspace,
                monitor_index,
                target,
                state: w.state,
                sticky: w.sticky,
                monitor_fallback,
                scale_changed,
            }
        } else {
            SessionStep::Launch {
                app_id: w.app_id.clone(),
                title: w.title.clone(),
                workspace,
                monitor_index,
                target,
                state: w.state,
                sticky: w.sticky,
                monitor_fallback,
                scale_changed,
            }
        };
        candidates.push(Candidate { window: w, step });
    }

    // Dependency levels (Kahn). Edges only count when the
    // dependency itself restores; a dependency on a skipped
    // or absent app warns and does not block.
    // Index candidates by folded app id once: resolving
    // each dependency with a full candidate rescan was
    // candidates x deps x candidates. The index lists every
    // window of an app (duplicates included), exactly the
    // set the rescan matched; self is still excluded.
    let mut by_app: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    for (i, c) in candidates.iter().enumerate() {
        by_app
            .entry(c.window.app_id.to_ascii_lowercase())
            .or_default()
            .push(i);
    }
    let restoring: BTreeSet<String> = by_app.keys().cloned().collect();
    let n = candidates.len();
    let mut level = vec![0usize; n];
    let mut deps: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for (i, c) in candidates.iter().enumerate() {
        for dep in &c.window.depends_on {
            let dep_l = dep.to_ascii_lowercase();
            let Some(matches) = by_app.get(&dep_l) else {
                plan.warnings.push(format!(
                    "{:?} depends on {:?}, which is not restoring; launching without it",
                    crate::core::bounded_echo(&c.window.app_id),
                    crate::core::bounded_echo(dep)
                ));
                continue;
            };
            for &j in matches {
                if j != i {
                    deps[i].insert(j);
                }
            }
        }
    }
    // Longest-path levels with cycle breaking: iterate to a
    // fixed point; nodes still rising after n rounds are in
    // (or downstream of) a cycle and are pinned with a
    // warning instead of looping forever.
    for _ in 0..n {
        let mut changed = false;
        for i in 0..n {
            for &j in &deps[i] {
                if level[i] <= level[j] {
                    level[i] = level[j] + 1;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let max_level = level.iter().copied().max().unwrap_or(0);
    if n > 0 && max_level >= n {
        // A genuine cycle pushes levels to n-1+; cap and warn.
        let mut warned: BTreeSet<String> = BTreeSet::new();
        for (i, c) in candidates.iter().enumerate() {
            if level[i] >= n && warned.insert(c.window.app_id.clone()) {
                plan.warnings.push(format!(
                    "dependency cycle involving {:?}; order broken deterministically",
                    crate::core::bounded_echo(&c.window.app_id)
                ));
            }
            level[i] = level[i].min(n - 1);
        }
    }

    // Waves: by level, launches chunked by the parallel cap.
    // PlaceExisting steps ride the first wave of their level
    // (no process start, no pacing cost).
    let cap = policy.max_parallel_launches.max(1);
    let max_level = level.iter().copied().max().unwrap_or(0);
    // Bucket candidate indices by level once instead of
    // rescanning every candidate per level (levels x
    // candidates on a long dependency chain). Candidate
    // order within a level is unchanged.
    let mut by_level: Vec<Vec<usize>> = vec![Vec::new(); max_level + 1];
    for (i, &lv) in level.iter().enumerate() {
        by_level[lv].push(i);
    }
    let mut wave_index = 0u32;
    for bucket in by_level {
        let mut launches: Vec<SessionStep> = Vec::new();
        let mut placements: Vec<SessionStep> = Vec::new();
        for i in bucket {
            let c = &candidates[i];
            match &c.step {
                SessionStep::Launch { .. } => launches.push(c.step.clone()),
                _ => placements.push(c.step.clone()),
            }
        }
        if launches.is_empty() && placements.is_empty() {
            continue;
        }
        let mut first = true;
        if launches.is_empty() {
            plan.waves.push(LaunchWave {
                delay_ms: if wave_index == 0 {
                    0
                } else {
                    policy.stagger_ms
                },
                steps: placements,
            });
            wave_index += 1;
            continue;
        }
        for chunk in launches.chunks(cap) {
            let mut steps: Vec<SessionStep> = Vec::new();
            if first {
                steps.extend(placements.drain(..));
                first = false;
            }
            steps.extend(chunk.iter().cloned());
            plan.waves.push(LaunchWave {
                delay_ms: if wave_index == 0 {
                    0
                } else {
                    policy.stagger_ms
                },
                steps,
            });
            wave_index += 1;
        }
    }

    // Focus + MRU restricted to what actually restores.
    if policy.restore_focus {
        plan.focus_app = candidates
            .iter()
            .filter(|c| c.window.focus_rank != u32::MAX)
            .min_by_key(|c| c.window.focus_rank)
            .map(|c| c.window.app_id.clone());
    }
    let mut mru_seen: BTreeSet<String> = BTreeSet::new();
    for app in &session.mru_apps {
        // Once every restoring app is listed, nothing later
        // in a (possibly forged, unbounded) MRU list can be
        // pushed; stop instead of sanitizing the whole tail.
        if mru_seen.len() >= restoring.len() {
            break;
        }
        let id = sanitize_id(app);
        let folded = id.to_ascii_lowercase();
        if restoring.contains(&folded) && mru_seen.insert(folded) {
            plan.mru_apps.push(id);
        }
    }

    plan.verdict = if candidates.is_empty() {
        SessionVerdict::None
    } else if plan.skips.is_empty() && session.windows.len() <= MAX_SAVED_WINDOWS {
        SessionVerdict::Full
    } else {
        // Windows past the cap were omitted unconsidered;
        // that is a partial restore, not a full one.
        SessionVerdict::Partial
    };
    plan
}

// ---------------------------------------------------------------- persistence
//
// Shell-next14: the planner consumed a host-loaded snapshot but
// nothing could save/load one, so the GUI/CLI/agent had no real
// previous session to show. Versioned tab-separated text, same
// family as workspace layouts: bounded counts, escaped fields,
// control characters stripped on capture, every parse problem
// collected with its line number and the whole load refused on
// any error (never a silent partial session). Titles are
// snapshot data the user can clear from Settings; they are
// never sent to the agent (state verb is counts/health only).

pub const SESSION_HEADER: &str = "crabby-session-restore\t1";
pub const MAX_SESSION_TEXT_BYTES: usize = 512 * 1024;

fn esc_field(s: &str) -> String {
    // Commas escape too (proof26): depends_on joins with ',',
    // so a comma-bearing id split into two on reload.
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace(',', "%2C")
}

/// Only the escapes `esc_field` emits are canonical
/// (proof20): `%65ditor` must not manufacture the app
/// identity `editor` the file never literally named.
fn unesc_field(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let decoded = match s.get(i + 1..i + 3) {
                Some("25") => '%',
                Some("09") => '\t',
                Some("0A") => '\n',
                Some("0D") => '\r',
                Some("2C") => ',',
                _ => return None,
            };
            out.push(decoded);
            i += 3;
            continue;
        }
        let len = s[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&s[i..i + len]);
        i += len;
    }
    Some(out)
}

/// Strip control characters and cap length: a crafted window
/// title can never inject lines/fields into the store.
pub fn sanitize_snapshot_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

impl SavedSession {
    pub fn to_text(&self) -> String {
        let mut out = format!(
            "{SESSION_HEADER}\nsession\t{}\t{}\t{}\n",
            self.saved_at,
            if self.clean_shutdown { 1 } else { 0 },
            self.active_workspace.min(MAX_WORKSPACES - 1)
        );
        for app in self.mru_apps.iter().take(MAX_SAVED_WINDOWS) {
            out.push_str(&format!(
                "mru\t{}\n",
                esc_field(&sanitize_snapshot_text(app, MAX_APP_ID_CHARS))
            ));
        }
        for w in self.windows.iter().take(MAX_SAVED_WINDOWS) {
            out.push_str(&format!(
                "window\t{}\t{}\t{}\t{}\t{}\t{},{},{},{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                esc_field(&sanitize_snapshot_text(&w.app_id, MAX_APP_ID_CHARS)),
                esc_field(&sanitize_snapshot_text(&w.title, MAX_TITLE_CHARS)),
                w.workspace.min(MAX_WORKSPACES - 1),
                esc_field(&sanitize_snapshot_text(&w.monitor_name, 64)),
                w.scale_milli.clamp(500, 4000),
                w.geometry.x_milli,
                w.geometry.y_milli,
                w.geometry.w_milli,
                w.geometry.h_milli,
                w.state.as_str(),
                if w.sticky { 1 } else { 0 },
                w.focus_rank,
                w.crash_count,
                w.last_crash_at
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "-".into()),
                w.depends_on
                    .iter()
                    .take(MAX_DEPENDS_ON)
                    .map(|d| esc_field(&sanitize_snapshot_text(d, MAX_APP_ID_CHARS)))
                    .collect::<Vec<_>>()
                    .join(","),
            ));
        }
        out.push_str("end\n");
        out
    }

    /// Parse a saved snapshot. Any error refuses the whole
    /// load with every problem named (line numbers included).
    pub fn from_text(text: &str) -> Result<Self, Vec<String>> {
        if text.len() > MAX_SESSION_TEXT_BYTES {
            return Err(vec![format!(
                "session snapshot is {} bytes, over the {MAX_SESSION_TEXT_BYTES} byte cap",
                text.len()
            )]);
        }
        let mut errors: Vec<String> = Vec::new();
        let mut session: Option<SavedSession> = None;
        let mut saw_end = false;
        for (idx, line) in text.lines().enumerate() {
            let n = idx + 1;
            if idx == 0 {
                if line != SESSION_HEADER {
                    errors.push(format!(
                        "line {n}: bad header {line:?}",
                        line = crate::core::bounded_echo(&line)
                    ));
                }
                continue;
            }
            if line.is_empty() {
                continue;
            }
            if saw_end {
                errors.push(format!("line {n}: row after end"));
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f[0] {
                "session" if f.len() == 4 => {
                    let saved_at = f[1].parse::<i64>();
                    let clean = match f[2] {
                        "1" => Some(true),
                        "0" => Some(false),
                        _ => None,
                    };
                    let active = f[3].parse::<usize>();
                    match (saved_at, clean, active) {
                        (Ok(at), Some(clean), Ok(active))
                            if active < MAX_WORKSPACES && session.is_none() =>
                        {
                            let mut s = SavedSession::new(at, clean);
                            s.active_workspace = active;
                            session = Some(s);
                        }
                        (Ok(_), Some(_), Ok(_)) if session.is_some() => {
                            errors.push(format!("line {n}: duplicate session row"))
                        }
                        _ => errors.push(format!("line {n}: malformed session row")),
                    }
                }
                "mru" if f.len() == 2 => match &mut session {
                    Some(s) if s.mru_apps.len() < MAX_SAVED_WINDOWS => match unesc_field(f[1]) {
                        Some(raw) => {
                            let app = sanitize_snapshot_text(&raw, MAX_APP_ID_CHARS);
                            if app.is_empty() {
                                errors.push(format!("line {n}: empty mru app id"));
                            } else if s.mru_apps.contains(&app) {
                                errors.push(format!("line {n}: duplicate mru app id"));
                            } else {
                                s.mru_apps.push(app);
                            }
                        }
                        None => errors.push(format!("line {n}: noncanonical escape in mru app id")),
                    },
                    Some(_) => errors.push(format!("line {n}: too many mru rows")),
                    None => errors.push(format!("line {n}: mru before session row")),
                },
                "window" if f.len() == 13 => {
                    // Exact geometry: junk fields must not be
                    // filtered out, shifting the remaining
                    // numbers into different slots.
                    let geo_parts: Vec<&str> = f[6].split(',').collect();
                    let geo: Vec<u32> = if geo_parts.len() == 4
                        && geo_parts.iter().all(|v| {
                            !v.is_empty()
                                && v.bytes().all(|b| b.is_ascii_digit())
                                && !(v.len() > 1 && v.starts_with('0'))
                        }) {
                        geo_parts
                            .iter()
                            .filter_map(|v| v.parse::<u32>().ok())
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let parsed = (
                        f[3].parse::<usize>(),
                        f[5].parse::<u32>(),
                        LayoutWindowState::parse(f[7]),
                        f[9].parse::<u32>(),
                        f[10].parse::<u32>(),
                    );
                    match (&mut session, geo.len(), parsed) {
                        (Some(s), 4, (Ok(ws), Ok(scale), Some(state), Ok(rank), Ok(crashes)))
                            if ws < MAX_WORKSPACES && s.windows.len() < MAX_SAVED_WINDOWS =>
                        {
                            let (Some(app_raw), Some(title_raw), Some(monitor_raw)) =
                                (unesc_field(f[1]), unesc_field(f[2]), unesc_field(f[4]))
                            else {
                                errors.push(format!("line {n}: noncanonical escape in window row"));
                                continue;
                            };
                            let app_id = sanitize_snapshot_text(&app_raw, MAX_APP_ID_CHARS);
                            if app_id.is_empty() {
                                errors.push(format!("line {n}: empty app id"));
                                continue;
                            }
                            let geometry = RelativeGeo::new(geo[0], geo[1], geo[2], geo[3]);
                            if !geometry.is_valid() {
                                errors.push(format!("line {n}: invalid geometry"));
                                continue;
                            }
                            let mut w = SavedWindow::new(&app_id, ws, geometry);
                            w.title = sanitize_snapshot_text(&title_raw, MAX_TITLE_CHARS);
                            w.monitor_name = sanitize_snapshot_text(&monitor_raw, 64);
                            // Out-of-range scale is corrupt
                            // (proof32), never clamped to a
                            // plausible value.
                            if !(500..=4000).contains(&scale) {
                                errors.push(format!("line {n}: scale out of range"));
                                continue;
                            }
                            w.scale_milli = scale;
                            w.state = state;
                            w.sticky = match f[8] {
                                "0" => false,
                                "1" => true,
                                _ => {
                                    errors.push(format!("line {n}: bad sticky flag"));
                                    continue;
                                }
                            };
                            w.focus_rank = rank;
                            w.crash_count = crashes;
                            // Crash count and last-crash time
                            // must agree (proof32).
                            if (crashes == 0) != (f[11] == "-") {
                                errors.push(format!("line {n}: crash count/time incoherent"));
                                continue;
                            }
                            w.last_crash_at = if f[11] == "-" {
                                None
                            } else {
                                match f[11].parse::<i64>() {
                                    Ok(t) => Some(t),
                                    Err(_) => {
                                        errors.push(format!("line {n}: bad crash time"));
                                        None
                                    }
                                }
                            };
                            // Over-cap depends-on refuses the
                            // load; silently truncating it
                            // restores in the wrong order.
                            let deps: Vec<&str> = if f[12].is_empty() {
                                Vec::new()
                            } else {
                                f[12].split(',').collect()
                            };
                            if deps.len() > MAX_DEPENDS_ON || deps.iter().any(|d| d.is_empty()) {
                                errors.push(format!("line {n}: bad depends-on list"));
                                continue;
                            }
                            let Some(dep_raw): Option<Vec<String>> =
                                deps.iter().map(|d| unesc_field(d)).collect()
                            else {
                                errors.push(format!(
                                    "line {n}: noncanonical escape in depends-on list"
                                ));
                                continue;
                            };
                            w.depends_on = dep_raw
                                .iter()
                                .map(|d| sanitize_snapshot_text(d, MAX_APP_ID_CHARS))
                                .collect();
                            // No empty, duplicate, or self
                            // dependencies (proof32).
                            let mut seen_deps: Vec<&str> = Vec::new();
                            let deps_bad = w.depends_on.iter().any(|d| {
                                d.is_empty()
                                    || d == &w.app_id
                                    || seen_deps.contains(&d.as_str())
                                    || {
                                        seen_deps.push(d.as_str());
                                        false
                                    }
                            });
                            if deps_bad {
                                errors.push(format!("line {n}: bad depends-on list"));
                                continue;
                            }
                            s.windows.push(w);
                        }
                        (None, _, _) => errors.push(format!("line {n}: window before session row")),
                        _ => errors.push(format!("line {n}: malformed window row")),
                    }
                }
                "end" if f.len() == 1 => saw_end = true,
                other => errors.push(format!(
                    "line {n}: unknown row {other:?}",
                    other = crate::core::bounded_echo(other)
                )),
            }
        }
        if !saw_end {
            errors.push("missing end row (truncated snapshot)".into());
        }
        match (session, errors.is_empty()) {
            (Some(s), true) => Ok(s),
            (None, true) => Err(vec!["no session row".into()]),
            (_, false) => Err(errors),
        }
    }
}

/// Capture the live WM model as a saved-session snapshot:
/// workspace/monitor indices, monitor-relative geometry,
/// focus rank from MRU order (focused = 0), active workspace
/// from the primary monitor. Crash history is not invented:
/// counts stay 0 until a host that tracks crashes supplies
/// them, so quarantine never fires on fabricated data.
pub fn capture_session_from_wm(
    wm: &crabby_wm::Wm,
    saved_at: i64,
    clean_shutdown: bool,
) -> SavedSession {
    let mut session = SavedSession::new(saved_at, clean_shutdown);
    session.active_workspace = wm
        .primary_monitor()
        .and_then(|m| wm.workspaces.iter().position(|ws| ws.id == m.workspace))
        .unwrap_or(0)
        .min(MAX_WORKSPACES - 1);
    // Indexes built once: per MRU entry / per window the
    // capture rescanned mru_apps, monitors, workspaces, and
    // the MRU list itself (windows x each list). First
    // occurrence wins everywhere, as with find/position.
    let mut monitor_by_id: std::collections::HashMap<u64, &crabby_wm::model::Monitor> =
        std::collections::HashMap::new();
    for m in &wm.monitors {
        monitor_by_id.entry(m.id).or_insert(m);
    }
    let mut workspace_index: std::collections::HashMap<u64, usize> =
        std::collections::HashMap::new();
    for (i, ws) in wm.workspaces.iter().enumerate() {
        workspace_index.entry(ws.id).or_insert(i);
    }
    let mut mru_index: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for (i, id) in wm.mru.iter().enumerate() {
        mru_index.entry(*id).or_insert(i);
    }
    // MRU apps, most recent first, deduplicated.
    let mut seen_mru_apps: std::collections::HashSet<String> = std::collections::HashSet::new();
    for id in &wm.mru {
        if let Some(w) = wm.window(*id) {
            let app = sanitize_snapshot_text(&w.app, MAX_APP_ID_CHARS);
            if !app.is_empty() && seen_mru_apps.insert(app.clone()) {
                session.mru_apps.push(app);
            }
        }
    }
    for (i, w) in wm.windows.iter().take(MAX_SAVED_WINDOWS).enumerate() {
        let monitor = monitor_by_id.get(&w.monitor).copied();
        let work_area = monitor.map(|m| m.work_area).unwrap_or(w.rect);
        let mut saved = SavedWindow::new(
            &sanitize_snapshot_text(&w.app, MAX_APP_ID_CHARS),
            workspace_index
                .get(&w.workspace)
                .copied()
                .unwrap_or(0)
                .min(MAX_WORKSPACES - 1),
            RelativeGeo::from_absolute(w.rect, work_area),
        );
        if saved.app_id.is_empty() {
            continue;
        }
        saved.title = sanitize_snapshot_text(&w.title, MAX_TITLE_CHARS);
        saved.monitor_name = monitor
            .map(|m| sanitize_snapshot_text(&m.name, 64))
            .unwrap_or_default();
        saved.state = w.state.into();
        saved.sticky = w.sticky;
        saved.focus_rank = if wm.focused == Some(w.id) {
            0
        } else {
            mru_index
                .get(&w.id)
                .map(|pos| *pos as u32 + 1)
                .unwrap_or(1000 + i as u32)
        };
        session.windows.push(saved);
    }
    session
}

/// Persisted restore policy (the two user toggles plus caps),
/// same escaped-text family. Unknown keys are refused so a
/// typo never silently resets a safety cap.
impl SessionRestorePolicy {
    pub fn to_text(&self) -> String {
        format!(
            "crabby-session-policy\t1\nmax_age_secs\t{}\nstagger_ms\t{}\nmax_parallel_launches\t{}\ncrash_loop_threshold\t{}\ncrash_loop_window_secs\t{}\nrestore_minimized\t{}\nrestore_focus\t{}\nend\n",
            self.max_age_secs,
            self.stagger_ms,
            self.max_parallel_launches,
            self.crash_loop_threshold,
            self.crash_loop_window_secs,
            if self.restore_minimized { 1 } else { 0 },
            if self.restore_focus { 1 } else { 0 },
        )
    }
    pub fn from_text(text: &str) -> Result<Self, Vec<String>> {
        let mut policy = SessionRestorePolicy::default();
        let mut errors = Vec::new();
        // HashSet: unknown keys are claimed too, so a Vec
        // scan was quadratic over hostile line counts.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut saw_end = false;
        for (idx, line) in text.lines().enumerate() {
            let n = idx + 1;
            if idx == 0 {
                if line != "crabby-session-policy\t1" {
                    errors.push(format!("line {n}: bad header"));
                }
                continue;
            }
            if saw_end {
                if !line.is_empty() {
                    errors.push(format!("line {n}: row after end"));
                }
                continue;
            }
            if line == "end" {
                saw_end = true;
                continue;
            }
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once('\t') else {
                errors.push(format!("line {n}: malformed row"));
                continue;
            };
            if value.contains('\t') {
                errors.push(format!("line {n}: malformed row"));
                continue;
            }
            // Duplicate keys are ambiguous: an appended row
            // must not last-win over a safety cap.
            if !seen.insert(key) {
                errors.push(format!(
                    "line {n}: duplicate key {key:?}",
                    key = crate::core::bounded_echo(&key)
                ));
                continue;
            }
            let canonical = !value.is_empty()
                && value.bytes().all(|b| b.is_ascii_digit())
                && !(value.len() > 1 && value.starts_with('0'));
            let bad = |errors: &mut Vec<String>| {
                errors.push(format!(
                    "line {n}: bad value for {key:?}",
                    key = crate::core::bounded_echo(&key)
                ));
            };
            match key {
                "max_age_secs" => match value.parse::<i64>() {
                    Ok(v) if canonical && (0..=366 * 24 * 3600).contains(&v) => {
                        policy.max_age_secs = v
                    }
                    _ => bad(&mut errors),
                },
                "stagger_ms" => match value.parse::<u32>() {
                    Ok(v) if canonical && v <= 60_000 => policy.stagger_ms = v,
                    _ => bad(&mut errors),
                },
                "max_parallel_launches" => match value.parse::<usize>() {
                    Ok(v) if canonical && (1..=64).contains(&v) => policy.max_parallel_launches = v,
                    _ => bad(&mut errors),
                },
                "crash_loop_threshold" => match value.parse::<u32>() {
                    Ok(v) if canonical && v <= 100 => policy.crash_loop_threshold = v,
                    _ => bad(&mut errors),
                },
                "crash_loop_window_secs" => match value.parse::<i64>() {
                    Ok(v) if canonical && (0..=366 * 24 * 3600).contains(&v) => {
                        policy.crash_loop_window_secs = v
                    }
                    _ => bad(&mut errors),
                },
                "restore_minimized" => match value {
                    "1" => policy.restore_minimized = true,
                    "0" => policy.restore_minimized = false,
                    _ => bad(&mut errors),
                },
                "restore_focus" => match value {
                    "1" => policy.restore_focus = true,
                    "0" => policy.restore_focus = false,
                    _ => bad(&mut errors),
                },
                other => errors.push(format!(
                    "line {n}: unknown key {other:?}",
                    other = crate::core::bounded_echo(other)
                )),
            }
        }
        if !saw_end {
            errors.push("missing end row (truncated policy)".into());
        }
        if errors.is_empty() {
            Ok(policy)
        } else {
            Err(errors)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_700_000_000;

    fn env() -> RestoreEnvironment {
        RestoreEnvironment {
            monitors: vec![
                MonitorInfo::new("DP-1", Geo::new(0, 0, 1920, 1080), true, 1000),
                MonitorInfo::new("HDMI-1", Geo::new(1920, 0, 2560, 1440), false, 1500),
            ],
            workspace_count: 4,
            installed_apps: ["editor", "browser", "terminal", "vpn", "chat"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            running_apps: BTreeSet::new(),
            now: NOW,
        }
    }

    fn win(app: &str, rank: u32) -> SavedWindow {
        let mut w = SavedWindow::new(app, 0, RelativeGeo::new(100, 100, 600, 700));
        w.focus_rank = rank;
        w
    }

    fn session(windows: Vec<SavedWindow>) -> SavedSession {
        let mut s = SavedSession::new(NOW - 600, true);
        s.windows = windows;
        s
    }

    #[test]
    fn clean_session_restores_all_with_focus_and_mru() {
        let mut s = session(vec![win("browser", 1), win("editor", 0)]);
        s.mru_apps = vec!["editor".into(), "gone".into(), "browser".into()];
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::Full);
        assert_eq!(plan.launches(), 2);
        assert_eq!(plan.focus_app.as_deref(), Some("editor"));
        assert_eq!(plan.mru_apps, vec!["editor", "browser"]);
        // Focus rank orders the wave: editor first.
        assert_eq!(plan.waves[0].steps[0].app_id(), "editor");
    }

    #[test]
    fn stale_and_future_snapshots_restore_nothing() {
        let mut s = session(vec![win("editor", 0)]);
        s.saved_at = NOW - DEFAULT_MAX_AGE_SECS - 1;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::None);
        assert_eq!(plan.launches(), 0);
        assert_eq!(plan.skips.len(), 1);
        s.saved_at = NOW + MAX_FUTURE_SKEW_SECS + 60;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::None);
        assert!(plan.warnings[0].contains("future"));
        // Small skew is tolerated.
        s.saved_at = NOW + 60;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 1);
    }

    #[test]
    fn crash_loop_quarantined_only_after_unclean_shutdown() {
        let mut bad = win("chat", 0);
        bad.crash_count = 5;
        bad.last_crash_at = Some(NOW - 300);
        let mut s = session(vec![bad.clone(), win("editor", 1)]);
        s.clean_shutdown = false;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::Partial);
        assert_eq!(plan.launches(), 1);
        assert!(plan.skips[0].label().contains("crashed 5"));
        // Clean shutdown clears quarantine.
        s.clean_shutdown = true;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 2);
        // Old crashes outside the window do not quarantine.
        bad.last_crash_at = Some(NOW - 7200);
        s.clean_shutdown = false;
        s.windows = vec![bad];
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 1);
    }

    #[test]
    fn dependencies_form_ordered_waves_with_stagger() {
        let mut term = win("terminal", 0);
        term.depends_on = vec!["vpn".into()];
        let s = session(vec![term, win("vpn", 1), win("editor", 2)]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.waves.len(), 2);
        assert_eq!(plan.waves[0].delay_ms, 0);
        assert_eq!(plan.waves[1].delay_ms, 400);
        assert!(plan.waves[0].steps.iter().any(|st| st.app_id() == "vpn"));
        assert_eq!(plan.waves[1].steps[0].app_id(), "terminal");
        assert_eq!(plan.total_stagger_ms(), 400);
    }

    #[test]
    fn dependency_cycle_breaks_deterministically() {
        let mut a = win("editor", 0);
        a.depends_on = vec!["browser".into()];
        let mut b = win("browser", 1);
        b.depends_on = vec!["editor".into()];
        let s = session(vec![a, b]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 2);
        assert!(plan.warnings.iter().any(|w| w.contains("cycle")));
        // Deterministic: same input, same plan.
        let again = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan, again);
    }

    #[test]
    fn missing_dependency_warns_but_does_not_block() {
        let mut term = win("terminal", 0);
        term.depends_on = vec!["notinstalled".into()];
        let s = session(vec![term]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 1);
        assert!(plan.warnings.iter().any(|w| w.contains("depends on")));
    }

    #[test]
    fn chief0041_dep_index_duplicates_case_and_mru_tail() {
        // Two windows of one app, a case-variant dependency
        // on it, and a self-dependency: the index must match
        // both windows (terminal waits a wave) and exclude
        // only the dependent itself.
        let mut term = win("terminal", 0);
        term.depends_on = vec!["VPN".into(), "terminal".into()];
        let mut vpn_a = win("vpn", 1);
        vpn_a.title = "vpn a".into();
        let mut vpn_b = win("vpn", 2);
        vpn_b.title = "vpn b".into();
        let mut s = session(vec![term, vpn_a, vpn_b]);
        s.mru_apps = vec!["VPN".into(), "terminal".into(), "vpn".into(), "gone".into()];
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 3);
        assert_eq!(plan.waves.len(), 2);
        assert_eq!(plan.waves[0].steps.len(), 2);
        assert!(plan.waves[0].steps.iter().all(|st| st.app_id() == "vpn"));
        assert_eq!(plan.waves[1].steps[0].app_id(), "terminal");
        assert_eq!(plan.mru_apps, vec!["VPN", "terminal"]);
        assert!(!plan.warnings.iter().any(|w| w.contains("depends on")));
    }

    #[test]
    fn parallel_cap_chunks_launches_into_waves() {
        let s = session(vec![
            win("editor", 0),
            win("browser", 1),
            win("terminal", 2),
            win("chat", 3),
            win("vpn", 4),
        ]);
        let policy = SessionRestorePolicy {
            max_parallel_launches: 2,
            stagger_ms: 250,
            ..SessionRestorePolicy::default()
        };
        let plan = plan_session_restore(&s, &env(), &policy);
        assert_eq!(plan.waves.len(), 3);
        assert_eq!(plan.waves[0].steps.len(), 2);
        assert_eq!(plan.waves[2].steps.len(), 1);
        assert_eq!(plan.total_stagger_ms(), 500);
    }

    #[test]
    fn monitor_fallback_and_scale_change_reported() {
        let mut w = win("editor", 0);
        w.monitor_name = "DP-9".into(); // unplugged
        w.scale_milli = 1500;
        let s = session(vec![w]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        match &plan.waves[0].steps[0] {
            SessionStep::Launch {
                monitor_index,
                monitor_fallback,
                scale_changed,
                target,
                ..
            } => {
                assert_eq!(*monitor_index, 0);
                assert!(monitor_fallback);
                assert!(scale_changed);
                // Inside primary work area.
                assert!(target.x >= 0 && target.right() <= 1920);
            }
            other => panic!("expected launch, got {other:?}"),
        }
        assert!(plan.warnings.iter().any(|w| w.contains("not connected")));
        assert!(plan.warnings.iter().any(|w| w.contains("scale")));
    }

    #[test]
    fn running_app_placed_not_relaunched_and_missing_skipped() {
        let mut e = env();
        e.running_apps.insert("browser".into());
        let s = session(vec![win("browser", 0), win("gone", 1)]);
        let plan = plan_session_restore(&s, &e, &SessionRestorePolicy::default());
        assert_eq!(plan.placements(), 1);
        assert_eq!(plan.launches(), 0);
        assert_eq!(plan.skips.len(), 1);
        assert!(plan.skips[0].label().contains("not installed"));
    }

    #[test]
    fn workspace_and_active_clamp_and_sticky_follows_active() {
        let mut w = win("editor", 0);
        w.workspace = 9;
        let mut sticky = win("chat", 1);
        sticky.sticky = true;
        sticky.workspace = 3;
        let mut s = session(vec![w, sticky]);
        s.active_workspace = 2;
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.active_workspace, 2);
        let ws_of = |app: &str| match plan.waves[0]
            .steps
            .iter()
            .find(|st| st.app_id() == app)
            .unwrap()
        {
            SessionStep::Launch { workspace, .. } => *workspace,
            _ => panic!(),
        };
        assert_eq!(ws_of("editor"), 3);
        assert_eq!(ws_of("chat"), 2);
    }

    #[test]
    fn duplicates_deduped_keeping_best_focus_rank() {
        let mut a = win("editor", 5);
        a.title = "notes".into();
        let mut b = win("editor", 1);
        b.title = "notes".into();
        let s = session(vec![a, b]);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        assert_eq!(plan.launches(), 1);
        assert_eq!(plan.focus_app.as_deref(), Some("editor"));
    }

    #[test]
    fn minimized_policy_and_no_monitors() {
        let mut w = win("editor", 0);
        w.state = LayoutWindowState::Minimized;
        let s = session(vec![w]);
        let policy = SessionRestorePolicy {
            restore_minimized: false,
            ..SessionRestorePolicy::default()
        };
        let plan = plan_session_restore(&s, &env(), &policy);
        assert_eq!(plan.launches(), 0);
        assert!(plan.skips[0].label().contains("minimized"));
        let mut e = env();
        e.monitors.clear();
        let plan = plan_session_restore(&s, &e, &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::None);
        assert_eq!(plan.skips.len(), 1);
    }

    #[test]
    fn health_score_reflects_age_crashes_and_duplicates() {
        let mut bad = win("chat", 0);
        bad.crash_count = 9;
        bad.last_crash_at = Some(NOW - 60);
        let mut s = session(vec![bad.clone(), bad]);
        s.clean_shutdown = false;
        let h = assess_session_health(&s, &SessionRestorePolicy::default(), NOW);
        assert!(h.score < 80, "score {}", h.score);
        assert_eq!(h.crash_loop_apps, vec!["chat"]);
        assert_eq!(h.duplicate_windows, 1);
        let fresh = session(vec![win("editor", 0)]);
        let h = assess_session_health(&fresh, &SessionRestorePolicy::default(), NOW);
        assert_eq!(h.score, 100);
    }

    #[test]
    fn hostile_snapshot_is_capped() {
        let mut s = session((0..1000).map(|i| win(&format!("app{i}"), i)).collect());
        s.windows[0].app_id = "x".repeat(10_000);
        let plan = plan_session_restore(&s, &env(), &SessionRestorePolicy::default());
        // Only MAX_SAVED_WINDOWS considered; none installed.
        assert!(plan.skips.len() <= MAX_SAVED_WINDOWS);
        assert!(plan.skips[0].app_id().chars().count() <= MAX_APP_ID_CHARS);
    }

    #[test]
    fn snapshot_text_roundtrips_and_refuses_corruption() {
        let mut w = win("editor", 0);
        w.title = "Notes 100% done".into();
        w.monitor_name = "DP-1".into();
        w.depends_on = vec!["vpn".into()];
        w.crash_count = 2;
        w.last_crash_at = Some(NOW - 10);
        let mut s = session(vec![w, win("browser", 1)]);
        s.mru_apps = vec!["editor".into(), "browser".into()];
        s.active_workspace = 2;
        let text = s.to_text();
        let back = SavedSession::from_text(&text).unwrap();
        assert_eq!(back, s);
        // Corruption refuses whole, naming lines.
        let bad = text.replace("window\teditor", "window\t");
        assert!(SavedSession::from_text(&bad).is_err());
        let truncated = text.replace("end\n", "");
        let errs = SavedSession::from_text(&truncated).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("truncated")), "{errs:?}");
        assert!(SavedSession::from_text("nope\n").is_err());
        // Policy roundtrip + unknown key refused.
        let mut pol = SessionRestorePolicy::default();
        pol.restore_minimized = false;
        pol.max_parallel_launches = 2;
        assert_eq!(
            SessionRestorePolicy::from_text(&pol.to_text()).unwrap(),
            pol
        );
        assert!(SessionRestorePolicy::from_text(
            "crabby-session-policy\t1\nunlock_everything\t1\nend\n"
        )
        .is_err());
    }

    #[test]
    fn capture_from_wm_sanitizes_and_ranks_focus() {
        let mut wm = crabby_wm::Wm::new();
        let ws = wm.workspaces[0].id;
        let mon = wm.monitors[0].id;
        for (id, app, title) in [(101u64, "editor", "A\nB"), (102, "browser", "Web")] {
            wm.upsert_external_window(crabby_wm::ExternalWindow {
                id,
                title: title.into(),
                app: app.into(),
                workspace: ws,
                monitor: mon,
                rect: Some(Geo::new(10, 10, 800, 600)),
                sticky: false,
                urgent: false,
                minimized: false,
                maximized: false,
                fullscreen: false,
                always_on_top: false,
            });
        }
        wm.focus(102);
        let s = capture_session_from_wm(&wm, NOW, true);
        assert_eq!(s.windows.len(), 2);
        assert!(
            !s.windows[0].title.contains('\n'),
            "control chars stripped: {:?}",
            s.windows[0].title
        );
        let focused = s.windows.iter().find(|w| w.app_id == "browser").unwrap();
        assert_eq!(focused.focus_rank, 0);
        assert_eq!(s.mru_apps.first().map(String::as_str), Some("browser"));
        assert!(SavedSession::from_text(&s.to_text()).is_ok());
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn duplicate_session_row_and_rows_after_end_refused() {
        let dup = format!("{SESSION_HEADER}\nsession\t100\t0\t0\nsession\t100\t1\t0\nend\n");
        assert!(SavedSession::from_text(&dup).is_err());
        let after = format!("{SESSION_HEADER}\nsession\t100\t1\t0\nend\nsession\t100\t1\t0\n");
        assert!(SavedSession::from_text(&after).is_err());
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    fn env(installed: &[&str]) -> RestoreEnvironment {
        RestoreEnvironment {
            monitors: vec![MonitorInfo::new(
                "Primary",
                Geo::new(0, 0, 1920, 1080),
                true,
                1000,
            )],
            workspace_count: 4,
            installed_apps: installed.iter().map(|s| s.to_string()).collect(),
            running_apps: BTreeSet::new(),
            now: 10_000,
        }
    }
    #[test]
    fn proof7_duplicate_clean_copy_cannot_bypass_quarantine() {
        let mut session = SavedSession::new(9_000, false);
        let mut clean = SavedWindow::new("code", 0, RelativeGeo::new(0, 0, 500, 500));
        clean.title = "main".into();
        clean.focus_rank = 0;
        let mut crashed = clean.clone();
        crashed.focus_rank = 1;
        crashed.crash_count = 5;
        crashed.last_crash_at = Some(9_500);
        session.windows = vec![clean, crashed];
        let plan =
            plan_session_restore(&session, &env(&["code"]), &SessionRestorePolicy::default());
        assert_eq!(plan.verdict, SessionVerdict::None, "{plan:?}");
        assert!(plan
            .skips
            .iter()
            .any(|s| matches!(s, SessionStep::Skip { reason, .. } if reason.contains("crashed"))));
    }
    #[test]
    fn proof7_truncated_snapshot_verdict_not_full() {
        let mut session = SavedSession::new(9_000, true);
        for i in 0..=MAX_SAVED_WINDOWS {
            let mut w = SavedWindow::new(&format!("app{i}"), 0, RelativeGeo::new(0, 0, 100, 100));
            w.title = format!("t{i}");
            session.windows.push(w);
        }
        let installed: Vec<String> = (0..=MAX_SAVED_WINDOWS).map(|i| format!("app{i}")).collect();
        let mut e = env(&[]);
        e.installed_apps = installed.into_iter().collect();
        let plan = plan_session_restore(&session, &e, &SessionRestorePolicy::default());
        assert_ne!(plan.verdict, SessionVerdict::Full);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn proof10_policy_duplicate_and_after_end_refused() {
        let dup =
            "crabby-session-policy\t1\ncrash_loop_threshold\t3\ncrash_loop_threshold\t0\nend\n";
        assert!(
            SessionRestorePolicy::from_text(dup).is_err(),
            "duplicate key last-won"
        );
        let after =
            "crabby-session-policy\t1\ncrash_loop_threshold\t3\nend\ncrash_loop_threshold\t0\n";
        assert!(
            SessionRestorePolicy::from_text(after).is_err(),
            "row after end"
        );
        let no_end = "crabby-session-policy\t1\ncrash_loop_threshold\t3\n";
        assert!(
            SessionRestorePolicy::from_text(no_end).is_err(),
            "missing end"
        );
        let ok = "crabby-session-policy\t1\ncrash_loop_threshold\t3\nend\n";
        assert_eq!(
            SessionRestorePolicy::from_text(ok)
                .unwrap()
                .crash_loop_threshold,
            3
        );
    }

    #[test]
    fn proof10_window_geometry_junk_not_shifted() {
        let mk = |geo: &str, sticky: &str| {
            format!(
                "{SESSION_HEADER}\nsession\t100\t1\t0\n\
                 window\teditor\tTitle\t0\tDP-1\t1000\t{geo}\tnormal\t{sticky}\t0\t0\t-\t\nend\n"
            )
        };
        assert!(SavedSession::from_text(&mk("100,junk,200,600,700", "0")).is_err());
        assert!(SavedSession::from_text(&mk("100,100,600,700", "yes")).is_err());
        assert!(SavedSession::from_text(&mk("100,100,600,700", "0")).is_ok());
        // Over-cap depends-on must refuse, not silently truncate.
        let deps = (0..20)
            .map(|i| format!("app{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let text = format!(
            "{SESSION_HEADER}\nsession\t100\t1\t0\n\
             window\teditor\tT\t0\tDP-1\t1000\t100,100,600,700\tnormal\t0\t0\t0\t-\t{deps}\nend\n"
        );
        assert!(
            SavedSession::from_text(&text).is_err(),
            "depends-on truncated"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_session_noncanonical_escape_refused() {
        let mut s = SavedSession::new(1_700_000_000, true);
        let mut w = SavedWindow::new("editor", 0, RelativeGeo::new(100, 100, 600, 700));
        w.focus_rank = 0;
        s.windows = vec![w];
        let text = s.to_text().replace("window\teditor", "window\t%65ditor");
        assert!(
            SavedSession::from_text(&text).is_err(),
            "noncanonical %65 escape manufactured app identity"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_total_stagger_saturates() {
        let plan = SessionRestorePlan {
            waves: vec![
                LaunchWave {
                    delay_ms: u32::MAX,
                    steps: vec![],
                },
                LaunchWave {
                    delay_ms: u32::MAX,
                    steps: vec![],
                },
            ],
            verdict: SessionVerdict::Full,
            skips: vec![],
            warnings: vec![],
            active_workspace: 0,
            focus_app: None,
            mru_apps: vec![],
            session_age_secs: 0,
            clean_shutdown: true,
        };
        assert_eq!(plan.total_stagger_ms(), u32::MAX);
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_depends_on_comma_roundtrips_identically() {
        let mut w = SavedWindow::new("editor", 0, RelativeGeo::new(100, 100, 600, 700));
        w.depends_on = vec!["a,b".into(), "vpn".into()];
        let mut s = SavedSession::new(1000, true);
        s.windows = vec![w];
        let reloaded = SavedSession::from_text(&s.to_text()).expect("own export must reload");
        assert_eq!(reloaded, s, "comma in a depends-on id changed identity");
    }
}

#[cfg(test)]
mod proof32_tests {
    use super::*;

    fn text_with(scale: &str, crashes: &str, last: &str) -> String {
        format!(
            "{SESSION_HEADER}\nsession\t1000\t1\t0\nwindow\teditor\tMain\t0\tPrimary\t{scale}\t0,0,500,500\tnormal\t0\t0\t{crashes}\t{last}\t\nend\n"
        )
    }

    #[test]
    fn proof32_session_scale_clamp_and_crash_incoherence_refused() {
        assert!(
            SavedSession::from_text(&text_with("999999", "0", "-")).is_err(),
            "scale 999999 clamped to a plausible 4000"
        );
        assert!(
            SavedSession::from_text(&text_with("100", "0", "-")).is_err(),
            "scale 100 clamped to a plausible 500"
        );
        assert!(
            SavedSession::from_text(&text_with("1000", "3", "-")).is_err(),
            "crash_count without a last-crash time accepted"
        );
        assert!(
            SavedSession::from_text(&text_with("1000", "0", "900")).is_err(),
            "last-crash time with zero crashes accepted"
        );
        assert!(SavedSession::from_text(&text_with("1000", "0", "-")).is_ok());
        assert!(SavedSession::from_text(&text_with("1000", "3", "900")).is_ok());
    }

    #[test]
    fn proof32_session_duplicate_mru_and_self_dependency_refused() {
        let dup_mru =
            format!("{SESSION_HEADER}\nsession\t1000\t1\t0\nmru\teditor\nmru\teditor\nend\n");
        assert!(
            SavedSession::from_text(&dup_mru).is_err(),
            "duplicate MRU app accepted"
        );
        let self_dep = format!(
            "{SESSION_HEADER}\nsession\t1000\t1\t0\nwindow\teditor\tMain\t0\tPrimary\t1000\t0,0,500,500\tnormal\t0\t0\t0\t-\teditor\nend\n"
        );
        assert!(
            SavedSession::from_text(&self_dep).is_err(),
            "window depending on itself accepted"
        );
        let dup_dep = format!(
            "{SESSION_HEADER}\nsession\t1000\t1\t0\nwindow\teditor\tMain\t0\tPrimary\t1000\t0,0,500,500\tnormal\t0\t0\t0\t-\tmail,mail\nend\n"
        );
        assert!(
            SavedSession::from_text(&dup_dep).is_err(),
            "duplicate depends-on entry accepted"
        );
    }
}

#[cfg(test)]
mod chief0311_tests {
    use super::*;

    #[test]
    fn chief0311_health_and_policy_dedup() {
        let now = 1_700_000_000;
        let mut s = SavedSession::new(now - 60, false);
        for (app, title) in [
            ("Editor", "a"),
            ("editor", "a"),
            ("Editor", "a"),
            ("term", "b"),
            ("term", "b"),
        ] {
            let mut w = SavedWindow::new(app, 0, RelativeGeo::new(0, 0, 500, 500));
            w.title = title.into();
            w.crash_count = 99;
            s.windows.push(w);
        }
        let health = assess_session_health(&s, &SessionRestorePolicy::default(), now);
        // Crash-loop apps deduped in first-seen order, exact
        // case preserved; duplicates fold app case only.
        assert_eq!(health.crash_loop_apps, vec!["Editor", "editor", "term"]);
        assert_eq!(health.duplicate_windows, 3);
        // Policy parse: duplicate keys refused, unknown keys
        // claimed, over many lines.
        let mut text = String::from("crabby-session-policy\t1\nmax_age_secs\t60\n");
        for i in 0..500 {
            text.push_str(&format!("unknown_{i}\t1\n"));
        }
        text.push_str("max_age_secs\t120\nend\n");
        let errs = SessionRestorePolicy::from_text(&text).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("duplicate key \"max_age_secs\"")),
            "{errs:?}"
        );
    }
}

// ------------------------------------------------------------------
// Restore-readiness digest (planning only, counts only).
//
// `plan_session_restore` decides waves and carries app ids
// and titles; `assess_session_health` names crash-loop
// apps. This companion answers the login-card question
// that must be safe on any surface: how much of the saved
// session can come back on this machine, and what classes
// of problem (missing apps, quarantine, gone monitors,
// clamped workspaces, broken dependencies) stand in the
// way? It copies no app id, title, or monitor name into
// the result — counts, flags, and a readiness tier only —
// so a forged snapshot cannot smuggle free text into a
// summary through this path.
//
// Fail-closed and bounded: at most `MAX_SAVED_WINDOWS`
// windows, `MAX_MONITORS` monitors, `MAX_DEPENDS_ON`
// dependency edges per window, and
// `MAX_READINESS_ENV_APPS` installed/running ids are
// examined. Malformed windows (blank/oversize app id)
// never count as restorable, an install lookup past the
// environment cap is indeterminate rather than "missing",
// and everything past a cap is reported as omitted.

/// Installed/running ids examined per set by the digest.
pub const MAX_READINESS_ENV_APPS: usize = 4_096;

/// Whether the saved session can come back, worst first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RestoreReadiness {
    #[default]
    Empty,
    /// Nothing restores: stale/future snapshot, no
    /// monitors, or no restorable window at all.
    Blocked,
    /// Some windows restore; others skip or need fallback.
    Partial,
    /// Every scanned window restores as saved.
    Ready,
}

impl RestoreReadiness {
    pub fn id(self) -> &'static str {
        match self {
            RestoreReadiness::Empty => "empty",
            RestoreReadiness::Blocked => "blocked",
            RestoreReadiness::Partial => "partial",
            RestoreReadiness::Ready => "ready",
        }
    }
}

/// Counts-only readiness report. Contains no strings:
/// safe to log or render verbatim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreReadinessDigest {
    pub readiness: RestoreReadiness,
    pub session_age_secs: i64,
    pub stale: bool,
    pub future_dated: bool,
    pub clean_shutdown: bool,
    /// Windows examined (at most `MAX_SAVED_WINDOWS`).
    pub scanned_windows: usize,
    pub omitted_windows: usize,
    /// Blank/oversize app id: never restorable.
    pub malformed_windows: usize,
    pub distinct_apps: usize,
    /// Same folded app + truncated title as an earlier row.
    pub duplicate_windows: usize,
    /// Well-formed, not quarantined, installed or running.
    pub restorable_windows: usize,
    pub running_windows: usize,
    /// Provably not installed and not running.
    pub missing_app_windows: usize,
    /// Install state unprovable past the environment cap.
    pub unknown_install_windows: usize,
    pub quarantined_windows: usize,
    pub minimized_windows: usize,
    pub sticky_windows: usize,
    /// Saved monitor no longer connected (primary fallback).
    pub monitor_fallback_windows: usize,
    pub scale_changed_windows: usize,
    /// Saved scale outside the plausible 500..=4000 range.
    pub invalid_scale_windows: usize,
    /// Saved workspace at/past the current workspace count.
    pub workspace_clamped_windows: usize,
    pub monitors_seen: usize,
    pub omitted_monitors: usize,
    pub dependency_edges: usize,
    pub omitted_dependency_edges: usize,
    pub self_dependency_edges: usize,
    /// Edges naming an app with no scanned window.
    pub dangling_dependency_edges: usize,
    pub malformed_dependency_edges: usize,
    /// A focus-ranked restorable window exists.
    pub focus_candidate: bool,
    pub mru_scanned: usize,
    pub mru_omitted: usize,
    pub mru_duplicates: usize,
    /// MRU entries naming a scanned app.
    pub mru_matching_apps: usize,
}

impl RestoreReadinessDigest {
    /// One-line counts-only summary; echoes no input text.
    pub fn summary(&self) -> String {
        format!(
            "session restore readiness ({}): {}/{} window(s) restorable, \
             {} missing-app, {} quarantined, {} malformed, {} omitted",
            self.readiness.id(),
            self.restorable_windows,
            self.scanned_windows,
            self.missing_app_windows,
            self.quarantined_windows,
            self.malformed_windows,
            self.omitted_windows,
        )
    }
}

/// Folded, length-guarded id set from an environment app
/// set, capped. Oversize ids are skipped without cloning:
/// they cannot equal a well-formed window app id. Returns
/// the set and whether the source was truncated, in which
/// case absence from the set proves nothing.
fn readiness_folded_apps(apps: &BTreeSet<String>) -> (std::collections::HashSet<String>, bool) {
    let truncated = apps.len() > MAX_READINESS_ENV_APPS;
    let folded = apps
        .iter()
        .take(MAX_READINESS_ENV_APPS)
        .filter(|a| a.len() <= MAX_APP_ID_CHARS.saturating_mul(4))
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| !a.is_empty())
        .collect();
    (folded, truncated)
}

/// A window app id is well-formed when non-blank after
/// trimming and within the char cap; byte length is
/// checked first so a forged megabyte id is refused
/// without a full char scan.
fn readiness_app_id_ok(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_APP_ID_CHARS.saturating_mul(4)
        && trimmed.chars().count() <= MAX_APP_ID_CHARS
}

/// Build the readiness digest. Pure and planning-only:
/// launches nothing, places nothing, mutates nothing.
pub fn restore_readiness_digest(
    session: &SavedSession,
    env: &RestoreEnvironment,
    policy: &SessionRestorePolicy,
) -> RestoreReadinessDigest {
    let age = env.now.saturating_sub(session.saved_at);
    let workspace_count = env.workspace_count.clamp(1, MAX_WORKSPACES);
    let mut out = RestoreReadinessDigest {
        session_age_secs: age,
        stale: age > policy.max_age_secs.max(0),
        future_dated: age < -MAX_FUTURE_SKEW_SECS,
        clean_shutdown: session.clean_shutdown,
        scanned_windows: session.windows.len().min(MAX_SAVED_WINDOWS),
        omitted_windows: session.windows.len().saturating_sub(MAX_SAVED_WINDOWS),
        monitors_seen: env.monitors.len().min(MAX_MONITORS),
        omitted_monitors: env.monitors.len().saturating_sub(MAX_MONITORS),
        mru_scanned: session.mru_apps.len().min(MAX_SAVED_WINDOWS),
        mru_omitted: session.mru_apps.len().saturating_sub(MAX_SAVED_WINDOWS),
        ..RestoreReadinessDigest::default()
    };
    let (installed, installed_truncated) = readiness_folded_apps(&env.installed_apps);
    let (running, running_truncated) = readiness_folded_apps(&env.running_apps);
    // Monitor name -> scale, first named wins (as planner).
    let mut monitor_scale: BTreeMap<&str, u32> = BTreeMap::new();
    for monitor in env.monitors.iter().take(MAX_MONITORS) {
        if monitor.profile.name.len() <= MAX_APP_ID_CHARS.saturating_mul(4) {
            monitor_scale
                .entry(monitor.profile.name.as_str())
                .or_insert(monitor.scale_milli);
        }
    }

    // First pass: which folded apps have a scanned window,
    // so dependency edges can be judged in the second pass
    // without rescanning (bounded by the window cap).
    let mut session_apps: std::collections::HashSet<String> = std::collections::HashSet::new();
    for window in session.windows.iter().take(MAX_SAVED_WINDOWS) {
        if readiness_app_id_ok(&window.app_id) {
            session_apps.insert(window.app_id.trim().to_ascii_lowercase());
        }
    }
    out.distinct_apps = session_apps.len();

    let mut seen_windows: std::collections::HashSet<(String, String)> =
        std::collections::HashSet::new();
    for window in session.windows.iter().take(MAX_SAVED_WINDOWS) {
        if !readiness_app_id_ok(&window.app_id) {
            out.malformed_windows += 1;
            continue;
        }
        let folded = window.app_id.trim().to_ascii_lowercase();
        // Truncated title key: `take` stops after the cap,
        // so a forged huge title is never fully scanned.
        let title_key: String = window.title.chars().take(MAX_TITLE_CHARS).collect();
        if !seen_windows.insert((folded.clone(), title_key)) {
            out.duplicate_windows += 1;
        }
        if window.state == LayoutWindowState::Minimized {
            out.minimized_windows += 1;
        }
        if window.sticky {
            out.sticky_windows += 1;
        }
        if window.workspace >= workspace_count {
            out.workspace_clamped_windows += 1;
        }
        if !(500..=4_000).contains(&window.scale_milli) {
            out.invalid_scale_windows += 1;
        }
        if !window.monitor_name.is_empty() {
            match monitor_scale.get(window.monitor_name.as_str()) {
                Some(scale) => {
                    if *scale != window.scale_milli {
                        out.scale_changed_windows += 1;
                    }
                }
                None => out.monitor_fallback_windows += 1,
            }
        }
        out.omitted_dependency_edges = out
            .omitted_dependency_edges
            .saturating_add(window.depends_on.len().saturating_sub(MAX_DEPENDS_ON));
        for dep in window.depends_on.iter().take(MAX_DEPENDS_ON) {
            out.dependency_edges += 1;
            if !readiness_app_id_ok(dep) {
                out.malformed_dependency_edges += 1;
            } else if dep.trim().eq_ignore_ascii_case(window.app_id.trim()) {
                out.self_dependency_edges += 1;
            } else if !session_apps.contains(&dep.trim().to_ascii_lowercase()) {
                out.dangling_dependency_edges += 1;
            }
        }
        let is_running = running.contains(&folded);
        if is_running {
            out.running_windows += 1;
        }
        if quarantined(window, session.clean_shutdown, policy, env.now) {
            out.quarantined_windows += 1;
            continue;
        }
        if is_running || installed.contains(&folded) {
            out.restorable_windows += 1;
            if window.focus_rank != u32::MAX {
                out.focus_candidate = true;
            }
        } else if installed_truncated || running_truncated {
            out.unknown_install_windows += 1;
        } else {
            out.missing_app_windows += 1;
        }
    }

    let mut seen_mru: std::collections::HashSet<String> = std::collections::HashSet::new();
    for app in session.mru_apps.iter().take(MAX_SAVED_WINDOWS) {
        if !readiness_app_id_ok(app) {
            continue;
        }
        let folded = app.trim().to_ascii_lowercase();
        if !seen_mru.insert(folded.clone()) {
            out.mru_duplicates += 1;
        } else if session_apps.contains(&folded) {
            out.mru_matching_apps += 1;
        }
    }

    out.readiness = if out.scanned_windows == 0 {
        RestoreReadiness::Empty
    } else if out.stale || out.future_dated || out.monitors_seen == 0 || out.restorable_windows == 0
    {
        RestoreReadiness::Blocked
    } else if out.restorable_windows == out.scanned_windows
        && out.omitted_windows == 0
        && out.duplicate_windows == 0
        && out.monitor_fallback_windows == 0
        && out.workspace_clamped_windows == 0
        && out.dangling_dependency_edges == 0
        && out.malformed_dependency_edges == 0
        && out.self_dependency_edges == 0
    {
        RestoreReadiness::Ready
    } else {
        RestoreReadiness::Partial
    };
    out
}

#[cfg(test)]
mod readiness_digest_tests {
    use super::*;

    fn env(now: i64) -> RestoreEnvironment {
        RestoreEnvironment {
            monitors: vec![MonitorInfo::new(
                "DP-1",
                Geo::new(0, 0, 1920, 1080),
                true,
                1000,
            )],
            workspace_count: 4,
            installed_apps: ["editor".to_string(), "term".to_string()]
                .into_iter()
                .collect(),
            running_apps: ["term".to_string()].into_iter().collect(),
            now,
        }
    }

    fn window(app: &str, title: &str) -> SavedWindow {
        let mut w = SavedWindow::new(app, 0, RelativeGeo::new(0, 0, 500, 500));
        w.title = title.into();
        w
    }

    #[test]
    fn readiness_benign_exact_counts_and_partial() {
        let now = 1_000_000;
        let mut session = SavedSession::new(now - 60, true);
        let mut editor = window("Editor", "notes");
        editor.focus_rank = 0;
        editor.monitor_name = "DP-1".into();
        editor.depends_on = vec!["term".into(), "ghost".into(), "editor".into()];
        let mut gone = window("missing-app", "old");
        gone.workspace = 9;
        gone.monitor_name = "DP-9".into();
        gone.state = LayoutWindowState::Minimized;
        session.windows = vec![editor, window("term", "shell"), gone];
        session.mru_apps = vec!["editor".into(), "EDITOR".into(), "other".into()];
        let d = restore_readiness_digest(&session, &env(now), &SessionRestorePolicy::default());
        assert_eq!(d.scanned_windows, 3);
        assert_eq!(d.distinct_apps, 3);
        assert_eq!(d.restorable_windows, 2);
        assert_eq!(d.running_windows, 1);
        assert_eq!(d.missing_app_windows, 1);
        assert_eq!(d.minimized_windows, 1);
        assert_eq!(d.monitor_fallback_windows, 1);
        assert_eq!(d.workspace_clamped_windows, 1);
        assert_eq!(d.dependency_edges, 3);
        assert_eq!(d.dangling_dependency_edges, 1);
        assert_eq!(d.self_dependency_edges, 1);
        assert!(d.focus_candidate);
        assert_eq!(d.mru_scanned, 3);
        assert_eq!(d.mru_duplicates, 1);
        assert_eq!(d.mru_matching_apps, 1);
        assert_eq!(d.readiness, RestoreReadiness::Partial);
    }

    #[test]
    fn readiness_forged_oversized_and_stale_blocked() {
        let now = 2_000_000;
        let mut session = SavedSession::new(now - DEFAULT_MAX_AGE_SECS - 1, false);
        session.windows = (0..MAX_SAVED_WINDOWS + 7)
            .map(|i| {
                let mut w = window(&format!("app{i}"), "t");
                w.depends_on = (0..MAX_DEPENDS_ON + 4).map(|j| format!("dep{j}")).collect();
                w
            })
            .collect();
        session.windows[0] = window(&"x".repeat(MAX_APP_ID_CHARS * 8), "t");
        session.mru_apps = (0..MAX_SAVED_WINDOWS + 2)
            .map(|i| format!("m{i}"))
            .collect();
        let d = restore_readiness_digest(&session, &env(now), &SessionRestorePolicy::default());
        assert_eq!(d.scanned_windows, MAX_SAVED_WINDOWS);
        assert_eq!(d.omitted_windows, 7);
        assert_eq!(d.malformed_windows, 1);
        assert_eq!(d.mru_omitted, 2);
        assert!(d.omitted_dependency_edges > 0);
        assert!(d.stale);
        assert_eq!(d.readiness, RestoreReadiness::Blocked);
    }

    #[test]
    fn readiness_never_echoes_sensitive_text() {
        let marker = "sensitive-marker-4d2e";
        let now = 3_000_000;
        let mut session = SavedSession::new(now, true);
        let mut w = window(marker, marker);
        w.monitor_name = marker.into();
        w.depends_on = vec![marker.into()];
        session.windows = vec![w];
        session.mru_apps = vec![marker.into()];
        let d = restore_readiness_digest(&session, &env(now), &SessionRestorePolicy::default());
        assert!(!format!("{d:?}").contains(marker));
        assert!(!d.summary().contains(marker));
        assert_eq!(d.missing_app_windows, 1);
    }
}

// ------------------------------------------------- timeline + session diff
//
// Two more pure planners over the restore model. The
// timeline turns a restore plan's waves into cumulative
// start/finish offsets a login progress surface can show;
// the session diff compares two snapshots app-by-app so a
// "what changed since last session" surface needs no
// titles. Both are counts/offsets only: no app id, title,
// or monitor name is echoed, and every scan is capped so
// a forged plan/snapshot cannot make planning quadratic
// or unbounded.

/// Most waves one timeline plan expands.
pub const MAX_RESTORE_TIMELINE_WAVES: usize = 64;
/// Most steps counted inside one wave.
pub const MAX_RESTORE_TIMELINE_STEPS_PER_WAVE: usize = 256;
/// Longest assumed per-launch duration honoured, ms.
pub const MAX_ASSUMED_LAUNCH_MS: u32 = 60_000;

/// One wave placed on the restore timeline. Offsets are
/// milliseconds after login; `delay_ms` in a wave is the
/// gap after the previous wave's start, so starts are the
/// running sum of delays.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreWaveTiming {
    pub wave_index: usize,
    pub start_offset_ms: u64,
    /// Start plus the assumed launch duration when the
    /// wave launches/places anything, else the start.
    pub finish_offset_ms: u64,
    pub launches: usize,
    pub placements: usize,
    pub skips: usize,
}

/// Cumulative pacing timeline for a restore plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreTimelinePlan {
    pub waves: Vec<RestoreWaveTiming>,
    pub total_waves: usize,
    pub omitted_waves: usize,
    /// Steps past the per-wave cap, across scanned waves.
    pub omitted_steps: usize,
    pub total_launches: usize,
    pub total_placements: usize,
    /// Skips inside waves plus the plan's skip report.
    pub total_skips: usize,
    pub omitted_skips: usize,
    /// Largest launches+placements starting together.
    pub peak_parallel: usize,
    pub first_start_offset_ms: Option<u64>,
    pub last_finish_offset_ms: Option<u64>,
    pub assumed_launch_ms: u32,
    pub truncated: bool,
}

impl RestoreTimelinePlan {
    pub fn summary(&self) -> String {
        format!(
            "restore timeline: {} launch(es), {} placement(s), {} skip(s) \
             across {} wave(s), peak {} parallel{}",
            self.total_launches,
            self.total_placements,
            self.total_skips,
            self.total_waves,
            self.peak_parallel,
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

/// Build the pacing timeline for `plan`, assuming each
/// launch/placement takes `assumed_launch_ms` (clamped to
/// `MAX_ASSUMED_LAUNCH_MS`). Waves past
/// `MAX_RESTORE_TIMELINE_WAVES` and steps past the
/// per-wave cap are counted as omitted, never scanned;
/// offsets saturate instead of wrapping on forged delays.
/// Planning only: nothing is launched or placed.
pub fn plan_restore_timeline(
    plan: &SessionRestorePlan,
    assumed_launch_ms: u32,
) -> RestoreTimelinePlan {
    let assumed_launch_ms = assumed_launch_ms.min(MAX_ASSUMED_LAUNCH_MS);
    let mut out = RestoreTimelinePlan {
        total_waves: plan.waves.len().min(MAX_RESTORE_TIMELINE_WAVES),
        omitted_waves: plan.waves.len().saturating_sub(MAX_RESTORE_TIMELINE_WAVES),
        total_skips: plan.skips.len().min(MAX_SAVED_WINDOWS),
        omitted_skips: plan.skips.len().saturating_sub(MAX_SAVED_WINDOWS),
        assumed_launch_ms,
        truncated: plan.waves.len() > MAX_RESTORE_TIMELINE_WAVES
            || plan.skips.len() > MAX_SAVED_WINDOWS,
        ..Default::default()
    };
    let mut start_offset_ms: u64 = 0;
    for (wave_index, wave) in plan
        .waves
        .iter()
        .take(MAX_RESTORE_TIMELINE_WAVES)
        .enumerate()
    {
        start_offset_ms = start_offset_ms.saturating_add(u64::from(wave.delay_ms));
        let mut timing = RestoreWaveTiming {
            wave_index,
            start_offset_ms,
            finish_offset_ms: start_offset_ms,
            ..Default::default()
        };
        out.omitted_steps = out.omitted_steps.saturating_add(
            wave.steps
                .len()
                .saturating_sub(MAX_RESTORE_TIMELINE_STEPS_PER_WAVE),
        );
        if wave.steps.len() > MAX_RESTORE_TIMELINE_STEPS_PER_WAVE {
            out.truncated = true;
        }
        for step in wave.steps.iter().take(MAX_RESTORE_TIMELINE_STEPS_PER_WAVE) {
            match step {
                SessionStep::Launch { .. } => timing.launches += 1,
                SessionStep::PlaceExisting { .. } => timing.placements += 1,
                SessionStep::Skip { .. } => timing.skips += 1,
            }
        }
        if timing.launches + timing.placements > 0 {
            timing.finish_offset_ms = start_offset_ms.saturating_add(u64::from(assumed_launch_ms));
        }
        out.total_launches = out.total_launches.saturating_add(timing.launches);
        out.total_placements = out.total_placements.saturating_add(timing.placements);
        out.total_skips = out.total_skips.saturating_add(timing.skips);
        out.peak_parallel = out
            .peak_parallel
            .max(timing.launches.saturating_add(timing.placements));
        out.first_start_offset_ms = out.first_start_offset_ms.or(Some(start_offset_ms));
        out.last_finish_offset_ms = Some(timing.finish_offset_ms);
        out.waves.push(timing);
    }
    out
}

/// Counts-only difference between two saved sessions,
/// judged per distinct app (first window per app wins;
/// later windows for the same app count as duplicates).
/// Carries no strings, so it is safe to log or render.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionDiffDigest {
    pub before_windows: usize,
    pub after_windows: usize,
    pub omitted_before_windows: usize,
    pub omitted_after_windows: usize,
    pub malformed_before_windows: usize,
    pub malformed_after_windows: usize,
    pub duplicate_before_windows: usize,
    pub duplicate_after_windows: usize,
    pub before_apps: usize,
    pub after_apps: usize,
    /// Apps only in the later / earlier snapshot.
    pub added_apps: usize,
    pub removed_apps: usize,
    pub kept_apps: usize,
    /// Kept apps whose first window moved or changed.
    pub workspace_changed_apps: usize,
    pub monitor_changed_apps: usize,
    pub state_changed_apps: usize,
    pub sticky_changed_apps: usize,
    pub scale_changed_apps: usize,
    pub geometry_changed_apps: usize,
    /// Title differs within the bounded comparison
    /// (byte length plus the first `MAX_TITLE_CHARS`).
    pub title_changed_apps: usize,
    pub crash_count_increased_apps: usize,
    /// Kept apps with no counted change at all.
    pub unchanged_apps: usize,
    pub truncated: bool,
}

impl SessionDiffDigest {
    pub fn summary(&self) -> String {
        format!(
            "session diff: {} added, {} removed, {} kept app(s) \
             ({} unchanged){}",
            self.added_apps,
            self.removed_apps,
            self.kept_apps,
            self.unchanged_apps,
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

/// Bounded text equality: byte lengths must match and the
/// first `cap_chars` chars must match, so a forged huge
/// title/monitor name is never scanned end to end. Two
/// over-cap strings with the same length and prefix judge
/// equal; that is the documented bound, not a leak.
fn bounded_text_eq(a: &str, b: &str, cap_chars: usize) -> bool {
    a.len() == b.len() && a.chars().take(cap_chars).eq(b.chars().take(cap_chars))
}

/// Index one snapshot by folded app id, first window per
/// app, capped at `MAX_SAVED_WINDOWS` scanned windows.
/// Returns the index plus (malformed, duplicate) counts.
fn diff_index<'a>(session: &'a SavedSession) -> (BTreeMap<String, &'a SavedWindow>, usize, usize) {
    let mut index: BTreeMap<String, &SavedWindow> = BTreeMap::new();
    let (mut malformed, mut duplicates) = (0usize, 0usize);
    for window in session.windows.iter().take(MAX_SAVED_WINDOWS) {
        if !readiness_app_id_ok(&window.app_id) {
            malformed += 1;
            continue;
        }
        let folded = window.app_id.trim().to_ascii_lowercase();
        if index.contains_key(&folded) {
            duplicates += 1;
        } else {
            index.insert(folded, window);
        }
    }
    (index, malformed, duplicates)
}

/// Diff two saved sessions app-by-app. Pure and
/// planning-only; neither snapshot is mutated and no
/// title, app id, or monitor name reaches the result.
pub fn diff_saved_sessions(before: &SavedSession, after: &SavedSession) -> SessionDiffDigest {
    let (before_index, malformed_before, duplicate_before) = diff_index(before);
    let (after_index, malformed_after, duplicate_after) = diff_index(after);
    let mut out = SessionDiffDigest {
        before_windows: before.windows.len().min(MAX_SAVED_WINDOWS),
        after_windows: after.windows.len().min(MAX_SAVED_WINDOWS),
        omitted_before_windows: before.windows.len().saturating_sub(MAX_SAVED_WINDOWS),
        omitted_after_windows: after.windows.len().saturating_sub(MAX_SAVED_WINDOWS),
        malformed_before_windows: malformed_before,
        malformed_after_windows: malformed_after,
        duplicate_before_windows: duplicate_before,
        duplicate_after_windows: duplicate_after,
        before_apps: before_index.len(),
        after_apps: after_index.len(),
        truncated: before.windows.len() > MAX_SAVED_WINDOWS
            || after.windows.len() > MAX_SAVED_WINDOWS,
        ..Default::default()
    };
    for (app, after_window) in &after_index {
        let Some(before_window) = before_index.get(app) else {
            out.added_apps += 1;
            continue;
        };
        out.kept_apps += 1;
        let mut changed = false;
        let mut note = |differs: bool, counter: &mut usize| {
            if differs {
                *counter += 1;
                changed = true;
            }
        };
        note(
            before_window.workspace != after_window.workspace,
            &mut out.workspace_changed_apps,
        );
        note(
            !bounded_text_eq(
                &before_window.monitor_name,
                &after_window.monitor_name,
                MAX_APP_ID_CHARS,
            ),
            &mut out.monitor_changed_apps,
        );
        note(
            before_window.state != after_window.state,
            &mut out.state_changed_apps,
        );
        note(
            before_window.sticky != after_window.sticky,
            &mut out.sticky_changed_apps,
        );
        note(
            before_window.scale_milli != after_window.scale_milli,
            &mut out.scale_changed_apps,
        );
        note(
            before_window.geometry != after_window.geometry,
            &mut out.geometry_changed_apps,
        );
        note(
            !bounded_text_eq(&before_window.title, &after_window.title, MAX_TITLE_CHARS),
            &mut out.title_changed_apps,
        );
        note(
            after_window.crash_count > before_window.crash_count,
            &mut out.crash_count_increased_apps,
        );
        if !changed {
            out.unchanged_apps += 1;
        }
    }
    out.removed_apps = out.before_apps.saturating_sub(out.kept_apps);
    out
}

#[cfg(test)]
mod timeline_diff_tests {
    use super::*;

    fn launch(app: &str) -> SessionStep {
        SessionStep::Launch {
            app_id: app.into(),
            title: String::new(),
            workspace: 0,
            monitor_index: 0,
            target: Geo::new(0, 0, 800, 600),
            state: LayoutWindowState::Normal,
            sticky: false,
            monitor_fallback: false,
            scale_changed: false,
        }
    }

    fn plan(waves: Vec<LaunchWave>, skips: Vec<SessionStep>) -> SessionRestorePlan {
        SessionRestorePlan {
            verdict: SessionVerdict::Partial,
            waves,
            skips,
            warnings: Vec::new(),
            active_workspace: 0,
            focus_app: None,
            mru_apps: Vec::new(),
            session_age_secs: 0,
            clean_shutdown: true,
        }
    }

    #[test]
    fn timeline_accumulates_wave_starts_and_peak() {
        let p = plan(
            vec![
                LaunchWave {
                    delay_ms: 0,
                    steps: vec![launch("a"), launch("b")],
                },
                LaunchWave {
                    delay_ms: 400,
                    steps: vec![launch("c")],
                },
                LaunchWave {
                    delay_ms: 400,
                    steps: vec![SessionStep::Skip {
                        app_id: "d".into(),
                        reason: "missing".into(),
                    }],
                },
            ],
            vec![SessionStep::Skip {
                app_id: "e".into(),
                reason: "quarantined".into(),
            }],
        );
        let t = plan_restore_timeline(&p, 1_500);
        assert_eq!(t.total_waves, 3);
        assert_eq!(
            t.waves
                .iter()
                .map(|w| w.start_offset_ms)
                .collect::<Vec<_>>(),
            vec![0, 400, 800]
        );
        assert_eq!(t.waves[0].finish_offset_ms, 1_500);
        // A skip-only wave finishes at its start.
        assert_eq!(t.waves[2].finish_offset_ms, 800);
        assert_eq!(
            (t.total_launches, t.total_placements, t.total_skips),
            (3, 0, 2)
        );
        assert_eq!(t.peak_parallel, 2);
        assert_eq!(t.first_start_offset_ms, Some(0));
        assert_eq!(t.last_finish_offset_ms, Some(800));
        assert!(t.summary().contains("3 launch(es)"));
        // Empty plan: no offsets invented.
        let empty = plan_restore_timeline(&plan(Vec::new(), Vec::new()), 100);
        assert_eq!(empty.first_start_offset_ms, None);
        assert_eq!(empty.last_finish_offset_ms, None);
    }

    #[test]
    fn timeline_forged_plan_is_capped_and_saturates() {
        let waves = (0..MAX_RESTORE_TIMELINE_WAVES + 10)
            .map(|_| LaunchWave {
                delay_ms: u32::MAX,
                steps: (0..MAX_RESTORE_TIMELINE_STEPS_PER_WAVE + 5)
                    .map(|i| launch(&format!("app{i}")))
                    .collect(),
            })
            .collect();
        let t = plan_restore_timeline(&plan(waves, Vec::new()), u32::MAX);
        assert_eq!(t.total_waves, MAX_RESTORE_TIMELINE_WAVES);
        assert_eq!(t.omitted_waves, 10);
        assert_eq!(t.omitted_steps, MAX_RESTORE_TIMELINE_WAVES * 5);
        assert_eq!(t.assumed_launch_ms, MAX_ASSUMED_LAUNCH_MS);
        assert!(t.truncated);
        // Saturating offsets: monotone, never wrapped.
        assert!(t
            .waves
            .windows(2)
            .all(|w| w[1].start_offset_ms >= w[0].start_offset_ms));
    }

    fn window(app: &str, title: &str) -> SavedWindow {
        let mut w = SavedWindow::new(app, 0, RelativeGeo::new(0, 0, 500, 500));
        w.title = title.into();
        w
    }

    #[test]
    fn session_diff_counts_added_removed_and_changes() {
        let mut before = SavedSession::new(100, true);
        let mut editor = window("Editor", "notes");
        editor.monitor_name = "DP-1".into();
        before.windows = vec![editor, window("term", "shell"), window("gone", "x")];
        let mut after = SavedSession::new(200, true);
        let mut editor2 = window("editor", "notes v2");
        editor2.workspace = 2;
        editor2.monitor_name = "DP-2".into();
        editor2.crash_count = 1;
        after.windows = vec![editor2, window("term", "shell"), window("new-app", "y")];
        let d = diff_saved_sessions(&before, &after);
        assert_eq!((d.before_apps, d.after_apps), (3, 3));
        assert_eq!(
            (d.added_apps, d.removed_apps, d.kept_apps, d.unchanged_apps),
            (1, 1, 2, 1)
        );
        assert_eq!(d.workspace_changed_apps, 1);
        assert_eq!(d.monitor_changed_apps, 1);
        assert_eq!(d.title_changed_apps, 1);
        assert_eq!(d.crash_count_increased_apps, 1);
        assert_eq!(d.state_changed_apps, 0);
        assert!(d.summary().contains("1 added"));
    }

    #[test]
    fn session_diff_forged_and_sensitive_text_never_echoes() {
        let marker = format!("marker-{}", "s".repeat(48));
        let mut before = SavedSession::new(0, false);
        before.windows = (0..MAX_SAVED_WINDOWS + 9)
            .map(|i| {
                let mut w = window(&format!("app{i}"), &marker);
                w.monitor_name = marker.clone();
                w
            })
            .collect();
        before.windows[1] = window("app0", &marker); // duplicate app
        before.windows[2] = window("  ", &marker); // malformed id
        let after = before.clone();
        let d = diff_saved_sessions(&before, &after);
        assert_eq!(d.before_windows, MAX_SAVED_WINDOWS);
        assert_eq!(d.omitted_before_windows, 9);
        assert_eq!(d.duplicate_before_windows, 1);
        assert_eq!(d.malformed_before_windows, 1);
        assert_eq!(d.kept_apps, d.before_apps);
        assert_eq!(d.unchanged_apps, d.kept_apps);
        assert!(d.truncated);
        assert!(!format!("{d:?}").contains(&marker));
        assert!(!d.summary().contains(&marker));
    }
}
