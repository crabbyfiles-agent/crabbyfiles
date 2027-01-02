//! Taskbar progress model: per-window progress reporting for
//! long-running work (downloads, copies, renders, installs),
//! aggregated per app for the taskbar button and per window for
//! thumbnail overlays.
//!
//! What existed before: per-app badges and jump lists
//! ([`crate::taskbar_pins`]). What was missing is the progress
//! channel every desktop shell exposes (Windows
//! `ITaskbarList3::SetProgressState/SetProgressValue`, Unity
//! launcher progress, KDE task manager progress): a state
//! (normal / paused / error / indeterminate), a fraction, and
//! the aggregation rules when several windows of one app report
//! at once.
//!
//! Design rules, all enforced here rather than in renderers:
//! - Fractions are clamped to `0.0..=1.0`; NaN is rejected, so a
//!   buggy reporter can never paint a broken bar.
//! - Aggregation priority is Error > Paused > Normal >
//!   Indeterminate: the state most needing attention wins the
//!   button, matching Windows behaviour. Within the winning
//!   state the fraction is the mean of that state's windows, so
//!   one finished window does not hide a stalled sibling.
//! - Reports go stale: a window that stops reporting (crash,
//!   hung worker) expires after [`STALE_AFTER_SECS`] instead of
//!   pinning a phantom bar forever. Indeterminate reports expire
//!   faster ([`INDETERMINATE_STALE_SECS`]) because they carry no
//!   value to judge liveness by.
//! - Rate/ETA estimation uses an exponentially smoothed rate
//!   over reported fractions; ETA is only offered when the rate
//!   is positive and the sample span is meaningful, never as a
//!   fabricated number.
//! - No telemetry: everything is local, in-memory, and dropped
//!   when the window closes or the report expires.

use std::collections::BTreeMap;

/// Seconds after which a determinate report with no refresh is
/// treated as abandoned and removed.
pub const STALE_AFTER_SECS: i64 = 120;
/// Indeterminate reports carry no fraction, so liveness can only
/// be judged by refresh cadence; expire sooner.
pub const INDETERMINATE_STALE_SECS: i64 = 30;
/// Hard cap on tracked windows, so a runaway reporter cannot
/// grow the model without bound. New windows beyond the cap are
/// refused (existing ones keep updating).
pub const MAX_TRACKED_WINDOWS: usize = 512;
/// Minimum elapsed span before an ETA is offered.
pub const MIN_ETA_SPAN_SECS: f64 = 2.0;

/// Progress state for one window, mirroring the states desktop
/// shells render distinctly (colour / animation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProgressState {
    /// No progress to show; the bar is hidden.
    None,
    /// Working, fraction unknown; animated bar.
    Indeterminate,
    /// Working, fraction known.
    Normal,
    /// Suspended by user or system; fraction frozen.
    Paused,
    /// Failed or blocked needing attention; fraction frozen.
    Error,
}

impl ProgressState {
    /// Aggregation priority: higher wins the app button.
    pub fn priority(self) -> u8 {
        match self {
            ProgressState::None => 0,
            ProgressState::Indeterminate => 1,
            ProgressState::Normal => 2,
            ProgressState::Paused => 3,
            ProgressState::Error => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ProgressState::None => "No progress",
            ProgressState::Indeterminate => "Working",
            ProgressState::Normal => "In progress",
            ProgressState::Paused => "Paused",
            ProgressState::Error => "Needs attention",
        }
    }

    /// Theme token suffix renderers map to Light/Dark/Glass
    /// colours; the model itself stays colour-free.
    pub fn theme_token(self) -> &'static str {
        match self {
            ProgressState::None => "progress-none",
            ProgressState::Indeterminate => "progress-indeterminate",
            ProgressState::Normal => "progress-normal",
            ProgressState::Paused => "progress-paused",
            ProgressState::Error => "progress-error",
        }
    }

    pub fn is_determinate(self) -> bool {
        matches!(
            self,
            ProgressState::Normal | ProgressState::Paused | ProgressState::Error
        )
    }
}

/// One window's latest progress report.
#[derive(Clone, Debug, PartialEq)]
pub struct WindowProgress {
    pub window_id: u64,
    pub app_id: String,
    pub state: ProgressState,
    /// `0.0..=1.0` for determinate states; ignored otherwise.
    pub fraction: f32,
    /// Optional short caption ("Copying 3 of 12 files"). Bounded
    /// and control-character free; see [`sanitize_caption`].
    pub caption: Option<String>,
    pub updated_unix: i64,
    /// Smoothed fraction-per-second rate for ETA; `None` until
    /// two determinate samples span enough time.
    rate_per_sec: Option<f64>,
    first_sample_unix: i64,
    first_fraction: f32,
}

impl WindowProgress {
    /// Whole percent for labels, rounded, clamped.
    pub fn percent(&self) -> u32 {
        (self.fraction.clamp(0.0, 1.0) * 100.0).round() as u32
    }

    /// Estimated seconds remaining, only when honestly
    /// computable: determinate Normal state, positive smoothed
    /// rate, meaningful sample span, not already complete.
    pub fn eta_secs(&self, now_unix: i64) -> Option<f64> {
        if self.state != ProgressState::Normal {
            return None;
        }
        let rate = self.rate_per_sec?;
        if rate <= 0.0 || self.fraction >= 1.0 {
            return None;
        }
        if now_unix.saturating_sub(self.first_sample_unix) as f64 <= MIN_ETA_SPAN_SECS {
            return None;
        }
        Some((1.0 - self.fraction as f64) / rate)
    }

    /// Accessibility label for the button/thumbnail, e.g.
    /// "In progress, 42 percent, Copying 3 of 12 files".
    pub fn a11y_label(&self) -> String {
        let mut s = String::from(self.state.label());
        if self.state.is_determinate() {
            s.push_str(&format!(", {} percent", self.percent()));
        }
        if let Some(c) = &self.caption {
            s.push_str(", ");
            s.push_str(c);
        }
        s
    }

    fn is_stale(&self, now_unix: i64) -> bool {
        let limit = if self.state == ProgressState::Indeterminate {
            INDETERMINATE_STALE_SECS
        } else {
            STALE_AFTER_SECS
        };
        // A stamp implausibly far in the future (forged or a
        // broken clock, e.g. i64::MAX) is stale too: without
        // this it would pin a phantom bar until wall time
        // caught up. Small clock skew within the limit is
        // tolerated.
        now_unix.saturating_sub(self.updated_unix) > limit
            || self.updated_unix > now_unix.saturating_add(limit)
    }
}

/// Aggregated progress for one app's taskbar button.
#[derive(Clone, Debug, PartialEq)]
pub struct AppProgress {
    pub app_id: String,
    pub state: ProgressState,
    /// Mean fraction of the windows in the winning state.
    pub fraction: f32,
    pub window_count: usize,
    /// Windows in Error state, surfaced separately so the UI can
    /// badge even when another state somehow wins (it cannot
    /// today; Error has top priority, but the count is still the
    /// honest number to show in tooltips).
    pub error_windows: usize,
    pub paused_windows: usize,
}

impl AppProgress {
    pub fn percent(&self) -> u32 {
        (self.fraction.clamp(0.0, 1.0) * 100.0).round() as u32
    }

    /// Tooltip text: "42% - 3 windows, 1 paused".
    pub fn tooltip(&self) -> String {
        let mut s = if self.state.is_determinate() {
            format!("{}%", self.percent())
        } else {
            self.state.label().to_string()
        };
        if self.window_count > 1 {
            s.push_str(&format!(" - {} windows", self.window_count));
        }
        if self.error_windows > 0 {
            s.push_str(&format!(", {} needs attention", self.error_windows));
        }
        if self.paused_windows > 0 {
            s.push_str(&format!(", {} paused", self.paused_windows));
        }
        s
    }
}

/// Why a report was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportError {
    /// Fraction was NaN or infinite.
    InvalidFraction,
    /// Empty or control-character app id.
    InvalidAppId,
    /// Model at [`MAX_TRACKED_WINDOWS`]; new window refused.
    CapacityFull,
    /// The window already has a live report from a different
    /// app; another app cannot clear or hijack it. (A stale
    /// report may be taken over: window ids get reused.)
    WindowOwnedByOtherApp,
}

/// Bound and clean a caption: control characters stripped,
/// whitespace collapsed, capped at 80 chars on a char boundary.
pub fn sanitize_caption(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut last_space = true; // trims leading space too
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
        last_space = false;
        if out.chars().count() >= 80 {
            break;
        }
    }
    let trimmed = out.trim_end().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn valid_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.chars().count() <= 128
        && !app_id.chars().any(|c| c.is_control() || c == '\t')
}

/// The progress store. Keyed by window id; app aggregation is
/// derived, never stored, so it cannot drift from window state.
#[derive(Clone, Debug, Default)]
pub struct TaskbarProgress {
    windows: BTreeMap<u64, WindowProgress>,
}

impl TaskbarProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.windows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    /// Report (or refresh) one window's progress. Reporting
    /// [`ProgressState::None`] clears the window, matching how
    /// apps dismiss their bar on completion. Fraction is clamped
    /// for determinate states; NaN/infinite is refused and the
    /// previous report (if any) is kept.
    pub fn report(
        &mut self,
        window_id: u64,
        app_id: &str,
        state: ProgressState,
        fraction: f32,
        caption: Option<&str>,
        now_unix: i64,
    ) -> Result<(), ReportError> {
        // Identity first, even for a clearing report: an
        // empty or foreign app id must not clear (or, below,
        // replace) another app's live report for this window.
        if !valid_app_id(app_id) {
            return Err(ReportError::InvalidAppId);
        }
        if let Some(existing) = self.windows.get(&window_id) {
            if existing.app_id != app_id
                && (state == ProgressState::None || !existing.is_stale(now_unix))
            {
                return Err(ReportError::WindowOwnedByOtherApp);
            }
        }
        if state == ProgressState::None {
            self.windows.remove(&window_id);
            return Ok(());
        }
        if state.is_determinate() && !fraction.is_finite() {
            return Err(ReportError::InvalidFraction);
        }
        let fraction = if state.is_determinate() {
            fraction.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if !self.windows.contains_key(&window_id) && self.windows.len() >= MAX_TRACKED_WINDOWS {
            // Dead reports must not crowd out live windows
            // (proof22): expire stale entries first.
            self.expire_stale(now_unix);
        }
        if !self.windows.contains_key(&window_id) && self.windows.len() >= MAX_TRACKED_WINDOWS {
            return Err(ReportError::CapacityFull);
        }
        let caption = caption.and_then(sanitize_caption);
        match self.windows.get_mut(&window_id) {
            Some(existing) if existing.app_id == app_id => {
                // Smooth the rate only across forward Normal
                // progress; a restart (fraction drops) resets
                // estimation instead of producing a negative ETA.
                if state == ProgressState::Normal
                    && existing.state == ProgressState::Normal
                    && fraction >= existing.fraction
                    && now_unix > existing.updated_unix
                {
                    let dt = now_unix.saturating_sub(existing.updated_unix) as f64;
                    let inst = (fraction - existing.fraction) as f64 / dt;
                    existing.rate_per_sec = Some(match existing.rate_per_sec {
                        Some(prev) => prev * 0.7 + inst * 0.3,
                        None => inst,
                    });
                } else if fraction < existing.fraction || state != ProgressState::Normal {
                    existing.rate_per_sec = None;
                    existing.first_sample_unix = now_unix;
                    existing.first_fraction = fraction;
                }
                existing.state = state;
                existing.fraction = fraction;
                existing.caption = caption;
                existing.updated_unix = now_unix;
            }
            _ => {
                self.windows.insert(
                    window_id,
                    WindowProgress {
                        window_id,
                        app_id: app_id.to_string(),
                        state,
                        fraction,
                        caption,
                        updated_unix: now_unix,
                        rate_per_sec: None,
                        first_sample_unix: now_unix,
                        first_fraction: fraction,
                    },
                );
            }
        }
        Ok(())
    }

    /// Window closed: drop its report immediately.
    pub fn window_closed(&mut self, window_id: u64) -> bool {
        self.windows.remove(&window_id).is_some()
    }

    /// All windows of an app closed / app exited.
    pub fn app_exited(&mut self, app_id: &str) -> usize {
        let before = self.windows.len();
        self.windows.retain(|_, w| w.app_id != app_id);
        before - self.windows.len()
    }

    /// Remove stale reports; returns how many expired. Callers
    /// run this on their existing tick, no timer lives here.
    pub fn expire_stale(&mut self, now_unix: i64) -> usize {
        let before = self.windows.len();
        self.windows.retain(|_, w| !w.is_stale(now_unix));
        before - self.windows.len()
    }

    pub fn window(&self, window_id: u64) -> Option<&WindowProgress> {
        self.windows.get(&window_id)
    }

    /// Aggregated button state for one app, or `None` when the
    /// app has no reporting windows (button shows no bar).
    pub fn app_progress(&self, app_id: &str) -> Option<AppProgress> {
        let wins: Vec<&WindowProgress> = self
            .windows
            .values()
            .filter(|w| w.app_id == app_id)
            .collect();
        if wins.is_empty() {
            return None;
        }
        let winning = wins
            .iter()
            .map(|w| w.state)
            .max_by_key(|s| s.priority())
            .unwrap_or(ProgressState::None);
        let in_state: Vec<&&WindowProgress> = wins.iter().filter(|w| w.state == winning).collect();
        let fraction = if winning.is_determinate() && !in_state.is_empty() {
            in_state.iter().map(|w| w.fraction).sum::<f32>() / in_state.len() as f32
        } else {
            0.0
        };
        Some(AppProgress {
            app_id: app_id.to_string(),
            state: winning,
            fraction,
            window_count: wins.len(),
            error_windows: wins
                .iter()
                .filter(|w| w.state == ProgressState::Error)
                .count(),
            paused_windows: wins
                .iter()
                .filter(|w| w.state == ProgressState::Paused)
                .count(),
        })
    }

    /// Every app with progress, app-id sorted for stable UI.
    pub fn all_apps(&self) -> Vec<AppProgress> {
        let mut ids: Vec<&str> = self.windows.values().map(|w| w.app_id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        ids.into_iter()
            .filter_map(|id| self.app_progress(id))
            .collect()
    }

    /// Apps needing attention (any Error window), for tray /
    /// notification-center surfacing. Sorted by app id.
    pub fn attention_apps(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .windows
            .values()
            .filter(|w| w.state == ProgressState::Error)
            .map(|w| w.app_id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }
}

/// Human ETA: "about 5 seconds", "about 3 minutes",
/// "about 2 hours". `None` stays `None` upstream; this only
/// formats a value the model already vouched for.
pub fn format_eta(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return "unknown".to_string();
    }
    if secs < 90.0 {
        let n = secs.round().max(1.0) as u64;
        format!("about {n} second{}", if n == 1 { "" } else { "s" })
    } else if secs < 5400.0 {
        let n = (secs / 60.0).round().max(1.0) as u64;
        format!("about {n} minute{}", if n == 1 { "" } else { "s" })
    } else {
        let n = (secs / 3600.0).round().max(1.0) as u64;
        format!("about {n} hour{}", if n == 1 { "" } else { "s" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(
        m: &mut TaskbarProgress,
        win: u64,
        app: &str,
        state: ProgressState,
        frac: f32,
        now: i64,
    ) {
        m.report(win, app, state, frac, None, now).unwrap();
    }

    #[test]
    fn fraction_clamped_and_nan_refused_keeping_previous() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 1.7, 100);
        assert_eq!(m.window(1).unwrap().fraction, 1.0);
        report(&mut m, 1, "files", ProgressState::Normal, -0.5, 101);
        assert_eq!(m.window(1).unwrap().fraction, 0.0);
        assert_eq!(
            m.report(1, "files", ProgressState::Normal, f32::NAN, None, 102),
            Err(ReportError::InvalidFraction)
        );
        assert_eq!(m.window(1).unwrap().fraction, 0.0);
        assert_eq!(
            m.report(2, "", ProgressState::Normal, 0.5, None, 102),
            Err(ReportError::InvalidAppId)
        );
    }

    #[test]
    fn none_state_clears_and_close_and_exit_drop() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.5, 0);
        report(&mut m, 2, "files", ProgressState::Normal, 0.5, 0);
        report(&mut m, 3, "mail", ProgressState::Indeterminate, 0.0, 0);
        report(&mut m, 1, "files", ProgressState::None, 0.0, 1);
        assert!(m.window(1).is_none());
        assert!(m.window_closed(2));
        assert!(!m.window_closed(2));
        assert_eq!(m.app_exited("mail"), 1);
        assert!(m.is_empty());
    }

    #[test]
    fn aggregation_priority_error_paused_normal_indeterminate() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Indeterminate, 0.0, 0);
        report(&mut m, 2, "files", ProgressState::Normal, 0.4, 0);
        let a = m.app_progress("files").unwrap();
        assert_eq!(a.state, ProgressState::Normal);
        assert_eq!(a.fraction, 0.4);
        report(&mut m, 3, "files", ProgressState::Paused, 0.8, 0);
        let a = m.app_progress("files").unwrap();
        assert_eq!(a.state, ProgressState::Paused);
        assert_eq!(a.fraction, 0.8);
        assert_eq!(a.paused_windows, 1);
        report(&mut m, 4, "files", ProgressState::Error, 0.25, 0);
        let a = m.app_progress("files").unwrap();
        assert_eq!(a.state, ProgressState::Error);
        assert_eq!(a.fraction, 0.25);
        assert_eq!(a.window_count, 4);
        assert_eq!(m.attention_apps(), vec!["files".to_string()]);
        assert!(m.app_progress("absent").is_none());
    }

    #[test]
    fn winning_state_fraction_is_mean_of_that_state_only() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.2, 0);
        report(&mut m, 2, "files", ProgressState::Normal, 0.6, 0);
        report(&mut m, 3, "files", ProgressState::Indeterminate, 0.0, 0);
        let a = m.app_progress("files").unwrap();
        assert!((a.fraction - 0.4).abs() < 1e-6);
        assert_eq!(a.percent(), 40);
        assert_eq!(a.tooltip(), "40% - 3 windows");
    }

    #[test]
    fn stale_reports_expire_indeterminate_first() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.5, 0);
        report(&mut m, 2, "mail", ProgressState::Indeterminate, 0.0, 0);
        assert_eq!(m.expire_stale(INDETERMINATE_STALE_SECS), 0);
        assert_eq!(m.expire_stale(INDETERMINATE_STALE_SECS + 1), 1);
        assert!(m.window(1).is_some());
        // Refresh keeps it alive.
        report(&mut m, 1, "files", ProgressState::Normal, 0.6, 100);
        assert_eq!(m.expire_stale(100 + STALE_AFTER_SECS), 0);
        assert_eq!(m.expire_stale(100 + STALE_AFTER_SECS + 1), 1);
        assert!(m.is_empty());
    }

    #[test]
    fn eta_needs_rate_span_and_normal_state() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.0, 0);
        assert_eq!(m.window(1).unwrap().eta_secs(10), None);
        // 0 -> 0.5 in 10s: rate 0.05/s, ETA about 10s.
        report(&mut m, 1, "files", ProgressState::Normal, 0.5, 10);
        let eta = m.window(1).unwrap().eta_secs(10).unwrap();
        assert!((eta - 10.0).abs() < 0.01, "eta {eta}");
        // Paused: no ETA even with a known rate.
        report(&mut m, 1, "files", ProgressState::Paused, 0.5, 11);
        assert_eq!(m.window(1).unwrap().eta_secs(11), None);
        // Restart (fraction drops) resets estimation.
        report(&mut m, 1, "files", ProgressState::Normal, 0.1, 12);
        assert_eq!(m.window(1).unwrap().eta_secs(20), None);
        // Complete: no ETA.
        report(&mut m, 1, "files", ProgressState::Normal, 0.9, 22);
        report(&mut m, 1, "files", ProgressState::Normal, 1.0, 23);
        assert_eq!(m.window(1).unwrap().eta_secs(23), None);
    }

    #[test]
    fn caption_sanitized_and_a11y_label() {
        assert_eq!(
            sanitize_caption("  Copying\t3\nof  12 files\u{7} "),
            Some("Copying 3 of 12 files".to_string())
        );
        assert_eq!(sanitize_caption(" \t\n "), None);
        let long = "x".repeat(200);
        assert_eq!(sanitize_caption(&long).unwrap().chars().count(), 80);
        let mut m = TaskbarProgress::new();
        m.report(
            1,
            "files",
            ProgressState::Normal,
            0.42,
            Some("Copying 3 of 12 files"),
            0,
        )
        .unwrap();
        assert_eq!(
            m.window(1).unwrap().a11y_label(),
            "In progress, 42 percent, Copying 3 of 12 files"
        );
    }

    #[test]
    fn capacity_refuses_new_windows_but_updates_existing() {
        let mut m = TaskbarProgress::new();
        for i in 0..MAX_TRACKED_WINDOWS as u64 {
            report(&mut m, i, "files", ProgressState::Normal, 0.5, 0);
        }
        assert_eq!(
            m.report(9999, "files", ProgressState::Normal, 0.5, None, 0),
            Err(ReportError::CapacityFull)
        );
        report(&mut m, 0, "files", ProgressState::Normal, 0.9, 1);
        assert_eq!(m.window(0).unwrap().fraction, 0.9);
    }

    #[test]
    fn window_reassigned_to_another_app_replaces_report() {
        // Reassignment only once the previous report is stale
        // (window-id reuse); a live report cannot be hijacked
        // (see proof5_progress_identity_and_future_stamp).
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "files", ProgressState::Normal, 0.5, 0);
        report(
            &mut m,
            1,
            "mail",
            ProgressState::Normal,
            0.1,
            STALE_AFTER_SECS + 1,
        );
        assert!(m.app_progress("files").is_none());
        assert_eq!(m.app_progress("mail").unwrap().fraction, 0.1);
    }

    #[test]
    fn all_apps_sorted_and_eta_formatting() {
        let mut m = TaskbarProgress::new();
        report(&mut m, 1, "zeta", ProgressState::Normal, 0.5, 0);
        report(&mut m, 2, "alpha", ProgressState::Indeterminate, 0.0, 0);
        let apps = m.all_apps();
        assert_eq!(apps[0].app_id, "alpha");
        assert_eq!(apps[0].tooltip(), "Working");
        assert_eq!(apps[1].app_id, "zeta");
        assert_eq!(format_eta(1.0), "about 1 second");
        assert_eq!(format_eta(45.0), "about 45 seconds");
        assert_eq!(format_eta(180.0), "about 3 minutes");
        assert_eq!(format_eta(7200.0), "about 2 hours");
        assert_eq!(format_eta(f64::NAN), "unknown");
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_progress_identity_and_future_stamp() {
        let mut m = TaskbarProgress::new();
        m.report(1, "app-a", ProgressState::Normal, 0.5, None, 1_000)
            .unwrap();
        // Another app (or an empty id) cannot clear/hijack it.
        assert!(m
            .report(1, "", ProgressState::None, 0.0, None, 1_001)
            .is_err());
        assert!(m
            .report(1, "app-b", ProgressState::None, 0.0, None, 1_001)
            .is_err());
        assert!(m
            .report(1, "app-b", ProgressState::Normal, 0.9, None, 1_001)
            .is_err());
        assert_eq!(m.window(1).unwrap().app_id, "app-a");
        // Future-dated report does not pin forever.
        let mut m = TaskbarProgress::new();
        m.report(2, "app-a", ProgressState::Normal, 0.5, None, i64::MAX)
            .unwrap();
        assert_eq!(m.expire_stale(1_700_000_000), 1);
        assert!(m.is_empty());
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_stale_reports_do_not_crowd_out_new_window() {
        let mut m = TaskbarProgress::new();
        for i in 0..MAX_TRACKED_WINDOWS as u64 {
            m.report(i + 1, "files", ProgressState::Normal, 0.5, None, 0)
                .unwrap();
        }
        assert!(m
            .report(
                9999,
                "files",
                ProgressState::Normal,
                0.5,
                None,
                STALE_AFTER_SECS + 1
            )
            .is_ok());
    }
}

// ---------------------------------------------------------------- scope: app ETA + progress digest

impl TaskbarProgress {
    /// Honest per-app ETA: the app is done when its slowest
    /// Normal window is done, so this is the maximum window ETA,
    /// and only when *every* Normal window of the app has one —
    /// a single unmeasurable window makes the app ETA unknown
    /// rather than optimistically short. Apps with no Normal
    /// windows (paused/error/indeterminate only) have no ETA.
    pub fn app_eta_secs(&self, app_id: &str, now_unix: i64) -> Option<f64> {
        let mut slowest: Option<f64> = None;
        for w in self.windows.values().filter(|w| w.app_id == app_id) {
            if w.state != ProgressState::Normal {
                continue;
            }
            let eta = w.eta_secs(now_unix)?;
            slowest = Some(slowest.map_or(eta, |s: f64| s.max(eta)));
        }
        slowest
    }

    /// Normal windows that have not refreshed within
    /// `after_secs` but have not yet expired as stale: the
    /// "seems stuck" set a tooltip can warn about before the
    /// bar vanishes. Sorted by window id; a non-positive
    /// threshold matches nothing (every live report is fresh).
    pub fn stalled_windows(&self, now_unix: i64, after_secs: i64) -> Vec<u64> {
        if after_secs <= 0 {
            return Vec::new();
        }
        self.windows
            .values()
            .filter(|w| {
                w.state == ProgressState::Normal
                    && !w.is_stale(now_unix)
                    && now_unix.saturating_sub(w.updated_unix) > after_secs
            })
            .map(|w| w.window_id)
            .collect()
    }
}

/// Whole-taskbar progress summary for the status flyout:
/// window counts per state, the mean fraction across
/// determinate windows, apps needing attention, and the app
/// finishing soonest / latest among those with an honest ETA.
/// Derived in one pass over live reports; stale reports are
/// the caller's to expire first (the existing tick does).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProgressDigest {
    pub windows: usize,
    pub normal: usize,
    pub paused: usize,
    pub error: usize,
    pub indeterminate: usize,
    /// Mean fraction of determinate windows; `None` when no
    /// window reports a fraction.
    pub mean_fraction: Option<f32>,
    pub attention_apps: Vec<String>,
    /// (app, ETA seconds) with the smallest honest app ETA.
    pub finishing_soonest: Option<(String, f64)>,
    /// (app, ETA seconds) with the largest honest app ETA:
    /// when the whole taskbar goes quiet, if nothing stalls.
    pub finishing_latest: Option<(String, f64)>,
}

impl ProgressDigest {
    pub fn of(progress: &TaskbarProgress, now_unix: i64) -> ProgressDigest {
        let mut digest = ProgressDigest {
            windows: progress.len(),
            attention_apps: progress.attention_apps(),
            ..ProgressDigest::default()
        };
        let mut fraction_sum = 0.0f32;
        let mut fraction_count = 0usize;
        for w in progress.windows.values() {
            match w.state {
                ProgressState::Normal => digest.normal += 1,
                ProgressState::Paused => digest.paused += 1,
                ProgressState::Error => digest.error += 1,
                ProgressState::Indeterminate => digest.indeterminate += 1,
                ProgressState::None => {}
            }
            if w.state.is_determinate() {
                fraction_sum += w.fraction;
                fraction_count += 1;
            }
        }
        if fraction_count > 0 {
            digest.mean_fraction = Some(fraction_sum / fraction_count as f32);
        }
        for app in progress.all_apps() {
            if let Some(eta) = progress.app_eta_secs(&app.app_id, now_unix) {
                let sooner = digest
                    .finishing_soonest
                    .as_ref()
                    .is_none_or(|(_, best)| eta < *best);
                if sooner {
                    digest.finishing_soonest = Some((app.app_id.clone(), eta));
                }
                let later = digest
                    .finishing_latest
                    .as_ref()
                    .is_none_or(|(_, best)| eta > *best);
                if later {
                    digest.finishing_latest = Some((app.app_id, eta));
                }
            }
        }
        digest
    }

    /// Header line, e.g. "3 working, 1 needs attention, done
    /// in about 2 minutes". Empty when nothing reports.
    pub fn summary(&self) -> String {
        if self.windows == 0 {
            return String::new();
        }
        let mut parts: Vec<String> = Vec::new();
        let working = self.normal + self.indeterminate;
        if working > 0 {
            parts.push(format!("{working} working"));
        }
        if self.paused > 0 {
            parts.push(format!("{} paused", self.paused));
        }
        if self.error > 0 {
            parts.push(format!(
                "{} need{} attention",
                self.error,
                if self.error == 1 { "s" } else { "" }
            ));
        }
        if let Some((_, eta)) = &self.finishing_latest {
            parts.push(format!("done in {}", format_eta(*eta)));
        }
        parts.join(", ")
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    fn working() -> TaskbarProgress {
        let mut m = TaskbarProgress::new();
        // files: 0% -> 50% over 10s, so ETA ~10s at t=10.
        m.report(1, "files", ProgressState::Normal, 0.0, None, 0)
            .unwrap();
        m.report(1, "files", ProgressState::Normal, 0.5, None, 10)
            .unwrap();
        // mail: error window; browser: indeterminate.
        m.report(2, "mail", ProgressState::Error, 0.25, None, 10)
            .unwrap();
        m.report(3, "browser", ProgressState::Indeterminate, 0.0, None, 10)
            .unwrap();
        m
    }

    #[test]
    fn app_eta_is_slowest_window_and_unknown_when_unmeasurable() {
        let mut m = working();
        let eta = m.app_eta_secs("files", 10).unwrap();
        assert!((eta - 10.0).abs() < 0.5, "eta {eta}");
        assert_eq!(m.app_eta_secs("mail", 10), None);
        assert_eq!(m.app_eta_secs("browser", 10), None);
        assert_eq!(m.app_eta_secs("absent", 10), None);
        // A second Normal window with no rate makes it unknown.
        m.report(4, "files", ProgressState::Normal, 0.1, None, 10)
            .unwrap();
        assert_eq!(m.app_eta_secs("files", 10), None);
    }

    #[test]
    fn digest_counts_mean_and_finish_order() {
        let m = working();
        let d = ProgressDigest::of(&m, 10);
        assert_eq!(d.windows, 3);
        assert_eq!((d.normal, d.error, d.indeterminate, d.paused), (1, 1, 1, 0));
        assert_eq!(d.mean_fraction, Some(0.375)); // (0.5 + 0.25) / 2
        assert_eq!(d.attention_apps, ["mail"]);
        assert_eq!(d.finishing_soonest.as_ref().unwrap().0, "files");
        assert_eq!(d.finishing_latest.as_ref().unwrap().0, "files");
        assert_eq!(
            d.summary(),
            "2 working, 1 needs attention, done in about 10 seconds"
        );
        assert_eq!(ProgressDigest::of(&TaskbarProgress::new(), 0).summary(), "");
    }

    #[test]
    fn stalled_windows_warn_before_expiry() {
        let m = working();
        // files last refreshed at t=10; at t=50 it is 40s quiet,
        // past a 30s stall threshold but inside the 120s expiry.
        assert_eq!(m.stalled_windows(50, 30), [1]);
        assert!(m.stalled_windows(50, 60).is_empty());
        assert!(m.stalled_windows(50, 0).is_empty());
        // Once expired-stale it is no longer "stalled", it is gone.
        assert!(m.stalled_windows(10 + STALE_AFTER_SECS + 1, 30).is_empty());
    }
}

// ---------------------------------------------------------------- scope: batch validation, expiry/reconcile plans, ranking

/// One not-yet-reported progress update, for validating a
/// batch (e.g. replayed from a session restore) before any
#[derive(Clone, Debug, PartialEq)]
pub struct ReportDraft {
    pub window_id: u64,
    pub app_id: String,
    pub state: ProgressState,
    pub fraction: f32,
}

/// Per-draft outcome of [`TaskbarProgress::validate_batch`],
/// in input order. Only `Accept`/`Clear` drafts should be
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportVerdict {
    Accept,
    /// `ProgressState::None`: applying it clears the window.
    Clear,
    /// An earlier draft for the same window; the last draft
    /// for a window wins, like sequential reports would.
    DuplicateSuperseded,
    InvalidAppId,
    InvalidFraction,
    WindowOwnedByOtherApp,
    CapacityFull,
}

/// Most drafts judged in one batch; drafts past this are
/// refused `CapacityFull` unjudged, so a hostile replay file
pub const MAX_REPORT_BATCH: usize = MAX_TRACKED_WINDOWS * 2;
/// Most live window ids scanned by one reconcile plan.
pub const MAX_RECONCILE_IDS: usize = MAX_TRACKED_WINDOWS * 8;

/// One window in attention order, for a progress flyout
/// listing windows rather than apps.
#[derive(Clone, Debug, PartialEq)]
pub struct RankedWindow {
    pub window_id: u64,
    pub app_id: String,
    pub state: ProgressState,
    pub percent: u32,
    pub eta_secs: Option<f64>,
    /// Seconds until this report expires without a refresh,
    /// clamped to `0..=limit` (0 = already stale).
    pub stale_in_secs: i64,
}

/// Plan for reconciling tracked windows against the set of
/// windows the compositor says are still alive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowReconcilePlan {
    /// Tracked windows no longer alive: drop their reports.
    pub close: Vec<u64>,
    /// Tracked windows confirmed alive.
    pub keep: usize,
    /// Alive windows with no progress report (normal; most
    /// windows never report). Deduplicated, sorted.
    pub unknown_live: Vec<u64>,
    /// The live-id list exceeded `MAX_RECONCILE_IDS` and
    /// only the first ids were scanned, so `close` may name
    pub truncated: bool,
}

impl WindowProgress {
    fn stale_limit(&self) -> i64 {
        if self.state == ProgressState::Indeterminate {
            INDETERMINATE_STALE_SECS
        } else {
            STALE_AFTER_SECS
        }
    }

    /// Seconds until expiry without a refresh, clamped to
    /// `0..=limit`: a future-dated stamp does not buy extra
    pub fn stale_in_secs(&self, now_unix: i64) -> i64 {
        if self.is_stale(now_unix) {
            return 0;
        }
        let limit = self.stale_limit();
        let age = now_unix.saturating_sub(self.updated_unix);
        limit.saturating_sub(age).clamp(0, limit)
    }
}

impl TaskbarProgress {
    /// Judge a batch of drafts against the current model
    /// without applying any of them. The last draft per
    pub fn validate_batch(&self, drafts: &[ReportDraft], now_unix: i64) -> Vec<ReportVerdict> {
        let judged = drafts.len().min(MAX_REPORT_BATCH);
        let mut last_index: BTreeMap<u64, usize> = BTreeMap::new();
        for (i, draft) in drafts.iter().take(judged).enumerate() {
            last_index.insert(draft.window_id, i);
        }
        let mut verdicts = Vec::with_capacity(drafts.len());
        let mut accepted_new: std::collections::BTreeSet<u64> = Default::default();
        for (i, draft) in drafts.iter().enumerate() {
            if i >= judged {
                verdicts.push(ReportVerdict::CapacityFull);
                continue;
            }
            if last_index.get(&draft.window_id) != Some(&i) {
                verdicts.push(ReportVerdict::DuplicateSuperseded);
                continue;
            }
            if !valid_app_id(&draft.app_id) {
                verdicts.push(ReportVerdict::InvalidAppId);
                continue;
            }
            if let Some(existing) = self.windows.get(&draft.window_id) {
                if existing.app_id != draft.app_id
                    && (draft.state == ProgressState::None || !existing.is_stale(now_unix))
                {
                    verdicts.push(ReportVerdict::WindowOwnedByOtherApp);
                    continue;
                }
            }
            if draft.state == ProgressState::None {
                verdicts.push(ReportVerdict::Clear);
                continue;
            }
            if draft.state.is_determinate() && !draft.fraction.is_finite() {
                verdicts.push(ReportVerdict::InvalidFraction);
                continue;
            }
            if !self.windows.contains_key(&draft.window_id)
                && self.windows.len().saturating_add(accepted_new.len()) >= MAX_TRACKED_WINDOWS
            {
                verdicts.push(ReportVerdict::CapacityFull);
                continue;
            }
            if !self.windows.contains_key(&draft.window_id) {
                accepted_new.insert(draft.window_id);
            }
            verdicts.push(ReportVerdict::Accept);
        }
        verdicts
    }

    /// Window ids `expire_stale(now)` would remove, sorted,
    /// without removing them (preview/logging).
    pub fn plan_expire(&self, now_unix: i64) -> Vec<u64> {
        self.windows
            .values()
            .filter(|w| w.is_stale(now_unix))
            .map(|w| w.window_id)
            .collect()
    }

    /// Seconds until the next report expires: 0 when one is
    /// already stale, `None` when nothing is tracked. Lets a
    pub fn next_expiry_in_secs(&self, now_unix: i64) -> Option<i64> {
        self.windows
            .values()
            .map(|w| w.stale_in_secs(now_unix))
            .min()
    }

    /// Reconcile tracked windows against the compositor's
    /// live-window set. Duplicate live ids count once; the
    pub fn reconcile_plan(&self, live_ids: &[u64]) -> WindowReconcilePlan {
        let truncated = live_ids.len() > MAX_RECONCILE_IDS;
        let live: std::collections::BTreeSet<u64> =
            live_ids.iter().take(MAX_RECONCILE_IDS).copied().collect();
        let mut plan = WindowReconcilePlan {
            truncated,
            ..WindowReconcilePlan::default()
        };
        for id in self.windows.keys() {
            if live.contains(id) {
                plan.keep += 1;
            } else {
                plan.close.push(*id);
            }
        }
        plan.unknown_live = live
            .into_iter()
            .filter(|id| !self.windows.contains_key(id))
            .collect();
        plan
    }

    /// Windows in attention order: state priority first
    /// (error, then paused, then normal, then
    pub fn ranked_windows(&self, now_unix: i64, limit: usize) -> Vec<RankedWindow> {
        let limit = limit.min(MAX_TRACKED_WINDOWS);
        let mut ranked: Vec<RankedWindow> = self
            .windows
            .values()
            .map(|w| RankedWindow {
                window_id: w.window_id,
                app_id: w.app_id.clone(),
                state: w.state,
                percent: w.percent(),
                eta_secs: w.eta_secs(now_unix),
                stale_in_secs: w.stale_in_secs(now_unix),
            })
            .collect();
        ranked.sort_by(|a, b| {
            b.state
                .priority()
                .cmp(&a.state.priority())
                .then(a.percent.cmp(&b.percent))
                .then(a.window_id.cmp(&b.window_id))
        });
        ranked.truncate(limit);
        ranked
    }
}

#[cfg(test)]
mod batch_scope_tests {
    use super::*;

    fn draft(window_id: u64, app_id: &str, state: ProgressState, fraction: f32) -> ReportDraft {
        ReportDraft {
            window_id,
            app_id: app_id.to_string(),
            state,
            fraction,
        }
    }

    #[test]
    fn validate_batch_last_wins_and_mirrors_report_checks() {
        let mut m = TaskbarProgress::new();
        m.report(1, "files", ProgressState::Normal, 0.5, None, 100)
            .unwrap();
        let drafts = vec![
            draft(2, "mail", ProgressState::Normal, 0.1),
            draft(2, "mail", ProgressState::Normal, 0.2),
            draft(3, "", ProgressState::Normal, 0.5),
            draft(4, "mail", ProgressState::Normal, f32::NAN),
            draft(1, "mail", ProgressState::Normal, 0.9),
            draft(1, "files", ProgressState::None, 0.0),
            draft(5, "mail", ProgressState::Indeterminate, f32::NAN),
        ];
        // Window 1 appears twice: the foreign draft is
        // superseded by the owner's clear, so no hijack
        // verdict; indeterminate fractions are ignored.
        assert_eq!(
            m.validate_batch(&drafts, 100),
            vec![
                ReportVerdict::DuplicateSuperseded,
                ReportVerdict::Accept,
                ReportVerdict::InvalidAppId,
                ReportVerdict::InvalidFraction,
                ReportVerdict::DuplicateSuperseded,
                ReportVerdict::Clear,
                ReportVerdict::Accept,
            ]
        );
        // Foreign clear of a live window is refused, and
        // validation applied nothing.
        assert_eq!(
            m.validate_batch(&[draft(1, "mail", ProgressState::None, 0.0)], 100),
            vec![ReportVerdict::WindowOwnedByOtherApp]
        );
        assert_eq!(m.len(), 1);
        assert!(m.validate_batch(&[], 100).is_empty());
    }

    #[test]
    fn validate_batch_capacity_counts_batch_and_caps_scan() {
        let mut m = TaskbarProgress::new();
        for i in 0..(MAX_TRACKED_WINDOWS as u64 - 1) {
            m.report(i, "files", ProgressState::Normal, 0.5, None, 0)
                .unwrap();
        }
        let drafts = vec![
            draft(10_000, "mail", ProgressState::Normal, 0.1),
            draft(10_001, "mail", ProgressState::Normal, 0.1),
            draft(0, "files", ProgressState::Normal, 0.9),
        ];
        assert_eq!(
            m.validate_batch(&drafts, 0),
            vec![
                ReportVerdict::Accept,
                ReportVerdict::CapacityFull,
                ReportVerdict::Accept,
            ]
        );
        // Past the batch cap, drafts refuse unjudged.
        let huge: Vec<ReportDraft> = (0..MAX_REPORT_BATCH as u64 + 3)
            .map(|i| draft(i, "mail", ProgressState::Normal, 0.1))
            .collect();
        let verdicts = TaskbarProgress::new().validate_batch(&huge, 0);
        assert_eq!(verdicts.len(), MAX_REPORT_BATCH + 3);
        assert!(verdicts[MAX_REPORT_BATCH..]
            .iter()
            .all(|v| *v == ReportVerdict::CapacityFull));
    }

    #[test]
    fn expiry_plan_and_next_expiry() {
        let mut m = TaskbarProgress::new();
        assert_eq!(m.next_expiry_in_secs(0), None);
        assert!(m.plan_expire(0).is_empty());
        m.report(1, "files", ProgressState::Normal, 0.5, None, 0)
            .unwrap();
        m.report(2, "mail", ProgressState::Indeterminate, 0.0, None, 0)
            .unwrap();
        // Indeterminate expires first, in 30s.
        assert_eq!(m.next_expiry_in_secs(0), Some(INDETERMINATE_STALE_SECS));
        assert_eq!(m.window(1).unwrap().stale_in_secs(0), STALE_AFTER_SECS);
        assert_eq!(m.plan_expire(INDETERMINATE_STALE_SECS), Vec::<u64>::new());
        assert_eq!(m.plan_expire(INDETERMINATE_STALE_SECS + 1), vec![2]);
        assert_eq!(m.next_expiry_in_secs(INDETERMINATE_STALE_SECS + 1), Some(0));
        // A future-dated stamp does not buy life past the cap.
        let mut m = TaskbarProgress::new();
        m.report(1, "files", ProgressState::Normal, 0.5, None, 100)
            .unwrap();
        assert_eq!(m.window(1).unwrap().stale_in_secs(0), STALE_AFTER_SECS);
        assert_eq!(m.window(1).unwrap().stale_in_secs(i64::MIN), 0);
    }

    #[test]
    fn reconcile_plan_dedups_and_flags_truncation() {
        let mut m = TaskbarProgress::new();
        for id in [1u64, 2, 3] {
            m.report(id, "files", ProgressState::Normal, 0.5, None, 0)
                .unwrap();
        }
        let plan = m.reconcile_plan(&[3, 2, 2, 9, 7]);
        assert_eq!(plan.close, vec![1]);
        assert_eq!(plan.keep, 2);
        assert_eq!(plan.unknown_live, vec![7, 9]);
        assert!(!plan.truncated);
        assert_eq!(m.reconcile_plan(&[]).close, vec![1, 2, 3]);
        let huge = vec![42u64; MAX_RECONCILE_IDS + 1];
        let plan = m.reconcile_plan(&huge);
        assert!(plan.truncated);
        assert_eq!(plan.unknown_live, vec![42]);
        assert_eq!(plan.close, vec![1, 2, 3]);
    }

    #[test]
    fn ranked_windows_attention_order() {
        let mut m = TaskbarProgress::new();
        m.report(1, "files", ProgressState::Normal, 0.9, None, 0)
            .unwrap();
        m.report(2, "mail", ProgressState::Error, 0.25, None, 0)
            .unwrap();
        m.report(3, "files", ProgressState::Paused, 0.5, None, 0)
            .unwrap();
        m.report(4, "browser", ProgressState::Indeterminate, 0.0, None, 0)
            .unwrap();
        m.report(5, "files", ProgressState::Normal, 1.0, None, 0)
            .unwrap();
        let ranked = m.ranked_windows(0, usize::MAX);
        let ids: Vec<u64> = ranked.iter().map(|r| r.window_id).collect();
        assert_eq!(ids, vec![2, 3, 1, 5, 4]);
        assert_eq!(ranked[0].percent, 25);
        assert_eq!(ranked[0].stale_in_secs, STALE_AFTER_SECS);
        assert_eq!(m.ranked_windows(0, 2).len(), 2);
        assert!(m.ranked_windows(0, 0).is_empty());
    }
}
