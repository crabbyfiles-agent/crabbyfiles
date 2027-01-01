//! Settings complete-OS depth: Troubleshooting guided-
//! diagnostics model.
//!
//! The classic Troubleshooting applet as a pure model: named
//! flows of steps (automatic checks the integrator runs,
//! questions the user answers, fix *plans* that need explicit
//! confirmation and possibly admin), a session state machine
//! that walks a flow by branch targets, and honest outcomes —
//! a flow can conclude fixed, not-fixed with next steps,
//! needs-admin, or inconclusive; it never claims a fix it did
//! not apply. Nothing here executes checks or fixes: the
//! integrator supplies check results and applies confirmed fix
//! plans through the normal settings path.

pub const MAX_STEPS_PER_FLOW: usize = 64;
pub const MAX_HISTORY: usize = 64;
pub const MAX_TEXT_BYTES: usize = 32 * 1024;
/// History days are days since 1970-01-01. A record dated
/// after today (or before the epoch) is corrupt/clock-skew,
/// not a session that happened.
pub const MAX_HISTORY_DAY: i64 = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// Integrator runs a named probe and reports pass/fail.
    Check { probe: &'static str },
    /// User picks one of the labelled answers.
    Question { answers: &'static [&'static str] },
    /// A proposed fix. Applying it is confirmation-gated;
    /// `requires_admin` fixes end the session as NeedsAdmin
    /// unless the integrator confirms elevation.
    Fix { requires_admin: bool },
    /// Terminal explanation step.
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub id: &'static str,
    pub title: &'static str,
    pub detail: &'static str,
    pub kind: StepKind,
    /// Branch targets by answer index: check pass = 0, fail = 1;
    /// question = answer index; fix applied = 0, declined = 1.
    /// `None` target ends the session with [`Outcome::Inconclusive`]
    /// unless the step is terminal Info (see `outcome`).
    pub branches: &'static [Option<&'static str>],
    /// Outcome when the session ends at this step.
    pub outcome: Option<Outcome>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Fixed,
    NotFixed,
    NeedsAdmin,
    Inconclusive,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Fixed => "Fixed",
            Outcome::NotFixed => "Not fixed",
            Outcome::NeedsAdmin => "Needs administrator",
            Outcome::Inconclusive => "Inconclusive",
        }
    }
    pub fn slug(self) -> &'static str {
        match self {
            Outcome::Fixed => "fixed",
            Outcome::NotFixed => "not-fixed",
            Outcome::NeedsAdmin => "needs-admin",
            Outcome::Inconclusive => "inconclusive",
        }
    }
    pub fn from_slug(s: &str) -> Option<Outcome> {
        match s {
            "fixed" => Some(Outcome::Fixed),
            "not-fixed" => Some(Outcome::NotFixed),
            "needs-admin" => Some(Outcome::NeedsAdmin),
            "inconclusive" => Some(Outcome::Inconclusive),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub steps: &'static [Step],
}

impl Flow {
    pub fn step(&self, id: &str) -> Option<&'static Step> {
        self.steps.iter().find(|s| s.id == id)
    }

    /// Structural validation: bounded, unique ids, every branch
    /// target exists, branch count matches the step kind, and
    /// every step is reachable from the first step. Empty = valid.
    pub fn validate(&self) -> Vec<String> {
        let mut errs = Vec::new();
        if self.steps.is_empty() || self.steps.len() > MAX_STEPS_PER_FLOW {
            errs.push(format!(
                "flow {:?} has {} steps",
                crate::core::bounded_echo(self.id),
                self.steps.len()
            ));
            return errs;
        }
        let mut ids: Vec<&str> = Vec::new();
        for step in self.steps {
            if ids.contains(&step.id) {
                errs.push(format!(
                    "flow {:?} duplicate step {:?}",
                    crate::core::bounded_echo(self.id),
                    crate::core::bounded_echo(step.id)
                ));
            }
            ids.push(step.id);
            let want = match step.kind {
                StepKind::Check { .. } => 2,
                StepKind::Question { answers } => answers.len(),
                StepKind::Fix { .. } => 2,
                StepKind::Info => 0,
            };
            if step.branches.len() != want {
                errs.push(format!(
                    "flow {:?} step {:?} has {} branches, want {want}",
                    crate::core::bounded_echo(self.id),
                    crate::core::bounded_echo(step.id),
                    step.branches.len()
                ));
            }
            for target in step.branches.iter().flatten() {
                if self.step(target).is_none() {
                    errs.push(format!(
                        "flow {:?} step {:?} branches to missing {target:?}",
                        crate::core::bounded_echo(self.id),
                        crate::core::bounded_echo(step.id),
                        target = crate::core::bounded_echo(target)
                    ));
                }
            }
            if matches!(step.kind, StepKind::Info) && step.outcome.is_none() {
                errs.push(format!(
                    "flow {:?} info step {:?} has no outcome",
                    crate::core::bounded_echo(self.id),
                    crate::core::bounded_echo(step.id)
                ));
            }
        }
        // Reachability from the first step.
        let mut seen: Vec<&str> = vec![self.steps[0].id];
        let mut queue: Vec<&str> = vec![self.steps[0].id];
        while let Some(id) = queue.pop() {
            if let Some(step) = self.step(id) {
                for target in step.branches.iter().flatten() {
                    if !seen.contains(target) {
                        seen.push(target);
                        queue.push(target);
                    }
                }
            }
        }
        for step in self.steps {
            if !seen.contains(&step.id) {
                errs.push(format!(
                    "flow {:?} step {:?} unreachable",
                    crate::core::bounded_echo(self.id),
                    crate::core::bounded_echo(step.id)
                ));
            }
        }
        errs
    }
}

// ------------------------------------------------------------ session

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranscriptEntry {
    pub step_id: String,
    pub answer: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    AtStep(&'static str),
    Done(Outcome),
}

#[derive(Clone, Debug)]
pub struct Session {
    pub flow: &'static Flow,
    pub state: SessionState,
    pub transcript: Vec<TranscriptEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    AlreadyDone,
    WrongAnswerCount {
        step: String,
    },
    /// A fix step was answered "apply" but needs admin and the
    /// integrator did not confirm elevation.
    NeedsAdmin {
        step: String,
    },
}

impl Session {
    pub fn start(flow: &'static Flow) -> Session {
        Session {
            flow,
            state: SessionState::AtStep(flow.steps[0].id),
            transcript: Vec::new(),
        }
    }

    pub fn current(&self) -> Option<&'static Step> {
        match self.state {
            SessionState::AtStep(id) => self.flow.step(id),
            SessionState::Done(_) => None,
        }
    }

    pub fn outcome(&self) -> Option<Outcome> {
        match self.state {
            SessionState::Done(o) => Some(o),
            SessionState::AtStep(_) => None,
        }
    }

    /// Advance with an answer index. For Fix steps, answer 0 =
    /// apply (integrator must pass `admin_confirmed` when the
    /// fix requires it, else the session ends NeedsAdmin —
    /// honestly, without pretending the fix ran).
    pub fn answer(
        &mut self,
        answer: usize,
        answer_label: &str,
        admin_confirmed: bool,
    ) -> Result<SessionState, SessionError> {
        let step = self.current().ok_or(SessionError::AlreadyDone)?;
        if matches!(step.kind, StepKind::Info) {
            self.transcript.push(TranscriptEntry {
                step_id: step.id.to_string(),
                answer: answer_label.to_string(),
            });
            self.state = SessionState::Done(step.outcome.unwrap_or(Outcome::Inconclusive));
            return Ok(self.state.clone());
        }
        if answer >= step.branches.len() {
            return Err(SessionError::WrongAnswerCount {
                step: step.id.to_string(),
            });
        }
        self.transcript.push(TranscriptEntry {
            step_id: step.id.to_string(),
            answer: answer_label.to_string(),
        });
        if let StepKind::Fix {
            requires_admin: true,
        } = step.kind
        {
            if answer == 0 && !admin_confirmed {
                self.state = SessionState::Done(Outcome::NeedsAdmin);
                return Ok(self.state.clone());
            }
        }
        match step.branches[answer] {
            Some(next) => {
                self.state = SessionState::AtStep(next);
                // Landing on a terminal Info step does not end the
                // session until acknowledged, so the user reads it.
            }
            None => {
                self.state = SessionState::Done(step.outcome.unwrap_or(Outcome::Inconclusive));
            }
        }
        Ok(self.state.clone())
    }

    pub fn record(&self, day: i64) -> Option<SessionRecord> {
        self.outcome().map(|outcome| SessionRecord {
            flow_id: self.flow.id.to_string(),
            day,
            outcome,
            steps_taken: self.transcript.len(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub flow_id: String,
    pub day: i64,
    pub outcome: Outcome,
    pub steps_taken: usize,
}

// ------------------------------------------------------------ flows

const fn check(
    id: &'static str,
    title: &'static str,
    detail: &'static str,
    probe: &'static str,
    branches: &'static [Option<&'static str>],
) -> Step {
    Step {
        id,
        title,
        detail,
        kind: StepKind::Check { probe },
        branches,
        outcome: None,
    }
}

const fn question(
    id: &'static str,
    title: &'static str,
    detail: &'static str,
    answers: &'static [&'static str],
    branches: &'static [Option<&'static str>],
) -> Step {
    Step {
        id,
        title,
        detail,
        kind: StepKind::Question { answers },
        branches,
        outcome: None,
    }
}

const fn fix(
    id: &'static str,
    title: &'static str,
    detail: &'static str,
    requires_admin: bool,
    branches: &'static [Option<&'static str>],
) -> Step {
    Step {
        id,
        title,
        detail,
        kind: StepKind::Fix { requires_admin },
        branches,
        outcome: None,
    }
}

const fn info(
    id: &'static str,
    title: &'static str,
    detail: &'static str,
    outcome: Outcome,
) -> Step {
    Step {
        id,
        title,
        detail,
        kind: StepKind::Info,
        branches: &[],
        outcome: Some(outcome),
    }
}

pub const FLOWS: &[Flow] = &[
    Flow {
        id: "network-no-connection",
        title: "Internet connection",
        category: "Network",
        description: "Diagnose a missing or broken internet connection",
        steps: &[
            check(
                "adapter",
                "Check network adapter",
                "Is a network adapter present and enabled?",
                "network.adapter-present",
                &[Some("link"), Some("adapter-missing")],
            ),
            info(
                "adapter-missing",
                "No adapter found",
                "No enabled network adapter was found. Check cables, Wi-Fi switch, and Device Manager.",
                Outcome::NotFixed,
            ),
            check(
                "link",
                "Check link",
                "Is the adapter linked (cable connected or Wi-Fi associated)?",
                "network.link-up",
                &[Some("address"), Some("reconnect")],
            ),
            fix(
                "reconnect",
                "Reconnect",
                "Disconnect and reconnect the network, then re-check.",
                false,
                &[Some("link-recheck"), Some("gave-up")],
            ),
            check(
                "link-recheck",
                "Re-check link",
                "Is the adapter linked now?",
                "network.link-up",
                &[Some("address"), Some("gave-up")],
            ),
            check(
                "address",
                "Check address",
                "Does the adapter have a usable IP address and gateway?",
                "network.address-configured",
                &[Some("dns"), Some("renew")],
            ),
            fix(
                "renew",
                "Renew address",
                "Request a fresh address from the router (DHCP renew).",
                true,
                &[Some("address-recheck"), Some("gave-up")],
            ),
            check(
                "address-recheck",
                "Re-check address",
                "Is an address configured now?",
                "network.address-configured",
                &[Some("dns"), Some("gave-up")],
            ),
            check(
                "dns",
                "Check name resolution",
                "Can names be resolved (DNS)?",
                "network.dns-resolves",
                &[Some("fixed"), Some("dns-fix")],
            ),
            fix(
                "dns-fix",
                "Reset DNS settings",
                "Return DNS to automatic (router-provided) servers.",
                true,
                &[Some("dns-recheck"), Some("gave-up")],
            ),
            check(
                "dns-recheck",
                "Re-check DNS",
                "Does name resolution work now?",
                "network.dns-resolves",
                &[Some("fixed"), Some("gave-up")],
            ),
            info(
                "fixed",
                "Connection looks healthy",
                "Adapter, link, address, and DNS all check out.",
                Outcome::Fixed,
            ),
            info(
                "gave-up",
                "Not fixed automatically",
                "The problem persists. Note which check failed and contact your network provider or administrator.",
                Outcome::NotFixed,
            ),
        ],
    },
    Flow {
        id: "sound-no-output",
        title: "Playing audio",
        category: "Hardware and Sound",
        description: "Diagnose missing sound output",
        steps: &[
            check(
                "device",
                "Check output device",
                "Is an audio output device present?",
                "audio.output-present",
                &[Some("muted"), Some("no-device")],
            ),
            info(
                "no-device",
                "No output device",
                "No audio output device was found. Check connections and Device Manager.",
                Outcome::NotFixed,
            ),
            check(
                "muted",
                "Check mute and volume",
                "Is output unmuted with volume above zero?",
                "audio.unmuted",
                &[Some("test-tone"), Some("unmute")],
            ),
            fix(
                "unmute",
                "Unmute and raise volume",
                "Unmute the output and set volume to 50%.",
                false,
                &[Some("test-tone"), Some("gave-up")],
            ),
            question(
                "test-tone",
                "Play a test tone",
                "Did you hear the test tone?",
                &["Yes, I heard it", "No sound"],
                &[Some("fixed"), Some("default-device")],
            ),
            question(
                "default-device",
                "Check default device",
                "Is the device you expect set as the default output?",
                &["Yes", "No, another device is default"],
                &[Some("gave-up"), Some("set-default")],
            ),
            fix(
                "set-default",
                "Set default output",
                "Make the expected device the default output.",
                false,
                &[Some("test-tone"), Some("gave-up")],
            ),
            info(
                "fixed",
                "Sound is working",
                "The test tone played through the default output.",
                Outcome::Fixed,
            ),
            info(
                "gave-up",
                "Not fixed automatically",
                "Sound still does not play. Try another output device or check the app's own volume.",
                Outcome::NotFixed,
            ),
        ],
    },
    Flow {
        id: "printer-not-printing",
        title: "Printer",
        category: "Hardware and Sound",
        description: "Diagnose a printer that will not print",
        steps: &[
            check(
                "present",
                "Check printer",
                "Is the printer installed and reachable?",
                "printer.reachable",
                &[Some("queue"), Some("unreachable")],
            ),
            info(
                "unreachable",
                "Printer unreachable",
                "The printer could not be reached. Check power, cable, and network.",
                Outcome::NotFixed,
            ),
            check(
                "queue",
                "Check print queue",
                "Is the queue free of stuck jobs?",
                "printer.queue-clear",
                &[Some("test-page"), Some("clear-queue")],
            ),
            fix(
                "clear-queue",
                "Clear stuck jobs",
                "Cancel stuck jobs in the queue (other jobs are kept).",
                false,
                &[Some("test-page"), Some("gave-up")],
            ),
            question(
                "test-page",
                "Print a test page",
                "Did the test page print correctly?",
                &["Yes", "No"],
                &[Some("fixed"), Some("gave-up")],
            ),
            info(
                "fixed",
                "Printer is working",
                "The test page printed correctly.",
                Outcome::Fixed,
            ),
            info(
                "gave-up",
                "Not fixed automatically",
                "Printing still fails. Check paper, ink/toner, and the printer's own display.",
                Outcome::NotFixed,
            ),
        ],
    },
    Flow {
        id: "app-wont-start",
        title: "Program compatibility",
        category: "Programs",
        description: "Diagnose an app that will not start",
        steps: &[
            check(
                "installed",
                "Check installation",
                "Is the app installed with all its files present?",
                "app.files-present",
                &[Some("running"), Some("reinstall")],
            ),
            fix(
                "reinstall",
                "Repair installation",
                "Repair or reinstall the app from its original source.",
                true,
                &[Some("running"), Some("gave-up")],
            ),
            check(
                "running",
                "Check for a stuck instance",
                "Is a previous instance still running in the background?",
                "app.instance-running",
                &[Some("close-instance"), Some("launch")],
            ),
            fix(
                "close-instance",
                "Close stuck instance",
                "End the stuck instance so a fresh one can start. Unsaved work in it may be lost.",
                false,
                &[Some("launch"), Some("gave-up")],
            ),
            question(
                "launch",
                "Try launching again",
                "Does the app start now?",
                &["Yes", "No"],
                &[Some("fixed"), Some("gave-up")],
            ),
            info(
                "fixed",
                "App starts",
                "The app launched successfully.",
                Outcome::Fixed,
            ),
            info(
                "gave-up",
                "Not fixed automatically",
                "The app still will not start. Check Event Viewer for its error and the publisher's support page.",
                Outcome::NotFixed,
            ),
        ],
    },
    Flow {
        id: "slow-pc",
        title: "Performance",
        category: "System and Security",
        description: "Diagnose a slow computer",
        steps: &[
            check(
                "disk-space",
                "Check free disk space",
                "Is at least 10% of the system drive free?",
                "storage.free-space-ok",
                &[Some("startup"), Some("cleanup")],
            ),
            fix(
                "cleanup",
                "Free up space",
                "Open storage cleanup to remove temporary files.",
                false,
                &[Some("startup"), Some("gave-up")],
            ),
            check(
                "startup",
                "Check startup load",
                "Are many apps set to start at sign-in?",
                "apps.startup-load-high",
                &[Some("trim-startup"), Some("updates")],
            ),
            fix(
                "trim-startup",
                "Trim startup apps",
                "Disable non-essential startup apps (reversible in Settings > Apps).",
                false,
                &[Some("updates"), Some("gave-up")],
            ),
            check(
                "updates",
                "Check pending restart",
                "Is a restart pending from updates?",
                "system.restart-pending",
                &[Some("restart"), Some("done")],
            ),
            info(
                "restart",
                "Restart to finish updates",
                "A restart is pending. Save your work and restart, then re-check performance.",
                Outcome::Inconclusive,
            ),
            info(
                "done",
                "No obvious cause found",
                "Disk space, startup load, and pending restarts look fine. Task Manager shows what is using CPU and memory right now.",
                Outcome::Inconclusive,
            ),
            info(
                "gave-up",
                "Not fixed automatically",
                "No changes were applied. You can run this troubleshooter again any time.",
                Outcome::NotFixed,
            ),
        ],
    },
];

pub fn flow(id: &str) -> Option<&'static Flow> {
    FLOWS.iter().find(|f| f.id == id)
}

pub fn flows_in_category(category: &str) -> Vec<&'static Flow> {
    FLOWS.iter().filter(|f| f.category == category).collect()
}

// ------------------------------------------------------------ settings

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TroubleshootSettings {
    /// Share diagnostic results with the publisher. Default off;
    /// Crabby has no telemetry, so this only gates a future
    /// explicit, user-initiated report.
    pub share_results: bool,
    pub history: Vec<SessionRecord>,
}

impl Default for TroubleshootSettings {
    fn default() -> Self {
        TroubleshootSettings {
            share_results: false,
            history: Vec::new(),
        }
    }
}

/// Whether `outcome` is reachable in `flow` (proof14: a
/// fixed slow-pc record in 1 step was accepted history for a
/// flow with no Fixed terminal).
fn outcome_reachable(flow: &Flow, outcome: Outcome) -> bool {
    flow.steps.iter().any(|s| {
        s.outcome == Some(outcome)
            || (outcome == Outcome::NeedsAdmin
                && matches!(
                    s.kind,
                    StepKind::Fix {
                        requires_admin: true
                    }
                ))
            || (outcome == Outcome::Inconclusive && s.branches.iter().any(|b| b.is_none()))
    })
}

impl TroubleshootSettings {
    pub fn record(&mut self, record: SessionRecord) {
        // Bounds are enforced on the way in, not just on
        // parse: unknown flow, out-of-range day, or a step
        // count no flow could produce is dropped.
        if flow(&record.flow_id).is_none_or(|f| !outcome_reachable(f, record.outcome))
            || !(0..=MAX_HISTORY_DAY).contains(&record.day)
            || record.steps_taken == 0
            || record.steps_taken > MAX_STEPS_PER_FLOW
        {
            return;
        }
        self.history.push(record);
        if self.history.len() > MAX_HISTORY {
            let excess = self.history.len() - MAX_HISTORY;
            self.history.drain(..excess);
        }
    }

    pub fn to_text(&self) -> String {
        let mut lines = vec![format!("troubleshoot.share_results={}", self.share_results)];
        for (i, r) in self.history.iter().enumerate() {
            lines.push(format!(
                "troubleshoot.history{i}={}:{}:{}:{}",
                r.flow_id,
                r.day,
                r.outcome.slug(),
                r.steps_taken
            ));
        }
        lines.join("\n")
    }

    /// Counted parse against an explicit `today` (days since
    /// epoch) so future-dated history is rejected
    /// deterministically: oversize is an error, an invalid
    /// boolean is counted (never silently false), and
    /// corrupt/unknown/out-of-bounds history lines are
    /// counted rather than silently dropped or accepted.
    pub fn from_text_counted_at(
        text: &str,
        today: i64,
    ) -> Result<(TroubleshootSettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(format!(
                "troubleshoot settings text is {} bytes (max {MAX_TEXT_BYTES})",
                text.len()
            ));
        }
        let mut s = TroubleshootSettings::default();
        let mut skipped = 0usize;
        let mut seen_share = false;
        let mut history: Vec<(usize, SessionRecord)> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                skipped += 1;
                continue;
            };
            if key == "troubleshoot.share_results" {
                // Duplicate scalar: first wins, later copies
                // counted (proof22) — a duplicated line must
                // not flip a privacy opt-in cleanly.
                if seen_share {
                    skipped += 1;
                    continue;
                }
                seen_share = true;
                match value.trim() {
                    "true" => s.share_results = true,
                    "false" => s.share_results = false,
                    _ => skipped += 1,
                }
            } else if let Some(idx) = key
                .strip_prefix("troubleshoot.history")
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|i| *i < MAX_HISTORY)
            {
                let parts: Vec<&str> = value.split(':').collect();
                let record = (|| {
                    if parts.len() != 4 {
                        return None;
                    }
                    let day: i64 = parts[1].parse().ok()?;
                    let steps: usize = parts[3].parse().ok()?;
                    let outcome = Outcome::from_slug(parts[2])?;
                    if flow(parts[0]).is_none_or(|f| !outcome_reachable(f, outcome))
                        || day < 0
                        || day > today.saturating_add(1)
                        || day > MAX_HISTORY_DAY
                        || steps == 0
                        || steps > MAX_STEPS_PER_FLOW
                    {
                        return None;
                    }
                    Some(SessionRecord {
                        flow_id: parts[0].to_string(),
                        day,
                        outcome,
                        steps_taken: steps,
                    })
                })();
                match record {
                    Some(r) if !history.iter().any(|(i, _)| *i == idx) => {
                        history.push((idx, r));
                    }
                    _ => skipped += 1,
                }
            } else {
                skipped += 1;
            }
        }
        history.sort_by_key(|(i, _)| *i);
        s.history = history.into_iter().map(|(_, r)| r).collect();
        Ok((s, skipped))
    }

    /// Counted parse using the system clock's today.
    pub fn from_text_counted(text: &str) -> Result<(TroubleshootSettings, usize), String> {
        let today = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_secs() / 86_400) as i64)
            .unwrap_or(0);
        Self::from_text_counted_at(text, today)
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> TroubleshootSettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_flows_validate() {
        assert_eq!(FLOWS.len(), 5);
        for f in FLOWS {
            assert_eq!(f.validate(), Vec::<String>::new(), "flow {}", f.id);
        }
    }

    #[test]
    fn validate_rows_bound_hostile_ids() {
        let hostile: &'static str = Box::leak("x\n\u{1b}".repeat(25_000).into_boxed_str());
        let step = Step {
            id: hostile,
            title: "t",
            detail: "d",
            kind: StepKind::Info,
            branches: &[],
            outcome: Some(Outcome::Fixed),
        };
        let steps: &'static [Step] = Box::leak(vec![step, step].into_boxed_slice());
        let flow = Flow {
            id: hostile,
            title: "t",
            category: "c",
            description: "d",
            steps,
        };
        let errs = flow.validate();
        assert!(
            errs.iter().any(|e| e.contains("duplicate step")),
            "{errs:?}"
        );
        for e in &errs {
            assert!(e.len() < 1_200, "row {} bytes", e.len());
            assert!(!e.contains('\u{1b}'), "{e:?}");
        }
    }

    #[test]
    fn session_walks_to_fixed_and_records() {
        let mut s = Session::start(flow("sound-no-output").unwrap());
        // device pass, muted pass, heard the tone, acknowledge.
        s.answer(0, "pass", false).unwrap();
        s.answer(0, "pass", false).unwrap();
        s.answer(0, "heard", false).unwrap();
        assert_eq!(s.current().map(|st| st.id), Some("fixed"));
        s.answer(0, "ok", false).unwrap();
        assert_eq!(s.outcome(), Some(Outcome::Fixed));
        let rec = s.record(20_000).unwrap();
        assert_eq!(rec.flow_id, "sound-no-output");
        assert_eq!(rec.steps_taken, 4);
        assert!(matches!(
            s.answer(0, "again", false),
            Err(SessionError::AlreadyDone)
        ));
    }

    #[test]
    fn admin_fix_without_confirmation_ends_needs_admin() {
        let mut s = Session::start(flow("network-no-connection").unwrap());
        s.answer(0, "pass", false).unwrap(); // adapter
        s.answer(0, "pass", false).unwrap(); // link
        s.answer(1, "fail", false).unwrap(); // address -> renew fix
        assert_eq!(s.current().map(|st| st.id), Some("renew"));
        s.answer(0, "apply", false).unwrap(); // no admin confirmed
        assert_eq!(s.outcome(), Some(Outcome::NeedsAdmin));

        // With confirmation the same path continues.
        let mut s = Session::start(flow("network-no-connection").unwrap());
        s.answer(0, "pass", false).unwrap();
        s.answer(0, "pass", false).unwrap();
        s.answer(1, "fail", false).unwrap();
        s.answer(0, "apply", true).unwrap();
        assert_eq!(s.current().map(|st| st.id), Some("address-recheck"));
    }

    #[test]
    fn wrong_answer_index_refused() {
        let mut s = Session::start(flow("printer-not-printing").unwrap());
        assert!(matches!(
            s.answer(7, "bogus", false),
            Err(SessionError::WrongAnswerCount { .. })
        ));
        assert_eq!(s.current().map(|st| st.id), Some("present"));
    }

    #[test]
    fn settings_text_round_trip() {
        let mut s = TroubleshootSettings::default();
        s.record(SessionRecord {
            flow_id: "slow-pc".into(),
            day: 20_000,
            outcome: Outcome::Inconclusive,
            steps_taken: 3,
        });
        assert_eq!(TroubleshootSettings::from_text(&s.to_text()), s);
        assert!(!TroubleshootSettings::default().share_results);
    }
}

// ------------------------------------------------------------ native rows

impl TroubleshootSettings {
    /// Native Settings rows. The share-results id matches the
    /// serialized text key; each guided flow renders as an info
    /// row (starting one is an integrator session, and a flow
    /// never claims a fix it did not apply).
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let mut rows = vec![
            row_toggle(
                "troubleshoot.share_results",
                "Share diagnostic results",
                "Off by default; Crabby has no telemetry, so this only gates a future explicit, user-initiated report",
                self.share_results,
            ),
            row_info(
                "troubleshoot.history_count",
                "Past sessions",
                "Troubleshooting sessions and their honest outcomes",
                format!("{} sessions", self.history.len()),
            ),
        ];
        for flow in FLOWS {
            rows.push(row_info(
                &format!("troubleshoot.flow.{}", flow.id),
                flow.title,
                flow.description,
                flow.category.to_string(),
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_list_every_flow() {
        let rows = TroubleshootSettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "troubleshoot.share_results"));
        assert_eq!(
            rows.iter()
                .filter(|r| r.id.starts_with("troubleshoot.flow."))
                .count(),
            FLOWS.len()
        );
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn counted_parse_bounds_and_garbage_bool() {
        let today = 20_000;
        let text = "troubleshoot.share_results=banana\n\
                    troubleshoot.history0=slow-pc:20000:inconclusive:3\n\
                    troubleshoot.history1=slow-pc:99999:inconclusive:3\n\
                    troubleshoot.history2=slow-pc:19999:inconclusive:9999\n\
                    troubleshoot.history3=slow-pc:19999:inconclusive:0\n\
                    troubleshoot.history4=no-such-flow:19999:fixed:1\n\
                    unknown.key=1\n";
        let (s, skipped) = TroubleshootSettings::from_text_counted_at(text, today).unwrap();
        assert!(!s.share_results, "default kept");
        assert_eq!(s.history.len(), 1, "only the valid record survives");
        assert_eq!(skipped, 6);
        assert!(TroubleshootSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }

    #[test]
    fn record_enforces_bounds() {
        let mut s = TroubleshootSettings::default();
        s.record(SessionRecord {
            flow_id: "slow-pc".into(),
            day: -1,
            outcome: Outcome::Fixed,
            steps_taken: 1,
        });
        s.record(SessionRecord {
            flow_id: "slow-pc".into(),
            day: 20_000,
            outcome: Outcome::Fixed,
            steps_taken: MAX_STEPS_PER_FLOW + 1,
        });
        assert!(s.history.is_empty());
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_impossible_history_outcome_counted_corrupt() {
        let (s, skipped) = TroubleshootSettings::from_text_counted_at(
            "troubleshoot.history0=slow-pc:20000:fixed:1\n",
            20_000,
        )
        .unwrap();
        assert!(
            s.history.is_empty() && skipped >= 1,
            "{s:?} skipped={skipped}"
        );
        let mut s2 = TroubleshootSettings::default();
        s2.record(SessionRecord {
            flow_id: "slow-pc".into(),
            day: 20_000,
            outcome: Outcome::Fixed,
            steps_taken: 1,
        });
        assert!(
            s2.history.is_empty(),
            "record() accepted impossible outcome"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_duplicate_share_results_first_wins_counted() {
        let (s, skipped) = TroubleshootSettings::from_text_counted_at(
            "troubleshoot.share_results=true\ntroubleshoot.share_results=false\n",
            20_000,
        )
        .unwrap();
        assert!(s.share_results);
        assert_eq!(skipped, 1);
    }
}

// ---------- scope: catalog digest, history digest, flow ranking ----------

fn bounded_id(text: &str) -> String {
    text.chars().take(64).collect()
}

/// Shape of the built-in flow catalog, for a settings header:
/// how many flows, how much of each step kind, and how many
/// fixes would need an administrator. Derived from [`FLOWS`]
/// only; no flow text is echoed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowCatalogDigest {
    pub flows: usize,
    pub categories: usize,
    pub steps: usize,
    pub checks: usize,
    pub questions: usize,
    pub fixes: usize,
    pub admin_fixes: usize,
    pub info_steps: usize,
    /// Longest flow, in steps (bounded by MAX_STEPS_PER_FLOW
    /// for any flow that validates).
    pub longest_flow_steps: usize,
    pub headline: String,
}

pub fn flow_catalog_digest() -> FlowCatalogDigest {
    let mut d = FlowCatalogDigest {
        flows: FLOWS.len(),
        ..Default::default()
    };
    let mut categories: Vec<&str> = Vec::new();
    for flow in FLOWS.iter().take(256) {
        if !categories.contains(&flow.category) && categories.len() < 64 {
            categories.push(flow.category);
        }
        d.longest_flow_steps = d.longest_flow_steps.max(flow.steps.len());
        for step in flow.steps.iter().take(MAX_STEPS_PER_FLOW) {
            d.steps += 1;
            match step.kind {
                StepKind::Check { .. } => d.checks += 1,
                StepKind::Question { .. } => d.questions += 1,
                StepKind::Fix { requires_admin } => {
                    d.fixes += 1;
                    if requires_admin {
                        d.admin_fixes += 1;
                    }
                }
                StepKind::Info => d.info_steps += 1,
            }
        }
    }
    d.categories = categories.len();
    d.headline = format!(
        "{} guided troubleshooter(s) in {} categor{}; {} fix(es), {} needing an administrator",
        d.flows,
        d.categories,
        if d.categories == 1 { "y" } else { "ies" },
        d.fixes,
        d.admin_fixes
    );
    d
}

/// What past sessions say, relative to an explicit `today`
/// (days since epoch): outcome mix, recency, and whether
/// anything is still unresolved. Only the first
/// [`MAX_HISTORY`] records count; unknown flows and
/// future-dated records are reported as ignored, never
/// folded into the outcome mix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TroubleshootHistoryDigest {
    pub sessions: usize,
    pub ignored: usize,
    pub fixed: usize,
    pub not_fixed: usize,
    pub needs_admin: usize,
    pub inconclusive: usize,
    pub total_steps: usize,
    /// Days since the most recent counted session.
    pub days_since_last: Option<i64>,
    /// Bounded id of the most recent unresolved flow
    /// (not-fixed / needs-admin / inconclusive), if any.
    pub last_unresolved_flow: Option<String>,
    pub headline: String,
}

pub fn troubleshoot_history_digest(
    settings: &TroubleshootSettings,
    today: i64,
) -> TroubleshootHistoryDigest {
    let mut d = TroubleshootHistoryDigest::default();
    let mut last_day: Option<i64> = None;
    let mut last_unresolved: Option<(i64, usize, String)> = None;
    for (pos, record) in settings.history.iter().take(MAX_HISTORY).enumerate() {
        if flow(&record.flow_id).is_none()
            || !(0..=MAX_HISTORY_DAY).contains(&record.day)
            || record.day > today
            || record.steps_taken == 0
            || record.steps_taken > MAX_STEPS_PER_FLOW
        {
            d.ignored += 1;
            continue;
        }
        d.sessions += 1;
        d.total_steps = d.total_steps.saturating_add(record.steps_taken);
        match record.outcome {
            Outcome::Fixed => d.fixed += 1,
            Outcome::NotFixed => d.not_fixed += 1,
            Outcome::NeedsAdmin => d.needs_admin += 1,
            Outcome::Inconclusive => d.inconclusive += 1,
        }
        last_day = Some(last_day.map_or(record.day, |day| day.max(record.day)));
        if record.outcome != Outcome::Fixed {
            let candidate = (record.day, pos, bounded_id(&record.flow_id));
            let newer = match &last_unresolved {
                None => true,
                Some((day, at, _)) => {
                    candidate.0 > *day || (candidate.0 == *day && candidate.1 > *at)
                }
            };
            if newer {
                last_unresolved = Some(candidate);
            }
        }
    }
    d.ignored += settings.history.len().saturating_sub(MAX_HISTORY);
    d.days_since_last = last_day.map(|day| today.saturating_sub(day).max(0));
    d.last_unresolved_flow = last_unresolved.map(|(_, _, id)| id);
    d.headline = if d.sessions == 0 {
        "No troubleshooting sessions yet".to_string()
    } else if d.needs_admin > 0 {
        format!(
            "{} session(s); {} waiting on an administrator",
            d.sessions, d.needs_admin
        )
    } else if d.not_fixed + d.inconclusive > 0 {
        format!(
            "{} session(s); {} unresolved",
            d.sessions,
            d.not_fixed + d.inconclusive
        )
    } else {
        format!("{} session(s), all fixed", d.sessions)
    };
    d
}

/// One ranked suggestion for "what to run next".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowSuggestion {
    pub flow_id: String,
    pub title: String,
    pub category: String,
    pub score: u32,
    pub reason: &'static str,
}

/// Rank flows against a typed symptom and past history:
/// title/category/description matches first, a recently
/// unresolved flow boosted (it is probably still broken),
/// a flow fixed very recently demoted. Deterministic;
/// the query is bounded and never echoed back.
pub fn rank_flow_suggestions(
    settings: &TroubleshootSettings,
    query: &str,
    today: i64,
    limit: usize,
) -> Vec<FlowSuggestion> {
    let needle: String = query
        .trim()
        .chars()
        .take(128)
        .collect::<String>()
        .to_lowercase();
    let terms: Vec<&str> = needle.split_whitespace().take(8).collect();
    let mut out: Vec<FlowSuggestion> = Vec::new();
    for flow in FLOWS.iter().take(256) {
        let mut score: u32 = 0;
        let mut reason = "Matches your description";
        if terms.is_empty() {
            score = 10;
            reason = "Guided troubleshooter";
        } else {
            let title = flow.title.to_lowercase();
            let category = flow.category.to_lowercase();
            let description = flow.description.to_lowercase();
            for term in &terms {
                if title.contains(term) {
                    score += 40;
                } else if category.contains(term) {
                    score += 25;
                } else if description.contains(term) || flow.id.contains(term) {
                    score += 15;
                }
            }
            if score == 0 {
                continue;
            }
        }
        // Latest counted record for this flow adjusts the rank.
        let latest = settings
            .history
            .iter()
            .take(MAX_HISTORY)
            .filter(|r| r.flow_id == flow.id && (0..=today).contains(&r.day))
            .max_by_key(|r| r.day);
        if let Some(record) = latest {
            let age = today.saturating_sub(record.day);
            if record.outcome != Outcome::Fixed && age <= 30 {
                score += 30;
                reason = "Still unresolved from a recent session";
            } else if record.outcome == Outcome::Fixed && age <= 7 {
                score = score.saturating_sub(20);
                reason = "Fixed recently; run again only if it returned";
            }
        }
        out.push(FlowSuggestion {
            flow_id: bounded_id(flow.id),
            title: flow.title.chars().take(128).collect(),
            category: flow.category.chars().take(64).collect(),
            score,
            reason,
        });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(a.flow_id.cmp(&b.flow_id)));
    out.truncate(limit.min(32));
    out
}

/// Where a live session stands, for a progress header.
/// Distinct steps visited over the flow's step count; a
/// forged transcript cannot inflate it past the flow size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionProgress {
    pub flow_id: String,
    pub answers_given: usize,
    pub distinct_steps_visited: usize,
    pub flow_steps: usize,
    pub done: bool,
    pub outcome: Option<Outcome>,
    pub headline: String,
}

pub fn session_progress(session: &Session) -> SessionProgress {
    let mut visited: Vec<&str> = Vec::new();
    for entry in session.transcript.iter().take(MAX_STEPS_PER_FLOW * 4) {
        if session.flow.step(&entry.step_id).is_some()
            && !visited.contains(&entry.step_id.as_str())
            && visited.len() < MAX_STEPS_PER_FLOW
        {
            visited.push(&entry.step_id);
        }
    }
    let outcome = session.outcome();
    let headline = match (outcome, session.current()) {
        (Some(o), _) => format!("{}: {}", session.flow.title, o.label()),
        (None, Some(_step)) => format!(
            "{}: step {} of at most {}",
            session.flow.title,
            visited
                .len()
                .saturating_add(1)
                .min(session.flow.steps.len()),
            session.flow.steps.len()
        ),
        (None, None) => format!("{}: in progress", session.flow.title),
    };
    SessionProgress {
        flow_id: bounded_id(session.flow.id),
        answers_given: session.transcript.len().min(MAX_STEPS_PER_FLOW * 4),
        distinct_steps_visited: visited.len(),
        flow_steps: session.flow.steps.len(),
        done: outcome.is_some(),
        outcome,
        headline: headline.chars().take(256).collect(),
    }
}

#[cfg(test)]
mod sst_scope_tests {
    use super::*;

    fn record(flow_id: &str, day: i64, outcome: Outcome) -> SessionRecord {
        SessionRecord {
            flow_id: flow_id.into(),
            day,
            outcome,
            steps_taken: 3,
        }
    }

    #[test]
    fn sst_catalog_digest_matches_flows() {
        let d = flow_catalog_digest();
        assert_eq!(d.flows, FLOWS.len());
        assert!(d.categories >= 1 && d.categories <= d.flows);
        assert_eq!(d.steps, d.checks + d.questions + d.fixes + d.info_steps);
        assert!(d.admin_fixes <= d.fixes);
        assert!(d.longest_flow_steps <= MAX_STEPS_PER_FLOW);
        assert!(d.headline.contains("guided troubleshooter"));
    }

    #[test]
    fn sst_history_digest_outcomes_and_ignored() {
        let mut s = TroubleshootSettings::default();
        s.history = vec![
            record("sound-no-output", 19_990, Outcome::Fixed),
            record("network-no-connection", 19_995, Outcome::NeedsAdmin),
            record("no-such-flow", 19_999, Outcome::Fixed),
            record("slow-pc", 20_001, Outcome::Inconclusive),
        ];
        let d = troubleshoot_history_digest(&s, 20_000);
        assert_eq!(d.sessions, 2);
        assert_eq!(d.ignored, 2);
        assert_eq!(d.fixed, 1);
        assert_eq!(d.needs_admin, 1);
        assert_eq!(d.days_since_last, Some(5));
        assert_eq!(
            d.last_unresolved_flow.as_deref(),
            Some("network-no-connection")
        );
        assert!(d.headline.contains("administrator"));
        let empty = troubleshoot_history_digest(&TroubleshootSettings::default(), 20_000);
        assert_eq!(empty.days_since_last, None);
    }

    #[test]
    fn sst_flow_suggestions_rank_unresolved_first() {
        let mut s = TroubleshootSettings::default();
        s.history = vec![record("network-no-connection", 19_999, Outcome::NotFixed)];
        let out = rank_flow_suggestions(&s, "internet connection", 20_000, 5);
        assert!(!out.is_empty());
        assert_eq!(out[0].flow_id, "network-no-connection");
        assert!(out[0].reason.contains("unresolved"));
        assert!(rank_flow_suggestions(&s, "zzzzqqqq", 20_000, 5).is_empty());
        assert!(rank_flow_suggestions(&s, "", 20_000, 0).is_empty());
        let all = rank_flow_suggestions(&s, "", 20_000, 100);
        assert_eq!(all.len(), FLOWS.len());
    }

    #[test]
    fn sst_session_progress_tracks_and_finishes() {
        let mut session = Session::start(flow("sound-no-output").unwrap());
        let start = session_progress(&session);
        assert!(!start.done);
        assert_eq!(start.answers_given, 0);
        session.answer(0, "pass", false).unwrap();
        let mid = session_progress(&session);
        assert_eq!(mid.answers_given, 1);
        assert_eq!(mid.distinct_steps_visited, 1);
        session.answer(0, "pass", false).unwrap();
        session.answer(0, "heard", false).unwrap();
        session.answer(0, "ok", false).unwrap();
        let done = session_progress(&session);
        assert!(done.done);
        assert_eq!(done.outcome, Some(Outcome::Fixed));
        assert!(done.headline.contains("Fixed"));
    }
}
