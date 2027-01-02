//! Idle actuators: turn the idle watcher's `IdleAction`
//! requests into concrete argv plans, and run those plans
//! through a small executor seam.
//!
//! `idle_watcher` only *requests* actions; this module is the
//! layer that would carry them out: `xset dpms force off` for
//! X11 display blanking, `loginctl lock-session` for locking,
//! and `systemctl suspend` / `systemctl hibernate` for sleep
//! states. Planning is pure (argv vectors only, never shell
//! strings) so the shell loop can inspect, log, or refuse a
//! plan before anything runs; execution goes through
//! [`ActuatorExecutor`] so tests substitute a fake and never
//! touch a real session.
//!
//! Batch rules ([`plan_batch`], re-enforced by
//! [`execute_batch`] so a hand-built batch cannot bypass
//! them): duplicates are dropped, plans come out in
//! `IdleAction` declaration order (display, lock, sleep,
//! hibernate — so locking always precedes a suspend),
//! display-off is coalesced away when a suspend is in the
//! same batch, and hibernate supersedes sleep.
//! Coalescing only drops an action in favour of a plan that
//! actually succeeded: if hibernate is refused (unavailable),
//! a sleep request in the same batch is kept as the fallback.
//! Fail-closed locking: if locking was requested but could not
//! be planned, sleep/hibernate plans are refused rather than
//! suspending an unlocked session, and [`execute_batch`]
//! likewise never attempts a suspend after a lock failure.
//! A display-off failure, by contrast, does not block locking.
//!
//! Honest limits: this module is not wired into the shell
//! session loop yet, and there is no live-session proof that
//! any of these commands blanks, locks, or suspends a running
//! Crabby session — the tests exercise planning, coalescing,
//! ordering, and the executor against harmless binaries
//! (`/bin/true`, `/bin/false`, …) only, never real
//! `systemctl`/`loginctl`/`xset` runs. Wayland display-off is
//! refused outright: there is no universal CLI for it, and
//! inventing one (e.g. pretending `wlr-randr` works on every
//! compositor) would be a false claim; compositor-protocol
//! blanking (output-power management) is still owed.
//! `loginctl lock-session` only asks logind to signal the
//! session's lock handler — if nothing is listening, it can
//! exit 0 without anything visibly locking. Hibernate
//! availability is the caller's probe to make
//! ([`ActuatorOptions::hibernate_available`] defaults to
//! `false`); this module does not read `/sys/power/state`.
//! Tool presence (`xset`, `loginctl`, `systemctl`) and polkit
//! authorisation are not probed at plan time either: a missing
//! binary or a denied authorisation surfaces as an executor
//! error. The executor timeout kills the client process only;
//! logind may still act on a request it already received.

use crate::idle_watcher::IdleAction;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Longest accepted logind session id, in bytes.
const MAX_SESSION_ID_LEN: usize = 64;
/// Longest accepted X11 display name, in bytes.
const MAX_DISPLAY_LEN: usize = 128;
/// Bytes of child stderr kept for an error message; the rest
/// is drained and discarded so a chatty child cannot block on
/// a full pipe or flood the log.
const MAX_STDERR_BYTES: usize = 512;
/// Largest executor timeout accepted, in seconds. Actuator
/// clients are expected to return promptly (a suspend client
/// blocks across the suspend itself, but the monotonic clock
/// pauses with the machine); an unbounded wait is refused
/// rather than honoured.
const MAX_TIMEOUT_SECS: u64 = 3600;

/// What kind of session the actuators would run against.
///
/// This only decides which plans are honest to offer:
/// display-off needs a real X11 display, locking needs a
/// logind session, and sleep/hibernate are system actions
/// that do not depend on the session type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// X11 session: `xset` can blank the display.
    X11,
    /// Wayland session: no universal display-off CLI exists.
    Wayland,
    /// A logind session with no graphical display (tty /
    /// console): locking and suspend are meaningful,
    /// display-off is not.
    LogindOnly,
    /// Nothing established a session type. Locking and
    /// display-off are refused; system sleep/hibernate plans
    /// are still offered.
    Unknown,
}

/// Detect the session kind from environment values, purely:
/// the caller passes `XDG_SESSION_TYPE`, `WAYLAND_DISPLAY`,
/// and `DISPLAY` (or test fixtures) and this never reads the
/// process environment itself.
///
/// Precedence, most concrete first: a recognised graphical
/// `XDG_SESSION_TYPE` (`x11` / `wayland`, case-insensitive)
/// wins; then a non-empty `WAYLAND_DISPLAY` (checked before
/// `DISPLAY` because XWayland sets both); then a non-empty
/// `DISPLAY`; then `tty` / `console` session types, which are
/// logind sessions without a display. Empty or whitespace-only
/// values count as absent, and anything else — including
/// logind's own `unspecified` — is [`SessionKind::Unknown`]
/// rather than a guess.
pub fn detect_session_kind(
    xdg_session_type: Option<&str>,
    wayland_display: Option<&str>,
    display: Option<&str>,
) -> SessionKind {
    let session_type = xdg_session_type
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(kind) = session_type.and_then(|value| {
        if value.eq_ignore_ascii_case("wayland") {
            Some(SessionKind::Wayland)
        } else if value.eq_ignore_ascii_case("x11") {
            Some(SessionKind::X11)
        } else {
            None
        }
    }) {
        return kind;
    }
    if wayland_display.is_some_and(|value| !value.trim().is_empty()) {
        return SessionKind::Wayland;
    }
    if display.is_some_and(|value| !value.trim().is_empty()) {
        return SessionKind::X11;
    }
    match session_type {
        Some(value)
            if value.eq_ignore_ascii_case("tty") || value.eq_ignore_ascii_case("console") =>
        {
            SessionKind::LogindOnly
        }
        _ => SessionKind::Unknown,
    }
}

/// [`detect_session_kind`] over the process environment.
/// This is the only function here that reads `std::env`.
pub fn detect_session_kind_from_env() -> SessionKind {
    detect_session_kind(
        std::env::var("XDG_SESSION_TYPE").ok().as_deref(),
        std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
        std::env::var("DISPLAY").ok().as_deref(),
    )
}

/// Caller-supplied facts the planner cannot establish itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActuatorOptions {
    /// Whether hibernation is available on this machine, as
    /// probed by the caller (swap, `/sys/power/state`, …).
    /// Defaults to `false`: hibernate plans are refused until
    /// a caller affirmatively establishes availability.
    pub hibernate_available: bool,
    /// Explicit logind session id to lock. `None` locks the
    /// caller's own session (`loginctl lock-session` with no
    /// argument). An explicit id also establishes a lock
    /// target for an otherwise [`SessionKind::Unknown`]
    /// session. Validated only when planning a lock.
    pub session_id: Option<String>,
    /// Explicit X11 display name for `xset -display`.
    /// `None` lets `xset` use its own `DISPLAY` handling.
    /// Validated only when planning display-off.
    pub display: Option<String>,
}

/// One planned actuator invocation: an argv vector (never a
/// shell string) plus a human-readable description for logs
/// and confirmation surfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActuatorPlan {
    pub action: IdleAction,
    pub argv: Vec<String>,
    pub description: String,
}

impl ActuatorPlan {
    fn new(action: IdleAction, argv: &[&str], description: &str) -> ActuatorPlan {
        ActuatorPlan {
            action,
            argv: argv.iter().map(|arg| (*arg).to_string()).collect(),
            description: description.to_string(),
        }
    }
}

/// Validate a caller-supplied logind session id. Session ids
/// are short tokens (`3`, `c1`); anything that could be read
/// as a flag, a path, or shell syntax is refused even though
/// argv execution would not interpret it — a value that looks
/// like an option is a caller bug worth surfacing, not
/// passing through.
fn validate_session_id(session_id: &str) -> Result<(), String> {
    if session_id.is_empty() {
        return Err("session id is empty".to_string());
    }
    if session_id.len() > MAX_SESSION_ID_LEN {
        return Err(format!(
            "session id is longer than {MAX_SESSION_ID_LEN} bytes"
        ));
    }
    if session_id.starts_with('-') {
        return Err(format!(
            "session id {session_id:?} starts with '-', refusing to pass it as an argument",
            session_id = crate::core::bounded_echo(&session_id)
        ));
    }
    if !session_id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "session id {session_id:?} contains characters outside [A-Za-z0-9_-]",
            session_id = crate::core::bounded_echo(&session_id)
        ));
    }
    Ok(())
}

/// Validate a caller-supplied X11 display name (`:0`,
/// `:10.0`, `host.example:0`, `unix/:0`). The part after the
/// last `:` must be a display number with an optional screen
/// number; flag-like or shell-like values are refused for the
/// same reason as in [`validate_session_id`].
fn validate_display(display: &str) -> Result<(), String> {
    if display.is_empty() {
        return Err("display name is empty".to_string());
    }
    if display.len() > MAX_DISPLAY_LEN {
        return Err(format!(
            "display name is longer than {MAX_DISPLAY_LEN} bytes"
        ));
    }
    if display.starts_with('-') {
        return Err(format!(
            "display name {display:?} starts with '-', refusing to pass it as an argument",
            display = crate::core::bounded_echo(&display)
        ));
    }
    if !display
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | ':'))
    {
        return Err(format!(
            "display name {display:?} contains characters outside [A-Za-z0-9._/:-]",
            display = crate::core::bounded_echo(&display)
        ));
    }
    let Some((_, number)) = display.rsplit_once(':') else {
        return Err(format!(
            "display name {display:?} has no ':' display number",
            display = crate::core::bounded_echo(&display)
        ));
    };
    let (display_number, screen_number) = match number.split_once('.') {
        Some((display_number, screen_number)) => (display_number, Some(screen_number)),
        None => (number, None),
    };
    let digits = |value: &str| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    if !digits(display_number) || screen_number.is_some_and(|screen| !digits(screen)) {
        return Err(format!(
            "display name {display:?} does not end in a numeric display[.screen] number",
            display = crate::core::bounded_echo(&display)
        ));
    }
    Ok(())
}

/// Plan one idle action for a session kind.
///
/// Refusals are honest, not fallback guesses: Wayland,
/// logind-only, and unknown sessions get no display-off plan
/// (see the module docs), an unknown session with no explicit
/// session id gets no lock plan, and hibernate is refused
/// while [`ActuatorOptions::hibernate_available`] is `false`.
/// Sleep and hibernate are system actions, so they are
/// planned for every session kind, including `Unknown`.
pub fn plan(
    action: IdleAction,
    session: SessionKind,
    opts: &ActuatorOptions,
) -> Result<ActuatorPlan, String> {
    match action {
        IdleAction::DisplayOff => plan_display_off(session, opts),
        IdleAction::Lock => plan_lock(session, opts),
        IdleAction::SleepRequest => Ok(ActuatorPlan::new(
            action,
            &["systemctl", "suspend"],
            "Suspend the system via systemctl",
        )),
        IdleAction::HibernateRequest => {
            if !opts.hibernate_available {
                return Err("hibernate is not established as available on this machine \
                     (caller probe owed); refusing to plan systemctl hibernate"
                    .to_string());
            }
            Ok(ActuatorPlan::new(
                action,
                &["systemctl", "hibernate"],
                "Hibernate the system via systemctl",
            ))
        }
    }
}

fn plan_display_off(session: SessionKind, opts: &ActuatorOptions) -> Result<ActuatorPlan, String> {
    match session {
        SessionKind::X11 => {
            let mut argv = vec!["xset".to_string()];
            if let Some(display) = &opts.display {
                validate_display(display)?;
                argv.push("-display".to_string());
                argv.push(display.clone());
            }
            argv.extend(
                ["dpms", "force", "off"]
                    .iter()
                    .map(|arg| (*arg).to_string()),
            );
            Ok(ActuatorPlan {
                action: IdleAction::DisplayOff,
                argv,
                description: "Blank the X11 display via xset DPMS".to_string(),
            })
        }
        SessionKind::Wayland => Err(
            "Wayland display-off has no universal CLI; compositor-protocol \
             blanking is owed, refusing to invent a command"
                .to_string(),
        ),
        SessionKind::LogindOnly => {
            Err("logind-only session has no graphical display to blank".to_string())
        }
        SessionKind::Unknown => {
            Err("session kind is unknown; refusing to guess a display-off command".to_string())
        }
    }
}

fn plan_lock(session: SessionKind, opts: &ActuatorOptions) -> Result<ActuatorPlan, String> {
    if session == SessionKind::Unknown && opts.session_id.is_none() {
        return Err(
            "session kind is unknown and no explicit session id was given; \
             refusing to guess which session to lock"
                .to_string(),
        );
    }
    let mut argv = vec!["loginctl".to_string(), "lock-session".to_string()];
    if let Some(session_id) = &opts.session_id {
        validate_session_id(session_id)?;
        argv.push(session_id.clone());
    }
    Ok(ActuatorPlan {
        action: IdleAction::Lock,
        argv,
        description: "Lock the session via loginctl".to_string(),
    })
}

/// The outcome of planning a batch: executable plans in
/// `IdleAction` declaration order, per-action refusals, and
/// actions dropped by coalescing with the reason each was
/// dropped. Refusals and coalescing notes are also in
/// declaration order, so a batch outcome is deterministic
/// regardless of input order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BatchPlan {
    pub plans: Vec<ActuatorPlan>,
    pub refusals: Vec<(IdleAction, String)>,
    pub coalesced: Vec<(IdleAction, String)>,
}

/// Plan a batch of idle actions under the coalescing rules
/// in the module docs: dedupe, lock before suspend,
/// display-off dropped when a suspend is planned, hibernate
/// superseding sleep, and no suspend plan at all when a
/// requested lock could not be planned.
pub fn plan_batch(
    actions: &[IdleAction],
    session: SessionKind,
    opts: &ActuatorOptions,
) -> BatchPlan {
    let mut batch = BatchPlan::default();

    // Dedupe first; every extra occurrence is noted.
    let mut unique: Vec<IdleAction> = Vec::new();
    for action in actions {
        if unique.contains(action) {
            batch.coalesced.push((
                *action,
                "duplicate request in the same batch, dropped".to_string(),
            ));
        } else {
            unique.push(*action);
        }
    }
    let requested = |action: IdleAction| unique.contains(&action);

    // Plan the suspend pair first: whether a suspend plan
    // exists decides display-off coalescing, and hibernate
    // only supersedes sleep when hibernate itself planned.
    let mut sleep_plan: Option<ActuatorPlan> = None;
    let mut hibernate_plan: Option<ActuatorPlan> = None;
    if requested(IdleAction::HibernateRequest) {
        match plan(IdleAction::HibernateRequest, session, opts) {
            Ok(planned) => hibernate_plan = Some(planned),
            Err(reason) => batch.refusals.push((IdleAction::HibernateRequest, reason)),
        }
    }
    if requested(IdleAction::SleepRequest) {
        if hibernate_plan.is_some() {
            batch.coalesced.push((
                IdleAction::SleepRequest,
                "hibernate in the same batch supersedes sleep, dropped".to_string(),
            ));
        } else {
            match plan(IdleAction::SleepRequest, session, opts) {
                Ok(planned) => sleep_plan = Some(planned),
                Err(reason) => batch.refusals.push((IdleAction::SleepRequest, reason)),
            }
        }
    }
    let suspend_planned = sleep_plan.is_some() || hibernate_plan.is_some();

    // Lock next: its outcome gates the suspend plans.
    let mut lock_plan: Option<ActuatorPlan> = None;
    let mut lock_refused = false;
    if requested(IdleAction::Lock) {
        match plan(IdleAction::Lock, session, opts) {
            Ok(planned) => lock_plan = Some(planned),
            Err(reason) => {
                lock_refused = true;
                batch.refusals.push((IdleAction::Lock, reason));
            }
        }
    }
    if lock_refused && suspend_planned {
        // Fail closed: never suspend a session we were asked
        // to lock but could not plan a lock for.
        for (action, planned) in [
            (IdleAction::SleepRequest, sleep_plan.take()),
            (IdleAction::HibernateRequest, hibernate_plan.take()),
        ] {
            if planned.is_some() {
                batch.refusals.push((
                    action,
                    "lock was requested but could not be planned; \
                     refusing to suspend an unlocked session"
                        .to_string(),
                ));
            }
        }
    }
    let suspend_planned = sleep_plan.is_some() || hibernate_plan.is_some();

    // Display-off last: dropped (not refused, even on
    // Wayland) when a suspend in this batch makes blanking
    // moot.
    let mut display_plan: Option<ActuatorPlan> = None;
    if requested(IdleAction::DisplayOff) {
        if suspend_planned {
            batch.coalesced.push((
                IdleAction::DisplayOff,
                "suspend in the same batch makes display-off moot, dropped".to_string(),
            ));
        } else {
            match plan(IdleAction::DisplayOff, session, opts) {
                Ok(planned) => display_plan = Some(planned),
                Err(reason) => batch.refusals.push((IdleAction::DisplayOff, reason)),
            }
        }
    }

    // Assemble in declaration order: display, lock, sleep,
    // hibernate. At most one of sleep/hibernate survives.
    batch.plans = [display_plan, lock_plan, sleep_plan, hibernate_plan]
        .into_iter()
        .flatten()
        .collect();
    batch.refusals.sort_by_key(|(action, _)| *action);
    batch.coalesced.sort_by_key(|(action, _)| *action);
    batch
}

/// The executor seam: run one planned argv, or explain why
/// not. Implementations must not reinterpret the argv through
/// a shell.
pub trait ActuatorExecutor {
    fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String>;
}

/// Real executor: spawns `argv[0]` with `argv[1..]` directly
/// (no shell), waits up to `timeout_secs`, kills the child on
/// timeout, and reports a bounded, sanitised slice of stderr
/// on failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandExecutor {
    pub timeout_secs: u64,
}

impl CommandExecutor {
    pub fn new(timeout_secs: u64) -> CommandExecutor {
        CommandExecutor { timeout_secs }
    }
}

impl Default for CommandExecutor {
    /// 15 seconds: generous for `xset`/`loginctl`, and a
    /// suspend client's wait across the suspend itself does
    /// not consume monotonic time while the machine sleeps.
    fn default() -> CommandExecutor {
        CommandExecutor::new(15)
    }
}

/// Drain a child's stderr on a side thread, keeping only the
/// first [`MAX_STDERR_BYTES`] bytes in shared state. Draining
/// continues past the cap so the child never blocks on a full
/// pipe. The shared state (not a join) is how the executor
/// collects: a grandchild inheriting stderr keeps the pipe
/// open after the child exits, and joining would hang the
/// executor past its timeout.
type StderrState = std::sync::Arc<std::sync::Mutex<(String, bool)>>;
fn drain_stderr(
    mut stderr: std::process::ChildStderr,
) -> std::io::Result<(StderrState, std::sync::mpsc::Receiver<()>)> {
    let state: StderrState = std::sync::Arc::new(std::sync::Mutex::new((String::new(), false)));
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let thread_state = std::sync::Arc::clone(&state);
    std::thread::Builder::new()
        .name("idle-actuator-stderr".to_string())
        .spawn(move || {
            let mut kept: Vec<u8> = Vec::new();
            let mut truncated = false;
            let mut buffer = [0u8; 1024];
            loop {
                match stderr.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        let room = MAX_STDERR_BYTES.saturating_sub(kept.len());
                        if read > room {
                            truncated = true;
                        }
                        kept.extend_from_slice(&buffer[..read.min(room)]);
                        if let Ok(mut slot) = thread_state.lock() {
                            *slot = (sanitise_stderr(&String::from_utf8_lossy(&kept)), truncated);
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = done_tx.send(());
        })?;
    Ok((state, done_rx))
}

/// Collect drained stderr, waiting only a short grace for EOF:
/// the child has already exited/been killed, so anything
/// still holding the pipe is a grandchild the executor must
/// not hang on. The drainer thread is detached in that case.
fn collect_stderr(handle: Option<(StderrState, std::sync::mpsc::Receiver<()>)>) -> (String, bool) {
    let Some((state, done)) = handle else {
        return (String::new(), false);
    };
    let _ = done.recv_timeout(Duration::from_millis(300));
    state.lock().map(|slot| slot.clone()).unwrap_or_default()
}

/// Resolve a planned bare program name in trusted system
/// directories only. Inherited PATH is session-environment
/// controlled: a fake `systemctl` earlier in PATH exiting 0
/// would report a suspend/lock that never happened.
fn resolve_trusted_program(program: &str) -> Option<std::path::PathBuf> {
    if program.contains('/') {
        return None;
    }
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|dir| std::path::Path::new(dir).join(program))
        .find(|candidate| candidate.is_file())
}

/// Make captured stderr safe for a one-line log/error string:
/// control characters (including newlines and escape codes)
/// become spaces, and surrounding whitespace is trimmed.
fn sanitise_stderr(stderr: &str) -> String {
    stderr
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

impl CommandExecutor {
    /// Spawn an already-resolved program path with the
    /// timeout/stderr discipline. Callers outside tests go
    /// through `run`, which validates the plan and resolves
    /// the program in trusted directories.
    fn run_resolved(
        &mut self,
        program_path: &std::path::Path,
        args: &[String],
    ) -> Result<(), String> {
        // Intentional exact path: the resolved program
        // string for spawn; error rows below echo it
        // through bounded_echo, never plain.
        let program = program_path.display().to_string();
        let program = &program;
        if self.timeout_secs == 0 {
            return Err("executor timeout is 0 seconds; refusing to run".to_string());
        }
        if self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(format!(
                "executor timeout {}s exceeds the {MAX_TIMEOUT_SECS}s cap; refusing to run",
                self.timeout_secs
            ));
        }
        if args.iter().any(|arg| arg.contains('\0')) {
            return Err(format!(
                "plan for {program:?} contains a NUL byte in argv; refusing to run",
                program = crate::core::bounded_echo(&program)
            ));
        }

        let mut child: Child = Command::new(program_path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                format!(
                    "failed to spawn {program:?}: {error}",
                    program = crate::core::bounded_echo(&program)
                )
            })?;

        let stderr_handle = match child.stderr.take() {
            Some(stderr) => match drain_stderr(stderr) {
                Ok(handle) => Some(handle),
                Err(error) => {
                    // Without a drainer the child could block
                    // on a full stderr pipe; do not leave it
                    // running unattended.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "failed to start stderr drainer for {program:?}: {error}",
                        program = crate::core::bounded_echo(&program)
                    ));
                }
            },
            None => None,
        };

        let deadline = Instant::now() + Duration::from_secs(self.timeout_secs);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let (stderr, truncated) = collect_stderr(stderr_handle);
                    if status.success() {
                        return Ok(());
                    }
                    let mut message = format!(
                        "{program:?} exited with {status}",
                        program = crate::core::bounded_echo(&program)
                    );
                    if !stderr.is_empty() {
                        message.push_str(": ");
                        message.push_str(&stderr);
                    }
                    if truncated {
                        message.push_str(" [stderr truncated]");
                    }
                    return Err(message);
                }
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = collect_stderr(stderr_handle);
                        return Err(format!(
                            "{program:?} timed out after {}s and was killed \
                             (the request may still have reached logind)",
                            self.timeout_secs,
                            program = crate::core::bounded_echo(&program)
                        ));
                    }
                    std::thread::sleep(
                        deadline
                            .saturating_duration_since(now)
                            .min(Duration::from_millis(10)),
                    );
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = collect_stderr(stderr_handle);
                    return Err(format!(
                        "failed to wait on {program:?}: {error}",
                        program = crate::core::bounded_echo(&program)
                    ));
                }
            }
        }
    }
}

impl ActuatorExecutor for CommandExecutor {
    fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
        // Validate here too, not only in execute_batch: a
        // direct caller must not run a forged plan (Lock
        // labelled `/bin/true` exits 0 without locking).
        if !argv_matches_action(plan) {
            return Err(format!(
                "argv {argv:?} is not the planned command for {:?}; refusing a forged plan",
                plan.action,
                argv = plan
                    .argv
                    .iter()
                    .take(8)
                    .map(|a| crate::core::bounded_echo(a))
                    .collect::<Vec<_>>()
            ));
        }
        let Some((program, args)) = plan.argv.split_first() else {
            return Err(format!(
                "plan for {:?} has an empty argv; refusing to run",
                plan.action
            ));
        };
        let Some(path) = resolve_trusted_program(program) else {
            return Err(format!(
                "failed to spawn {program:?}: not found in trusted system directories",
                program = crate::core::bounded_echo(&program)
            ));
        };
        self.run_resolved(&path, args)
    }
}

/// Whether a plan's argv is exactly the command the planner
/// would emit for its action. `ActuatorPlan` fields are pub,
/// so a hand-built batch can label any argv `Lock` (e.g.
/// `/bin/true`, which exits 0 without locking anything);
/// `execute_batch` must not treat the label as proof.
fn argv_matches_action(plan: &ActuatorPlan) -> bool {
    let argv: Vec<&str> = plan.argv.iter().map(String::as_str).collect();
    match plan.action {
        IdleAction::DisplayOff => match argv.as_slice() {
            ["xset", "dpms", "force", "off"] => true,
            ["xset", "-display", display, "dpms", "force", "off"] => {
                validate_display(display).is_ok()
            }
            _ => false,
        },
        IdleAction::Lock => match argv.as_slice() {
            ["loginctl", "lock-session"] => true,
            ["loginctl", "lock-session", session_id] => validate_session_id(session_id).is_ok(),
            _ => false,
        },
        IdleAction::SleepRequest => argv == ["systemctl", "suspend"],
        IdleAction::HibernateRequest => argv == ["systemctl", "hibernate"],
    }
}

/// Execute a batch's plans, returning one result per plan in
/// execution order. Refusals and coalescing notes recorded
/// by [`plan_batch`] are not re-reported; they are already
/// in the [`BatchPlan`].
///
/// The batch coalescing rules are enforced again here, so a
/// hand-built batch gets the same outcome `plan_batch` would
/// have produced rather than running everything listed:
/// - duplicate plans for one action are dropped (the first
///   listed wins), hibernate supersedes sleep, and
///   display-off is dropped as moot beside a suspend;
/// - coalescing only drops a plan in favour of one that can
///   actually run, mirroring `plan_batch`: a forged
///   hibernate does not supersede a valid sleep fallback,
///   and display-off still runs when every suspend plan is
///   forged or already blocked by a recorded/forged lock
///   refusal (a lock that merely fails at run time does not
///   resurrect it, exactly as in a planned batch);
/// - every dropped plan still gets its own result, an
///   `Err` naming the coalescing reason, so nothing
///   vanishes silently.
///
/// Fail-closed locking, enforced again here so even a
/// hand-built batch cannot suspend unlocked:
/// - plans run in `IdleAction` declaration order (display,
///   lock, sleep, hibernate) regardless of the order a
///   hand-built batch lists them in, so a suspend listed
///   before the lock still waits for the lock's outcome;
/// - a plan whose argv is not the planner's command for its
///   action (see [`argv_matches_action`]) is refused without
///   running, and a refused/forged lock blocks suspends;
/// - if a lock plan fails, or the batch records a lock
///   refusal, sleep and hibernate plans are reported as not
///   attempted and the executor is never called for them.
/// Other failures (a display-off error, a failed suspend) do
/// not stop the remaining plans; each result stands on its
/// own.
pub fn execute_batch<E: ActuatorExecutor + ?Sized>(
    executor: &mut E,
    batch: &BatchPlan,
) -> Vec<(IdleAction, Result<(), String>)> {
    let mut lock_blocked = batch
        .refusals
        .iter()
        .any(|(action, _)| *action == IdleAction::Lock);
    // Recorded refusals bind every action (proof28), not
    // only Lock: a hand-built batch carrying both a plan and
    // a refusal for one action is a shape plan_batch never
    // emits, and the plan must not run.
    let recorded_refusal = |action: IdleAction| {
        batch
            .refusals
            .iter()
            .find(|(a, _)| *a == action)
            .map(|(_, reason)| reason.as_str())
    };
    // Stable sort: declaration order, input order within an
    // action. `plan_batch` already emits this order, so its
    // batches are unaffected.
    let mut plans: Vec<&ActuatorPlan> = batch.plans.iter().collect();
    plans.sort_by_key(|plan| plan.action);
    // Coalescing candidates: the first listed plan per
    // action. A candidate only supersedes/coalesces others
    // when its argv is the planner's command for the action
    // (a forged plan is refused below, not planned).
    let candidate = |action: IdleAction| plans.iter().copied().find(|p| p.action == action);
    let runnable = |action: IdleAction| {
        recorded_refusal(action).is_none() && candidate(action).is_some_and(argv_matches_action)
    };
    let hibernate_runnable = runnable(IdleAction::HibernateRequest);
    // A suspend that will actually be attempted: a runnable
    // sleep/hibernate not already blocked by a recorded
    // lock refusal or a forged lock plan.
    let lock_known_blocked =
        lock_blocked || candidate(IdleAction::Lock).is_some_and(|p| !argv_matches_action(p));
    let suspend_attempted =
        !lock_known_blocked && (hibernate_runnable || runnable(IdleAction::SleepRequest));
    let mut seen: Vec<IdleAction> = Vec::new();
    let mut results = Vec::with_capacity(plans.len());
    for plan in plans {
        // Execute-time coalescing, with plan_batch's reasons.
        let coalesced = if seen.contains(&plan.action) {
            Some("duplicate request in the same batch, dropped")
        } else if plan.action == IdleAction::SleepRequest && hibernate_runnable {
            Some("hibernate in the same batch supersedes sleep, dropped")
        } else if plan.action == IdleAction::DisplayOff && suspend_attempted {
            Some("suspend in the same batch makes display-off moot, dropped")
        } else {
            None
        };
        seen.push(plan.action);
        if let Some(reason) = recorded_refusal(plan.action) {
            if plan.action == IdleAction::Lock {
                lock_blocked = true;
            }
            results.push((
                plan.action,
                Err(format!("not attempted: recorded refusal: {reason}")),
            ));
            continue;
        }
        if let Some(reason) = coalesced {
            results.push((plan.action, Err(format!("not attempted: {reason}"))));
            continue;
        }
        let suspend = matches!(
            plan.action,
            IdleAction::SleepRequest | IdleAction::HibernateRequest
        );
        if suspend && lock_blocked {
            results.push((
                plan.action,
                Err("not attempted: locking was requested but did not succeed; \
                     refusing to suspend an unlocked session"
                    .to_string()),
            ));
            continue;
        }
        if !argv_matches_action(plan) {
            if plan.action == IdleAction::Lock {
                lock_blocked = true;
            }
            results.push((
                plan.action,
                Err(format!(
                    "not attempted: argv {argv:?} is not the planned command for {:?}; \
                     refusing a forged plan",
                    plan.action,
                    argv = plan
                        .argv
                        .iter()
                        .take(8)
                        .map(|a| crate::core::bounded_echo(a))
                        .collect::<Vec<_>>()
                )),
            ));
            continue;
        }
        let result = executor.run(plan);
        if plan.action == IdleAction::Lock && result.is_err() {
            lock_blocked = true;
        }
        results.push((plan.action, result));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> ActuatorOptions {
        ActuatorOptions {
            hibernate_available: true,
            session_id: None,
            display: None,
        }
    }

    fn argv(plan: &ActuatorPlan) -> Vec<&str> {
        plan.argv.iter().map(String::as_str).collect()
    }

    fn actions(plans: &[ActuatorPlan]) -> Vec<IdleAction> {
        plans.iter().map(|plan| plan.action).collect()
    }

    // --- session detection ---------------------------------

    #[test]
    fn detection_matrix() {
        use SessionKind::*;
        let cases: &[(Option<&str>, Option<&str>, Option<&str>, SessionKind)] = &[
            // Explicit graphical session type wins.
            (Some("x11"), None, None, X11),
            (Some("wayland"), None, None, Wayland),
            (Some("X11"), Some("wayland-1"), Some(":0"), X11),
            (Some("Wayland"), None, Some(":0"), Wayland),
            (Some(" x11 "), None, None, X11),
            // Display variables: Wayland before DISPLAY, so an
            // XWayland session (both set) reads as Wayland.
            (None, Some("wayland-1"), Some(":0"), Wayland),
            (None, Some("wayland-1"), None, Wayland),
            (None, None, Some(":0"), X11),
            (Some("tty"), None, Some(":0"), X11),
            (Some("tty"), Some("wayland-1"), None, Wayland),
            // Logind sessions without a display.
            (Some("tty"), None, None, LogindOnly),
            (Some("console"), None, None, LogindOnly),
            (Some("TTY"), None, None, LogindOnly),
            // Nothing established: unknown, never a guess.
            (None, None, None, Unknown),
            (Some(""), Some(""), Some(""), Unknown),
            (Some("  "), Some(" "), None, Unknown),
            (Some("unspecified"), None, None, Unknown),
            (Some("mir"), None, None, Unknown),
            // An unrecognised type does not mask a concrete
            // display variable.
            (Some("mir"), None, Some(":0"), X11),
        ];
        for (session_type, wayland_display, display, expected) in cases {
            assert_eq!(
                detect_session_kind(*session_type, *wayland_display, *display),
                *expected,
                "detect({session_type:?}, {wayland_display:?}, {display:?})"
            );
        }
    }

    // --- single-action planning ----------------------------

    #[test]
    fn display_off_x11_argv_exact() {
        let planned = plan(IdleAction::DisplayOff, SessionKind::X11, &opts()).unwrap();
        assert_eq!(planned.action, IdleAction::DisplayOff);
        assert_eq!(argv(&planned), ["xset", "dpms", "force", "off"]);
        assert!(!planned.description.is_empty());

        let mut with_display = opts();
        with_display.display = Some(":10.0".to_string());
        let planned = plan(IdleAction::DisplayOff, SessionKind::X11, &with_display).unwrap();
        assert_eq!(
            argv(&planned),
            ["xset", "-display", ":10.0", "dpms", "force", "off"]
        );
    }

    #[test]
    fn display_off_refused_without_x11() {
        for session in [
            SessionKind::Wayland,
            SessionKind::LogindOnly,
            SessionKind::Unknown,
        ] {
            let refusal = plan(IdleAction::DisplayOff, session, &opts()).unwrap_err();
            assert!(!refusal.is_empty(), "{session:?}");
        }
        // The Wayland refusal names the owed work instead of
        // inventing a command.
        let refusal = plan(IdleAction::DisplayOff, SessionKind::Wayland, &opts()).unwrap_err();
        assert!(refusal.contains("compositor"), "{refusal}");
    }

    #[test]
    fn lock_argv_exact_and_session_kinds() {
        for session in [
            SessionKind::X11,
            SessionKind::Wayland,
            SessionKind::LogindOnly,
        ] {
            let planned = plan(IdleAction::Lock, session, &opts()).unwrap();
            assert_eq!(argv(&planned), ["loginctl", "lock-session"], "{session:?}");
        }
        // Unknown with no target is refused; an explicit
        // session id establishes the target.
        assert!(plan(IdleAction::Lock, SessionKind::Unknown, &opts()).is_err());
        let mut targeted = opts();
        targeted.session_id = Some("c1".to_string());
        let planned = plan(IdleAction::Lock, SessionKind::Unknown, &targeted).unwrap();
        assert_eq!(argv(&planned), ["loginctl", "lock-session", "c1"]);
        let planned = plan(IdleAction::Lock, SessionKind::X11, &targeted).unwrap();
        assert_eq!(argv(&planned), ["loginctl", "lock-session", "c1"]);
    }

    #[test]
    fn sleep_and_hibernate_argv_and_availability_gate() {
        for session in [
            SessionKind::X11,
            SessionKind::Wayland,
            SessionKind::LogindOnly,
            SessionKind::Unknown,
        ] {
            let planned = plan(IdleAction::SleepRequest, session, &opts()).unwrap();
            assert_eq!(argv(&planned), ["systemctl", "suspend"], "{session:?}");
            let planned = plan(IdleAction::HibernateRequest, session, &opts()).unwrap();
            assert_eq!(argv(&planned), ["systemctl", "hibernate"], "{session:?}");
        }
        // Hibernate defaults to unavailable and is refused
        // until the caller establishes otherwise; sleep is
        // not gated by that flag.
        let default_opts = ActuatorOptions::default();
        assert!(!default_opts.hibernate_available);
        let refusal = plan(
            IdleAction::HibernateRequest,
            SessionKind::X11,
            &default_opts,
        )
        .unwrap_err();
        assert!(refusal.contains("hibernate"), "{refusal}");
        assert!(plan(IdleAction::SleepRequest, SessionKind::X11, &default_opts).is_ok());
    }

    #[test]
    fn session_id_validation() {
        for good in ["3", "c1", "seat0", "user-1000", "a_b"] {
            let mut options = opts();
            options.session_id = Some(good.to_string());
            assert!(
                plan(IdleAction::Lock, SessionKind::X11, &options).is_ok(),
                "{good:?} should be accepted"
            );
        }
        let too_long = "a".repeat(MAX_SESSION_ID_LEN + 1);
        for bad in [
            "",
            "-1",
            "--help",
            "a b",
            "a/b",
            "a;b",
            "a\tb",
            "a\0b",
            too_long.as_str(),
        ] {
            let mut options = opts();
            options.session_id = Some(bad.to_string());
            assert!(
                plan(IdleAction::Lock, SessionKind::X11, &options).is_err(),
                "{bad:?} should be refused"
            );
        }
        // A bad session id does not block actions that do not
        // use it.
        let mut options = opts();
        options.session_id = Some("--help".to_string());
        assert!(plan(IdleAction::SleepRequest, SessionKind::X11, &options).is_ok());
    }

    #[test]
    fn display_name_validation() {
        for good in [":0", ":10.0", "host.example:0", "my-host:1", "unix/:0"] {
            let mut options = opts();
            options.display = Some(good.to_string());
            assert!(
                plan(IdleAction::DisplayOff, SessionKind::X11, &options).is_ok(),
                "{good:?} should be accepted"
            );
        }
        let too_long = format!("{}:0", "a".repeat(MAX_DISPLAY_LEN));
        for bad in [
            "",
            "-display",
            "localhost",
            ":abc",
            ":0;rm",
            " :0",
            ":0 ",
            ":",
            ":0.",
            ":.0",
            ":0.0.0",
            "ho st:0",
            too_long.as_str(),
        ] {
            let mut options = opts();
            options.display = Some(bad.to_string());
            assert!(
                plan(IdleAction::DisplayOff, SessionKind::X11, &options).is_err(),
                "{bad:?} should be refused"
            );
        }
        // A bad display name does not block locking.
        let mut options = opts();
        options.display = Some(":0;rm".to_string());
        assert!(plan(IdleAction::Lock, SessionKind::X11, &options).is_ok());
    }

    // --- batch planning ------------------------------------

    #[test]
    fn batch_empty_and_single() {
        let batch = plan_batch(&[], SessionKind::X11, &opts());
        assert_eq!(batch, BatchPlan::default());
        let batch = plan_batch(&[IdleAction::Lock], SessionKind::Wayland, &opts());
        assert_eq!(actions(&batch.plans), [IdleAction::Lock]);
        assert!(batch.refusals.is_empty() && batch.coalesced.is_empty());
    }

    #[test]
    fn batch_orders_lock_before_suspend_regardless_of_input() {
        let batch = plan_batch(
            &[
                IdleAction::SleepRequest,
                IdleAction::Lock,
                IdleAction::DisplayOff,
            ],
            SessionKind::X11,
            &opts(),
        );
        // Display-off coalesced into the suspend; lock first.
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::Lock, IdleAction::SleepRequest]
        );
        assert_eq!(batch.coalesced.len(), 1);
        assert_eq!(batch.coalesced[0].0, IdleAction::DisplayOff);
        assert!(batch.refusals.is_empty());
    }

    #[test]
    fn batch_display_and_lock_without_suspend() {
        let batch = plan_batch(
            &[IdleAction::Lock, IdleAction::DisplayOff],
            SessionKind::X11,
            &opts(),
        );
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::DisplayOff, IdleAction::Lock]
        );
        assert!(batch.refusals.is_empty() && batch.coalesced.is_empty());
    }

    #[test]
    fn batch_dedupes_with_notes() {
        let batch = plan_batch(
            &[
                IdleAction::Lock,
                IdleAction::Lock,
                IdleAction::SleepRequest,
                IdleAction::Lock,
            ],
            SessionKind::X11,
            &opts(),
        );
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::Lock, IdleAction::SleepRequest]
        );
        assert_eq!(batch.coalesced.len(), 2);
        assert!(batch
            .coalesced
            .iter()
            .all(|(action, note)| *action == IdleAction::Lock && note.contains("duplicate")));
    }

    #[test]
    fn batch_hibernate_supersedes_sleep_and_display() {
        let batch = plan_batch(
            &[
                IdleAction::DisplayOff,
                IdleAction::SleepRequest,
                IdleAction::HibernateRequest,
                IdleAction::Lock,
            ],
            SessionKind::X11,
            &opts(),
        );
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::Lock, IdleAction::HibernateRequest]
        );
        let coalesced: Vec<IdleAction> = batch.coalesced.iter().map(|(a, _)| *a).collect();
        assert_eq!(
            coalesced,
            [IdleAction::DisplayOff, IdleAction::SleepRequest]
        );
        assert!(batch.refusals.is_empty());
    }

    #[test]
    fn batch_hibernate_refusal_keeps_sleep_fallback() {
        let mut options = opts();
        options.hibernate_available = false;
        let batch = plan_batch(
            &[
                IdleAction::SleepRequest,
                IdleAction::HibernateRequest,
                IdleAction::Lock,
            ],
            SessionKind::X11,
            &options,
        );
        assert_eq!(
            actions(&batch.plans),
            [IdleAction::Lock, IdleAction::SleepRequest]
        );
        assert_eq!(batch.refusals.len(), 1);
        assert_eq!(batch.refusals[0].0, IdleAction::HibernateRequest);
        assert!(batch.coalesced.is_empty());
    }

    #[test]
    fn batch_hibernate_refusal_keeps_display_off() {
        // No suspend plan survives, so display-off is planned
        // on its own merits instead of coalesced away.
        let mut options = opts();
        options.hibernate_available = false;
        let batch = plan_batch(
            &[IdleAction::DisplayOff, IdleAction::HibernateRequest],
            SessionKind::X11,
            &options,
        );
        assert_eq!(actions(&batch.plans), [IdleAction::DisplayOff]);
        assert_eq!(batch.refusals.len(), 1);
        assert_eq!(batch.refusals[0].0, IdleAction::HibernateRequest);
    }

    #[test]
    fn batch_wayland_display_coalesced_not_refused_with_suspend() {
        let batch = plan_batch(
            &[IdleAction::DisplayOff, IdleAction::SleepRequest],
            SessionKind::Wayland,
            &opts(),
        );
        assert_eq!(actions(&batch.plans), [IdleAction::SleepRequest]);
        assert!(batch.refusals.is_empty());
        assert_eq!(batch.coalesced.len(), 1);
        assert_eq!(batch.coalesced[0].0, IdleAction::DisplayOff);

        // Without a suspend, the Wayland refusal surfaces.
        let batch = plan_batch(&[IdleAction::DisplayOff], SessionKind::Wayland, &opts());
        assert!(batch.plans.is_empty());
        assert_eq!(batch.refusals.len(), 1);
        assert_eq!(batch.refusals[0].0, IdleAction::DisplayOff);
    }

    #[test]
    fn batch_lock_refusal_blocks_suspend_plans() {
        // Unknown session, no session id: lock cannot be
        // planned, so the suspend is refused too rather than
        // leaving the session unlocked. Display-off (also
        // refused here) is reported on its own.
        let batch = plan_batch(
            &[
                IdleAction::Lock,
                IdleAction::SleepRequest,
                IdleAction::HibernateRequest,
            ],
            SessionKind::Unknown,
            &opts(),
        );
        assert!(batch.plans.is_empty());
        let refused: Vec<IdleAction> = batch.refusals.iter().map(|(a, _)| *a).collect();
        assert_eq!(refused, [IdleAction::Lock, IdleAction::HibernateRequest]);
        // Sleep was superseded by the (then dropped) hibernate
        // plan, so it is a coalescing note, not a refusal.
        assert_eq!(batch.coalesced.len(), 1);
        assert_eq!(batch.coalesced[0].0, IdleAction::SleepRequest);
        assert!(batch.refusals[1].1.contains("unlocked"));

        // Same gate via a bad session id on a known session,
        // with display-off still planned.
        let mut options = opts();
        options.session_id = Some("--help".to_string());
        let batch = plan_batch(
            &[
                IdleAction::DisplayOff,
                IdleAction::Lock,
                IdleAction::SleepRequest,
            ],
            SessionKind::X11,
            &options,
        );
        assert_eq!(actions(&batch.plans), [IdleAction::DisplayOff]);
        let refused: Vec<IdleAction> = batch.refusals.iter().map(|(a, _)| *a).collect();
        assert_eq!(refused, [IdleAction::Lock, IdleAction::SleepRequest]);
    }

    #[test]
    fn batch_refusals_and_coalesced_are_deterministic() {
        let mut options = opts();
        options.hibernate_available = false;
        let forward = plan_batch(
            &[
                IdleAction::DisplayOff,
                IdleAction::Lock,
                IdleAction::HibernateRequest,
            ],
            SessionKind::Wayland,
            &options,
        );
        let reversed = plan_batch(
            &[
                IdleAction::HibernateRequest,
                IdleAction::Lock,
                IdleAction::DisplayOff,
            ],
            SessionKind::Wayland,
            &options,
        );
        assert_eq!(forward, reversed);
        assert_eq!(actions(&forward.plans), [IdleAction::Lock]);
        let refused: Vec<IdleAction> = forward.refusals.iter().map(|(a, _)| *a).collect();
        assert_eq!(
            refused,
            [IdleAction::DisplayOff, IdleAction::HibernateRequest]
        );
    }

    // --- execution -----------------------------------------

    /// Fake executor: records every action it was asked to
    /// run and fails the configured ones. Never spawns.
    struct FakeExecutor {
        fail: Vec<IdleAction>,
        ran: Vec<IdleAction>,
    }

    impl FakeExecutor {
        fn new(fail: &[IdleAction]) -> FakeExecutor {
            FakeExecutor {
                fail: fail.to_vec(),
                ran: Vec::new(),
            }
        }
    }

    impl ActuatorExecutor for FakeExecutor {
        fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
            self.ran.push(plan.action);
            if self.fail.contains(&plan.action) {
                Err(format!("fake failure for {:?}", plan.action))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn execute_batch_runs_in_plan_order() {
        let batch = plan_batch(
            &[IdleAction::SleepRequest, IdleAction::Lock],
            SessionKind::X11,
            &opts(),
        );
        let mut executor = FakeExecutor::new(&[]);
        let results = execute_batch(&mut executor, &batch);
        assert_eq!(executor.ran, [IdleAction::Lock, IdleAction::SleepRequest]);
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|(_, result)| result.is_ok()));
    }

    #[test]
    fn execute_batch_lock_failure_blocks_suspend() {
        let batch = plan_batch(
            &[IdleAction::Lock, IdleAction::HibernateRequest],
            SessionKind::X11,
            &opts(),
        );
        let mut executor = FakeExecutor::new(&[IdleAction::Lock]);
        let results = execute_batch(&mut executor, &batch);
        // The suspend was never even attempted.
        assert_eq!(executor.ran, [IdleAction::Lock]);
        assert_eq!(results.len(), 2);
        assert!(results[0].1.is_err());
        assert_eq!(results[1].0, IdleAction::HibernateRequest);
        let error = results[1].1.as_ref().unwrap_err();
        assert!(error.contains("not attempted"), "{error}");
    }

    #[test]
    fn execute_batch_display_failure_does_not_block_lock() {
        let batch = plan_batch(
            &[IdleAction::DisplayOff, IdleAction::Lock],
            SessionKind::X11,
            &opts(),
        );
        let mut executor = FakeExecutor::new(&[IdleAction::DisplayOff]);
        let results = execute_batch(&mut executor, &batch);
        assert_eq!(executor.ran, [IdleAction::DisplayOff, IdleAction::Lock]);
        assert!(results[0].1.is_err());
        assert!(results[1].1.is_ok());
    }

    #[test]
    fn execute_batch_lock_refusal_blocks_hand_built_suspend() {
        // Defense in depth: even a batch plan_batch would not
        // produce (lock refused, suspend planned) must not
        // suspend unlocked.
        let batch = BatchPlan {
            plans: vec![plan(IdleAction::SleepRequest, SessionKind::X11, &opts()).unwrap()],
            refusals: vec![(IdleAction::Lock, "no session".to_string())],
            coalesced: Vec::new(),
        };
        let mut executor = FakeExecutor::new(&[]);
        let results = execute_batch(&mut executor, &batch);
        assert!(executor.ran.is_empty());
        assert_eq!(results.len(), 1);
        assert!(results[0].1.is_err());
    }

    #[test]
    fn execute_batch_suspend_failure_reported_not_hidden() {
        let batch = plan_batch(
            &[IdleAction::Lock, IdleAction::SleepRequest],
            SessionKind::X11,
            &opts(),
        );
        let mut executor = FakeExecutor::new(&[IdleAction::SleepRequest]);
        let results = execute_batch(&mut executor, &batch);
        assert_eq!(executor.ran, [IdleAction::Lock, IdleAction::SleepRequest]);
        assert!(results[0].1.is_ok());
        assert!(results[1].1.is_err());
    }

    #[test]
    fn execute_batch_empty_batch_runs_nothing() {
        let mut executor = FakeExecutor::new(&[]);
        let results = execute_batch(&mut executor, &BatchPlan::default());
        assert!(results.is_empty());
        assert!(executor.ran.is_empty());
    }

    // --- CommandExecutor against harmless binaries only ----

    fn harmless_plan(argv: &[&str]) -> ActuatorPlan {
        ActuatorPlan::new(IdleAction::Lock, argv, "test plan")
    }

    #[test]
    fn command_executor_true_false_and_missing() {
        if std::path::Path::new("/bin/true").exists() {
            let mut executor = CommandExecutor::new(5);
            assert!(executor
                .run_resolved(std::path::Path::new("/bin/true"), &[])
                .is_ok());
        }
        if std::path::Path::new("/bin/false").exists() {
            let mut executor = CommandExecutor::new(5);
            let error = executor
                .run_resolved(std::path::Path::new("/bin/false"), &[])
                .unwrap_err();
            assert!(error.contains("exited with"), "{error}");
        }
        let mut executor = CommandExecutor::new(5);
        let error = executor
            .run_resolved(
                std::path::Path::new("/nonexistent/crabby-actuator-test"),
                &[],
            )
            .unwrap_err();
        assert!(error.contains("failed to spawn"), "{error}");
    }

    #[test]
    fn command_executor_refuses_empty_argv_and_bad_timeouts() {
        let mut executor = CommandExecutor::new(5);
        let empty = ActuatorPlan {
            action: IdleAction::Lock,
            argv: Vec::new(),
            description: "empty".to_string(),
        };
        assert!(executor.run(&empty).is_err());
        assert!(executor.run(&harmless_plan(&[""])).is_err());
        assert!(executor
            .run_resolved(std::path::Path::new("/bin/true"), &["a\0b".to_string()])
            .is_err());

        let mut zero = CommandExecutor::new(0);
        assert!(zero
            .run_resolved(std::path::Path::new("/bin/true"), &[])
            .is_err());
        let mut huge = CommandExecutor::new(MAX_TIMEOUT_SECS + 1);
        assert!(huge
            .run_resolved(std::path::Path::new("/bin/true"), &[])
            .is_err());
        assert_eq!(CommandExecutor::default().timeout_secs, 15);
    }

    #[test]
    fn command_executor_timeout_kills_child() {
        if !std::path::Path::new("/bin/sleep").exists() {
            return;
        }
        let mut executor = CommandExecutor::new(1);
        let started = Instant::now();
        let error = executor
            .run_resolved(std::path::Path::new("/bin/sleep"), &["30".to_string()])
            .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        // Killed at the timeout, not after the full sleep.
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn command_executor_stderr_is_bounded_and_sanitised() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        // ~2000 bytes of stderr plus a control character,
        // then a non-zero exit.
        let mut executor = CommandExecutor::new(5);
        let error = executor
            .run_resolved(
                std::path::Path::new("/bin/sh"),
                &[
                    "-c".to_string(),
                    "printf 'boom\\033[31m%2000s' x >&2; exit 3".to_string(),
                ],
            )
            .unwrap_err();
        assert!(error.contains("boom"), "{error}");
        assert!(error.contains("[stderr truncated]"), "{error}");
        assert!(!error.contains('\u{1b}'), "escape byte leaked: {error:?}");
        assert!(
            error.len() < MAX_STDERR_BYTES + 200,
            "error not bounded: {} bytes",
            error.len()
        );
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    struct Fake {
        fail: Vec<IdleAction>,
        ran: Vec<IdleAction>,
    }
    impl ActuatorExecutor for Fake {
        fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
            self.ran.push(plan.action);
            if self.fail.contains(&plan.action) {
                Err("fake failure".into())
            } else {
                Ok(())
            }
        }
    }
    fn plan(action: IdleAction, argv: &[&str]) -> ActuatorPlan {
        ActuatorPlan {
            action,
            argv: argv.iter().map(|a| a.to_string()).collect(),
            description: String::new(),
        }
    }
    #[test]
    fn proof5_hand_built_batch_cannot_suspend_before_lock() {
        // Sleep listed before a failing lock: sleep must not run.
        let batch = BatchPlan {
            plans: vec![
                plan(IdleAction::SleepRequest, &["systemctl", "suspend"]),
                plan(IdleAction::Lock, &["loginctl", "lock-session"]),
            ],
            refusals: Vec::new(),
            coalesced: Vec::new(),
        };
        let mut fake = Fake {
            fail: vec![IdleAction::Lock],
            ran: Vec::new(),
        };
        let results = execute_batch(&mut fake, &batch);
        assert!(
            !fake.ran.contains(&IdleAction::SleepRequest),
            "suspend ran before lock outcome known: {:?}",
            fake.ran
        );
        assert!(results.iter().all(|(_, r)| r.is_err()));
        // A forged lock plan (/bin/true) is not a lock.
        let batch = BatchPlan {
            plans: vec![
                plan(IdleAction::Lock, &["/bin/true"]),
                plan(IdleAction::SleepRequest, &["systemctl", "suspend"]),
            ],
            refusals: Vec::new(),
            coalesced: Vec::new(),
        };
        let mut fake = Fake {
            fail: Vec::new(),
            ran: Vec::new(),
        };
        let results = execute_batch(&mut fake, &batch);
        assert!(
            !fake.ran.contains(&IdleAction::SleepRequest),
            "forged lock argv let suspend run: {:?}",
            fake.ran
        );
        assert!(results.iter().all(|(_, r)| r.is_err()), "{results:?}");
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_direct_executor_refuses_forged_plan() {
        let mut executor = CommandExecutor::new(5);
        let forged = ActuatorPlan::new(IdleAction::Lock, &["/bin/true"], "forged");
        assert!(executor.run(&forged).is_err(), "forged lock plan ran");
    }
    #[test]
    fn proof7_stderr_grandchild_does_not_hang_executor() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        let mut executor = CommandExecutor::new(2);
        let started = Instant::now();
        // Child exits at once; grandchild holds stderr open.
        let result = executor.run_resolved(
            std::path::Path::new("/bin/sh"),
            &["-c".to_string(), "sleep 30 >&2 & exit 0".to_string()],
        );
        assert!(result.is_ok(), "{result:?}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "hung on grandchild stderr"
        );
    }
}

#[cfg(test)]
mod proof27_tests {
    use super::*;

    struct Fake {
        ran: Vec<IdleAction>,
    }
    impl ActuatorExecutor for Fake {
        fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
            self.ran.push(plan.action);
            Ok(())
        }
    }
    fn plan(action: IdleAction, argv: &[&str]) -> ActuatorPlan {
        ActuatorPlan {
            action,
            argv: argv.iter().map(|a| a.to_string()).collect(),
            description: String::new(),
        }
    }

    #[test]
    fn proof27_hand_built_batch_coalescing_enforced_at_execute() {
        // plan_batch dedupes, hibernate supersedes sleep, and
        // display-off is moot beside a suspend. A hand-built
        // batch must get the same rules at execute time, not
        // run sleep+hibernate (twice each) plus display-off.
        let batch = BatchPlan {
            plans: vec![
                plan(IdleAction::SleepRequest, &["systemctl", "suspend"]),
                plan(IdleAction::HibernateRequest, &["systemctl", "hibernate"]),
                plan(IdleAction::SleepRequest, &["systemctl", "suspend"]),
                plan(IdleAction::HibernateRequest, &["systemctl", "hibernate"]),
                plan(IdleAction::DisplayOff, &["xset", "dpms", "force", "off"]),
                plan(IdleAction::Lock, &["loginctl", "lock-session"]),
                plan(IdleAction::Lock, &["loginctl", "lock-session"]),
            ],
            refusals: Vec::new(),
            coalesced: Vec::new(),
        };
        let mut fake = Fake { ran: Vec::new() };
        let results = execute_batch(&mut fake, &batch);
        assert_eq!(
            fake.ran,
            vec![IdleAction::Lock, IdleAction::HibernateRequest],
            "hand-built batch ran uncoalesced: {:?}",
            fake.ran
        );
        // One result per plan; dropped plans are reported, not
        // silently vanished.
        assert_eq!(results.len(), batch.plans.len());
        assert_eq!(results.iter().filter(|(_, r)| r.is_ok()).count(), 2);
    }
}

#[cfg(test)]
mod proof28_tests {
    use super::*;

    struct Fake {
        ran: Vec<IdleAction>,
    }
    impl ActuatorExecutor for Fake {
        fn run(&mut self, plan: &ActuatorPlan) -> Result<(), String> {
            self.ran.push(plan.action);
            Ok(())
        }
    }
    fn plan(action: IdleAction, argv: &[&str]) -> ActuatorPlan {
        ActuatorPlan {
            action,
            argv: argv.iter().map(|a| a.to_string()).collect(),
            description: String::new(),
        }
    }

    #[test]
    fn proof28_execute_batch_honours_recorded_refusals_for_all_actions() {
        // A hand-built batch carrying both a plan and a recorded
        // refusal for the same action is forged: plan_batch
        // never emits that pair, and execute must not run it.
        for (action, argv) in [
            (IdleAction::HibernateRequest, vec!["systemctl", "hibernate"]),
            (IdleAction::SleepRequest, vec!["systemctl", "suspend"]),
            (IdleAction::DisplayOff, vec!["xset", "dpms", "force", "off"]),
        ] {
            let batch = BatchPlan {
                plans: vec![plan(action, &argv)],
                refusals: vec![(action, "not available".into())],
                coalesced: Vec::new(),
            };
            let mut fake = Fake { ran: Vec::new() };
            let results = execute_batch(&mut fake, &batch);
            assert!(
                fake.ran.is_empty(),
                "{action:?} ran despite recorded refusal"
            );
            assert_eq!(results.len(), 1);
            assert!(results[0].1.is_err(), "{action:?} refusal not reported");
        }
    }
}

/// Additive batch digest, diff, and announcement planners.
///
/// These planners only read a [`BatchPlan`]; they never run
/// anything and never echo plan descriptions, argv values,
/// refusal reasons, or coalescing reasons. Output is action
/// tokens and counts only, so a forged batch carrying long or
/// control-laden text cannot flood or inject into a log or
/// announcement surface through this module. Every input
/// slice is truncated to [`batch_digest_planners::MAX_BATCH_ENTRIES`]
/// entries before it is scanned, and per-action judgement is
/// a bounded first-match scan over at most four actions, so
/// hostile input cannot force quadratic work.
pub mod batch_digest_planners {
    use super::{BatchPlan, IdleAction};

    /// Most entries scanned from any one batch list.
    pub const MAX_BATCH_ENTRIES: usize = 256;
    /// Most argv tokens counted for any one plan.
    pub const MAX_COUNTED_ARGV_TOKENS: usize = 64;
    /// Most announcement lines ever planned.
    pub const MAX_ANNOUNCEMENT_LINES: usize = 32;

    const ACTIONS: [IdleAction; 4] = [
        IdleAction::DisplayOff,
        IdleAction::Lock,
        IdleAction::SleepRequest,
        IdleAction::HibernateRequest,
    ];

    fn action_token(action: IdleAction) -> &'static str {
        match action {
            IdleAction::DisplayOff => "display-off",
            IdleAction::Lock => "lock",
            IdleAction::SleepRequest => "sleep",
            IdleAction::HibernateRequest => "hibernate",
        }
    }

    fn capped_len<T>(items: &[T]) -> usize {
        items.len().min(MAX_BATCH_ENTRIES)
    }

    /// Counts-only digest of one batch. `truncated` records
    /// that some list exceeded the scan cap, so the counts
    /// are a bounded prefix rather than the whole forged
    /// input. `suspend_without_lock` flags the shape a
    /// reviewer most wants to see: a suspend is planned
    /// while no lock plan accompanies it (legitimate when
    /// locking was never requested, alarming when a lock
    /// refusal is also recorded).
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct BatchDigest {
        pub planned: usize,
        pub refusals: usize,
        pub coalesced: usize,
        pub argv_tokens: usize,
        pub has_lock_plan: bool,
        pub has_suspend_plan: bool,
        pub lock_refused: bool,
        pub suspend_without_lock: bool,
        pub truncated: bool,
    }

    impl BatchDigest {
        /// One counts-only line; no batch text is echoed.
        pub fn summary_line(&self) -> String {
            format!(
                "idle-batch planned={} refusals={} coalesced={} argv-tokens={} \
                 lock-plan={} suspend-plan={} lock-refused={} \
                 suspend-without-lock={} truncated={}",
                self.planned,
                self.refusals,
                self.coalesced,
                self.argv_tokens,
                u8::from(self.has_lock_plan),
                u8::from(self.has_suspend_plan),
                u8::from(self.lock_refused),
                u8::from(self.suspend_without_lock),
                u8::from(self.truncated),
            )
        }
    }

    /// Digest a batch under the scan caps above.
    pub fn digest_batch(batch: &BatchPlan) -> BatchDigest {
        let plans = &batch.plans[..capped_len(&batch.plans)];
        let refusals = &batch.refusals[..capped_len(&batch.refusals)];
        let coalesced = &batch.coalesced[..capped_len(&batch.coalesced)];
        let mut digest = BatchDigest {
            planned: plans.len(),
            refusals: refusals.len(),
            coalesced: coalesced.len(),
            truncated: batch.plans.len() > MAX_BATCH_ENTRIES
                || batch.refusals.len() > MAX_BATCH_ENTRIES
                || batch.coalesced.len() > MAX_BATCH_ENTRIES,
            ..BatchDigest::default()
        };
        for plan in plans {
            digest.argv_tokens = digest
                .argv_tokens
                .saturating_add(plan.argv.len().min(MAX_COUNTED_ARGV_TOKENS));
            digest.has_lock_plan |= plan.action == IdleAction::Lock;
            digest.has_suspend_plan |= matches!(
                plan.action,
                IdleAction::SleepRequest | IdleAction::HibernateRequest
            );
        }
        digest.lock_refused = refusals
            .iter()
            .any(|(action, _)| *action == IdleAction::Lock);
        digest.suspend_without_lock = digest.has_suspend_plan && !digest.has_lock_plan;
        digest
    }

    /// Where one action stands in a batch. When a forged
    /// batch lists an action in several lists, the first
    /// judgement wins in plan, refusal, coalesced order:
    /// a plan is what would run, so it outranks notes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ActionPresence {
        Absent,
        Planned,
        Refused,
        Coalesced,
    }

    impl ActionPresence {
        pub fn as_str(&self) -> &'static str {
            match self {
                ActionPresence::Absent => "absent",
                ActionPresence::Planned => "planned",
                ActionPresence::Refused => "refused",
                ActionPresence::Coalesced => "coalesced",
            }
        }
    }

    fn presence(batch: &BatchPlan, action: IdleAction) -> ActionPresence {
        if batch.plans[..capped_len(&batch.plans)]
            .iter()
            .any(|plan| plan.action == action)
        {
            ActionPresence::Planned
        } else if batch.refusals[..capped_len(&batch.refusals)]
            .iter()
            .any(|(listed, _)| *listed == action)
        {
            ActionPresence::Refused
        } else if batch.coalesced[..capped_len(&batch.coalesced)]
            .iter()
            .any(|(listed, _)| *listed == action)
        {
            ActionPresence::Coalesced
        } else {
            ActionPresence::Absent
        }
    }

    /// One action whose presence changed between batches.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ActionChange {
        pub action: IdleAction,
        pub from: ActionPresence,
        pub to: ActionPresence,
    }

    /// Per-action diff of two batches, in declaration
    /// order, plus bounded count deltas. At most four
    /// changes exist by construction.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct BatchDiff {
        pub changes: Vec<ActionChange>,
        pub planned_delta: i64,
        pub refusals_delta: i64,
        pub coalesced_delta: i64,
    }

    impl BatchDiff {
        pub fn is_empty(&self) -> bool {
            self.changes.is_empty()
                && self.planned_delta == 0
                && self.refusals_delta == 0
                && self.coalesced_delta == 0
        }
    }

    fn count_delta(before: usize, after: usize) -> i64 {
        // Both counts are capped at 256 before this runs,
        // so the casts cannot lose information; saturating
        // subtraction keeps the helper total regardless.
        (after.min(MAX_BATCH_ENTRIES) as i64).saturating_sub(before.min(MAX_BATCH_ENTRIES) as i64)
    }

    /// Diff two batches action by action.
    pub fn diff_batches(before: &BatchPlan, after: &BatchPlan) -> BatchDiff {
        let mut diff = BatchDiff {
            planned_delta: count_delta(before.plans.len(), after.plans.len()),
            refusals_delta: count_delta(before.refusals.len(), after.refusals.len()),
            coalesced_delta: count_delta(before.coalesced.len(), after.coalesced.len()),
            ..BatchDiff::default()
        };
        for action in ACTIONS {
            let (from, to) = (presence(before, action), presence(after, action));
            if from != to {
                diff.changes.push(ActionChange { action, from, to });
            }
        }
        diff
    }

    /// A bounded announcement plan: token/count lines a
    /// surface may speak or log verbatim, plus how many
    /// candidate lines the caller's cap omitted.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct BatchAnnouncement {
        pub lines: Vec<String>,
        pub omitted: usize,
    }

    /// Plan announcement lines for a batch: one line per
    /// distinct planned action in declaration order, then
    /// one refusal/coalesced counts line when either is
    /// non-zero, then a truncation note when the scan cap
    /// cut the input. `max_lines` is clamped to
    /// [`MAX_ANNOUNCEMENT_LINES`]; omitted lines are counted,
    /// never silently dropped.
    pub fn plan_batch_announcement(batch: &BatchPlan, max_lines: usize) -> BatchAnnouncement {
        let digest = digest_batch(batch);
        let mut candidates: Vec<String> = Vec::new();
        for action in ACTIONS {
            if presence(batch, action) == ActionPresence::Planned {
                candidates.push(format!("idle action planned: {}", action_token(action)));
            }
        }
        if digest.refusals > 0 || digest.coalesced > 0 {
            candidates.push(format!(
                "idle batch notes: refusals={} coalesced={}",
                digest.refusals, digest.coalesced
            ));
        }
        if digest.lock_refused && digest.has_suspend_plan {
            candidates.push("idle batch warning: suspend planned despite lock refusal".into());
        }
        if digest.truncated {
            candidates.push("idle batch truncated at scan cap".into());
        }
        let cap = max_lines.min(MAX_ANNOUNCEMENT_LINES);
        let omitted = candidates.len().saturating_sub(cap);
        candidates.truncate(cap);
        BatchAnnouncement {
            lines: candidates,
            omitted,
        }
    }
}

#[cfg(test)]
mod batch_digest_planner_tests {
    use super::batch_digest_planners::*;
    use super::*;

    fn forged_plan(action: IdleAction, argv_len: usize) -> ActuatorPlan {
        ActuatorPlan {
            action,
            argv: vec!["x".to_string(); argv_len],
            description: "d".repeat(10_000),
        }
    }

    #[test]
    fn shell_scope_idle_digest_and_announcement_are_counts_only() {
        let batch = BatchPlan {
            plans: vec![
                forged_plan(IdleAction::Lock, 3),
                forged_plan(IdleAction::SleepRequest, 2),
            ],
            refusals: vec![(IdleAction::DisplayOff, "no\n\u{1b}display".into())],
            coalesced: Vec::new(),
        };
        let digest = digest_batch(&batch);
        assert_eq!(digest.planned, 2);
        assert_eq!(digest.argv_tokens, 5);
        assert!(digest.has_lock_plan && digest.has_suspend_plan);
        assert!(!digest.suspend_without_lock && !digest.truncated);
        let line = digest.summary_line();
        assert!(line.len() < 200 && !line.contains('\u{1b}'), "{line}");
        let announcement = plan_batch_announcement(&batch, 2);
        assert_eq!(announcement.lines.len(), 2);
        assert_eq!(announcement.omitted, 1);
        assert!(announcement.lines[0].contains("lock"));
        assert!(announcement.lines[1].contains("sleep"));
    }

    #[test]
    fn shell_scope_idle_diff_tracks_presence_changes() {
        let before = plan_batch(
            &[IdleAction::Lock],
            SessionKind::X11,
            &ActuatorOptions::default(),
        );
        let after = BatchPlan {
            plans: vec![forged_plan(IdleAction::SleepRequest, 2)],
            refusals: vec![(IdleAction::Lock, "refused".into())],
            coalesced: Vec::new(),
        };
        let diff = diff_batches(&before, &after);
        assert_eq!(diff.changes.len(), 2);
        assert_eq!(diff.changes[0].action, IdleAction::Lock);
        assert_eq!(diff.changes[0].from, ActionPresence::Planned);
        assert_eq!(diff.changes[0].to, ActionPresence::Refused);
        assert_eq!(diff.changes[1].to, ActionPresence::Planned);
        assert_eq!(diff.refusals_delta, 1);
        assert!(diff_batches(&before, &before).is_empty());
        let warning = plan_batch_announcement(&after, usize::MAX);
        assert!(warning.lines.iter().any(|line| line.contains("warning")));
    }

    #[test]
    fn shell_scope_idle_flood_input_is_capped_before_scanning() {
        let batch = BatchPlan {
            plans: (0..100_000)
                .map(|_| ActuatorPlan {
                    action: IdleAction::SleepRequest,
                    argv: vec!["x".into(); 100],
                    description: String::new(),
                })
                .collect(),
            refusals: (0..100_000)
                .map(|_| (IdleAction::Lock, "r".to_string()))
                .collect(),
            coalesced: Vec::new(),
        };
        let digest = digest_batch(&batch);
        assert_eq!(digest.planned, MAX_BATCH_ENTRIES);
        assert_eq!(digest.refusals, MAX_BATCH_ENTRIES);
        assert_eq!(
            digest.argv_tokens,
            MAX_BATCH_ENTRIES * MAX_COUNTED_ARGV_TOKENS
        );
        assert!(digest.truncated && digest.lock_refused);
        let announcement = plan_batch_announcement(&batch, usize::MAX);
        assert!(announcement.lines.len() <= MAX_ANNOUNCEMENT_LINES);
        assert!(announcement
            .lines
            .iter()
            .all(|line| line.len() < 120 && !line.contains('\u{1b}')));
    }
}

// ---------------------------------------------------------------------
// Shell scope bundle: idle readiness + bounded request-window planners.
// Pure and planning-only: nothing here executes an actuator, reads the
// environment, or echoes caller-supplied session/display text. Every
// scan cap bounds iteration itself (`take`), never just the output.
// ---------------------------------------------------------------------

/// Readiness and request-window planners for idle actuators.
pub mod readiness_planners {
    use super::{plan, plan_batch, ActuatorOptions, BatchPlan, IdleAction, SessionKind};

    /// Most requests examined by one request-window plan. The
    /// cap bounds iteration: requests past it are counted as
    /// omitted from the slice length (O(1)) and never scanned.
    pub const MAX_REQUEST_WINDOW: usize = 64;

    const ACTIONS: [IdleAction; 4] = [
        IdleAction::DisplayOff,
        IdleAction::Lock,
        IdleAction::SleepRequest,
        IdleAction::HibernateRequest,
    ];

    /// Which idle actions could be planned for a session right
    /// now, judged by actually running the pure planner for
    /// each of the four actions (a fixed, bounded set) and
    /// discarding the plans. Counts/flags only: no session id
    /// or display name is retained or echoed, so a hostile
    /// option value cannot leak through this digest.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SessionReadiness {
        pub display_off_ready: bool,
        pub lock_ready: bool,
        pub sleep_ready: bool,
        pub hibernate_ready: bool,
        /// Actions (of four) the planner accepted.
        pub ready_count: usize,
        /// Actions (of four) the planner refused.
        pub refused_count: usize,
        /// A suspend-class action is ready while locking is
        /// not: the fail-closed shape a surface should flag
        /// before offering any sleep control.
        pub suspend_without_lock_readiness: bool,
    }

    impl SessionReadiness {
        /// Anything a human should look at before wiring
        /// idle controls for this session.
        pub fn needs_attention(&self) -> bool {
            self.suspend_without_lock_readiness || self.ready_count == 0
        }

        /// One counts/flags-only line; echoes no input text.
        pub fn summary_line(&self) -> String {
            format!(
                "idle-readiness ready={} refused={} display={} lock={} \
                 sleep={} hibernate={} suspend-without-lock={}",
                self.ready_count,
                self.refused_count,
                u8::from(self.display_off_ready),
                u8::from(self.lock_ready),
                u8::from(self.sleep_ready),
                u8::from(self.hibernate_ready),
                u8::from(self.suspend_without_lock_readiness),
            )
        }
    }

    /// Judge session readiness. Planning validates option
    /// lengths before scanning their characters, so oversize
    /// or unicode-hostile session/display values refuse
    /// cheaply and are never echoed.
    pub fn plan_session_readiness(
        session: SessionKind,
        opts: &ActuatorOptions,
    ) -> SessionReadiness {
        let mut readiness = SessionReadiness::default();
        for action in ACTIONS {
            let ready = plan(action, session, opts).is_ok();
            match action {
                IdleAction::DisplayOff => readiness.display_off_ready = ready,
                IdleAction::Lock => readiness.lock_ready = ready,
                IdleAction::SleepRequest => readiness.sleep_ready = ready,
                IdleAction::HibernateRequest => readiness.hibernate_ready = ready,
            }
            if ready {
                readiness.ready_count = readiness.ready_count.saturating_add(1);
            } else {
                readiness.refused_count = readiness.refused_count.saturating_add(1);
            }
        }
        readiness.suspend_without_lock_readiness =
            (readiness.sleep_ready || readiness.hibernate_ready) && !readiness.lock_ready;
        readiness
    }

    /// A batch planned from a bounded prefix of a request
    /// queue, plus honest accounting of what the cap cut.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct RequestWindowPlan {
        /// Requests actually examined (at most
        /// [`MAX_REQUEST_WINDOW`], and at most the caller's
        /// `max_requests`).
        pub scanned: usize,
        /// Requests past the window, never examined.
        pub omitted: usize,
        /// Duplicate requests inside the scanned window.
        pub duplicates_in_window: usize,
        /// Distinct actions inside the scanned window (0..=4).
        pub distinct_in_window: usize,
        /// True when any request was omitted.
        pub truncated: bool,
        /// The batch planned from the scanned window only,
        /// under the module's usual coalescing rules.
        pub batch: BatchPlan,
    }

    /// Plan a batch from at most `max_requests` requests,
    /// clamped to [`MAX_REQUEST_WINDOW`]. Iteration stops at
    /// the cap (`take`): a flooded queue costs cap-sized
    /// work, the omitted tail is counted from the slice
    /// length in O(1), and duplicate/distinct accounting
    /// uses fixed per-action counters, never a rescan.
    /// `max_requests == 0` scans nothing and plans an empty
    /// batch (fail closed, never "unbounded").
    pub fn plan_request_window(
        requests: &[IdleAction],
        session: SessionKind,
        opts: &ActuatorOptions,
        max_requests: usize,
    ) -> RequestWindowPlan {
        let cap = max_requests.min(MAX_REQUEST_WINDOW);
        let mut seen = [0usize; 4];
        let mut scanned = 0usize;
        for request in requests.iter().take(cap) {
            scanned = scanned.saturating_add(1);
            let slot = match request {
                IdleAction::DisplayOff => 0,
                IdleAction::Lock => 1,
                IdleAction::SleepRequest => 2,
                IdleAction::HibernateRequest => 3,
            };
            seen[slot] = seen[slot].saturating_add(1);
        }
        let omitted = requests.len().saturating_sub(scanned);
        RequestWindowPlan {
            scanned,
            omitted,
            duplicates_in_window: seen
                .iter()
                .map(|count| count.saturating_sub(1))
                .fold(0usize, usize::saturating_add),
            distinct_in_window: seen.iter().filter(|count| **count > 0).count(),
            truncated: omitted > 0,
            // `scanned <= requests.len()` by construction, so
            // this slice is always in bounds.
            batch: plan_batch(&requests[..scanned], session, opts),
        }
    }
}

#[cfg(test)]
mod readiness_planner_tests {
    use super::readiness_planners::*;
    use super::*;

    #[test]
    fn readiness_judges_each_session_kind() {
        let opts = ActuatorOptions {
            hibernate_available: true,
            session_id: Some("c1".into()),
            display: Some(":0".into()),
        };
        let x11 = plan_session_readiness(SessionKind::X11, &opts);
        assert_eq!(x11.ready_count, 4);
        assert_eq!(x11.refused_count, 0);
        assert!(!x11.needs_attention());

        let wayland = plan_session_readiness(SessionKind::Wayland, &ActuatorOptions::default());
        assert!(!wayland.display_off_ready);
        assert!(wayland.lock_ready && wayland.sleep_ready);
        assert!(!wayland.hibernate_ready);
        assert_eq!(wayland.ready_count, 2);

        // Unknown session, no session id: lock refused while
        // sleep stays plannable, so the fail-closed flag sets.
        let unknown = plan_session_readiness(SessionKind::Unknown, &ActuatorOptions::default());
        assert!(!unknown.lock_ready && unknown.sleep_ready);
        assert!(unknown.suspend_without_lock_readiness);
        assert!(unknown.needs_attention());
    }

    #[test]
    fn readiness_never_echoes_hostile_options() {
        let marker = "hostile-marker-9c1e";
        let opts = ActuatorOptions {
            hibernate_available: false,
            session_id: Some(format!("-{marker}\u{202e}{}", "x".repeat(10_000))),
            display: Some(format!("{marker}\u{1b}[31m{}", "y".repeat(10_000))),
        };
        let readiness = plan_session_readiness(SessionKind::X11, &opts);
        assert!(!readiness.lock_ready);
        assert!(!readiness.display_off_ready);
        assert!(!readiness.summary_line().contains(marker));
        assert!(!format!("{readiness:?}").contains(marker));
        assert!(readiness.summary_line().len() < 160);
    }

    #[test]
    fn request_window_caps_iteration_and_counts_omitted() {
        let requests = vec![IdleAction::SleepRequest; 100_000];
        let window = plan_request_window(
            &requests,
            SessionKind::X11,
            &ActuatorOptions::default(),
            usize::MAX,
        );
        assert_eq!(window.scanned, MAX_REQUEST_WINDOW);
        assert_eq!(window.omitted, 100_000 - MAX_REQUEST_WINDOW);
        assert_eq!(window.duplicates_in_window, MAX_REQUEST_WINDOW - 1);
        assert_eq!(window.distinct_in_window, 1);
        assert!(window.truncated);
        assert_eq!(window.batch.plans.len(), 1);

        // Zero budget scans and plans nothing (fail closed).
        let none = plan_request_window(&requests, SessionKind::X11, &ActuatorOptions::default(), 0);
        assert_eq!(none.scanned, 0);
        assert_eq!(none.omitted, 100_000);
        assert!(none.batch.plans.is_empty());

        // Benign mixed window: lock precedes sleep in the batch.
        let mixed = [
            IdleAction::SleepRequest,
            IdleAction::Lock,
            IdleAction::Lock,
            IdleAction::DisplayOff,
        ];
        let window = plan_request_window(&mixed, SessionKind::X11, &ActuatorOptions::default(), 16);
        assert_eq!(window.scanned, 4);
        assert_eq!(window.omitted, 0);
        assert_eq!(window.duplicates_in_window, 1);
        assert_eq!(window.distinct_in_window, 3);
        let actions: Vec<IdleAction> = window.batch.plans.iter().map(|p| p.action).collect();
        assert_eq!(actions, vec![IdleAction::Lock, IdleAction::SleepRequest]);
    }
}
