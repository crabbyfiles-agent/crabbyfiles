//! Lock screen / sign-in Leap-5 policy model, fail-closed.
//!
//! `docs/LOCK_SCREEN.md` and `docs/LOGIN_LOCK_INTEGRATION.md`
//! specify the compositor lock and authenticator wiring; account
//! settings carry sign-in option stubs. What was missing is the
//! pure policy layer between them: when the shell must lock
//! (idle, sleep, dynamic-lock proximity), how failed attempts
//! back off, which methods may unlock, and what the lock screen
//! may show. This module is that layer.
//!
//! Fail-closed rules, no exceptions:
//! - Only an explicit `AuthOutcome::Success` from a method that
//!   is both configured and currently available unlocks.
//! - Error, timeout, unavailable backend, unknown method, and
//!   attempts during lockout all keep the session locked and
//!   (except during lockout) count toward the next lockout.
//! - No credential material is ever stored here: no PIN, no
//!   password, no hash. Policy and audit only; verification
//!   belongs to the platform authenticator (PAM / Windows Hello /
//!   logind), which this model never impersonates.
//! - Lock-screen notification previews default to hidden.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const MAX_AUDIT: usize = 256;
pub const DEFAULT_MAX_ATTEMPTS: u32 = 5;
pub const DEFAULT_BASE_LOCKOUT_SECS: i64 = 30;
pub const MAX_LOCKOUT_SECS: i64 = 3600;
pub const MAX_IDLE_TIMEOUT_SECS: i64 = 24 * 3600;

// ---------------------------------------------------------------- methods

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthMethod {
    Password,
    Pin,
    Biometric,
    SecurityKey,
    PicturePassword,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Password => "password",
            AuthMethod::Pin => "pin",
            AuthMethod::Biometric => "biometric",
            AuthMethod::SecurityKey => "security-key",
            AuthMethod::PicturePassword => "picture-password",
        }
    }
    pub fn parse(s: &str) -> Option<AuthMethod> {
        match s.trim() {
            "password" => Some(AuthMethod::Password),
            "pin" => Some(AuthMethod::Pin),
            "biometric" => Some(AuthMethod::Biometric),
            "security-key" => Some(AuthMethod::SecurityKey),
            "picture-password" => Some(AuthMethod::PicturePassword),
            _ => None,
        }
    }
    /// Methods that must never be the *only* way in: hardware can
    /// vanish, so a knowledge factor stays required as fallback.
    pub fn needs_fallback(self) -> bool {
        matches!(self, AuthMethod::Biometric | AuthMethod::SecurityKey)
    }
}

/// What the platform authenticator reported. Anything that is not
/// `Success` is a failure; there is no "probably fine" outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthOutcome {
    Success,
    WrongCredential,
    Cancelled,
    Timeout,
    BackendError,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockState {
    Unlocked,
    Locked,
    /// Locked and refusing all attempts until the timestamp.
    Lockout {
        until_unix: i64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptVerdict {
    Unlocked,
    /// Still locked; attempts remaining before lockout.
    Refused {
        attempts_left: u32,
    },
    /// This failure triggered (or extended) a lockout.
    LockedOut {
        until_unix: i64,
    },
    /// Attempt made during an active lockout: refused without
    /// consulting the authenticator result at all.
    RefusedDuringLockout {
        until_unix: i64,
    },
    /// Method not configured/available: refused, counts as failure.
    MethodNotAllowed {
        attempts_left: u32,
    },
}

// ---------------------------------------------------------------- policy

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequireSignIn {
    Always,
    /// Only if away longer than the idle timeout.
    IfAway,
    Never,
}
impl RequireSignIn {
    pub fn as_str(self) -> &'static str {
        match self {
            RequireSignIn::Always => "always",
            RequireSignIn::IfAway => "if-away",
            RequireSignIn::Never => "never",
        }
    }
    pub fn parse(s: &str) -> Option<RequireSignIn> {
        match s.trim() {
            "always" => Some(RequireSignIn::Always),
            "if-away" => Some(RequireSignIn::IfAway),
            "never" => Some(RequireSignIn::Never),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewMode {
    HideAll,
    ShowSenderOnly,
    ShowAll,
}
impl PreviewMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PreviewMode::HideAll => "hide",
            PreviewMode::ShowSenderOnly => "sender",
            PreviewMode::ShowAll => "show",
        }
    }
    pub fn parse(s: &str) -> Option<PreviewMode> {
        match s.trim() {
            "hide" => Some(PreviewMode::HideAll),
            "sender" => Some(PreviewMode::ShowSenderOnly),
            "show" => Some(PreviewMode::ShowAll),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LockPolicy {
    /// 0 = never auto-lock on idle (allowed, but `warnings` flags it).
    pub idle_timeout_secs: i64,
    pub lock_on_sleep: bool,
    pub require_sign_in_after_sleep: RequireSignIn,
    /// Dynamic lock: lock when the paired device's signal drops
    /// below `dynamic_lock_rssi_dbm` for `dynamic_lock_grace_secs`.
    pub dynamic_lock: bool,
    pub dynamic_lock_rssi_dbm: i32,
    pub dynamic_lock_grace_secs: i64,
    pub max_attempts: u32,
    pub base_lockout_secs: i64,
    pub configured_methods: BTreeSet<AuthMethod>,
    pub preview_mode: PreviewMode,
    pub media_controls_on_lock: bool,
    pub widgets_on_lock: bool,
}

impl Default for LockPolicy {
    fn default() -> Self {
        LockPolicy {
            idle_timeout_secs: 900,
            lock_on_sleep: true,
            require_sign_in_after_sleep: RequireSignIn::Always,
            dynamic_lock: false,
            dynamic_lock_rssi_dbm: -80,
            dynamic_lock_grace_secs: 30,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            base_lockout_secs: DEFAULT_BASE_LOCKOUT_SECS,
            configured_methods: [AuthMethod::Password].into_iter().collect(),
            preview_mode: PreviewMode::HideAll,
            media_controls_on_lock: true,
            widgets_on_lock: false,
        }
    }
}

/// The only boolean spellings `to_text` emits.
fn parse_flag(v: &str) -> Option<bool> {
    match v {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

impl LockPolicy {
    /// Human warnings for risky-but-allowed combinations. These
    /// never silently "fix" the user's choice; Settings shows them.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        // `<= 0`, not just `== 0`: a forged/hand-edited
        // negative timeout also disables auto-lock
        // (`tick_idle` requires `> 0`) and must warn too.
        if self.idle_timeout_secs <= 0 {
            w.push("Auto-lock is off: the session stays unlocked until you lock it".into());
        }
        if !self.lock_on_sleep {
            w.push("Waking from sleep will not lock the session".into());
        }
        if self.require_sign_in_after_sleep == RequireSignIn::Never {
            w.push("No sign-in is required after sleep".into());
        }
        if self.configured_methods.is_empty() {
            w.push("No sign-in method is configured; unlock will be impossible".into());
        }
        if !self.configured_methods.is_empty()
            && self.configured_methods.iter().all(|m| m.needs_fallback())
        {
            w.push("Only hardware sign-in is configured; add a password or PIN fallback".into());
        }
        if self.require_sign_in_after_sleep == RequireSignIn::IfAway && self.idle_timeout_secs <= 0
        {
            w.push(
                "Sign-in after sleep is set to if-away but auto-lock is off, \
                 so no sign-in will be required after sleep"
                    .into(),
            );
        }
        if self.widgets_on_lock {
            w.push("Lock-screen widgets are visible before sign-in".into());
        }
        if self.preview_mode == PreviewMode::ShowAll {
            w.push("Notification contents are visible on the lock screen".into());
        }
        // Out-of-from_text-range forged values warn instead of
        // reporting clean (proof23).
        if self.idle_timeout_secs > MAX_IDLE_TIMEOUT_SECS {
            w.push("Auto-lock timeout is beyond the supported range".into());
        }
        if !(1..=20).contains(&self.max_attempts) {
            w.push("Maximum sign-in attempts is outside the supported range".into());
        }
        if !(1..=MAX_LOCKOUT_SECS).contains(&self.base_lockout_secs) {
            w.push("Lockout duration is outside the supported range".into());
        }
        if self.dynamic_lock
            && (!(-120..=-30).contains(&self.dynamic_lock_rssi_dbm)
                || !(0..=3600).contains(&self.dynamic_lock_grace_secs))
        {
            w.push("Dynamic lock proximity settings are outside the supported range".into());
        }
        w
    }

    /// Lockout duration for the n-th consecutive lockout (1-based):
    /// exponential backoff, capped.
    pub fn lockout_secs(&self, lockout_number: u32) -> i64 {
        let shift = lockout_number.saturating_sub(1).min(20);
        self.base_lockout_secs
            .saturating_mul(1i64 << shift)
            .min(MAX_LOCKOUT_SECS)
            .max(1)
    }

    pub fn to_text(&self) -> String {
        // Canonical export (proof25): forged numerics clamp
        // to the ranges from_text accepts, so a reload never
        // silently substitutes defaults for the policy.
        // Empty set encodes as explicit `none` (proof25):
        // an empty methods line stays corrupt-and-default.
        let methods: Vec<&str> = if self.configured_methods.is_empty() {
            vec!["none"]
        } else {
            self.configured_methods.iter().map(|m| m.as_str()).collect()
        };
        format!(
            "crabby-lock-policy\t1\nidle\t{}\nlock_on_sleep\t{}\nrequire\t{}\n\
             dynamic\t{}\t{}\t{}\nattempts\t{}\t{}\nmethods\t{}\npreview\t{}\n\
             media\t{}\nwidgets\t{}\n",
            self.idle_timeout_secs.clamp(0, MAX_IDLE_TIMEOUT_SECS),
            self.lock_on_sleep as u8,
            self.require_sign_in_after_sleep.as_str(),
            self.dynamic_lock as u8,
            self.dynamic_lock_rssi_dbm.clamp(-120, -30),
            self.dynamic_lock_grace_secs.clamp(0, 3600),
            self.max_attempts.clamp(1, 20),
            self.base_lockout_secs.clamp(1, MAX_LOCKOUT_SECS),
            methods.join(","),
            self.preview_mode.as_str(),
            self.media_controls_on_lock as u8,
            self.widgets_on_lock as u8,
        )
    }

    /// Corrupt or missing fields fall back to the safe default for
    /// that field, never to a permissive value: a hand-edited file
    /// cannot disable lockout or enable previews by accident.
    pub fn from_text(text: &str) -> LockPolicy {
        // The header is mandatory: headerless text is not a
        // lock policy, and safe defaults stand whole rather
        // than applying stray permissive lines.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-lock-policy\t1") {
            return LockPolicy::default();
        }
        // Canonical decimal only (the writer's spelling):
        // signed/leading-zero/padded numbers refuse the field
        // instead of being clamped or repaired into policy.
        fn canonical(v: &str) -> Option<i64> {
            foundation::text::canonical_i64_option(v)
        }
        let mut p = LockPolicy::default();
        // First VALID occurrence of each key stands: a later
        // duplicate line must not weaken an earlier strict
        // one (`idle 60` then `idle 0`), but a malformed first
        // line must not block a later stricter valid one
        // (`idle garbage` then `idle 60`) either.
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for line in lines {
            if seen.len() >= 9 {
                break;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if let Some(key) = parts.first() {
                if matches!(
                    *key,
                    "idle"
                        | "lock_on_sleep"
                        | "require"
                        | "dynamic"
                        | "attempts"
                        | "methods"
                        | "preview"
                        | "media"
                        | "widgets"
                ) && seen.contains(key)
                {
                    continue;
                }
            }
            let applied = match parts.as_slice() {
                ["idle", v] => match canonical(v) {
                    Some(n) if (0..=MAX_IDLE_TIMEOUT_SECS).contains(&n) => {
                        p.idle_timeout_secs = n;
                        true
                    }
                    _ => false,
                },
                ["lock_on_sleep", v] => match parse_flag(v) {
                    Some(b) => {
                        p.lock_on_sleep = b;
                        true
                    }
                    None => false,
                },
                ["require", v] => match RequireSignIn::parse(v).filter(|r| r.as_str() == *v) {
                    Some(r) => {
                        p.require_sign_in_after_sleep = r;
                        true
                    }
                    None => false,
                },
                // All-or-nothing: a partial dynamic line must
                // not enable dynamic lock with guessed fields
                // or block a later complete line.
                ["dynamic", on, rssi, grace] => {
                    match (parse_flag(on), canonical(rssi), canonical(grace)) {
                        (Some(b), Some(r), Some(g))
                            if (-120..=-30).contains(&r) && (0..=3600).contains(&g) =>
                        {
                            p.dynamic_lock = b;
                            p.dynamic_lock_rssi_dbm = r as i32;
                            p.dynamic_lock_grace_secs = g;
                            true
                        }
                        _ => false,
                    }
                }
                ["attempts", max, base] => match (canonical(max), canonical(base)) {
                    (Some(m), Some(b))
                        if (1..=20).contains(&m) && (1..=MAX_LOCKOUT_SECS).contains(&b) =>
                    {
                        p.max_attempts = m as u32;
                        p.base_lockout_secs = b;
                        true
                    }
                    _ => false,
                },
                ["methods", v] => {
                    // Every named method must be exact and
                    // distinct; junk is not filtered into a
                    // policy the file did not declare.
                    let mut set = BTreeSet::new();
                    // Explicit `none` means no method
                    // configured (proof25); empty stays
                    // corrupt and falls back to default.
                    let ok = *v == "none"
                        || v.split(',').all(|part| {
                            AuthMethod::parse(part)
                                .filter(|m| m.as_str() == part)
                                .is_some_and(|m| set.insert(m))
                        });
                    if ok {
                        p.configured_methods = set;
                        true
                    } else {
                        false
                    }
                }
                ["preview", v] => match PreviewMode::parse(v).filter(|m| m.as_str() == *v) {
                    Some(m) => {
                        p.preview_mode = m;
                        true
                    }
                    None => false,
                },
                ["media", v] => match parse_flag(v) {
                    Some(b) => {
                        p.media_controls_on_lock = b;
                        true
                    }
                    None => false,
                },
                ["widgets", v] => match parse_flag(v) {
                    Some(b) => {
                        p.widgets_on_lock = b;
                        true
                    }
                    None => false,
                },
                _ => false,
            };
            if applied {
                if let Some(key) = parts.first() {
                    seen.insert(key);
                }
            }
        }
        p
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        // Atomic replace, 0600 on Unix (shared surface store
        // writer): a crash mid-write never leaves a torn
        // policy crabby-lock/login would half-trust.
        crate::shell_surfaces::write_atomic(path, &self.to_text())
    }
    pub fn load_from(path: &Path) -> LockPolicy {
        LockPolicy::from_text(&crate::core::read_text_bounded(path, 64 * 1024))
    }
}

pub fn lock_policy_path(data_dir: &Path) -> PathBuf {
    data_dir.join("lock-policy.txt")
}

// ---------------------------------------------------------------- session

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockReason {
    Manual,
    IdleTimeout,
    Sleep,
    DynamicLock,
    Startup,
    /// Backend/compositor error: fail closed and lock.
    BackendError,
}
impl LockReason {
    pub fn as_str(self) -> &'static str {
        match self {
            LockReason::Manual => "manual",
            LockReason::IdleTimeout => "idle",
            LockReason::Sleep => "sleep",
            LockReason::DynamicLock => "dynamic-lock",
            LockReason::Startup => "startup",
            LockReason::BackendError => "backend-error",
        }
    }
}

/// Audit entry: what happened and when. Never carries credential
/// material or attempted values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockAuditEntry {
    pub at_unix: i64,
    pub event: String,
}

#[derive(Clone, Debug)]
pub struct LockSession {
    pub policy: LockPolicy,
    state: LockState,
    consecutive_failures: u32,
    lockouts: u32,
    audit: Vec<LockAuditEntry>,
    /// When the paired device was first seen below threshold.
    weak_since_unix: Option<i64>,
}

impl LockSession {
    /// A fresh session starts locked: startup is fail-closed until
    /// the platform authenticator proves the user.
    pub fn new(policy: LockPolicy, now_unix: i64) -> LockSession {
        let mut s = LockSession {
            policy,
            state: LockState::Locked,
            consecutive_failures: 0,
            lockouts: 0,
            audit: Vec::new(),
            weak_since_unix: None,
        };
        s.log(now_unix, "locked:startup");
        s
    }

    pub fn state(&self) -> LockState {
        self.state
    }
    pub fn is_locked(&self) -> bool {
        self.state != LockState::Unlocked
    }
    pub fn audit(&self) -> &[LockAuditEntry] {
        &self.audit
    }
    fn log(&mut self, at_unix: i64, event: &str) {
        // Coalesce consecutive repeats: spamming attempts
        // during a lockout (or re-locking) must not flood
        // the bounded audit and evict the lockout record.
        if self.audit.last().is_some_and(|e| e.event == event) {
            return;
        }
        self.audit.push(LockAuditEntry {
            at_unix,
            event: event.to_string(),
        });
        if self.audit.len() > MAX_AUDIT {
            let excess = self.audit.len() - MAX_AUDIT;
            self.audit.drain(..excess);
        }
    }

    pub fn lock(&mut self, reason: LockReason, now_unix: i64) {
        if matches!(self.state, LockState::Lockout { .. }) {
            return; // never shorten an active lockout by re-locking
        }
        if self.state == LockState::Locked {
            // Already locked: re-locking is not a new event.
            // Logging alternating reasons would flood the
            // bounded audit and evict the unlock record
            // (proof36).
            self.weak_since_unix = None;
            return;
        }
        self.state = LockState::Locked;
        self.weak_since_unix = None;
        self.log(now_unix, &format!("locked:{}", reason.as_str()));
    }

    /// One unlock attempt. `available` is what the platform says
    /// can run right now (hardware present, backend up); a method
    /// must be configured AND available AND report Success.
    pub fn attempt(
        &mut self,
        method: AuthMethod,
        outcome: AuthOutcome,
        available: &BTreeSet<AuthMethod>,
        now_unix: i64,
    ) -> AttemptVerdict {
        if self.state == LockState::Unlocked {
            // Probing credentials against an unlocked session
            // leaves a (coalesced) audit trace instead of
            // silently reporting Unlocked (proof36).
            self.log(now_unix, "attempt-while-unlocked");
            return AttemptVerdict::Unlocked;
        }
        if let LockState::Lockout { until_unix } = self.state {
            if now_unix < until_unix {
                self.log(now_unix, "refused:during-lockout");
                return AttemptVerdict::RefusedDuringLockout { until_unix };
            }
            self.state = LockState::Locked; // lockout expired
        }
        if !self.policy.configured_methods.contains(&method) || !available.contains(&method) {
            let verdict = self.register_failure(now_unix, "method-not-allowed");
            return match verdict {
                AttemptVerdict::Refused { attempts_left } => {
                    AttemptVerdict::MethodNotAllowed { attempts_left }
                }
                other => other,
            };
        }
        match outcome {
            AuthOutcome::Success => {
                self.state = LockState::Unlocked;
                self.consecutive_failures = 0;
                self.lockouts = 0;
                self.log(now_unix, &format!("unlocked:{}", method.as_str()));
                AttemptVerdict::Unlocked
            }
            other => {
                let tag = match other {
                    AuthOutcome::WrongCredential => "wrong-credential",
                    AuthOutcome::Cancelled => "cancelled",
                    AuthOutcome::Timeout => "timeout",
                    AuthOutcome::BackendError => "backend-error",
                    AuthOutcome::Unavailable => "unavailable",
                    AuthOutcome::Success => unreachable!(),
                };
                self.register_failure(now_unix, tag)
            }
        }
    }

    fn register_failure(&mut self, now_unix: i64, tag: &str) -> AttemptVerdict {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.log(now_unix, &format!("refused:{tag}"));
        if self.consecutive_failures >= self.policy.max_attempts.max(1) {
            self.lockouts = self.lockouts.saturating_add(1);
            // Saturating: an attempt stamped near i64::MAX
            // (hostile/forged clock) must still lock out,
            // not overflow-panic or wrap into the past.
            let until = now_unix.saturating_add(self.policy.lockout_secs(self.lockouts));
            self.state = LockState::Lockout { until_unix: until };
            self.consecutive_failures = 0;
            self.log(now_unix, "lockout-started");
            AttemptVerdict::LockedOut { until_unix: until }
        } else {
            AttemptVerdict::Refused {
                attempts_left: self.policy.max_attempts - self.consecutive_failures,
            }
        }
    }

    /// Idle check: lock if unlocked and idle past the timeout.
    /// Returns true when this call locked the session.
    pub fn tick_idle(&mut self, idle_secs: i64, now_unix: i64) -> bool {
        if self.state == LockState::Unlocked
            && self.policy.idle_timeout_secs > 0
            && idle_secs >= self.policy.idle_timeout_secs
        {
            self.lock(LockReason::IdleTimeout, now_unix);
            true
        } else {
            false
        }
    }

    /// Sleep/wake decision. `away_secs` is how long the machine
    /// slept. Returns true when the session must be (or stay)
    /// locked on wake.
    pub fn on_wake(&mut self, away_secs: i64, now_unix: i64) -> bool {
        let must = self.policy.lock_on_sleep
            && match self.policy.require_sign_in_after_sleep {
                RequireSignIn::Always => true,
                RequireSignIn::IfAway => {
                    // A negative away duration is unknown, not
                    // a short sleep: fail closed and lock.
                    away_secs < 0
                        || (self.policy.idle_timeout_secs > 0
                            && away_secs >= self.policy.idle_timeout_secs)
                }
                RequireSignIn::Never => false,
            };
        if must && self.state == LockState::Unlocked {
            self.lock(LockReason::Sleep, now_unix);
        }
        self.is_locked()
    }

    /// Dynamic-lock proximity sample. `rssi_dbm: None` means the
    /// paired device is not seen at all, which counts as weak.
    /// Locks only after the signal stays weak for the grace period;
    /// a strong sample resets the clock.
    pub fn proximity_sample(&mut self, rssi_dbm: Option<i32>, now_unix: i64) -> bool {
        if !self.policy.dynamic_lock || self.state != LockState::Unlocked {
            return false;
        }
        // A positive dBm sample is not a real paired-device
        // signal and counts as weak, never as strong; a
        // forged out-of-range threshold clamps to the
        // supported band for the comparison.
        let threshold = self.policy.dynamic_lock_rssi_dbm.clamp(-120, -30);
        let weak = rssi_dbm.map(|r| r > 0 || r < threshold).unwrap_or(true);
        if !weak {
            self.weak_since_unix = None;
            return false;
        }
        let since = *self.weak_since_unix.get_or_insert(now_unix);
        // Saturating subtraction: a clock step (or forged
        // stamp) from i64::MAX to i64::MIN must not
        // overflow; a backwards step reads as "not yet"
        // rather than a huge elapsed span. A negative
        // (forged) grace clamps to 0, i.e. lock at once —
        // the fail-closed direction.
        if now_unix.saturating_sub(since) >= self.policy.dynamic_lock_grace_secs.max(0)
            && now_unix >= since
        {
            self.lock(LockReason::DynamicLock, now_unix);
            true
        } else {
            false
        }
    }

    /// What a notification may show on the lock screen:
    /// (title, body) after redaction. Hidden mode shows neither,
    /// sender mode shows only who it is from.
    pub fn redact_notification(&self, sender: &str, title: &str, body: &str) -> (String, String) {
        match self.policy.preview_mode {
            PreviewMode::HideAll => ("Notification".into(), String::new()),
            PreviewMode::ShowSenderOnly => (clean_lock_sender(sender), String::new()),
            PreviewMode::ShowAll => (title.to_string(), body.to_string()),
        }
    }
}

/// Sender shown on the lock screen: spoof/control chars are
/// stripped (a bidi override must not rename the sender) and
/// a blank/spoof-only sender falls back to the generic label.
pub(crate) fn clean_lock_sender(sender: &str) -> String {
    let cleaned: String = sender
        .chars()
        .filter(|c| !c.is_control() && !crate::notification_center_model::is_spoof_char(*c))
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "Notification".into()
    } else {
        cleaned.to_string()
    }
}

// ---------------------------------------------------------- lock schedule

/// Most quiet windows a [`LockSchedule`] keeps; extras are
/// counted as rejected, never silently merged.
pub const MAX_QUIET_WINDOWS: usize = 16;
/// Minutes in a week; the schedule scan bound.
pub const MINUTES_PER_WEEK: u32 = 7 * 24 * 60;
/// Longest grace period after quiet hours begin before a
/// scheduled lock is due.
pub const MAX_SCHEDULE_GRACE_MINS: u32 = 240;

/// One recurring quiet window, e.g. weeknights 22:00–07:00.
///
/// `days_mask` bit 0 is Monday … bit 6 is Sunday, naming
/// the day the window *starts*. `end_minute <= start_minute`
/// wraps past midnight into the next day (so Friday
/// 22:00–07:00 covers Saturday morning); equal start/end
/// means the whole masked day. Minutes are local
/// wall-clock minutes of day; the caller resolves the
/// timezone, this model never guesses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuietWindow {
    pub days_mask: u8,
    pub start_minute: u16,
    pub end_minute: u16,
}

impl QuietWindow {
    pub const WEEKDAYS: u8 = 0b001_1111;
    pub const WEEKEND: u8 = 0b110_0000;
    pub const EVERY_DAY: u8 = 0b111_1111;

    pub fn new(days_mask: u8, start_minute: u16, end_minute: u16) -> QuietWindow {
        QuietWindow {
            days_mask: days_mask & 0x7f,
            start_minute: start_minute.min(1439),
            end_minute: end_minute.min(1439),
        }
    }

    /// `weekday` is 0 = Monday … 6 = Sunday (taken mod 7);
    /// `minute` is taken mod 1440, so hostile values clamp
    /// instead of panicking.
    pub fn contains(&self, weekday: u8, minute: u16) -> bool {
        let day = weekday % 7;
        let minute = minute % 1440;
        let starts_today = self.days_mask & (1 << day) != 0;
        let started_yesterday = self.days_mask & (1 << ((day + 6) % 7)) != 0;
        if self.start_minute == self.end_minute {
            starts_today
        } else if self.start_minute < self.end_minute {
            starts_today && minute >= self.start_minute && minute < self.end_minute
        } else {
            (starts_today && minute >= self.start_minute)
                || (started_yesterday && minute < self.end_minute)
        }
    }
}

/// Scheduled tightening of the lock policy: quiet hours
/// (nights, weekends, focus blocks) during which the
/// session locks sooner, previews hide, and optionally a
/// lock falls due at the start of the window.
///
/// Fail-closed like the rest of this module: a schedule
/// can only *tighten* the base [`LockPolicy`], never
/// loosen it. The effective idle timeout is the shorter
/// of the policy's and the quiet cap (a cap also turns
/// auto-lock on during quiet hours when the policy has it
/// off), and previews are hidden during quiet hours
/// whatever the policy says. Outside quiet hours the base
/// policy stands exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockSchedule {
    windows: Vec<QuietWindow>,
    rejected_windows: usize,
    /// Idle cap during quiet hours, seconds; 0 = no cap.
    pub quiet_idle_cap_secs: i64,
    /// Lock when quiet hours begin (after `grace_mins`).
    pub lock_on_quiet_start: bool,
    pub grace_mins: u32,
}

impl LockSchedule {
    pub fn new(
        windows: Vec<QuietWindow>,
        quiet_idle_cap_secs: i64,
        lock_on_quiet_start: bool,
        grace_mins: u32,
    ) -> LockSchedule {
        let rejected_windows = windows.len().saturating_sub(MAX_QUIET_WINDOWS);
        LockSchedule {
            windows: windows
                .into_iter()
                .take(MAX_QUIET_WINDOWS)
                .map(|w| QuietWindow::new(w.days_mask, w.start_minute, w.end_minute))
                .collect(),
            rejected_windows,
            quiet_idle_cap_secs: quiet_idle_cap_secs.clamp(0, MAX_IDLE_TIMEOUT_SECS),
            lock_on_quiet_start,
            grace_mins: grace_mins.min(MAX_SCHEDULE_GRACE_MINS),
        }
    }

    pub fn windows(&self) -> &[QuietWindow] {
        &self.windows
    }

    pub fn in_quiet(&self, weekday: u8, minute: u16) -> bool {
        self.windows.iter().any(|w| w.contains(weekday, minute))
    }

    /// Human warnings, mirroring [`LockPolicy::warnings`]:
    /// surfaced in Settings, never silently repaired.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.windows.is_empty() {
            w.push("No quiet hours are scheduled".into());
        }
        if self.rejected_windows > 0 {
            w.push(format!(
                "{} quiet windows over the limit of {MAX_QUIET_WINDOWS} were ignored",
                self.rejected_windows
            ));
        }
        if !self.windows.is_empty() && self.minutes_until_change(0, 0).is_none() {
            w.push("Quiet hours cover the whole week".into());
        }
        w
    }

    /// Minutes until quiet state next flips, scanning at
    /// most one week; `None` when it never flips (always
    /// or never quiet).
    fn minutes_until_change(&self, weekday: u8, minute: u16) -> Option<u32> {
        let now = self.in_quiet(weekday, minute);
        (1..=MINUTES_PER_WEEK).find(|&step| {
            let (d, m) = add_minutes(weekday, minute, step);
            self.in_quiet(d, m) != now
        })
    }

    /// Minutes the current quiet stretch has already run,
    /// capped at one week.
    fn minutes_since_quiet_start(&self, weekday: u8, minute: u16) -> u32 {
        let mut since = 0;
        while since < MINUTES_PER_WEEK {
            let (d, m) = add_minutes(weekday, minute, MINUTES_PER_WEEK - since - 1);
            if !self.in_quiet(d, m) {
                break;
            }
            since += 1;
        }
        since
    }

    /// The plan for one local wall-clock moment. Pure: the
    /// shell feeds it the clock and applies the result
    /// (idle timer, preview mode, scheduled lock).
    pub fn evaluate(&self, policy: &LockPolicy, weekday: u8, minute: u16) -> SchedulePlan {
        let weekday = weekday % 7;
        let minute = minute % 1440;
        let in_quiet = self.in_quiet(weekday, minute);
        let effective_idle_secs = if in_quiet && self.quiet_idle_cap_secs > 0 {
            if policy.idle_timeout_secs <= 0 {
                self.quiet_idle_cap_secs
            } else {
                policy.idle_timeout_secs.min(self.quiet_idle_cap_secs)
            }
        } else {
            policy.idle_timeout_secs
        };
        let lock_due = in_quiet
            && self.lock_on_quiet_start
            && self.minutes_since_quiet_start(weekday, minute) >= self.grace_mins;
        SchedulePlan {
            in_quiet,
            effective_idle_secs,
            effective_preview: if in_quiet {
                PreviewMode::HideAll
            } else {
                policy.preview_mode
            },
            lock_due,
            minutes_until_change: self.minutes_until_change(weekday, minute),
            rejected_windows: self.rejected_windows,
        }
    }
}

/// Add `step` minutes to a (weekday, minute) pair, wrapping
/// the week. `step` is bounded by the callers' scans.
fn add_minutes(weekday: u8, minute: u16, step: u32) -> (u8, u16) {
    let total =
        (u32::from(weekday % 7) * 1440 + u32::from(minute % 1440) + step) % MINUTES_PER_WEEK;
    ((total / 1440) as u8, (total % 1440) as u16)
}

/// What the schedule wants at one moment; see
/// [`LockSchedule::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedulePlan {
    pub in_quiet: bool,
    /// Idle timeout to enforce now (never looser than the
    /// base policy during quiet hours).
    pub effective_idle_secs: i64,
    pub effective_preview: PreviewMode,
    /// A scheduled lock is due now (quiet start + grace
    /// passed). The shell locks once and re-evaluates;
    /// this stays true while quiet lasts.
    pub lock_due: bool,
    /// Minutes until quiet state flips, for the next
    /// timer; `None` if it never flips within a week.
    pub minutes_until_change: Option<u32>,
    pub rejected_windows: usize,
}

impl SchedulePlan {
    pub fn summary(&self) -> String {
        let state = if self.in_quiet {
            "quiet hours"
        } else {
            "normal hours"
        };
        let next = match self.minutes_until_change {
            Some(m) => format!(", changes in {m} min"),
            None => ", no change this week".to_string(),
        };
        let lock = if self.lock_due { ", lock due" } else { "" };
        format!("{state}{next}{lock}")
    }
}

// ---------------------------------------------------------- sign-in readiness

/// Whether the user can actually get back in, assessed
/// before they need to: Settings shows this next to the
/// sign-in options, and the lock screen uses it to pick
/// which method to offer first instead of presenting a
/// method whose hardware is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadinessVerdict {
    /// A configured method is available, with a knowledge
    /// fallback behind any hardware method.
    Ready,
    /// Sign-in works, but every usable method needs
    /// hardware that can vanish; add a password/PIN.
    HardwareOnly,
    /// Nothing is configured: unlocking is impossible.
    NoMethodConfigured,
    /// Methods are configured but none is available now
    /// (hardware absent, backend down).
    NoMethodAvailable,
    /// Attempts are refused until the lockout expires,
    /// whatever methods exist.
    LockedOut { until_unix: i64 },
}

impl ReadinessVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            ReadinessVerdict::Ready => "ready",
            ReadinessVerdict::HardwareOnly => "hardware-only",
            ReadinessVerdict::NoMethodConfigured => "no-method-configured",
            ReadinessVerdict::NoMethodAvailable => "no-method-available",
            ReadinessVerdict::LockedOut { .. } => "locked-out",
        }
    }
}

/// One readiness assessment. Method names only — never
/// credential material, which this module never holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInReadiness {
    pub verdict: ReadinessVerdict,
    pub already_unlocked: bool,
    /// Configured and available now, in offer order
    /// (fastest first: biometric, security key, PIN,
    /// password, picture password).
    pub usable_methods: Vec<AuthMethod>,
    /// Configured but not available now, same order.
    pub unavailable_methods: Vec<AuthMethod>,
    /// The method to offer first, if any is usable.
    pub recommended: Option<AuthMethod>,
    /// A usable password/PIN/picture password exists, so
    /// losing hardware cannot lock the user out.
    pub has_knowledge_fallback: bool,
    /// Failures left before the next lockout (0 while
    /// locked out).
    pub attempts_remaining: u32,
    /// Seconds until attempts are accepted again; 0 when
    /// not locked out.
    pub lockout_remaining_secs: i64,
}

impl SignInReadiness {
    pub fn can_sign_in(&self) -> bool {
        matches!(
            self.verdict,
            ReadinessVerdict::Ready | ReadinessVerdict::HardwareOnly
        )
    }

    /// One-line summary for Settings / the lock screen,
    /// e.g. `Ready: sign in with biometric (password
    /// fallback available)`.
    pub fn summary(&self) -> String {
        match self.verdict {
            ReadinessVerdict::Ready => {
                let first = self.recommended.map(|m| m.as_str()).unwrap_or("password");
                if self.usable_methods.len() > 1 {
                    format!(
                        "Ready: sign in with {first} ({} methods available)",
                        self.usable_methods.len()
                    )
                } else {
                    format!("Ready: sign in with {first}")
                }
            }
            ReadinessVerdict::HardwareOnly => {
                let first = self
                    .recommended
                    .map(|m| m.as_str())
                    .unwrap_or("security-key");
                format!("Sign-in works with {first}, but no password or PIN fallback is available")
            }
            ReadinessVerdict::NoMethodConfigured => {
                "No sign-in method is configured; unlocking will be impossible".to_string()
            }
            ReadinessVerdict::NoMethodAvailable => {
                let names: Vec<&str> = self
                    .unavailable_methods
                    .iter()
                    .map(|m| m.as_str())
                    .collect();
                format!(
                    "Configured sign-in ({}) is not available right now",
                    names.join(", ")
                )
            }
            ReadinessVerdict::LockedOut { .. } => format!(
                "Too many failed attempts; try again in {}s",
                self.lockout_remaining_secs.max(0)
            ),
        }
    }
}

/// Offer order, fastest first. A fixed table over the
/// closed method enum — every method appears exactly once.
const OFFER_ORDER: [AuthMethod; 5] = [
    AuthMethod::Biometric,
    AuthMethod::SecurityKey,
    AuthMethod::Pin,
    AuthMethod::Password,
    AuthMethod::PicturePassword,
];

impl LockSession {
    /// Assess sign-in readiness against what the platform
    /// says can run right now. Pure: reads state, changes
    /// nothing, and never consults an authenticator, so it
    /// is safe to call on every Settings/lock-screen paint.
    /// An expired lockout reads as locked-and-ready, the
    /// same way [`LockSession::attempt`] treats it.
    pub fn readiness(&self, available: &BTreeSet<AuthMethod>, now_unix: i64) -> SignInReadiness {
        let usable_methods: Vec<AuthMethod> = OFFER_ORDER
            .into_iter()
            .filter(|m| self.policy.configured_methods.contains(m) && available.contains(m))
            .collect();
        let unavailable_methods: Vec<AuthMethod> = OFFER_ORDER
            .into_iter()
            .filter(|m| self.policy.configured_methods.contains(m) && !available.contains(m))
            .collect();
        let has_knowledge_fallback = usable_methods.iter().any(|m| !m.needs_fallback());
        let lockout_until = match self.state {
            LockState::Lockout { until_unix } if now_unix < until_unix => Some(until_unix),
            _ => None,
        };
        let verdict = if let Some(until_unix) = lockout_until {
            ReadinessVerdict::LockedOut { until_unix }
        } else if self.policy.configured_methods.is_empty() {
            ReadinessVerdict::NoMethodConfigured
        } else if usable_methods.is_empty() {
            ReadinessVerdict::NoMethodAvailable
        } else if !has_knowledge_fallback {
            ReadinessVerdict::HardwareOnly
        } else {
            ReadinessVerdict::Ready
        };
        SignInReadiness {
            verdict,
            already_unlocked: self.state == LockState::Unlocked,
            recommended: usable_methods.first().copied(),
            usable_methods,
            unavailable_methods,
            has_knowledge_fallback,
            attempts_remaining: if lockout_until.is_some() {
                0
            } else {
                self.policy
                    .max_attempts
                    .max(1)
                    .saturating_sub(self.consecutive_failures)
            },
            // Saturating: a forged clock at i64::MIN against
            // a lockout near i64::MAX must not overflow.
            lockout_remaining_secs: lockout_until
                .map(|until| until.saturating_sub(now_unix).max(0))
                .unwrap_or(0),
        }
    }
}

// ------------------------------------------------------------------
// Audit digest, lockout ladder, auth-method catalog search
// ------------------------------------------------------------------

/// What one audit event was, classified from its stored tag.
/// Classification is by known prefix only and never echoes
/// the event text back, so a forged audit entry cannot smuggle
/// arbitrary text into a summary surface through the digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditEventKind {
    Locked,
    Unlocked,
    Refused,
    LockoutStarted,
    AttemptWhileUnlocked,
    Other,
}

impl AuditEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditEventKind::Locked => "locked",
            AuditEventKind::Unlocked => "unlocked",
            AuditEventKind::Refused => "refused",
            AuditEventKind::LockoutStarted => "lockout-started",
            AuditEventKind::AttemptWhileUnlocked => "attempt-while-unlocked",
            AuditEventKind::Other => "other",
        }
    }

    /// Whether the event records a failed or refused attempt
    /// (as opposed to a lock/unlock transition).
    pub fn is_failure_like(self) -> bool {
        matches!(
            self,
            AuditEventKind::Refused
                | AuditEventKind::LockoutStarted
                | AuditEventKind::AttemptWhileUnlocked
        )
    }
}

/// Classify one stored audit tag. Only the prefixes
/// [`LockSession`] itself writes are recognised; anything
/// else is `Other`, however it is spelled.
pub fn classify_audit_event(event: &str) -> AuditEventKind {
    // Bounded look at the tag: real tags are short, and a
    // forged megabyte tag must not be scanned whole.
    let head: String = event.chars().take(64).collect();
    if head.starts_with("locked:") {
        AuditEventKind::Locked
    } else if head.starts_with("unlocked:") {
        AuditEventKind::Unlocked
    } else if head.starts_with("refused:") || head == "refused" {
        AuditEventKind::Refused
    } else if head == "lockout-started" {
        AuditEventKind::LockoutStarted
    } else if head == "attempt-while-unlocked" {
        AuditEventKind::AttemptWhileUnlocked
    } else {
        AuditEventKind::Other
    }
}

/// Counts and span of a lock audit trail, for a security
/// surface answering "what happened, and is someone guessing?".
/// Carries counts and timestamps only — never event text and
/// never credential material, which the audit itself never
/// holds either.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockAuditDigest {
    /// Entries actually scanned (at most [`MAX_AUDIT`], the
    /// most recent ones when the input is longer).
    pub scanned: usize,
    /// The input held more entries than were scanned.
    pub truncated_input: bool,
    pub locked: usize,
    pub unlocked: usize,
    pub refused: usize,
    pub lockouts_started: usize,
    pub attempts_while_unlocked: usize,
    pub other: usize,
    /// Refused + lockout-started + attempt-while-unlocked.
    pub failure_like: usize,
    pub first_at_unix: Option<i64>,
    pub last_at_unix: Option<i64>,
    /// `last - first` over scanned entries, saturating and
    /// never negative even if stamps arrive out of order.
    pub span_secs: i64,
    pub latest_kind: Option<AuditEventKind>,
}

impl LockAuditDigest {
    /// One bounded line, e.g. `12 lock events, 3 refused,
    /// 1 lockout`.
    pub fn summary_line(&self) -> String {
        if self.scanned == 0 {
            return "No lock events recorded".to_string();
        }
        let mut line = format!("{} lock events", self.scanned);
        if self.refused > 0 {
            line.push_str(&format!(", {} refused", self.refused));
        }
        if self.lockouts_started > 0 {
            line.push_str(&format!(", {} lockout(s)", self.lockouts_started));
        }
        if self.truncated_input {
            line.push_str(" (most recent shown)");
        }
        line
    }
}

/// Digest an audit trail. Scans at most the most recent
/// [`MAX_AUDIT`] entries, so a forged or restored trail of
/// any length costs bounded work.
pub fn lock_audit_digest(entries: &[LockAuditEntry]) -> LockAuditDigest {
    let start = entries.len().saturating_sub(MAX_AUDIT);
    let scanned_entries = &entries[start..];
    let mut digest = LockAuditDigest {
        scanned: scanned_entries.len(),
        truncated_input: start > 0,
        ..Default::default()
    };
    let mut min_at: Option<i64> = None;
    let mut max_at: Option<i64> = None;
    for entry in scanned_entries {
        let kind = classify_audit_event(&entry.event);
        match kind {
            AuditEventKind::Locked => digest.locked += 1,
            AuditEventKind::Unlocked => digest.unlocked += 1,
            AuditEventKind::Refused => digest.refused += 1,
            AuditEventKind::LockoutStarted => digest.lockouts_started += 1,
            AuditEventKind::AttemptWhileUnlocked => digest.attempts_while_unlocked += 1,
            AuditEventKind::Other => digest.other += 1,
        }
        if kind.is_failure_like() {
            digest.failure_like += 1;
        }
        min_at = Some(min_at.map_or(entry.at_unix, |m| m.min(entry.at_unix)));
        max_at = Some(max_at.map_or(entry.at_unix, |m| m.max(entry.at_unix)));
        digest.latest_kind = Some(kind);
    }
    digest.first_at_unix = scanned_entries.first().map(|e| e.at_unix);
    digest.last_at_unix = scanned_entries.last().map(|e| e.at_unix);
    digest.span_secs = match (min_at, max_at) {
        (Some(lo), Some(hi)) => hi.saturating_sub(lo).max(0),
        _ => 0,
    };
    digest
}

/// Most lockout steps one ladder plan projects. Beyond this
/// the wait is at the cap anyway; the bound keeps a settings
/// preview from rendering an unbounded table.
pub const MAX_LOCKOUT_LADDER_STEPS: usize = 16;

/// One rung of a [`LockoutLadderPlan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockoutStep {
    /// 1-based lockout number, as [`LockPolicy::lockout_secs`]
    /// takes it.
    pub lockout_number: u32,
    pub wait_secs: i64,
    /// Total waiting time through this rung, saturating.
    pub cumulative_secs: i64,
    /// This rung's wait is at the [`MAX_LOCKOUT_SECS`] cap.
    pub capped: bool,
}

/// What repeated failure costs under a policy: the wait at
/// each successive lockout and the cumulative total, so a
/// settings surface can show "5 wrong tries, then 30s, 1m,
/// 2m…" before the user commits to the policy. Projection
/// only — it neither locks anything nor counts attempts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockoutLadderPlan {
    pub steps: Vec<LockoutStep>,
    /// Failed attempts allowed before each lockout.
    pub attempts_per_lockout: u32,
    pub total_wait_secs: i64,
    /// First rung at the cap, if the ladder reaches it.
    pub cap_reached_at: Option<u32>,
}

impl LockoutLadderPlan {
    /// One bounded line, e.g. `5 attempts per lockout; waits
    /// 30s, 60s, 120s (210s total)`.
    pub fn summary_line(&self) -> String {
        if self.steps.is_empty() {
            return format!("{} attempts per lockout", self.attempts_per_lockout);
        }
        let waits: Vec<String> = self
            .steps
            .iter()
            .map(|s| format!("{}s", s.wait_secs))
            .collect();
        format!(
            "{} attempts per lockout; waits {} ({}s total)",
            self.attempts_per_lockout,
            waits.join(", "),
            self.total_wait_secs
        )
    }
}

/// Project `steps` lockouts under `policy` (clamped to
/// [`MAX_LOCKOUT_LADDER_STEPS`]). Waits come from
/// [`LockPolicy::lockout_secs`] itself, so the ladder can
/// never promise a shorter wait than the session enforces,
/// whatever hostile values the policy carries.
pub fn plan_lockout_ladder(policy: &LockPolicy, steps: usize) -> LockoutLadderPlan {
    let steps = steps.min(MAX_LOCKOUT_LADDER_STEPS);
    let mut plan = LockoutLadderPlan {
        attempts_per_lockout: policy.max_attempts.max(1),
        ..Default::default()
    };
    let mut cumulative: i64 = 0;
    for i in 0..steps {
        let lockout_number = (i as u32).saturating_add(1);
        let wait_secs = policy.lockout_secs(lockout_number);
        cumulative = cumulative.saturating_add(wait_secs);
        let capped = wait_secs >= MAX_LOCKOUT_SECS;
        if capped && plan.cap_reached_at.is_none() {
            plan.cap_reached_at = Some(lockout_number);
        }
        plan.steps.push(LockoutStep {
            lockout_number,
            wait_secs,
            cumulative_secs: cumulative,
            capped,
        });
    }
    plan.total_wait_secs = cumulative;
    plan
}

/// Whether a sign-in method is something the user knows or
/// something they have: the distinction readiness and
/// fallback warnings turn on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMethodClass {
    Knowledge,
    Hardware,
}

/// One sign-in method in the catalog a settings surface
/// lists or searches. Names and class only — this module
/// never holds credential material to catalogue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthMethodCatalogEntry {
    pub method: AuthMethod,
    pub label: &'static str,
    pub class: AuthMethodClass,
    pub needs_fallback: bool,
}

#[rustfmt::skip]
const AUTH_METHOD_CATALOG: [AuthMethodCatalogEntry; 5] = [
    AuthMethodCatalogEntry { method: AuthMethod::Password, label: "Password", class: AuthMethodClass::Knowledge, needs_fallback: false },
    AuthMethodCatalogEntry { method: AuthMethod::Pin, label: "PIN", class: AuthMethodClass::Knowledge, needs_fallback: false },
    AuthMethodCatalogEntry { method: AuthMethod::Biometric, label: "Biometric", class: AuthMethodClass::Hardware, needs_fallback: true },
    AuthMethodCatalogEntry { method: AuthMethod::SecurityKey, label: "Security key", class: AuthMethodClass::Hardware, needs_fallback: true },
    AuthMethodCatalogEntry { method: AuthMethod::PicturePassword, label: "Picture password", class: AuthMethodClass::Knowledge, needs_fallback: false },
];

/// Every sign-in method, in declaration order.
pub fn auth_method_catalog() -> &'static [AuthMethodCatalogEntry] {
    &AUTH_METHOD_CATALOG
}

/// Longest auth-method search query scanned, in chars.
pub const MAX_AUTH_METHOD_QUERY_CHARS: usize = 32;

/// Search the auth-method catalog by label or stored name
/// (`security-key`, `pin`, …). The query is bounded,
/// lowercased, and whitespace-collapsed; an empty query
/// returns the whole catalog (a settings list's resting
/// state). At most `limit` entries return, in catalog order.
pub fn search_auth_methods(query: &str, limit: usize) -> Vec<AuthMethodCatalogEntry> {
    let bounded: String = query.chars().take(MAX_AUTH_METHOD_QUERY_CHARS).collect();
    let needle = bounded
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    AUTH_METHOD_CATALOG
        .iter()
        .filter(|entry| {
            needle.is_empty()
                || entry.label.to_lowercase().contains(&needle)
                || entry.method.as_str().contains(&needle)
                || entry.method.as_str().replace('-', " ").contains(&needle)
        })
        .take(limit.min(AUTH_METHOD_CATALOG.len()))
        .copied()
        .collect()
}

#[cfg(test)]
mod shell_scope_lock_tests {
    use super::*;

    fn entry(at_unix: i64, event: &str) -> LockAuditEntry {
        LockAuditEntry {
            at_unix,
            event: event.to_string(),
        }
    }

    #[test]
    fn audit_digest_counts_kinds_and_span() {
        let entries = vec![
            entry(100, "locked:startup"),
            entry(160, "refused:wrong-credential"),
            entry(170, "refused:method-not-allowed"),
            entry(180, "lockout-started"),
            entry(300, "unlocked:password"),
            entry(310, "attempt-while-unlocked"),
            entry(320, "something-forged"),
        ];
        let digest = lock_audit_digest(&entries);
        assert_eq!(digest.scanned, 7);
        assert!(!digest.truncated_input);
        assert_eq!(digest.locked, 1);
        assert_eq!(digest.unlocked, 1);
        assert_eq!(digest.refused, 2);
        assert_eq!(digest.lockouts_started, 1);
        assert_eq!(digest.attempts_while_unlocked, 1);
        assert_eq!(digest.other, 1);
        assert_eq!(digest.failure_like, 4);
        assert_eq!(digest.first_at_unix, Some(100));
        assert_eq!(digest.last_at_unix, Some(320));
        assert_eq!(digest.span_secs, 220);
        assert_eq!(digest.latest_kind, Some(AuditEventKind::Other));
        assert!(digest.summary_line().contains("7 lock events"));
        assert!(digest.summary_line().contains("2 refused"));
        // Classification recognises only tags the session writes.
        assert_eq!(
            classify_audit_event("locked:manual"),
            AuditEventKind::Locked
        );
        assert_eq!(classify_audit_event("locked"), AuditEventKind::Other);
        assert_eq!(classify_audit_event(""), AuditEventKind::Other);
    }

    #[test]
    fn audit_digest_scans_only_most_recent_bounded_tail() {
        let mut entries: Vec<LockAuditEntry> =
            (0..300).map(|i| entry(i, "refused:timeout")).collect();
        entries.push(entry(i64::MAX, "unlocked:pin"));
        let digest = lock_audit_digest(&entries);
        assert_eq!(digest.scanned, MAX_AUDIT);
        assert!(digest.truncated_input);
        assert_eq!(digest.unlocked, 1);
        assert_eq!(digest.refused, MAX_AUDIT - 1);
        assert_eq!(digest.latest_kind, Some(AuditEventKind::Unlocked));
        assert!(digest.summary_line().contains("most recent shown"));
        // Out-of-order and extreme stamps: span saturates,
        // never wraps negative.
        let digest = lock_audit_digest(&[
            entry(i64::MAX, "locked:manual"),
            entry(i64::MIN, "locked:idle"),
        ]);
        assert_eq!(digest.span_secs, i64::MAX);
        assert_eq!(
            lock_audit_digest(&[]).summary_line(),
            "No lock events recorded"
        );
        // A forged giant tag classifies without a giant scan.
        let giant = "x".repeat(1_000_000);
        assert_eq!(classify_audit_event(&giant), AuditEventKind::Other);
    }

    #[test]
    fn lockout_ladder_projects_backoff_to_cap() {
        let policy = LockPolicy::default();
        let plan = plan_lockout_ladder(&policy, 4);
        assert_eq!(plan.attempts_per_lockout, DEFAULT_MAX_ATTEMPTS);
        assert_eq!(
            plan.steps.iter().map(|s| s.wait_secs).collect::<Vec<_>>(),
            vec![30, 60, 120, 240]
        );
        assert_eq!(plan.steps[3].cumulative_secs, 450);
        assert_eq!(plan.total_wait_secs, 450);
        assert_eq!(plan.cap_reached_at, None);
        assert!(plan.summary_line().contains("waits 30s, 60s, 120s, 240s"));
        // Long ladders reach and report the cap.
        let plan = plan_lockout_ladder(&policy, usize::MAX);
        assert_eq!(plan.steps.len(), MAX_LOCKOUT_LADDER_STEPS);
        assert_eq!(plan.steps.last().unwrap().wait_secs, MAX_LOCKOUT_SECS);
        assert!(plan.steps.last().unwrap().capped);
        assert!(plan.cap_reached_at.is_some());
        let cap_at = plan.cap_reached_at.unwrap();
        assert!(plan
            .steps
            .iter()
            .filter(|s| s.lockout_number < cap_at)
            .all(|s| !s.capped));
    }

    #[test]
    fn lockout_ladder_handles_zero_steps_and_hostile_policy() {
        let policy = LockPolicy {
            max_attempts: 0,
            base_lockout_secs: i64::MAX,
            ..LockPolicy::default()
        };
        let plan = plan_lockout_ladder(&policy, 0);
        assert!(plan.steps.is_empty());
        assert_eq!(plan.attempts_per_lockout, 1, "zero attempts clamps to one");
        assert_eq!(plan.total_wait_secs, 0);
        // Hostile base wait caps immediately, never overflows.
        let plan = plan_lockout_ladder(&policy, 3);
        assert!(plan.steps.iter().all(|s| s.wait_secs == MAX_LOCKOUT_SECS));
        assert_eq!(plan.cap_reached_at, Some(1));
        assert_eq!(plan.total_wait_secs, 3 * MAX_LOCKOUT_SECS);
    }

    #[test]
    fn auth_method_catalog_searches_by_label_and_name() {
        assert_eq!(auth_method_catalog().len(), 5);
        for entry in auth_method_catalog() {
            assert_eq!(entry.needs_fallback, entry.method.needs_fallback());
            assert_eq!(
                entry.class == AuthMethodClass::Hardware,
                entry.needs_fallback,
                "{} class drifted",
                entry.label
            );
        }
        // Empty query is the resting list; limit still applies.
        assert_eq!(search_auth_methods("", 99).len(), 5);
        assert_eq!(search_auth_methods("  ", 2).len(), 2);
        let hits = search_auth_methods("security key", 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].method, AuthMethod::SecurityKey);
        let hits = search_auth_methods("PASSWORD", 5);
        assert_eq!(
            hits.iter().map(|h| h.method).collect::<Vec<_>>(),
            vec![AuthMethod::Password, AuthMethod::PicturePassword]
        );
        assert!(search_auth_methods("retina", 5).is_empty());
        let long = "p".repeat(100_000);
        assert!(search_auth_methods(&long, usize::MAX).is_empty());
    }
}
#[cfg(test)]
mod sign_in_readiness_tests {
    use super::*;

    fn session_with(methods: &[AuthMethod]) -> LockSession {
        let mut p = LockPolicy::default();
        p.configured_methods = methods.iter().copied().collect();
        LockSession::new(p, 0)
    }

    fn avail(methods: &[AuthMethod]) -> BTreeSet<AuthMethod> {
        methods.iter().copied().collect()
    }

    #[test]
    fn ready_recommends_fastest_with_fallback() {
        let s = session_with(&[AuthMethod::Password, AuthMethod::Biometric]);
        let r = s.readiness(&avail(&[AuthMethod::Password, AuthMethod::Biometric]), 100);
        assert_eq!(r.verdict, ReadinessVerdict::Ready);
        assert!(r.can_sign_in());
        assert_eq!(r.recommended, Some(AuthMethod::Biometric));
        assert_eq!(
            r.usable_methods,
            vec![AuthMethod::Biometric, AuthMethod::Password]
        );
        assert!(r.unavailable_methods.is_empty());
        assert!(r.has_knowledge_fallback);
        assert_eq!(r.attempts_remaining, DEFAULT_MAX_ATTEMPTS);
        assert!(r.summary().contains("biometric"), "{}", r.summary());
    }

    #[test]
    fn hardware_only_and_unavailable_are_distinct() {
        // Biometric usable, password configured but its
        // backend is down: works now, no fallback.
        let s = session_with(&[AuthMethod::Password, AuthMethod::Biometric]);
        let r = s.readiness(&avail(&[AuthMethod::Biometric]), 100);
        assert_eq!(r.verdict, ReadinessVerdict::HardwareOnly);
        assert!(r.can_sign_in());
        assert!(!r.has_knowledge_fallback);
        assert_eq!(r.unavailable_methods, vec![AuthMethod::Password]);
        // Nothing usable at all.
        let r = s.readiness(&avail(&[]), 100);
        assert_eq!(r.verdict, ReadinessVerdict::NoMethodAvailable);
        assert!(!r.can_sign_in());
        assert_eq!(r.recommended, None);
        assert!(r.summary().contains("biometric"), "{}", r.summary());
        // Nothing configured, whatever is available.
        let s = session_with(&[]);
        let r = s.readiness(&avail(&[AuthMethod::Password]), 100);
        assert_eq!(r.verdict, ReadinessVerdict::NoMethodConfigured);
        assert_eq!(r.verdict.as_str(), "no-method-configured");
    }

    #[test]
    fn lockout_dominates_and_expires_cleanly() {
        let mut s = session_with(&[AuthMethod::Password]);
        s.policy.max_attempts = 2;
        let available = avail(&[AuthMethod::Password]);
        let r = s.readiness(&available, 10);
        assert_eq!(r.attempts_remaining, 2);
        s.attempt(
            AuthMethod::Password,
            AuthOutcome::WrongCredential,
            &available,
            10,
        );
        let r = s.readiness(&available, 11);
        assert_eq!(r.attempts_remaining, 1);
        s.attempt(
            AuthMethod::Password,
            AuthOutcome::WrongCredential,
            &available,
            12,
        );
        // Locked out until 12 + 30; readiness says so even
        // though the password method is available.
        let r = s.readiness(&available, 20);
        assert_eq!(r.verdict, ReadinessVerdict::LockedOut { until_unix: 42 });
        assert_eq!(r.lockout_remaining_secs, 22);
        assert_eq!(r.attempts_remaining, 0);
        assert!(!r.can_sign_in());
        assert!(r.summary().contains("22s"), "{}", r.summary());
        // At expiry it reads ready again, attempts restored.
        let r = s.readiness(&available, 42);
        assert_eq!(r.verdict, ReadinessVerdict::Ready);
        assert_eq!(r.lockout_remaining_secs, 0);
        // Hostile clocks never panic or wrap negative.
        let r = s.readiness(&available, i64::MIN);
        assert!(r.lockout_remaining_secs >= 0);
        let r = s.readiness(&available, i64::MAX);
        assert_eq!(r.verdict, ReadinessVerdict::Ready);
    }
}

#[cfg(test)]
mod lock_schedule_tests {
    use super::*;

    fn weeknights() -> LockSchedule {
        // Mon–Fri 22:00–07:00, cap idle at 5 min, lock due
        // 15 min after quiet starts.
        LockSchedule::new(
            vec![QuietWindow::new(QuietWindow::WEEKDAYS, 22 * 60, 7 * 60)],
            300,
            true,
            15,
        )
    }

    #[test]
    fn wrap_window_covers_next_morning_only() {
        let s = weeknights();
        assert!(s.in_quiet(0, 23 * 60), "Mon 23:00");
        assert!(s.in_quiet(1, 6 * 60), "Tue 06:00 spill from Mon");
        assert!(!s.in_quiet(1, 12 * 60), "Tue noon");
        assert!(s.in_quiet(5, 6 * 60), "Sat 06:00 spill from Fri");
        assert!(!s.in_quiet(5, 23 * 60), "Sat night not masked");
        assert!(!s.in_quiet(6, 6 * 60), "Sun 06:00, Sat not masked");
        assert!(!s.in_quiet(0, 6 * 60), "Mon 06:00, Sun not masked");
        // Equal start/end is the whole masked day.
        let all_day = QuietWindow::new(1 << 2, 600, 600);
        assert!(all_day.contains(2, 0) && all_day.contains(2, 1439));
        assert!(!all_day.contains(3, 600));
    }

    #[test]
    fn schedule_only_tightens_policy() {
        let mut p = LockPolicy::default();
        p.idle_timeout_secs = 900;
        p.preview_mode = PreviewMode::ShowAll;
        let plan = weeknights().evaluate(&p, 0, 23 * 60);
        assert!(plan.in_quiet);
        assert_eq!(plan.effective_idle_secs, 300);
        assert_eq!(plan.effective_preview, PreviewMode::HideAll);
        // A stricter policy is never loosened by the cap.
        p.idle_timeout_secs = 120;
        assert_eq!(
            weeknights().evaluate(&p, 0, 23 * 60).effective_idle_secs,
            120
        );
        // Auto-lock off in the policy still locks in quiet.
        p.idle_timeout_secs = 0;
        assert_eq!(
            weeknights().evaluate(&p, 0, 23 * 60).effective_idle_secs,
            300
        );
        // Outside quiet the base policy stands exactly.
        p.idle_timeout_secs = 0;
        let plan = weeknights().evaluate(&p, 1, 12 * 60);
        assert!(!plan.in_quiet && !plan.lock_due);
        assert_eq!(plan.effective_idle_secs, 0);
        assert_eq!(plan.effective_preview, PreviewMode::ShowAll);
    }

    #[test]
    fn lock_due_after_grace_and_next_change() {
        let p = LockPolicy::default();
        let s = weeknights();
        assert!(!s.evaluate(&p, 0, 22 * 60 + 10).lock_due, "inside grace");
        assert!(s.evaluate(&p, 0, 22 * 60 + 15).lock_due, "grace passed");
        assert!(s.evaluate(&p, 1, 3 * 60).lock_due, "still due overnight");
        // Tue noon: quiet resumes Tue 22:00, 600 min away.
        assert_eq!(s.evaluate(&p, 1, 12 * 60).minutes_until_change, Some(600));
        // Mon 23:00: quiet ends Tue 07:00, 480 min away.
        assert_eq!(s.evaluate(&p, 0, 23 * 60).minutes_until_change, Some(480));
        assert!(s.evaluate(&p, 0, 23 * 60).summary().contains("quiet"));
    }

    #[test]
    fn schedule_bounds_and_hostile_inputs() {
        let p = LockPolicy::default();
        // Over-cap windows are rejected and warned about.
        let many = vec![QuietWindow::new(0xff, 9999, 9999); MAX_QUIET_WINDOWS + 4];
        let s = LockSchedule::new(many, i64::MAX, true, u32::MAX);
        assert_eq!(s.windows().len(), MAX_QUIET_WINDOWS);
        assert_eq!(s.quiet_idle_cap_secs, MAX_IDLE_TIMEOUT_SECS);
        assert_eq!(s.grace_mins, MAX_SCHEDULE_GRACE_MINS);
        let plan = s.evaluate(&p, 255, u16::MAX);
        assert_eq!(plan.rejected_windows, 4);
        assert!(s.warnings().iter().any(|w| w.contains("ignored")));
        // Whole-week quiet never flips.
        let always = LockSchedule::new(
            vec![QuietWindow::new(QuietWindow::EVERY_DAY, 0, 0)],
            300,
            false,
            0,
        );
        assert_eq!(always.evaluate(&p, 3, 700).minutes_until_change, None);
        assert!(always.warnings().iter().any(|w| w.contains("whole week")));
        // Empty schedule never quiets and warns.
        let empty = LockSchedule::new(vec![], 300, true, 0);
        assert!(!empty.evaluate(&p, 0, 0).in_quiet);
        assert!(!empty.warnings().is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn avail() -> BTreeSet<AuthMethod> {
        [AuthMethod::Password, AuthMethod::Pin]
            .into_iter()
            .collect()
    }
    fn session() -> LockSession {
        let mut p = LockPolicy::default();
        p.configured_methods = [AuthMethod::Password, AuthMethod::Pin]
            .into_iter()
            .collect();
        LockSession::new(p, 0)
    }

    #[test]
    fn starts_locked_and_only_success_unlocks() {
        let mut s = session();
        assert!(s.is_locked());
        for outcome in [
            AuthOutcome::WrongCredential,
            AuthOutcome::Cancelled,
            AuthOutcome::Timeout,
            AuthOutcome::BackendError,
            AuthOutcome::Unavailable,
        ] {
            let mut s = session();
            let v = s.attempt(AuthMethod::Password, outcome, &avail(), 10);
            assert!(
                matches!(v, AttemptVerdict::Refused { .. }),
                "{outcome:?} must refuse"
            );
            assert!(s.is_locked());
        }
        let v = s.attempt(AuthMethod::Pin, AuthOutcome::Success, &avail(), 10);
        assert_eq!(v, AttemptVerdict::Unlocked);
        assert!(!s.is_locked());
    }

    #[test]
    fn unconfigured_or_unavailable_method_fails_closed() {
        let mut s = session();
        // Biometric reports success but was never configured.
        let v = s.attempt(AuthMethod::Biometric, AuthOutcome::Success, &avail(), 10);
        assert!(matches!(v, AttemptVerdict::MethodNotAllowed { .. }));
        assert!(s.is_locked());
        // PIN configured but hardware/backend says unavailable now.
        let only_pw: BTreeSet<_> = [AuthMethod::Password].into_iter().collect();
        let v = s.attempt(AuthMethod::Pin, AuthOutcome::Success, &only_pw, 11);
        assert!(matches!(v, AttemptVerdict::MethodNotAllowed { .. }));
        assert!(s.is_locked());
    }

    #[test]
    fn lockout_backoff_and_refusal_during_lockout() {
        let mut s = session();
        s.policy.max_attempts = 3;
        s.policy.base_lockout_secs = 30;
        for t in 0..2 {
            assert_eq!(
                s.attempt(
                    AuthMethod::Password,
                    AuthOutcome::WrongCredential,
                    &avail(),
                    t
                ),
                AttemptVerdict::Refused {
                    attempts_left: 2 - t as u32
                }
            );
        }
        assert_eq!(
            s.attempt(
                AuthMethod::Password,
                AuthOutcome::WrongCredential,
                &avail(),
                2
            ),
            AttemptVerdict::LockedOut { until_unix: 32 }
        );
        // Even a correct credential is refused during lockout.
        assert_eq!(
            s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 20),
            AttemptVerdict::RefusedDuringLockout { until_unix: 32 }
        );
        assert!(s.is_locked());
        // After expiry, success works and resets backoff.
        assert_eq!(
            s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 32),
            AttemptVerdict::Unlocked
        );
        // Exponential, capped.
        assert_eq!(s.policy.lockout_secs(1), 30);
        assert_eq!(s.policy.lockout_secs(2), 60);
        assert_eq!(s.policy.lockout_secs(30), MAX_LOCKOUT_SECS);
    }

    #[test]
    fn relock_never_shortens_lockout() {
        let mut s = session();
        s.policy.max_attempts = 1;
        s.attempt(
            AuthMethod::Password,
            AuthOutcome::WrongCredential,
            &avail(),
            0,
        );
        assert!(matches!(s.state(), LockState::Lockout { .. }));
        s.lock(LockReason::Manual, 1);
        assert!(matches!(s.state(), LockState::Lockout { until_unix: 30 }));
    }

    #[test]
    fn idle_sleep_and_dynamic_lock() {
        let mut s = session();
        s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 0);
        assert!(!s.tick_idle(899, 899));
        assert!(s.tick_idle(900, 900));
        assert!(s.is_locked());

        let mut s = session();
        s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 0);
        assert!(s.on_wake(5, 100), "Always requires sign-in after sleep");
        s.policy.require_sign_in_after_sleep = RequireSignIn::IfAway;
        s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 100);
        assert!(!s.on_wake(60, 200), "short sleep, still unlocked");
        assert!(s.on_wake(3600, 4000), "long sleep locks");

        let mut s = session();
        s.policy.dynamic_lock = true;
        s.policy.dynamic_lock_grace_secs = 30;
        s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 0);
        assert!(!s.proximity_sample(Some(-90), 10));
        assert!(!s.proximity_sample(Some(-50), 20), "strong signal resets");
        assert!(!s.proximity_sample(None, 30));
        assert!(s.proximity_sample(None, 60), "weak past grace locks");
        assert!(s.is_locked());
    }

    #[test]
    fn preview_redaction_defaults_hidden() {
        let mut s = session();
        assert_eq!(
            s.redact_notification("Mail", "Secret subject", "body"),
            ("Notification".to_string(), String::new())
        );
        s.policy.preview_mode = PreviewMode::ShowSenderOnly;
        assert_eq!(
            s.redact_notification("Mail", "Secret subject", "body"),
            ("Mail".to_string(), String::new())
        );
        s.policy.preview_mode = PreviewMode::ShowAll;
        assert_eq!(
            s.redact_notification("Mail", "Subject", "body"),
            ("Subject".to_string(), "body".to_string())
        );
    }

    #[test]
    fn policy_persistence_and_corrupt_fails_safe() {
        let mut p = LockPolicy::default();
        p.idle_timeout_secs = 600;
        p.configured_methods = [AuthMethod::Password, AuthMethod::Biometric]
            .into_iter()
            .collect();
        assert_eq!(LockPolicy::from_text(&p.to_text()), p);
        // Corrupt attempts line cannot disable lockout; empty
        // methods cannot wipe the configured fallback; garbage
        // preview cannot enable showing contents.
        // Headerless/corrupt text is not a policy at all:
        // safe defaults stand whole (proof12; previously
        // fields were clamped into a weaker policy).
        let corrupt = "attempts\t0\t0\nmethods\t\npreview\tshow-everything\nidle\t-5\n";
        let q = LockPolicy::from_text(corrupt);
        assert_eq!(q, LockPolicy::default());
        let corrupt = "crabby-lock-policy\t1\nattempts\t0\t0\nmethods\t\npreview\tshow-everything\nidle\t-5\n";
        let q = LockPolicy::from_text(corrupt);
        assert_eq!(q, LockPolicy::default());
    }

    #[test]
    fn audit_bounded_and_secret_free() {
        let mut s = session();
        for t in 0..600 {
            s.lock(LockReason::Manual, t);
            s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), t);
        }
        assert!(s.audit().len() <= MAX_AUDIT);
        assert!(s.audit().iter().all(|e| !e.event.contains("password=")));
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn duplicate_lines_cannot_weaken_lock_policy() {
        let text = "crabby-lock-policy\t1\nidle\t60\nidle\t0\nattempts\t3\t30\nattempts\t20\t1\nrequire\talways\nrequire\tnever\nlock_on_sleep\t1\nlock_on_sleep\t0\n";
        let p = LockPolicy::from_text(text);
        assert_eq!(p.idle_timeout_secs, 60);
        assert_eq!(p.max_attempts, 3);
        assert_eq!(p.require_sign_in_after_sleep, RequireSignIn::Always);
        assert!(p.lock_on_sleep);
    }
    #[test]
    fn non_boolean_flag_values_keep_safe_default() {
        // "yes"/"2"/"" are not booleans the writer emits; they
        // must not flip a flag either way.
        let p = LockPolicy::from_text(
            "lock_on_sleep\tyes\nmedia\tyes\nwidgets\tyes\ndynamic\tyes\t-80\t30\n",
        );
        assert!(p.lock_on_sleep, "default true stands");
        assert!(p.media_controls_on_lock, "default true stands");
        assert!(!p.widgets_on_lock, "default false stands");
        assert!(!p.dynamic_lock);
    }
}

#[cfg(test)]
mod proof5_tests {
    use super::*;
    #[test]
    fn proof5_lockout_and_proximity_extreme_timestamps_no_panic() {
        let mut p = LockPolicy::default();
        p.max_attempts = 1;
        p.configured_methods = [AuthMethod::Password].into_iter().collect();
        let avail: BTreeSet<AuthMethod> = [AuthMethod::Password].into_iter().collect();
        let mut s = LockSession::new(p.clone(), 0);
        let v = s.attempt(
            AuthMethod::Password,
            AuthOutcome::WrongCredential,
            &avail,
            i64::MAX - 1,
        );
        assert!(matches!(v, AttemptVerdict::LockedOut { .. }), "{v:?}");
        assert!(s.is_locked());
        // Proximity with a clock step backwards/forwards.
        p.dynamic_lock = true;
        p.dynamic_lock_grace_secs = 30;
        let mut s = LockSession::new(p, 0);
        s.state = LockState::Unlocked;
        assert!(!s.proximity_sample(None, i64::MAX));
        let _ = s.proximity_sample(None, i64::MIN);
        // Negative idle timeout disables auto-lock: must warn.
        let mut p = LockPolicy::default();
        p.idle_timeout_secs = -1;
        assert!(
            p.warnings().iter().any(|w| w.contains("Auto-lock is off")),
            "{:?}",
            p.warnings()
        );
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_malformed_first_key_does_not_block_stricter_valid() {
        let p = LockPolicy::from_text("crabby-lock-policy\t1\nidle\tgarbage\nidle\t60\n");
        assert_eq!(p.idle_timeout_secs, 60);
        // Valid-first still cannot be weakened by a later duplicate.
        let p2 = LockPolicy::from_text("crabby-lock-policy\t1\nidle\t60\nidle\t0\n");
        assert_eq!(p2.idle_timeout_secs, 60);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_lock_policy_header_clamp_partial_refused() {
        // Headerless text is not a lock policy: safe defaults stand.
        let p = LockPolicy::from_text("idle\t0\npreview\tshow\nrequire\tnever\n");
        assert_eq!(p, LockPolicy::default(), "headerless policy applied");
        // Out-of-range / non-canonical values keep defaults, never clamp.
        let p = LockPolicy::from_text("crabby-lock-policy\t1\nidle\t-5\nattempts\t0\t0\ndynamic\t1\tgarbage\t0\nmethods\tpassword,junk\n");
        assert_eq!(p.idle_timeout_secs, LockPolicy::default().idle_timeout_secs);
        assert_eq!(p.max_attempts, DEFAULT_MAX_ATTEMPTS);
        assert_eq!(p.base_lockout_secs, DEFAULT_BASE_LOCKOUT_SECS);
        assert!(!p.dynamic_lock, "partial dynamic line applied");
        assert_eq!(
            p.configured_methods,
            LockPolicy::default().configured_methods,
            "junk method filtered into policy"
        );
        let p = LockPolicy::from_text("crabby-lock-policy\t1\nidle\t+060\n");
        assert_eq!(
            p.idle_timeout_secs,
            LockPolicy::default().idle_timeout_secs,
            "non-canonical idle accepted"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_forged_policy_values_warn() {
        let mut p = LockPolicy::default();
        p.max_attempts = u32::MAX;
        p.base_lockout_secs = 0;
        p.idle_timeout_secs = i64::MAX;
        p.dynamic_lock = true;
        p.dynamic_lock_rssi_dbm = 0;
        p.dynamic_lock_grace_secs = -5;
        assert!(
            !p.warnings().is_empty(),
            "out-of-range forged policy reported no warnings"
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_export_canonical_and_empty_methods_stay_empty() {
        let mut p = LockPolicy::default();
        p.configured_methods.clear();
        p.idle_timeout_secs = 999_999;
        p.max_attempts = 0;
        p.base_lockout_secs = 0;
        p.dynamic_lock = true;
        p.dynamic_lock_rssi_dbm = 0;
        p.dynamic_lock_grace_secs = 99_999;
        let back = LockPolicy::from_text(&p.to_text());
        assert!(
            back.configured_methods.is_empty(),
            "removed method must not resurrect"
        );
        assert_eq!(back.idle_timeout_secs, MAX_IDLE_TIMEOUT_SECS);
        assert_eq!(back.max_attempts, 1);
        assert_eq!(back.base_lockout_secs, 1);
        assert_eq!(back.dynamic_lock_rssi_dbm, -30);
        assert_eq!(back.dynamic_lock_grace_secs, 3600);
        let mut q = LockPolicy::default();
        q.idle_timeout_secs = -5;
        assert_eq!(LockPolicy::from_text(&q.to_text()).idle_timeout_secs, 0);
        assert_eq!(
            LockPolicy::from_text(&LockPolicy::default().to_text()),
            LockPolicy::default()
        );
    }
}

#[cfg(test)]
mod proof35_tests {
    use super::*;
    fn avail() -> BTreeSet<AuthMethod> {
        [AuthMethod::Password].into_iter().collect()
    }
    fn unlocked() -> LockSession {
        let mut s = LockSession::new(LockPolicy::default(), 0);
        s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail(), 0);
        s
    }
    #[test]
    fn proof35_implausible_rssi_is_not_strong_signal() {
        let mut s = unlocked();
        s.policy.dynamic_lock = true;
        s.policy.dynamic_lock_grace_secs = 30;
        // A positive dBm reading is not a real paired-device
        // signal; it must not reset the weak clock forever.
        assert!(!s.proximity_sample(Some(40), 10));
        assert!(
            s.proximity_sample(Some(i32::MAX), 41),
            "implausible RSSI kept session unlocked past grace"
        );
        assert!(s.is_locked());
    }
    #[test]
    fn proof35_sender_preview_strips_spoof_and_blank() {
        let mut s = LockSession::new(LockPolicy::default(), 0);
        s.policy.preview_mode = PreviewMode::ShowSenderOnly;
        let (title, body) = s.redact_notification("Bank\u{202e}\nAlerts\u{200b}", "t", "b");
        assert_eq!(title, "BankAlerts");
        assert!(body.is_empty());
        let (title, _) = s.redact_notification("\u{202e}\u{200b} ", "t", "b");
        assert_eq!(title, "Notification", "spoof-only sender shown verbatim");
    }
    #[test]
    fn proof35_policy_junk_lines_do_not_crowd_out_strict_lines() {
        let mut text = String::from("crabby-lock-policy\t1\n");
        for i in 0..300 {
            text.push_str(&format!("junk{i}\tx\n"));
        }
        text.push_str("idle\t60\nattempts\t3\t120\npreview\thide\n");
        let p = LockPolicy::from_text(&text);
        assert_eq!(p.idle_timeout_secs, 60, "junk crowded out idle");
        assert_eq!(p.max_attempts, 3, "junk crowded out attempts");
        assert_eq!(p.base_lockout_secs, 120);
    }
    #[test]
    fn proof35_warnings_cover_if_away_never_and_widgets() {
        let mut p = LockPolicy::default();
        p.require_sign_in_after_sleep = RequireSignIn::IfAway;
        p.idle_timeout_secs = 0;
        assert!(
            p.warnings()
                .iter()
                .any(|w| w.contains("sign-in") && w.contains("sleep")),
            "IfAway with auto-lock off never requires sign-in, unwarned: {:?}",
            p.warnings()
        );
        let mut p = LockPolicy::default();
        p.configured_methods.clear();
        assert!(
            !p.warnings().iter().any(|w| w.contains("hardware")),
            "empty methods misreported as hardware-only: {:?}",
            p.warnings()
        );
        let mut p = LockPolicy::default();
        p.widgets_on_lock = true;
        assert!(
            p.warnings().iter().any(|w| w.contains("widget")),
            "lock-screen widgets unwarned: {:?}",
            p.warnings()
        );
    }
    #[test]
    fn proof35_audit_flood_does_not_evict_lockout_record() {
        let mut p = LockPolicy::default();
        p.max_attempts = 1;
        let mut s = LockSession::new(p, 0);
        s.attempt(
            AuthMethod::Password,
            AuthOutcome::WrongCredential,
            &avail(),
            0,
        );
        for t in 1..400 {
            s.attempt(
                AuthMethod::Password,
                AuthOutcome::Success,
                &avail(),
                t % 29 + 1,
            );
        }
        assert!(
            s.audit().iter().any(|e| e.event == "lockout-started"),
            "during-lockout flood evicted the lockout record"
        );
        assert!(s.audit().len() < 20, "audit grew to {}", s.audit().len());
    }
    #[test]
    fn proof35_wake_unknown_away_duration_locks_if_away() {
        let mut s = unlocked();
        s.policy.require_sign_in_after_sleep = RequireSignIn::IfAway;
        s.policy.idle_timeout_secs = 900;
        assert!(
            s.on_wake(-5, 100),
            "negative/unknown away duration treated as a short sleep"
        );
        assert!(s.is_locked());
    }
}

#[cfg(test)]
mod proof36_tests {
    use super::*;
    fn unlocked() -> LockSession {
        let mut s = LockSession::new(LockPolicy::default(), 0);
        let avail: BTreeSet<AuthMethod> = [AuthMethod::Password].into_iter().collect();
        assert_eq!(
            s.attempt(AuthMethod::Password, AuthOutcome::Success, &avail, 1),
            AttemptVerdict::Unlocked
        );
        s
    }
    #[test]
    fn proof36_attempt_while_unlocked_is_audited() {
        let mut s = unlocked();
        let avail: BTreeSet<AuthMethod> = [AuthMethod::Password].into_iter().collect();
        // Probing credentials against an unlocked session must
        // leave an audit trace, not silently report Unlocked.
        assert_eq!(
            s.attempt(
                AuthMethod::Password,
                AuthOutcome::WrongCredential,
                &avail,
                2
            ),
            AttemptVerdict::Unlocked
        );
        assert!(
            s.audit()
                .iter()
                .any(|e| e.event.starts_with("attempt-while-unlocked")),
            "attempt while unlocked left no audit: {:?}",
            s.audit()
        );
        // Repeated probing coalesces instead of flooding.
        for t in 3..50 {
            s.attempt(
                AuthMethod::Password,
                AuthOutcome::WrongCredential,
                &avail,
                t,
            );
        }
        assert!(s.audit().len() < 10, "audit flooded: {}", s.audit().len());
    }
    #[test]
    fn proof36_relock_alternating_reasons_do_not_flood_audit() {
        let mut s = unlocked();
        // Alternating re-lock reasons while already locked
        // must not evict the unlock record from the audit.
        for i in 0..300 {
            let reason = if i % 2 == 0 {
                LockReason::Manual
            } else {
                LockReason::IdleTimeout
            };
            s.lock(reason, 10 + i);
        }
        assert!(s.is_locked());
        assert!(
            s.audit().iter().any(|e| e.event.starts_with("unlocked")),
            "unlock record evicted by re-lock spam: {} entries",
            s.audit().len()
        );
        assert!(s.audit().len() < 20, "audit grew to {}", s.audit().len());
    }
}
