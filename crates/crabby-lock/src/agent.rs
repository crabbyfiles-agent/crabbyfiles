//! Semantic agent API: a read-only, UI-free facade over lock
//! state, following the suite pattern (explicit permissions,
//! action catalogue, audit trail) with one hard rule on top:
//! **there is no unlock action**. An agent may observe that the
//! session is locked; it may never unlock it, switch users,
//! submit a credential, or read notification content. Attempts
//! to do so are refused and audited.
//!
//! The snapshot is privacy-filtered by construction: notification
//! count only (no app/title/body), network kind only (no SSID),
//! media playing flag only (no track metadata), battery percent.
//!
//! Library facade only, not a network service; see README.
//! The permission gate binds holders of [`AgentApi`] only:
//! in-process code that also holds the controller (or calls
//! `crate::shell` directly) is trusted host code, not an
//! agent, and is outside this boundary. Never hand an agent
//! the controller alongside the API. Snapshot fields report
//! the controller/status values as supplied by that host
//! (phase, configured methods, caller clock); the API
//! filters and bounds them, it cannot verify them.

use crate::model::{
    AccessibilitySettings, AutoLockPolicy, BatteryState, BatteryStatus, ConfiguredMethods,
    LockController, LockPhase, MediaSession, NetworkKind, NetworkStatus, PlaybackState,
};
use crate::shell::{self, AccessNode, Diagnostic};

/// Bound so refusal-spam cannot grow the audit trail without
/// limit. Oldest successful reads drop first (refusal
/// evidence is preserved longest) and drops are counted.
pub const MAX_AUDIT_ENTRIES: usize = 512;

/// Bound on the notification count reported to agents, in
/// both the snapshot and the accessibility tree: a caller
/// count past this is reported at the cap, never as an
/// exact (possibly `usize::MAX`) fact.
pub const MAX_NOTIFICATION_COUNT: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    pub can_read: bool,
    // Deliberately no can_control / can_unlock field: control of a
    // lock screen is not a permission this API can grant.
}

impl Default for AgentPermissions {
    /// Fail closed: a default-constructed permission set grants
    /// nothing. Read access must be opted into explicitly with
    /// `AgentPermissions { can_read: true }`.
    fn default() -> Self {
        Self { can_read: false }
    }
}

/// One audit record. `#[non_exhaustive]`: entries are
/// produced by [`AgentApi`] only, so a caller cannot forge
/// a trail entry (or a snapshot/catalogue row below) and
/// present it as API output. Fields stay readable.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
}

/// Debug redacts action/detail: API-produced entries never
/// carry caller text, but a stray `{:?}` log line must not
/// become a leak if an entry was restored or hand-built
/// inside the crate with sensitive text.
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("at_unix", &self.at_unix)
            .field("action", &"<redacted>")
            .field("detail", &"<redacted>")
            .field("ok", &self.ok)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub reason: String,
}

/// Debug omits description/reason text (suite pattern):
/// catalogue prose has no place in a log line.
impl std::fmt::Debug for ActionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionInfo")
            .field("name", &self.name)
            .field("allowed", &self.allowed)
            .finish_non_exhaustive()
    }
}

/// Privacy-filtered locked-state snapshot for agents.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockSnapshot {
    pub locked: bool,
    /// True only in the verified-unlocked phase. `locked`
    /// stays `phase == Locked`, so a demo/preview unlock is
    /// neither `locked` nor `unlocked_verified`.
    pub unlocked_verified: bool,
    /// Display name of the selected user (already visible on the
    /// lock screen itself); no account id or credential data.
    pub selected_user: Option<String>,
    pub notification_count: usize,
    pub media_playing: bool,
    pub battery_percent: Option<u8>,
    pub battery_charging: bool,
    pub network: &'static str,
    pub vpn_active: bool,
    pub lockout_remaining_secs: i64,
    pub failed_attempts: u32,
    /// Idle auto-lock timeout as enforced: `None` only when
    /// the policy really is "never". An out-of-range forged
    /// value is reported at the clamped value enforcement
    /// applies (1..=480), never as `None` — that would
    /// misreport a finite timeout as auto-lock disabled.
    pub auto_lock_idle_minutes: Option<u32>,
    pub lock_on_suspend: bool,
    /// Enforced configured sign-in methods, when installed
    /// (already visible on the lock surface; never a
    /// credential). `None` = unrestricted preview/demo.
    pub configured_methods: Option<ConfiguredMethods>,
    /// True unless the controller is in secure-entry mode
    /// (the explicit `--auth=unix-chkpwd` opt-in) with a
    /// non-sample user selected. A locked preview/demo
    /// controller and a locked real-auth controller must
    /// not be indistinguishable to a consumer: in preview,
    /// entry is length-only and nothing is verified.
    pub preview_only: bool,
}

/// Debug redacts the selected display name (as
/// `UserAccount` does): the name is visible on the lock
/// screen, but a stray `{:?}` log line is a different
/// audience. Presence is still reported.
impl std::fmt::Debug for LockSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockSnapshot")
            .field("locked", &self.locked)
            .field("unlocked_verified", &self.unlocked_verified)
            .field(
                "selected_user",
                &self.selected_user.as_ref().map(|_| "<redacted>"),
            )
            .field("notification_count", &self.notification_count)
            .field("media_playing", &self.media_playing)
            .field("battery_percent", &self.battery_percent)
            .field("battery_charging", &self.battery_charging)
            .field("network", &self.network)
            .field("vpn_active", &self.vpn_active)
            .field("lockout_remaining_secs", &self.lockout_remaining_secs)
            .field("failed_attempts", &self.failed_attempts)
            .field("auto_lock_idle_minutes", &self.auto_lock_idle_minutes)
            .field("lock_on_suspend", &self.lock_on_suspend)
            .field("configured_methods", &self.configured_methods)
            .field("preview_only", &self.preview_only)
            .finish()
    }
}

pub struct AgentApi {
    // Sealed: permissions are fixed at construction and can
    // only be read back through `permissions()`, so a holder
    // of the API cannot escalate its own access.
    permissions: AgentPermissions,
    audit: Vec<AuditEntry>,
    audit_dropped: usize,
}

impl AgentApi {
    pub fn new(permissions: AgentPermissions) -> Self {
        Self {
            permissions,
            audit: Vec::new(),
            audit_dropped: 0,
        }
    }

    /// The permissions this API was constructed with.
    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Evict the oldest successful read first: reads
            // are routine and must never erase refusal
            // evidence. (Oldest-first eviction let 512
            // snapshot reads wipe an unlock refusal from
            // the trail.) A refusal flood evicts only older
            // refusals once no reads remain.
            let pos = self.audit.iter().position(|e| e.ok).unwrap_or(0);
            self.audit.remove(pos);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: shell::sanitize_display_text(action, 64),
            // Detail is capped too: it can embed caller text,
            // and 512 unbounded details would defeat the
            // audit bound (and invite log injection).
            detail: shell::sanitize_display_text(&detail, 192),
            ok,
        });
    }

    /// Audit entries dropped because the trail hit its
    /// bound, or `None` without `can_read` — a denied read
    /// must be distinguishable from a readable trail that
    /// has dropped nothing (proof22).
    pub fn audit_dropped(&self) -> Option<usize> {
        if self.permissions.can_read {
            Some(self.audit_dropped)
        } else {
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn snapshot(
        &mut self,
        controller: &LockController,
        notification_count: usize,
        media: Option<&MediaSession>,
        battery: &BatteryStatus,
        network: &NetworkStatus,
        policy: &AutoLockPolicy,
        now_unix: i64,
    ) -> Result<LockSnapshot, String> {
        if !self.permissions.can_read {
            self.log(
                now_unix,
                "lock_snapshot",
                "refused: permission denied".into(),
                false,
            );
            return Err("permission denied: agent may not read lock state".into());
        }
        // Successful reads are audited too (lock7), not
        // only refusals.
        self.log(now_unix, "lock_snapshot", "read".into(), true);
        let lockout = controller.current_lockout();
        Ok(LockSnapshot {
            locked: controller.phase == LockPhase::Locked,
            unlocked_verified: controller.phase == LockPhase::UnlockedVerified,
            selected_user: controller.current_user().map(|_| {
                shell::unique_user_label(
                    &controller.users,
                    controller.selected,
                    shell::MAX_LABEL_CHARS,
                )
            }),
            // Caller-supplied count capped (lock7), never
            // usize::MAX reported as fact.
            notification_count: notification_count.min(MAX_NOTIFICATION_COUNT),
            // Respect the same policy gate as the tree: media
            // state is not reported when controls are hidden.
            media_playing: policy.show_media_controls
                && media
                    .map(|m| m.state == PlaybackState::Playing)
                    .unwrap_or(false),
            battery_percent: match battery.state {
                BatteryState::NoBattery => None,
                // Forged out-of-range percent is unknown,
                // not clamped to a plausible 100% (proof17).
                _ => battery.percent.filter(|p| *p <= 100),
            },
            // Inconsistent forged battery (percent >100)
            // claims neither percent nor charging (lock7).
            battery_charging: battery.state == BatteryState::Charging
                && battery.percent.is_some_and(|p| p <= 100),
            network: match network.kind {
                NetworkKind::Wifi => "wifi",
                NetworkKind::Ethernet => "ethernet",
                NetworkKind::Tunnel => "tunnel",
                NetworkKind::Offline => "offline",
                NetworkKind::AirplaneMode => "airplane",
            },
            vpn_active: network.vpn_active
                && matches!(
                    network.kind,
                    crate::model::NetworkKind::Wifi
                        | crate::model::NetworkKind::Ethernet
                        | crate::model::NetworkKind::Tunnel
                ),
            lockout_remaining_secs: lockout.remaining_secs(now_unix),
            failed_attempts: lockout.consecutive_failures(),
            // Directly-constructed policies are not trusted:
            // report the timeout enforcement will actually
            // apply (`sanitized()` clamps to 1..=480, as
            // persist/idle-decide do). Filtering out-of-range
            // to `None` (lock7) misreported it as "never
            // auto-lock", the opposite of the enforced 480.
            auto_lock_idle_minutes: policy.sanitized().idle_minutes,
            lock_on_suspend: policy.lock_on_suspend,
            configured_methods: controller.configured_methods(),
            // Secure entry is the real-auth opt-in whatever
            // the phase says; a sample selection is demo
            // data even then (submit refuses it there).
            preview_only: !controller.secure_entry_enabled()
                || controller.current_user().is_some_and(|u| u.sample),
        })
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read {
            "allowed: read-only locked-state snapshot".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let never = |what: &str| {
            format!("never allowed: {what} requires the person at the keyboard and the OS authentication stack")
        };
        vec![
            ActionInfo {
                name: "lock_snapshot",
                description: "Read locked state, counts and status (privacy-filtered)",
                allowed: self.permissions.can_read,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "accessibility_tree",
                description: "Read the lock-screen accessibility/focus-order tree",
                allowed: self.permissions.can_read,
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "diagnostics",
                description: "Read lock-screen validation diagnostics",
                allowed: self.permissions.can_read,
                reason: read_reason,
            },
            ActionInfo {
                name: "unlock",
                description: "Unlock the session",
                allowed: false,
                reason: never("unlocking"),
            },
            ActionInfo {
                name: "submit_credential",
                description: "Submit a PIN or password",
                allowed: false,
                reason: never("credential submission"),
            },
            ActionInfo {
                name: "switch_user",
                description: "Switch the selected user",
                allowed: false,
                reason: never("user switching"),
            },
            ActionInfo {
                name: "read_notifications",
                description: "Read notification app/title/body",
                allowed: false,
                reason: "never allowed: notification content stays on the lock screen; agents get a count only".into(),
            },
            ActionInfo {
                name: "change_policy",
                description: "Change auto-lock or privacy policy",
                allowed: false,
                reason: never("policy changes"),
            },
        ]
    }

    /// There is no unlock path. This exists so callers get a
    /// clear, audited refusal instead of a missing method they
    /// might work around.
    pub fn attempt_unlock(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "unlock",
            "refused: agent API has no unlock action".into(),
            false,
        );
        Err("refused: the agent API cannot unlock the session".into())
    }

    /// Read-gated accessibility/focus-order tree. Notification
    /// count only, media state only, network kind only: no
    /// content, metadata, SSID or entry length.
    #[allow(clippy::too_many_arguments)]
    pub fn accessibility_tree(
        &mut self,
        controller: &LockController,
        notification_count: usize,
        media: Option<&MediaSession>,
        battery: &BatteryStatus,
        network: &NetworkStatus,
        policy: &AutoLockPolicy,
        a11y: &AccessibilitySettings,
        now_unix: i64,
    ) -> Result<Vec<AccessNode>, String> {
        if !self.permissions.can_read {
            self.log(
                now_unix,
                "accessibility_tree",
                "refused: permission denied".into(),
                false,
            );
            return Err("permission denied: agent may not read lock state".into());
        }
        self.log(now_unix, "accessibility_tree", "read".into(), true);
        Ok(shell::accessibility_tree(
            controller,
            // Same cap as the snapshot: the tree node must
            // not report a caller count of usize::MAX as
            // an exact waiting count.
            notification_count.min(MAX_NOTIFICATION_COUNT),
            media,
            battery,
            network,
            policy,
            a11y,
            now_unix,
        ))
    }

    /// Read-gated validation diagnostics (stable codes, no
    /// account ids, SSIDs or content in messages).
    pub fn diagnostics(
        &mut self,
        controller: &LockController,
        media: Option<&MediaSession>,
        battery: &BatteryStatus,
        network: &NetworkStatus,
        policy: &AutoLockPolicy,
        now_unix: i64,
    ) -> Result<Vec<Diagnostic>, String> {
        if !self.permissions.can_read {
            self.log(
                now_unix,
                "diagnostics",
                "refused: permission denied".into(),
                false,
            );
            return Err("permission denied: agent may not read lock state".into());
        }
        self.log(now_unix, "diagnostics", "read".into(), true);
        Ok(shell::diagnose(
            controller, media, battery, network, policy, now_unix,
        ))
    }

    /// Deny-by-default dispatch for mutating verbs: every
    /// catalogue mutation — and every unknown verb — is refused
    /// and audited, with or without `confirmed`. Confirmation
    /// can never authorise unlocking, switching, credential
    /// submission or policy changes from this API.
    pub fn attempt_action(
        &mut self,
        action: &str,
        confirmed: bool,
        now_unix: i64,
    ) -> Result<(), String> {
        let known_read = matches!(
            action,
            "lock_snapshot" | "accessibility_tree" | "diagnostics"
        );
        let known = known_read
            || matches!(
                action,
                "unlock"
                    | "submit_credential"
                    | "switch_user"
                    | "read_notifications"
                    | "change_policy"
            );
        // The verb name is caller-controlled. Known catalogue
        // verbs are reported as-is; anything else is
        // canonicalised to "unknown_action" so caller text
        // (a secret, a spreadsheet formula, log-injection
        // payload) is never echoed in the error or stored in
        // the audit trail, even in sanitised form.
        let action_clean = if known { action } else { "unknown_action" };
        let detail = if known_read {
            format!("refused: {action_clean} is a read verb; use its dedicated method")
        } else if confirmed {
            format!(
                "refused: {action_clean} is never allowed for agents, confirmation does not change that"
            )
        } else {
            format!("refused: {action_clean} is never allowed for agents")
        };
        self.log(now_unix, action_clean, detail, false);
        Err(format!(
            "refused: the agent API cannot perform {action_clean}"
        ))
    }

    pub fn audit(&self) -> &[AuditEntry] {
        if self.permissions.can_read {
            &self.audit
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CredentialKind, LockNotification, UserAccount};

    #[test]
    fn snapshot_is_privacy_filtered_and_read_only() {
        let controller = LockController::new(
            vec![UserAccount::new(
                "roshan",
                "Roshan Kumar Singh",
                "Signed in",
                true,
            )],
            CredentialKind::Pin,
        );
        let media = MediaSession {
            title: "Secret Track".into(),
            artist: "Someone".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: 10,
            duration_secs: 200,
            volume: Some(50),
            can_next: true,
            can_previous: true,
            can_play_pause: true,
            can_control: true,
        };
        let battery = BatteryStatus::new(82, BatteryState::Discharging, Some(215));
        let network = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNet".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        let notifications = vec![LockNotification {
            id: 1,
            app: "Mail".into(),
            title: "Invoice".into(),
            body: "balance due".into(),
            at_unix: 0,
            sensitive: false,
        }];
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snap = api
            .snapshot(
                &controller,
                notifications.len(),
                Some(&media),
                &battery,
                &network,
                &AutoLockPolicy::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.locked);
        assert_eq!(snap.notification_count, 1);
        assert!(snap.media_playing);
        assert_eq!(snap.battery_percent, Some(82));
        assert_eq!(snap.network, "wifi");
        // No content-bearing fields exist to leak: the debug form
        // must not contain SSID, track or notification text.
        let dbg = format!("{snap:?}");
        for secret in ["HomeNet", "Secret Track", "Invoice", "balance due"] {
            assert!(!dbg.contains(secret), "snapshot leaked {secret}");
        }
    }

    #[test]
    fn no_unlock_action_and_attempts_are_audited() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let actions = api.actions();
        let unlock = actions.iter().find(|a| a.name == "unlock").unwrap();
        assert!(!unlock.allowed);
        assert!(actions
            .iter()
            .filter(|a| !matches!(
                a.name,
                "lock_snapshot" | "accessibility_tree" | "diagnostics"
            ))
            .all(|a| !a.allowed));
        assert!(api.attempt_unlock(1_000).is_err());
        assert_eq!(api.audit().len(), 1);
        assert!(!api.audit()[0].ok);
        // Read permission can be revoked entirely.
        let api = AgentApi::new(AgentPermissions { can_read: false });
        assert!(!api.actions()[0].allowed);
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    #[test]
    fn read_verbs_gated_and_mutations_always_refused() {
        let controller = LockController::new(
            vec![UserAccount::new("roshan", "Roshan", "Signed in", true)],
            CredentialKind::Pin,
        );
        let battery = BatteryStatus::new(82, BatteryState::Discharging, None);
        let network = NetworkStatus {
            kind: NetworkKind::Wifi,
            ssid: Some("HomeNet".into()),
            signal_bars: 3,
            vpn_active: false,
        };
        let policy = AutoLockPolicy::default();
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let tree = api
            .accessibility_tree(
                &controller,
                2,
                None,
                &battery,
                &network,
                &policy,
                &AccessibilitySettings::default(),
                1_000,
            )
            .unwrap();
        assert!(tree.iter().any(|n| n.id == "credential"));
        assert!(!format!("{tree:?}").contains("HomeNet"));
        assert!(api
            .diagnostics(&controller, None, &battery, &network, &policy, 1_000)
            .is_ok());
        for action in ["unlock", "change_policy", "read_notifications", "bogus"] {
            assert!(api.attempt_action(action, true, 1_000).is_err(), "{action}");
            assert!(
                api.attempt_action(action, false, 1_000).is_err(),
                "{action}"
            );
        }
        let mut blind = AgentApi::new(AgentPermissions { can_read: false });
        assert!(blind
            .accessibility_tree(
                &controller,
                0,
                None,
                &battery,
                &network,
                &policy,
                &AccessibilitySettings::default(),
                1_000
            )
            .is_err());
        assert!(blind
            .diagnostics(&controller, None, &battery, &network, &policy, 1_000)
            .is_err());
    }

    #[test]
    fn hostile_action_name_cannot_bloat_or_inject_audit() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let hostile = format!("evil\n\u{202e}{}", "x".repeat(100_000));
        let err = api.attempt_action(&hostile, true, 1_000).unwrap_err();
        assert!(err.chars().count() <= 128, "error bounded: {}", err.len());
        let entry = api.audit().last().unwrap();
        assert!(entry.action.chars().count() <= 64);
        assert!(
            entry.detail.chars().count() <= 192,
            "audit detail bounded: {}",
            entry.detail.len()
        );
        assert!(!entry.detail.contains('\n') && !entry.detail.contains('\u{202e}'));
    }

    #[test]
    fn audit_trail_is_bounded_and_counted() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        for i in 0..(MAX_AUDIT_ENTRIES + 5) {
            let _ = api.attempt_unlock(i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), Some(5));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    use crate::model::CredentialKind;

    #[test]
    fn proof17_forged_battery_percent_is_unknown_not_clamped() {
        // BatteryStatus::new treats out-of-range readings as
        // unknown; a directly-constructed forged percent
        // must not be clamped into a plausible 100% either.
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let battery = BatteryStatus {
            percent: Some(200),
            state: BatteryState::Discharging,
            minutes_remaining: None,
        };
        let network = NetworkStatus {
            kind: NetworkKind::Offline,
            ssid: None,
            signal_bars: 0,
            vpn_active: false,
        };
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snap = api
            .snapshot(
                &controller,
                0,
                None,
                &battery,
                &network,
                &AutoLockPolicy::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(
            snap.battery_percent, None,
            "forged 200% battery reported as {:?}",
            snap.battery_percent
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(AgentPermissions { can_read: false });
        let _ = api.attempt_unlock(1_000);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        // Denied is `None`, distinguishable from zero dropped.
        assert_eq!(api.audit_dropped(), None);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    fn media() -> MediaSession {
        MediaSession {
            title: "Track".into(),
            artist: "Someone".into(),
            album: "Album".into(),
            state: PlaybackState::Playing,
            position_secs: 10,
            duration_secs: 200,
            volume: Some(50),
            can_next: true,
            can_previous: true,
            can_play_pause: true,
            can_control: true,
        }
    }

    fn snapshot(
        api: &mut AgentApi,
        controller: &LockController,
        policy: &AutoLockPolicy,
        media: Option<&MediaSession>,
    ) -> LockSnapshot {
        api.snapshot(
            controller,
            0,
            media,
            &BatteryStatus::new(82, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            policy,
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn default_permissions_fail_closed_and_getter_reports_them() {
        let mut api = AgentApi::new(AgentPermissions::default());
        assert!(!api.permissions().can_read);
        assert_eq!(api.permissions(), AgentPermissions::default());
        assert!(!api.actions()[0].allowed);
        let controller = LockController::new(vec![], CredentialKind::Pin);
        assert!(api
            .snapshot(
                &controller,
                0,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                1_000,
            )
            .is_err());
        let api = AgentApi::new(AgentPermissions { can_read: true });
        assert!(api.permissions().can_read);
    }

    #[test]
    fn unknown_action_is_canonicalised_and_never_echoed() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        for payload in ["=SUM(A1:A2)", "hunter2-secret", "unlock\nforged"] {
            let err = api.attempt_action(payload, true, 1_000).unwrap_err();
            assert_eq!(err, "refused: the agent API cannot perform unknown_action");
            let entry = api.audit().last().unwrap();
            assert_eq!(entry.action, "unknown_action");
            assert!(entry.detail.contains("unknown_action"));
            assert!(!entry.detail.contains(payload), "audit stored caller text");
            assert!(!format!("{entry:?}").contains("hunter2"));
        }
        // Known catalogue verbs are still reported as themselves.
        for verb in ["unlock", "lock_snapshot", "change_policy"] {
            let _ = api.attempt_action(verb, false, 1_000);
            assert_eq!(api.audit().last().unwrap().action, verb);
        }
    }

    #[test]
    fn snapshot_verified_phase_media_policy_and_empty_name_fallback() {
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let mut controller = LockController::new(
            vec![
                UserAccount::new("a", "Alice", "Signed in", true),
                UserAccount::new("b", "\u{202e}  ", "Not signed in", false),
            ],
            CredentialKind::Pin,
        );
        let policy = AutoLockPolicy::default();
        let snap = snapshot(&mut api, &controller, &policy, Some(&media()));
        assert!(snap.locked && !snap.unlocked_verified);
        assert_eq!(snap.selected_user.as_deref(), Some("Alice"));
        assert!(snap.media_playing);

        // Media state respects show_media_controls, as in the tree.
        let hidden = AutoLockPolicy {
            show_media_controls: false,
            ..AutoLockPolicy::default()
        };
        assert!(!snapshot(&mut api, &controller, &hidden, Some(&media())).media_playing);

        // Empty sanitised name falls back by position, tree parity.
        controller.selected = 1;
        let snap = snapshot(&mut api, &controller, &policy, None);
        assert_eq!(snap.selected_user.as_deref(), Some("User 2"));

        controller.phase = LockPhase::UnlockedVerified;
        let snap = snapshot(&mut api, &controller, &policy, None);
        assert!(!snap.locked && snap.unlocked_verified);
    }
}

#[cfg(test)]
mod lock4_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    #[test]
    fn duplicate_display_names_disambiguated() {
        let controller = LockController::new(
            vec![
                UserAccount::new("alice1", "Alice", "", true),
                UserAccount::new("alice2", "Alice", "", true),
            ],
            CredentialKind::Pin,
        );
        let mut api = AgentApi::new(AgentPermissions {
            can_read: true,
            ..AgentPermissions::default()
        });
        let snap = api
            .snapshot(
                &controller,
                0,
                None,
                &BatteryStatus::new(50, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                0,
            )
            .unwrap();
        assert_eq!(snap.selected_user.as_deref(), Some("Alice (User 1)"));
    }

    #[test]
    fn lock7_reads_audited_and_snapshot_honest() {
        let controller = LockController::new(
            vec![UserAccount::new("alice", "Alice", "", true)],
            CredentialKind::Pin,
        );
        let net = NetworkStatus {
            kind: NetworkKind::Offline,
            ssid: None,
            signal_bars: 0,
            vpn_active: false,
        };
        let mut policy = AutoLockPolicy::default();
        policy.idle_minutes = Some(9999);
        let battery = BatteryStatus {
            percent: Some(200),
            state: BatteryState::Charging,
            minutes_remaining: None,
        };
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snap = api
            .snapshot(&controller, usize::MAX, None, &battery, &net, &policy, 7)
            .unwrap();
        assert_eq!(snap.notification_count, MAX_NOTIFICATION_COUNT);
        // Enforced value, not `None` ("never auto-lock").
        assert_eq!(snap.auto_lock_idle_minutes, Some(480));
        assert_eq!(snap.battery_percent, None);
        assert!(!snap.battery_charging);
        assert_eq!(api.audit().len(), 1);
        assert!(api.audit()[0].ok && api.audit()[0].action == "lock_snapshot");
        let mut blind = AgentApi::new(AgentPermissions { can_read: false });
        assert!(blind
            .snapshot(&controller, 0, None, &battery, &net, &policy, 8)
            .is_err());
        // Denied read audited internally (audit() itself is read-gated).
        assert_eq!(blind.audit_dropped(), None);
    }
}

#[cfg(test)]
mod lock_depth_tests {
    use super::*;
    use crate::model::{CredentialKind, UserAccount};

    fn snap(
        api: &mut AgentApi,
        controller: &LockController,
        policy: &AutoLockPolicy,
    ) -> LockSnapshot {
        api.snapshot(
            controller,
            0,
            None,
            &BatteryStatus::new(82, BatteryState::Discharging, None),
            &NetworkStatus {
                kind: NetworkKind::Offline,
                ssid: None,
                signal_bars: 0,
                vpn_active: false,
            },
            policy,
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn refusal_evidence_survives_read_flood() {
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let policy = AutoLockPolicy::default();
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        assert_eq!(api.audit_dropped(), Some(0));
        assert!(api.attempt_unlock(1).is_err());
        // A full trail's worth of routine reads must evict
        // reads, not the unlock refusal.
        for _ in 0..MAX_AUDIT_ENTRIES {
            let _ = snap(&mut api, &controller, &policy);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), Some(1));
        assert_eq!(api.audit()[0].action, "unlock");
        assert!(!api.audit()[0].ok);
        assert_eq!(
            api.audit().iter().filter(|e| !e.ok).count(),
            1,
            "refusal evidence evicted by reads"
        );
    }

    #[test]
    fn idle_minutes_report_enforced_value_never_only_when_never() {
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        for (idle, want) in [
            (Some(0), Some(1)),
            (Some(30), Some(30)),
            (Some(480), Some(480)),
            (Some(u32::MAX), Some(480)),
            (None, None),
        ] {
            let policy = AutoLockPolicy {
                idle_minutes: idle,
                ..AutoLockPolicy::default()
            };
            assert_eq!(
                snap(&mut api, &controller, &policy).auto_lock_idle_minutes,
                want,
                "idle {idle:?}"
            );
        }
    }

    #[test]
    fn preview_only_distinguishes_demo_from_secure_mode() {
        let mut controller = LockController::new(
            vec![UserAccount::new("alice", "Alice", "Signed in", true)],
            CredentialKind::Password,
        );
        let policy = AutoLockPolicy::default();
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        assert!(snap(&mut api, &controller, &policy).preview_only);
        controller.enable_secure_entry();
        assert!(!snap(&mut api, &controller, &policy).preview_only);
        // A sample selection is demo data even in secure mode.
        controller.users[0].sample = true;
        assert!(snap(&mut api, &controller, &policy).preview_only);
    }

    #[test]
    fn tree_notification_count_capped_like_snapshot() {
        let controller = LockController::new(vec![], CredentialKind::Pin);
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let tree = api
            .accessibility_tree(
                &controller,
                usize::MAX,
                None,
                &BatteryStatus::new(82, BatteryState::Discharging, None),
                &NetworkStatus {
                    kind: NetworkKind::Offline,
                    ssid: None,
                    signal_bars: 0,
                    vpn_active: false,
                },
                &AutoLockPolicy::default(),
                &AccessibilitySettings::default(),
                1_000,
            )
            .unwrap();
        let node = tree
            .iter()
            .find(|n| n.id == "status:notifications")
            .unwrap();
        assert_eq!(node.value, format!("{MAX_NOTIFICATION_COUNT} waiting"));
    }

    #[test]
    fn debug_redacts_entry_action_and_selected_name() {
        // Hand-built (in-crate) values: Debug must not become
        // the leak even if text like this ever lands in one.
        let entry = AuditEntry {
            at_unix: 1,
            action: "hunter2-action".into(),
            detail: "hunter2-detail".into(),
            ok: false,
        };
        let dbg = format!("{entry:?}");
        assert!(!dbg.contains("hunter2"), "audit debug leaked: {dbg}");
        let info = ActionInfo {
            name: "unlock",
            description: "hunter2-description",
            allowed: false,
            reason: "hunter2-reason".into(),
        };
        let dbg = format!("{info:?}");
        assert!(!dbg.contains("hunter2"), "action debug leaked: {dbg}");

        let controller = LockController::new(
            vec![UserAccount::new("alice", "Alice Liddell", "", true)],
            CredentialKind::Pin,
        );
        let mut api = AgentApi::new(AgentPermissions { can_read: true });
        let snapshot = snap(&mut api, &controller, &AutoLockPolicy::default());
        assert_eq!(snapshot.selected_user.as_deref(), Some("Alice Liddell"));
        let dbg = format!("{snapshot:?}");
        assert!(!dbg.contains("Alice"), "snapshot debug leaked name: {dbg}");
        assert!(dbg.contains("<redacted>") && dbg.contains("preview_only"));
    }
}
