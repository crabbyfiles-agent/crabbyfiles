//! Semantic agent API: read-only, UI-free facade over greeter
//! state, following the suite pattern (explicit permissions,
//! action catalogue, audit trail) with a hard rule on top:
//! **there is no login or unlock action**. An agent may observe
//! that the greeter is up; it may never sign anyone in, submit a
//! credential, switch user/session, change language/keyboard or
//! accessibility settings, or trigger a power action. Attempts
//! are refused and audited.
//!
//! The snapshot is privacy-filtered by construction: user and
//! session *counts*, the selected display name and session name
//! (already visible on the greeter itself), locale/keyboard
//! codes, lockout state, accessibility active-count and whether
//! a power confirmation is pending. No usernames list, uids,
//! shells, home paths or credential data of any kind.
//!
//! Library facade only, not a network service; see README.

use crate::model::{
    AccessibilitySettings, GreeterController, GreeterPhase, LocalePicker, PowerMenu,
};
// Tests construct PowerMenu phases directly via `super::*`.
#[cfg(test)]
use crate::model::PowerPhase;
use crate::shell::{self, AccessNode, Diagnostic};

/// Bound so refusal-spam cannot grow the audit trail without
/// limit. Oldest entries drop first and the drop is counted.
pub const MAX_AUDIT_ENTRIES: usize = 512;

/// Read grant for the agent facade. Sealed: constructed
/// only as [`AgentPermissions::denied`] or
/// [`AgentPermissions::read_only`], and an [`AgentApi`]
/// holding one can only ever narrow it
/// ([`AgentApi::revoke_read`]), never widen it. Deliberately
/// no can_control / can_login field: signing in is not a
/// permission this API can grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentPermissions {
    can_read: bool,
}

impl AgentPermissions {
    pub fn denied() -> Self {
        Self { can_read: false }
    }
    pub fn read_only() -> Self {
        Self { can_read: true }
    }
    pub fn can_read(&self) -> bool {
        self.can_read
    }
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self::denied() // deny by default
    }
}

/// One audit record. Sealed: only [`AgentApi`] mints these,
/// so a downstream consumer cannot forge or mutate a trail
/// entry and present it as the facade's own record.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    at_unix: i64,
    action: String,
    detail: String,
    ok: bool,
}

impl AuditEntry {
    pub fn at_unix(&self) -> i64 {
        self.at_unix
    }
    pub fn action(&self) -> &str {
        &self.action
    }
    pub fn detail(&self) -> &str {
        &self.detail
    }
    pub fn ok(&self) -> bool {
        self.ok
    }
}

/// Debug carries the action and outcome only; detail text
/// never rides into logs.
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("at_unix", &self.at_unix)
            .field("action", &self.action)
            .field("ok", &self.ok)
            .finish_non_exhaustive()
    }
}

/// One catalogue entry. Sealed like [`AuditEntry`]: the
/// catalogue is the facade's statement of what is allowed,
/// not a struct callers can edit into an authorisation.
#[derive(Clone, PartialEq, Eq)]
pub struct ActionInfo {
    name: &'static str,
    description: &'static str,
    allowed: bool,
    reason: String,
}

impl ActionInfo {
    pub fn name(&self) -> &'static str {
        self.name
    }
    pub fn description(&self) -> &'static str {
        self.description
    }
    pub fn allowed(&self) -> bool {
        self.allowed
    }
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl std::fmt::Debug for ActionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionInfo")
            .field("name", &self.name)
            .field("allowed", &self.allowed)
            .finish_non_exhaustive()
    }
}

/// Privacy-filtered greeter snapshot for agents. Sealed:
/// only [`AgentApi::snapshot`] mints one, so a snapshot
/// cannot be forged or edited downstream into a claim
/// about greeter state the facade never made.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginSnapshot {
    /// True while waiting for a credential (always true outside
    /// the labelled demo flow).
    awaiting_sign_in: bool,
    user_count: usize,
    session_count: usize,
    /// Display name already shown on the greeter; no username/uid.
    selected_user: Option<String>,
    selected_session: Option<String>,
    selected_session_kind: Option<&'static str>,
    locale_code: &'static str,
    keyboard_code: &'static str,
    /// False when the picker index was forged/out of range
    /// and the code above is the fallback default, not a
    /// selection (login7).
    locale_index_valid: bool,
    keyboard_index_valid: bool,
    lockout_remaining_secs: i64,
    failed_attempts: u32,
    accessibility_active: u32,
    power_confirmation_pending: bool,
    /// True in preview/demo (length-only entry, nothing is
    /// verified or started); false only in `--greetd` mode,
    /// where secure entry is enabled and PAM/greetd own the
    /// real sign-in. Kept explicit so no consumer can
    /// mistake a preview snapshot for a real login state.
    preview_only: bool,
}

impl LoginSnapshot {
    pub fn awaiting_sign_in(&self) -> bool {
        self.awaiting_sign_in
    }
    pub fn user_count(&self) -> usize {
        self.user_count
    }
    pub fn session_count(&self) -> usize {
        self.session_count
    }
    pub fn selected_user(&self) -> Option<&str> {
        self.selected_user.as_deref()
    }
    pub fn selected_session(&self) -> Option<&str> {
        self.selected_session.as_deref()
    }
    pub fn selected_session_kind(&self) -> Option<&'static str> {
        self.selected_session_kind
    }
    pub fn locale_code(&self) -> &'static str {
        self.locale_code
    }
    pub fn keyboard_code(&self) -> &'static str {
        self.keyboard_code
    }
    pub fn locale_index_valid(&self) -> bool {
        self.locale_index_valid
    }
    pub fn keyboard_index_valid(&self) -> bool {
        self.keyboard_index_valid
    }
    pub fn lockout_remaining_secs(&self) -> i64 {
        self.lockout_remaining_secs
    }
    pub fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }
    pub fn accessibility_active(&self) -> u32 {
        self.accessibility_active
    }
    pub fn power_confirmation_pending(&self) -> bool {
        self.power_confirmation_pending
    }
    pub fn preview_only(&self) -> bool {
        self.preview_only
    }
}

/// Debug shows counts and flags, never the selected display
/// or session labels: a snapshot in a log line must not
/// become a record of who was at the greeter.
impl std::fmt::Debug for LoginSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginSnapshot")
            .field("awaiting_sign_in", &self.awaiting_sign_in)
            .field("user_count", &self.user_count)
            .field("session_count", &self.session_count)
            .field("selected_user", &self.selected_user.is_some())
            .field("selected_session", &self.selected_session.is_some())
            .field("preview_only", &self.preview_only)
            .finish_non_exhaustive()
    }
}

pub struct AgentApi {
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

    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    /// Narrow the grant: read access can be revoked on a
    /// live facade, never widened. A denied facade stays
    /// denied; granting read means constructing a new one.
    pub fn revoke_read(&mut self) {
        self.permissions = AgentPermissions::denied();
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Evict the oldest successful read first
            // (login5): reads are routine and must never
            // erase refusal evidence; a refusal flood then
            // evicts only older refusals once no reads
            // remain. (The inverse policy let 512 snapshot
            // reads wipe a login refusal from the trail.)
            let pos = self.audit.iter().position(|e| e.ok()).unwrap_or(0);
            self.audit.remove(pos);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
        // Monotonic, non-negative timestamps: the caller's
        // clock must not backdate a refusal behind earlier
        // entries or before the epoch.
        let at_unix = now
            .max(0)
            .max(self.audit.last().map(|e| e.at_unix).unwrap_or(0));
        self.audit.push(AuditEntry {
            at_unix,
            // Action names are caller-controlled: cap them so a
            // refused attempt cannot bloat the audit entry.
            action: shell::sanitize_display_text(action, 64),
            // Detail is capped too: it can embed caller text,
            // and 512 unbounded details would defeat the
            // audit bound (and invite log injection).
            detail: shell::sanitize_display_text(&detail, 192),
            ok,
        });
    }

    /// Audit entries dropped because the trail hit its bound,
    /// or `None` without `can_read` — distinguishable from a
    /// readable trail that has dropped nothing (proof22).
    pub fn audit_dropped(&self) -> Option<usize> {
        if self.permissions.can_read() {
            Some(self.audit_dropped)
        } else {
            None
        }
    }

    /// Read the snapshot. Reads are audited like refusals
    /// (action name only, no snapshot data in the trail).
    pub fn snapshot(
        &mut self,
        controller: &GreeterController,
        locale: &LocalePicker,
        a11y: &AccessibilitySettings,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<LoginSnapshot, String> {
        if !self.permissions.can_read() {
            self.log(
                now_unix,
                "login_snapshot",
                "refused: agent may not read greeter state".into(),
                false,
            );
            return Err("permission denied: agent may not read greeter state".into());
        }
        self.log(
            now_unix,
            "login_snapshot",
            "read greeter snapshot".into(),
            true,
        );
        // Readout caps match discovery/model: past them a
        // duplicate scan cannot prove the selected label is
        // a unique target, so the snapshot selects nobody
        // (counts and `awaiting_sign_in: false` say why)
        // instead of naming a possibly wrong person/session.
        let users_oversized = controller.users.len() > 512;
        let sessions_oversized = controller.sessions.len() > 128;
        let lockout = if users_oversized {
            crate::model::LockoutState::default()
        } else {
            controller.current_lockout()
        };
        // Tree-identical disambiguation: suffix fits inside
        // the label cap instead of overflowing it.
        let disambiguate = |label: String, index: usize, dup: bool| {
            if dup {
                let suffix = format!(" ({})", index + 1);
                let base = shell::sanitize_display_text(
                    &label,
                    shell::MAX_LABEL_CHARS.saturating_sub(suffix.len()),
                );
                format!("{base}{suffix}")
            } else {
                label
            }
        };
        // Empty-after-sanitising is `None`, not `Some("")`:
        // the latter reads as a selected identity.
        let selected_user = if users_oversized {
            None
        } else {
            controller.current_user().and_then(|u| {
                let label = shell::sanitize_display_text(&u.display_name, shell::MAX_LABEL_CHARS);
                if label.is_empty() {
                    return None;
                }
                let dup = controller
                    .users
                    .iter()
                    .filter(|o| {
                        shell::sanitize_display_text(&o.display_name, shell::MAX_LABEL_CHARS)
                            == label
                    })
                    .take(2)
                    .count()
                    > 1;
                Some(disambiguate(label, controller.selected_user, dup))
            })
        };
        let selected_session = if sessions_oversized {
            None
        } else {
            controller.current_session().and_then(|s| {
                let label = shell::sanitize_display_text(&s.name, shell::MAX_LABEL_CHARS);
                if label.is_empty() {
                    return None;
                }
                // Duplicate by label alone, matching the
                // tree: same name in two kinds is still an
                // ambiguous label target.
                let dup = controller
                    .sessions
                    .iter()
                    .filter(|o| {
                        shell::sanitize_display_text(&o.name, shell::MAX_LABEL_CHARS) == label
                    })
                    .take(2)
                    .count()
                    > 1;
                Some(disambiguate(label, controller.selected_session, dup))
            })
        };
        // Kind only alongside a named session: a kind with
        // no label is a target claim without a target.
        let selected_session_kind = if selected_session.is_some() {
            controller.current_session().map(|s| s.kind.label())
        } else {
            None
        };
        Ok(LoginSnapshot {
            // Not "awaiting" when sign-in would be refused
            // (no user/session, family block, lockout, ...).
            awaiting_sign_in: controller.phase == GreeterPhase::Greeter
                && controller.signin_blocked_reason(now_unix).is_none(),
            user_count: controller.users.len(),
            session_count: controller.sessions.len(),
            selected_user,
            selected_session,
            selected_session_kind,
            locale_code: locale.locale().code,
            keyboard_code: locale.keyboard().code,
            locale_index_valid: locale.locale < crate::model::LOCALES.len(),
            keyboard_index_valid: locale.keyboard < crate::model::KEYBOARDS.len(),
            lockout_remaining_secs: lockout.remaining_secs(now_unix),
            failed_attempts: lockout.consecutive_failures(),
            accessibility_active: a11y.active_count(),
            power_confirmation_pending: power.confirmation_pending(now_unix),
            // Secure entry enabled is the real greetd path
            // whatever the phase says (login5): a forged
            // SignedInDemo phase in secure mode may still
            // hold a real secret and must not read preview.
            preview_only: !controller.secure_entry_enabled(),
        })
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let read_reason = if self.permissions.can_read() {
            "allowed: read-only greeter snapshot".to_string()
        } else {
            "permission denied: agent may not read".to_string()
        };
        let never = |what: &str| {
            format!(
                "never allowed: {what} requires the person at the keyboard and the OS authentication stack"
            )
        };
        vec![
            ActionInfo {
                name: "login_snapshot",
                description: "Read greeter state, counts and selection (privacy-filtered)",
                allowed: self.permissions.can_read(),
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "accessibility_tree",
                description: "Read the greeter accessibility/focus-order tree",
                allowed: self.permissions.can_read(),
                reason: read_reason.clone(),
            },
            ActionInfo {
                name: "diagnostics",
                description: "Read greeter validation diagnostics",
                allowed: self.permissions.can_read(),
                reason: read_reason,
            },
            ActionInfo {
                name: "login",
                description: "Sign a user in",
                allowed: false,
                reason: never("signing in"),
            },
            ActionInfo {
                name: "unlock",
                description: "Unlock a session",
                allowed: false,
                reason: never("unlocking"),
            },
            ActionInfo {
                name: "submit_credential",
                description: "Submit a password or PIN",
                allowed: false,
                reason: never("credential submission"),
            },
            ActionInfo {
                name: "switch_user",
                description: "Change the selected user",
                allowed: false,
                reason: never("user switching"),
            },
            ActionInfo {
                name: "change_session",
                description: "Change the selected desktop session",
                allowed: false,
                reason: never("session selection"),
            },
            ActionInfo {
                name: "power_action",
                description: "Sleep, restart or shut down",
                allowed: false,
                reason: never("power actions"),
            },
            ActionInfo {
                name: "change_locale_or_accessibility",
                description: "Change language, keyboard or accessibility settings",
                allowed: false,
                reason: never("greeter settings changes"),
            },
        ]
    }

    /// There is no login path. Exists so callers get a clear,
    /// audited refusal instead of a missing method to work around.
    pub fn attempt_login(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "login",
            "refused: agent API has no login action".into(),
            false,
        );
        Err("refused: the agent API cannot sign anyone in".into())
    }

    pub fn attempt_power(&mut self, now_unix: i64) -> Result<(), String> {
        self.log(
            now_unix,
            "power_action",
            "refused: agent API has no power action".into(),
            false,
        );
        Err("refused: the agent API cannot trigger power actions".into())
    }

    /// Every catalogue mutation has a dedicated audited
    /// refusal, so no verb is a missing method to work
    /// around. None of these takes a target or a credential:
    /// there is nothing here to aim at the wrong user.
    pub fn attempt_unlock(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "unlock", "unlock a session")
    }

    pub fn attempt_submit_credential(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "submit_credential", "submit a credential")
    }

    pub fn attempt_switch_user(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "switch_user", "change the selected user")
    }

    pub fn attempt_change_session(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(now_unix, "change_session", "change the selected session")
    }

    pub fn attempt_change_locale_or_accessibility(&mut self, now_unix: i64) -> Result<(), String> {
        self.refuse(
            now_unix,
            "change_locale_or_accessibility",
            "change greeter settings",
        )
    }

    fn refuse(
        &mut self,
        now_unix: i64,
        action: &'static str,
        what: &'static str,
    ) -> Result<(), String> {
        self.log(
            now_unix,
            action,
            format!("refused: agent API has no {action} action"),
            false,
        );
        Err(format!("refused: the agent API cannot {what}"))
    }

    /// Read-gated accessibility/focus-order tree. Same
    /// privacy rules as the snapshot: no usernames, uids,
    /// shells, exec lines or entry length.
    pub fn accessibility_tree(
        &mut self,
        controller: &GreeterController,
        locale: &LocalePicker,
        a11y: &AccessibilitySettings,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<Vec<AccessNode>, String> {
        if !self.permissions.can_read() {
            self.log(
                now_unix,
                "accessibility_tree",
                "refused: agent may not read greeter state".into(),
                false,
            );
            return Err("permission denied: agent may not read greeter state".into());
        }
        self.log(
            now_unix,
            "accessibility_tree",
            "read accessibility tree".into(),
            true,
        );
        Ok(shell::accessibility_tree(
            controller, locale, a11y, power, now_unix,
        ))
    }

    /// Read-gated validation diagnostics (stable codes, no
    /// account identifiers in messages).
    pub fn diagnostics(
        &mut self,
        controller: &GreeterController,
        locale: &LocalePicker,
        power: &PowerMenu,
        now_unix: i64,
    ) -> Result<Vec<Diagnostic>, String> {
        if !self.permissions.can_read() {
            self.log(
                now_unix,
                "diagnostics",
                "refused: agent may not read greeter state".into(),
                false,
            );
            return Err("permission denied: agent may not read greeter state".into());
        }
        self.log(now_unix, "diagnostics", "read diagnostics".into(), true);
        Ok(shell::diagnose(controller, locale, power, now_unix))
    }

    /// Deny-by-default dispatch for mutating verbs: every
    /// catalogue mutation — and every unknown verb — is refused
    /// and audited, with or without `confirmed`. Confirmation
    /// can never authorise signing in, switching, settings or
    /// power from this API; those need the person at the
    /// keyboard. Read verbs are not mutations and are refused
    /// here too, pointing at their dedicated methods.
    pub fn attempt_action(
        &mut self,
        action: &str,
        confirmed: bool,
        now_unix: i64,
    ) -> Result<(), String> {
        let known_read = matches!(
            action,
            "login_snapshot" | "accessibility_tree" | "diagnostics"
        );
        // Known catalogue verbs (reads and mutations) map to
        // their static names so the audit trail records what
        // was attempted; anything else is `<unknown>`. The
        // caller-controlled string itself is never embedded
        // in the audit detail or the error.
        let action_clean: &'static str = match action {
            "login_snapshot" => "login_snapshot",
            "accessibility_tree" => "accessibility_tree",
            "diagnostics" => "diagnostics",
            // Exact aliases canonicalise for the audit
            // trail; decorated or secret-bearing strings
            // ("login hunter2") stay `<unknown>` and are
            // never echoed. Case/whitespace variants are
            // unknown too: dispatch is exact-match only.
            "login" | "sign_in" | "authenticate" => "login",
            "unlock" => "unlock",
            "submit_credential" | "submit_password" | "enter_pin" | "type_password" => {
                "submit_credential"
            }
            "switch_user" | "select_user" | "change_user" => "switch_user",
            "change_session" | "select_session" => "change_session",
            "power_action" | "shutdown" | "restart" | "sleep" | "power_off" => "power_action",
            "change_locale_or_accessibility"
            | "change_language"
            | "change_keyboard"
            | "change_accessibility"
            | "toggle_accessibility" => "change_locale_or_accessibility",
            _ => "<unknown>",
        };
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
        if self.permissions.can_read() {
            &self.audit
        } else {
            &[]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    #[test]
    fn snapshot_is_privacy_filtered_and_preview_labelled() {
        let controller = GreeterController::new(
            sample_users(),
            sample_sessions(),
            "sample".into(),
            "sample".into(),
        );
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.awaiting_sign_in() && snap.preview_only());
        assert_eq!(snap.user_count(), 3);
        assert_eq!(snap.session_count(), 3);
        assert_eq!(snap.selected_session(), Some("Crabby Shell"));
        // No username, uid, shell or exec leaks through Debug.
        let dbg = format!("{snap:?}");
        for secret in ["roshan", "1000", "/bin/bash", "crabby-shell"] {
            assert!(!dbg.contains(secret), "snapshot leaked {secret}");
        }
    }

    #[test]
    fn no_login_or_power_action_and_attempts_are_audited() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let actions = api.actions();
        assert!(actions
            .iter()
            .filter(|a| !matches!(
                a.name(),
                "login_snapshot" | "accessibility_tree" | "diagnostics"
            ))
            .all(|a| !a.allowed()));
        assert!(api.attempt_login(1_000).is_err());
        assert!(api.attempt_power(1_001).is_err());
        assert_eq!(api.audit().len(), 2);
        assert!(api.audit().iter().all(|e| !e.ok()));
        // Power-pending is visible as a boolean only.
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::Restart, 1_000);
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .unwrap();
        assert!(snap.power_confirmation_pending());
        // Read permission can be revoked entirely.
        let mut api = AgentApi::new(AgentPermissions::denied());
        assert!(!api.actions()[0].allowed());
        assert!(api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .is_err());
    }
}

#[cfg(test)]
mod shell_depth_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn read_verbs_gated_and_mutations_always_refused() {
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let tree = api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(tree.iter().any(|n| n.id == "credential"));
        assert!(api
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_ok());
        // Confirmation never authorises a mutation.
        for action in ["login", "power_action", "switch_user", "nonsense-verb"] {
            assert!(api.attempt_action(action, true, 1_000).is_err(), "{action}");
            assert!(
                api.attempt_action(action, false, 1_000).is_err(),
                "{action}"
            );
        }
        assert!(api.attempt_action("login_snapshot", true, 1_000).is_err());
        // Read permission off: tree and diagnostics refuse too.
        let mut blind = AgentApi::new(AgentPermissions::denied());
        assert!(blind
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_err());
        assert!(blind
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_000
            )
            .is_err());
    }

    #[test]
    fn hostile_action_name_cannot_bloat_or_inject_audit() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let hostile = format!("evil\n\u{202e}{}", "x".repeat(100_000));
        let err = api.attempt_action(&hostile, true, 1_000).unwrap_err();
        assert!(err.chars().count() <= 128, "error bounded: {}", err.len());
        let entry = api.audit().last().unwrap();
        assert!(entry.action().chars().count() <= 64);
        assert!(
            entry.detail().chars().count() <= 192,
            "audit detail bounded: {}",
            entry.detail().len()
        );
        assert!(!entry.detail().contains('\n') && !entry.detail().contains('\u{202e}'));
    }

    #[test]
    fn audit_trail_is_bounded_and_counted() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        for i in 0..(MAX_AUDIT_ENTRIES + 10) {
            let _ = api.attempt_login(i as i64);
        }
        assert_eq!(api.audit().len(), MAX_AUDIT_ENTRIES);
        assert_eq!(api.audit_dropped(), Some(10));
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    #[test]
    fn proof17_expired_power_confirmation_is_not_pending() {
        // A confirmation whose deadline has passed is no
        // longer confirmable (confirm_at resets it), so
        // neither the snapshot nor diagnostics may report
        // it as still pending.
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let power = PowerMenu {
            phase: PowerPhase::Confirming(PowerAction::Restart),
            other_sessions: 0,
            confirm_deadline_unix: Some(100),
            other_sessions_at_request: Some(0),
        };
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            )
            .unwrap();
        let diags = api
            .diagnostics(&controller, &LocalePicker::default(), &power, 1_000)
            .unwrap();
        let diag_pending = diags.iter().any(|d| d.code == "power-confirmation-pending");
        assert!(
            !snap.power_confirmation_pending() && !diag_pending,
            "expired confirmation still pending: snapshot={}, diagnostics={}",
            snap.power_confirmation_pending(),
            diag_pending
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_audit_reads_gated_by_can_read() {
        let mut api = AgentApi::new(AgentPermissions::denied());
        let _ = api.attempt_login(1_000);
        assert!(api.audit().is_empty(), "audit readable without can_read");
        assert_eq!(api.audit_dropped(), None);
    }

    #[test]
    fn default_permissions_deny_read_and_unknown_verb_not_echoed() {
        let mut api = AgentApi::new(AgentPermissions::default());
        let err = api
            .attempt_action("submit_credential hunter2", true, 1)
            .unwrap_err();
        assert!(!err.contains("hunter2"));
        let api2 = AgentApi::new(AgentPermissions::read_only());
        assert!(api2.audit().is_empty());
        let mut api3 = AgentApi::new(AgentPermissions::read_only());
        let _ = api3.attempt_action("submit_credential hunter2", true, 1);
        assert!(!api3.audit()[0].detail.contains("hunter2"));
        assert_eq!(api3.audit()[0].action, "<unknown>");
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn known_mutation_verbs_audited_by_static_name() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        for verb in [
            "login",
            "unlock",
            "submit_credential",
            "switch_user",
            "change_session",
            "power_action",
            "change_locale_or_accessibility",
        ] {
            let err = api.attempt_action(verb, true, 1_000).unwrap_err();
            assert!(err.contains(verb), "{err}");
            assert_eq!(api.audit().last().unwrap().action(), verb);
        }
        // Unknown / decorated verbs stay <unknown>, never echoed.
        let err = api
            .attempt_action("login hunter2", true, 1_000)
            .unwrap_err();
        assert!(!err.contains("hunter2"));
        assert_eq!(api.audit().last().unwrap().action(), "<unknown>");
    }

    #[test]
    fn reads_are_audited_and_preview_only_tracks_secure_entry() {
        let mut controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert!(snap.preview_only());
        controller.enable_secure_entry();
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        assert!(!snap.preview_only(), "greetd mode is not preview");
        assert!(api
            .accessibility_tree(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_002,
            )
            .is_ok());
        assert!(api
            .diagnostics(
                &controller,
                &LocalePicker::default(),
                &PowerMenu::default(),
                1_003
            )
            .is_ok());
        let actions: Vec<&str> = api.audit().iter().map(|e| e.action()).collect();
        assert_eq!(
            actions,
            [
                "login_snapshot",
                "login_snapshot",
                "accessibility_tree",
                "diagnostics"
            ]
        );
        assert!(api.audit().iter().all(|e| e.ok()));
        assert_eq!(api.audit_dropped(), Some(0));
        // Refused reads are audited too (visible once read
        // permission exists; here checked via the trail of a
        // blind api staying unreadable and dropped=None).
        let mut blind = AgentApi::new(AgentPermissions::denied());
        assert!(blind
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_004,
            )
            .is_err());
        assert!(blind.audit().is_empty());
        assert_eq!(blind.audit_dropped(), None);
    }
}

#[cfg(test)]
mod login5_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users};

    #[test]
    fn login5_reads_do_not_erase_refusals() {
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_login(0);
        for i in 0..600 {
            let _ = api.snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                i,
            );
        }
        assert!(
            api.audit().iter().any(|e| !e.ok()),
            "refusal erased by reads"
        );
    }

    #[test]
    fn login5_secure_signed_in_demo_is_not_preview() {
        let mut controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        controller.enable_secure_entry();
        controller.phase = GreeterPhase::SignedInDemo;
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                0,
            )
            .unwrap();
        assert!(!snap.preview_only());
    }
}

#[cfg(test)]
mod login7_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};
    #[test]
    fn login7_snapshot_duplicates_and_forged_locale() {
        let users = vec![
            LoginUser::new("alice2", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("alice3", "Alice", 1001, "/bin/bash", "", false),
        ];
        let c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &c,
                &LocalePicker {
                    locale: 99,
                    keyboard: 99,
                },
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                100,
            )
            .unwrap();
        assert_eq!(snap.selected_user(), Some("Alice (1)"));
        assert!(!snap.locale_index_valid());
        assert!(!snap.keyboard_index_valid());
    }
}

#[cfg(test)]
mod login_depth_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, DesktopSession, LoginUser, SessionKind};

    #[test]
    fn permissions_only_narrow_and_debug_redacts() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        assert!(api.permissions().can_read());
        api.revoke_read();
        assert!(!api.permissions().can_read());
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        assert!(api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .is_err());
        // Denied stays denied; audit/action debug is minimal.
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_login(1_000);
        let entry_dbg = format!("{:?}", api.audit()[0]);
        assert!(!entry_dbg.contains("refused:"), "{entry_dbg}");
        let action_dbg = format!("{:?}", api.actions()[3]);
        assert!(action_dbg.contains("login"), "{action_dbg}");
        assert!(!action_dbg.contains("never allowed"), "{action_dbg}");
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        let snap_dbg = format!("{snap:?}");
        assert!(!snap_dbg.contains("Crabby Shell"), "{snap_dbg}");
        assert!(snap_dbg.contains("selected_session: true"), "{snap_dbg}");
    }

    #[test]
    fn audit_timestamps_monotonic_and_non_negative() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let _ = api.attempt_login(-50);
        let _ = api.attempt_login(1_000);
        let _ = api.attempt_login(10);
        let times: Vec<i64> = api.audit().iter().map(|e| e.at_unix()).collect();
        assert_eq!(times, [0, 1_000, 1_000]);
    }

    #[test]
    fn dedicated_refusals_and_alias_canonicalisation() {
        let mut api = AgentApi::new(AgentPermissions::read_only());
        assert!(api.attempt_unlock(1).is_err());
        assert!(api.attempt_submit_credential(2).is_err());
        assert!(api.attempt_switch_user(3).is_err());
        assert!(api.attempt_change_session(4).is_err());
        assert!(api.attempt_change_locale_or_accessibility(5).is_err());
        let actions: Vec<&str> = api.audit().iter().map(|e| e.action()).collect();
        assert_eq!(
            actions,
            [
                "unlock",
                "submit_credential",
                "switch_user",
                "change_session",
                "change_locale_or_accessibility"
            ]
        );
        for (alias, canonical) in [
            ("sign_in", "login"),
            ("submit_password", "submit_credential"),
            ("select_user", "switch_user"),
            ("shutdown", "power_action"),
            ("change_language", "change_locale_or_accessibility"),
        ] {
            assert!(api.attempt_action(alias, true, 10).is_err());
            assert_eq!(api.audit().last().unwrap().action(), canonical, "{alias}");
        }
        // Decorated/case variants stay unknown and unechoed.
        for hostile in ["LOGIN", " login", "login hunter2", "shutdown now"] {
            let err = api.attempt_action(hostile, true, 11).unwrap_err();
            assert!(!err.contains("hunter2"), "{err}");
            assert_eq!(
                api.audit().last().unwrap().action(),
                "<unknown>",
                "{hostile}"
            );
        }
    }

    #[test]
    fn oversized_readout_selects_nobody() {
        let users: Vec<LoginUser> = (0..513)
            .map(|i| {
                LoginUser::new(
                    &format!("user{i}"),
                    "Alice",
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let controller = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(snap.user_count(), 513);
        assert_eq!(snap.selected_user(), None);
        assert!(!snap.awaiting_sign_in());
        assert_eq!(snap.failed_attempts(), 0);
        // Session side, same rule, and kind follows the label.
        let sessions: Vec<DesktopSession> = (0..129)
            .map(|i| DesktopSession {
                id: format!("session{i}"),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/gnome".into(),
                source: "/x".into(),
            })
            .collect();
        let controller = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        assert_eq!(snap.selected_session(), None);
        assert_eq!(snap.selected_session_kind(), None);
    }

    #[test]
    fn duplicate_session_label_across_kinds_disambiguated() {
        let sessions = vec![
            DesktopSession {
                id: "gnome-wayland".into(),
                name: "GNOME".into(),
                kind: SessionKind::Wayland,
                exec: "/usr/bin/a".into(),
                source: "/x".into(),
            },
            DesktopSession {
                id: "gnome-x11".into(),
                name: "GNOME".into(),
                kind: SessionKind::X11,
                exec: "/usr/bin/b".into(),
                source: "/y".into(),
            },
        ];
        let controller = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        let mut api = AgentApi::new(AgentPermissions::read_only());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(snap.selected_session(), Some("GNOME (1)"));
        assert!(snap.selected_session_kind().is_some());
        // Empty-after-sanitising session name: no label, no kind.
        let sessions = vec![DesktopSession {
            id: "blank".into(),
            name: "\u{202e}\u{200b}".into(),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/a".into(),
            source: "/x".into(),
        }];
        let controller = GreeterController::new(sample_users(), sessions, "s".into(), "s".into());
        let snap = api
            .snapshot(
                &controller,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &PowerMenu::default(),
                1_001,
            )
            .unwrap();
        assert_eq!(snap.selected_session(), None);
        assert_eq!(snap.selected_session_kind(), None);
    }
}
