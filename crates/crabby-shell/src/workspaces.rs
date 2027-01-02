//! Alt-Tab switcher + workspaces: shell adapter over the
//! single WM model in `crabby-wm`.
//!
//! There is exactly one window/workspace/MRU model in the
//! suite: [`crabby_wm::Wm`]. This module used to carry a
//! second, shell-local copy (its own MRU, sticky and urgency
//! rules); it now only translates between the shell's
//! index-based view (workspace chips 0..n, launched-this-
//! session window ids) and the WM model, so tiling/snap/
//! focus-policy semantics can never drift between shell and
//! window manager. Alt-Tab sessions are
//! [`crabby_wm::AltTabSession`] values, begun and committed
//! through the model.
//!
//! Real windows enter through [`WorkspaceManager::sync_ewmh`]
//! (read-only X11/EWMH listing, see `crabby_wm::ewmh`); until
//! a compositor channel feeds it, the shell tracks windows
//! it launched this session. Either way the model is the
//! same, and nothing here moves real windows: switching is
//! model state the shell renders, labelled as such in docs.
//!
//! Keys the shell wires to it: Alt+Tab / Alt+Shift+Tab (cycle,
//! release-to-commit is approximated by Enter/click because
//! the platform layer reports key presses, not modifier
//! release), Ctrl+Alt+Left/Right, Ctrl+Alt+1..9.

use crabby_wm::model::{Geo, WindowState};
use crabby_wm::Wm;

pub use crabby_wm::ewmh::{desktop_of, parse_client_list};
pub use crabby_wm::AltTabSession;

/// Shell-facing view of one model window. Owned snapshot;
/// the model remains the source of truth.
#[derive(Clone, Debug, PartialEq)]
pub struct WindowEntry {
    pub id: u64,
    pub title: String,
    pub app: String,
    /// Workspace index, or None when sticky *or* when the
    /// model's workspace id is unknown (orphaned by a forged
    /// or partially restored model). `sticky` distinguishes
    /// the two: an orphan is shown on no workspace, never
    /// masquerading as sticky-everywhere.
    pub workspace: Option<usize>,
    pub sticky: bool,
    pub minimized: bool,
    pub urgent: bool,
}

#[derive(Clone, Debug)]
pub struct WorkspaceManager {
    wm: Wm,
}

impl Default for WorkspaceManager {
    fn default() -> Self {
        Self::new(4)
    }
}

impl WorkspaceManager {
    pub fn new(count: usize) -> Self {
        let mut wm = Wm::new();
        let want = count.clamp(1, 9);
        while wm.workspaces.len() < want {
            let n = wm.workspaces.len() + 1;
            if wm.create_workspace(&n.to_string()).is_err() {
                break;
            }
        }
        Self { wm }
    }

    /// The underlying single-source model (tiling, snap,
    /// focus policies, agent API all read this).
    pub fn wm(&self) -> &Wm {
        &self.wm
    }
    pub fn wm_mut(&mut self) -> &mut Wm {
        &mut self.wm
    }

    /// Wrap a restored WM model (session persistence).
    pub fn from_wm(mut wm: Wm) -> Self {
        // Shell invariant: at least one workspace. A forged
        // or partially restored model with none would
        // otherwise underflow index math below.
        if wm.workspaces.is_empty() {
            let _ = wm.create_workspace("1");
        }
        Self { wm }
    }

    /// Persist workspaces/windows/MRU/focus so they survive a
    /// shell restart (crabby_wm::persist; model only, real
    /// windows re-match on the next EWMH/compositor sync).
    pub fn save_session(&self, path: &std::path::Path) -> std::io::Result<()> {
        crabby_wm::save_wm(&self.wm, path)
    }

    /// Load a persisted session; missing/garbled files yield
    /// the default 4-workspace manager. Returns the manager
    /// plus a human-readable restore summary.
    pub fn load_session(path: &std::path::Path) -> (Self, String) {
        if !path.exists() {
            return (Self::default(), "no saved shell session".into());
        }
        let (wm, report) = crabby_wm::load_wm(path);
        let mut mgr = Self::from_wm(wm);
        // Keep the shell's 4-workspace floor after restore.
        while mgr.wm.workspaces.len() < 4 {
            let n = mgr.wm.workspaces.len() + 1;
            if mgr.wm.create_workspace(&n.to_string()).is_err() {
                break;
            }
        }
        (mgr, report.summary())
    }

    pub fn count(&self) -> usize {
        self.wm.workspaces.len()
    }
    /// Index of the workspace shown on the primary monitor.
    pub fn current(&self) -> usize {
        let shown = self.wm.primary_monitor().map(|m| m.workspace);
        shown
            .and_then(|id| self.wm.workspaces.iter().position(|w| w.id == id))
            .unwrap_or(0)
    }
    fn workspace_id(&self, index: usize) -> Option<u64> {
        self.wm.workspaces.get(index).map(|w| w.id)
    }
    fn workspace_index(&self, id: u64) -> Option<usize> {
        self.wm.workspaces.iter().position(|w| w.id == id)
    }
    fn entry(&self, w: &crabby_wm::Window) -> WindowEntry {
        WindowEntry {
            id: w.id,
            title: w.title.clone(),
            app: w.app.clone(),
            workspace: if w.sticky {
                None
            } else {
                self.workspace_index(w.workspace)
            },
            sticky: w.sticky,
            minimized: w.state == WindowState::Minimized,
            urgent: w.urgent,
        }
    }

    pub fn windows(&self) -> Vec<WindowEntry> {
        self.wm.windows.iter().map(|w| self.entry(w)).collect()
    }
    pub fn focused(&self) -> Option<u64> {
        self.wm.focused
    }
    pub fn get(&self, id: u64) -> Option<WindowEntry> {
        self.wm.window(id).map(|w| self.entry(w))
    }

    /// Add (or retitle) a window on the current workspace
    /// unless `workspace` says otherwise (None = sticky).
    /// New windows take focus, matching the WM model.
    pub fn add_window(&mut self, id: u64, title: &str, app: &str, workspace: Option<usize>) {
        if let Some(existing) = self.wm.window(id) {
            // Retitle only the same app identity (proof14: an
            // id collision silently became a different app).
            if existing.app == app {
                if let Some(w) = self.wm.window_mut(id) {
                    // Same sanitisation as upsert (proof21): a
                    // retitle must not store raw control/bidi
                    // text or an uncapped title.
                    w.title = crabby_wm::sanitize_display_text(title, 256);
                }
            }
            return;
        }
        if self.count() == 0 {
            return;
        }
        // Out-of-range workspace refuses, never clamps
        // (proof14, matching move_window).
        if workspace.is_some_and(|ws| ws >= self.count()) {
            return;
        }
        let monitor = self.wm.primary_monitor().map(|m| m.id).unwrap_or(0);
        let ws_index = workspace.unwrap_or_else(|| self.current());
        let Some(ws_id) = self.workspace_id(ws_index) else {
            return;
        };
        // Shell-launched ids are small session ids; import
        // through the external-window path so the caller's id
        // is preserved exactly (same path EWMH windows take).
        self.wm.upsert_external_window(crabby_wm::ExternalWindow {
            id,
            title: title.into(),
            app: app.into(),
            workspace: ws_id,
            monitor,
            rect: None::<Geo>,
            sticky: workspace.is_none(),
            urgent: false,
            minimized: false,
            maximized: false,
            fullscreen: false,
            always_on_top: false,
        });
        self.wm.focus(id);
    }

    pub fn close_window(&mut self, id: u64) -> bool {
        self.wm.close_window(id).is_ok()
    }

    /// Focus a window: switch to its workspace, un-minimize,
    /// clear urgency, bump MRU (all model semantics).
    pub fn focus(&mut self, id: u64) -> bool {
        let Some(w) = self.wm.window(id).cloned() else {
            return false;
        };
        if !w.sticky {
            let _ = self.wm.switch_workspace(w.monitor, w.workspace);
        }
        self.wm.focus(id)
    }

    pub fn set_minimized(&mut self, id: u64, minimized: bool) {
        let _ = self.wm.set_state(
            id,
            if minimized {
                WindowState::Minimized
            } else {
                WindowState::Normal
            },
        );
    }
    pub fn set_urgent(&mut self, id: u64) {
        self.wm.set_urgent(id, true);
    }
    /// Window ids most-recently-focused first (all workspaces).
    pub fn mru(&self) -> Vec<u64> {
        self.wm.mru.clone()
    }
    pub fn windows_on(&self, workspace: usize) -> Vec<WindowEntry> {
        self.windows()
            .into_iter()
            .filter(|w| w.sticky || w.workspace == Some(workspace))
            .collect()
    }
    pub fn switch_workspace(&mut self, workspace: usize) -> bool {
        let Some(ws_id) = self.workspace_id(workspace) else {
            return false;
        };
        let monitor = self.wm.primary_monitor().map(|m| m.id).unwrap_or(0);
        self.wm.switch_workspace(monitor, ws_id).is_ok()
    }
    pub fn switch_relative(&mut self, delta: i32) {
        let count = self.count() as i64;
        if count == 0 {
            return;
        }
        let next = (self.current() as i64 + i64::from(delta)).rem_euclid(count) as usize;
        self.switch_workspace(next);
    }
    /// Move a window to a workspace (None = sticky). Moving
    /// the focused window does not follow it (GNOME/Windows
    /// behaviour: you stay where you are).
    pub fn move_window(&mut self, id: u64, workspace: Option<usize>) -> bool {
        match workspace {
            None => match self.wm.window_mut(id) {
                Some(w) => {
                    w.sticky = true;
                    true
                }
                None => false,
            },
            Some(index) => {
                // Out of range refuses (like switch_workspace)
                // instead of silently clamping to the last
                // workspace and reporting success.
                let Some(ws_id) = self.workspace_id(index) else {
                    return false;
                };
                if let Some(w) = self.wm.window_mut(id) {
                    w.sticky = false;
                }
                self.wm.move_window_to_workspace(id, ws_id).is_ok()
            }
        }
    }
    pub fn urgent_count(&self, workspace: usize) -> usize {
        self.windows_on(workspace)
            .iter()
            .filter(|w| w.urgent)
            .count()
    }

    /// Begin an Alt-Tab session over the model MRU. First
    /// Tab lands on the previously focused window; reverse
    /// (Shift) lands on the least recent.
    pub fn begin_alt_tab(&self, reverse: bool) -> Option<AltTabSession> {
        let mut session = self.wm.alt_tab_begin(false);
        if session.order.is_empty() {
            return None;
        }
        if reverse && session.order.len() > 1 {
            session.index = session.order.len() - 1;
        }
        Some(session)
    }
    /// Commit an Alt-Tab session through the model (switches
    /// workspace first when the target lives elsewhere).
    pub fn commit_alt_tab(&mut self, session: &AltTabSession) -> Option<u64> {
        self.wm.alt_tab_commit(session)
    }

    /// Replace the model contents with a real EWMH readout
    /// (read-only listing; see `crabby_wm::ewmh`). Returns
    /// the snapshot summary for the status bar. On hosts
    /// with no EWMH WM this errors and the model is left
    /// untouched, so launched-this-session tracking keeps
    /// working and nothing is faked.
    pub fn sync_ewmh(&mut self, display: Option<&str>) -> Result<String, String> {
        let snap = crabby_wm::ewmh_list_windows(display)?;
        if !snap.supported {
            return Err(snap.summary());
        }
        let summary = snap.summary();
        crabby_wm::ewmh_sync_into(&mut self.wm, &snap);
        Ok(summary)
    }
}

/// Most workspace digests one call builds (the shell creates
/// at most 9; a forged model with more reports truncated).
pub const MAX_WORKSPACE_DIGESTS: usize = 64;
/// Most windows/MRU entries a digest/prune scan reads. Past
/// this, digests say `truncated` and prune plans fail closed.
pub const MAX_WORKSPACE_SCAN: usize = 4_096;
pub const MAX_DIGEST_APPS: usize = 16;
/// Digest labels are capped to this many chars, so a forged
/// model cannot make a chip label (or its clone) unbounded.
pub const MAX_DIGEST_LABEL_CHARS: usize = 64;

fn capped_label(text: &str) -> String {
    text.chars().take(MAX_DIGEST_LABEL_CHARS).collect()
}

/// Per-workspace summary for chips/overview: what lives here,
/// what needs attention, and which window represents the
/// workspace. Resident counts exclude sticky windows (they
/// live everywhere and are counted once in `sticky_count`),
/// except `urgent_count`, which counts urgent windows visible
/// here (resident + sticky) to match the chip badge
/// [`WorkspaceManager::urgent_count`] already shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceDigest {
    pub index: usize,
    pub name: String,
    /// Shown on the primary monitor (the shell's current).
    pub is_current: bool,
    /// Shown on any monitor.
    pub is_shown: bool,
    /// Non-sticky resident windows (duplicate ids count once).
    pub window_count: usize,
    pub sticky_count: usize,
    pub minimized_count: usize,
    /// Urgent windows visible here (resident + sticky).
    pub urgent_count: usize,
    /// The focused window is resident here.
    pub focused_here: bool,
    /// Most recently focused resident, else first resident.
    pub representative: Option<u64>,
    /// Distinct resident app labels, sorted and capped.
    pub apps: Vec<String>,
    /// A cap was hit: counts may omit windows/apps past it.
    pub truncated: bool,
}

impl WorkspaceDigest {
    pub fn is_empty(&self) -> bool {
        self.window_count == 0
    }
    /// Chip badge text: urgent count wins, else the resident
    /// window count, else nothing for an empty workspace.
    pub fn badge(&self) -> Option<String> {
        if self.urgent_count > 0 {
            Some(format!("!{}", self.urgent_count))
        } else if self.window_count > 0 {
            Some(self.window_count.to_string())
        } else {
            None
        }
    }
}

impl WorkspaceManager {
    /// One digest per workspace, in chip order, capped at
    /// [`MAX_WORKSPACE_DIGESTS`]. A resident window whose
    /// workspace id is duplicated in a forged model counts
    /// toward the first workspace with that id, matching
    /// [`WorkspaceManager::windows`]; orphans (unknown id)
    /// count nowhere and never masquerade as sticky.
    pub fn digests(&self) -> Vec<WorkspaceDigest> {
        let current = self.current();
        let shown: std::collections::BTreeSet<u64> = self
            .wm
            .monitors
            .iter()
            .take(256)
            .map(|m| m.workspace)
            .collect();
        let scan_truncated = self.wm.windows.len() > MAX_WORKSPACE_SCAN
            || self.wm.workspaces.len() > MAX_WORKSPACE_DIGESTS;
        let mut digests: Vec<WorkspaceDigest> = self
            .wm
            .workspaces
            .iter()
            .take(MAX_WORKSPACE_DIGESTS)
            .enumerate()
            .map(|(index, ws)| WorkspaceDigest {
                index,
                name: capped_label(&ws.name),
                is_current: index == current,
                is_shown: shown.contains(&ws.id),
                window_count: 0,
                sticky_count: 0,
                minimized_count: 0,
                urgent_count: 0,
                focused_here: false,
                representative: None,
                apps: Vec::new(),
                truncated: scan_truncated,
            })
            .collect();
        let mut sticky_count = 0usize;
        let mut sticky_urgent = 0usize;
        let mut seen_ids: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        // Resident index per window id, for the MRU pass.
        let mut resident_of: std::collections::HashMap<u64, usize> = Default::default();
        for w in self.wm.windows.iter().take(MAX_WORKSPACE_SCAN) {
            if !seen_ids.insert(w.id) {
                continue;
            }
            if w.sticky {
                sticky_count = sticky_count.saturating_add(1);
                if w.urgent {
                    sticky_urgent = sticky_urgent.saturating_add(1);
                }
                continue;
            }
            let Some(index) = self.workspace_index(w.workspace) else {
                continue; // orphan: shown nowhere
            };
            resident_of.insert(w.id, index);
            let Some(digest) = digests.get_mut(index) else {
                continue; // past the digest cap
            };
            digest.window_count = digest.window_count.saturating_add(1);
            if w.state == WindowState::Minimized {
                digest.minimized_count = digest.minimized_count.saturating_add(1);
            }
            if w.urgent {
                digest.urgent_count = digest.urgent_count.saturating_add(1);
            }
            if self.wm.focused == Some(w.id) {
                digest.focused_here = true;
            }
            if digest.representative.is_none() {
                digest.representative = Some(w.id);
            }
            let label = capped_label(&w.app);
            if !label.is_empty() && !digest.apps.contains(&label) {
                if digest.apps.len() < MAX_DIGEST_APPS {
                    digest.apps.push(label);
                } else {
                    digest.truncated = true;
                }
            }
        }
        // Representative: most recent resident in MRU order
        // replaces the snapshot-order fallback where the MRU
        // knows one. First MRU hit per workspace wins.
        let mut mru_seen: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        let mut mru_claimed: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        for id in self.wm.mru.iter().take(MAX_WORKSPACE_SCAN) {
            if !mru_seen.insert(*id) {
                continue;
            }
            if let Some(&index) = resident_of.get(id) {
                if mru_claimed.insert(index) {
                    if let Some(digest) = digests.get_mut(index) {
                        digest.representative = Some(*id);
                    }
                }
            }
        }
        for digest in &mut digests {
            digest.sticky_count = sticky_count;
            digest.urgent_count = digest.urgent_count.saturating_add(sticky_urgent);
            digest.apps.sort();
        }
        digests
    }

    /// Indices of empty workspaces that may be pruned, highest
    /// index first (trailing empties go before middle ones, so
    /// kept chips keep their numbers), keeping at least
    /// `keep_at_least` workspaces (clamped to `1..=count`).
    ///
    /// Never planned: the current workspace, a workspace shown
    /// on any monitor, one holding resident windows (sticky
    /// windows do not block; the model re-homes them), or one
    /// whose id is duplicated in a forged model (deletion
    /// would refuse as ambiguous). Fails closed with an empty
    /// plan when the model is too large to scan exactly, so a
    /// workspace is never called empty on a partial scan.
    pub fn empty_workspace_prune_plan(&self, keep_at_least: usize) -> Vec<usize> {
        let count = self.count();
        if count <= 1
            || count > 256
            || self.wm.windows.len() > MAX_WORKSPACE_SCAN
            || self.wm.monitors.len() > 256
        {
            return Vec::new();
        }
        let max_remove = count.saturating_sub(keep_at_least.clamp(1, count));
        if max_remove == 0 {
            return Vec::new();
        }
        let current = self.current();
        let shown: std::collections::BTreeSet<u64> =
            self.wm.monitors.iter().map(|m| m.workspace).collect();
        let occupied: std::collections::BTreeSet<u64> = self
            .wm
            .windows
            .iter()
            .filter(|w| !w.sticky)
            .map(|w| w.workspace)
            .collect();
        let mut id_counts: std::collections::HashMap<u64, usize> = Default::default();
        for ws in &self.wm.workspaces {
            *id_counts.entry(ws.id).or_insert(0) += 1;
        }
        let mut plan: Vec<usize> = self
            .wm
            .workspaces
            .iter()
            .enumerate()
            .rev()
            .filter(|(index, ws)| {
                *index != current
                    && !shown.contains(&ws.id)
                    && !occupied.contains(&ws.id)
                    && id_counts.get(&ws.id) == Some(&1)
            })
            .map(|(index, _)| index)
            .take(max_remove)
            .collect();
        plan.sort_unstable_by(|a, b| b.cmp(a));
        plan
    }

    /// Prune per [`WorkspaceManager::empty_workspace_prune_plan`]
    /// through the WM model (which re-homes sticky windows and
    /// monitors and refuses anything unsafe). Returns how many
    /// workspaces were actually removed; a refusal skips that
    /// workspace and does not stop the rest.
    pub fn prune_empty_workspaces(&mut self, keep_at_least: usize) -> usize {
        let ids: Vec<u64> = self
            .empty_workspace_prune_plan(keep_at_least)
            .into_iter()
            .filter_map(|index| self.workspace_id(index))
            .collect();
        let mut removed = 0usize;
        for id in ids {
            if self.wm.delete_workspace(id).is_ok() {
                removed = removed.saturating_add(1);
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> WorkspaceManager {
        let mut m = WorkspaceManager::new(4);
        m.add_window(101, "Files", "crabbyfiles", Some(0));
        m.add_window(102, "Terminal", "xterm", Some(0));
        m.add_window(103, "Browser", "firefox", Some(1));
        m.focus(101);
        m
    }

    #[test]
    fn alt_tab_cycles_mru_and_commits() {
        let mut m = manager();
        // MRU: 101 (focused), 102, 103 (on a hidden workspace,
        // so adding it did not focus it). First Tab -> 102.
        let mut s = m.begin_alt_tab(false).unwrap();
        assert_eq!(s.selected(), Some(102));
        s.cycle(true);
        assert_eq!(s.selected(), Some(103));
        s.cycle(true);
        assert_eq!(s.selected(), Some(101));
        s.cycle(false);
        assert_eq!(s.selected(), Some(103));
        s.cycle(false);
        assert_eq!(s.selected(), Some(102));
        assert_eq!(m.commit_alt_tab(&s), Some(102));
        assert_eq!(m.focused(), Some(102));
        assert_eq!(m.current(), 0);
        // Reverse begin lands on the least recent.
        let s = m.begin_alt_tab(true).unwrap();
        assert_eq!(s.selected(), Some(103));
        assert!(WorkspaceManager::new(2).begin_alt_tab(false).is_none());
    }

    #[test]
    fn workspaces_move_sticky_urgent() {
        let mut m = manager();
        assert!(m.switch_workspace(1));
        assert_eq!(m.focused(), Some(103));
        assert!(!m.switch_workspace(9));
        m.switch_relative(1);
        assert_eq!(m.current(), 2);
        m.switch_relative(-1);
        assert_eq!(m.current(), 1);
        // Move focused window away; focus stays (window leaves).
        assert!(m.move_window(103, Some(2)));
        assert_eq!(m.windows_on(1).len(), 0);
        assert_ne!(m.focused(), Some(103));
        // Sticky shows everywhere.
        assert!(m.move_window(103, None));
        assert_eq!(m.windows_on(0).len(), 3);
        assert_eq!(m.windows_on(3).len(), 1);
        m.set_urgent(102);
        assert_eq!(m.urgent_count(0), 1);
        m.focus(102);
        assert_eq!(m.urgent_count(0), 0);
        assert_eq!(m.current(), 0);
        // Close focused -> MRU fallback.
        m.close_window(102);
        assert!(m.focused().is_some());
        assert!(!m.close_window(99));
    }

    #[test]
    fn ewmh_helpers() {
        assert_eq!(parse_client_list(&[10, 0, 20]), vec![10, 20]);
        assert_eq!(desktop_of(0xFFFF_FFFF, 4), Some(None));
        assert_eq!(desktop_of(2, 4), Some(Some(2)));
        assert_eq!(desktop_of(7, 4), None);
    }

    #[test]
    fn adapter_and_wm_model_agree() {
        // Single source: shell view and WM model never drift.
        let mut m = manager();
        m.set_minimized(102, true);
        assert!(m.get(102).unwrap().minimized);
        assert_eq!(m.wm().window(102).unwrap().state, WindowState::Minimized);
        assert_eq!(m.mru(), m.wm().mru);
        assert_eq!(m.count(), m.wm().workspaces.len());
        // Focusing a minimized window restores it (model rule).
        assert!(m.focus(102));
        assert!(!m.get(102).unwrap().minimized);
    }
    #[test]
    fn proof6_empty_restored_model_never_panics_or_fakes_sticky() {
        // Forged/restored WM with no workspaces at all.
        let mut m = WorkspaceManager::from_wm(Wm::new());
        assert!(m.count() >= 1, "shell invariant: at least one workspace");
        m.add_window(101, "Files", "files", Some(0));
        m.switch_relative(1);
        m.switch_relative(-1);
        assert!(
            !m.move_window(101, Some(99)),
            "out of range refuses, not clamps"
        );
        assert_eq!(m.get(101).unwrap().workspace, Some(0));
        // Even if the pub model is emptied afterwards, ops
        // refuse/no-op instead of underflowing.
        m.wm_mut().workspaces.clear();
        m.add_window(102, "Ghost", "ghost", Some(0));
        m.switch_relative(1);
        assert!(!m.move_window(101, Some(0)));
        // A non-sticky window whose workspace id is unknown
        // must not masquerade as sticky (shown everywhere).
        let mut m = manager();
        m.wm_mut().window_mut(101).unwrap().workspace = 999_999;
        assert!(!m.windows_on(0).iter().any(|w| w.id == 101));
        assert!(!m.windows_on(1).iter().any(|w| w.id == 101));
        assert_eq!(m.urgent_count(0), 0);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_add_window_refuses_clamp_and_identity_collision() {
        let mut m = WorkspaceManager::new(4);
        m.add_window(9, "Files", "files", Some(99));
        assert!(
            m.get(9).is_none(),
            "out-of-range workspace clamped: {:?}",
            m.get(9)
        );
        m.add_window(9, "Files", "files", Some(0));
        m.add_window(9, "Bank", "browser", Some(1));
        let w = m.get(9).unwrap();
        assert_eq!(
            (w.title.as_str(), w.app.as_str(), w.workspace),
            ("Files", "files", Some(0)),
            "identity collision retitled/reassigned"
        );
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_retitle_sanitises_like_upsert() {
        let mut m = WorkspaceManager::new(4);
        m.add_window(42, "ok", "app", Some(0));
        let hostile = format!("evil\n\u{202e}spoof{}", "x".repeat(500));
        m.add_window(42, &hostile, "app", Some(0));
        let title = m.get(42).unwrap().title;
        assert!(
            !title.contains('\n') && !title.contains('\u{202e}'),
            "raw retitle stored: {title:?}"
        );
        assert!(
            title.chars().count() <= 256,
            "retitle uncapped: {} chars",
            title.chars().count()
        );
    }
}

#[cfg(test)]
mod digest_prune_tests {
    use super::*;

    fn manager() -> WorkspaceManager {
        let mut m = WorkspaceManager::new(4);
        m.add_window(101, "Files", "files", Some(0));
        m.add_window(102, "Terminal", "term", Some(0));
        m.add_window(103, "Browser", "browser", Some(1));
        m.add_window(104, "Notes", "notes", None); // sticky
        m.focus(102);
        m.set_minimized(101, true);
        m.set_urgent(103);
        m.set_urgent(104);
        m
    }

    #[test]
    fn digests_count_resident_sticky_and_urgent() {
        let m = manager();
        let digests = m.digests();
        assert_eq!(digests.len(), 4);
        let d0 = &digests[0];
        assert!(d0.is_current && d0.is_shown);
        assert_eq!(d0.window_count, 2);
        assert_eq!(d0.sticky_count, 1);
        assert_eq!(d0.minimized_count, 1);
        // Sticky urgent 104 is visible here, so it badges.
        assert_eq!(d0.urgent_count, 1);
        assert_eq!(d0.urgent_count, m.urgent_count(0));
        assert!(d0.focused_here);
        // MRU representative: 102 was focused last on ws 0,
        // ahead of snapshot-first 101.
        assert_eq!(d0.representative, Some(102));
        assert_eq!(d0.apps, ["files", "term"]);
        assert_eq!(d0.badge().as_deref(), Some("!1"));
        assert!(!d0.truncated && !d0.is_empty());

        let d1 = &digests[1];
        assert_eq!(d1.window_count, 1);
        assert_eq!(d1.urgent_count, 2, "resident 103 + sticky 104");
        assert_eq!(d1.representative, Some(103));
        assert!(!d1.focused_here && !d1.is_current);

        let d2 = &digests[2];
        assert!(d2.is_empty());
        assert_eq!(d2.representative, None);
        assert_eq!(d2.sticky_count, 1);
        assert_eq!(d2.badge().as_deref(), Some("!1"), "sticky urgent badges");
    }

    #[test]
    fn prune_plan_keeps_current_occupied_and_floor() {
        let m = manager();
        // Trailing empties first; keep_at_least clamps.
        assert_eq!(m.empty_workspace_prune_plan(1), [3, 2]);
        assert_eq!(m.empty_workspace_prune_plan(0), [3, 2]);
        assert_eq!(m.empty_workspace_prune_plan(3), [3]);
        assert!(m.empty_workspace_prune_plan(4).is_empty());
        assert!(m.empty_workspace_prune_plan(usize::MAX).is_empty());

        // The current workspace is never pruned, even empty.
        let mut m = manager();
        assert!(m.switch_workspace(2));
        assert_eq!(m.empty_workspace_prune_plan(1), [3]);
        assert_eq!(m.prune_empty_workspaces(1), 1);
        assert_eq!(m.count(), 3);
        assert_eq!(m.current(), 2, "still on the kept empty workspace");
    }

    #[test]
    fn prune_apply_removes_empties_and_keeps_windows() {
        let mut m = manager();
        assert_eq!(m.prune_empty_workspaces(2), 2);
        assert_eq!(m.count(), 2);
        assert_eq!(m.windows_on(0).len(), 3, "residents + sticky intact");
        assert_eq!(m.windows_on(1).len(), 2);
        assert!(m.get(104).unwrap().sticky, "sticky survives pruning");
        // Nothing left to prune above the floor.
        assert_eq!(m.prune_empty_workspaces(2), 0);
        // A single workspace is never pruned.
        let mut single = WorkspaceManager::new(1);
        assert!(single.empty_workspace_prune_plan(1).is_empty());
        assert_eq!(single.prune_empty_workspaces(1), 0);
        assert_eq!(single.count(), 1);
    }

    #[test]
    fn prune_plan_excludes_shown_and_duplicate_id_workspaces() {
        // Empty workspace shown on a second monitor is kept.
        let mut m = manager();
        let mut second = m.wm().monitors[0].clone();
        second.id = second.id.saturating_add(100);
        second.primary = false;
        second.workspace = m.wm().workspaces[3].id;
        m.wm_mut().monitors.push(second);
        assert_eq!(m.empty_workspace_prune_plan(1), [2]);
        assert!(m.digests()[3].is_shown);
        assert!(!m.digests()[3].is_current);

        // Forged duplicate workspace ids: deletion would
        // refuse as ambiguous, so the plan excludes both.
        let mut m = manager();
        let dup = m.wm().workspaces[2].id;
        m.wm_mut().workspaces[3].id = dup;
        assert!(m.empty_workspace_prune_plan(1).is_empty());
        assert_eq!(m.prune_empty_workspaces(1), 0);
        assert_eq!(m.count(), 4);
    }

    #[test]
    fn digests_cap_labels_apps_and_dedupe_forged_windows() {
        let mut m = WorkspaceManager::new(2);
        for i in 0..20u64 {
            m.add_window(200 + i, "W", &format!("app{i:02}"), Some(0));
        }
        m.add_window(300, "Long", &"a".repeat(500), Some(1));
        let digests = m.digests();
        assert_eq!(digests[0].apps.len(), MAX_DIGEST_APPS);
        assert!(digests[0].truncated, "app cap reported, not silent");
        assert_eq!(digests[0].window_count, 20);
        assert!(digests[1].apps[0].chars().count() <= MAX_DIGEST_LABEL_CHARS);

        // A duplicated window report in a forged model counts
        // once; an orphan counts nowhere.
        let mut m = manager();
        let dup = m.wm().window(101).unwrap().clone();
        m.wm_mut().windows.push(dup);
        m.wm_mut().window_mut(103).unwrap().workspace = 999_999;
        let digests = m.digests();
        assert_eq!(digests[0].window_count, 2, "duplicate id counted once");
        assert_eq!(digests[1].window_count, 0, "orphan is not resident");
        assert_eq!(digests[1].sticky_count, 1, "orphan is not sticky");
    }
}

// ---------------------------------------------------------------- switch plan + occupancy
//
// Additive, non-visual planners over the digests above: what
// switching to a workspace would mean (or why it is refused),
// and a whole-model occupancy rollup for overview/status
// surfaces. Pure reads; names pass through the shared display
// sanitiser and are capped, scans are bounded, and a model
// too large to judge exactly is flagged `truncated` instead
// of being summarised as if it were whole.

/// Why a planned switch would not change the shown workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceSwitchRefusal {
    /// Forged/emptied model with no workspaces at all.
    EmptyModel,
    /// Target index past the last workspace (never clamped).
    OutOfRange,
    /// Target is already shown on the primary monitor.
    AlreadyCurrent,
    /// More workspaces than a digest can judge exactly;
    /// planning fails closed rather than guessing counts.
    TooManyWorkspaces,
}

impl WorkspaceSwitchRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            WorkspaceSwitchRefusal::EmptyModel => "empty-model",
            WorkspaceSwitchRefusal::OutOfRange => "out-of-range",
            WorkspaceSwitchRefusal::AlreadyCurrent => "already-current",
            WorkspaceSwitchRefusal::TooManyWorkspaces => "too-many-workspaces",
        }
    }
}

/// What switching the primary monitor to `to` would mean.
/// `allowed` is true only when the switch would actually
/// change the shown workspace; counts describe the target
/// (resident windows, urgent visible there, minimized) so a
/// chip/overview can preview before committing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSwitchPlan {
    pub from: Option<usize>,
    pub to: usize,
    pub allowed: bool,
    pub refusal: Option<WorkspaceSwitchRefusal>,
    /// Target already shown on some (other) monitor.
    pub shown_elsewhere: bool,
    /// Sanitised, capped target name (never the raw text).
    pub target_name: String,
    pub resident_count: usize,
    pub urgent_count: usize,
    pub minimized_count: usize,
    pub representative: Option<u64>,
    pub truncated: bool,
}

impl WorkspaceSwitchPlan {
    pub fn summary(&self) -> String {
        match self.refusal {
            Some(refusal) => format!(
                "switch to workspace {} refused: {}",
                self.to.saturating_add(1),
                refusal.as_str()
            ),
            None => format!(
                "switch to workspace {}: {} resident, {} urgent, {} minimized{}",
                self.to.saturating_add(1),
                self.resident_count,
                self.urgent_count,
                self.minimized_count,
                if self.truncated { " (truncated)" } else { "" }
            ),
        }
    }
}

/// Whole-model occupancy rollup. Resident counts exclude
/// sticky windows (counted once in `sticky_windows`);
/// orphans (unknown workspace id) and duplicate window
/// reports are counted separately, never folded into a
/// workspace they do not provably belong to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceOccupancy {
    pub workspace_count: usize,
    pub occupied_workspaces: usize,
    pub empty_workspaces: usize,
    pub current: Option<usize>,
    pub resident_windows: usize,
    pub sticky_windows: usize,
    pub orphan_windows: usize,
    pub duplicate_reports: usize,
    pub urgent_windows: usize,
    pub minimized_windows: usize,
    /// Workspace with most residents (ties: lowest index);
    /// `None` when every workspace is empty.
    pub busiest: Option<usize>,
    pub truncated: bool,
}

impl WorkspaceOccupancy {
    pub fn summary(&self) -> String {
        format!(
            "{} workspace(s), {} occupied/{} empty, {} resident + {} sticky window(s), {} urgent, {} minimized{}",
            self.workspace_count,
            self.occupied_workspaces,
            self.empty_workspaces,
            self.resident_windows,
            self.sticky_windows,
            self.urgent_windows,
            self.minimized_windows,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

impl WorkspaceManager {
    /// Plan (do not perform) a switch to workspace `target`.
    pub fn switch_plan(&self, target: usize) -> WorkspaceSwitchPlan {
        let count = self.count();
        let mut plan = WorkspaceSwitchPlan {
            from: (count > 0).then(|| self.current()),
            to: target,
            allowed: false,
            refusal: None,
            shown_elsewhere: false,
            target_name: String::new(),
            resident_count: 0,
            urgent_count: 0,
            minimized_count: 0,
            representative: None,
            truncated: self.wm.windows.len() > MAX_WORKSPACE_SCAN,
        };
        if count == 0 {
            plan.refusal = Some(WorkspaceSwitchRefusal::EmptyModel);
            return plan;
        }
        if target >= count {
            plan.refusal = Some(WorkspaceSwitchRefusal::OutOfRange);
            return plan;
        }
        if count > MAX_WORKSPACE_DIGESTS {
            plan.refusal = Some(WorkspaceSwitchRefusal::TooManyWorkspaces);
            plan.truncated = true;
            return plan;
        }
        if let Some(ws) = self.wm.workspaces.get(target) {
            plan.target_name = crabby_wm::sanitize_display_text(&ws.name, MAX_DIGEST_LABEL_CHARS);
        }
        if let Some(digest) = self.digests().get(target) {
            plan.shown_elsewhere = digest.is_shown && !digest.is_current;
            plan.resident_count = digest.window_count;
            plan.urgent_count = digest.urgent_count;
            plan.minimized_count = digest.minimized_count;
            plan.representative = digest.representative;
            plan.truncated |= digest.truncated;
        }
        if plan.from == Some(target) {
            plan.refusal = Some(WorkspaceSwitchRefusal::AlreadyCurrent);
            return plan;
        }
        plan.allowed = true;
        plan
    }

    /// Occupancy rollup over the whole model, bounded by the
    /// same scan/digest caps as [`WorkspaceManager::digests`].
    /// A duplicated workspace id resolves to its first index,
    /// matching the digest/window views.
    pub fn occupancy(&self) -> WorkspaceOccupancy {
        let workspace_count = self.count().min(MAX_WORKSPACE_DIGESTS);
        let truncated =
            self.count() > MAX_WORKSPACE_DIGESTS || self.wm.windows.len() > MAX_WORKSPACE_SCAN;
        let mut index_of: std::collections::HashMap<u64, usize> = Default::default();
        for (index, ws) in self
            .wm
            .workspaces
            .iter()
            .take(MAX_WORKSPACE_DIGESTS)
            .enumerate()
        {
            index_of.entry(ws.id).or_insert(index);
        }
        let mut per_workspace = vec![0usize; workspace_count];
        let mut seen_ids: std::collections::BTreeSet<u64> = Default::default();
        let mut occ = WorkspaceOccupancy {
            workspace_count,
            occupied_workspaces: 0,
            empty_workspaces: 0,
            current: (self.count() > 0).then(|| self.current()),
            resident_windows: 0,
            sticky_windows: 0,
            orphan_windows: 0,
            duplicate_reports: 0,
            urgent_windows: 0,
            minimized_windows: 0,
            busiest: None,
            truncated,
        };
        for w in self.wm.windows.iter().take(MAX_WORKSPACE_SCAN) {
            if !seen_ids.insert(w.id) {
                occ.duplicate_reports = occ.duplicate_reports.saturating_add(1);
                continue;
            }
            if w.urgent {
                occ.urgent_windows = occ.urgent_windows.saturating_add(1);
            }
            if w.state == WindowState::Minimized {
                occ.minimized_windows = occ.minimized_windows.saturating_add(1);
            }
            if w.sticky {
                occ.sticky_windows = occ.sticky_windows.saturating_add(1);
            } else if let Some(&index) = index_of.get(&w.workspace) {
                occ.resident_windows = occ.resident_windows.saturating_add(1);
                if let Some(slot) = per_workspace.get_mut(index) {
                    *slot = slot.saturating_add(1);
                }
            } else {
                occ.orphan_windows = occ.orphan_windows.saturating_add(1);
            }
        }
        occ.occupied_workspaces = per_workspace.iter().filter(|&&n| n > 0).count();
        occ.empty_workspaces = workspace_count.saturating_sub(occ.occupied_workspaces);
        occ.busiest = per_workspace
            .iter()
            .enumerate()
            .filter(|(_, &n)| n > 0)
            .max_by_key(|&(index, &n)| (n, std::cmp::Reverse(index)))
            .map(|(index, _)| index);
        occ
    }
}

#[cfg(test)]
mod switch_plan_occupancy_tests {
    use super::*;

    fn manager() -> WorkspaceManager {
        let mut m = WorkspaceManager::new(4);
        m.add_window(101, "Files", "files", Some(0));
        m.add_window(102, "Terminal", "term", Some(0));
        m.add_window(103, "Browser", "browser", Some(1));
        m.add_window(104, "Notes", "notes", None); // sticky
        m.focus(102);
        m.set_minimized(101, true);
        m.set_urgent(103);
        m
    }

    #[test]
    fn switch_plan_allowed_already_current_and_out_of_range() {
        let m = manager();
        let plan = m.switch_plan(1);
        assert!(plan.allowed && plan.refusal.is_none());
        assert_eq!((plan.from, plan.to), (Some(0), 1));
        assert_eq!(
            (plan.resident_count, plan.urgent_count, plan.minimized_count),
            (1, 1, 0)
        );
        assert_eq!(plan.representative, Some(103));
        assert!(!plan.shown_elsewhere && !plan.truncated);
        // Planning never moves anything.
        assert_eq!(m.current(), 0);

        let plan = m.switch_plan(0);
        assert!(!plan.allowed);
        assert_eq!(plan.refusal, Some(WorkspaceSwitchRefusal::AlreadyCurrent));
        assert_eq!(plan.resident_count, 2);

        let plan = m.switch_plan(usize::MAX);
        assert!(!plan.allowed);
        assert_eq!(plan.refusal, Some(WorkspaceSwitchRefusal::OutOfRange));
        assert!(plan.summary().contains("out-of-range"));

        // Emptied forged model refuses instead of underflowing.
        let mut m = manager();
        m.wm_mut().workspaces.clear();
        let plan = m.switch_plan(0);
        assert_eq!(plan.refusal, Some(WorkspaceSwitchRefusal::EmptyModel));
        assert_eq!(plan.from, None);
    }

    #[test]
    fn occupancy_counts_sticky_orphan_duplicate_and_busiest() {
        let mut m = manager();
        let dup = m.wm().window(101).unwrap().clone();
        m.wm_mut().windows.push(dup);
        m.wm_mut().window_mut(103).unwrap().workspace = 999_999; // orphan
        let occ = m.occupancy();
        assert_eq!(
            (
                occ.workspace_count,
                occ.occupied_workspaces,
                occ.empty_workspaces
            ),
            (4, 1, 3)
        );
        assert_eq!(
            (
                occ.resident_windows,
                occ.sticky_windows,
                occ.orphan_windows,
                occ.duplicate_reports
            ),
            (2, 1, 1, 1)
        );
        assert_eq!((occ.urgent_windows, occ.minimized_windows), (1, 1));
        assert_eq!(occ.current, Some(0));
        assert_eq!(occ.busiest, Some(0));
        assert!(!occ.truncated);
        assert!(occ.summary().contains("2 resident + 1 sticky"));
        // All-empty model has no busiest workspace.
        let occ = WorkspaceManager::new(3).occupancy();
        assert_eq!(occ.busiest, None);
        assert_eq!(occ.empty_workspaces, 3);
    }

    #[test]
    fn switch_plan_and_occupancy_bound_hostile_and_flooded_models() {
        let mut m = manager();
        m.wm_mut().workspaces[1].name = format!("evil\n\u{202e}spoof{}", "x".repeat(500));
        let plan = m.switch_plan(1);
        assert!(
            !plan.target_name.contains('\n') && !plan.target_name.contains('\u{202e}'),
            "raw hostile name echoed: {:?}",
            plan.target_name
        );
        assert!(plan.target_name.chars().count() <= MAX_DIGEST_LABEL_CHARS + 1);

        // Flood: duplicate reports past the scan cap are
        // flagged truncated, never walked without bound.
        let template = m.wm().window(101).unwrap().clone();
        for i in 0..(MAX_WORKSPACE_SCAN + 500) {
            let mut w = template.clone();
            w.id = 10_000 + i as u64;
            m.wm_mut().windows.push(w);
        }
        let occ = m.occupancy();
        assert!(occ.truncated);
        assert_eq!(
            occ.resident_windows + occ.sticky_windows + occ.orphan_windows,
            MAX_WORKSPACE_SCAN,
            "scan stopped at the cap"
        );
        assert!(m.switch_plan(1).truncated);
    }
}

// ---------------------------------------------------------------- window search / urgent planners
//
// Additive, non-visual planners over the model: ranked window
// search and where focus-next-urgent would land. Pure reads; results carry ids/indices and counts only, never
// window titles or app text, scans are bounded, duplicate
// reports collapse, and invalid input fails closed.

/// Most hits one window search returns.
pub const MAX_WINDOW_SEARCH_RESULTS: usize = 64;
const MAX_WINDOW_QUERY_CHARS: usize = 64;
const MAX_WINDOW_TEXT_PROBE_CHARS: usize = 256;

fn window_query_key(query: &str) -> Option<String> {
    let trimmed = query.trim();
    if trimmed.is_empty()
        || trimmed.chars().take(MAX_WINDOW_QUERY_CHARS + 1).count() > MAX_WINDOW_QUERY_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn window_text_key(text: &str) -> (String, bool) {
    let capped: String = text.chars().take(MAX_WINDOW_TEXT_PROBE_CHARS).collect();
    let truncated =
        text.chars().take(MAX_WINDOW_TEXT_PROBE_CHARS + 1).count() > MAX_WINDOW_TEXT_PROBE_CHARS;
    (capped.to_ascii_lowercase(), truncated)
}

/// How one window search hit matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowMatchKind {
    ExactTitle,
    ExactApp,
    TitlePrefix,
    AppPrefix,
    TitleContains,
    AppContains,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowSearchHit {
    pub id: u64,
    /// Resident workspace index; `None` for sticky windows
    /// (`sticky` distinguishes them from orphans).
    pub workspace: Option<usize>,
    pub sticky: bool,
    pub urgent: bool,
    pub minimized: bool,
    pub match_kind: WindowMatchKind,
    pub score: u8,
}

/// Ranked window search result: ids only, the query and the
/// matched titles are never echoed back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceWindowSearch {
    pub hits: Vec<WindowSearchHit>,
    pub scanned: usize,
    pub duplicate_reports: usize,
    pub truncated: bool,
    /// Empty/overlong/control query, or a zero limit.
    pub refused: bool,
}

/// Why a focus-next-urgent plan has no target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrgentFocusRefusal {
    NoUrgentWindows,
    OnlyFocusedWindowUrgent,
}

impl UrgentFocusRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            UrgentFocusRefusal::NoUrgentWindows => "no-urgent-windows",
            UrgentFocusRefusal::OnlyFocusedWindowUrgent => "only-focused-window-urgent",
        }
    }
}

/// Where focusing the next urgent window would land: the most
/// recently focused urgent window other than the focused one
/// (MRU order first, then model order for windows the MRU
/// does not know).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UrgentFocusPlan {
    pub target: Option<u64>,
    pub workspace: Option<usize>,
    pub sticky: bool,
    pub urgent_total: usize,
    pub refusal: Option<UrgentFocusRefusal>,
    pub truncated: bool,
}

impl UrgentFocusPlan {
    pub fn summary(&self) -> String {
        match self.refusal {
            Some(refusal) => format!("focus next urgent refused: {}", refusal.as_str()),
            None => format!(
                "focus next urgent: {} urgent window(s){}",
                self.urgent_total,
                if self.truncated { " (truncated)" } else { "" }
            ),
        }
    }
}

impl WorkspaceManager {
    /// Ranked search over window titles/apps. Duplicate window
    /// reports count once; orphans are searchable but report
    /// no workspace, never masquerading as sticky.
    pub fn search_windows(&self, query: &str, limit: usize) -> WorkspaceWindowSearch {
        let mut out = WorkspaceWindowSearch {
            hits: Vec::new(),
            scanned: 0,
            duplicate_reports: 0,
            truncated: self.wm.windows.len() > MAX_WORKSPACE_SCAN,
            refused: false,
        };
        let Some(needle) = window_query_key(query) else {
            out.refused = true;
            return out;
        };
        if limit == 0 {
            out.refused = true;
            return out;
        }
        let mut seen_ids: std::collections::BTreeSet<u64> = Default::default();
        for w in self.wm.windows.iter().take(MAX_WORKSPACE_SCAN) {
            out.scanned += 1;
            if !seen_ids.insert(w.id) {
                out.duplicate_reports = out.duplicate_reports.saturating_add(1);
                continue;
            }
            let (title_key, title_truncated) = window_text_key(&w.title);
            let (app_key, app_truncated) = window_text_key(&w.app);
            out.truncated |= title_truncated || app_truncated;
            let matched = if title_key == needle {
                Some((WindowMatchKind::ExactTitle, 100))
            } else if app_key == needle {
                Some((WindowMatchKind::ExactApp, 90))
            } else if title_key.starts_with(&needle) {
                Some((WindowMatchKind::TitlePrefix, 80))
            } else if app_key.starts_with(&needle) {
                Some((WindowMatchKind::AppPrefix, 70))
            } else if title_key.contains(&needle) {
                Some((WindowMatchKind::TitleContains, 50))
            } else if app_key.contains(&needle) {
                Some((WindowMatchKind::AppContains, 40))
            } else {
                None
            };
            if let Some((match_kind, score)) = matched {
                out.hits.push(WindowSearchHit {
                    id: w.id,
                    workspace: if w.sticky {
                        None
                    } else {
                        self.workspace_index(w.workspace)
                    },
                    sticky: w.sticky,
                    urgent: w.urgent,
                    minimized: w.state == WindowState::Minimized,
                    match_kind,
                    score,
                });
            }
        }
        // Rank, then urgent first, then id for determinism.
        out.hits.sort_by_key(|hit| {
            (
                std::cmp::Reverse(hit.score),
                std::cmp::Reverse(hit.urgent),
                hit.id,
            )
        });
        out.hits.truncate(limit.min(MAX_WINDOW_SEARCH_RESULTS));
        out
    }

    /// Plan (do not perform) focusing the next urgent window.
    pub fn plan_focus_next_urgent(&self) -> UrgentFocusPlan {
        let truncated =
            self.wm.windows.len() > MAX_WORKSPACE_SCAN || self.wm.mru.len() > MAX_WORKSPACE_SCAN;
        let mut by_id: std::collections::HashMap<u64, &crabby_wm::Window> = Default::default();
        let mut urgent_total = 0usize;
        for w in self.wm.windows.iter().take(MAX_WORKSPACE_SCAN) {
            if by_id.insert(w.id, w).is_none() && w.urgent {
                urgent_total = urgent_total.saturating_add(1);
            }
        }
        let mut plan = UrgentFocusPlan {
            target: None,
            workspace: None,
            sticky: false,
            urgent_total,
            refusal: None,
            truncated,
        };
        if urgent_total == 0 {
            plan.refusal = Some(UrgentFocusRefusal::NoUrgentWindows);
            return plan;
        }
        let focused = self.wm.focused;
        let mut seen: std::collections::BTreeSet<u64> = Default::default();
        // MRU order first, then model order for the rest.
        let ordered = self.wm.mru.iter().take(MAX_WORKSPACE_SCAN).copied().chain(
            self.wm
                .windows
                .iter()
                .take(MAX_WORKSPACE_SCAN)
                .map(|w| w.id),
        );
        for id in ordered {
            if !seen.insert(id) || Some(id) == focused {
                continue;
            }
            if let Some(w) = by_id.get(&id) {
                if w.urgent {
                    plan.target = Some(id);
                    plan.sticky = w.sticky;
                    plan.workspace = if w.sticky {
                        None
                    } else {
                        self.workspace_index(w.workspace)
                    };
                    return plan;
                }
            }
        }
        plan.refusal = Some(UrgentFocusRefusal::OnlyFocusedWindowUrgent);
        plan
    }
}

#[cfg(test)]
mod search_urgent_tests {
    use super::*;

    fn manager() -> WorkspaceManager {
        let mut m = WorkspaceManager::new(4);
        m.add_window(101, "Quarterly report", "writer", Some(0));
        m.add_window(102, "Terminal", "term", Some(0));
        m.add_window(103, "Report viewer", "viewer", Some(2));
        m.add_window(104, "Notes", "notes", None); // sticky
        m.focus(102);
        m
    }

    #[test]
    fn window_search_ranks_dedups_and_refuses() {
        let mut m = manager();
        let dup = m.wm().window(101).unwrap().clone();
        m.wm_mut().windows.push(dup);
        m.wm_mut().window_mut(103).unwrap().workspace = 999_999; // orphan
        let search = m.search_windows("REPORT", 64);
        assert!(!search.refused);
        assert_eq!(search.duplicate_reports, 1);
        let ids: Vec<u64> = search.hits.iter().map(|h| h.id).collect();
        assert_eq!(ids, [103, 101]); // title prefix beats title contains
        assert_eq!(search.hits[0].match_kind, WindowMatchKind::TitlePrefix);
        // Orphan reports no workspace and is not sticky.
        assert_eq!(search.hits[0].workspace, None);
        assert!(!search.hits[0].sticky);
        assert_eq!(search.hits[1].workspace, Some(0));
        // Exact app match; titles never echoed in the result.
        let search = m.search_windows("term", 64);
        assert_eq!(search.hits[0].id, 102);
        assert_eq!(search.hits[0].match_kind, WindowMatchKind::ExactApp);
        assert!(!format!("{search:?}").contains("Terminal"));
        for bad in ["", "a\tb"] {
            assert!(m.search_windows(bad, 8).refused);
        }
        assert!(m.search_windows(&"x".repeat(65), 8).refused);
        assert!(m.search_windows("report", 0).refused);
    }

    #[test]
    fn urgent_focus_plan_mru_order_and_refusals() {
        let mut m = manager();
        assert_eq!(
            m.plan_focus_next_urgent().refusal,
            Some(UrgentFocusRefusal::NoUrgentWindows)
        );
        // Make 103 the most recently focused urgent window,
        // then return focus to 102.
        m.focus(103);
        m.focus(102);
        m.set_urgent(101);
        m.set_urgent(103);
        let plan = m.plan_focus_next_urgent();
        assert_eq!(plan.target, Some(103));
        assert_eq!(plan.workspace, Some(2));
        assert_eq!(plan.urgent_total, 2);
        assert_eq!(plan.refusal, None);
        // Planning never moves focus.
        assert_eq!(m.focused(), Some(102));
        // Only the focused window urgent (forged directly:
        // the model clears urgency on the focused window):
        // refuse, no target.
        let mut m = manager();
        m.wm_mut().window_mut(102).unwrap().urgent = true;
        let plan = m.plan_focus_next_urgent();
        assert_eq!(plan.target, None);
        assert_eq!(
            plan.refusal,
            Some(UrgentFocusRefusal::OnlyFocusedWindowUrgent)
        );
        assert!(plan.summary().contains("only-focused-window-urgent"));
    }

    #[test]
    fn search_and_urgent_bound_flooded_models() {
        let mut m = manager();
        let template = m.wm().window(101).unwrap().clone();
        for i in 0..(MAX_WORKSPACE_SCAN + 500) {
            let mut w = template.clone();
            w.id = 10_000 + i as u64;
            w.urgent = true;
            m.wm_mut().windows.push(w);
        }
        let search = m.search_windows("report", 10_000);
        assert_eq!(search.scanned, MAX_WORKSPACE_SCAN);
        assert_eq!(search.hits.len(), MAX_WINDOW_SEARCH_RESULTS);
        assert!(search.truncated);
        let plan = m.plan_focus_next_urgent();
        assert!(plan.truncated);
        assert!(plan.target.is_some());
        assert!(plan.urgent_total <= MAX_WORKSPACE_SCAN);
    }
}
