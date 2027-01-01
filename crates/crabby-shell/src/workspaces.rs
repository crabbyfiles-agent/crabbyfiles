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

/// Most workspace digests one call builds. The shell creates
/// at most 9 workspaces; a restored/forged model with more is
/// reported truncated rather than scanned without bound.
pub const MAX_WORKSPACE_DIGESTS: usize = 64;
/// Most windows (or MRU entries) a digest/prune scan reads.
/// Past this, digests say `truncated` and prune plans fail
/// closed (empty) instead of guessing a workspace is empty.
pub const MAX_WORKSPACE_SCAN: usize = 4_096;
/// Most distinct app labels kept per workspace digest.
pub const MAX_DIGEST_APPS: usize = 16;
/// App/workspace labels in a digest are capped to this many
/// chars; the model sanitises titles, but a forged model must
/// not make a chip label (or its clone) unbounded.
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
    /// Workspace name, capped to [`MAX_DIGEST_LABEL_CHARS`].
    pub name: String,
    /// Shown on the primary monitor (the shell's current).
    pub is_current: bool,
    /// Shown on any monitor.
    pub is_shown: bool,
    /// Non-sticky windows resident here (duplicate window ids
    /// in a forged model count once, first report wins).
    pub window_count: usize,
    /// Sticky windows, visible here as everywhere.
    pub sticky_count: usize,
    /// Resident minimized windows.
    pub minimized_count: usize,
    /// Urgent windows visible here (resident + sticky).
    pub urgent_count: usize,
    /// The focused window is resident here (a focused sticky
    /// window belongs to no single workspace).
    pub focused_here: bool,
    /// Most recently focused resident window, else the first
    /// resident in snapshot order; `None` when empty.
    pub representative: Option<u64>,
    /// Distinct resident app labels, sorted, capped at
    /// [`MAX_DIGEST_APPS`] labels of [`MAX_DIGEST_LABEL_CHARS`]
    /// chars each.
    pub apps: Vec<String>,
    /// A scan/app cap was hit: counts may omit windows or
    /// apps past the cap. Never set for a model the shell
    /// itself built.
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
        m.set_minimized(102, true);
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
