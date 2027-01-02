//! Start menu Leap-5 depth: pinned grid with folders, all-apps
//! alphabetical grouping + letter jump, recommended recents with
//! frecency decay and dismiss/block, layout modes, and Start
//! search ranking.
//!
//! `main.rs` renders a two-pane Start menu and `suite` lists the
//! apps; what was missing is the model around it: where pins and
//! folders live between restarts, how a folder is formed/dissolved,
//! which recents earn a Recommended slot, and how a typed query
//! ranks apps. Pure std, no process execution: app ids and recent
//! item ids are opaque strings the host resolves, so a crafted
//! store file cannot turn a click into code execution.
//! Persistence is a bounded, escaped line format; corrupt lines
//! are skipped, never fatal.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

pub const MAX_START_PINS: usize = 96;
pub const MAX_FOLDERS: usize = 32;
pub const MAX_FOLDER_APPS: usize = 24;
pub const MAX_RECENTS: usize = 128;
pub const MAX_BLOCKED: usize = 256;
pub const MAX_DISMISSED: usize = 256;
pub const GRID_COLUMNS: usize = 6;
/// Frecency half-life: an open counts half as much every week.
pub const RECENT_HALF_LIFE_SECS: f64 = 7.0 * 24.0 * 3600.0;

fn clean_id(id: &str) -> Option<String> {
    foundation::text::clean_id(id)
}
fn clean_label(label: &str, max: usize) -> Option<String> {
    foundation::text::clean_label(label, max)
}
fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace(',', "%2C")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn unesc(s: &str) -> String {
    s.replace("%2C", ",")
        .replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%25", "%")
}

// ---------------------------------------------------------------- layout

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartLayout {
    MorePins,
    Balanced,
    MoreRecommendations,
}

impl StartLayout {
    pub fn as_str(self) -> &'static str {
        match self {
            StartLayout::MorePins => "more-pins",
            StartLayout::Balanced => "balanced",
            StartLayout::MoreRecommendations => "more-recommendations",
        }
    }
    pub fn parse(s: &str) -> Option<StartLayout> {
        match s.trim() {
            "more-pins" => Some(StartLayout::MorePins),
            "balanced" => Some(StartLayout::Balanced),
            "more-recommendations" => Some(StartLayout::MoreRecommendations),
            _ => None,
        }
    }
    /// (pinned rows, recommended rows) shown without scrolling.
    pub fn rows(self) -> (usize, usize) {
        match self {
            StartLayout::MorePins => (4, 1),
            StartLayout::Balanced => (3, 2),
            StartLayout::MoreRecommendations => (2, 3),
        }
    }
    pub fn visible_pins(self) -> usize {
        self.rows().0 * GRID_COLUMNS
    }
    pub fn visible_recommended(self) -> usize {
        // Recommended is a two-column list, not the pin grid.
        self.rows().1 * 2
    }
}

// ---------------------------------------------------------------- pins + folders

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartPin {
    pub app_id: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinFolder {
    pub id: String,
    pub name: String,
    pub app_ids: Vec<String>,
}

/// One cell of the pinned grid, in display order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GridCell {
    App(StartPin),
    Folder(PinFolder),
}

/// Ordered pinned apps, some grouped into folders. An app is in at
/// most one place: top-level or one folder, never both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartPins {
    order: Vec<String>, // app_id or "folder:<id>", display order
    pins: Vec<StartPin>,
    folders: Vec<PinFolder>,
    next_folder: u32,
    pub layout: StartLayout,
}

impl Default for StartPins {
    fn default() -> Self {
        StartPins {
            order: Vec::new(),
            pins: Vec::new(),
            folders: Vec::new(),
            next_folder: 1,
            layout: StartLayout::Balanced,
        }
    }
}

impl StartPins {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn pins(&self) -> &[StartPin] {
        &self.pins
    }
    pub fn folders(&self) -> &[PinFolder] {
        &self.folders
    }
    pub fn is_pinned(&self, app_id: &str) -> bool {
        // Canonicalize like pin() does (trim), or a padded id
        // pins as "files" but never reads back as pinned.
        clean_id(app_id).is_some_and(|id| self.pins.iter().any(|p| p.app_id == id))
    }
    fn folder_of(&self, app_id: &str) -> Option<usize> {
        self.folders
            .iter()
            .position(|f| f.app_ids.iter().any(|a| a == app_id))
    }

    pub fn pin(&mut self, app_id: &str, label: &str) -> Result<(), String> {
        let app_id = clean_id(app_id).ok_or("invalid app id")?;
        // `folder:<id>` is the order namespace for folders; an
        // app id with that prefix would collide with a folder
        // cell and become unreachable / unpin both meanings.
        if app_id.starts_with("folder:") {
            return Err("app id uses the reserved folder: prefix".into());
        }
        let label = clean_label(label, 64).ok_or("invalid label")?;
        if self.is_pinned(&app_id) {
            return Err(format!(
                "'{app_id:?}' is already pinned",
                app_id = crate::core::bounded_echo(&app_id)
            ));
        }
        if self.pins.len() >= MAX_START_PINS {
            return Err("pinned grid is full".into());
        }
        self.order.push(app_id.clone());
        self.pins.push(StartPin { app_id, label });
        Ok(())
    }

    pub fn unpin(&mut self, app_id: &str) -> Result<(), String> {
        let app_id = clean_id(app_id).ok_or("invalid app id")?;
        let pos = self
            .pins
            .iter()
            .position(|p| p.app_id == app_id)
            .ok_or_else(|| {
                format!(
                    "'{app_id:?}' is not pinned",
                    app_id = crate::core::bounded_echo(&app_id)
                )
            })?;
        self.pins.remove(pos);
        self.order.retain(|o| o != &app_id);
        if let Some(fi) = self.folder_of(&app_id) {
            self.folders[fi].app_ids.retain(|a| a != &app_id);
            self.dissolve_if_small(fi);
        }
        Ok(())
    }

    /// A folder with fewer than two apps dissolves: a lone app
    /// returns to the top level at the folder's grid position.
    fn dissolve_if_small(&mut self, fi: usize) {
        if self.folders[fi].app_ids.len() >= 2 {
            return;
        }
        let folder = self.folders.remove(fi);
        let key = format!("folder:{}", folder.id);
        if let Some(pos) = self.order.iter().position(|o| *o == key) {
            self.order.remove(pos);
            for (i, app) in folder.app_ids.iter().enumerate() {
                self.order.insert(pos + i, app.clone());
            }
        }
    }

    /// Drag one pinned app onto another: forms a folder at the
    /// target's grid position (or joins the target's folder).
    pub fn group(&mut self, dragged: &str, target: &str) -> Result<String, String> {
        // Canonicalise like pin/is_pinned (proof16): a
        // padded id must not end up both top-level and in
        // a folder under its raw spelling.
        let dragged_owned = clean_id(dragged).ok_or("invalid app id")?;
        let target_owned = clean_id(target).ok_or("invalid app id")?;
        let (dragged, target) = (dragged_owned.as_str(), target_owned.as_str());
        if dragged == target {
            return Err("cannot group an app with itself".into());
        }
        if !self.is_pinned(dragged) || !self.is_pinned(target) {
            return Err("both apps must be pinned".into());
        }
        if let Some(fi) = self.folder_of(target) {
            let id = self.folders[fi].id.clone();
            self.add_to_folder(dragged, &id)?;
            return Ok(id);
        }
        if self.folder_of(dragged).is_some() {
            return Err("dragged app is already in a folder".into());
        }
        if self.folders.len() >= MAX_FOLDERS {
            return Err("too many folders".into());
        }
        // Never reuse an existing folder id: a persisted
        // f4294967295 saturates next_folder at u32::MAX, and
        // blindly formatting it would duplicate that folder.
        // Scan forward for a free id; at the ceiling with the
        // ceiling taken, refuse honestly.
        let id = {
            // Bounded scan (at most folders+1 candidates,
            // wrapping past u32::MAX back to 1): a free id
            // always exists because folders are capped.
            let mut candidate = self.next_folder.max(1);
            let mut found = None;
            for _ in 0..=self.folders.len() {
                let id = format!("f{candidate}");
                if !self.folders.iter().any(|f| f.id == id) {
                    found = Some(id);
                    break;
                }
                candidate = candidate.checked_add(1).unwrap_or(1);
            }
            let id = found.ok_or("folder id space exhausted")?;
            self.next_folder = candidate.saturating_add(1);
            id
        };
        let pos = self
            .order
            .iter()
            .position(|o| o == target)
            .ok_or("target not on grid")?;
        self.order.retain(|o| o != dragged && o != target);
        let pos = pos.min(self.order.len());
        self.order.insert(pos, format!("folder:{id}"));
        self.folders.push(PinFolder {
            id: id.clone(),
            name: "Folder".into(),
            app_ids: vec![target.to_string(), dragged.to_string()],
        });
        Ok(id)
    }

    pub fn add_to_folder(&mut self, app_id: &str, folder_id: &str) -> Result<(), String> {
        let app_id_owned = clean_id(app_id).ok_or("invalid app id")?;
        let app_id = app_id_owned.as_str();
        if !self.is_pinned(app_id) {
            return Err("app is not pinned".into());
        }
        if self.folder_of(app_id).is_some() {
            return Err("app is already in a folder".into());
        }
        let fi = self
            .folders
            .iter()
            .position(|f| f.id == folder_id)
            .ok_or("no such folder")?;
        if self.folders[fi].app_ids.len() >= MAX_FOLDER_APPS {
            return Err("folder is full".into());
        }
        self.order.retain(|o| o != app_id);
        self.folders[fi].app_ids.push(app_id.to_string());
        Ok(())
    }

    /// Remove an app from its folder back to the top level, right
    /// after the folder cell. Dissolves the folder if it shrinks
    /// below two apps.
    pub fn remove_from_folder(&mut self, app_id: &str) -> Result<(), String> {
        let app_id_owned = clean_id(app_id).ok_or("invalid app id")?;
        let app_id = app_id_owned.as_str();
        let fi = self.folder_of(app_id).ok_or("app is not in a folder")?;
        self.folders[fi].app_ids.retain(|a| a != app_id);
        let key = format!("folder:{}", self.folders[fi].id);
        let pos = self
            .order
            .iter()
            .position(|o| *o == key)
            .map(|p| p + 1)
            .unwrap_or(self.order.len());
        self.order
            .insert(pos.min(self.order.len()), app_id.to_string());
        self.dissolve_if_small(fi);
        Ok(())
    }

    pub fn rename_folder(&mut self, folder_id: &str, name: &str) -> Result<(), String> {
        let name = clean_label(name, 48).ok_or("invalid folder name")?;
        let f = self
            .folders
            .iter_mut()
            .find(|f| f.id == folder_id)
            .ok_or("no such folder")?;
        f.name = name;
        Ok(())
    }

    /// Ungroup: every app returns to the grid at the folder's spot.
    pub fn ungroup(&mut self, folder_id: &str) -> Result<(), String> {
        let fi = self
            .folders
            .iter()
            .position(|f| f.id == folder_id)
            .ok_or("no such folder")?;
        let folder = self.folders.remove(fi);
        let key = format!("folder:{}", folder.id);
        if let Some(pos) = self.order.iter().position(|o| *o == key) {
            self.order.remove(pos);
            for (i, app) in folder.app_ids.iter().enumerate() {
                self.order.insert(pos + i, app.clone());
            }
        }
        Ok(())
    }

    /// Move a top-level grid cell (app or folder) to a new index.
    pub fn move_cell(&mut self, from: usize, to: usize) -> Result<(), String> {
        if from >= self.order.len() || to >= self.order.len() {
            return Err("grid index out of range".into());
        }
        let cell = self.order.remove(from);
        self.order.insert(to, cell);
        Ok(())
    }

    pub fn grid(&self) -> Vec<GridCell> {
        self.order
            .iter()
            .filter_map(|o| {
                if let Some(fid) = o.strip_prefix("folder:") {
                    self.folders
                        .iter()
                        .find(|f| f.id == fid)
                        .cloned()
                        .map(GridCell::Folder)
                } else {
                    self.pins
                        .iter()
                        .find(|p| p.app_id == *o)
                        .cloned()
                        .map(GridCell::App)
                }
            })
            .collect()
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("crabby-start-pins\t1\n");
        out.push_str(&format!("layout\t{}\n", self.layout.as_str()));
        for p in &self.pins {
            out.push_str(&format!("pin\t{}\t{}\n", esc(&p.app_id), esc(&p.label)));
        }
        for f in &self.folders {
            out.push_str(&format!(
                "folder\t{}\t{}\t{}\n",
                esc(&f.id),
                esc(&f.name),
                f.app_ids
                    .iter()
                    .map(|a| esc(a))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        out.push_str(&format!(
            "order\t{}\n",
            self.order
                .iter()
                .map(|o| esc(o))
                .collect::<Vec<_>>()
                .join(",")
        ));
        out
    }

    pub fn from_text(text: &str) -> StartPins {
        let mut s = StartPins::new();
        let mut order: Vec<String> = Vec::new();
        // Header required (proof25): headerless or
        // version-mismatched text is not a pins file.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-start-pins\t1") {
            return s;
        }
        // Singleton lines first-valid-win (proof21/25):
        // appended duplicates must not flip the store, and
        // a malformed first line must not block a valid one.
        let (mut seen_layout, mut seen_order) = (false, false);
        for line in lines.take(4096) {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["layout", v] => {
                    if !seen_layout {
                        if let Some(l) = StartLayout::parse(v) {
                            seen_layout = true;
                            s.layout = l;
                        }
                    }
                }
                ["pin", id, label] => {
                    let _ = s.pin(&unesc(id), &unesc(label));
                }
                ["folder", id, name, apps] => {
                    if s.folders.len() < MAX_FOLDERS {
                        if let (Some(id), Some(name)) =
                            (clean_id(&unesc(id)), clean_label(&unesc(name), 48))
                        {
                            // Dedup within the folder line too
                            // (proof21): "a,a,b" kept a twice and
                            // ungroup duplicated its grid cell.
                            let mut seen_apps: std::collections::HashSet<String> =
                                std::collections::HashSet::new();
                            let app_ids: Vec<String> = apps
                                .split(',')
                                .filter_map(|a| clean_id(&unesc(a)))
                                .filter(|a| s.is_pinned(a) && s.folder_of(a).is_none())
                                .filter(|a| seen_apps.insert(a.clone()))
                                .take(MAX_FOLDER_APPS)
                                .collect();
                            if app_ids.len() >= 2 && !s.folders.iter().any(|f| f.id == id) {
                                if let Some(n) =
                                    id.strip_prefix('f').and_then(|n| n.parse::<u32>().ok())
                                {
                                    s.next_folder = s.next_folder.max(n.saturating_add(1));
                                }
                                s.folders.push(PinFolder { id, name, app_ids });
                            }
                        }
                    }
                }
                ["order", v] if !v.is_empty() => {
                    if !seen_order {
                        seen_order = true;
                        order = v.split(',').map(unesc).collect();
                    }
                }
                _ => {}
            }
        }
        // Rebuild a consistent grid: keep stored order entries that
        // still resolve, then append anything missing. Folder
        // members never appear top-level.
        let in_folder: BTreeSet<&str> = s
            .folders
            .iter()
            .flat_map(|f| f.app_ids.iter().map(|a| a.as_str()))
            .collect();
        let mut seen = BTreeSet::new();
        let mut rebuilt = Vec::new();
        // Indexes (chief1111): the stored order line is
        // unbounded, and folder/pin resolution rescanned
        // both lists per entry. is_pinned canonicalizes
        // (clean_id) before matching, so the pin set is
        // consulted through the same canonical form.
        let folder_ids: std::collections::HashSet<&str> =
            s.folders.iter().map(|f| f.id.as_str()).collect();
        let pin_ids: std::collections::HashSet<&str> =
            s.pins.iter().map(|p| p.app_id.as_str()).collect();
        for o in order {
            let resolves = if let Some(fid) = o.strip_prefix("folder:") {
                folder_ids.contains(fid)
            } else {
                clean_id(&o).is_some_and(|id| pin_ids.contains(id.as_str()))
                    && !in_folder.contains(o.as_str())
            };
            if resolves && seen.insert(o.clone()) {
                rebuilt.push(o);
            }
        }
        for f in &s.folders {
            let key = format!("folder:{}", f.id);
            if seen.insert(key.clone()) {
                rebuilt.push(key);
            }
        }
        for p in &s.pins {
            if !in_folder.contains(p.app_id.as_str()) && seen.insert(p.app_id.clone()) {
                rebuilt.push(p.app_id.clone());
            }
        }
        s.order = rebuilt;
        s
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_text())
    }
    pub fn load_from(path: &Path) -> StartPins {
        StartPins::from_text(&crate::core::read_text_bounded(path, 256 * 1024))
    }
}

pub fn start_pins_path(data_dir: &Path) -> PathBuf {
    data_dir.join("start-pins.txt")
}

// ---------------------------------------------------------------- all apps

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllApp {
    pub app_id: String,
    pub label: String,
}

fn group_letter(label: &str) -> char {
    match label.trim().chars().next() {
        Some(c) if c.is_ascii_alphabetic() => c.to_ascii_uppercase(),
        Some(c) if c.is_alphabetic() => c.to_uppercase().next().unwrap_or('#'),
        _ => '#',
    }
}

/// Alphabetical groups for the All apps list; '#' (numbers,
/// symbols) sorts first, matching Windows Start.
pub fn group_all_apps(mut apps: Vec<AllApp>) -> Vec<(char, Vec<AllApp>)> {
    // Canonical id/label stored, dedupe by canonical id
    // across the whole list (proof25): sort-by-label made
    // same-id entries non-adjacent, so dedup_by kept twins.
    apps.retain_mut(
        |a| match (clean_id(&a.app_id), clean_label(&a.label, 128)) {
            (Some(id), Some(label)) => {
                a.app_id = id;
                a.label = label;
                true
            }
            _ => false,
        },
    );
    // Fold each label once (cached key), not twice per
    // comparison; dedupe via a hash set, not a Vec scan that
    // made a large catalogue quadratic. Key order and
    // first-in-sorted-order survivor are unchanged.
    apps.sort_by_cached_key(|a| (a.label.to_lowercase(), a.app_id.clone()));
    let mut seen_ids: HashSet<String> = HashSet::new();
    apps.retain(|a| seen_ids.insert(a.app_id.clone()));
    let mut groups: Vec<(char, Vec<AllApp>)> = Vec::new();
    for app in apps {
        let letter = group_letter(&app.label);
        match groups.last_mut() {
            Some((l, v)) if *l == letter => v.push(app),
            _ => groups.push((letter, vec![app])),
        }
    }
    groups.sort_by_key(|(l, _)| if *l == '#' { 0u32 } else { *l as u32 });
    groups
}

/// Letters with at least one app, for the jump-index overlay;
/// letters absent here render disabled.
pub fn jump_letters(groups: &[(char, Vec<AllApp>)]) -> BTreeSet<char> {
    groups.iter().map(|(l, _)| *l).collect()
}

// ---------------------------------------------------------------- recommended

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecentKind {
    App,
    Document,
    Folder,
}
impl RecentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RecentKind::App => "app",
            RecentKind::Document => "document",
            RecentKind::Folder => "folder",
        }
    }
    pub fn parse(s: &str) -> Option<RecentKind> {
        match s {
            "app" => Some(RecentKind::App),
            "document" => Some(RecentKind::Document),
            "folder" => Some(RecentKind::Folder),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecentItem {
    pub id: String,
    pub label: String,
    pub kind: RecentKind,
    pub last_opened_unix: i64,
    pub opens: u32,
}

impl RecentItem {
    /// Frecency: opens decayed by age. Future timestamps (clock
    /// skew) clamp to age zero rather than inflating the score.
    pub fn score(&self, now_unix: i64) -> f64 {
        // Saturating: a corrupt i64::MIN timestamp overflowed
        // the subtraction (panic in debug, wrap in release).
        let age = now_unix.saturating_sub(self.last_opened_unix).max(0) as f64;
        (self.opens.max(1) as f64) * 0.5f64.powf(age / RECENT_HALF_LIFE_SECS)
    }
}

/// Recommended-section store. Dismissed items stay out until
/// opened again; blocked items never return until unblocked.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Recommended {
    items: Vec<RecentItem>,
    dismissed: BTreeSet<String>,
    blocked: BTreeSet<String>,
    pub show_recent_apps: bool,
    pub show_recent_documents: bool,
}

impl Recommended {
    pub fn new() -> Self {
        Recommended {
            show_recent_apps: true,
            show_recent_documents: true,
            ..Default::default()
        }
    }
    pub fn record_open(&mut self, id: &str, label: &str, kind: RecentKind, now_unix: i64) {
        let (Some(id), Some(label)) = (clean_id(id), clean_label(label, 128)) else {
            return;
        };
        self.dismissed.remove(&id);
        if let Some(it) = self.items.iter_mut().find(|i| i.id == id) {
            it.label = label;
            it.kind = kind;
            it.last_opened_unix = now_unix;
            it.opens = it.opens.saturating_add(1).min(100_000);
        } else {
            self.items.push(RecentItem {
                id,
                label,
                kind,
                last_opened_unix: now_unix,
                opens: 1,
            });
        }
        if self.items.len() > MAX_RECENTS {
            self.items.sort_by_key(|i| i.last_opened_unix);
            let excess = self.items.len() - MAX_RECENTS;
            self.items.drain(..excess);
        }
    }
    pub fn dismiss(&mut self, id: &str) {
        // Store the canonical id record_open uses, and cap
        // the set like blocked: unbounded dismissals grew
        // memory and the serialized store without limit.
        if let Some(id) = clean_id(id) {
            if self.dismissed.contains(&id) || self.dismissed.len() < MAX_DISMISSED {
                self.dismissed.insert(id);
            }
        }
    }
    pub fn dismissed_len(&self) -> usize {
        self.dismissed.len()
    }
    pub fn block(&mut self, id: &str) {
        if let Some(id) = clean_id(id) {
            if self.blocked.contains(&id) || self.blocked.len() < MAX_BLOCKED {
                self.blocked.insert(id);
            }
        }
    }
    pub fn unblock(&mut self, id: &str) {
        if let Some(id) = clean_id(id) {
            self.blocked.remove(&id);
        }
    }
    pub fn is_blocked(&self, id: &str) -> bool {
        clean_id(id).is_some_and(|id| self.blocked.contains(&id))
    }
    /// Top items for the Recommended section, best frecency first.
    /// `exclude` drops already-pinned apps so Start never shows the
    /// same app twice.
    pub fn top(&self, now_unix: i64, limit: usize, exclude: &BTreeSet<String>) -> Vec<RecentItem> {
        let mut v: Vec<RecentItem> = self
            .items
            .iter()
            .filter(|i| {
                !self.dismissed.contains(&i.id)
                    && !self.blocked.contains(&i.id)
                    && !exclude.contains(&i.id)
                    && match i.kind {
                        RecentKind::App => self.show_recent_apps,
                        RecentKind::Document | RecentKind::Folder => self.show_recent_documents,
                    }
            })
            .cloned()
            .collect();
        v.sort_by(|a, b| {
            b.score(now_unix)
                .partial_cmp(&a.score(now_unix))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(b.last_opened_unix.cmp(&a.last_opened_unix))
                .then(a.id.cmp(&b.id))
        });
        v.truncate(limit);
        v
    }
    pub fn to_text(&self) -> String {
        let mut out = String::from("crabby-start-recommended\t1\n");
        out.push_str(&format!(
            "show\t{}\t{}\n",
            self.show_recent_apps as u8, self.show_recent_documents as u8
        ));
        for i in &self.items {
            out.push_str(&format!(
                "item\t{}\t{}\t{}\t{}\t{}\n",
                esc(&i.id),
                esc(&i.label),
                i.kind.as_str(),
                i.last_opened_unix,
                i.opens
            ));
        }
        for d in &self.dismissed {
            out.push_str(&format!("dismissed\t{}\n", esc(d)));
        }
        for b in &self.blocked {
            out.push_str(&format!("blocked\t{}\n", esc(b)));
        }
        out
    }
    pub fn from_text(text: &str) -> Recommended {
        let mut r = Recommended::new();
        // Header required (proof25), as for pins.
        let mut lines = text.lines();
        if lines.next() != Some("crabby-start-recommended\t1") {
            return r;
        }
        let mut seen_show = false;
        for line in lines.take(8192) {
            let p: Vec<&str> = line.split('\t').collect();
            match p.as_slice() {
                ["show", a, d] => {
                    // First valid wins (proof21/25): an
                    // appended show line must not re-enable
                    // recents, garbage must not block valid.
                    if !seen_show {
                        let flag = |v: &str| match v {
                            "1" => Some(true),
                            "0" => Some(false),
                            _ => None,
                        };
                        if let (Some(apps), Some(docs)) = (flag(a), flag(d)) {
                            seen_show = true;
                            r.show_recent_apps = apps;
                            r.show_recent_documents = docs;
                        }
                    }
                }
                ["item", id, label, kind, last, opens] => {
                    if let (Some(id), Some(label), Some(kind), Ok(last), Ok(opens)) = (
                        clean_id(&unesc(id)),
                        clean_label(&unesc(label), 128),
                        RecentKind::parse(kind),
                        last.parse::<i64>(),
                        opens.parse::<u32>(),
                    ) {
                        if r.items.len() < MAX_RECENTS && !r.items.iter().any(|i| i.id == id) {
                            r.items.push(RecentItem {
                                id,
                                label,
                                kind,
                                last_opened_unix: last,
                                opens: opens.clamp(1, 100_000),
                            });
                        }
                    }
                }
                ["dismissed", id] => r.dismiss(&unesc(id)),
                ["blocked", id] => r.block(&unesc(id)),
                _ => {}
            }
        }
        r
    }
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_text())
    }
    pub fn load_from(path: &Path) -> Recommended {
        Recommended::from_text(&crate::core::read_text_bounded(path, 256 * 1024))
    }
}

pub fn recommended_path(data_dir: &Path) -> PathBuf {
    data_dir.join("start-recommended.txt")
}

// ---------------------------------------------------------------- search ranking

fn is_subsequence(needle: &str, hay: &str) -> bool {
    let mut it = hay.chars();
    needle.chars().all(|n| it.by_ref().any(|h| h == n))
}

/// Rank apps for a Start search query. Exact > prefix > word
/// prefix > substring > subsequence; ties break alphabetically.
/// Empty query returns nothing (Start shows pins, not a list).
pub fn rank_start_search(query: &str, apps: &[AllApp], limit: usize) -> Vec<AllApp> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    // Keep the folded label computed for tiering and reuse it
    // as the sort key instead of re-folding both labels on
    // every comparison. Ordering is unchanged.
    let mut scored: Vec<(u8, String, AllApp)> = apps
        .iter()
        .filter_map(|a| {
            let label = a.label.to_lowercase();
            let tier = if label == q {
                0
            } else if label.starts_with(&q) {
                1
            } else if label.split_whitespace().any(|w| w.starts_with(&q)) {
                2
            } else if label.contains(&q) {
                3
            } else if is_subsequence(&q, &label) {
                4
            } else {
                return None;
            };
            Some((tier, label, a.clone()))
        })
        .collect();
    scored.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.cmp(&b.1))
            .then(a.2.app_id.cmp(&b.2.app_id))
    });
    scored.truncate(limit);
    scored.into_iter().map(|(_, _, a)| a).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pins3() -> StartPins {
        let mut s = StartPins::new();
        s.pin("files", "Files").unwrap();
        s.pin("mail", "Mail").unwrap();
        s.pin("calc", "Calculator").unwrap();
        s
    }

    #[test]
    fn layout_rows_and_visibility() {
        assert_eq!(StartLayout::Balanced.rows(), (3, 2));
        assert_eq!(StartLayout::MorePins.visible_pins(), 24);
        assert_eq!(StartLayout::MoreRecommendations.visible_recommended(), 6);
        assert_eq!(StartLayout::parse("more-pins"), Some(StartLayout::MorePins));
        assert_eq!(StartLayout::parse("huge"), None);
    }

    #[test]
    fn pin_validation_and_duplicates() {
        let mut s = pins3();
        assert!(s.pin("files", "Again").is_err());
        assert!(s.pin("", "X").is_err());
        assert!(s.pin("bad\tid", "X").is_err());
        assert!(s.pin("ok", "  ").is_err());
        assert_eq!(s.grid().len(), 3);
    }

    #[test]
    fn group_rename_ungroup_roundtrip() {
        let mut s = pins3();
        let fid = s.group("calc", "mail").unwrap();
        assert_eq!(s.grid().len(), 2);
        match &s.grid()[1] {
            GridCell::Folder(f) => assert_eq!(f.app_ids, vec!["mail", "calc"]),
            other => panic!("expected folder, got {other:?}"),
        }
        s.rename_folder(&fid, "Tools").unwrap();
        assert_eq!(s.folders()[0].name, "Tools");
        assert!(s.group("files", "files").is_err());
        s.ungroup(&fid).unwrap();
        assert_eq!(s.grid().len(), 3);
        assert!(s.folders().is_empty());
    }

    #[test]
    fn folder_dissolves_below_two() {
        let mut s = pins3();
        s.group("calc", "mail").unwrap();
        s.remove_from_folder("calc").unwrap();
        assert!(s.folders().is_empty(), "lone app must dissolve folder");
        assert_eq!(s.grid().len(), 3);
        // Unpinning a folder member also dissolves.
        let mut s = pins3();
        s.group("calc", "mail").unwrap();
        s.unpin("mail").unwrap();
        assert!(s.folders().is_empty());
        assert!(s.is_pinned("calc"));
    }

    #[test]
    fn add_to_existing_folder_via_group_target() {
        let mut s = pins3();
        s.pin("notes", "Notes").unwrap();
        let fid = s.group("calc", "mail").unwrap();
        let joined = s.group("notes", "mail").unwrap();
        assert_eq!(joined, fid);
        assert_eq!(s.folders()[0].app_ids.len(), 3);
        assert!(s.add_to_folder("mail", &fid).is_err(), "already in folder");
    }

    #[test]
    fn move_cell_bounds() {
        let mut s = pins3();
        s.move_cell(2, 0).unwrap();
        match &s.grid()[0] {
            GridCell::App(p) => assert_eq!(p.app_id, "calc"),
            other => panic!("{other:?}"),
        }
        assert!(s.move_cell(0, 9).is_err());
    }

    #[test]
    fn pins_persistence_roundtrip_and_corrupt_repair() {
        let mut s = pins3();
        s.layout = StartLayout::MorePins;
        let fid = s.group("calc", "mail").unwrap();
        s.rename_folder(&fid, "Tools\t100%").unwrap_err(); // control char rejected
        s.rename_folder(&fid, "Tools 100%").unwrap();
        let back = StartPins::from_text(&s.to_text());
        assert_eq!(back, s);
        // Corrupt: order references ghosts and a folder member at
        // top level; repair keeps a consistent grid.
        let corrupt = "crabby-start-pins\t1\npin\ta\tA\npin\tb\tB\npin\tc\tC\n\
                       folder\tf1\tF\ta,b\norder\tghost,a,folder:f1\n";
        let repaired = StartPins::from_text(corrupt);
        assert_eq!(repaired.grid().len(), 2); // folder + c
        assert!(repaired.is_pinned("a"));
    }

    #[test]
    fn all_apps_grouping_and_jump_letters() {
        let apps = vec![
            AllApp {
                app_id: "z".into(),
                label: "Zoom".into(),
            },
            AllApp {
                app_id: "7".into(),
                label: "7-Zip".into(),
            },
            AllApp {
                app_id: "a".into(),
                label: "apple".into(),
            },
            AllApp {
                app_id: "a".into(),
                label: "Apple dup".into(),
            },
            AllApp {
                app_id: "b".into(),
                label: "Browser".into(),
            },
        ];
        let groups = group_all_apps(apps);
        let letters: Vec<char> = groups.iter().map(|(l, _)| *l).collect();
        assert_eq!(letters, vec!['#', 'A', 'B', 'Z']);
        assert_eq!(groups[1].1.len(), 1, "duplicate app_id dropped");
        assert!(jump_letters(&groups).contains(&'Z'));
        assert!(!jump_letters(&groups).contains(&'Q'));
    }

    #[test]
    fn recommended_frecency_dismiss_block_exclude() {
        let mut r = Recommended::new();
        let now = 1_000_000;
        r.record_open("old", "Old", RecentKind::App, now - 28 * 24 * 3600);
        for _ in 0..4 {
            r.record_open("old", "Old", RecentKind::App, now - 28 * 24 * 3600);
        }
        r.record_open("fresh", "Fresh", RecentKind::Document, now);
        let top = r.top(now, 10, &BTreeSet::new());
        assert_eq!(top[0].id, "fresh", "decayed opens lose to fresh");
        r.dismiss("fresh");
        assert_eq!(r.top(now, 10, &BTreeSet::new())[0].id, "old");
        r.record_open("fresh", "Fresh", RecentKind::Document, now);
        assert_eq!(
            r.top(now, 10, &BTreeSet::new())[0].id,
            "fresh",
            "reopen un-dismisses"
        );
        r.block("fresh");
        r.record_open("fresh", "Fresh", RecentKind::Document, now);
        assert_ne!(
            r.top(now, 10, &BTreeSet::new())[0].id,
            "fresh",
            "block survives reopen"
        );
        let exclude: BTreeSet<String> = ["old".to_string()].into_iter().collect();
        assert!(r.top(now, 10, &exclude).is_empty());
        r.show_recent_documents = false;
        r.unblock("fresh");
        assert_eq!(
            r.top(now, 10, &BTreeSet::new()).len(),
            1,
            "documents hidden"
        );
    }

    #[test]
    fn recommended_persistence_and_clock_skew() {
        let mut r = Recommended::new();
        r.record_open("a", "A", RecentKind::App, 500);
        r.block("b");
        let back = Recommended::from_text(&r.to_text());
        assert_eq!(back, r);
        let future = RecentItem {
            id: "x".into(),
            label: "X".into(),
            kind: RecentKind::App,
            last_opened_unix: 10_000,
            opens: 2,
        };
        assert_eq!(future.score(0), 2.0, "future clamps, never inflates");
    }

    #[test]
    fn search_ranking_tiers() {
        let apps = vec![
            AllApp {
                app_id: "1".into(),
                label: "Mail".into(),
            },
            AllApp {
                app_id: "2".into(),
                label: "Mailbox".into(),
            },
            AllApp {
                app_id: "3".into(),
                label: "Crabby Mail".into(),
            },
            AllApp {
                app_id: "4".into(),
                label: "Gmail".into(),
            },
            AllApp {
                app_id: "5".into(),
                label: "Mosaic Illumination".into(), // subsequence tier
            },
            AllApp {
                app_id: "6".into(),
                label: "Files".into(),
            },
        ];
        let hits = rank_start_search("mail", &apps, 10);
        let ids: Vec<&str> = hits.iter().map(|a| a.app_id.as_str()).collect();
        assert_eq!(ids, vec!["1", "2", "3", "4", "5"]);
        assert!(rank_start_search("  ", &apps, 10).is_empty());
        assert!(rank_start_search("zzz", &apps, 10).is_empty());
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    #[test]
    fn recent_score_extreme_timestamps_never_overflow() {
        let item = RecentItem {
            id: "a".into(),
            label: "A".into(),
            kind: RecentKind::App,
            last_opened_unix: i64::MIN,
            opens: 3,
        };
        assert_eq!(item.score(1_700_000_000), 0.0);
        let future = RecentItem {
            last_opened_unix: i64::MAX,
            ..item.clone()
        };
        assert!(future.score(i64::MIN) > 0.0);
    }
    #[test]
    fn folder_id_saturation_never_duplicates() {
        let text = "crabby-start-pins\t1\npin\ta\tA\npin\tb\tB\npin\tc\tC\npin\td\tD\nfolder\tf4294967295\tOld\ta,b\norder\tfolder:f4294967295,c,d\n";
        let mut s = StartPins::from_text(text);
        // Grouping the remaining two must not reuse f4294967295.
        match s.group("c", "d") {
            Ok(id) => assert_ne!(id, "f4294967295"),
            Err(_) => {} // refusing is also honest; duplicating is not
        }
        let ids: Vec<&str> = s.folders().iter().map(|f| f.id.as_str()).collect();
        let mut dedup = ids.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(ids.len(), dedup.len(), "folder ids must be unique: {ids:?}");
    }
}

#[cfg(test)]
mod proof4_tests {
    use super::*;

    #[test]
    fn folder_prefix_and_comma_app_ids_do_not_collide() {
        let mut s = StartPins::new();
        assert!(s.pin("folder:f1", "Evil").is_err());
        s.pin("a,b", "Comma").unwrap();
        s.pin("other", "Other").unwrap();
        let back = StartPins::from_text(&s.to_text());
        assert!(back.is_pinned("a,b"), "{:?}", back.pins());
        assert_eq!(back.grid().len(), 2);
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    #[test]
    fn proof7_pin_dismiss_canonical_ids_and_dismissed_cap() {
        let mut pins = StartPins::new();
        pins.pin(" files ", "Files").unwrap();
        assert!(pins.is_pinned(" files "));
        assert!(pins.unpin(" files ").is_ok());
        let mut r = Recommended::new();
        r.record_open("files", "Files", RecentKind::App, 100);
        r.dismiss(" files ");
        assert!(
            r.top(100, 10, &BTreeSet::new()).is_empty(),
            "padded dismiss missed"
        );
        for i in 0..(MAX_DISMISSED + 50) {
            r.dismiss(&format!("app{i}"));
        }
        assert!(r.dismissed_len() <= MAX_DISMISSED);
        r.block(" mail ");
        assert!(r.is_blocked("mail") && r.is_blocked(" mail "));
        r.unblock(" mail ");
        assert!(!r.is_blocked("mail"));
    }
}

#[cfg(test)]
mod proof7c_tests {
    use super::*;
    #[test]
    fn proof7_oversized_store_file_not_slurped() {
        let dir = std::env::temp_dir().join(format!("crabby-proof7-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pins.txt");
        let mut pins = StartPins::new();
        pins.pin("files", "Files").unwrap();
        let mut text = pins.to_text();
        text.push_str(&"x".repeat(2 * 1024 * 1024));
        std::fs::write(&path, text).unwrap();
        let loaded = StartPins::load_from(&path);
        assert!(loaded.pins().is_empty(), "oversized file was parsed");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_group_padded_id_canonical_single_place() {
        let mut pins = StartPins::new();
        pins.pin("files", "Files").unwrap();
        pins.pin("mail", "Mail").unwrap();
        pins.group(" files", "mail").unwrap();
        let grid = pins.grid();
        assert_eq!(grid.len(), 1, "padded id left a top-level cell: {grid:?}");
        match &grid[0] {
            GridCell::Folder(f) => {
                assert_eq!(f.app_ids, vec!["mail".to_string(), "files".to_string()])
            }
            other => panic!("expected folder cell, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_folder_duplicate_app_ids_do_not_duplicate_grid() {
        let text = "crabby-start-pins\t1\nlayout\tbalanced\npin\ta\tA\npin\tb\tB\nfolder\tf1\tF\ta,a,b\norder\tfolder:f1\n";
        let mut s = StartPins::from_text(text);
        assert_eq!(s.folders().len(), 1);
        assert_eq!(
            s.folders()[0].app_ids,
            vec!["a".to_string(), "b".to_string()],
            "duplicate folder member kept"
        );
        s.ungroup("f1").unwrap();
        let grid = s.grid();
        assert_eq!(grid.len(), 2, "ungroup duplicated a grid cell: {grid:?}");
    }
    #[test]
    fn proof21_duplicate_singleton_lines_first_wins() {
        let pins = StartPins::from_text(
            "crabby-start-pins\t1\nlayout\tmore-pins\npin\ta\tA\npin\tb\tB\norder\tb,a\nlayout\tmore-recommendations\norder\ta,b\n",
        );
        assert_eq!(
            pins.layout,
            StartLayout::MorePins,
            "appended layout flipped the store"
        );
        let grid = pins.grid();
        assert!(
            matches!(&grid[0], GridCell::App(p) if p.app_id == "b"),
            "appended order flipped the grid: {grid:?}"
        );
        let rec = Recommended::from_text("crabby-start-recommended\t1\nshow\t0\t0\nshow\t1\t1\n");
        assert!(
            !rec.show_recent_apps && !rec.show_recent_documents,
            "appended show line re-enabled recents"
        );
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_header_required_first_valid_and_group_dedupe() {
        assert!(
            StartPins::from_text("pin\ta\tA\n").pins.is_empty(),
            "headerless is foreign"
        );
        assert!(StartPins::from_text("crabby-start-pins\t999\npin\ta\tA\n")
            .pins
            .is_empty());
        let s = StartPins::from_text(
            "crabby-start-pins\t1\nlayout\tgarbage\nlayout\tmore-pins\npin\ta\tA\n",
        );
        assert_eq!(s.layout, StartLayout::MorePins);
        assert!(s.is_pinned("a"));
        let r = Recommended::from_text("show\t0\t0\n");
        assert!(
            r.show_recent_apps && r.show_recent_documents,
            "headerless recommended ignored, defaults kept"
        );
        let r2 = Recommended::from_text("crabby-start-recommended\t1\nshow\tx\ty\nshow\t1\t0\n");
        assert!(r2.show_recent_apps && !r2.show_recent_documents);
        // Same canonical id under different labels is one app.
        let groups = group_all_apps(vec![
            AllApp {
                app_id: " x ".into(),
                label: "Apple".into(),
            },
            AllApp {
                app_id: "y".into(),
                label: "Banana".into(),
            },
            AllApp {
                app_id: "x".into(),
                label: "Cherry".into(),
            },
        ]);
        let ids: Vec<&str> = groups
            .iter()
            .flat_map(|(_, v)| v.iter().map(|a| a.app_id.as_str()))
            .collect();
        assert_eq!(ids, ["x", "y"], "{groups:?}");
    }

    #[test]
    fn chief2341_group_and_rank_fold_once_ordering() {
        let app = |id: &str, label: &str| AllApp {
            app_id: id.into(),
            label: label.into(),
        };
        // Folded-label ties break by app_id; dedupe keeps the
        // first in sorted order.
        let groups = group_all_apps(vec![
            app("b", "banana"),
            app("a2", "Apple"),
            app("a1", "apple"),
            app("a1", "Apricot"),
        ]);
        let ids: Vec<&str> = groups
            .iter()
            .flat_map(|(_, v)| v.iter().map(|a| a.app_id.as_str()))
            .collect();
        assert_eq!(ids, ["a1", "a2", "b"], "{groups:?}");
        assert_eq!(groups[0].1[0].label, "apple");
        // Ranking tiers exact > prefix > word > substring >
        // subsequence, folded ties by app_id.
        let apps = vec![
            app("subseq", "Mxyzail"),
            app("substr", "Gmail"),
            app("word", "Crabby Mail"),
            app("prefix", "Mailbox"),
            app("exact2", "MAIL"),
            app("exact1", "Mail"),
        ];
        let hits: Vec<String> = rank_start_search("mail", &apps, 10)
            .into_iter()
            .map(|a| a.app_id)
            .collect();
        assert_eq!(
            hits,
            ["exact1", "exact2", "prefix", "word", "substr", "subseq"]
        );
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_order_rebuild_dedupes_and_resolves() {
        let mut text = String::from(
            "crabby-start-pins\t1\npin\tfiles\tFiles\npin\tterm\tTerm\npin\tnotes\tNotes\n",
        );
        text.push_str("folder\tf1\tGroup\tterm,notes,term\n");
        // Stored order: folder member top-level, duplicates,
        // unknowns.
        text.push_str("order\tterm,folder:f1,files,files,ghost,folder:f1\n");
        let pins = StartPins::from_text(&text);
        assert_eq!(pins.order, ["folder:f1", "files"]);
        assert_eq!(pins.folders()[0].app_ids, ["term", "notes"]);
    }
}

// ---------------------------------------------------------------- search plan + digest
//
// Additive, non-visual planners for the panel/host layer: an
// explained Start search (which tier each hit matched, whether
// it is already pinned) and a counts-first digest of the pin
// grid + Recommended store. Both are pure reads. Labels pass
// through the shared display sanitiser and are capped; the
// query text itself is never echoed back, and every scan is
// bounded so a forged catalogue/store cannot make planning
// quadratic or unbounded.

/// Most catalogue entries one search plan scans.
pub const MAX_START_SEARCH_SCAN: usize = 4_096;
/// Longest query (chars, after trimming) a plan accepts;
/// longer queries fail closed with no hits.
pub const MAX_START_SEARCH_QUERY_CHARS: usize = 128;
/// Most hits one search plan returns, whatever limit is asked.
pub const MAX_START_SEARCH_HITS: usize = 64;
/// Most labels a Start digest carries per section.
pub const MAX_START_DIGEST_LABELS: usize = 24;
const MAX_START_LABEL_CHARS: usize = 64;

fn start_label(raw: &str) -> Option<String> {
    let label = crabby_wm::sanitize_display_text(raw, MAX_START_LABEL_CHARS);
    (!label.is_empty()).then_some(label)
}

/// Why a search hit matched, best first. Mirrors the tiers
/// [`rank_start_search`] sorts by, named for display/audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StartSearchTier {
    Exact,
    Prefix,
    WordPrefix,
    Substring,
    Subsequence,
}

impl StartSearchTier {
    pub fn as_str(self) -> &'static str {
        match self {
            StartSearchTier::Exact => "exact",
            StartSearchTier::Prefix => "prefix",
            StartSearchTier::WordPrefix => "word-prefix",
            StartSearchTier::Substring => "substring",
            StartSearchTier::Subsequence => "subsequence",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartSearchHit {
    pub app_id: String,
    /// Sanitised, capped display label (never the raw text).
    pub label: String,
    pub tier: StartSearchTier,
    /// Already on the pin grid (canonical id in the pinned set).
    pub pinned: bool,
}

/// Explained Start search: ranked hits plus honest scan
/// accounting. `rejected_query` means the query was empty,
/// over-long, or carried control characters and nothing was
/// scanned (fail closed, query never echoed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartSearchPlan {
    pub hits: Vec<StartSearchHit>,
    pub scanned: usize,
    pub skipped_invalid: usize,
    pub duplicates: usize,
    pub truncated: bool,
    pub rejected_query: bool,
}

impl StartSearchPlan {
    pub fn summary(&self) -> String {
        format!(
            "{} hit(s) from {} scanned ({} invalid, {} duplicate(s){}{})",
            self.hits.len(),
            self.scanned,
            self.skipped_invalid,
            self.duplicates,
            if self.truncated { ", truncated" } else { "" },
            if self.rejected_query {
                ", query rejected"
            } else {
                ""
            }
        )
    }
}

/// Plan a Start search over `apps`: same ranking as
/// [`rank_start_search`], but each hit names its tier and pin
/// state, invalid/duplicate catalogue entries are counted
/// instead of silently dropped, and the scan/hit counts are
/// capped. `pinned_ids` holds canonical app ids.
pub fn plan_start_search(
    query: &str,
    apps: &[AllApp],
    pinned_ids: &BTreeSet<String>,
    limit: usize,
) -> StartSearchPlan {
    let trimmed = query.trim();
    // Bounded length/control probe: never walk a huge query.
    let mut query_chars = 0usize;
    let mut has_control = false;
    for c in trimmed.chars().take(MAX_START_SEARCH_QUERY_CHARS + 1) {
        query_chars += 1;
        has_control |= c.is_control();
    }
    if query_chars == 0 || query_chars > MAX_START_SEARCH_QUERY_CHARS || has_control {
        return StartSearchPlan {
            rejected_query: true,
            ..Default::default()
        };
    }
    let q = trimmed.to_lowercase();
    let mut plan = StartSearchPlan {
        truncated: apps.len() > MAX_START_SEARCH_SCAN,
        ..Default::default()
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut scored: Vec<(StartSearchTier, String, StartSearchHit)> = Vec::new();
    for app in apps.iter().take(MAX_START_SEARCH_SCAN) {
        plan.scanned += 1;
        let (Some(app_id), Some(label)) = (clean_id(&app.app_id), start_label(&app.label)) else {
            plan.skipped_invalid = plan.skipped_invalid.saturating_add(1);
            continue;
        };
        if !seen.insert(app_id.clone()) {
            plan.duplicates = plan.duplicates.saturating_add(1);
            continue;
        }
        let folded = label.to_lowercase();
        let tier = if folded == q {
            StartSearchTier::Exact
        } else if folded.starts_with(&q) {
            StartSearchTier::Prefix
        } else if folded.split_whitespace().any(|w| w.starts_with(&q)) {
            StartSearchTier::WordPrefix
        } else if folded.contains(&q) {
            StartSearchTier::Substring
        } else if is_subsequence(&q, &folded) {
            StartSearchTier::Subsequence
        } else {
            continue;
        };
        let pinned = pinned_ids.contains(&app_id);
        scored.push((
            tier,
            folded,
            StartSearchHit {
                app_id,
                label,
                tier,
                pinned,
            },
        ));
    }
    scored.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.cmp(&b.1))
            .then(a.2.app_id.cmp(&b.2.app_id))
    });
    scored.truncate(limit.min(MAX_START_SEARCH_HITS));
    plan.hits = scored.into_iter().map(|(_, _, hit)| hit).collect();
    plan
}

/// Counts-first digest of the pin grid + Recommended store
/// for status/overview surfaces. Labels are sanitised and
/// capped per section; `truncated` says a cap was hit (or the
/// store held more than its own documented maxima, which only
/// a forged store can do).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartDigest {
    pub layout: StartLayout,
    pub pin_count: usize,
    pub folder_count: usize,
    pub folder_app_count: usize,
    /// Top-level grid cells (apps + folders) in display order.
    pub top_level_cells: usize,
    pub visible_pin_slots: usize,
    /// Cells past the layout's visible slots (scroll region).
    pub overflow_cells: usize,
    pub recommended_apps: usize,
    pub recommended_documents: usize,
    pub recommended_folders: usize,
    pub dismissed_count: usize,
    pub blocked_count: usize,
    pub pin_labels: Vec<String>,
    pub folder_labels: Vec<String>,
    pub truncated: bool,
}

impl StartDigest {
    pub fn summary(&self) -> String {
        format!(
            "start {}: {} pin(s), {} folder(s) holding {} app(s), {} cell(s) ({} overflow), recommended {} app(s)/{} document(s)/{} folder(s), {} dismissed, {} blocked{}",
            self.layout.as_str(),
            self.pin_count,
            self.folder_count,
            self.folder_app_count,
            self.top_level_cells,
            self.overflow_cells,
            self.recommended_apps,
            self.recommended_documents,
            self.recommended_folders,
            self.dismissed_count,
            self.blocked_count,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

pub fn start_digest(pins: &StartPins, recommended: &Recommended) -> StartDigest {
    let mut truncated = pins.pins.len() > MAX_START_PINS
        || pins.folders.len() > MAX_FOLDERS
        || pins.order.len() > MAX_START_PINS + MAX_FOLDERS
        || recommended.items.len() > MAX_RECENTS
        || recommended.dismissed.len() > MAX_DISMISSED
        || recommended.blocked.len() > MAX_BLOCKED;
    let mut folder_app_count = 0usize;
    for folder in pins.folders.iter().take(MAX_FOLDERS) {
        if folder.app_ids.len() > MAX_FOLDER_APPS {
            truncated = true;
        }
        folder_app_count =
            folder_app_count.saturating_add(folder.app_ids.len().min(MAX_FOLDER_APPS));
    }
    let (mut apps, mut documents, mut folders) = (0usize, 0usize, 0usize);
    for item in recommended.items.iter().take(MAX_RECENTS) {
        match item.kind {
            RecentKind::App => apps = apps.saturating_add(1),
            RecentKind::Document => documents = documents.saturating_add(1),
            RecentKind::Folder => folders = folders.saturating_add(1),
        }
    }
    let mut pin_labels: Vec<String> = Vec::new();
    for pin in pins.pins.iter().take(MAX_START_PINS) {
        if pin_labels.len() >= MAX_START_DIGEST_LABELS {
            truncated = true;
            break;
        }
        if let Some(label) = start_label(&pin.label) {
            pin_labels.push(label);
        }
    }
    let mut folder_labels: Vec<String> = Vec::new();
    for folder in pins.folders.iter().take(MAX_FOLDERS) {
        if folder_labels.len() >= MAX_START_DIGEST_LABELS {
            truncated = true;
            break;
        }
        if let Some(label) = start_label(&folder.name) {
            folder_labels.push(label);
        }
    }
    let top_level_cells = pins.order.len().min(MAX_START_PINS + MAX_FOLDERS);
    let visible_pin_slots = pins.layout.visible_pins();
    StartDigest {
        layout: pins.layout,
        pin_count: pins.pins.len().min(MAX_START_PINS),
        folder_count: pins.folders.len().min(MAX_FOLDERS),
        folder_app_count,
        top_level_cells,
        visible_pin_slots,
        overflow_cells: top_level_cells.saturating_sub(visible_pin_slots),
        recommended_apps: apps,
        recommended_documents: documents,
        recommended_folders: folders,
        dismissed_count: recommended.dismissed.len().min(MAX_DISMISSED),
        blocked_count: recommended.blocked.len().min(MAX_BLOCKED),
        pin_labels,
        folder_labels,
        truncated,
    }
}

#[cfg(test)]
mod search_plan_digest_tests {
    use super::*;

    fn app(id: &str, label: &str) -> AllApp {
        AllApp {
            app_id: id.into(),
            label: label.into(),
        }
    }

    #[test]
    fn search_plan_tiers_pinned_dedupe_and_sanitised_labels() {
        let apps = vec![
            app("mail", "Mail"),
            app("mailbox", "Mailbox"),
            app("notes", "Notes Mail"),
            app("gmail", "Gmail"),
            app("m-a-i-l", "M A I L"),
            app("mail", "Mail Again"),          // duplicate id
            app("", "No Id"),                   // invalid
            app("ghost", "\n\u{202e}\u{200f}"), // label sanitises away
            app("evil", "Mail\n\u{202e}spoof"),
        ];
        let pinned: BTreeSet<String> = ["mailbox".to_string()].into_iter().collect();
        let plan = plan_start_search("mail", &apps, &pinned, 10);
        let hits: Vec<(&str, StartSearchTier, bool)> = plan
            .hits
            .iter()
            .map(|h| (h.app_id.as_str(), h.tier, h.pinned))
            .collect();
        assert_eq!(
            hits,
            [
                ("mail", StartSearchTier::Exact, false),
                ("evil", StartSearchTier::Prefix, false),
                ("mailbox", StartSearchTier::Prefix, true),
                ("notes", StartSearchTier::WordPrefix, false),
                ("gmail", StartSearchTier::Substring, false),
                ("m-a-i-l", StartSearchTier::Subsequence, false),
            ]
        );
        assert_eq!(
            (plan.scanned, plan.skipped_invalid, plan.duplicates),
            (9, 2, 1)
        );
        assert!(!plan.truncated && !plan.rejected_query);
        let evil = &plan.hits[1].label;
        assert!(
            !evil.contains('\n') && !evil.contains('\u{202e}'),
            "raw hostile label echoed: {evil:?}"
        );
        // Rejected queries fail closed and are never echoed.
        for query in ["", "   ", "a\nb", &"q".repeat(500)] {
            let plan = plan_start_search(query, &apps, &pinned, 10);
            assert!(plan.rejected_query && plan.hits.is_empty() && plan.scanned == 0);
            assert!(!format!("{plan:?}").contains("qqqq"));
        }
    }

    #[test]
    fn search_plan_flood_caps_scan_and_hits() {
        let apps: Vec<AllApp> = (0..5_000)
            .map(|i| app(&format!("app{i}"), &format!("Mail {i}")))
            .collect();
        let plan = plan_start_search("mail", &apps, &BTreeSet::new(), usize::MAX);
        assert_eq!(plan.scanned, MAX_START_SEARCH_SCAN);
        assert_eq!(plan.hits.len(), MAX_START_SEARCH_HITS);
        assert!(plan.truncated);
        assert!(plan.hits.iter().all(|h| h.tier == StartSearchTier::Prefix));
        // A zero limit is honoured, not widened.
        let plan = plan_start_search("mail", &apps, &BTreeSet::new(), 0);
        assert!(plan.hits.is_empty() && plan.scanned == MAX_START_SEARCH_SCAN);
    }

    #[test]
    fn start_digest_counts_overflow_and_label_caps() {
        let mut pins = StartPins::new();
        for i in 0..30 {
            pins.pin(&format!("app{i}"), &format!("App {i}")).unwrap();
        }
        pins.group("app0", "app1").unwrap();
        let mut recommended = Recommended::new();
        recommended.record_open("app2", "App 2", RecentKind::App, 100);
        recommended.record_open("doc1", "Doc", RecentKind::Document, 100);
        recommended.record_open("dir1", "Dir", RecentKind::Folder, 100);
        recommended.dismiss("gone");
        recommended.block("never");
        let digest = start_digest(&pins, &recommended);
        assert_eq!(digest.layout, StartLayout::Balanced);
        assert_eq!(
            (
                digest.pin_count,
                digest.folder_count,
                digest.folder_app_count
            ),
            (30, 1, 2)
        );
        // 28 top-level apps + 1 folder cell; Balanced shows 18.
        assert_eq!(
            (
                digest.top_level_cells,
                digest.visible_pin_slots,
                digest.overflow_cells
            ),
            (29, 18, 11)
        );
        assert_eq!(
            (
                digest.recommended_apps,
                digest.recommended_documents,
                digest.recommended_folders,
                digest.dismissed_count,
                digest.blocked_count
            ),
            (1, 1, 1, 1, 1)
        );
        assert_eq!(digest.pin_labels.len(), MAX_START_DIGEST_LABELS);
        assert_eq!(digest.folder_labels.len(), 1);
        assert!(digest.truncated, "label cap reported, not silent");
        assert!(digest.summary().contains("30 pin(s)"));
    }
}

// ------------------------------------------------- grid paging + retention
//
// Two more pure planners for the Start surface. The grid
// pager turns the ordered pin/folder cells into one page of
// row/column coordinates a renderer (or keyboard focus
// walker) can consume without re-deriving layout; the
// retention planner decides which Recommended items a
// housekeeping pass may drop. Neither mutates its input,
// labels are sanitised/capped before they leave, and every
// scan is capped so a forged store cannot make planning
// quadratic or unbounded.

/// Most cells one grid page holds, whatever is requested.
pub const MAX_START_GRID_PAGE_CELLS: usize = 48;
/// Most expired ids one retention plan lists for the host
/// to drop; the counts stay exact past the cap.
pub const MAX_RETENTION_EXPIRE_IDS: usize = 64;
/// Longest retention age honoured, seconds (ten years);
/// larger requests clamp instead of overflowing ages.
pub const MAX_RETENTION_AGE_SECS: i64 = 10 * 365 * 24 * 3600;

/// One top-level grid cell placed on a page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartGridCellPlan {
    /// Index in the full top-level order, not just the page.
    pub index: usize,
    /// Row/column within the page, `GRID_COLUMNS` wide.
    pub row: usize,
    pub column: usize,
    pub is_folder: bool,
    /// Apps behind the cell: folder size, or 1 for an app.
    pub app_count: usize,
    /// Sanitised, capped display label (never raw text).
    pub label: String,
}

/// One page of the pinned grid plus honest accounting.
/// `page_count` is 0 for an empty grid; `page` clamps into
/// range so a stale page request after unpinning lands on
/// the last page instead of a blank one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartGridPagePlan {
    pub cells: Vec<StartGridCellPlan>,
    pub total_cells: usize,
    pub app_cells: usize,
    pub folder_cells: usize,
    pub page: usize,
    pub page_count: usize,
    pub cells_per_page: usize,
    pub rows_on_page: usize,
    pub has_previous: bool,
    pub has_next: bool,
    /// Order entries naming no pin/folder, or repeated.
    pub unresolved_cells: usize,
    /// Order entries past the documented store maxima.
    pub omitted_cells: usize,
    pub truncated: bool,
}

impl StartGridPagePlan {
    pub fn summary(&self) -> String {
        format!(
            "start grid page {}/{}: {} of {} cell(s) ({} app, {} folder){}",
            if self.page_count == 0 {
                0
            } else {
                self.page + 1
            },
            self.page_count,
            self.cells.len(),
            self.total_cells,
            self.app_cells,
            self.folder_cells,
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

/// Plan one page of the pinned grid. `cells_per_page` of 0
/// means the layout's visible pin slots; any other value
/// clamps to `1..=MAX_START_GRID_PAGE_CELLS`. Resolution
/// goes through capped lookup maps, never a rescan per
/// cell, and duplicate/unresolvable order entries are
/// counted instead of rendered twice.
pub fn plan_start_grid_page(
    pins: &StartPins,
    requested_page: usize,
    cells_per_page: usize,
) -> StartGridPagePlan {
    let cells_per_page = if cells_per_page == 0 {
        pins.layout.visible_pins()
    } else {
        cells_per_page
    }
    .clamp(1, MAX_START_GRID_PAGE_CELLS);
    let order_cap = MAX_START_PINS + MAX_FOLDERS;
    let mut truncated = pins.order.len() > order_cap
        || pins.pins.len() > MAX_START_PINS
        || pins.folders.len() > MAX_FOLDERS;
    let pin_by_id: std::collections::HashMap<&str, &StartPin> = pins
        .pins
        .iter()
        .take(MAX_START_PINS)
        .map(|p| (p.app_id.as_str(), p))
        .collect();
    let folder_by_id: std::collections::HashMap<&str, &PinFolder> = pins
        .folders
        .iter()
        .take(MAX_FOLDERS)
        .map(|f| (f.id.as_str(), f))
        .collect();

    // Resolve the whole (capped) order once, in display
    // order, so page maths uses the true cell count.
    let mut resolved: Vec<(bool, usize, String)> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut unresolved_cells = 0usize;
    for key in pins.order.iter().take(order_cap) {
        if !seen.insert(key.as_str()) {
            unresolved_cells = unresolved_cells.saturating_add(1);
            continue;
        }
        if let Some(folder_id) = key.strip_prefix("folder:") {
            match folder_by_id.get(folder_id) {
                Some(folder) => {
                    if folder.app_ids.len() > MAX_FOLDER_APPS {
                        truncated = true;
                    }
                    resolved.push((
                        true,
                        folder.app_ids.len().min(MAX_FOLDER_APPS),
                        start_label(&folder.name).unwrap_or_else(|| "Folder".to_string()),
                    ));
                }
                None => unresolved_cells = unresolved_cells.saturating_add(1),
            }
        } else {
            match pin_by_id.get(key.as_str()) {
                Some(pin) => resolved.push((
                    false,
                    1,
                    start_label(&pin.label).unwrap_or_else(|| "App".to_string()),
                )),
                None => unresolved_cells = unresolved_cells.saturating_add(1),
            }
        }
    }
    let total_cells = resolved.len();
    let folder_cells = resolved.iter().filter(|c| c.0).count();
    let page_count = total_cells.div_ceil(cells_per_page);
    let page = if page_count == 0 {
        0
    } else {
        requested_page.min(page_count - 1)
    };
    let start = page.saturating_mul(cells_per_page);
    let cells: Vec<StartGridCellPlan> = resolved
        .into_iter()
        .enumerate()
        .skip(start)
        .take(cells_per_page)
        .map(|(index, (is_folder, app_count, label))| {
            let on_page = index - start;
            StartGridCellPlan {
                index,
                row: on_page / GRID_COLUMNS,
                column: on_page % GRID_COLUMNS,
                is_folder,
                app_count,
                label,
            }
        })
        .collect();
    let rows_on_page = cells.len().div_ceil(GRID_COLUMNS);
    StartGridPagePlan {
        has_previous: page > 0,
        has_next: page + 1 < page_count,
        cells,
        total_cells,
        app_cells: total_cells - folder_cells,
        folder_cells,
        page,
        page_count,
        cells_per_page,
        rows_on_page,
        unresolved_cells,
        omitted_cells: pins.order.len().saturating_sub(order_cap),
        truncated,
    }
}

/// Retention verdict for the Recommended store: which
/// items a housekeeping pass may drop, and why. Counts are
/// exact over the scanned store; only the id list caps.
/// No labels are carried, so the plan is safe to log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecommendedRetentionPlan {
    pub scanned_items: usize,
    pub omitted_items: usize,
    pub keep_items: usize,
    pub expire_items: usize,
    /// Expire reasons, mutually exclusive, in this priority:
    /// blocked, then dismissed, then duplicate, then aged.
    pub expire_blocked: usize,
    pub expire_dismissed: usize,
    pub expire_duplicate: usize,
    pub expire_aged: usize,
    pub expire_apps: usize,
    pub expire_documents: usize,
    pub expire_folders: usize,
    /// Kept despite a future timestamp (clock skew is not
    /// a reason to prune; the score path clamps it too).
    pub future_dated_items: usize,
    /// Items the show toggles currently hide; retention
    /// alone does not expire them.
    pub hidden_by_toggle: usize,
    /// Age of the oldest scanned item, seconds, if any.
    pub oldest_age_secs: Option<i64>,
    /// Ids to drop, capped at `MAX_RETENTION_EXPIRE_IDS`.
    pub expire_ids: Vec<String>,
    pub truncated: bool,
}

impl RecommendedRetentionPlan {
    pub fn summary(&self) -> String {
        format!(
            "recommended retention: keep {}, expire {} of {} scanned \
             ({} blocked, {} dismissed, {} duplicate, {} aged){}",
            self.keep_items,
            self.expire_items,
            self.scanned_items,
            self.expire_blocked,
            self.expire_dismissed,
            self.expire_duplicate,
            self.expire_aged,
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

/// Plan Recommended retention at `now_unix`: an item
/// expires when it is blocked or dismissed (dead weight
/// the section can never show), when it repeats an earlier
/// item id, or when its last open is older than
/// `max_age_secs` (clamped to `0..=MAX_RETENTION_AGE_SECS`).
/// Future-dated items are kept and counted, never pruned
/// on a skewed clock. Planning only: the host applies it.
pub fn plan_recommended_retention(
    recommended: &Recommended,
    now_unix: i64,
    max_age_secs: i64,
) -> RecommendedRetentionPlan {
    let max_age_secs = max_age_secs.clamp(0, MAX_RETENTION_AGE_SECS);
    let mut plan = RecommendedRetentionPlan {
        scanned_items: recommended.items.len().min(MAX_RECENTS),
        omitted_items: recommended.items.len().saturating_sub(MAX_RECENTS),
        truncated: recommended.items.len() > MAX_RECENTS
            || recommended.dismissed.len() > MAX_DISMISSED
            || recommended.blocked.len() > MAX_BLOCKED,
        ..Default::default()
    };
    let mut seen: HashSet<&str> = HashSet::new();
    for item in recommended.items.iter().take(MAX_RECENTS) {
        let age = now_unix.saturating_sub(item.last_opened_unix);
        plan.oldest_age_secs = Some(match plan.oldest_age_secs {
            Some(oldest) => oldest.max(age),
            None => age,
        });
        if age < 0 {
            plan.future_dated_items = plan.future_dated_items.saturating_add(1);
        }
        let hidden = match item.kind {
            RecentKind::App => !recommended.show_recent_apps,
            RecentKind::Document | RecentKind::Folder => !recommended.show_recent_documents,
        };
        if hidden {
            plan.hidden_by_toggle = plan.hidden_by_toggle.saturating_add(1);
        }
        let duplicate = !seen.insert(item.id.as_str());
        let reason = if recommended.blocked.contains(&item.id) {
            Some(&mut plan.expire_blocked)
        } else if recommended.dismissed.contains(&item.id) {
            Some(&mut plan.expire_dismissed)
        } else if duplicate {
            Some(&mut plan.expire_duplicate)
        } else if age > max_age_secs {
            Some(&mut plan.expire_aged)
        } else {
            None
        };
        match reason {
            None => plan.keep_items = plan.keep_items.saturating_add(1),
            Some(counter) => {
                *counter = counter.saturating_add(1);
                plan.expire_items = plan.expire_items.saturating_add(1);
                match item.kind {
                    RecentKind::App => {
                        plan.expire_apps = plan.expire_apps.saturating_add(1);
                    }
                    RecentKind::Document => {
                        plan.expire_documents = plan.expire_documents.saturating_add(1);
                    }
                    RecentKind::Folder => {
                        plan.expire_folders = plan.expire_folders.saturating_add(1);
                    }
                }
                if plan.expire_ids.len() < MAX_RETENTION_EXPIRE_IDS {
                    if let Some(id) = clean_id(&item.id) {
                        plan.expire_ids.push(id);
                    }
                } else {
                    plan.truncated = true;
                }
            }
        }
    }
    plan
}

#[cfg(test)]
mod grid_page_retention_tests {
    use super::*;

    #[test]
    fn grid_page_places_cells_and_clamps_page() {
        let mut pins = StartPins::new();
        for i in 0..20 {
            pins.pin(&format!("app{i}"), &format!("App {i}")).unwrap();
        }
        pins.group("app0", "app1").unwrap();
        // 18 top-level apps + 1 folder = 19 cells; Balanced
        // shows 18, so page 0 is full and page 1 has one.
        let page0 = plan_start_grid_page(&pins, 0, 0);
        assert_eq!(
            (page0.total_cells, page0.app_cells, page0.folder_cells),
            (19, 18, 1)
        );
        assert_eq!((page0.page_count, page0.cells.len()), (2, 18));
        assert!(page0.has_next && !page0.has_previous);
        assert_eq!(page0.cells[0].row, 0);
        assert_eq!(page0.cells[GRID_COLUMNS].row, 1);
        let folder = page0.cells.iter().find(|c| c.is_folder).unwrap();
        assert_eq!(folder.app_count, 2);
        // A stale page request clamps to the last page.
        let last = plan_start_grid_page(&pins, usize::MAX, 0);
        assert_eq!((last.page, last.cells.len()), (1, 1));
        assert!(last.has_previous && !last.has_next);
        assert_eq!(last.cells[0].index, 18);
        // Explicit page size clamps to the cap.
        let wide = plan_start_grid_page(&pins, 0, usize::MAX);
        assert_eq!(wide.cells_per_page, MAX_START_GRID_PAGE_CELLS);
        assert_eq!(wide.page_count, 1);
        // Empty grid: no pages, no panic.
        let empty = plan_start_grid_page(&StartPins::new(), 3, 0);
        assert_eq!((empty.page_count, empty.page, empty.total_cells), (0, 0, 0));
        assert!(empty.summary().contains("0/0"));
    }

    #[test]
    fn grid_page_forged_order_is_bounded_and_counted() {
        let mut pins = StartPins::new();
        pins.pin("real", "Real").unwrap();
        // Forge an order far past the store maxima, with a
        // duplicate and unresolvable entries mixed in.
        pins.order = (0..5_000).map(|i| format!("ghost{i}")).collect();
        pins.order[0] = "real".into();
        pins.order[1] = "real".into();
        pins.order[2] = "folder:nope".into();
        let plan = plan_start_grid_page(&pins, 0, 0);
        assert_eq!(plan.total_cells, 1);
        assert_eq!(plan.unresolved_cells, MAX_START_PINS + MAX_FOLDERS - 1);
        assert_eq!(plan.omitted_cells, 5_000 - (MAX_START_PINS + MAX_FOLDERS));
        assert!(plan.truncated);
    }

    #[test]
    fn retention_expires_by_reason_and_keeps_future() {
        let now = 10_000_000i64;
        let mut rec = Recommended::new();
        rec.record_open("fresh", "Fresh", RecentKind::App, now - 60);
        rec.record_open("stale-doc", "Old", RecentKind::Document, now - 90_000);
        rec.record_open("blocked-app", "B", RecentKind::App, now - 60);
        rec.block("blocked-app");
        rec.record_open("dismissed-dir", "D", RecentKind::Folder, now - 60);
        rec.dismiss("dismissed-dir");
        rec.record_open("skewed", "S", RecentKind::App, now + 3_600);
        let plan = plan_recommended_retention(&rec, now, 86_400);
        assert_eq!((plan.scanned_items, plan.keep_items), (5, 2));
        assert_eq!(plan.expire_items, 3);
        assert_eq!(
            (
                plan.expire_blocked,
                plan.expire_dismissed,
                plan.expire_aged,
                plan.expire_duplicate
            ),
            (1, 1, 1, 0)
        );
        assert_eq!(
            (plan.expire_apps, plan.expire_documents, plan.expire_folders),
            (1, 1, 1)
        );
        assert_eq!(plan.future_dated_items, 1);
        assert_eq!(plan.oldest_age_secs, Some(90_000));
        assert_eq!(plan.expire_ids.len(), 3);
        assert!(!plan.expire_ids.iter().any(|id| id == "fresh"));
        assert!(plan.summary().contains("expire 3 of 5"));
        // A huge age request clamps; nothing ages out.
        let keep_all = plan_recommended_retention(&rec, now, i64::MAX);
        assert_eq!(keep_all.expire_aged, 0);
    }

    #[test]
    fn retention_forged_store_caps_and_never_echoes_labels() {
        let marker = format!("label-{}", "m".repeat(40));
        let mut rec = Recommended::new();
        rec.items = (0..MAX_RECENTS + 50)
            .map(|i| RecentItem {
                // Every other row repeats the first id.
                id: if i % 2 == 0 {
                    "same".into()
                } else {
                    format!("item{i}")
                },
                label: marker.clone(),
                kind: RecentKind::App,
                last_opened_unix: 0,
                opens: 1,
            })
            .collect();
        let plan = plan_recommended_retention(&rec, 1_000, 10);
        assert_eq!(plan.scanned_items, MAX_RECENTS);
        assert_eq!(plan.omitted_items, 50);
        assert!(plan.expire_duplicate > 0);
        assert!(plan.expire_ids.len() <= MAX_RETENTION_EXPIRE_IDS);
        assert!(plan.truncated);
        assert!(!format!("{plan:?}").contains(&marker));
        assert!(!plan.summary().contains(&marker));
    }
}
