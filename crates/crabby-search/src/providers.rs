//! Providers: apps, files, settings, actions, calculator,
//! clipboard. Each declares its honest [`SourceStatus`]:
//!
//! - Files can be a **live scan** of a bounded home subset
//!   (real names/sizes/mtimes) or a labelled demo fixture.
//! - Suite apps/settings/actions are **catalogs**: the entries
//!   are real Crabby suite destinations; executing returns a
//!   validated host plan the overlay spawns/opens (sibling or
//!   PATH binary, crabby-shell settings page, system argv
//!   chains), reporting honestly when nothing is installed. OS
//!   installed apps are enumerated read-only beside the
//!   catalog (`crate::installed_apps`) and launched by the host.
//! - Calculator is fully real (own evaluator, copy works).
//! - Clipboard reads the real Crabby Clipboard store
//!   (canonical default or `--clipboard-store`, see
//!   `crate::store_paths`), refreshing when the store file
//!   changes; opted out / no usable base, it is honestly
//!   not wired. Demo/injected entries are labelled as
//!   such. Sensitive-looking entries are excluded at the
//!   provider boundary and never become search items.
//! - Saved searches (`crate::saved_searches`) read the
//!   saved-searches store (canonical default or
//!   `--saved-searches`), refreshing when it changes;
//!   opted out / no usable base they are honestly not
//!   wired, and demo mode uses a labelled fixture.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::calc;
use crate::model::{
    human_size, relative_time, Category, ItemAction, Preview, Provider, SearchItem, SourceStatus,
};
use crate::unit_convert;

fn item(
    id: String,
    title: &str,
    subtitle: String,
    category: Category,
    keywords: &[&str],
    provider: &str,
    status: SourceStatus,
    action: ItemAction,
    preview: Preview,
) -> SearchItem {
    SearchItem {
        id,
        title: title.to_string(),
        subtitle,
        category,
        keywords: keywords.iter().map(|s| s.to_string()).collect(),
        provider: provider.to_string(),
        status,
        action,
        preview,
        sensitive: false,
        rank_hint: None,
    }
}

fn preview(heading: &str, body: &[&str], meta: &[(&str, String)]) -> Preview {
    Preview {
        heading: heading.to_string(),
        body: body.iter().map(|s| s.to_string()).collect(),
        meta: meta
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    }
}

// ---------- apps (catalog) ----------

pub struct AppsProvider;

const APPS: &[(&str, &str, &str, &[&str])] = &[
    (
        "files",
        "CrabbyFiles",
        "File explorer",
        &["explorer", "folders", "finder"],
    ),
    (
        "terminal",
        "Crabby Terminal",
        "Shell and command line",
        &["shell", "console", "cli", "prompt"],
    ),
    (
        "text-editor",
        "Crabby Text Editor",
        "Plain-text editing",
        &["notepad", "edit", "write"],
    ),
    (
        "calculator",
        "Crabby Calculator",
        "Standard, scientific, converter",
        &["math", "calc", "convert"],
    ),
    (
        "clipboard",
        "Crabby Clipboard",
        "Clipboard history with masking",
        &["copy", "paste", "history"],
    ),
    ("notes", "Crabby Notes", "Quick notes", &["memo", "jot"]),
    (
        "calendar",
        "Crabby Calendar",
        "Events and reminders",
        &["schedule", "agenda"],
    ),
    (
        "clock",
        "Crabby Clock",
        "World clock, timers, alarms",
        &["timer", "alarm", "stopwatch"],
    ),
    (
        "paint",
        "Crabby Paint",
        "Draw and annotate",
        &["draw", "image", "sketch"],
    ),
    (
        "image-viewer",
        "Crabby Image Viewer",
        "Photos and pictures",
        &["photo", "picture", "gallery"],
    ),
    (
        "media",
        "Crabby Media",
        "Music and video player",
        &["music", "video", "player"],
    ),
    (
        "browser",
        "Crabby Browser",
        "Web browser",
        &["web", "internet"],
    ),
    ("mail", "Crabby Mail", "Email", &["email", "inbox"]),
    ("pdf", "Crabby PDF", "PDF reader", &["document", "reader"]),
    (
        "archive",
        "Crabby Archive",
        "Zip and archive manager",
        &["zip", "compress", "extract"],
    ),
    (
        "backup",
        "Crabby Backup",
        "Backups and restore points",
        &["restore", "snapshot"],
    ),
    (
        "task-manager",
        "Crabby Task Manager",
        "Processes and performance",
        &["processes", "cpu", "memory"],
    ),
    (
        "store",
        "Crabby Store",
        "Apps and updates",
        &["install", "download", "updates"],
    ),
    (
        "security",
        "Crabby Security",
        "Protection centre",
        &["antivirus", "firewall", "privacy"],
    ),
    (
        "shell",
        "Crabby Shell",
        "Launcher, taskbar and desktop",
        &["desktop", "launcher", "taskbar"],
    ),
];

impl Provider for AppsProvider {
    fn id(&self) -> &'static str {
        "apps"
    }
    fn label(&self) -> &'static str {
        "Apps"
    }
    fn category(&self) -> Category {
        Category::App
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Catalog
    }
    fn note(&self) -> String {
        "Crabby suite catalog; Enter launches the sibling/PATH crabby-<app> binary (OS installed apps are enumerated separately)".into()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        APPS.iter()
            .map(|(id, name, desc, kw)| {
                item(
                    format!("apps:{id}"),
                    name,
                    desc.to_string(),
                    Category::App,
                    kw,
                    "Apps",
                    SourceStatus::Catalog,
                    ItemAction::LaunchApp(id.to_string()),
                    preview(
                        name,
                        &[desc, "Enter launches this app (sibling binary next to crabby-search, else PATH); if it is not installed the overlay says so."],
                        &[("Category", "App".into()), ("Source", "Catalog only".into()), ("Binary", format!("crabby-{id}"))],
                    ),
                )
            })
            .collect()
    }
}

// ---------- settings (catalog) ----------

pub struct SettingsProvider;

impl Provider for SettingsProvider {
    fn id(&self) -> &'static str {
        "settings"
    }
    fn label(&self) -> &'static str {
        "Settings"
    }
    fn category(&self) -> Category {
        Category::Setting
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Catalog
    }
    fn note(&self) -> String {
        "All 59 Shell Settings core pages; Enter opens the exact page".into()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        crate::settings_catalog::SETTINGS_PAGES
            .iter()
            .map(|page| {
                // Shell's keyword string stays ONE keyword field:
                // split into single words, an exact keyword hit
                // ("terminal" on Default apps) would outrank the
                // app whose title the user typed. As one field
                // every word still matches (word-prefix), at
                // keyword weight below a title match.
                let mut keywords: Vec<&str> = vec![page.keywords];
                keywords.extend(page.alias_keywords.iter().copied());
                let mut meta = vec![
                    ("Category", "Setting".into()),
                    ("Source", "Catalog only".into()),
                    ("Bundle", page.bundle.into()),
                    ("Backend", page.backend.short().into()),
                    ("Deep link", format!("crabby-settings://{}", page.id)),
                ];
                if let Some(sibling) = page.sibling {
                    meta.push(("Sibling program", sibling.into()));
                }
                item(
                    format!("settings:{}", page.id),
                    page.title,
                    format!(
                        "Settings \u{b7} {} \u{b7} {}",
                        page.bundle,
                        page.backend.short()
                    ),
                    Category::Setting,
                    &keywords,
                    "Settings",
                    SourceStatus::Catalog,
                    ItemAction::OpenSetting(page.id.to_string()),
                    preview(
                        page.title,
                        &[&format!(
                            "{} page. Backend: {}. Enter opens it in Crabby Shell Settings.",
                            page.bundle,
                            page.backend.label()
                        )],
                        &meta,
                    ),
                )
            })
            .collect()
    }
}

// ---------- actions ----------

pub struct ActionsProvider;

const ACTIONS: &[(&str, &str, &str, &[&str], bool)] = &[
    // (id, title, subtitle, keywords, wired-inside-overlay)
    (
        "theme-light",
        "Switch to Light theme",
        "Action · applies immediately",
        &["appearance", "bright"],
        true,
    ),
    (
        "theme-dark",
        "Switch to Dark theme",
        "Action · applies immediately",
        &["appearance", "night"],
        true,
    ),
    (
        "theme-glass",
        "Switch to Glass theme",
        "Action · applies immediately",
        &["appearance", "translucent"],
        true,
    ),
    (
        "clear-recents",
        "Clear search recents",
        "Action · undoable",
        &["history", "frequents", "reset"],
        true,
    ),
    (
        "lock-screen",
        "Lock screen",
        "Action · host backend",
        &["lock", "sign out"],
        true,
    ),
    (
        "sleep",
        "Sleep",
        "Action · host backend",
        &["suspend", "power"],
        true,
    ),
    (
        "restart",
        "Restart",
        "Action · host backend",
        &["reboot", "power"],
        true,
    ),
    (
        "shut-down",
        "Shut down",
        "Action · host backend",
        &["power off"],
        true,
    ),
    (
        "empty-trash",
        "Empty trash",
        "Action · host backend",
        &["recycle bin", "delete"],
        true,
    ),
    (
        "screenshot",
        "Take a screenshot",
        "Action · host backend",
        &["capture", "snip"],
        true,
    ),
    (
        "new-folder",
        "New folder in CrabbyFiles",
        "Action · host backend",
        &["create", "directory"],
        true,
    ),
    (
        "open-terminal-here",
        "Open terminal in home folder",
        "Action · host backend",
        &["shell", "console"],
        true,
    ),
];

impl Provider for ActionsProvider {
    fn id(&self) -> &'static str {
        "actions"
    }
    fn label(&self) -> &'static str {
        "Actions"
    }
    fn category(&self) -> Category {
        Category::Action
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Catalog
    }
    fn note(&self) -> String {
        "Theme/clear-recents run in the overlay; system actions run via the host backend (loginctl/systemctl, confirmed when destructive)".into()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        ACTIONS.iter()
            .map(|(id, name, desc, kw, wired)| {
                let body = if *wired {
                    "This action runs inside the overlay right away."
                } else {
                    "Enter runs this via the host backend (allowlisted argv chain); a missing tool is reported, never faked."
                };
                item(
                    format!("actions:{id}"),
                    name,
                    desc.to_string(),
                    Category::Action,
                    kw,
                    "Actions",
                    if *wired { SourceStatus::Live } else { SourceStatus::Catalog },
                    ItemAction::RunAction(id.to_string()),
                    preview(
                        name,
                        &[body],
                        &[
                            ("Category", "Action".into()),
                            ("Source", if *wired { "Works now".into() } else { "Catalog only".into() }),
                        ],
                    ),
                )
            })
            .collect()
    }
}

// ---------- calculator (real) ----------

pub struct CalculatorProvider;

impl Provider for CalculatorProvider {
    fn id(&self) -> &'static str {
        "calculator"
    }
    fn label(&self) -> &'static str {
        "Calculator"
    }
    fn category(&self) -> Category {
        Category::Calculator
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Live
    }
    fn note(&self) -> String {
        "Real evaluator; Enter copies the result".into()
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        if !calc::looks_like_math(query) {
            return Vec::new();
        }
        calculator_item(query).into_iter().collect()
    }
}

pub fn calculator_item(query: &str) -> Option<SearchItem> {
    let value = calc::evaluate(query)?;
    let result = calc::format_result(value);
    let expr = query.trim().trim_start_matches('=').trim().to_string();
    Some(item(
        format!("calculator:{expr}"),
        &format!("{expr} = {result}"),
        "Calculator · Enter copies the result".into(),
        Category::Calculator,
        &["math", "equals"],
        "Calculator",
        SourceStatus::Live,
        ItemAction::CopyText(result.clone()),
        preview(
            &result,
            &[&format!("{expr} = {result}"), "Enter copies the result to the clipboard. Open Crabby Calculator for units, history and scientific mode."],
            &[("Category", "Calculator".into()), ("Source", "Live".into())],
        ),
    ))
}

/// Rebuild a calculator item from its id (agent execute path).
pub fn calculator_item_from_id(id: &str) -> Option<SearchItem> {
    id.strip_prefix("calculator:").and_then(calculator_item)
}

// ---------- unit conversion (real) ----------

/// Quick-answer provider for `5 km in miles` style queries
/// (see [`crate::unit_convert`]). Same Calculator category and
/// copy-on-Enter contract as arithmetic; currency and
/// cross-dimension queries never produce an item, so ordinary
/// search is never hijacked by a fabricated rate.
pub struct UnitConversionProvider;

impl Provider for UnitConversionProvider {
    fn id(&self) -> &'static str {
        "unit-convert"
    }
    fn label(&self) -> &'static str {
        "Unit Conversion"
    }
    fn category(&self) -> Category {
        Category::Calculator
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Live
    }
    fn note(&self) -> String {
        "Real converter (no currency: rates need a live source); Enter copies the answer".into()
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        conversion_item(query).into_iter().collect()
    }
}

pub fn conversion_item(query: &str) -> Option<SearchItem> {
    let conv = unit_convert::parse_conversion(query)?;
    let answer = conv.answer_line();
    let copy = conv.copy_text();
    let mut body = vec![conv.answer_long(), conv.factor_line()];
    if let Some(inv) = conv.inverse() {
        body.push(format!("Inverse: {}", inv.answer_line()));
    }
    let related = conv.related(4);
    if !related.is_empty() {
        body.push(format!(
            "Also: {}",
            related
                .iter()
                .map(|r| r.copy_text())
                .collect::<Vec<_>>()
                .join(" · ")
        ));
    }
    body.push(
        "Enter copies the answer with its unit. Open Crabby Calculator for the full converter."
            .into(),
    );
    let body_refs: Vec<&str> = body.iter().map(|b| b.as_str()).collect();
    let mut it = item(
        format!("convert:{}", query.trim()),
        &answer,
        "Unit conversion · Enter copies the answer".into(),
        Category::Calculator,
        &["convert", "units", conv.from.name, conv.to.name],
        "Unit Conversion",
        SourceStatus::Live,
        ItemAction::CopyText(copy.clone()),
        preview(
            &copy,
            &body_refs,
            &[
                ("Category", "Calculator".into()),
                ("Source", "Live".into()),
                ("Dimension", conv.from.dimension.label().into()),
            ],
        ),
    );
    // A fully-parsed conversion is an exact quick answer: rank
    // it with arithmetic, above fuzzy file/app matches. The
    // engine clamps hints, so this cannot overflow scoring.
    it.rank_hint = Some(2_900);
    Some(it)
}

/// Rebuild a conversion item from its id (agent execute path).
pub fn conversion_item_from_id(id: &str) -> Option<SearchItem> {
    id.strip_prefix("convert:").and_then(conversion_item)
}

// ---------- clipboard (real store / demo / injected) ----------

/// One non-sensitive clipboard entry in the current
/// snapshot. Sensitive entries never enter a snapshot (the
/// initial load or any refresh), so no `SearchItem` field
/// (title, subtitle, keywords, preview, action, id) can
/// carry a secret, and a query equal to a secret substring
/// matches nothing: there is no match oracle. Deliberately
/// no `Debug` derive: entry text must not reach logs
/// through formatting.
/// Per-entry size cap (bytes): an oversized entry is
/// excluded whole, never truncated into a different copy
/// payload, and never scanned/cloned into a snapshot.
pub const MAX_CLIPBOARD_ENTRY_BYTES: usize = 262_144;
/// Entries examined per snapshot build, accepted or not: a
/// store flooded with sensitive/oversized entries must not
/// make startup scan it whole.
pub const MAX_CLIPBOARD_SNAPSHOT_SCAN: usize = 5_000;

struct ClipboardEntrySnapshot {
    id: u64,
    text: String,
    title: String,
    /// `title` folded once when the snapshot is built:
    /// titles are at most 91 chars and a snapshot holds at
    /// most MAX_CLIPBOARD_SNAPSHOT entries, while scoring
    /// used to re-fold every scanned entry's title on
    /// every keystroke. A store refresh rebuilds the whole
    /// snapshot, so this can never go stale against
    /// `title`.
    title_prepared: crate::model::PreparedField,
    kind: crabby_clipboard::EntryKind,
    pinned: bool,
    created_unix: Option<i64>,
    source_label: Option<&'static str>,
}

/// Defence in depth at the provider boundary: the store
/// never persists sensitive entries and drops them on load,
/// but a hand-built history or injected strings bypass that,
/// so re-check with the real detector plus the local shapes.
fn clipboard_entry_is_sensitive(entry: &crabby_clipboard::Entry) -> bool {
    entry.sensitive
        || crabby_clipboard::looks_sensitive(&entry.text)
        || looks_sensitive(&entry.text)
}

fn snapshot_entry(entry: &crabby_clipboard::Entry) -> Option<ClipboardEntrySnapshot> {
    // Size first: do not scan or clone an oversized entry
    // even to decide whether it is sensitive.
    if entry.text.len() > MAX_CLIPBOARD_ENTRY_BYTES || clipboard_entry_is_sensitive(entry) {
        return None;
    }
    let title = entry.preview();
    Some(ClipboardEntrySnapshot {
        id: entry.id,
        text: entry.text.clone(),
        title_prepared: crate::model::PreparedField::new(&title),
        title,
        kind: entry.kind,
        pinned: entry.pinned,
        created_unix: Some(entry.created_unix),
        source_label: Some(entry.source.label()),
    })
}

/// Mutable provider state behind a `RefCell`: the
/// [`Provider`] trait is `&self`, and a store-backed
/// provider refreshes its snapshot when the store file
/// changes (see [`ClipboardProvider::from_store`]).
/// `RefCell` is `Send` (the trait bound) but not `Sync`;
/// the overlay/agent host owns the provider on one thread,
/// like every other provider.
struct ClipboardState {
    entries: Vec<ClipboardEntrySnapshot>,
    status: SourceStatus,
    note: String,
    now_unix: i64,
    /// A store load has succeeded at least once, so a later
    /// unreadable store keeps the last good snapshot instead
    /// of dropping to not-wired.
    store_loaded: bool,
    /// Successful store reloads after construction.
    refreshes: usize,
    /// Store load attempts, initial load included. A stamp
    /// is recorded per attempt, so an unchanged unreadable
    /// store is not re-read on every keystroke.
    load_attempts: usize,
}

/// Identity of one store file at one moment, for change
/// detection without reading it: length + modification
/// time, plus the filesystem identity where the platform
/// exposes one, so an atomic-rename save that lands with
/// the same length and timestamp still counts as a change.
#[derive(Clone, Copy, PartialEq, Eq)]
struct StoreFileStamp {
    len: u64,
    modified: Option<SystemTime>,
    identity: u128,
}

fn store_file_stamp(path: &Path) -> Option<StoreFileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        ((meta.dev() as u128) << 64) | meta.ino() as u128
    };
    #[cfg(windows)]
    let identity = {
        use std::os::windows::fs::MetadataExt;
        meta.creation_time() as u128
    };
    #[cfg(not(any(unix, windows)))]
    let identity = 0u128;
    Some(StoreFileStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        identity,
    })
}

/// What a store-backed provider watches: the primary store
/// and its last-good backup (the loader recovers from the
/// backup, so a backup-only change is a real change), and
/// the stamps of the last load attempt.
struct ClipboardStoreWatch {
    path: PathBuf,
    stamps: RefCell<(Option<StoreFileStamp>, Option<StoreFileStamp>)>,
}

impl ClipboardStoreWatch {
    fn current_stamps(&self) -> (Option<StoreFileStamp>, Option<StoreFileStamp>) {
        (
            store_file_stamp(&self.path),
            store_file_stamp(&crabby_clipboard::backup_path(&self.path)),
        )
    }
}

pub struct ClipboardProvider {
    state: RefCell<ClipboardState>,
    /// `Some` only for [`ClipboardProvider::from_store`]:
    /// demo/injected/history snapshots are fixed by
    /// construction and never refresh.
    store: Option<ClipboardStoreWatch>,
}

/// Snapshot cap: a hostile or corrupted store must not make
/// the overlay clone an unbounded history at startup.
pub const MAX_CLIPBOARD_SNAPSHOT: usize = 1_000;
/// Total text bytes held in one snapshot: the per-entry
/// cap times the entry cap would otherwise clone ~250 MiB
/// of clipboard text into memory.
pub const MAX_CLIPBOARD_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
/// Bytes examined (sensitive/oversized included) per
/// snapshot build: the accepted-bytes cap alone let a
/// store of max-size sensitive entries multiply the
/// multi-pass detector scan far past it, because
/// rejected entries never advanced any budget.
pub const MAX_CLIPBOARD_EXAMINED_BYTES: usize = 32 * 1024 * 1024;
/// Body-match scan cap per entry (chars): title/keyword
/// fuzzy still applies past it.
const CLIPBOARD_BODY_SCAN_CHARS: usize = 65_536;

impl ClipboardProvider {
    fn from_snapshot(
        entries: Vec<ClipboardEntrySnapshot>,
        status: SourceStatus,
        note: String,
        now_unix: i64,
    ) -> Self {
        Self {
            state: RefCell::new(ClipboardState {
                entries,
                status,
                note,
                now_unix,
                store_loaded: false,
                refreshes: 0,
                load_attempts: 0,
            }),
            store: None,
        }
    }

    /// Successful store reloads since construction (0 for
    /// demo/injected/history providers, which never
    /// refresh). Hosts can surface this as a freshness
    /// diagnostic; it carries no entry data.
    pub fn refresh_count(&self) -> usize {
        self.state.borrow().refreshes
    }

    /// Sanitise plain strings (demo/injected) through the
    /// same boundary as real entries. Returns the snapshot
    /// plus how many strings were hidden as sensitive.
    fn sanitise_strings(
        texts: Vec<String>,
        source_label: Option<&'static str>,
    ) -> (Vec<ClipboardEntrySnapshot>, usize, usize) {
        let mut hidden = 0;
        let mut oversized = 0;
        let mut entries = Vec::new();
        let mut total_bytes = 0usize;
        let mut examined_bytes = 0usize;
        // Scan past the snapshot cap like the store path:
        // sensitive/oversized strings must not crowd out
        // valid entries behind them.
        for (i, text) in texts
            .into_iter()
            .take(MAX_CLIPBOARD_SNAPSHOT_SCAN)
            .enumerate()
        {
            if entries.len() >= MAX_CLIPBOARD_SNAPSHOT {
                break;
            }
            examined_bytes = examined_bytes.saturating_add(text.len());
            if examined_bytes > MAX_CLIPBOARD_EXAMINED_BYTES {
                oversized += 1;
                break;
            }
            if total_bytes.saturating_add(text.len()) > MAX_CLIPBOARD_SNAPSHOT_BYTES {
                oversized += 1;
                continue;
            }
            if text.len() > MAX_CLIPBOARD_ENTRY_BYTES {
                oversized += 1;
                continue;
            }
            let entry = crabby_clipboard::Entry {
                id: i as u64,
                kind: crabby_clipboard::classify(&text),
                text,
                pinned: false,
                created_unix: 0,
                source: crabby_clipboard::Source::Demo,
                sensitive: false,
                copy_count: 0,
            };
            match snapshot_entry(&entry) {
                Some(mut snap) => {
                    snap.created_unix = None;
                    snap.source_label = source_label;
                    total_bytes += snap.text.len();
                    entries.push(snap);
                }
                None => hidden += 1,
            }
        }
        (entries, hidden, oversized)
    }

    pub fn demo() -> Self {
        let (entries, hidden, oversized) = Self::sanitise_strings(
            vec![
                "https://crabbyfiles.com/download".into(),
                "cargo test --manifest-path crates/crabby-search/Cargo.toml".into(),
                "Meeting notes: ship the search overlay, then wire the shell hotkey.".into(),
                "#f06423".into(),
                "Quarterly report draft - final numbers pending review".into(),
            ],
            Some("Demo"),
        );
        let mut note = "Demo entries; not your real clipboard".to_string();
        if hidden > 0 {
            note.push_str(&format!(" · {hidden} sensitive entries hidden"));
        }
        if oversized > 0 {
            note.push_str(&format!(" · {oversized} oversized entries hidden"));
        }
        Self::from_snapshot(entries, SourceStatus::Demo, note, 0)
    }

    pub fn not_wired() -> Self {
        Self::from_snapshot(
            Vec::new(),
            SourceStatus::NotWired,
            "Not wired to a Crabby Clipboard store; no entries shown \
             (opted out, or no per-user data directory; pass \
             --clipboard-store PATH)"
                .into(),
            0,
        )
    }

    pub fn injected(entries: Vec<String>) -> Self {
        let (entries, hidden, oversized) = Self::sanitise_strings(entries, None);
        let mut note = format!(
            "Entries supplied by the host app · {} entries",
            entries.len()
        );
        if hidden > 0 {
            note.push_str(&format!(" · {hidden} sensitive entries hidden"));
        }
        if oversized > 0 {
            note.push_str(&format!(" · {oversized} oversized entries hidden"));
        }
        Self::from_snapshot(entries, SourceStatus::Live, note, 0)
    }

    /// Snapshot a loaded Crabby Clipboard history. Store
    /// order (newest first, as the model maintains it) is
    /// preserved; sensitive entries are excluded entirely.
    /// A fixed snapshot: it does not refresh (use
    /// [`ClipboardProvider::from_store`] for a live store).
    pub fn from_history(history: crabby_clipboard::History, now_unix: i64) -> Self {
        let (entries, note) = Self::snapshot_history(&history, 0, 0, 0, false, false);
        Self::from_snapshot(entries, SourceStatus::Live, note, now_unix)
    }

    /// Build a snapshot + honest note from a loaded history.
    /// `store_backed` distinguishes a live store (refreshes
    /// when the file changes) from a host-supplied snapshot;
    /// `recovered_from_backup` is surfaced, never hidden:
    /// the primary store could not be read and these entries
    /// came from its last-good backup copy.
    fn snapshot_history(
        history: &crabby_clipboard::History,
        skipped: usize,
        sensitive_dropped: usize,
        duplicates_dropped: usize,
        store_backed: bool,
        recovered_from_backup: bool,
    ) -> (Vec<ClipboardEntrySnapshot>, String) {
        // Count sensitive entries actually examined; entries
        // past the snapshot cap are neither shown nor counted
        // as hidden-sensitive.
        let mut entries: Vec<ClipboardEntrySnapshot> = Vec::new();
        let mut hidden = sensitive_dropped;
        let mut oversized = 0usize;
        let mut total_bytes = 0usize;
        let mut examined_bytes = 0usize;
        // Bounded scan as well as bounded snapshot: entries
        // past the scan cap are neither shown nor counted.
        for entry in history.entries.iter().take(MAX_CLIPBOARD_SNAPSHOT_SCAN) {
            if entries.len() >= MAX_CLIPBOARD_SNAPSHOT {
                break;
            }
            examined_bytes = examined_bytes.saturating_add(entry.text.len());
            if examined_bytes > MAX_CLIPBOARD_EXAMINED_BYTES {
                oversized += 1;
                break;
            }
            if entry.text.len() > MAX_CLIPBOARD_ENTRY_BYTES
                || total_bytes.saturating_add(entry.text.len()) > MAX_CLIPBOARD_SNAPSHOT_BYTES
            {
                oversized += 1;
                continue;
            }
            match snapshot_entry(entry) {
                Some(snap) => {
                    total_bytes += snap.text.len();
                    entries.push(snap);
                }
                None => hidden += 1,
            }
        }
        let mut note = if store_backed {
            format!(
                "Live Crabby Clipboard store · {} entries · refreshes when the store changes",
                entries.len()
            )
        } else {
            format!(
                "Crabby Clipboard snapshot · {} entries · supplied by the host",
                entries.len()
            )
        };
        if recovered_from_backup {
            note.push_str(" · recovered from the backup copy (primary store unreadable)");
        }
        if hidden > 0 {
            note.push_str(&format!(" · {hidden} sensitive entries hidden"));
        }
        if oversized > 0 {
            note.push_str(&format!(" · {oversized} oversized entries hidden"));
        }
        if skipped > 0 {
            note.push_str(&format!(" · {skipped} corrupt lines skipped"));
        }
        if duplicates_dropped > 0 {
            note.push_str(&format!(" · {duplicates_dropped} duplicates dropped"));
        }
        (entries, note)
    }

    /// Wire the provider to a Crabby Clipboard store file,
    /// read-only. Never saves: rewriting would drop corrupt
    /// lines and race the Clipboard app.
    ///
    /// The snapshot refreshes when the store (or its
    /// last-good backup, which the loader recovers from)
    /// changes on disk: the stamps are checked on every
    /// `items`/`note`/`status` call, so entries copied
    /// after the overlay started appear without a restart,
    /// and entries removed from the store stop showing.
    /// Transitions are honest in the note: a store that
    /// appears after startup goes live; a store deleted
    /// after loading clears its entries (deleted history
    /// must not linger in search); a store that becomes
    /// unreadable keeps the last good snapshot, labelled as
    /// such, until a readable store replaces it. A missing
    /// store is live-but-empty; a store that has never been
    /// readable is not-wired with no entries. Notes carry
    /// counts only — never entry text, raw errors, or paths.
    pub fn from_store(path: &Path, now_unix: i64) -> Self {
        let watch = ClipboardStoreWatch {
            path: path.to_path_buf(),
            stamps: RefCell::new((None, None)),
        };
        let stamps = watch.current_stamps();
        *watch.stamps.borrow_mut() = stamps;
        let mut provider = Self::from_snapshot(
            Vec::new(),
            SourceStatus::Live,
            "Crabby Clipboard store not found; no entries shown".into(),
            now_unix,
        );
        provider.store = Some(watch);
        if stamps != (None, None) {
            provider.load_store(false);
        }
        provider
    }

    /// One store load attempt against the current files.
    /// `refresh` distinguishes a reload (counted, and an
    /// unreadable store keeps the last good snapshot) from
    /// the initial load. Callers record the stamps first,
    /// so a file that changes again mid-load is picked up
    /// by the next check instead of being lost.
    fn load_store(&self, refresh: bool) {
        let Some(watch) = &self.store else { return };
        let result = crabby_clipboard::load_history_with_report(&watch.path);
        let mut state = self.state.borrow_mut();
        state.load_attempts += 1;
        match result {
            Ok(report) => {
                let (entries, note) = Self::snapshot_history(
                    &report.history,
                    report.skipped_total,
                    report.sensitive_dropped,
                    report.duplicates_dropped,
                    true,
                    report.recovered_from_backup,
                );
                state.entries = entries;
                state.status = SourceStatus::Live;
                state.note = note;
                state.store_loaded = true;
                if refresh {
                    state.refreshes += 1;
                }
                // Relative-time labels must not freeze at
                // construction once the store is live.
                state.now_unix = state.now_unix.max(crate::now_unix());
            }
            Err(_) => {
                if state.store_loaded {
                    // Keep serving the last good snapshot,
                    // labelled; the recorded stamp stops a
                    // re-read loop until the file changes.
                    if !state.note.contains("refresh failed") {
                        state
                            .note
                            .push_str(" · refresh failed; showing last loaded entries");
                    }
                } else {
                    state.entries = Vec::new();
                    state.status = SourceStatus::NotWired;
                    state.note =
                        "Crabby Clipboard store could not be read; no entries shown".into();
                }
            }
        }
    }

    /// Reload the snapshot if the store or its backup
    /// changed since the last load attempt. Cheap when
    /// unchanged: two `stat`s, no read. No-op for
    /// demo/injected/history providers.
    fn refresh_if_changed(&self) {
        let Some(watch) = &self.store else { return };
        let current = watch.current_stamps();
        if current == *watch.stamps.borrow() {
            return;
        }
        *watch.stamps.borrow_mut() = current;
        if current == (None, None) {
            // Store and backup both gone. Clear rather than
            // keep showing history the user deleted; a store
            // that reappears reloads on the next check.
            let mut state = self.state.borrow_mut();
            let had_entries = !state.entries.is_empty() || state.store_loaded;
            state.entries = Vec::new();
            state.status = SourceStatus::Live;
            state.store_loaded = false;
            state.refreshes += 1;
            state.note = if had_entries {
                "Crabby Clipboard store removed; entries cleared".into()
            } else {
                "Crabby Clipboard store not found; no entries shown".into()
            };
            return;
        }
        self.load_store(true);
    }
}

/// Preview body cap: a 256 KiB entry must not be cloned
/// whole into every result's preview (the copy action still
/// carries the full text).
const CLIPBOARD_PREVIEW_MAX_LINES: usize = 20;
const CLIPBOARD_PREVIEW_MAX_CHARS: usize = 2000;

fn clipboard_preview_body(text: &str) -> String {
    // Bounded while building: a single 256 KiB line used
    // to be cloned whole into the preview, counted
    // char-by-char, then re-collected at the cap -- and
    // the count itself rescanned the growing body per
    // line. Track the char length incrementally and copy
    // at most the chars that can survive the cap; the
    // result (including exactly-at-cap and separator
    // edges) is byte-identical.
    let mut body = String::with_capacity(text.len().min(CLIPBOARD_PREVIEW_MAX_CHARS * 4));
    let mut body_chars = 0usize;
    let mut truncated = false;
    for (i, line) in text.lines().enumerate() {
        if i >= CLIPBOARD_PREVIEW_MAX_LINES {
            truncated = true;
            break;
        }
        if i > 0 {
            if body_chars >= CLIPBOARD_PREVIEW_MAX_CHARS {
                // The separator alone crosses the cap; the
                // old code truncated it (and the line) away.
                truncated = true;
                break;
            }
            body.push('\n');
            body_chars += 1;
        }
        let allowance = CLIPBOARD_PREVIEW_MAX_CHARS - body_chars;
        // Byte end of the first `allowance` chars, and
        // whether the line has any char past them.
        let mut end = line.len();
        let mut line_chars = 0usize;
        for (byte, _) in line.char_indices() {
            if line_chars == allowance {
                end = byte;
                break;
            }
            line_chars += 1;
        }
        if end < line.len() {
            body.push_str(&line[..end]);
            truncated = true;
            break;
        }
        body.push_str(line);
        body_chars += line_chars;
    }
    if truncated {
        body.push_str("\n… (preview truncated; Enter copies the full entry)");
    }
    body
}

impl ClipboardProvider {
    fn entry_item(
        &self,
        entry: &ClipboardEntrySnapshot,
        status: SourceStatus,
        now_unix: i64,
    ) -> SearchItem {
        let chars = entry.text.chars().count();
        let mut subtitle = format!("Clipboard · {}", entry.kind.label());
        if entry.pinned {
            subtitle.push_str(" · Pinned");
        }
        if let Some(created) = entry.created_unix {
            subtitle.push_str(&format!(" · {}", relative_time(now_unix, created)));
        }
        subtitle.push_str(&format!(" · {chars} chars · Enter copies"));
        let mut keywords = vec![
            "copy".to_string(),
            "paste".to_string(),
            clipboard_kind_keyword(entry.kind).to_string(),
        ];
        if entry.pinned {
            keywords.push("pinned".to_string());
        }
        let mut meta = vec![
            ("Category".to_string(), "Clipboard".into()),
            ("Source".to_string(), status.label().into()),
            ("Kind".to_string(), entry.kind.label().into()),
            ("Size".to_string(), format!("{chars} chars")),
            (
                "Pinned".to_string(),
                if entry.pinned {
                    "Yes".into()
                } else {
                    "No".into()
                },
            ),
        ];
        if let Some(source) = entry.source_label {
            meta.push(("Origin".to_string(), source.into()));
        }
        SearchItem {
            id: format!("clipboard:{}", entry.id),
            title: entry.title.clone(),
            subtitle,
            category: Category::Clipboard,
            keywords,
            provider: "Clipboard".into(),
            status,
            action: ItemAction::CopyText(entry.text.clone()),
            preview: Preview {
                heading: "Clipboard entry".into(),
                body: vec![
                    clipboard_preview_body(&entry.text),
                    "Enter copies this entry back to the clipboard.".into(),
                ],
                meta,
            },
            sensitive: false,
            rank_hint: None,
        }
    }
}

impl Provider for ClipboardProvider {
    fn id(&self) -> &'static str {
        "clipboard"
    }
    fn label(&self) -> &'static str {
        "Clipboard"
    }
    fn category(&self) -> Category {
        Category::Clipboard
    }
    fn status(&self) -> SourceStatus {
        self.refresh_if_changed();
        self.state.borrow().status
    }
    fn note(&self) -> String {
        self.refresh_if_changed();
        self.state.borrow().note.clone()
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        self.refresh_if_changed();
        let state = self.state.borrow();
        let tokens: Vec<String> = query
            .split_whitespace()
            .take(crate::model::MAX_QUERY_TOKENS)
            .map(|t| t.to_lowercase())
            .collect();
        if tokens.is_empty() {
            return state
                .entries
                .iter()
                .take(50)
                .map(|e| self.entry_item(e, state.status, state.now_unix))
                .collect();
        }
        // KMP automata for ASCII body tokens, prepared once
        // per query: anchored candidate search is still
        // quadratic when the first byte is everywhere
        // (`a^511+b` over an `a^65536` body, per entry).
        let body_needles: Vec<Option<crate::index_executor::FoldedNeedle>> = tokens
            .iter()
            .map(|t| {
                let effective = t.strip_prefix('-').filter(|n| !n.is_empty()).unwrap_or(t);
                effective
                    .is_ascii()
                    .then(|| crate::index_executor::FoldedNeedle::new(effective.as_bytes()))
            })
            .collect();
        // Title-side scoring tokenises the query once and
        // scores borrowed fields: re-tokenising and
        // building a probe item per entry allocated an id,
        // title clone, subtitle, and keyword list for every
        // non-matching entry on every keystroke.
        // Folded once per query, not once per entry per field.
        let query_tokens = crate::model::prepare_tokens(&crate::model::tokenize_query(query));
        // A non-ASCII body token needs the entry prefix
        // folded; fold once per entry into one buffer
        // reused across entries (exactly `to_lowercase()`,
        // sigma included), not once per token per entry.
        let needs_folded_prefix = tokens.iter().any(|t| {
            !t.strip_prefix('-')
                .filter(|n| !n.is_empty())
                .unwrap_or(t)
                .is_ascii()
        });
        let mut folded_prefix = String::new();
        // Probe subtitle/keywords are statics from a closed
        // set (7 kinds x pinned), folded once per query
        // here and shared by every entry: scoring used to
        // re-fold the same subtitle and keyword strings
        // for each of up to MAX_CLIPBOARD_SNAPSHOT entries
        // on every keystroke. Slots fill lazily, so kinds
        // absent from the snapshot never fold at all.
        let mut probe_statics = ClipboardProbeStatics::default();
        let mut out = Vec::new();
        for entry in &state.entries {
            if out.len() >= 100 {
                break;
            }
            // Body matching: every query token must appear in
            // the entry text (Clipboard's own search matches
            // content; title-only fuzzy would miss line 3 of
            // a multi-line clip). Sensitive entries are not
            // in the snapshot, so this is never an oracle.
            // Bounded prefix, matched without lowercasing a
            // copy of every entry per keystroke: ASCII tokens
            // search the raw bytes case-insensitively; only a
            // non-ASCII token pays for a folded copy.
            let prefix_end = entry
                .text
                .char_indices()
                .nth(CLIPBOARD_BODY_SCAN_CHARS)
                .map(|(i, _)| i)
                .unwrap_or(entry.text.len());
            let prefix = &entry.text[..prefix_end];
            if needs_folded_prefix {
                crate::index_executor::fold_lowercase_into(&mut folded_prefix, prefix);
            }
            // Negated tokens (`-draft`) must exclude on body
            // too: rank_hint bypasses generic scoring, whose
            // negation only sees title/subtitle/keywords.
            let contains = |idx: usize, t: &str| -> bool {
                match &body_needles[idx] {
                    // Empty effective token never matches, as
                    // the old anchored helper behaved.
                    Some(needle) => !t.is_empty() && needle.contains_in(prefix.as_bytes()),
                    None => folded_prefix.contains(t),
                }
            };
            let body_match = tokens.iter().enumerate().all(|(idx, t)| {
                if let Some(neg) = t.strip_prefix('-').filter(|n| !n.is_empty()) {
                    !contains(idx, neg)
                } else {
                    contains(idx, t)
                }
            }) && tokens.iter().any(|t| !t.starts_with('-'));
            // Judge title/keyword fuzzy on borrowed fields
            // with no copy payload: constructing the real
            // item (full CopyText clone + preview) for every
            // non-matching entry is wasted work and copies
            // entry text into items that are then dropped.
            // Subtitle and keywords are the probe item's,
            // as statics folded once per query (above): the
            // kind set is closed, so no per-entry format,
            // lowercase, or fold allocation. The title is
            // the snapshot's own fold, built once per
            // snapshot instead of once per entry per
            // keystroke.
            let (probe_subtitle, probe_keywords) = probe_statics.get(entry.kind, entry.pinned);
            let mut fields = crate::model::PreparedFields::with_prepared_fields(
                &entry.title_prepared,
                probe_subtitle,
                probe_keywords,
            );
            let title_match = crate::model::score_fields_prepared(
                &query_tokens,
                Category::Clipboard,
                &mut fields,
            )
            .is_some();
            if body_match || title_match {
                let mut it = self.entry_item(entry, state.status, state.now_unix);
                if body_match && !title_match {
                    // Trust the provider match when the generic
                    // scorer cannot see it (token only in body);
                    // when title/keywords also match, keep normal
                    // scoring and highlighting.
                    it.rank_hint = Some(350);
                }
                out.push(it);
            }
        }
        out
    }
}

/// Folded probe statics for one clipboard query: one
/// subtitle per (kind, pinned) and one keyword triple
/// per kind, each folded on first use and then shared
/// by every entry of that kind. Exactly the fields the
/// per-entry `PreparedFields::new` folded, so scoring
/// (weights, field order, keyword cap, highlights) is
/// unchanged; only the repeated folding is gone.
#[derive(Default)]
struct ClipboardProbeStatics {
    subtitles: [Option<crate::model::PreparedField>; 14],
    keywords: [Option<[crate::model::PreparedField; 3]>; 7],
}

impl ClipboardProbeStatics {
    fn get(
        &mut self,
        kind: crabby_clipboard::EntryKind,
        pinned: bool,
    ) -> (&crate::model::PreparedField, &[crate::model::PreparedField]) {
        let kind_idx = crabby_clipboard::EntryKind::ALL
            .iter()
            .position(|k| *k == kind)
            .unwrap_or(0);
        let subtitle_idx = kind_idx * 2 + usize::from(pinned);
        if self.subtitles[subtitle_idx].is_none() {
            self.subtitles[subtitle_idx] = Some(crate::model::PreparedField::new(
                clipboard_probe_subtitle(kind, pinned),
            ));
        }
        if self.keywords[kind_idx].is_none() {
            self.keywords[kind_idx] = Some([
                crate::model::PreparedField::new("copy"),
                crate::model::PreparedField::new("paste"),
                crate::model::PreparedField::new(clipboard_kind_keyword(kind)),
            ]);
        }
        (
            self.subtitles[subtitle_idx].as_ref().unwrap(),
            self.keywords[kind_idx].as_ref().unwrap(),
        )
    }
}

/// Lowercase keyword for a clipboard kind: exactly
/// `kind.label().to_ascii_lowercase()` for the closed
/// kind set, without allocating per entry.
fn clipboard_kind_keyword(kind: crabby_clipboard::EntryKind) -> &'static str {
    use crabby_clipboard::EntryKind;
    match kind {
        EntryKind::Url => "url",
        EntryKind::Email => "email",
        EntryKind::Path => "path",
        EntryKind::Color => "colour",
        EntryKind::Number => "number",
        EntryKind::Code => "code",
        EntryKind::Text => "text",
    }
}

/// Probe subtitle for title-side scoring: exactly
/// `format!("Clipboard \u{b7} {}{} \u{b7} Enter copies",
/// kind.label(), pinned)` as a static per kind/pinned.
fn clipboard_probe_subtitle(kind: crabby_clipboard::EntryKind, pinned: bool) -> &'static str {
    use crabby_clipboard::EntryKind;
    match (kind, pinned) {
        (EntryKind::Url, false) => "Clipboard \u{b7} URL \u{b7} Enter copies",
        (EntryKind::Url, true) => "Clipboard \u{b7} URL \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Email, false) => "Clipboard \u{b7} Email \u{b7} Enter copies",
        (EntryKind::Email, true) => "Clipboard \u{b7} Email \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Path, false) => "Clipboard \u{b7} Path \u{b7} Enter copies",
        (EntryKind::Path, true) => "Clipboard \u{b7} Path \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Color, false) => "Clipboard \u{b7} Colour \u{b7} Enter copies",
        (EntryKind::Color, true) => "Clipboard \u{b7} Colour \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Number, false) => "Clipboard \u{b7} Number \u{b7} Enter copies",
        (EntryKind::Number, true) => "Clipboard \u{b7} Number \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Code, false) => "Clipboard \u{b7} Code \u{b7} Enter copies",
        (EntryKind::Code, true) => "Clipboard \u{b7} Code \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Text, false) => "Clipboard \u{b7} Text \u{b7} Enter copies",
        (EntryKind::Text, true) => "Clipboard \u{b7} Text \u{b7} Pinned \u{b7} Enter copies",
    }
}

/// Case-insensitive ASCII substring search (KMP; see
/// `FoldedNeedle`). Anchoring on first-byte candidates was
/// still quadratic for a long near-match token over
/// `aaaa…` text. Empty needle never matches here, unlike
/// the manifest helper. Hot paths prepare the needle once
/// per query instead of calling this per entry.
#[cfg(test)]
fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    let folded: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
    crate::index_executor::FoldedNeedle::new(&folded).contains_in(haystack)
}

/// First ASCII-case-insensitive occurrence of `needle`
/// (lowercase ASCII) at or after `from`, as a byte
/// position in `haystack`. Exactly the positions
/// `haystack.to_ascii_lowercase().find(needle)` reports:
/// ASCII folding preserves byte length and positions,
/// and a non-ASCII byte can never equal an ASCII needle
/// byte (UTF-8 lead/continuation bytes are >= 0x80), so
/// matches always land on char boundaries. Anchored on
/// first-byte candidates; every needle used here is at
/// most 13 bytes, so the scan stays linear in the
/// haystack with a small constant.
fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > haystack.len() || needle.len() > haystack.len() - from {
        return None;
    }
    let first = needle[0].to_ascii_lowercase();
    (from..=haystack.len() - needle.len()).find(|&i| {
        haystack[i].to_ascii_lowercase() == first
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
    })
}

fn contains_ascii_case_insensitive_str(haystack: &str, needle: &str) -> bool {
    find_ascii_case_insensitive(haystack.as_bytes(), needle.as_bytes(), 0).is_some()
}

/// `text.ends_with(suffix)` under ASCII folding, for a
/// lowercase ASCII `suffix`.
fn ends_with_ascii_case_insensitive(text: &str, suffix: &str) -> bool {
    text.len() >= suffix.len()
        && text.as_bytes()[text.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Lightweight secret shape check, kept as a second net
/// alongside Crabby Clipboard's full detector (see
/// `clipboard_entry_is_sensitive`).
pub fn looks_sensitive(text: &str) -> bool {
    // Format characters are stripped by display sanitisation,
    // so judge the same canonical text the user would see:
    // `ghp_<ZWSP>...` must not evade detection then reveal.
    // Only pay for the stripped copy when a format
    // character is actually present, and never build a
    // lowercased copy of the whole text: every check
    // below is an ASCII needle searched case-insensitively
    // in place (this runs per result item and per
    // clipboard entry, over text that can be large).
    // Canonicalise at least as aggressively as every
    // surface that could reveal the text: display
    // sanitisation strips the full `is_format_char` set
    // and matching additionally drops combining marks
    // and folds fullwidth/typographic spellings, so a
    // credential disguised with any of those must be
    // judged on the revealed form, not the disguised
    // one. Case is preserved (AKIA/AIza heads are
    // case-significant below).
    fn canonical_char(c: char) -> Option<char> {
        match c {
            // Line/paragraph separators are whitespace,
            // not format characters, for judgement:
            // stripping them would glue the fragments
            // and hide the separator-splice reading
            // (`p\u{2028}n=` must judge like `p<LF>n=`,
            // while `hello\u{2028}world=` stands), so
            // canonicalise them to a space separator
            // before the format-char strip below.
            '\u{2028}' | '\u{2029}' => Some(' '),
            c if crate::model::is_format_char(c) => None,
            '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{20d0}'..='\u{20ff}' => None,
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0),
            '\u{2018}' | '\u{2019}' | '\u{02bc}' => Some('\''),
            '\u{201c}' | '\u{201d}' => Some('"'),
            '\u{2013}' | '\u{2014}' | '\u{2212}' => Some('-'),
            '\u{00a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}' => {
                Some(' ')
            }
            c => Some(c),
        }
    }
    let owned: std::borrow::Cow<'_, str> = if text.chars().any(|c| canonical_char(c) != Some(c)) {
        std::borrow::Cow::Owned(text.chars().filter_map(canonical_char).collect())
    } else {
        std::borrow::Cow::Borrowed(text)
    };
    let t = owned.trim();
    // Prefixed credential shapes, embedded ("token: ghp_…"
    // pasted from a log line is still a credential) but at a
    // word boundary with a plausible token body: "task-123"
    // and "disk-space" contain "sk-" without being keys, and
    // a bare "sk-" mention is not a secret either.
    const PREFIXES: &[(&str, usize)] = &[
        ("ghp_", 16),
        ("gho_", 16),
        ("github_pat_", 16),
        ("sk-", 16),
        ("sk_live_", 16),
        ("sk_test_", 16),
        ("rk_live_", 16),
        ("akia", 12),
        ("asia", 12),
        ("aiza", 20),
        ("glpat-", 16),
        ("xoxb-", 10),
        ("xoxp-", 10),
        ("xoxa-", 10),
        ("xoxs-", 10),
        ("xoxr-", 10),
        ("hf_", 20),
        ("npm_", 20),
        ("pypi-", 16),
        ("dop_v1_", 32),
        ("shpat_", 16),
    ];
    for (prefix, min_body) in PREFIXES {
        let mut from = 0;
        while let Some(pos) = find_ascii_case_insensitive(t.as_bytes(), prefix.as_bytes(), from) {
            // Distinctive prefixes are sensitive even glued
            // to a word (`xghp_...`); only the generic `sk-`
            // keeps the boundary rule (`task-...`).
            let boundary = *prefix != "sk-"
                || pos == 0
                || !t.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && !matches!(t.as_bytes()[pos - 1], b'_' | b'-');
            // AKIA/ASIA keys are uppercase in the original
            // text; AIza is mixed-case with that exact head.
            let case_ok = match *prefix {
                "akia" => t[pos..].starts_with("AKIA"),
                "asia" => t[pos..].starts_with("ASIA"),
                "aiza" => t[pos..].starts_with("AIza"),
                _ => true,
            };
            // Boundary/case first, and only count up to the
            // minimum body: collecting the whole token run
            // per occurrence is quadratic on text like
            // "x" + "sk-" * 80_000.
            let body_len = if boundary && case_ok {
                t[pos + prefix.len()..]
                    .chars()
                    .take(*min_body)
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                    .count()
            } else {
                0
            };
            if boundary && case_ok && body_len >= *min_body {
                return true;
            }
            from = pos + prefix.len();
        }
    }
    if contains_ascii_case_insensitive_str(t, "-----begin")
        && contains_ascii_case_insensitive_str(t, "private key")
    {
        return true;
    }
    // `Bearer <long token>` / `Authorization: Basic <base64>`
    // headers. Every occurrence: a benign first "bearer x"
    // must not shield a real token later in the same text.
    for scheme in ["bearer", "basic"] {
        let mut from = 0;
        while let Some(pos) = find_ascii_case_insensitive(t.as_bytes(), scheme.as_bytes(), from) {
            // Scheme and token may be separated by any
            // whitespace run (tab/newline in a pasted
            // header), not only a literal space; without
            // a separator this is a different word.
            let after = &t[pos + scheme.len()..];
            if !after.starts_with(|c: char| c.is_whitespace()) {
                from = pos + scheme.len();
                continue;
            }
            let token = after.trim_start();
            let token = token
                .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                .next()
                .unwrap_or("");
            let before = t[..pos].trim_end();
            let auth_context = ends_with_ascii_case_insensitive(before, "authorization:")
                || ends_with_ascii_case_insensitive(before, "authorization")
                || scheme == "bearer";
            if auth_context
                && token.len() >= 12
                && token.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '/' | '=')
                })
                && (scheme == "basic"
                    || token.len() >= 16
                    || token.chars().any(|c| c.is_ascii_digit()))
            {
                return true;
            }
            from = pos + scheme.len();
        }
    }
    // JWT: three base64url segments, header segment starting
    // with the usual `eyJ` ({"alg"…). Also embedded in text.
    for token in t.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\''
                    | ','
                    | ';'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '<'
                    | '>'
                    | '='
                    | '&'
                    | '?'
                    | '|'
                    | '\\'
                    | '{'
                    | '}'
                    | '`'
            )
    }) {
        let token = token.trim_matches(|c| matches!(c, '.' | ':' | '='));
        let mut parts = token.split('.');
        if let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            let seg = |v: &str| {
                v.len() >= 8
                    && v.chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
            };
            if a.starts_with("eyJ") && seg(a) && seg(b) && seg(c) {
                return true;
            }
        }
    }
    // Credential URL: scheme://user:password@host (including
    // redis://:password@host). A bare user@host is not enough.
    {
        let mut from = 0;
        while let Some(pos) = find_ascii_case_insensitive(t.as_bytes(), b"://", from) {
            let start = pos + 3;
            let rest = &t[start..];
            let authority = rest
                .split(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
                .next()
                .unwrap_or("");
            if let Some((userinfo, host)) = authority.rsplit_once('@') {
                if !host.is_empty() {
                    if let Some((user, pass)) = userinfo.split_once(':') {
                        if !pass.is_empty() && (!user.is_empty() || pass.len() >= 4) {
                            return true;
                        }
                    }
                }
            }
            from = start;
        }
    }
    // Assignment keys judged category-generatively, in
    // one pass over an escape-decoded copy, not by
    // enumerated spelling and not by a bounded walk-back
    // window (a window silently drops the credential
    // segment when filler pushes it out; this scan has
    // no window to shield behind). The scan accumulates
    // key segments since the last assignment character:
    // every other character that is not a letter is a
    // segment separator inside the key (punctuation,
    // clause separators, whitespace of every kind,
    // non-ASCII separators, quotes/brackets), ASCII
    // camel-case transitions split segments, and
    // accented, enclosed, mathematical, and other
    // script-variant letters fold to their base letter.
    // Each segment is judged under four parallel
    // readings, so no fold/escape table has to be
    // complete: a letter with no fold (Latin Extended
    // Additional, IPA variants, any other script) is
    // read both as a one-letter wildcard spliced into
    // the segment (`passẇord=`, `passwɔrd=`,
    // `secrət=` judge as their base-letter spellings)
    // and as dropped (`passẇword=` insertion), and a
    // digit is read both as dropped (`token1x`,
    // `password2fa`) and as its leet letter
    // (`passw0rd=`, `t0ken=`, `s3cret=`), the same
    // skeleton the shared redactor judgement folds.
    // An exact benign word under any reading stands
    // (`m0nkey=`, `keybɔard=`), so the extra readings
    // only arm credential-shaped segments. Each
    // completed segment
    // is judged against the credential-noun category:
    // a strong/medium noun as a segment head arms with
    // any tail (`passwordstuff=`, `sessionstuff=`), a
    // medium/weak noun as a glued tail arms behind any
    // prefix (`vaultkey=`,
    // `tenantcookie=`), and a credential noun glued
    // medially arms with filler on both sides
    // (`fillerkeyfiller=`). The only exceptions are
    // exact benign words by name (`secretary=`,
    // `tokenizer=`, `author=`, `authority=` are
    // different words, not noun+tail compounds; a
    // derivational ending borrowed by any other noun,
    // `passwordary=`/`tokenary=`, still arms) and a
    // short list of exact benign compounds whose
    // spelling collides with the category (`monkey=`,
    // `donkey=`, `turkey=`, `hotkey=`, `sortkey=`,
    // `publickey=`, `obsession=`, `possession=`,
    // `keyboard=`, `keyring=` and token-economy prose
    // stand); those exact words are a deliberate
    // benign-conflict acceptance, flagged for a chief
    // call, not a vocabulary the judgement rests on.
    // When an `=`/`:` with a value arrives, any
    // credential segment in the current key context
    // judges the assignment, and the context resets.
    // Respelling the separator, gluing compounds,
    // pluralising, splicing digits/accents/scripts,
    // shielding with clause separators or filler, or
    // encoding the separator/assignment therefore
    // cannot evade. Segment storage is capped
    // head+tail, so hostile text stays linear with
    // bounded memory.
    const STRONG_NOUNS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "passkey",
        "secret",
        "token",
        "credential",
        "auth",
        "oauth",
        "authorization",
        // Segments fold `z` to `s`, so the British
        // spelling is the canonical form judged here;
        // `authorization=` folds to it.
        "authorisation",
        "authentication",
        "authenticator",
        "apikey",
        "privatekey",
        "mnemonic",
        "seedphrase",
        "keypair",
        // Credential-material kin of the nouns above:
        // a bare `seed=`/`salt=`/`hash=`/`private=`/
        // `signing=`/`encryption=` assignment is the
        // same category as `seedphrase=`/`privatekey=`,
        // not a benign neighbour of it.
        "seed",
        "salt",
        "hash",
        "signature",
        "certificate",
        "private",
        "signing",
        "encryption",
        "login",
        "logon",
    ];
    // Exact/plural, noun head with any tail, glued
    // tail behind any prefix, and glued medial all
    // judge; `obsession=`/`possession=` stand only as
    // exact benign compounds (below).
    const MEDIUM_NOUNS: &[&str] = &["session", "cookie", "bearer"];
    // Weak nouns judge by the same category as strong
    // and medium ones (head with any tail, tail behind
    // any prefix, medial): a generic-tail vocabulary
    // for `key`/`otp`/`pwd` heads expires on the next
    // filler word (`keybanana=`, `otpbanana=`), and a
    // prefix vocabulary for `pin` tails expires the
    // same way (`vaultpin=`). Ordinary collisions
    // (`keyboard=`, `keyring=`, `hairpin=`) stand only
    // as exact benign words below.
    const WEAK_NOUNS: &[&str] = &["key", "otp", "totp", "pwd", "jwt", "pin", "mfa"];
    // Exact benign words whose spelling collides with
    // the category: every noun head arms with any tail
    // and every noun/`code`/`phrase`/`word`/`pair`
    // tail arms behind any prefix, so these ordinary
    // words stand only by exact name (plural forms
    // included via the plural views, which agree with
    // this list: `secretaries=`/`authorities=` stand,
    // `passwordness=`/`passwordless=` arm). This is
    // the one deliberate benign-conflict list, flagged
    // for a chief call in the fix-forward; additions
    // are deliberate, and anything glued to a listed
    // word (`monkeybusiness=`) still arms medially.
    // `keychain=` is deliberately not listed: a
    // keychain assignment is credential material.
    const BENIGN_SEGMENTS: &[&str] = &[
        "monkey",
        "jockey",
        "lackey",
        "malarkey",
        "donkey",
        "turkey",
        "hockey",
        "whiskey",
        "turnkey",
        "hotkey",
        "lowkey",
        "sortkey",
        "publickey",
        "obsession",
        "possession",
        "intersession",
        "supersession",
        "standardbearer",
        "torchbearer",
        "pallbearer",
        "secretary",
        "tokeniser",
        "author",
        "authority",
        "authentic",
        "authenticity",
        "secretion",
        "keyboard",
        "keyring",
        "keynote",
        "keyword",
        "keystone",
        "keypad",
        "keyhole",
        "keyframe",
        "keystroke",
        "hairpin",
        "shopping",
        "spinach",
        "opinion",
        "alpine",
        "barcode",
        // Segments fold `z` to `s`, so `zipcode=`
        // is judged in this canonical form.
        "sipcode",
        "postcode",
        "areacode",
        "encode",
        "decode",
        "catchphrase",
        "foreword",
        "afterword",
        "crossword",
        "repair",
        "despair",
        "basalt",
        "seedling",
        "privately",
        "designing",
        "assigning",
        // Chief-call additions (fix-forward at head
        // 90183e8): ordinary words the any-tail/
        // any-prefix category over-judged, recorded
        // deliberately here rather than narrowing the
        // category. `keychain=` stays unlisted on
        // purpose (credential material, accepted as
        // flagged in review).
        "hashtag",
        "pinterest",
        "pinball",
        "pinnacle",
        "pinwheel",
        "keycap",
        "unicode",
        "dresscode",
        "sourcecode",
        "errorcode",
        "authorship",
        // Segments fold `z` to `s`, so this also
        // covers `authorized=`.
        "authorised",
        "resigning",
        "saltwater",
        "terrapin",
    ];
    // Exact benign split compounds: a `code`/`phrase`/
    // `word`/`pair` segment behind any other segment
    // arms (`vault-code=`, `tenant-phrase=`), so the
    // ordinary split spellings stand only as exact
    // pairs, like the glued exact words above.
    const BENIGN_SPLIT_PAIRS: &[(&str, &str)] = &[
        ("sip", "code"), // `zip code=`, z folded
        ("bar", "code"),
        ("post", "code"),
        ("area", "code"),
        // Chief-call additions, matching the glued
        // exact words above.
        ("dress", "code"),
        ("source", "code"),
        ("error", "code"),
        ("catch", "phrase"),
    ];
    /// Segment text is folded ASCII letters plus `?`
    /// placeholders for unfolded letters; a placeholder
    /// matches any single letter of the word being
    /// judged, so a spliced unfolded letter cannot
    /// break a credential noun (or an exact benign
    /// word) at an unlisted codepoint.
    fn pattern_eq(text: &str, word: &str) -> bool {
        text.len() == word.len()
            && text
                .bytes()
                .zip(word.bytes())
                .all(|(t, w)| t == b'?' || t == w)
    }
    /// A credential-noun match containing splice
    /// placeholders (`?` from an unfolded letter, a
    /// symbol splice, or a digit reading) must be
    /// anchored by literal letters of the noun
    /// itself, by category across all readings: a
    /// wildcard run at a segment edge, or constituting
    /// most of the matched noun, is not by itself
    /// credential-shaped (`abc123=`, `item99=` reading
    /// `m??` as `mfa`, `2024=`, `50%off=`, `hello$$=`
    /// reading `o??` as `otp`, `photo$$=` reading
    /// `to??` as `totp`, `x$$y=`/`$$y=` reading `??y`
    /// as `key`, and `$$$$=` all stand). Literal
    /// anchors must outnumber placeholders when the
    /// placeholders are framed by literals inside the
    /// match (`pa$$word=`, `t00ken=`) or the match is
    /// the whole segment (`$ecret=`, `2tp=`), and must
    /// exceed them by two when a placeholder run sits
    /// unframed at a match edge inside a longer
    /// segment (`vaultsecre$=` judges, `bike9=`
    /// reading `ke?` as `key` stands). The one
    /// single-anchor form is a whole-segment
    /// three-letter noun whose initial letter is
    /// literal (`kẇẇ=`/`pẇẇ=` judge; `$$y=` and
    /// `a123=` reading `a???` as `auth` stand). A
    /// split-compound tail segment carries its
    /// preceding segment as context, so two literal
    /// anchors suffice there (`pass-ẇẇrd=` judges as
    /// `pass-word=` does, `vault-$$y=` stands).
    fn anchored_pattern_eq(
        text: &str,
        word: &str,
        whole_segment: bool,
        compound_tail: bool,
    ) -> bool {
        if !pattern_eq(text, word) {
            return false;
        }
        let bytes = text.as_bytes();
        let wildcards = bytes.iter().filter(|b| **b == b'?').count();
        if wildcards == 0 {
            return true;
        }
        let anchors = bytes.len() - wildcards;
        if anchors == 1 && whole_segment && word.len() == 3 && bytes[0] != b'?' {
            return true;
        }
        if anchors < 2 {
            return false;
        }
        if compound_tail {
            return true;
        }
        let framed = bytes[0] != b'?' && bytes[bytes.len() - 1] != b'?';
        if framed || whole_segment {
            anchors > wildcards
        } else {
            anchors >= wildcards + 2
        }
    }
    fn starts_with_anchored(text: &str, word: &str, whole_segment: bool) -> bool {
        text.len() >= word.len()
            && anchored_pattern_eq(&text[..word.len()], word, whole_segment, false)
    }
    fn ends_with_anchored(text: &str, word: &str, whole_segment: bool) -> bool {
        text.len() >= word.len()
            && anchored_pattern_eq(&text[text.len() - word.len()..], word, whole_segment, false)
    }

    /// One key segment with capped storage: the first
    /// and last 48 folded letters, the full length, and
    /// whether a credential noun occurred glued medially
    /// (tracked streaming, so filler of any length on
    /// either side cannot shield it).
    #[derive(Default, Clone)]
    struct KeySegment {
        head: String,
        tail: String,
        len: usize,
        medial_credential: bool,
        pending_medial: bool,
        pending_pin_medial: bool,
        prev_digit: bool,
    }
    impl KeySegment {
        fn push(&mut self, c: char) {
            // `z` folds to `s` so British/American
            // spellings judge alike (`authorisation=`
            // and `authorization=`, `tokeniser=` and
            // `tokenizer=`).
            let c = if c == 'z' { 's' } else { c };
            if self.pending_medial || self.pending_pin_medial {
                self.medial_credential = true;
                self.pending_medial = false;
                self.pending_pin_medial = false;
            }
            if self.head.len() < 48 {
                self.head.push(c);
            }
            self.tail.push(c);
            if self.tail.len() > 48 {
                self.tail.remove(0);
            }
            self.len += 1;
            // A credential noun ending here, with
            // letters before it, is medial if another
            // letter follows; at the segment end it is
            // the tail case, judged separately. A noun
            // at the very start (`secretary=`) never
            // arms medially. `pin` arms medially too
            // (`fillerpinfiller=`), except when the
            // letter before it is another `p`: that is
            // the doubled-consonant `-pping` class
            // (`shopping=`, `shipping=`), where `pin`
            // is not a morpheme. Remaining ordinary
            // collisions (`spinach=`, `opinion=`) stand
            // as exact benign words.
            if STRONG_NOUNS
                .iter()
                .chain(MEDIUM_NOUNS)
                .chain(["key", "otp", "totp", "pwd", "jwt", "mfa"].iter())
                .any(|noun| self.len > noun.len() && ends_with_anchored(&self.tail, noun, false))
            {
                self.pending_medial = true;
            }
            if self.len > 3
                && ends_with_anchored(&self.tail, "pin", false)
                && !self.tail[..self.tail.len() - 3].ends_with('p')
            {
                self.pending_pin_medial = true;
            }
        }
        fn clear(&mut self) {
            self.head.clear();
            self.tail.clear();
            self.len = 0;
            self.medial_credential = false;
            self.pending_medial = false;
            self.pending_pin_medial = false;
            self.prev_digit = false;
        }
        fn is_exact(&self, word: &str) -> bool {
            self.len == word.len() && anchored_pattern_eq(&self.head, word, true, true)
        }
        /// Tail segment of a split compound
        /// (`pass-word=`, `recovery-code=`,
        /// `seed-phrase=`, `vault-code=`): neither
        /// half judges alone, the compound does,
        /// behind any preceding segment; ordinary
        /// split spellings (`zip code=`) stand only
        /// as exact benign pairs.
        fn is_compound_tail(&self) -> bool {
            ["word", "words", "code", "key", "phrase", "pair"]
                .iter()
                .any(|tail| self.is_exact(tail))
        }
        fn view_is_benign(&self, len: usize) -> bool {
            // Only a fully visible view can be an exact
            // benign compound; plural views strip at
            // most three letters, so a benign-length
            // view of a longer segment cannot occur.
            len <= self.head.len()
                && BENIGN_SEGMENTS
                    .iter()
                    .any(|word| pattern_eq(&self.head[..len], word))
        }
        fn is_benign(&self) -> bool {
            if self.len > 48 {
                return false;
            }
            // An exact benign word with splice
            // placeholders removed stands too
            // (`dress?code=` is `dresscode=`,
            // `author????=` is `author=`): the splice
            // readings arm credential shapes, they do
            // not rename ordinary exact words.
            if self.head.contains('?') {
                let stripped: String = self.head.chars().filter(|c| *c != '?').collect();
                // Plural views of the stripped form too
                // (`key?boards=` is `keyboards=`,
                // `auth?ors=` is `authors=`): insertion
                // splices do not rename ordinary exact
                // words in either number.
                let mut views = vec![stripped.as_str()];
                if stripped.ends_with('s') && stripped.len() > 1 {
                    views.push(&stripped[..stripped.len() - 1]);
                }
                if stripped.ends_with("es") && stripped.len() > 2 {
                    views.push(&stripped[..stripped.len() - 2]);
                }
                let ies_y;
                if stripped.ends_with("ies") && stripped.len() > 3 {
                    ies_y = format!("{}y", &stripped[..stripped.len() - 3]);
                    views.push(&ies_y);
                }
                if views
                    .iter()
                    .any(|view| BENIGN_SEGMENTS.iter().any(|word| pattern_eq(view, word)))
                {
                    return true;
                }
            }
            // Exact, `-s`/`-es` plural, and `-ies`
            // plural of an exact benign compound
            // (`monkeys=`, `secretaries=`).
            if self.view_is_benign(self.len) {
                return true;
            }
            if self.head.ends_with('s') && self.view_is_benign(self.len - 1) {
                return true;
            }
            if self.head.ends_with("es") && self.view_is_benign(self.len - 2) {
                return true;
            }
            if self.head.ends_with("ies") {
                let candidate = format!("{}y", &self.head[..self.len - 3]);
                if BENIGN_SEGMENTS
                    .iter()
                    .any(|word| pattern_eq(&candidate, word))
                {
                    return true;
                }
            }
            false
        }
        /// Whether this segment is an exact benign
        /// word (plural forms included) under the
        /// spliced reading, anchored by its literal
        /// letters: a placeholder replacing a letter
        /// (`m?nkey=` is `monkey=`, `secretar?=` is
        /// `secretary=`) or inserted between letters
        /// (`key?board=` is `keyboard=`, `auth?or=`
        /// is `author=`, `key?boards=` is
        /// `keyboards=`) does not rename the ordinary
        /// word, so plain-fragment arming accrued
        /// inside this segment is suppressed by the
        /// caller. Literal letters must outnumber
        /// placeholders, so a mostly-placeholder
        /// segment that merely pattern-matches a
        /// benign word (`key?????=` pattern-matching
        /// `keyboard`) does not suppress the plain
        /// `key` fragment. The derivational
        /// `-iser`/`-izer` form is the one exception:
        /// splicing at that boundary (`token$izer=`)
        /// re-exposes the credential noun the exact
        /// spelling `tokenizer=` shields, so it never
        /// suppresses.
        fn is_exact_benign_spliced(&self) -> bool {
            if self.len == 0 || self.len > 48 {
                return false;
            }
            let wildcards = self.head.bytes().filter(|b| *b == b'?').count();
            if wildcards == 0 {
                // No splice placeholder: an exact benign
                // literal segment arms no plain fragment
                // in the first place.
                return false;
            }
            // Views of a form: itself, `-s`/`-es`
            // plural stripped, and `-ies` plural as
            // `-y`, mirroring `is_benign`.
            fn views(form: &str) -> Vec<String> {
                let mut views = vec![form.to_string()];
                if form.ends_with('s') && form.len() > 1 {
                    views.push(form[..form.len() - 1].to_string());
                }
                if form.ends_with("es") && form.len() > 2 {
                    views.push(form[..form.len() - 2].to_string());
                }
                if form.ends_with("ies") && form.len() > 3 {
                    views.push(format!("{}y", &form[..form.len() - 3]));
                }
                views
            }
            let pattern_views = views(&self.head);
            // Placeholder-as-insertion reading: the
            // literal letters alone are the benign word,
            // and they outnumber the placeholders
            // inserted among them.
            let stripped: String = self.head.chars().filter(|c| *c != '?').collect();
            let stripped_views = views(&stripped);
            for word in BENIGN_SEGMENTS.iter().filter(|word| **word != "tokeniser") {
                for view in &pattern_views {
                    if pattern_eq(view, word) {
                        let anchors = view.bytes().filter(|b| *b != b'?').count();
                        if anchors > view.len() - anchors {
                            return true;
                        }
                    }
                }
                for view in &stripped_views {
                    if view == *word && view.len() > wildcards {
                        return true;
                    }
                }
            }
            false
        }
        fn is_credential(&self) -> bool {
            if self.len == 0 || self.is_benign() {
                return false;
            }
            if self.medial_credential {
                return true;
            }
            // Judge the segment and its plural-stripped
            // forms (`mytokens=` -> `mytoken`,
            // `sessionids=` -> `sessionid`,
            // `passwordies=` -> `password`,
            // `credentialies=` -> `credential`).
            if self.view_is_credential(self.len, &self.tail) {
                return true;
            }
            for strip in [1usize, 2, 3] {
                let suffix = ["s", "es", "ies"][strip - 1];
                if self.len > strip + 2
                    && self.tail.ends_with(suffix)
                    && self
                        .view_is_credential(self.len - strip, &self.tail[..self.tail.len() - strip])
                {
                    return true;
                }
            }
            false
        }
        fn view_is_credential(&self, len: usize, tail: &str) -> bool {
            if self.view_is_benign(len) {
                return false;
            }
            let head = if self.head.len() >= len {
                &self.head[..len]
            } else {
                &self.head
            };
            for noun in STRONG_NOUNS.iter().chain(MEDIUM_NOUNS).chain(WEAK_NOUNS) {
                // Exact segment, head with any tail
                // (`passwordstuff=`, `keybanana=`,
                // `otpbanana=`, `passwordary=`), and
                // glued tail behind any prefix
                // (`vaultkey=`, `vaultpin=`,
                // `tenantcookie=`) all judge, for every
                // noun class alike. No tail or prefix
                // vocabulary gates any of them; ordinary
                // collisions stand only as exact benign
                // words, checked above.
                let whole = len == noun.len();
                if (whole && anchored_pattern_eq(head, noun, true, false))
                    || (len > noun.len()
                        && (starts_with_anchored(head, noun, false)
                            || ends_with_anchored(tail, noun, false)))
                {
                    return true;
                }
            }
            // Glued `code`/`phrase`/`word`/`pair` tail
            // behind any prefix (`recoverycode=`,
            // `vaultcode=`, `tenantphrase=`,
            // `vaultpair=`), where the tail alone is an
            // ordinary word and exact benign compounds
            // (`barcode=`, `zipcode=`, `catchphrase=`)
            // were excepted above.
            for tail_word in ["code", "phrase", "word", "words", "pair"] {
                if len > tail_word.len() && ends_with_anchored(tail, tail_word, false) {
                    return true;
                }
            }
            false
        }
    }

    /// One key segment under parallel readings:
    /// index bit 0 drops unfolded letters instead of
    /// reading each as its own one-letter wildcard
    /// (a contiguous unfolded run replacing several
    /// letters is several wildcard positions), and
    /// the digit mode (`index / 2`) reads digits
    /// dropped, as leet letters, as one-letter
    /// wildcards, or with a digit run collapsed to
    /// one leet/wildcard unit (`t00ken=`). A digit
    /// with no leet letter (2/6/8/9) is a wildcard
    /// in the leet readings too, so substitution is
    /// judged by category, not by the leet table.
    /// Judging every reading means a respelling only
    /// has to be credential-shaped under one of
    /// them, while an exact benign word under any
    /// reading stands (`m0nkey=`, `author2024=`), so
    /// the wider net does not swallow ordinary
    /// digit-spliced or accented words. Storage
    /// stays capped per reading, so hostile text
    /// stays linear.
    #[derive(Default)]
    struct KeySegmentGroup {
        variants: [KeySegment; 10],
        // The ten readings differ only on digits and
        // unfolded letters; until the first of either,
        // they are identical, so only variant 0 is fed
        // (separator/letter floods must not pay the
        // per-letter noun scan ten times) and the rest
        // are cloned from it at divergence.
        diverged: bool,
    }
    impl KeySegmentGroup {
        fn diverge(&mut self) {
            if !self.diverged {
                for index in 1..10 {
                    self.variants[index] = self.variants[0].clone();
                }
                self.diverged = true;
            }
        }
        fn push_letter(&mut self, c: char) {
            if !self.diverged {
                self.variants[0].push(c);
                self.variants[0].prev_digit = false;
                return;
            }
            for variant in &mut self.variants {
                variant.push(c);
                variant.prev_digit = false;
            }
        }
        fn push_unfolded(&mut self) {
            self.diverge();
            for (index, variant) in self.variants.iter_mut().enumerate() {
                if index & 1 == 0 {
                    variant.push('?');
                }
                variant.prev_digit = false;
            }
        }
        fn push_symbol(&mut self) {
            // A symbol spliced inside a key segment
            // (`pa$$word=`, `$ecret=`, `p!n=`) is a
            // one-letter wildcard in every reading of
            // the spliced segment; the caller keeps a
            // parallel segment where symbols separate,
            // so benign symbol shapes (`hello!=`,
            // `price$5=`, `a+b=`) stand.
            if !self.diverged {
                self.variants[0].push('?');
                self.variants[0].prev_digit = false;
                return;
            }
            for variant in &mut self.variants {
                variant.push('?');
                variant.prev_digit = false;
            }
        }
        fn push_digit(&mut self, c: char) {
            self.diverge();
            let leet = match c {
                '0' => 'o',
                '1' => 'i',
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                _ => '?',
            };
            for (index, variant) in self.variants.iter_mut().enumerate() {
                let collapsed = variant.prev_digit;
                match index / 2 {
                    0 => {}
                    1 => variant.push(leet),
                    2 => variant.push('?'),
                    3 if !collapsed => variant.push(leet),
                    4 if !collapsed => variant.push('?'),
                    _ => {}
                }
                variant.prev_digit = true;
            }
        }
        fn clear(&mut self) {
            self.variants[0].clear();
            self.diverged = false;
        }
        fn active(&self) -> &[KeySegment] {
            if self.diverged {
                &self.variants
            } else {
                &self.variants[..1]
            }
        }
        fn is_benign(&self) -> bool {
            self.active().iter().any(|variant| variant.is_benign())
        }
        fn is_exact_benign_spliced(&self) -> bool {
            self.active()
                .iter()
                .any(|variant| variant.is_exact_benign_spliced())
        }
        fn is_credential(&self) -> bool {
            !self.is_benign() && self.active().iter().any(|variant| variant.is_credential())
        }
        fn is_compound_tail(&self) -> bool {
            self.active()
                .iter()
                .any(|variant| variant.is_compound_tail())
        }
        /// Full head of each reading when short enough
        /// to be a compound prefix; empty otherwise.
        fn heads(&self) -> [String; 10] {
            std::array::from_fn(|index| {
                let variant = &self.variants[if self.diverged { index } else { 0 }];
                if variant.len <= 16 {
                    variant.head.clone()
                } else {
                    String::new()
                }
            })
        }
        /// Whether the segment held a folded/ASCII
        /// letter at all (reading 1 drops both unfolded
        /// letters and digits): a compound tail judges
        /// behind a letter segment, not behind a bare
        /// digit run or an unfolded-only word
        /// (`123 code=`, `密码 code=` stand).
        fn has_letter_segment(&self) -> bool {
            // Undiverged, variant 0 is every reading and
            // no digit/unfolded letter has been seen.
            self.variants[usize::from(self.diverged)].len > 0
        }
    }

    /// Separator-splice parallel reading: structural
    /// separators (the finite list that splits the
    /// plain and spliced segments, plus whitespace of
    /// every kind and camel-case boundaries) are also
    /// read as splice positions inside the key
    /// spelling, by category like the symbol splice,
    /// not as a finite exclusion list. Two readings
    /// share one item sequence per variant (the same
    /// ten digit/unfolded variants as the segment
    /// group): the joined reading drops each
    /// separator, so a credential noun whose letters
    /// cross a separator boundary judges
    /// (`sec-ret=`, `log-in=`, `passw-ord=`), and the
    /// substitution reading reads each separator
    /// character as a one-letter wildcard, so a
    /// separator replacing a noun letter judges
    /// (`p-n=`, `k-y=`, `t-ken=`, `pa--word=`).
    /// A match must involve a separator: a noun that
    /// merely sits inside one fragment
    /// (`secretary-general=` reading `secret`,
    /// `monkey_business=` reading `key`) is the plain
    /// segment's business and does not arm here, and
    /// a match contained in an exact benign word
    /// aligned to fragment boundaries stands
    /// (`secre-tary=`, `ha-shtag=`, `dress-co-de=`),
    /// so separator joining two ordinary words
    /// (`hello-world=`, `check-in=`, `example.com=`)
    /// stands while separator spliced inside a
    /// credential noun judges. Matches are detected
    /// streaming over a bounded item window and held
    /// pending until a benign alignment covering them
    /// can no longer complete, so hostile text stays
    /// linear with bounded memory.
    #[derive(Clone, Copy, PartialEq)]
    enum SepItemKind {
        Letter,
        Leet,
        Wildcard,
    }
    #[derive(Clone, Copy)]
    struct SepItem {
        ch: u8,
        kind: SepItemKind,
        boundary_before: bool,
        sep_run_before: u8,
    }
    #[derive(Clone, Copy)]
    struct SepPending {
        start: usize,
        end: usize,
        pattern: &'static str,
        is_tail: bool,
        anchors: usize,
        wildcards: usize,
        framed: bool,
        first_literal: bool,
        start_aligned: bool,
        end_aligned: Option<bool>,
        prefix_letter: bool,
    }
    impl SepPending {
        /// Anchored-wildcard judgement, mirroring
        /// `anchored_pattern_eq`: `whole` here is a
        /// fragment-aligned match (start at a fragment
        /// start or at a leading separator with no
        /// prefix fragment, end at a fragment end or
        /// at a trailing separator), so `ke-value=`
        /// and `vault-ke-value=` judge as the symbol
        /// twin `ke$-value=` does, while `check-in=`
        /// reading `?in` and `bike-value=` reading
        /// `ke?` stand as their symbol twins do.
        /// `None` while the end alignment is unknown
        /// and the verdict depends on it.
        fn anchored(&self) -> Option<bool> {
            if self.wildcards == 0 {
                return Some(true);
            }
            if self.anchors < 2 {
                if self.anchors == 1 && self.pattern.len() == 3 && self.first_literal {
                    let whole = self.start_aligned && self.end_aligned?;
                    return Some(whole);
                }
                return Some(false);
            }
            if self.is_tail && self.prefix_letter {
                return Some(true);
            }
            if self.framed {
                return Some(self.anchors > self.wildcards);
            }
            if self.anchors >= self.wildcards + 2 {
                return Some(true);
            }
            if self.anchors <= self.wildcards {
                return Some(false);
            }
            let whole = self.start_aligned && self.end_aligned?;
            Some(whole)
        }
    }
    #[derive(Default, Clone)]
    struct SepVariant {
        items: std::collections::VecDeque<SepItem>,
        start_index: usize,
        total_len: usize,
        pending: Vec<SepPending>,
        armed: bool,
        pending_boundary: bool,
        sep_run: u8,
        prev_digit: bool,
        first_letter: Option<usize>,
        last_boundary_pos: Option<usize>,
    }
    impl SepVariant {
        fn item_at(&self, index: usize) -> Option<SepItem> {
            if index < self.start_index {
                return None;
            }
            self.items.get(index - self.start_index).copied()
        }
        fn prefix_letter(&self, start: usize) -> bool {
            self.first_letter.is_some_and(|first| first < start)
        }
        fn push_item(&mut self, ch: u8, kind: SepItemKind) {
            // Once armed, no further detect/shield work
            // in this variant can change the assignment
            // verdict; separator-dense floods
            // (`p-n-` repeated) must not pay for it per
            // item. `finish_assignment` still resets.
            if self.armed {
                self.pending_boundary = false;
                self.sep_run = 0;
                self.prev_digit = false;
                self.total_len += 1;
                return;
            }
            // A pending match ending at the previous
            // item is fragment-final only if a boundary
            // intervened (that boundary already marked
            // it); a following item in the same fragment
            // makes it a head/medial match.
            if !self.pending_boundary {
                for pending in &mut self.pending {
                    if pending.end == self.total_len && pending.end_aligned.is_none() {
                        pending.end_aligned = Some(false);
                    }
                }
            }
            let item = SepItem {
                ch,
                kind,
                boundary_before: self.pending_boundary,
                sep_run_before: self.sep_run,
            };
            self.pending_boundary = false;
            self.sep_run = 0;
            self.prev_digit = false;
            if kind == SepItemKind::Letter && self.first_letter.is_none() {
                self.first_letter = Some(self.total_len);
            }
            self.items.push_back(item);
            self.total_len += 1;
            while self.items.len() > 96 {
                self.items.pop_front();
                self.start_index += 1;
            }
            self.detect_on_item();
            if kind == SepItemKind::Wildcard {
                // A benign word may end before a wildcard
                // item (`secre-tary$=`, `secre-tary2=` in
                // the wildcard digit readings).
                self.shield_check(self.total_len - 1);
            }
            self.cleanup();
        }
        fn push_letter(&mut self, c: char) {
            let c = if c == 'z' { 's' } else { c };
            self.push_item(c as u8, SepItemKind::Letter);
        }
        fn boundary(&mut self, structural: bool) {
            if self.armed {
                if structural {
                    self.sep_run = self.sep_run.saturating_add(1).min(32);
                }
                self.pending_boundary = true;
                self.last_boundary_pos = Some(self.total_len);
                return;
            }
            if structural {
                self.sep_run = self.sep_run.saturating_add(1).min(32);
            }
            self.pending_boundary = true;
            self.last_boundary_pos = Some(self.total_len);
            for pending in &mut self.pending {
                if pending.end == self.total_len && pending.end_aligned.is_none() {
                    pending.end_aligned = Some(true);
                }
            }
            // A benign word may end at this boundary
            // (`secre-tary-general=`).
            self.shield_check(self.total_len);
            self.cleanup();
        }
        fn finish_assignment(&mut self) -> bool {
            if self.armed {
                *self = SepVariant::default();
                return true;
            }
            if self.sep_run > 0 {
                let run = self.sep_run as usize;
                let end = self.total_len;
                self.detect_boundary_end(run, end);
            }
            for pending in &mut self.pending {
                if pending.end_aligned.is_none() {
                    pending.end_aligned = Some(true);
                }
            }
            self.shield_check(self.total_len);
            let armed = self.armed
                || self
                    .pending
                    .iter()
                    .any(|pending| pending.anchored() == Some(true));
            *self = SepVariant::default();
            armed
        }
        fn cleanup(&mut self) {
            let total = self.total_len;
            let mut armed = self.armed;
            self.pending.retain(|pending| match pending.anchored() {
                Some(false) => false,
                // Held pending while a benign alignment
                // covering the match could still complete
                // (a benign span is at most 34 items:
                // anchors outnumber wildcards over at
                // most a 17-letter plural form).
                Some(true) => {
                    if total.saturating_sub(pending.start) > 40 {
                        armed = true;
                        false
                    } else {
                        true
                    }
                }
                None => true,
            });
            self.armed = armed;
        }
        fn add_pending(
            &mut self,
            start: usize,
            end: usize,
            pattern: &'static str,
            is_tail: bool,
            wildcards: usize,
            framed: bool,
            first_literal: bool,
            start_aligned: bool,
            end_aligned: Option<bool>,
        ) {
            let prefix_letter = self.prefix_letter(start);
            if is_tail && !prefix_letter {
                return;
            }
            if self
                .pending
                .iter()
                .any(|p| p.start == start && p.end == end && p.pattern == pattern)
            {
                return;
            }
            self.pending.push(SepPending {
                start,
                end,
                pattern,
                is_tail,
                anchors: pattern.len() - wildcards,
                wildcards,
                framed,
                first_literal,
                start_aligned,
                end_aligned,
                prefix_letter,
            });
            // A trailing-boundary match is detected only
            // once the following fragment starts, after
            // the boundary that could end a benign span
            // at its end; check that span now.
            let end_boundary_known = end_aligned == Some(true)
                || self
                    .item_at(end)
                    .is_some_and(|it| it.boundary_before || it.kind == SepItemKind::Wildcard);
            if end_boundary_known {
                self.shield_check(end);
            }
        }
        /// Walk pattern tokens backwards from item
        /// `end` (exclusive), consuming items and the
        /// separator runs before them as wildcard
        /// tokens. Returns the first item index, the
        /// wildcard count, whether a separator token
        /// was consumed, whether the match starts on a
        /// separator token, and whether its first token
        /// is a literal letter.
        fn walk_back(&self, end: usize, pattern: &str) -> Option<(usize, usize, bool, bool, bool)> {
            let bytes = pattern.as_bytes();
            let mut p = bytes.len();
            let mut i = end;
            let mut wildcards = 0usize;
            let mut boundary_included = false;
            loop {
                if i == 0 {
                    return None;
                }
                let item = self.item_at(i - 1)?;
                p -= 1;
                if item.ch == b'?' {
                    wildcards += 1;
                } else if item.ch != bytes[p] {
                    return None;
                }
                if p == 0 {
                    return Some((i - 1, wildcards, boundary_included, false, item.ch != b'?'));
                }
                let run = item.sep_run_before as usize;
                if run > 0 {
                    let take = run.min(p);
                    wildcards += take;
                    boundary_included = true;
                    p -= take;
                    if p == 0 {
                        return Some((i - 1, wildcards, boundary_included, true, false));
                    }
                }
                i -= 1;
            }
        }
        fn start_aligned(&self, start: usize, start_on_boundary: bool) -> bool {
            if start_on_boundary {
                // A leading separator consumed as a
                // letter is fragment-aligned only with
                // no prefix fragment (`-in=` judges,
                // `check-in=` reading `?in` stands).
                start == 0
            } else {
                start == 0 || self.item_at(start).is_some_and(|item| item.boundary_before)
            }
        }
        fn detect_on_item(&mut self) {
            let n = self.total_len;
            if n == 0 {
                return;
            }
            let Some(cur) = self.item_at(n - 1) else {
                return;
            };
            // A separator-involving match is at most 14
            // items long, so detection only runs near a
            // boundary.
            let near_boundary = self
                .last_boundary_pos
                .is_some_and(|pos| n.saturating_sub(pos) <= 18);
            if !near_boundary && cur.sep_run_before == 0 {
                return;
            }
            const TAIL_WORDS: &[&str] = &["word", "words", "code", "phrase", "pair"];
            let patterns = STRONG_NOUNS
                .iter()
                .map(|p| (*p, false))
                .chain(MEDIUM_NOUNS.iter().map(|p| (*p, false)))
                .chain(WEAK_NOUNS.iter().map(|p| (*p, false)))
                .chain(TAIL_WORDS.iter().map(|p| (*p, true)));
            for (pattern, is_tail) in patterns {
                let last = pattern.as_bytes()[pattern.len() - 1];
                if cur.ch != b'?' && cur.ch != last {
                    continue;
                }
                // Joined reading: the noun letters cross
                // a separator boundary inside the span.
                let len = pattern.len();
                if len <= n && n - len >= self.start_index {
                    let start = n - len;
                    let mut ok = true;
                    let mut boundary_inside = false;
                    let mut wildcards = 0usize;
                    for index in start..n {
                        let Some(item) = self.item_at(index) else {
                            ok = false;
                            break;
                        };
                        if item.ch == b'?' {
                            wildcards += 1;
                        } else if item.ch != pattern.as_bytes()[index - start] {
                            ok = false;
                            break;
                        }
                        if index > start && item.boundary_before {
                            boundary_inside = true;
                        }
                    }
                    if ok && boundary_inside {
                        let first_literal = self.item_at(start).is_some_and(|item| item.ch != b'?');
                        let start_aligned = self.start_aligned(start, false);
                        self.add_pending(
                            start,
                            n,
                            pattern,
                            is_tail,
                            wildcards,
                            first_literal && cur.ch != b'?',
                            first_literal,
                            start_aligned,
                            None,
                        );
                    }
                }
                // Substitution reading: separator
                // characters are one-letter wildcard
                // tokens inside the match.
                if let Some((start, wildcards, boundary_included, on_boundary, first_literal)) =
                    self.walk_back(n, pattern)
                {
                    if boundary_included {
                        let start_aligned = self.start_aligned(start, on_boundary);
                        self.add_pending(
                            start,
                            n,
                            pattern,
                            is_tail,
                            wildcards,
                            first_literal && cur.ch != b'?',
                            first_literal,
                            start_aligned,
                            None,
                        );
                    }
                }
            }
            if cur.sep_run_before > 0 {
                let run = cur.sep_run_before as usize;
                self.detect_boundary_end(run, n - 1);
            }
        }
        /// Matches ending on the separator run before
        /// item `end` (`ke-value=` reading `ke?`,
        /// `secre-value=` reading `secre?`,
        /// `p--value=` reading `p??`): the trailing
        /// separator is a wildcard token and the match
        /// is fragment-final, as the symbol twin
        /// `ke$-value=` is a whole spliced segment.
        fn detect_boundary_end(&mut self, run: usize, end: usize) {
            if end == 0 {
                return;
            }
            let Some(prev) = self.item_at(end - 1) else {
                return;
            };
            const TAIL_WORDS: &[&str] = &["word", "words", "code", "phrase", "pair"];
            let patterns = STRONG_NOUNS
                .iter()
                .map(|p| (*p, false))
                .chain(MEDIUM_NOUNS.iter().map(|p| (*p, false)))
                .chain(WEAK_NOUNS.iter().map(|p| (*p, false)))
                .chain(TAIL_WORDS.iter().map(|p| (*p, true)));
            for (pattern, is_tail) in patterns {
                for take in 1..=run.min(pattern.len() - 1) {
                    let prefix = &pattern[..pattern.len() - take];
                    let last = prefix.as_bytes()[prefix.len() - 1];
                    if prev.ch != b'?' && prev.ch != last {
                        continue;
                    }
                    if let Some((start, wildcards, _, on_boundary, first_literal)) =
                        self.walk_back(end, prefix)
                    {
                        let start_aligned = self.start_aligned(start, on_boundary);
                        self.add_pending(
                            start,
                            end,
                            pattern,
                            is_tail,
                            wildcards + take,
                            false,
                            first_literal,
                            start_aligned,
                            Some(true),
                        );
                    }
                }
            }
        }
        /// Discard pending matches contained in an exact
        /// benign word (plural forms included) whose
        /// span ends at `be`, where the caller has
        /// established that `be` is an alignment point
        /// (a boundary, a wildcard item, or the
        /// assignment). The benign span itself may be
        /// split by separators or wildcards
        /// (`secre-tary=`, `dress-co-de=`), with literal
        /// anchors outnumbering wildcards, mirroring
        /// the spliced benign judgement.
        fn shield_check(&mut self, be: usize) {
            if self.pending.is_empty() || be == 0 || self.armed {
                return;
            }
            // Only spans that could contain a pending
            // match are worth checking.
            let max_start = self.pending.iter().map(|p| p.start).max().unwrap_or(0);
            if self.pending.iter().all(|p| p.end > be) {
                return;
            }
            // Materialise the at-most-40-item window
            // once, with prefix letter counts, instead
            // of re-walking overlapping spans through
            // the deque at every boundary while a match
            // is pending (separator floods reach this
            // check constantly). A benign span's literal
            // letters number 4..=17 (the pattern form
            // can carry wildcards, `auth??` for
            // `author`) and outnumber its
            // wildcards, which the prefix counts judge
            // in O(1) per candidate start.
            let window_start = be.saturating_sub(40).max(self.start_index);
            let mut window = [SepItem {
                ch: b'?',
                kind: SepItemKind::Wildcard,
                boundary_before: false,
                sep_run_before: 0,
            }; 40];
            let mut letters_prefix = [0usize; 41];
            let window_len = be - window_start;
            for offset in 0..window_len {
                let Some(item) = self.item_at(window_start + offset) else {
                    return;
                };
                window[offset] = item;
                letters_prefix[offset + 1] = letters_prefix[offset] + usize::from(item.ch != b'?');
            }
            let mut shields: Vec<(usize, usize)> = Vec::new();
            for bs in window_start..be {
                if bs > max_start {
                    break;
                }
                let offset = bs - window_start;
                let len = be - bs;
                if len < 6 {
                    break;
                }
                let letters = letters_prefix[window_len] - letters_prefix[offset];
                if !(4..=17).contains(&letters) || letters * 2 <= len {
                    continue;
                }
                let aligned = bs == 0
                    || window[offset].boundary_before
                    || (bs > 0
                        && self
                            .item_at(bs - 1)
                            .is_some_and(|item| item.kind == SepItemKind::Wildcard));
                if aligned && Self::span_is_benign(&window[offset..window_len]) {
                    shields.push((bs, be));
                }
            }
            if !shields.is_empty() {
                self.pending.retain(|pending| {
                    !shields
                        .iter()
                        .any(|(bs, be)| *bs <= pending.start && pending.end <= *be)
                });
            }
        }
        fn span_is_benign(items: &[SepItem]) -> bool {
            let len = items.len();
            if !(6..=40).contains(&len) {
                return false;
            }
            // Allocation-free: separator floods reach
            // this check at every boundary while a
            // match is pending.
            let mut form = [0u8; 40];
            let mut stripped = [0u8; 40];
            let mut stripped_len = 0usize;
            let mut wildcards = 0usize;
            for (index, item) in items.iter().enumerate() {
                form[index] = item.ch;
                if item.ch == b'?' {
                    wildcards += 1;
                } else {
                    stripped[stripped_len] = item.ch;
                    stripped_len += 1;
                }
            }
            if len - wildcards <= wildcards || stripped_len > 17 {
                return false;
            }
            fn form_matches_benign(form: &[u8], pattern: bool) -> bool {
                fn eq(form: &[u8], expected: impl Iterator<Item = u8>, pattern: bool) -> bool {
                    form.iter()
                        .copied()
                        .zip(expected)
                        .all(|(f, e)| f == e || (pattern && f == b'?'))
                }
                BENIGN_SEGMENTS.iter().any(|word| {
                    let word = word.as_bytes();
                    ["", "s", "es"].iter().any(|suffix| {
                        form.len() == word.len() + suffix.len()
                            && eq(form, word.iter().copied().chain(suffix.bytes()), pattern)
                    }) || (word.ends_with(b"y")
                        && form.len() == word.len() + 2
                        && eq(
                            form,
                            word[..word.len() - 1]
                                .iter()
                                .copied()
                                .chain(b"ies".iter().copied()),
                            pattern,
                        ))
                })
            }
            form_matches_benign(&stripped[..stripped_len], false)
                || (len <= 17 && form_matches_benign(&form[..len], true))
        }
    }
    /// The separator-splice reading under the same
    /// ten digit/unfolded variants as the segment
    /// group, so digit and unfolded splices compose
    /// with separator splices (`s3cre-t=`,
    /// `secr\u{e9}-t=` judge; `m0n-key=` stands).
    #[derive(Default)]
    struct SepReading {
        variants: [SepVariant; 10],
        // As in `KeySegmentGroup`: identical readings
        // are fed once until a digit/unfolded letter
        // diverges them.
        diverged: bool,
    }
    impl SepReading {
        fn diverge(&mut self) {
            if !self.diverged {
                for index in 1..10 {
                    self.variants[index] = self.variants[0].clone();
                }
                self.diverged = true;
            }
        }
        fn push_letter(&mut self, c: char) {
            if !self.diverged {
                self.variants[0].push_letter(c);
                return;
            }
            for variant in &mut self.variants {
                variant.push_letter(c);
            }
        }
        fn push_symbol(&mut self) {
            if !self.diverged {
                self.variants[0].push_item(b'?', SepItemKind::Wildcard);
                return;
            }
            for variant in &mut self.variants {
                variant.push_item(b'?', SepItemKind::Wildcard);
            }
        }
        fn push_unfolded(&mut self) {
            self.diverge();
            for (index, variant) in self.variants.iter_mut().enumerate() {
                if index & 1 == 0 {
                    variant.push_item(b'?', SepItemKind::Wildcard);
                } else {
                    variant.prev_digit = false;
                }
            }
        }
        fn push_digit(&mut self, c: char) {
            self.diverge();
            let leet = match c {
                '0' => 'o',
                '1' => 'i',
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                _ => '?',
            };
            for (index, variant) in self.variants.iter_mut().enumerate() {
                let collapsed = variant.prev_digit;
                let leet_kind = if leet == '?' {
                    SepItemKind::Wildcard
                } else {
                    SepItemKind::Leet
                };
                match index / 2 {
                    0 => {}
                    1 => variant.push_item(leet as u8, leet_kind),
                    2 => variant.push_item(b'?', SepItemKind::Wildcard),
                    3 if !collapsed => variant.push_item(leet as u8, leet_kind),
                    4 if !collapsed => variant.push_item(b'?', SepItemKind::Wildcard),
                    _ => {}
                }
                variant.prev_digit = true;
            }
        }
        fn boundary(&mut self, structural: bool) {
            if !self.diverged {
                self.variants[0].boundary(structural);
                return;
            }
            for variant in &mut self.variants {
                variant.boundary(structural);
            }
        }
        fn finish_assignment(&mut self) -> bool {
            let mut armed = false;
            if self.diverged {
                for variant in &mut self.variants {
                    armed |= variant.finish_assignment();
                }
            } else {
                armed = self.variants[0].finish_assignment();
            }
            self.diverged = false;
            armed
        }
    }

    /// Fold an accented Latin letter to its base
    /// letter(s); `None` for anything else.
    fn fold_accent(c: char) -> Option<&'static str> {
        Some(match c {
            'à'..='å' | 'À'..='Å' | 'ā'..='ą' | 'Ā'..='Ą' => "a",
            'æ' | 'Æ' => "ae",
            'ç' | 'Ç' | 'ć'..='č' | 'Ć'..='Č' => "c",
            'ď'..='đ' | 'Ď'..='Đ' | 'ð' | 'Ð' => "d",
            'è'..='ë' | 'È'..='Ë' | 'ē'..='ě' | 'Ē'..='Ě' => "e",
            'ĝ'..='ģ' | 'Ĝ'..='Ģ' => "g",
            'ĥ'..='ħ' | 'Ĥ'..='Ħ' => "h",
            'ì'..='ï' | 'Ì'..='Ï' | 'ĩ'..='ı' | 'Ĩ'..='İ' => "i",
            'ĵ' | 'Ĵ' => "j",
            'ķ'..='ĸ' | 'Ķ' => "k",
            'ĺ'..='ł' | 'Ĺ'..='Ł' => "l",
            'ñ' | 'Ñ' | 'ń'..='ŋ' | 'Ń'..='Ŋ' => "n",
            'ò'..='ö' | 'ø' | 'Ò'..='Ö' | 'Ø' | 'ō'..='ő' | 'Ō'..='Ő' => "o",
            'œ' | 'Œ' => "oe",
            'ŕ'..='ř' | 'Ŕ'..='Ř' => "r",
            'ś'..='š' | 'Ś'..='Š' | 'ſ' => "s",
            'ß' => "ss",
            'ţ'..='ŧ' | 'Ţ'..='Ŧ' | 'þ' | 'Þ' => "t",
            'ù'..='ü' | 'Ù'..='Ü' | 'ũ'..='ű' | 'Ũ'..='Ű' => "u",
            'ŵ' | 'Ŵ' => "w",
            'ý' | 'ÿ' | 'Ý' | 'ŷ'..='Ÿ' => "y",
            'ź'..='ž' | 'Ź'..='Ž' => "z",
            // Cyrillic/Greek homoglyphs of Latin letters.
            '\u{430}' | '\u{410}' | '\u{3b1}' | '\u{391}' => "a",
            '\u{435}' | '\u{415}' | '\u{3b5}' | '\u{395}' => "e",
            '\u{43e}' | '\u{41e}' | '\u{3bf}' | '\u{39f}' => "o",
            '\u{440}' | '\u{420}' | '\u{3c1}' | '\u{3a1}' => "p",
            '\u{441}' | '\u{421}' => "c",
            '\u{443}' | '\u{423}' | '\u{3c5}' | '\u{3a5}' => "y",
            '\u{445}' | '\u{425}' | '\u{3c7}' | '\u{3a7}' => "x",
            '\u{456}' | '\u{406}' | '\u{3b9}' | '\u{399}' => "i",
            '\u{458}' | '\u{408}' => "j",
            '\u{455}' | '\u{405}' => "s",
            '\u{4bb}' | '\u{4ba}' => "h",
            '\u{3c4}' | '\u{3a4}' => "t",
            '\u{3ba}' | '\u{39a}' => "k",
            '\u{3bd}' | '\u{39d}' => "v",
            '\u{3b2}' | '\u{392}' => "b",
            '\u{3b3}' | '\u{393}' => "g",
            '\u{3b4}' | '\u{394}' => "d",
            '\u{3b6}' | '\u{396}' => "z",
            '\u{3b7}' | '\u{397}' => "n",
            '\u{3b8}' | '\u{398}' => "o",
            '\u{3bb}' | '\u{39b}' => "l",
            '\u{3bc}' | '\u{39c}' => "m",
            '\u{3be}' | '\u{39e}' => "x",
            '\u{3c0}' | '\u{3a0}' => "p",
            '\u{3c3}' | '\u{3c2}' | '\u{3a3}' => "s",
            '\u{3c6}' | '\u{3a6}' => "f",
            '\u{3c8}' | '\u{3a8}' => "y",
            '\u{3c9}' | '\u{3a9}' => "o",
            '\u{432}' | '\u{412}' => "b",
            '\u{43a}' | '\u{41a}' => "k",
            '\u{43c}' | '\u{41c}' => "m",
            '\u{43d}' | '\u{41d}' => "h",
            '\u{442}' | '\u{422}' => "t",
            '\u{454}' | '\u{404}' => "e",
            _ => return None,
        })
    }

    /// Fold a script-variant Latin letter (enclosed,
    /// mathematical alphanumeric, regional indicator,
    /// squared, letterlike, modifier) to its base
    /// letter by category range, not by enumerating
    /// spellings: `\u{24ab}assword=` (parenthesised p)
    /// and `\u{1d429}assword=` (mathematical bold p)
    /// judge as `password=`.
    fn fold_script(c: char) -> Option<char> {
        let cp = c as u32;
        // Mathematical alphanumeric blocks: thirteen
        // styles, each 52 consecutive codepoints
        // (A-Z then a-z; a few slots are reserved where
        // a letterlike symbol substitutes, and folding
        // those codepoints anyway is fail-closed).
        for start in [
            0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0, 0x1d504, 0x1d538, 0x1d56c, 0x1d5a0,
            0x1d5d4, 0x1d608, 0x1d63c, 0x1d670,
        ] {
            if (start..start + 52).contains(&cp) {
                let offset = cp - start;
                let base = if offset < 26 { b'a' } else { b'a' - 26 };
                return Some(char::from(base + offset as u8));
            }
        }
        // Enclosed / squared / regional-indicator
        // Latin letters, each a 26-letter run.
        for start in [
            0x24b6,  // circled A-Z
            0x24d0,  // circled a-z
            0x249c,  // parenthesised a-z
            0x1f130, // squared A-Z
            0x1f150, // negative circled A-Z
            0x1f170, // negative squared A-Z
            0x1f1e6, // regional indicator A-Z
            0xff21,  // fullwidth A-Z
            0xff41,  // fullwidth a-z
        ] {
            if (start..start + 26).contains(&cp) {
                return Some(char::from(b'a' + (cp - start) as u8));
            }
        }
        Some(match c {
            // Letterlike symbols.
            '\u{2102}' | '\u{212d}' => 'c',
            '\u{210b}' | '\u{210c}' | '\u{210d}' => 'h',
            '\u{2110}' | '\u{2111}' => 'i',
            '\u{2112}' | '\u{2113}' => 'l',
            '\u{2115}' => 'n',
            '\u{2119}' | '\u{2117}' => 'p',
            '\u{211a}' => 'q',
            '\u{211b}' | '\u{211c}' | '\u{211e}' => 'r',
            '\u{2124}' => 'z',
            '\u{212c}' => 'b',
            '\u{2130}' | '\u{212f}' | '\u{213c}' => 'e',
            '\u{2131}' => 'f',
            '\u{2133}' => 'm',
            '\u{2134}' => 'o',
            '\u{2135}' => 'a',
            '\u{212a}' => 'k',
            '\u{212b}' => 'a',
            '\u{212e}' => 'e',
            '\u{2136}' => 'g',
            '\u{2138}' => 'k',
            '\u{2139}' => 'i',
            // Small-capital letters (phonetic/IPA
            // extensions and Latin Extended-D): the
            // small-cap alphabet is scattered across
            // blocks, so it folds by letter, not range
            // (`\u{1d18}assword=` is `password=`).
            '\u{1d00}' => 'a',
            '\u{299}' => 'b',
            '\u{1d04}' => 'c',
            '\u{1d05}' => 'd',
            '\u{1d07}' => 'e',
            '\u{a730}' => 'f',
            '\u{262}' => 'g',
            '\u{29c}' => 'h',
            '\u{1d0a}' => 'j',
            '\u{1d0b}' => 'k',
            '\u{29f}' => 'l',
            '\u{1d0d}' => 'm',
            '\u{274}' => 'n',
            '\u{1d0f}' => 'o',
            '\u{1d18}' | '\u{1d28}' => 'p',
            '\u{a7af}' => 'q',
            '\u{280}' => 'r',
            '\u{a731}' => 's',
            '\u{1d1b}' => 't',
            '\u{1d1c}' => 'u',
            '\u{1d20}' => 'v',
            '\u{1d21}' => 'w',
            '\u{28f}' => 'y',
            '\u{1d22}' => 'z',
            '\u{1d26}' => 'g',
            '\u{1d27}' => 'l',
            '\u{1d29}' => 'p',
            '\u{1d2a}' => 'y',
            // Modifier / superscript small letters.
            '\u{1d43}' => 'a',
            '\u{1d47}' => 'b',
            '\u{1d9c}' => 'c',
            '\u{1d48}' => 'd',
            '\u{1d49}' => 'e',
            '\u{1da0}' => 'f',
            '\u{1d4d}' => 'g',
            '\u{2b0}' => 'h',
            '\u{207f}' => 'n',
            '\u{2071}' => 'i',
            '\u{2b2}' => 'j',
            '\u{1d4f}' => 'k',
            '\u{2e1}' => 'l',
            '\u{1d50}' => 'm',
            '\u{1d52}' => 'o',
            '\u{1d56}' => 'p',
            '\u{2b3}' => 'r',
            '\u{2e2}' => 's',
            '\u{1d57}' => 't',
            '\u{1d58}' => 'u',
            '\u{1d5b}' => 'v',
            '\u{2b7}' => 'w',
            '\u{2e3}' => 'x',
            '\u{2b8}' => 'y',
            '\u{1dbb}' => 'z',
            '\u{2090}' => 'a',
            '\u{2091}' => 'e',
            '\u{2092}' => 'o',
            '\u{2093}' => 'x',
            '\u{2095}' => 'h',
            '\u{2096}' => 'k',
            '\u{2097}' => 'l',
            '\u{2098}' => 'm',
            '\u{2099}' => 'n',
            '\u{209a}' => 'p',
            '\u{209b}' => 's',
            '\u{209c}' => 't',
            '\u{1d62}' => 'i',
            '\u{1d63}' => 'r',
            '\u{1d64}' => 'u',
            '\u{1d65}' => 'v',
            _ => return None,
        })
    }

    /// Fold any letter variant to its base letter(s):
    /// accented/homoglyph first, then script variants.
    fn fold_letter(c: char) -> Option<(char, Option<char>)> {
        if let Some(base) = fold_accent(c) {
            let mut chars = base.chars();
            let first = chars.next()?;
            return Some((first, chars.next()));
        }
        fold_script(c).map(|base| (base, None))
    }

    /// Decode percent escapes, literal backslash
    /// escapes (`\uXXXX`, `\u{...}`, `\UXXXXXXXX`,
    /// `\xXX`, `\x{...}`, `\o{...}`, octal `\ooo`), and
    /// HTML entities (numeric and named, with or
    /// without the trailing semicolon), so an encoded
    /// separator, assignment, or letter (`api%5fkey=`,
    /// `password%3d…`, `pass\u0077ord=`,
    /// `pass\u{0077}ord=`, `pass&#119ord=`,
    /// `pass&wopf;ord=`, `token&equalsx`) is judged on
    /// its revealed form. Decoding repeats to a
    /// fixpoint for multiply-encoded text
    /// (`token%2525253d…`); every pass strictly
    /// shrinks the text, and the pass count is capped
    /// so hostile nesting stays linear. Returns the
    /// decoded text and whether decodable escape
    /// markers remain after the cap: residual markers
    /// fail closed in the caller rather than leaking
    /// past a finite decode bound. `None` when nothing
    /// decoded.
    fn decode_escapes(text: &str) -> Option<(String, bool)> {
        fn hex_val(b: u8) -> Option<u32> {
            match b {
                b'0'..=b'9' => Some(u32::from(b - b'0')),
                b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
                b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
                _ => None,
            }
        }
        /// Fixed-width escape value at `start`, in any
        /// radix (`\uXXXX`, `\xXX`, `%uXXXX`, plain
        /// `%XX`, octal `\ooo`), with the over-long
        /// zero-padded form folded in: when the
        /// fixed-width value is still a control
        /// character and more digits of the radix
        /// follow, the escape is the longer zero-padded
        /// spelling of a later character
        /// (`pass\\u00077ord=`, `pass%00077ord=`, and
        /// `pass\\000167ord=` are all `password=`, the
        /// fixed-width form alone would leave the
        /// trailing digits as text), so digits are
        /// consumed until the value leaves the control
        /// range. Every fixed-width form shares this
        /// extension, so none of them expires on a
        /// longer zero pad. A fixed-width value that
        /// is already a printable character never
        /// extends, so following digits/hex letters
        /// stay text. Returns the character and digits
        /// consumed.
        fn fixed_width(
            bytes: &[u8],
            start: usize,
            digits: usize,
            radix: u32,
        ) -> (Option<char>, usize) {
            let digit_val = |b: u8| hex_val(b).filter(|v| *v < radix);
            let mut value: u32 = 0;
            let mut consumed = 0;
            while consumed < digits {
                match bytes.get(start + consumed).and_then(|d| digit_val(*d)) {
                    Some(v) => {
                        value = value.saturating_mul(radix).saturating_add(v);
                        consumed += 1;
                    }
                    None => return (None, consumed),
                }
            }
            if bytes[start] == b'0' {
                while value < 0x20 {
                    match bytes.get(start + consumed).and_then(|d| digit_val(*d)) {
                        Some(v) => {
                            value = value.saturating_mul(radix).saturating_add(v);
                            consumed += 1;
                        }
                        None => break,
                    }
                }
            }
            (char::from_u32(value), consumed)
        }
        /// Named HTML entity to its character, judged
        /// case-insensitively (fail-closed): separator
        /// names, math-letter names (`wopf`, `afr`,
        /// `ascr` — a letter plus a script suffix), and
        /// accented-letter names (`eacute`, `agrave` —
        /// a letter plus an accent suffix, folded to
        /// the base letter).
        fn named_entity(body: &str) -> Option<char> {
            let lower = body.to_ascii_lowercase();
            let named = match lower.as_str() {
                "equals" => '=',
                "colon" => ':',
                "lowbar" => '_',
                "hyphen" | "dash" => '-',
                "period" => '.',
                "sol" => '/',
                "plus" => '+',
                "commat" => '@',
                "num" => '#',
                "percnt" => '%',
                "ast" => '*',
                "bsol" => '\\',
                "verbar" => '|',
                "tilde" => '~',
                "grave" => '`',
                "excl" => '!',
                "dollar" => '$',
                "hat" => '^',
                "lpar" => '(',
                "rpar" => ')',
                "lsqb" => '[',
                "rsqb" => ']',
                "lcub" => '{',
                "rcub" => '}',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                "amp" => '&',
                "semi" => ';',
                "comma" => ',',
                "quest" => '?',
                "tab" => '\t',
                "newline" => '\n',
                "nbsp" => ' ',
                "szlig" => 'ß',
                "aelig" => 'æ',
                "oelig" => 'œ',
                "eth" => 'ð',
                "thorn" => 'þ',
                "oslash" => 'ø',
                "aring" => 'å',
                "ccedil" => 'ç',
                // Greek letter names decode to the
                // Greek letter, which the segment fold
                // then maps to its Latin base
                // (`p&alpha;ssword=`, `&pi;assword=`,
                // `pass&omega;rd=` judge as `password=`).
                "alpha" => 'α',
                "beta" => 'β',
                "gamma" => 'γ',
                "delta" => 'δ',
                "epsilon" => 'ε',
                "zeta" => 'ζ',
                "eta" => 'η',
                "theta" | "thetasym" => 'θ',
                "iota" => 'ι',
                "kappa" => 'κ',
                "lambda" => 'λ',
                "mu" => 'μ',
                "nu" => 'ν',
                "xi" => 'ξ',
                "omicron" => 'ο',
                "pi" | "piv" => 'π',
                "rho" => 'ρ',
                "sigma" => 'σ',
                "sigmaf" => 'ς',
                "tau" => 'τ',
                "upsilon" | "upsih" => 'υ',
                "phi" => 'φ',
                "chi" => 'χ',
                "psi" => 'ψ',
                "omega" => 'ω',
                _ => {
                    let bytes = lower.as_bytes();
                    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() {
                        let suffix = &lower[1..];
                        if matches!(suffix, "opf" | "fr" | "scr")
                            || matches!(
                                suffix,
                                "acute"
                                    | "grave"
                                    | "uml"
                                    | "circ"
                                    | "tilde"
                                    | "ring"
                                    | "cedil"
                                    | "caron"
                                    | "breve"
                                    | "macr"
                                    | "ogon"
                                    | "dblac"
                                    | "dot"
                                    | "slash"
                            )
                        {
                            return Some(char::from(bytes[0]));
                        }
                    }
                    return None;
                }
            };
            Some(named)
        }
        fn one_pass(text: &str) -> Option<String> {
            let bytes = text.as_bytes();
            let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
            let mut changed = false;
            let mut i = 0;
            while i < bytes.len() {
                let b = bytes[i];
                // Percent-u escape: `%u0077` is `w`
                // (and the over-long zero-padded
                // `%u00077` likewise, via the shared
                // fixed-width extension below).
                if b == b'%'
                    && i + 6 <= bytes.len()
                    && matches!(bytes[i + 1], b'u' | b'U')
                    && bytes[i + 2..i + 6].iter().all(|d| hex_val(*d).is_some())
                {
                    let (c, consumed) = fixed_width(bytes, i + 2, 4, 16);
                    if let Some(c) = c {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                        i += 2 + consumed;
                        changed = true;
                        continue;
                    }
                }
                // Percent escape: `%5f`, `%3d`, and the
                // over-long zero-padded `%00077` (`w`)
                // via the shared fixed-width extension.
                // The unextended form stays a single
                // byte, so UTF-8 percent sequences
                // (`%cc%81`) still decode bytewise; only
                // an extended escape encodes a character.
                if b == b'%' && i + 2 < bytes.len() {
                    if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                        let (extended, consumed) = fixed_width(bytes, i + 1, 2, 16);
                        if consumed > 2 {
                            if let Some(c) = extended {
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                                i += 1 + consumed;
                                changed = true;
                                continue;
                            }
                        }
                        out.push((hi * 16 + lo) as u8);
                        i += 3;
                        changed = true;
                        continue;
                    }
                }
                // Literal backslash escapes: `\uXXXX`,
                // `\u{...}`, `\UXXXXXXXX`, `\xXX`,
                // `\x{...}`, `\o{...}`, octal `\ooo`.
                if b == b'\\' && i + 1 < bytes.len() {
                    let kind = bytes[i + 1];
                    let decoded: Option<(char, usize)> = if matches!(kind, b'u' | b'x' | b'o')
                        && i + 2 < bytes.len()
                        && bytes[i + 2] == b'{'
                    {
                        // Brace form: digits up to `}`.
                        let radix = if kind == b'o' { 8 } else { 16 };
                        let mut value: u32 = 0;
                        let mut j = i + 3;
                        let mut digits = 0;
                        // Digit count is unbounded (value
                        // saturates): a nine-digit
                        // zero-padded brace escape
                        // (`\u{000000077}`) is the same
                        // character, not a leak past a
                        // finite digit cap. The scan is
                        // linear: it stops at the first
                        // non-digit, and a digit run is
                        // walked once.
                        while j < bytes.len() && bytes[j] != b'}' {
                            match hex_val(bytes[j]).filter(|v| *v < radix) {
                                Some(v) => {
                                    value = value
                                        .saturating_mul(radix)
                                        .saturating_add(v)
                                        .min(0x11_0000);
                                    j += 1;
                                    digits += 1;
                                }
                                None => break,
                            }
                        }
                        if digits > 0 && j < bytes.len() && bytes[j] == b'}' {
                            char::from_u32(value).map(|c| (c, j + 1 - i))
                        } else {
                            None
                        }
                    } else if matches!(kind, b'u' | b'U' | b'x') {
                        let digits = match kind {
                            b'u' => 4,
                            b'U' => 8,
                            _ => 2,
                        };
                        if i + 2 + digits <= bytes.len()
                            && bytes[i + 2..i + 2 + digits]
                                .iter()
                                .all(|d| hex_val(*d).is_some())
                        {
                            let value =
                                bytes[i + 2..i + 2 + digits]
                                    .iter()
                                    .try_fold(0u32, |acc, &d| {
                                        hex_val(d).map(|v| acc.saturating_mul(16).saturating_add(v))
                                    });
                            match value {
                                // UTF-16 surrogate pair:
                                // `\ud83d\ude00` is one
                                // character (a separator),
                                // not two letter segments.
                                Some(high)
                                    if kind == b'u'
                                        && (0xd800..0xdc00).contains(&high)
                                        && i + 12 <= bytes.len()
                                        && bytes[i + 6] == b'\\'
                                        && bytes[i + 7] == b'u' =>
                                {
                                    bytes[i + 8..i + 12]
                                        .iter()
                                        .try_fold(0u32, |acc, &d| hex_val(d).map(|v| acc * 16 + v))
                                        .filter(|low| (0xdc00..0xe000).contains(low))
                                        .and_then(|low| {
                                            char::from_u32(
                                                0x1_0000 + ((high - 0xd800) << 10) + (low - 0xdc00),
                                            )
                                        })
                                        .map(|c| (c, 12))
                                }
                                Some(_) => {
                                    let (c, consumed) = fixed_width(bytes, i + 2, digits, 16);
                                    c.map(|c| (c, 2 + consumed))
                                }
                                None => None,
                            }
                        } else {
                            None
                        }
                    } else if (b'0'..=b'7').contains(&kind)
                        && i + 3 < bytes.len()
                        && (b'0'..=b'7').contains(&bytes[i + 2])
                        && (b'0'..=b'7').contains(&bytes[i + 3])
                    {
                        // Octal `\167`, with the over-long
                        // zero-padded `\000167` folded in
                        // by the shared extension.
                        let (c, consumed) = fixed_width(bytes, i + 1, 3, 8);
                        c.map(|c| (c, 1 + consumed))
                    } else {
                        None
                    };
                    if let Some((c, consumed)) = decoded {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                        i += consumed;
                        changed = true;
                        continue;
                    }
                }
                // HTML entity, with or without the
                // trailing semicolon: `&#119;`,
                // `&#119ord`, `&#x77;`, `&equals;`,
                // `&equalsx`, `&wopf;`.
                if b == b'&' && i + 1 < bytes.len() {
                    if bytes[i + 1] == b'#' {
                        // Numeric: consume every digit
                        // (leading zeros included), value
                        // capped so hostile digit runs
                        // cannot overflow.
                        let hex = i + 2 < bytes.len() && matches!(bytes[i + 2], b'x' | b'X');
                        let start_digits = if hex { i + 3 } else { i + 2 };
                        let mut value: u32 = 0;
                        let mut j = start_digits;
                        while j < bytes.len() {
                            let digit = if hex {
                                hex_val(bytes[j])
                            } else if bytes[j].is_ascii_digit() {
                                Some(u32::from(bytes[j] - b'0'))
                            } else {
                                None
                            };
                            match digit {
                                Some(v) => {
                                    value = value
                                        .saturating_mul(if hex { 16 } else { 10 })
                                        .saturating_add(v)
                                        .min(0x11_0000);
                                    j += 1;
                                }
                                None => break,
                            }
                        }
                        if j > start_digits {
                            if let Some(c) = char::from_u32(value) {
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                                // Optional semicolon.
                                i = if j < bytes.len() && bytes[j] == b';' {
                                    j + 1
                                } else {
                                    j
                                };
                                changed = true;
                                continue;
                            }
                        }
                    } else if bytes[i + 1].is_ascii_alphabetic() {
                        // Named: longest known-name prefix
                        // of the following letter run, so a
                        // semicolon-less `&equalsx` still
                        // decodes `=` and leaves `x`.
                        let mut j = i + 1;
                        while j < bytes.len() && bytes[j].is_ascii_alphanumeric() && j - i <= 16 {
                            j += 1;
                        }
                        let run = &text[i + 1..j];
                        let mut decoded: Option<(char, usize)> = None;
                        for len in (2..=run.len()).rev() {
                            if let Some(c) = named_entity(&run[..len]) {
                                decoded = Some((c, len));
                                break;
                            }
                        }
                        if let Some((c, len)) = decoded {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                            let after = i + 1 + len;
                            // Optional semicolon, only when
                            // it directly follows the name.
                            i = if after < bytes.len() && bytes[after] == b';' {
                                after + 1
                            } else {
                                after
                            };
                            changed = true;
                            continue;
                        }
                    }
                }
                out.push(b);
                i += 1;
            }
            changed.then(|| String::from_utf8_lossy(&out).into_owned())
        }
        let mut current = one_pass(text)?;
        // Decode to a fixpoint, capped: each pass
        // strictly shrinks the text, so 32 passes stay
        // linear; anything still decodable past the cap
        // is reported as residual and fails closed.
        for _ in 0..32 {
            match one_pass(&current) {
                Some(next) => current = next,
                None => return Some((current, false)),
            }
        }
        let residual = one_pass(&current).is_some();
        Some((current, residual))
    }

    let decoded: String;
    let scan_text: &str;
    {
        // Only pay for decoding/scanning when an
        // assignment or an escape marker is present.
        scan_text = if t.contains(['%', '\\', '&']) {
            match decode_escapes(t) {
                Some((d, residual)) => {
                    // Escape markers still decodable past
                    // the decode cap fail closed: deeply
                    // nested encoding is not benign text,
                    // and a finite bound must not leak.
                    if residual {
                        return true;
                    }
                    // Re-canonicalise the revealed text the
                    // same way literal text was
                    // canonicalised at entry: an encoded
                    // combining mark or format character
                    // (`pa%cc%81ssword=`,
                    // `p%e2%80%8bassword=`) must not splice
                    // the key where its literal form would
                    // have been stripped before judging.
                    decoded = d.chars().filter_map(canonical_char).collect();
                    &decoded
                }
                None => t,
            }
        } else {
            t
        };
        if scan_text.contains(['=', ':']) {
            let chars: Vec<char> = scan_text.chars().collect();
            // Last position holding a value character,
            // so each assignment's value check is O(1)
            // even on `=`-flood text.
            let last_value_pos = chars
                .iter()
                .rposition(|v| !v.is_whitespace() && !matches!(v, '"' | '\'' | '`'));
            let mut segment = KeySegmentGroup::default();
            // Parallel segment where symbol-class
            // characters splice as wildcards instead of
            // separating (`pa$$word=`); structural
            // separators split both.
            let mut spliced = KeySegmentGroup::default();
            // Parallel separator-splice reading:
            // structural separators splice inside the
            // key spelling instead of only splitting it
            // (`p-n=`, `sec-ret=` judge like their
            // symbol twins; `hello-world=` stands).
            let mut sep_reading = SepReading::default();
            let mut context_credential = false;
            // Plain-fragment arming accrued inside the
            // current spliced segment, deferred until
            // that segment completes: a symbol separates
            // the plain segment (`key` in `key$board=`)
            // before the completed spliced segment can
            // be recognised as an exact benign word
            // (`keyboard=`), and the fragment must not
            // override it. Arming from earlier completed
            // segments is already in `context_credential`
            // and is never suppressed.
            let mut pending_plain_credential = false;
            // Previous completed segment's readings, when
            // short enough to be a compound prefix
            // (`pass-word=`, `recovery-code=`,
            // `seed-phrase=`), and whether it held a
            // letter at all.
            let mut prev_segment: [String; 10] = Default::default();
            let mut prev_has_letter = false;
            let mut prev_spliced: [String; 10] = Default::default();
            let mut prev_spliced_has_letter = false;
            let mut prev: Option<char> = None;
            // A segment judges alone, or as the tail of a
            // split compound behind any preceding letter
            // segment (`vault-code=`, `tenant-phrase=`),
            // with ordinary split spellings (`zip code=`)
            // excepted only as exact benign pairs, under
            // any reading of either half (`zip c0de=`,
            // `b\u{254}r code=` stand).
            let segment_judges =
                |segment: &KeySegmentGroup, prev_segment: &[String; 10], prev_has_letter: bool| {
                    segment.is_credential()
                        || (segment.is_compound_tail()
                            && prev_has_letter
                            && !BENIGN_SPLIT_PAIRS.iter().any(|(first, second)| {
                                prev_segment.iter().any(|p| pattern_eq(p, first))
                                    && segment.heads().iter().any(|t| pattern_eq(t, second))
                            }))
                };
            // Whether completing the current spliced
            // segment arms the context: the spliced
            // segment itself, or deferred plain-fragment
            // arming (including the final plain fragment)
            // unless the completed spliced segment is an
            // exact benign word under the spliced
            // reading (`m$nkey=`/`key$board=`/`auth$or=`
            // stand; `token$=`/`token$izer=`/`pa$$word=`
            // still judge).
            let completion_arms =
                |segment: &KeySegmentGroup,
                 spliced: &KeySegmentGroup,
                 prev_segment: &[String; 10],
                 prev_has_letter: bool,
                 prev_spliced: &[String; 10],
                 prev_spliced_has_letter: bool,
                 pending_plain_credential: bool| {
                    segment_judges(spliced, prev_spliced, prev_spliced_has_letter)
                        || ((pending_plain_credential
                            || segment_judges(segment, prev_segment, prev_has_letter))
                            && !spliced.is_exact_benign_spliced())
                };
            for (idx, &c) in chars.iter().enumerate() {
                if c == '=' || c == ':' {
                    // A value must follow, past any
                    // whitespace (space, tab, LF, CR, VT,
                    // FF, \u{2026}) and quotes: a bare
                    // `password:` reveals nothing, but
                    // `password=<LF>abc123` is an
                    // assignment.
                    let has_value = last_value_pos.is_some_and(|pos| pos > idx);
                    let sep_armed = sep_reading.finish_assignment();
                    if has_value
                        && (sep_armed
                            || context_credential
                            || completion_arms(
                                &segment,
                                &spliced,
                                &prev_segment,
                                prev_has_letter,
                                &prev_spliced,
                                prev_spliced_has_letter,
                                pending_plain_credential,
                            ))
                    {
                        return true;
                    }
                    // Assignment characters are the only
                    // context reset; clause separators
                    // before them cannot shield the key.
                    segment.clear();
                    spliced.clear();
                    context_credential = false;
                    pending_plain_credential = false;
                    prev_segment = Default::default();
                    prev_has_letter = false;
                    prev_spliced = Default::default();
                    prev_spliced_has_letter = false;
                    prev = Some(c);
                    continue;
                }
                if c.is_ascii_digit() {
                    // Digits are not separators: dropped
                    // in two readings (`token1x=`,
                    // `password2fa=` judge as their letter
                    // skeleton) and read as leet letters
                    // in the other two (`passw0rd=`).
                    // They still count for camel
                    // transitions.
                    segment.push_digit(c);
                    spliced.push_digit(c);
                    sep_reading.push_digit(c);
                    prev = Some(c);
                    continue;
                }
                let folded = if c.is_ascii_alphabetic() {
                    None
                } else {
                    fold_letter(c)
                };
                if c.is_ascii_alphabetic() || folded.is_some() {
                    // ASCII camel-case transition splits
                    // the segment (`apiKey`, `APIKey`,
                    // `OAuthToken`). A non-ASCII uppercase
                    // letter never splits: it is part of
                    // the same spliced key (`secr\u{c9}t=`
                    // is `secret=`, not `secr` + `et`), and
                    // merging can only arm the category,
                    // never disarm it.
                    let next = chars.get(idx + 1).copied();
                    let camel_boundary = c.is_ascii_uppercase()
                        && prev.is_some_and(|p| {
                            p.is_ascii_lowercase()
                                || p.is_ascii_digit()
                                || (p.is_ascii_uppercase()
                                    && next.is_some_and(|n| n.is_ascii_lowercase()))
                        });
                    if camel_boundary {
                        sep_reading.boundary(false);
                        context_credential |= completion_arms(
                            &segment,
                            &spliced,
                            &prev_segment,
                            prev_has_letter,
                            &prev_spliced,
                            prev_spliced_has_letter,
                            pending_plain_credential,
                        );
                        pending_plain_credential = false;
                        prev_segment = segment.heads();
                        prev_has_letter = segment.has_letter_segment();
                        segment.clear();
                        prev_spliced = spliced.heads();
                        prev_spliced_has_letter = spliced.has_letter_segment();
                        spliced.clear();
                    }
                    match folded {
                        Some((first, second)) => {
                            segment.push_letter(first);
                            spliced.push_letter(first);
                            sep_reading.push_letter(first);
                            if let Some(second) = second {
                                segment.push_letter(second);
                                spliced.push_letter(second);
                                sep_reading.push_letter(second);
                            }
                        }
                        None => {
                            segment.push_letter(c.to_ascii_lowercase());
                            spliced.push_letter(c.to_ascii_lowercase());
                            sep_reading.push_letter(c.to_ascii_lowercase());
                        }
                    }
                } else if c.is_alphabetic() {
                    // A letter with no fold is spliced
                    // into the segment, never a separator:
                    // wildcard in two readings, dropped in
                    // the other two (`pass\u{1e87}ord=`,
                    // `passw\u{254}rd=` judge). Ordinary
                    // unfolded words (`ti\u{1ebf}ng=`) are
                    // not credential-shaped under any
                    // reading and stand.
                    segment.push_unfolded();
                    spliced.push_unfolded();
                    sep_reading.push_unfolded();
                } else if !c.is_whitespace()
                    && !matches!(
                        c,
                        '_' | '-'
                            | '.'
                            | '/'
                            | '\\'
                            | '('
                            | ')'
                            | '['
                            | ']'
                            | '{'
                            | '}'
                            | '<'
                            | '>'
                            | '"'
                            | '\''
                            | '`'
                            | ','
                            | ';'
                    )
                {
                    // Symbol-class character: separator
                    // in the plain segment, one-letter
                    // splice in the spliced segment, so
                    // symbol-leet spellings judge by
                    // category (`pa$$word=`, `k\u{20ac}y=`)
                    // without a finite symbol table.
                    pending_plain_credential |=
                        segment_judges(&segment, &prev_segment, prev_has_letter);
                    prev_segment = segment.heads();
                    prev_has_letter = segment.has_letter_segment();
                    segment.clear();
                    spliced.push_symbol();
                    sep_reading.push_symbol();
                } else {
                    // Any other character is a segment
                    // separator inside the key context,
                    // and a splice position in the
                    // separator-splice reading.
                    sep_reading.boundary(true);
                    context_credential |= completion_arms(
                        &segment,
                        &spliced,
                        &prev_segment,
                        prev_has_letter,
                        &prev_spliced,
                        prev_spliced_has_letter,
                        pending_plain_credential,
                    );
                    pending_plain_credential = false;
                    prev_segment = segment.heads();
                    prev_has_letter = segment.has_letter_segment();
                    segment.clear();
                    prev_spliced = spliced.heads();
                    prev_spliced_has_letter = spliced.has_letter_segment();
                    spliced.clear();
                }
                prev = Some(c);
            }
        }
    }
    // `api_key <value>` / `password is <value>` shapes: a
    // credential keyword followed by a long value token.
    // Judged on the same decoded, re-canonicalised text
    // as the assignment scan, so an encoded keyword
    // cannot evade this layer either.
    for keyword in ["api_key", "apikey", "password", "secret", "access_token"] {
        let mut from = 0;
        while let Some(pos) =
            find_ascii_case_insensitive(scan_text.as_bytes(), keyword.as_bytes(), from)
        {
            // A keyword glued into an exact benign word
            // (`secretary`, `secretaries`) is that word,
            // not a keyword with a value; the assignment
            // scan above already judged any glued
            // compound that should judge (`passwordless`
            // arms there, and here). The glued run is
            // capped: an exact benign word is short, so
            // a longer run cannot be the exception, and
            // collecting the whole run per occurrence
            // would be quadratic on text like
            // `secretary` repeated with no separator.
            let glued: String = scan_text[pos + keyword.len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .take(17)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if !glued.is_empty() && glued.len() <= 16 {
                let word = format!("{keyword}{glued}");
                let ies_y = word
                    .strip_suffix("ies")
                    .map(|stem| format!("{stem}y"))
                    .unwrap_or_default();
                if BENIGN_SEGMENTS.contains(&word.as_str())
                    || BENIGN_SEGMENTS.contains(&ies_y.as_str())
                {
                    from = pos + keyword.len();
                    continue;
                }
            }
            let rest = scan_text[pos + keyword.len()..].trim_start_matches([' ', '\t', ':', '=']);
            let (rest, explicit_is) = match rest.strip_prefix("is ") {
                Some(r) => (r, true),
                None => (rest, false),
            };
            // Only the value length up to the threshold
            // matters; scanning the whole token per
            // keyword occurrence would be quadratic on
            // a long unbroken run.
            let value_len: usize = rest
                .chars()
                .take_while(|c| !c.is_whitespace())
                .take(12)
                .map(|c| c.len_utf8())
                .sum();
            // `password is hunter2`: explicit credential
            // assignment is sensitive at any value length.
            if value_len >= 12 || (explicit_is && value_len > 0) {
                return true;
            }
            from = pos + keyword.len();
        }
    }
    false
}

// ---------- files: live bounded scan or demo fixture ----------

#[derive(Clone, Debug)]
pub struct FileEntry {
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: i64,
}

pub struct FilesProvider {
    pub entries: Vec<FileEntry>,
    pub status: SourceStatus,
    pub root_label: String,
    pub now_unix: i64,
}

impl FilesProvider {
    /// Real scan: bounded walk (depth, count) of `roots`,
    /// skipping hidden entries and build/VCS noise. Reads
    /// names and metadata only, never file contents.
    pub fn scan(roots: &[PathBuf], max_depth: usize, max_entries: usize, now_unix: i64) -> Self {
        Self::scan_scoped(roots, &[], max_depth, max_entries, now_unix)
    }

    /// Like [`FilesProvider::scan`], plus deny carve-outs:
    /// anything at or under a `deny_roots` path (compared
    /// canonically) is excluded, so an agent host can scope
    /// search to its granted roots without leaking a nested
    /// `Deny` subtree's file names. The walk itself also skips
    /// credential-named entries (`crabby_agent_types`) and
    /// never follows symlinks, so a planted link cannot widen
    /// the scan beyond the roots.
    pub fn scan_scoped(
        roots: &[PathBuf],
        deny_roots: &[PathBuf],
        max_depth: usize,
        max_entries: usize,
        now_unix: i64,
    ) -> Self {
        // Caller-supplied bounds are clamped: an unbounded
        // depth would recurse until the stack gives out on a
        // deep tree, and an unbounded count defeats the
        // bounded-scan promise.
        let max_depth = max_depth.min(32);
        let max_entries = max_entries.min(50_000);
        let deny: Vec<PathBuf> = deny_roots
            .iter()
            .filter_map(|d| std::fs::canonicalize(d).ok())
            .collect();
        let mut entries = Vec::new();
        for root in roots {
            walk(root, 0, max_depth, max_entries, &deny, &mut entries);
            if entries.len() >= max_entries {
                break;
            }
        }
        let root_label = roots
            .iter()
            .map(|r| r.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        Self {
            entries,
            status: SourceStatus::Live,
            root_label,
            now_unix,
        }
    }

    /// Default live roots: home plus the usual document
    /// folders when they exist (subset, not a full-disk index).
    pub fn scan_home(now_unix: i64) -> Self {
        Self::scan(&home_document_roots(), 3, 4000, now_unix)
    }

    pub fn demo(now_unix: i64) -> Self {
        let day = 86_400;
        let mk = |path: &str, is_dir: bool, size: u64, age_days: i64| FileEntry {
            path: PathBuf::from(path),
            is_dir,
            size,
            modified_unix: now_unix - age_days * day,
        };
        Self {
            entries: vec![
                mk("~/Documents/Quarterly report.pdf", false, 2_400_000, 1),
                mk("~/Documents/Search overlay spec.md", false, 18_240, 0),
                mk("~/Documents/Budget 2026.xlsx", false, 96_000, 3),
                mk("~/Downloads/crabbyfiles-setup.zip", false, 14_800_000, 2),
                mk("~/Pictures/Terminal screenshot.png", false, 840_000, 5),
                mk("~/Projects/crabby-search", true, 0, 0),
                mk("~/Projects/terminal-notes.txt", false, 4_096, 7),
                mk("~/Documents/Resume - Roshan.pdf", false, 210_000, 12),
                mk("~/Music/Focus playlist.m3u", false, 2_048, 20),
                mk("~/Documents/Travel itinerary.pdf", false, 320_000, 9),
            ],
            status: SourceStatus::Demo,
            root_label: "demo fixture".into(),
            now_unix,
        }
    }
}

fn walk(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    max_entries: usize,
    deny: &[PathBuf],
    out: &mut Vec<FileEntry>,
) {
    if depth > max_depth || out.len() >= max_entries {
        return;
    }
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    // Bounded materialisation: one directory with millions
    // of entries must not allocate/sort them all before the
    // entry cap is consulted. Keep only as many as the
    // remaining budget could still list (plus slack for
    // skipped names); past that the scan is partial by cap,
    // which the entry count already reports.
    let remaining = max_entries.saturating_sub(out.len());
    let keep = remaining.saturating_mul(4).saturating_add(64).min(65_536);
    let mut children: Vec<PathBuf> = read
        .filter_map(|e| e.ok().map(|e| e.path()))
        .take(keep)
        .collect();
    children.sort();
    for path in children {
        if out.len() >= max_entries {
            return;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.starts_with('.')
            || matches!(name.as_str(), "target" | "node_modules" | "__pycache__")
            || crabby_agent_types::is_sensitive_file_name(&name)
        {
            continue;
        }
        // Symlinks are never listed or descended: following one
        // could escape the scan roots (or cycle), and listing
        // its name would leak an out-of-root target's existence
        // through an agent query.
        let Ok(link_meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if link_meta.file_type().is_symlink() {
            continue;
        }
        if !deny.is_empty() {
            match std::fs::canonicalize(&path) {
                Ok(canon) if deny.iter().any(|d| canon.starts_with(d)) => continue,
                Ok(_) => {}
                Err(_) => continue,
            }
        }
        let meta = link_meta;
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        out.push(FileEntry {
            path: path.clone(),
            is_dir: meta.is_dir(),
            size: meta.len(),
            modified_unix,
        });
        if meta.is_dir() {
            walk(&path, depth + 1, max_depth, max_entries, deny, out);
        }
    }
}

impl Provider for FilesProvider {
    fn id(&self) -> &'static str {
        "files"
    }
    fn label(&self) -> &'static str {
        "Files"
    }
    fn category(&self) -> Category {
        Category::File
    }
    fn status(&self) -> SourceStatus {
        self.status
    }
    fn note(&self) -> String {
        match self.status {
            SourceStatus::Live => format!(
                "Live scan of {} ({} entries, names + metadata only)",
                self.root_label,
                self.entries.len()
            ),
            _ => "Demo fixture files; run without --demo for a live home scan".into(),
        }
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        self.entries
            .iter()
            .take(10_000)
            .map(|e| {
                let name = e
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| e.path.display().to_string());
                let parent = e
                    .path
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let kind = if e.is_dir {
                    "Folder".to_string()
                } else {
                    e.path
                        .extension()
                        .map(|x| format!("{} file", x.to_string_lossy().to_uppercase()))
                        .unwrap_or_else(|| "File".into())
                };
                let modified = if e.modified_unix > 0 {
                    relative_time(self.now_unix, e.modified_unix)
                } else {
                    "unknown".into()
                };
                let mut it = item(
                    format!("files:{}", e.path.display()),
                    &name,
                    format!("{kind} · {parent}"),
                    Category::File,
                    &[if e.is_dir { "folder directory" } else { "document" }],
                    "Files",
                    self.status,
                    ItemAction::OpenPath(e.path.display().to_string()),
                    preview(
                        &name,
                        &[
                            &e.path.display().to_string(),
                            "Enter opens this (folders in CrabbyFiles; files in their default app).",
                        ],
                        &[
                            ("Category", "File".into()),
                            ("Source", self.status.label().into()),
                            ("Kind", kind),
                            ("Size", if e.is_dir { "-".into() } else { human_size(e.size) }),
                            ("Modified", modified),
                        ],
                    ),
                );
                // A credential-named entry (injected past the
                // walk's skip, or a sensitive parent dir) is
                // flagged so agent reads exclude it entirely.
                it.sensitive =
                    crabby_agent_types::is_sensitive_file_name(&e.path.display().to_string());
                it
            })
            .collect()
    }
}

// ---------- assembly ----------

/// Demo engine providers: fixture files + demo clipboard,
/// labelled everywhere. Catalogs and calculator are the same
/// as live (they are catalogs by nature).
pub fn demo_providers(now_unix: i64) -> Vec<Box<dyn Provider>> {
    demo_providers_with_saved(
        now_unix,
        crate::saved_searches::SavedSearches::demo(now_unix),
    )
}

/// Demo providers sharing `saved` with the host/agent facade,
/// so Ctrl+S / Delete / agent verbs mutate the same fixture
/// the provider renders (in memory only, never persisted).
pub fn demo_providers_with_saved(
    now_unix: i64,
    saved: crate::saved_searches::SavedSearches,
) -> Vec<Box<dyn Provider>> {
    vec![
        Box::new(AppsProvider),
        Box::new(FilesProvider::demo(now_unix)),
        Box::new(SettingsProvider),
        Box::new(ActionsProvider),
        Box::new(CalculatorProvider),
        Box::new(UnitConversionProvider),
        Box::new(ClipboardProvider::demo()),
        Box::new(crate::saved_searches::SavedSearchesProvider::new(saved)),
    ]
}

/// Default live file roots: home `Documents`/`Downloads`/
/// `Desktop` when they exist, else home itself, else none.
pub fn home_document_roots() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let mut roots = Vec::new();
    if let Some(home) = home {
        for sub in ["Documents", "Downloads", "Desktop"] {
            let p = home.join(sub);
            if p.is_dir() {
                roots.push(p);
            }
        }
        if roots.is_empty() {
            roots.push(home);
        }
    }
    roots
}

fn clipboard_provider(store: Option<PathBuf>, now_unix: i64) -> ClipboardProvider {
    match store {
        Some(path) => ClipboardProvider::from_store(&path, now_unix),
        None => ClipboardProvider::not_wired(),
    }
}

/// Live providers: real bounded home scan for files;
/// clipboard honestly not wired without a store path;
/// catalogs as labelled.
pub fn live_providers(now_unix: i64, scan_root: Option<PathBuf>) -> Vec<Box<dyn Provider>> {
    live_providers_with_clipboard(now_unix, scan_root, None)
}

/// Live providers with the clipboard provider wired to a
/// Crabby Clipboard store file (read-only, refreshes when
/// the store changes; sensitive entries excluded). `None`
/// keeps clipboard honestly not wired; the binary resolves
/// the canonical default (`crate::store_paths`) unless the
/// user opted out, library hosts pass a path explicitly.
pub fn live_providers_with_clipboard(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
) -> Vec<Box<dyn Provider>> {
    live_providers_with_clipboard_and_saved(
        now_unix,
        scan_root,
        clipboard_store,
        crate::saved_searches::SavedSearches::not_wired(now_unix),
    )
}

/// Live providers with clipboard and saved searches wired to
/// their store files. `saved` is the shared handle the host
/// also gives the agent facade, so provider, overlay keys
/// and agent verbs mutate one store. A not-wired handle
/// keeps saved searches honestly empty.
pub fn live_providers_with_clipboard_and_saved(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
    saved: crate::saved_searches::SavedSearches,
) -> Vec<Box<dyn Provider>> {
    let files = match scan_root {
        Some(root) => FilesProvider::scan(&[root], 3, 4000, now_unix),
        None => FilesProvider::scan_home(now_unix),
    };
    vec![
        Box::new(AppsProvider),
        Box::new(crate::installed_apps::InstalledAppsProvider::system()),
        Box::new(files),
        Box::new(SettingsProvider),
        Box::new(ActionsProvider),
        Box::new(CalculatorProvider),
        Box::new(UnitConversionProvider),
        Box::new(clipboard_provider(clipboard_store, now_unix)),
        Box::new(crate::saved_searches::SavedSearchesProvider::new(saved)),
    ]
}

/// Live providers with the persistent CrabbyFiles index for
/// files (operator + content search, ranked; see
/// `crate::file_search`). With `cache_path`, the index is
/// loaded and incrementally updated instead of re-crawled.
/// Indexing is synchronous here; progress/cancellation are
/// available on `IndexedFilesProvider` directly.
pub fn live_providers_indexed(
    scan_root: Option<PathBuf>,
    cache_path: Option<PathBuf>,
) -> Result<Vec<Box<dyn Provider>>, crabby_core::IndexError> {
    live_providers_indexed_with_clipboard(crate::now_unix(), scan_root, cache_path, None)
}

/// Indexed live providers with clipboard wired to a Crabby
/// Clipboard store file (see `live_providers_with_clipboard`).
pub fn live_providers_indexed_with_clipboard(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    cache_path: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
) -> Result<Vec<Box<dyn Provider>>, crabby_core::IndexError> {
    live_providers_indexed_with_clipboard_and_saved(
        now_unix,
        scan_root,
        cache_path,
        clipboard_store,
        crate::saved_searches::SavedSearches::not_wired(now_unix),
    )
}

/// Indexed live providers with clipboard and saved searches
/// wired (see `live_providers_with_clipboard_and_saved`).
pub fn live_providers_indexed_with_clipboard_and_saved(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    cache_path: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
    saved: crate::saved_searches::SavedSearches,
) -> Result<Vec<Box<dyn Provider>>, crabby_core::IndexError> {
    let roots = match scan_root {
        Some(root) => vec![root],
        None => home_document_roots(),
    };
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let files = match cache_path {
        Some(cache) => {
            crate::file_search::IndexedFilesProvider::open_or_build(roots, cache, &|_| {}, &cancel)?
        }
        None => crate::file_search::IndexedFilesProvider::build(roots, &|_| {}, &cancel)?,
    };
    Ok(vec![
        Box::new(AppsProvider),
        Box::new(crate::installed_apps::InstalledAppsProvider::system()),
        Box::new(files),
        Box::new(SettingsProvider),
        Box::new(ActionsProvider),
        Box::new(CalculatorProvider),
        Box::new(UnitConversionProvider),
        Box::new(clipboard_provider(clipboard_store, now_unix)),
        Box::new(crate::saved_searches::SavedSearchesProvider::new(saved)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Engine;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn looks_sensitive_respelling_pins() {
        // Separator respellings of assignment keywords.
        for t in [
            "api-key=abc123",
            "api key: abc123",
            "x-api-key=abc123",
            "access-token=abc123",
            "token=abc123",
            "session: abc123",
        ] {
            assert!(looks_sensitive(t), "{t}");
        }
        // Whitespace-run scheme separator; glued word is not a scheme.
        assert!(looks_sensitive("Bearer\tabcdef0123456789"));
        assert!(!looks_sensitive("bearerx abcdef0123456789"));
        // Fullwidth + combining-mark disguise judged on revealed form.
        assert!(looks_sensitive("\u{ff41}pi-key=abc123"));
        assert!(looks_sensitive("pass\u{0301}word=abc123"));
        assert!(!looks_sensitive("the token economy grew"));
    }

    #[test]
    fn remy_2586_assignment_key_segments() {
        // Assignment keys are judged by segment against
        // the credential-noun category: any separator,
        // compounding, camel-case, or neighbouring noun
        // spelling of the same assignment judges.
        for t in [
            "api.key=abc123",
            "api/key=abc123",
            "api+key=abc123",
            "private-key=abc123",
            "passwd=abc123",
            "passphrase=abc123",
            "credential=abc123",
            "credentials=abc123",
            "auth=abc123",
            "apiKey=abc123",
            "APIKey: abc123",
            "OAuthToken=abc123",
            "my_token=abc123",
            "client-secret=abc123",
            "config.auth.token=abc123",
            "\"api_key\": \"abc123\"",
            "token2=abc123",
            "session_id=abc123",
            // Glued prefix compounds.
            "secretkey=abc123",
            "accesskey=abc123",
            "authkey=abc123",
            "sessionkey=abc123",
            "masterkey=abc123",
            "sshkey=abc123",
            "signingkey=abc123",
            "encryptionkey=abc123",
            "PASSWORDHASH=abc123",
            "passwordhash=abc123",
            "sessionid=abc123",
            "SESSIONID=abc123",
            "tokenvalue=abc123",
            "credentialvalue=abc123",
            "cookievalue=abc123",
            "authcode=abc123",
            "authheader=abc123",
            // Neighbouring credential nouns.
            "passcode=abc123",
            "passkey=abc123",
            "passkeys=abc123",
            "otp=abc123",
            "totp=abc123",
            "authorization=abc123",
            "authentication=abc123",
            "authenticator=abc123",
            // Plural with a glued tail.
            "mytokens=abc123",
            "authtokens=abc123",
            "accesstokens=abc123",
            "myauths=abc123",
            "sessionids=abc123",
            // Digit-spliced respellings.
            "token1x=abc123",
            "password123x=abc123",
            "password2fa=abc123",
            // Accented kin fold to the base letter.
            "p\u{e4}ssword=abc123",
            "passw\u{f6}rd=abc123",
            "t\u{f6}ken=abc123",
            // Separator shielding: clause and non-ASCII
            // separators stay inside the key context.
            "token\u{2022}value=abc123",
            "password,hash=abc123",
            "password;hash=abc123",
            "password&hash=abc123",
            "password?hash=abc123",
            "password\u{b}hash=abc123",
            "password\u{b}=abc123",
            "password\u{c}=abc123",
            // Value past any whitespace still counts.
            "password=\nabc123",
            "password=\rabc123",
            "password=\u{b}abc123",
            "password=\u{c}abc123",
            // Encoded separators, assignment, and letters.
            "api%5fkey=abc123",
            "api%2ekey=abc123",
            "password%3dabc123",
            "pass\\u0077ord=abc123",
            "pass&#119;ord=abc123",
            "pass&#x77;ord=abc123",
            "password%253dabc123",
            "api%255fkey=abc123",
            "password&equals;abc123",
            "pass-word=abc123",
            "pass.code=abc123",
            "pin=abc123",
            "mfa=abc123",
            "p\u{430}ssword=abc123",
        ] {
            assert!(looks_sensitive(t), "{t}");
        }
        // Benign neighbours stand: the noun must be a
        // whole segment (or a compound's tail), so glued
        // ordinary words and prose are not credentials.
        for t in [
            "monkey=abc123",
            "tokenizer=abc123",
            "secretary=abc123",
            "author=abc123",
            "keyboard=abc123",
            "keyring=abc123",
            "obsession=abc123",
            "the token economy grew",
            "token-economy growth report",
            "economy=token",
            "sortkey=abc123",
            "publickey=abc123",
        ] {
            assert!(!looks_sensitive(t), "{t}");
        }
    }

    #[test]
    fn remy_2586_assignment_window_shielding() {
        // Filler of any length cannot push the
        // credential segment out of judgement: there
        // is no walk-back window to shield behind.
        let filler = "a".repeat(130);
        assert!(looks_sensitive(&format!("password-{filler}=abc123")));
        assert!(looks_sensitive(&format!(
            "{}password=abc123",
            "a".repeat(121)
        )));
        assert!(looks_sensitive(&format!("password{filler}=abc123")));
        assert!(looks_sensitive(&format!("{filler}password=abc123")));
        assert!(looks_sensitive(&format!("{filler}session=abc123")));
        assert!(!looks_sensitive(&format!("{filler}=abc123")));
    }

    #[test]
    fn remy_2586_generative_assignment_judgement() {
        // Strong/medium head with any tail, medium/weak
        // tail behind any prefix, -ies morphology,
        // neighbouring nouns, medial medium/weak,
        // encoding/script bounds: judged by category,
        // not by extending the noun/tail/prefix tables.
        for t in [
            // Generic-tail vocabulary no longer expires.
            "passwordstuff=abc123",
            "secretstuff=abc123",
            "passwordthing=abc123",
            "tokenstuff=abc123",
            "authstuff=abc123",
            "sessionstuff=abc123",
            "passworditem=abc123",
            "passwordnote=abc123",
            "tokenitem=abc123",
            "secretthing=abc123",
            "credentialstuff=abc123",
            "passwordbanana=abc123",
            "keystuff=abc123",
            // Compound-prefix vocabulary no longer expires.
            "vaultkey=abc123",
            "deploykey=abc123",
            "productkey=abc123",
            "tenantkey=abc123",
            "projectkey=abc123",
            "workspacekey=abc123",
            "domainkey=abc123",
            "sitekey=abc123",
            "dbkey=abc123",
            "orgkey=abc123",
            "tenantsession=abc123",
            "tenantcookie=abc123",
            // Noun/morphology neighbours.
            "authorisation=abc123",
            "authorization=abc123",
            "passwordies=abc123",
            "tokenies=abc123",
            "credentialies=abc123",
            "mnemonic=abc123",
            "mnemonicphrase=abc123",
            "seedphrase=abc123",
            "seed-phrase=abc123",
            "seedPhrase=abc123",
            "recoverycode=abc123",
            "verificationcode=abc123",
            "resetcode=abc123",
            "activationcode=abc123",
            "recovery-code=abc123",
            "recoveryCode=abc123",
            "backupphrase=abc123",
            "keypair=abc123",
            // Medial medium/weak with filler both sides.
            "fillerkeyfiller=abc123",
            "fillersessionfiller=abc123",
            "fillercookiefiller=abc123",
            "fillerbearerfiller=abc123",
            "vaultkeyvalue=abc123",
            "mykeyvalue=abc123",
            // Encoding/script bounds.
            "token%2525253dabc123",
            "token%252525253dabc123",
            "pass\\u{0077}ord=abc123",
            "pass\\U00000077ord=abc123",
            "pass\\x{77}ord=abc123",
            "pass\\167ord=abc123",
            "pass&#119ord=abc123",
            "token&equalsx",
            "token&equalsabc123",
            "pass&wopf;ord=abc123",
            "p&agrave;ssword=abc123",
            "\u{24ab}assword=abc123",
            "\u{24df}assword=abc123",
            "\u{1d429}assword=abc123",
            "\u{1f1f5}assword=abc123",
            "xsession=abc123",
            "xkey=abc123",
            "pass\\ud83d\\ude00word=abc123",
            "\u{3c0}assword=abc123",
        ] {
            assert!(looks_sensitive(t), "{t}");
        }
        // Benign neighbours stand: exact benign
        // compounds, derivational morphology, ordinary
        // `code` tails, and prose.
        for t in [
            "monkey=abc123",
            "monkeys=abc123",
            "donkey=abc123",
            "turkey=abc123",
            "hotkey=abc123",
            "sortkey=abc123",
            "publickey=abc123",
            "obsession=abc123",
            "possession=abc123",
            "possessions=abc123",
            "secretary=abc123",
            "secretaries=abc123",
            "tokenizer=abc123",
            "tokenizers=abc123",
            "author=abc123",
            "authority=abc123",
            "authentic=abc123",
            "keyboard=abc123",
            "keyring=abc123",
            "keynote=abc123",
            "keyword=abc123",
            "barcode=abc123",
            "zipcode=abc123",
            "postcode=abc123",
            "areacode=abc123",
            "zip code=abc123",
            "hairpin=abc123",
            "shopping=abc123",
            "the token economy grew",
        ] {
            assert!(!looks_sensitive(t), "{t}");
        }
    }

    #[test]
    fn remy_2586_exact_benign_and_weak_head_category() {
        // Round at head ca49186: the derivational
        // exception, weak-head tails, and pin/code
        // prefixes were still finite vocabularies, seed
        // kin leaked, and Greek/small-cap/percent-u/
        // over-long escapes leaked. All judge by
        // category now; benign words stand only as
        // exact names. Short values throughout, so no
        // other layer rescues.
        for t in [
            // Derivational endings borrowed by any noun.
            "passwordary=v",
            "passwordor=v",
            "passworder=v",
            "passwordist=v",
            "passwordism=v",
            "passwordity=v",
            "passwordic=v",
            "passwordive=v",
            "passwordly=v",
            "passwordy=v",
            "passwordion=v",
            "passwordal=v",
            "passwordable=v",
            "passwordful=v",
            "passwordment=v",
            "passwordence=v",
            "passwordant=v",
            "passwordance=v",
            "passwordage=v",
            "passwordure=v",
            "passwordness=v",
            "passwordless=v",
            "tokenion=v",
            "tokenary=v",
            "secretive=v",
            "secretor=v",
            "secretist=v",
            "credentialism=v",
            "credentialary=v",
            "sessional=v",
            "sessionary=v",
            "cookieary=v",
            "bearerly=v",
            "bearerary=v",
            "authary=v",
            // Weak heads with any tail.
            "keybanana=v",
            "keywidget=v",
            "keygadget=v",
            "otpbanana=v",
            "otpgadget=v",
            "pwdwidget=v",
            "pwdbanana=v",
            "jwtbanana=v",
            "mfabana=v",
            "pinbanana=v",
            "totpbanana=v",
            // Pin/code/phrase/word/pair tails behind any
            // prefix, glued and split.
            "vaultpin=v",
            "tenantpin=v",
            "deploypin=v",
            "productpin=v",
            "workspacepin=v",
            "dbpin=v",
            "fillerpin=v",
            "fillerpinfiller=v",
            "vaultcode=v",
            "tenantcode=v",
            "deploycode=v",
            "projectcode=v",
            "productcode=v",
            "workspacecode=v",
            "domaincode=v",
            "dbcode=v",
            "vaultphrase=v",
            "tenantphrase=v",
            "workspacephrase=v",
            "vaultword=v",
            "tenantpair=v",
            "vaultpair=v",
            "vault-code=v",
            "tenant-phrase=v",
            "vault-pair=v",
            "vault-pin=v",
            // Credential-material noun kin.
            "seed=v",
            "vaultseed=v",
            "tenantseed=v",
            "seedvalue=v",
            "salt=v",
            "hash=v",
            "signature=v",
            "certificate=v",
            "private=v",
            "signing=v",
            "encryption=v",
            "signingkey=v",
            "encryptionkey=v",
            // Encoding/script bounds: Greek named
            // entities, small capitals, percent-u,
            // over-long fixed-width and brace escapes,
            // percent-encoded combining/format splices.
            "p&alpha;ssword=v",
            "passw&omega;rd=v",
            "&pi;assword=v",
            "\u{1d18}assword=v",
            "pass%u0077ord=v",
            "pass%u00077ord=v",
            "pass\\u00077ord=v",
            "pass\\u{000000077}ord=v",
            "pa%cc%81ssword=v",
            "p%e2%80%8bassword=v",
            // Fix-forward at head 90183e8, residual 1:
            // unfolded letters spliced into the key
            // (Latin Extended Additional, IPA variants,
            // any other script) judge by category, not
            // by extending the fold ranges.
            "pass\u{1e87}ord=v",
            "passwo\u{1e5b}d=v",
            "passw\u{254}rd=v",
            "secr\u{259}t=v",
            "t\u{254}ken=v",
            "pass\u{1e87}word=v",
            "pass\u{5bc6}\u{7801}ord=v",
            "fillerpass\u{1e87}ordfiller=v",
            "pass-\u{1e87}ord=v",
            "vault-c\u{254}de=v",
            "\u{1e87}assword=v",
            "pass\u{1e86}ord=v",
            "secr\u{c9}t=v",
            // Residual 2: over-long zero-padded escapes
            // in every fixed-width form, octal and
            // plain percent included.
            "pass\\000167ord=v",
            "pass%00077ord=v",
            "pass\\0000167ord=v",
            "pass%000077ord=v",
            "pass\\0167ord=v",
            "pass%077ord=v",
            "p\\000141ssword=v",
            "token\\000075abc=v",
            "token%0003dabc=v",
            // Residual 3: leet digit substitution
            // splices judge as their skeleton, head,
            // tail, medial, plural, and glued alike.
            "passw0rd=v",
            "t0ken=v",
            "s3cret=v",
            "p4ssw0rd=v",
            "api_k3y=v",
            "0auth=v",
            "5ecret=v",
            "7oken=v",
            "auth3ntication=v",
            "sessi0n=v",
            "c00kie=v",
            "vaultk3y=v",
            "fillerpassw0rdfiller=v",
            "passw0rdstuff=v",
            "my_t0kens=v",
            // Unfolded and leet splices combined.
            "pass\u{1e87}0rd=v",
            "pass\u{1e87}w0rd=v",
            // Fix-forward at head 92cf295, residual 1:
            // a contiguous unfolded run replacing more
            // than one letter, each letter its own
            // wildcard position.
            "pass\u{1e87}\u{1e87}rd=v",
            "pass\u{1e87}\u{254}rd=v",
            "secr\u{259}\u{1e6b}=v",
            "k\u{1e87}\u{1e87}=v",
            "p\u{1e87}\u{1e87}=v",
            "fillerpass\u{1e87}\u{1e87}rdfiller=v",
            "vaultpass\u{1e87}\u{1e87}rd=v",
            "pass-\u{1e87}\u{1e87}rd=v",
            "pass\u{1e87}\u{1e87}rds=v",
            "pass\u{1e87}\u{1e87}rd: v",
            // Residual 2: digit substitution outside
            // the leet table and doubled leet digits.
            "passw2rd=v",
            "passw6rd=v",
            "passw8rd=v",
            "passw9rd=v",
            "t2ken=v",
            "s6cret=v",
            "k2y=v",
            "p2n=v",
            "2tp=v",
            "t00ken=v",
            "s33cret=v",
            "passw00rd=v",
            "p4ssw2rd=v",
            "pass\u{1e87}2rd=v",
            "pass2\u{1e87}rd=v",
            // Residual 3: symbol-leet splices judge by
            // category inside the key segment.
            "pa$$word=v",
            "$ecret=v",
            "$eed=v",
            "p!n=v",
            "log!n=v",
            "passw!rd=v",
            "t+ken=v",
            "k\u{20ac}y=v",
            "s\u{20ac}cret=v",
            "passw#rd=v",
            "s*cret=v",
            "p|n=v",
            "log|n=v",
            "login=v",
            // Deliberate: keychain is credential
            // material, not an exact benign word.
            "keychain=v",
        ] {
            assert!(looks_sensitive(t), "{t}");
        }
        // Benign neighbours stand by exact name only,
        // plurals agreeing with the exact list.
        for t in [
            "secretary=v",
            "secretaries=v",
            "tokenizer=v",
            "author=v",
            "authority=v",
            "authorities=v",
            "authentic=v",
            "secretion=v",
            "jockey=v",
            "lackey=v",
            "malarkey=v",
            "intersession=v",
            "supersession=v",
            "standardbearer=v",
            "torchbearer=v",
            "pallbearer=v",
            "keyhole=v",
            "keyframe=v",
            "keystroke=v",
            "keyboard=v",
            "keyring=v",
            "barcode=v",
            "zipcode=v",
            "postcode=v",
            "areacode=v",
            "zip code=v",
            "area code=v",
            "hairpin=v",
            "shopping=v",
            "shipping=v",
            "spinach=v",
            "opinion=v",
            "monkey=v",
            "sortkey=v",
            "publickey=v",
            "obsession=v",
            "encode=v",
            "decode=v",
            "catchphrase=v",
            "crossword=v",
            "repair=v",
            "seedling=v",
            "privately=v",
            "designing=v",
            "basalt=v",
            // Chief-call benign additions, exact name
            // only, plurals agreeing.
            "hashtag=v",
            "hashtags=v",
            "pinterest=v",
            "pinball=v",
            "pinnacle=v",
            "pinwheel=v",
            "keycap=v",
            "unicode=v",
            "dress code=v",
            "source code=v",
            "error code=v",
            "catch phrase=v",
            "dresscode=v",
            "sourcecode=v",
            "errorcode=v",
            "authorship=v",
            "authorised=v",
            "authorized=v",
            "resigning=v",
            "saltwater=v",
            "terrapin=v",
            // Unfolded ordinary words and exact benign
            // words with an unfolded splice stand.
            "caf\u{1ebf}=v",
            "ti\u{1ebf}ng=v",
            "\u{540d}\u{5b57}=v",
            "keyb\u{254}ard=v",
            "m\u{254}nkey=v",
            "auth\u{254}r=v",
            "secret\u{259}ry=v",
            "\u{5bc6}\u{7801} code=v",
            "123 code=v",
            // Digit-spliced exact benign words and
            // ordinary leet-shaped words stand.
            "m0nkey=v",
            "auth0r=v",
            "s3cretary=v",
            "t0kenizer=v",
            "h3llo=v",
            "author2024=v",
            "monkey1=v",
            "zip c0de=v",
            // Unextended escapes keep their ordinary
            // meaning.
            // Benign symbol shapes stand.
            "hello!=v",
            "price$5=v",
            "a+b=v",
            "hello%20world=v",
            "note%0aworld=v",
            "path\\040name=v",
            "the token economy grew",
        ] {
            assert!(!looks_sensitive(t), "{t}");
        }
        // Keyword layer stays linear on the repeated
        // glued run that used to collect the whole
        // alphabetic tail per occurrence.
        assert!(looks_sensitive(&"secretary".repeat(20_000)));
        assert!(!looks_sensitive(&"secretary ".repeat(20_000)));
        // The four-reading segment scan stays linear
        // on unfolded, leet, and zero-padded-escape
        // floods.
        assert!(looks_sensitive(&format!(
            "{}=v",
            "pass\u{1e87}ord ".repeat(4_000)
        )));
        assert!(!looks_sensitive(&format!(
            "{}=v",
            "caf\u{1ebf} ".repeat(4_000)
        )));
        assert!(looks_sensitive(&format!("{}=v", "passw0rd ".repeat(4_000))));
        assert!(!looks_sensitive(&format!("{}=v", "h3llo ".repeat(4_000))));
        assert!(looks_sensitive(&format!(
            "{}=v",
            "pass\\000167ord ".repeat(4_000)
        )));
    }

    #[test]
    fn remy_2586_anchored_wildcards_and_spliced_benign() {
        // Fix-forward at head 06592af, residual 1: an
        // unanchored wildcard run (digit, symbol, or
        // unfolded reading alike) over-redacted ordinary
        // keys. Wildcard noun matches are anchored by
        // literal letters of the noun by category, so
        // ordinary numeric/symbol-final keys stand while
        // framed splices and whole-segment short forms
        // still judge. Residual 2: an exact benign word
        // under the spliced reading was overridden by
        // its plain fragment; plain-fragment arming is
        // deferred until the spliced segment completes
        // and suppressed when it is exact benign
        // (plurals included), without losing the
        // credential twins. Short values throughout, so
        // no other layer rescues.
        for t in [
            // Preserved framed splices and whole-segment
            // short forms, with their symbol twins.
            "k\u{1e87}\u{1e87}=v",
            "p\u{1e87}\u{1e87}=v",
            "2tp=v",
            "$ecret=v",
            "t00ken=v",
            "pa$$word=v",
            "k$$=v",
            "p$$=v",
            "j$$=v",
            "o$$=v",
            "m$$=v",
            "secre$=v",
            "vaultsecre$=v",
            "vaultk$y=v",
            "my-p!n=v",
            "vault-c$de=v",
            "pass-\u{1e87}\u{1e87}rd=v",
            // Credential twins of the spliced benign
            // shapes below: the plain fragment arms and
            // the completed spliced segment is not an
            // exact benign word.
            "token$=v",
            "token$izer=v",
            "token$izers=v",
            "token$$$$=v",
            "key$=v",
            "key$$$$$=v",
            "auth$=v",
            "hash$=v",
            "secret$=v",
            "key$chain=v",
            "master$key=v",
            "auth$token=v",
            "hash$value=v",
            "pin$code=v",
            "secret$value=v",
            "vault$code=v",
            // A credential segment before the benign
            // spliced segment is never suppressed.
            "token key$board=v",
            "key$board-token=v",
        ] {
            assert!(looks_sensitive(t), "{t}");
        }
        for t in [
            // Unanchored wildcard runs: numeric-final
            // and pure numeric keys, percent text, and
            // m/o/p/k/j/t-final words plus two digits.
            "abc123=v",
            "order123=v",
            "order1234=v",
            "item99=v",
            "item2024=v",
            "year2024=v",
            "123=v",
            "1234=v",
            "2024=v",
            "2024: v",
            "50%off=v",
            "100%free=v",
            "12%abc=v",
            "shop99=v",
            "desk99=v",
            "jump99=v",
            "exam99=v",
            "task99=v",
            "maj99=v",
            "photo99=v",
            "auto99=v",
            "bike9=v",
            "a123=v",
            "p123=v",
            // The same shape in the symbol and unfolded
            // readings.
            "hello$$=v",
            "photo$$=v",
            "go$$=v",
            "x$$y=v",
            "$$y=v",
            "$$$$=v",
            "!!!!=v",
            "\u{1e87}\u{1e87}\u{1e87}\u{1e87}=v",
            "vault-$$y=v",
            // Exact benign words under the spliced
            // reading, replacement and insertion forms,
            // plurals included.
            "m$nkey=v",
            "key$board=v",
            "auth$or=v",
            "hash$tag=v",
            "hasht$g=v",
            "pinb$ll=v",
            "autho$=v",
            "secretar$=v",
            "m$nkeys=v",
            "key$boards=v",
            "auth$ors=v",
            "hash$tags=v",
            "pinb$lls=v",
            "secretar$es=v",
            "my-key$board=v",
            "key$board-value=v",
        ] {
            assert!(!looks_sensitive(t), "{t}");
        }
        // Separator splices inside the key spelling
        // judge by the same category as symbol splices:
        // a structural separator replacing a noun letter
        // (`p-n=`) or inserted between noun letters
        // (`sec-ret=`) is a splice position, for every
        // excluded separator, at every split position,
        // doubled, and in whitespace/fullwidth/
        // typographic/NBSP spellings. Short values, so
        // no other layer rescues.
        for sep in [
            '_', '-', '.', '/', '\\', '(', ')', '[', ']', '{', '}', '<', '>', '"', '\'', '`', ',',
            ';', ' ', '\t', '\n', '\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}',
        ] {
            for word in ["pin", "key", "otp", "token", "secret", "password", "login"] {
                for split in 1..word.len() {
                    // Inserted between noun letters.
                    let inserted = format!("{}{}{}=v", &word[..split], sep, &word[split..]);
                    assert!(looks_sensitive(&inserted), "{inserted:?}");
                    // Replacing the noun letter at the split.
                    let replaced = format!("{}{}{}=v", &word[..split], sep, &word[split + 1..]);
                    assert!(looks_sensitive(&replaced), "{replaced:?}");
                }
            }
        }
        for t in [
            // Doubled separators, colon forms, and
            // canonical kin (fullwidth, typographic,
            // NBSP) of the excluded list.
            "pa__word=v",
            "pa--word=v",
            "pa..word=v",
            "pa//word=v",
            "pa  word=v",
            "sec--ret=v",
            "p-n: v",
            "sec-ret: v",
            "p\u{ff3f}n=v",
            "p\u{ff0e}n=v",
            "p\u{2019}n=v",
            "p\u{201c}n=v",
            "p\u{2013}n=v",
            "p\u{ff0f}n=v",
            "p\u{ff3c}n=v",
            "p\u{ff1b}n=v",
            "p\u{ff0c}n=v",
            "p\u{a0}n=v",
            "sec\u{a0}ret=v",
            "tok\u{2013}en=v",
            "log\u{2013}in=v",
            "p n=v",
            "k y=v",
            "t ken=v",
            "s cret=v",
            "sec ret=v",
            "tok en=v",
            // Separator splices inside compounds and
            // at fragment edges, with their neighbours.
            "vault-secre-t=v",
            "secre-t-value=v",
            "my-p-n=v",
            "vault-p-n=v",
            "ke-value=v",
            "vault-ke-value=v",
            "p--value=v",
            "vault-p--value=v",
            "-in=v",
            "-in-value=v",
            "-ecret=v",
            "vault-ecret=v",
            "vault-co-de=v",
            "vault-c-de=v",
            "x-co-de=v",
            "logIn=v",
            "s3cre-t=v",
            "secre-t2=v",
            "p-!n=v",
            "pa$-word=v",
            "pa-$word=v",
        ] {
            assert!(looks_sensitive(t), "{t:?}");
        }
        for t in [
            // Benign split spellings stand: a separator
            // joining two ordinary words is not a splice
            // inside a credential noun, including where
            // a naive joined reading would over-judge
            // (`secretary-general` via the `secret`
            // head, `monkey_business` via the `key`
            // medial, `check-in`/`sign-in` via `?in`).
            "secretary-general=v",
            "secretary_general=v",
            "monkey_business=v",
            "monkey-business=v",
            "hello-world=v",
            "well-known=v",
            "mother-in-law=v",
            "state-of-the-art=v",
            "check-in=v",
            "sign-in=v",
            "my_document=v",
            "user_name=v",
            "file_name=v",
            "example.com=v",
            "config.json=v",
            "home/user=v",
            "dress-code=v",
            "zip-code=v",
            "dress code=v",
            "zip code=v",
            "hello world=v",
            "hello\u{2028}world=v",
            "hello\u{2029}world=v",
            "check\u{2028}in=v",
            "check\u{2029}in=v",
            "secretary general=v",
            "hello-world: v",
            "check-in: v",
            "secretary-general: v",
            // A separator inside an exact benign word
            // does not rename it, alone or in a compound.
            "secre-tary=v",
            "secre-taries=v",
            "secre-tary-general=v",
            "ha-shtag=v",
            "dress-co-de=v",
            "zip-co-de=v",
            "keyboard-shortcut=v",
            "author-general=v",
            "hashtag-value=v",
            "pinball-value=v",
            // Unanchored separator shapes stand like
            // their symbol twins.
            "bike-value=v",
            "vault-$$y=v",
            "x-in=v",
            "mon-ey=v",
        ] {
            assert!(!looks_sensitive(t), "{t:?}");
        }
        // Separator floods stay bounded and benign;
        // armed variants short-circuit, so judging
        // floods do not pay detect/shield per item.
        let flood = format!("{}=v", "hello-world-".repeat(8000));
        assert!(!looks_sensitive(&flood));
        for shape in ["secre-t-", "p-n-", "ke-"] {
            let flood = format!("{}=v", shape.repeat(8000));
            assert!(looks_sensitive(&flood), "{shape}");
        }
    }

    #[test]
    fn ranking_across_providers() {
        let engine = Engine::new(demo_providers(NOW));
        let results = engine.search("terminal", None, 10, NOW);
        assert_eq!(results[0].item.id, "apps:terminal");
        // Calculator beats everything for math.
        let results = engine.search("128*46", None, 10, NOW);
        assert_eq!(results[0].item.category, Category::Calculator);
        assert!(results[0].item.title.contains("5888"));
        // Prefix scopes.
        let results = engine.search("file:report", None, 10, NOW);
        assert!(results.iter().all(|r| r.item.category == Category::File));
        assert!(results[0].item.title.contains("report"));
        let results = engine.search(">theme", None, 10, NOW);
        assert!(results.iter().all(|r| r.item.category == Category::Action));
        // Keyword match: "wifi" finds the network setting.
        let results = engine.search("wifi", None, 10, NOW);
        assert_eq!(results[0].item.id, "settings:network.wifi-ethernet");
        // Multi-token AND.
        let results = engine.search("crabby terminal", None, 10, NOW);
        assert_eq!(results[0].item.id, "apps:terminal");
        assert!(engine.search("zzzzqq", None, 10, NOW).is_empty());
    }

    #[test]
    fn settings_catalog_parity_queries_land() {
        let engine = Engine::new(demo_providers(NOW));
        // Pages the old 21-slug catalog could not find at all.
        for (query, want) in [
            ("group policy", "settings:system.group-policy"),
            ("storage spaces", "settings:system.storage-spaces"),
            ("task scheduler", "settings:apps.scheduler"),
            ("family safety", "settings:accounts.family-safety"),
            ("character map", "settings:accessibility.character-map"),
            (
                "speech recognition",
                "settings:accessibility.speech-recognition",
            ),
            ("device manager", "settings:devices.device-manager"),
            ("recovery", "settings:update.recovery"),
        ] {
            let results = engine.search(query, None, 10, NOW);
            assert_eq!(results[0].item.id, want, "query {query:?}");
        }
        // Legacy alias queries still land on their core page.
        for (query, want) in [
            ("appearance", "settings:personalization.theme"),
            ("wallpaper", "settings:personalization.theme"),
            ("about this device", "settings:system.about"),
            ("default browser", "settings:apps.defaults"),
        ] {
            let results = engine.search(query, None, 10, NOW);
            assert!(
                results.iter().take(5).any(|r| r.item.id == want),
                "query {query:?} -> {:?}",
                results.iter().map(|r| &r.item.id).collect::<Vec<_>>()
            );
        }
        // Honest backend wording rides the preview, never upgraded.
        let vpn = SettingsProvider
            .items("")
            .into_iter()
            .find(|i| i.id == "settings:network.vpn-proxy")
            .unwrap();
        assert!(vpn.subtitle.contains("stored only"), "{}", vpn.subtitle);
        assert!(vpn
            .preview
            .body
            .iter()
            .any(|b| b.contains("stored preferences; no system backend yet")));
        let recovery = SettingsProvider
            .items("")
            .into_iter()
            .find(|i| i.id == "settings:update.recovery")
            .unwrap();
        assert!(recovery
            .preview
            .meta
            .iter()
            .any(|(k, v)| k == "Sibling program" && v == "crabby-recovery"));
    }

    #[test]
    fn empty_query_recents_first() {
        let mut engine = Engine::new(demo_providers(NOW));
        engine.history.record("apps:calculator", NOW - 60);
        engine.history.record("apps:terminal", NOW - 3600);
        let results = engine.search("", None, 8, NOW);
        assert_eq!(results[0].item.id, "apps:calculator");
        assert_eq!(results[1].item.id, "apps:terminal");
        // Frecency reorders a near-tie query.
        let mut engine = Engine::new(demo_providers(NOW));
        for _ in 0..8 {
            engine.history.record("settings:privacy.search", NOW - 60);
        }
        let results = engine.search("search", None, 10, NOW);
        assert_eq!(results[0].item.id, "settings:privacy.search");
    }

    #[test]
    fn live_scan_reads_real_files() {
        let dir = std::env::temp_dir().join(format!("crabby-search-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("alpha-report.txt"), b"hello").unwrap();
        std::fs::write(dir.join("sub/beta.md"), b"# hi").unwrap();
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        let provider = FilesProvider::scan(&[dir.clone()], 3, 100, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        let titles: Vec<String> = provider.items("").iter().map(|i| i.title.clone()).collect();
        assert!(titles.contains(&"alpha-report.txt".to_string()));
        assert!(titles.contains(&"beta.md".to_string()));
        assert!(!titles.contains(&".hidden".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn honest_statuses() {
        let live = live_providers(NOW, Some(PathBuf::from("/nonexistent-crabby-search")));
        let notes: Vec<_> = live.iter().map(|p| (p.id(), p.status())).collect();
        assert!(notes.contains(&("files", SourceStatus::Live)));
        assert!(notes.contains(&("clipboard", SourceStatus::NotWired)));
        assert!(notes.contains(&("apps", SourceStatus::Catalog)));
        assert!(notes.contains(&("calculator", SourceStatus::Live)));
    }

    // ---------- clipboard store wiring ----------

    fn clip_entry(id: u64, text: &str, pinned: bool, created_unix: i64) -> crabby_clipboard::Entry {
        crabby_clipboard::Entry {
            id,
            kind: crabby_clipboard::classify(text),
            text: text.to_string(),
            pinned,
            created_unix,
            source: crabby_clipboard::Source::Captured,
            sensitive: false,
            copy_count: 0,
        }
    }

    fn history_of(entries: Vec<crabby_clipboard::Entry>) -> crabby_clipboard::History {
        let mut history = crabby_clipboard::History::default();
        history.entries = entries;
        history
    }

    fn fake_secret() -> String {
        ["ghp", "_1234567890abcdefghij"].concat()
    }

    #[test]
    fn clipboard_from_history_maps_real_entries() {
        let provider = ClipboardProvider::from_history(
            history_of(vec![
                clip_entry(42, "https://example.com/docs", true, NOW - 3600),
                clip_entry(7, "plain meeting note", false, NOW - 60),
            ]),
            NOW,
        );
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.note().contains("2 entries"), "{}", provider.note());
        assert!(!provider.note().contains("example"));
        let items = provider.items("");
        assert_eq!(items.len(), 2);
        let url = &items[0];
        assert_eq!(url.id, "clipboard:42");
        assert_eq!(url.title, "https://example.com/docs");
        assert!(url.subtitle.contains("URL"), "{}", url.subtitle);
        assert!(url.subtitle.contains("Pinned"), "{}", url.subtitle);
        assert!(url.subtitle.contains("1 h ago"), "{}", url.subtitle);
        assert!(url.keywords.iter().any(|k| k == "url"));
        assert!(url.keywords.iter().any(|k| k == "pinned"));
        assert!(!url.keywords.iter().any(|k| k.contains("example")));
        assert_eq!(
            url.action,
            ItemAction::CopyText("https://example.com/docs".into())
        );
        assert!(!url.sensitive);
        assert!(url
            .preview
            .meta
            .contains(&("Origin".to_string(), "Captured".into())));
        assert_eq!(items[1].id, "clipboard:7");
    }

    #[test]
    fn clipboard_sensitive_entry_never_appears() {
        let secret = fake_secret();
        let mut flagged = clip_entry(9, &secret, false, NOW);
        flagged.sensitive = true;
        let provider = ClipboardProvider::from_history(
            history_of(vec![flagged, clip_entry(3, "ordinary note", false, NOW)]),
            NOW,
        );
        assert!(
            provider.note().contains("1 sensitive"),
            "{}",
            provider.note()
        );
        assert!(!provider.note().contains(&secret));
        for query in ["", "ghp", "ghp_1234", secret.as_str()] {
            let items = provider.items(query);
            assert!(
                items.iter().all(|i| i.id != "clipboard:9"),
                "query {query:?} leaked the sensitive entry"
            );
            assert!(
                !format!("{items:?}").contains(&secret),
                "query {query:?} leaked secret text"
            );
        }
        assert_eq!(provider.items("").len(), 1);
        // Engine/agent path: scoped query is not an oracle.
        let engine = Engine::new(vec![Box::new(provider)]);
        let results = engine.search("clip:ghp", None, 10, NOW);
        assert!(results
            .iter()
            .all(|r| r.item.category != Category::Clipboard));
    }

    #[test]
    fn clipboard_unflagged_secret_is_still_excluded() {
        // Bearer shape: the local minimal check misses it, the
        // real Crabby Clipboard detector catches it. The entry
        // is pushed unflagged, bypassing model insert checks.
        let bearer = ["Bearer ", "abcdef1234567890ABCDEF"].concat();
        assert!(looks_sensitive(&bearer));
        assert!(crabby_clipboard::looks_sensitive(&bearer));
        let provider = ClipboardProvider::from_history(
            history_of(vec![
                clip_entry(5, &bearer, false, NOW),
                clip_entry(6, "visible note", false, NOW),
            ]),
            NOW,
        );
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:6");
        assert!(!format!("{items:?}").contains("abcdef1234567890"));
    }

    #[test]
    fn clipboard_query_matches_body_with_rank_hint() {
        let provider = ClipboardProvider::from_history(
            history_of(vec![clip_entry(
                11,
                "alpha line\nbeta line\ngamma-token here",
                false,
                NOW,
            )]),
            NOW,
        );
        let items = provider.items("gamma-token");
        assert_eq!(items.len(), 1);
        assert!(items[0].rank_hint.is_some());
        // Multi-token AND across lines.
        assert_eq!(provider.items("alpha gamma-token").len(), 1);
        assert!(provider.items("alpha missing-token").is_empty());
        assert!(provider.items("zzzzqq").is_empty());
        // Title fuzzy still works without a body substring.
        assert_eq!(provider.items("alpa").len(), 1);
    }

    #[test]
    fn clipboard_empty_query_is_capped_and_ordered() {
        let entries: Vec<_> = (1..=120u64)
            .map(|i| clip_entry(i, &format!("unique entry {i}"), false, NOW - i as i64))
            .collect();
        let provider = ClipboardProvider::from_history(history_of(entries), NOW);
        let items = provider.items("");
        assert_eq!(items.len(), 50);
        assert_eq!(items[0].id, "clipboard:1");
        assert_eq!(items[49].id, "clipboard:50");
        let queried = provider.items("unique");
        assert_eq!(queried.len(), 100);
        assert_eq!(queried[0].id, "clipboard:1");
        assert_eq!(queried[99].id, "clipboard:100");
    }

    #[test]
    fn clipboard_preview_is_capped() {
        let text = (0..30)
            .map(|i| format!("line {i} {}", "x".repeat(100)))
            .collect::<Vec<_>>()
            .join("\n");
        let provider = ClipboardProvider::from_history(
            history_of(vec![clip_entry(21, &text, false, NOW)]),
            NOW,
        );
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert!(items[0].preview.body[0].contains("preview truncated"));
        assert!(items[0].preview.body[0].chars().count() <= 2100);
        assert_eq!(items[0].action, ItemAction::CopyText(text));
        assert!(items[0].title.chars().count() <= 91);
    }

    fn clip_temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-search-clip-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clipboard_from_store_missing_file_is_honest() {
        let dir = clip_temp_dir("missing");
        let path = dir.join("no-such-store.crabby");
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.items("").is_empty());
        assert!(provider.note().contains("not found"), "{}", provider.note());
        assert!(!provider.note().contains(&dir.display().to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_from_store_corrupt_and_sensitive_lines_reported_by_count() {
        let dir = clip_temp_dir("corrupt");
        let path = dir.join("clipboard.crabby");
        let secret = fake_secret();
        let content = format!(
            "crabby-clipboard-history 2\n\
             entry 31 {NOW} 0 0 captured stored note text\n\
             this line is corrupt\n\
             entry 32 {NOW} 0 0 captured {secret}\n"
        );
        std::fs::write(&path, &content).unwrap();
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:31");
        assert!(provider.note().contains("1 corrupt"), "{}", provider.note());
        assert!(
            provider.note().contains("1 sensitive"),
            "{}",
            provider.note()
        );
        assert!(!provider.note().contains(&secret));
        assert!(!format!("{items:?}").contains(&secret));
        // Read-only: Search never rewrites the store.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_from_store_unreadable_is_not_wired() {
        let dir = clip_temp_dir("badheader");
        let path = dir.join("clipboard.crabby");
        std::fs::write(&path, "not a clipboard store\n").unwrap();
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::NotWired);
        assert!(provider.items("").is_empty());
        assert!(!provider.note().contains(&dir.display().to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_clip_store(path: &Path, entries: &[(u64, &str)]) {
        let mut content = String::from("crabby-clipboard-history 2\n");
        for (id, text) in entries {
            content.push_str(&format!("entry {id} {NOW} 0 0 captured {text}\n"));
        }
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn clipboard_store_refresh_picks_up_new_and_removed_entries() {
        let dir = clip_temp_dir("refresh");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(51, "first copied note")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("").len(), 1);
        assert_eq!(provider.refresh_count(), 0);
        assert!(
            provider.note().contains("refreshes when the store changes"),
            "{}",
            provider.note()
        );
        // Unchanged store: repeated calls do not reload.
        let _ = provider.items("");
        let _ = provider.note();
        let _ = provider.status();
        assert_eq!(provider.refresh_count(), 0);
        assert_eq!(provider.state.borrow().load_attempts, 1);
        // A new copy lands in the store: it appears without
        // rebuilding the provider (no overlay restart).
        write_clip_store(
            &path,
            &[(52, "second copied note"), (51, "first copied note")],
        );
        let items = provider.items("");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "clipboard:52");
        assert_eq!(provider.refresh_count(), 1);
        assert!(provider.note().contains("2 entries"), "{}", provider.note());
        // Removal is honoured too: deleted history must not
        // linger in search.
        write_clip_store(&path, &[(52, "second copied note")]);
        assert!(provider.items("first").is_empty());
        assert_eq!(provider.items("").len(), 1);
        assert_eq!(provider.refresh_count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_store_appearing_after_startup_goes_live() {
        let dir = clip_temp_dir("appears");
        let path = dir.join("clipboard.crabby");
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.items("").is_empty());
        assert!(provider.note().contains("not found"), "{}", provider.note());
        write_clip_store(&path, &[(61, "arrived after startup")]);
        let items = provider.items("arrived");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:61");
        assert_eq!(provider.refresh_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_store_deleted_clears_entries_then_recovers() {
        let dir = clip_temp_dir("deleted");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(71, "soon to be deleted note")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("").len(), 1);
        std::fs::remove_file(&path).unwrap();
        assert!(provider.items("").is_empty());
        assert!(provider.items("deleted").is_empty());
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(
            provider.note().contains("removed; entries cleared"),
            "{}",
            provider.note()
        );
        // A fresh store at the same path goes live again.
        write_clip_store(&path, &[(72, "fresh store note")]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:72");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_store_unreadable_refresh_keeps_last_good_without_looping() {
        let dir = clip_temp_dir("refresh-bad");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(81, "last good note")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("").len(), 1);
        // Primary and backup both unreadable: keep serving
        // the last good snapshot, labelled, and do not
        // re-read the same broken files on every call.
        std::fs::write(&path, "garbage, not a store, longer than before\n").unwrap();
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:81");
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(
            provider
                .note()
                .contains("refresh failed; showing last loaded entries"),
            "{}",
            provider.note()
        );
        let attempts = provider.state.borrow().load_attempts;
        let _ = provider.items("");
        let _ = provider.note();
        let _ = provider.status();
        assert_eq!(provider.state.borrow().load_attempts, attempts);
        assert_eq!(provider.refresh_count(), 0);
        // A readable store replaces it and clears the label.
        write_clip_store(&path, &[(82, "recovered note")]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:82");
        assert!(!provider.note().contains("refresh failed"));
        assert_eq!(provider.refresh_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_store_backup_recovery_is_used_and_labelled() {
        let dir = clip_temp_dir("backup");
        let path = dir.join("clipboard.crabby");
        // Only the backup copy exists (primary deleted or
        // never written): recovery must still find entries.
        write_clip_store(
            &crabby_clipboard::backup_path(&path),
            &[(91, "backup only note")],
        );
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:91");
        assert!(
            provider.note().contains("recovered from the backup copy"),
            "{}",
            provider.note()
        );
        // Primary reappears healthy: normal live note again.
        write_clip_store(&path, &[(92, "primary is back note")]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:92");
        assert!(!provider.note().contains("recovered from the backup"));
        // Primary corrupted while the backup is good:
        // refresh recovers from the backup, labelled.
        std::fs::write(&path, "corrupted primary, definitely not a store\n").unwrap();
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:91");
        assert!(
            provider.note().contains("recovered from the backup copy"),
            "{}",
            provider.note()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_refresh_never_surfaces_sensitive_entries() {
        let dir = clip_temp_dir("refresh-secret");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(101, "ordinary note")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("").len(), 1);
        let secret = fake_secret();
        write_clip_store(&path, &[(102, &secret), (101, "ordinary note")]);
        assert_eq!(provider.items("").len(), 1);
        assert_eq!(provider.items("")[0].id, "clipboard:101");
        // No match oracle: a token only the secret contains
        // finds nothing (short fuzzy queries may still match
        // the ordinary entry, which carries no secret text).
        assert!(provider.items("1234567890abcdefghij").is_empty());
        assert!(provider.items(&secret).is_empty());
        assert!(
            provider.note().contains("1 sensitive"),
            "{}",
            provider.note()
        );
        assert!(!provider.note().contains(&secret));
        assert!(!format!("{:?}", provider.items("")).contains(&secret));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_engine_sees_refreshed_entries_without_rebuild() {
        let dir = clip_temp_dir("refresh-engine");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(111, "engine visible note")]);
        let engine = Engine::new(vec![Box::new(ClipboardProvider::from_store(&path, NOW))]);
        assert!(engine
            .search("clip:engine", None, 10, NOW)
            .iter()
            .any(|r| r.item.id == "clipboard:111"));
        write_clip_store(
            &path,
            &[(112, "engine refreshed note"), (111, "engine visible note")],
        );
        assert!(engine
            .search("clip:refreshed", None, 10, NOW)
            .iter()
            .any(|r| r.item.id == "clipboard:112"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_fixed_snapshots_never_refresh() {
        for provider in [
            ClipboardProvider::demo(),
            ClipboardProvider::injected(vec!["host supplied note".into()]),
            ClipboardProvider::not_wired(),
            ClipboardProvider::from_history(
                history_of(vec![clip_entry(121, "history note", false, NOW)]),
                NOW,
            ),
        ] {
            let before = provider.items("").len();
            let _ = provider.note();
            let _ = provider.status();
            assert_eq!(provider.items("").len(), before);
            assert_eq!(provider.refresh_count(), 0);
            assert_eq!(provider.state.borrow().load_attempts, 0);
        }
        // The host-supplied snapshot note must not claim to
        // be a live refreshing store.
        let provider = ClipboardProvider::from_history(
            history_of(vec![clip_entry(122, "history note", false, NOW)]),
            NOW,
        );
        assert!(
            provider.note().contains("supplied by the host"),
            "{}",
            provider.note()
        );
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_store_atomic_rename_same_size_is_detected() {
        // Clipboard saves by atomic rename; a same-length
        // replacement must still refresh (filesystem
        // identity is part of the stamp).
        let dir = clip_temp_dir("rename");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(131, "aaaa bbbb")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("aaaa").len(), 1);
        let tmp = dir.join("clipboard.crabby.tmp");
        write_clip_store(&tmp, &[(131, "cccc dddd")]);
        std::fs::rename(&tmp, &path).unwrap();
        assert!(provider.items("aaaa").is_empty());
        assert_eq!(provider.items("cccc").len(), 1);
        assert_eq!(provider.refresh_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_providers_with_clipboard_store_is_live() {
        let dir = clip_temp_dir("live");
        let path = dir.join("clipboard.crabby");
        std::fs::write(
            &path,
            format!("crabby-clipboard-history 2\nentry 41 {NOW} 1 0 manual wired entry\n"),
        )
        .unwrap();
        let providers = live_providers_with_clipboard(
            NOW,
            Some(PathBuf::from("/nonexistent-crabby-search")),
            Some(path),
        );
        let clipboard = providers.iter().find(|p| p.id() == "clipboard").unwrap();
        assert_eq!(clipboard.status(), SourceStatus::Live);
        let items = clipboard.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:41");
        // Without a store path it stays honestly not wired
        // (also covered by honest_statuses).
        let providers = live_providers_with_clipboard(
            NOW,
            Some(PathBuf::from("/nonexistent-crabby-search")),
            None,
        );
        let clipboard = providers.iter().find(|p| p.id() == "clipboard").unwrap();
        assert_eq!(clipboard.status(), SourceStatus::NotWired);
        assert!(clipboard.items("").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn demo_and_injected_clipboard_unchanged_except_sanitised() {
        let demo = ClipboardProvider::demo();
        assert_eq!(demo.status(), SourceStatus::Demo);
        assert_eq!(demo.items("").len(), 5);
        let secret = fake_secret();
        let injected =
            ClipboardProvider::injected(vec!["host supplied note".into(), secret.clone()]);
        assert_eq!(injected.status(), SourceStatus::Live);
        let items = injected.items("");
        assert_eq!(items.len(), 1);
        assert!(!format!("{items:?}").contains(&secret));
        assert!(
            injected.note().contains("1 sensitive"),
            "{}",
            injected.note()
        );
    }

    #[test]
    fn file_scan_skips_sensitive_symlinks_and_deny_roots() {
        let base =
            std::env::temp_dir().join(format!("crabby-search-scan-test-{}", std::process::id()));
        let root = base.join("root");
        let vault = root.join("vault");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::write(root.join("report.txt"), "x").unwrap();
        std::fs::write(root.join("credentials.json"), "{}").unwrap();
        std::fs::write(root.join("key.pem"), "x").unwrap();
        std::fs::write(vault.join("inside.txt"), "x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", root.join("escape")).unwrap();
            std::os::unix::fs::symlink(root.join("report.txt"), root.join("alias.txt")).unwrap();
        }
        let provider = FilesProvider::scan_scoped(
            std::slice::from_ref(&root),
            std::slice::from_ref(&vault),
            3,
            4000,
            NOW,
        );
        let names: Vec<String> = provider
            .entries
            .iter()
            .map(|e| e.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().any(|n| n == "report.txt"), "{names:?}");
        for banned in [
            "credentials.json",
            "key.pem",
            "inside.txt",
            "escape",
            "alias.txt",
        ] {
            assert!(
                !names.iter().any(|n| n == banned),
                "{banned} leaked: {names:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn sensitive_shapes_embedded_and_bearer() {
        assert!(looks_sensitive("token: ghp_0123456789abcdef"));
        assert!(looks_sensitive("Authorization: Bearer abcdef0123456789xyz"));
        assert!(looks_sensitive("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(looks_sensitive("access_token: abc"));
        assert!(!looks_sensitive("the bearer of good news"));
        assert!(!looks_sensitive("quarterly report draft"));
        // Embedded secrets never become clipboard items.
        let provider = ClipboardProvider::injected(vec![
            "ordinary note".into(),
            "see ghp_0123456789abcdef in the log".into(),
        ]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "ordinary note");
    }

    #[test]
    fn scan_bounds_are_clamped() {
        // Absurd caller bounds do not hang or crash; the scan
        // still returns the bounded fixture entries.
        let dir =
            std::env::temp_dir().join(format!("crabby-search-scan-clamp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a/b/c")).unwrap();
        std::fs::write(dir.join("a/b/c/deep.txt"), b"x").unwrap();
        let provider = FilesProvider::scan(&[dir.clone()], usize::MAX, usize::MAX, NOW);
        assert!(provider.entries.len() <= 50_000);
        assert!(provider
            .entries
            .iter()
            .any(|e| e.path.ends_with("deep.txt")));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn unit_conversion_is_a_live_quick_answer() {
        let engine = Engine::new(demo_providers(NOW));
        let results = engine.search("5 km in miles", None, 10, NOW);
        assert_eq!(results[0].item.id, "convert:5 km in miles");
        assert_eq!(results[0].item.category, Category::Calculator);
        assert!(results[0].item.title.contains("3.10686 mi"));
        assert!(matches!(
            &results[0].item.action,
            ItemAction::CopyText(t) if t == "3.10686 mi"
        ));
        // Scoped form and fraction form.
        let results = engine.search("convert:1/2 inch in mm", None, 10, NOW);
        assert!(results[0].item.title.contains("12.7 mm"));
        // Currency / cross-dimension never fabricate an answer.
        assert!(conversion_item("5 usd in eur").is_none());
        assert!(conversion_item("5 km in kg").is_none());
        // Agent execute rebuild path.
        let rebuilt = conversion_item_from_id("convert:100 f to c").unwrap();
        assert!(rebuilt.title.contains("37.777"));
        // Settings catalog mirrors all 59 Shell core pages.
        let settings = SettingsProvider.items("");
        assert_eq!(settings.len(), 59);
        assert!(settings.iter().any(|i| i.id == "settings:system.power"));
        assert!(settings
            .iter()
            .any(|i| i.id == "settings:system.group-policy"));
        assert!(settings.iter().all(|i| i
            .preview
            .meta
            .iter()
            .any(|(k, v)| k == "Deep link" && v.starts_with("crabby-settings://"))));
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_sensitive_shapes_embedded() {
        // Bearer token followed by more log text is still a
        // credential shape.
        assert!(looks_sensitive(
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789 (retry 2)"
        ));
        assert!(looks_sensitive("api_key abcdefghijklmnopqrstuvwxyz"));
        assert!(looks_sensitive("password is correcthorsebatterystaple"));
        // A benign first occurrence must not shield a later one.
        assert!(looks_sensitive("bearer x Bearer abcdefghijklmnop"));
        assert!(looks_sensitive(
            "password is x password is correcthorsebatterystaple"
        ));
        assert!(!looks_sensitive("the password field is empty"));
        assert!(!looks_sensitive("Bearer of good news"));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn looks_sensitive_basic_jwt_credential_url_and_sk_boundary() {
        // False negatives fixed.
        assert!(looks_sensitive("Authorization: Basic dXNlcjpwYXNzd29yZA=="));
        assert!(looks_sensitive("authorization basic dXNlcjpwYXNzd29yZA=="));
        assert!(looks_sensitive(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"
        ));
        assert!(looks_sensitive(
            "saved postgres://alice:hunter2pass@db.example.com/app"
        ));
        assert!(looks_sensitive("redis://:hunter2pass@cache.example.com"));
        assert!(looks_sensitive("key sk-proj-1234567890abcdefghij"));
        // sk- false positives: embedded in ordinary words or
        // too short to be a key.
        assert!(!looks_sensitive("task-123 is done"));
        assert!(!looks_sensitive("disk-space report"));
        assert!(!looks_sensitive("ask-me about the sk- prefix"));
        assert!(!looks_sensitive("basic principles of design"));
        assert!(!looks_sensitive("https://alice@example.com/docs"));
        assert!(!looks_sensitive("version 1.2.3 release notes"));
    }

    #[test]
    fn clipboard_oversized_entries_excluded_and_scan_capped() {
        let big = "x".repeat(MAX_CLIPBOARD_ENTRY_BYTES + 1);
        let provider = ClipboardProvider::injected(vec![big, "ordinary note".into()]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "ordinary note");
        assert!(
            provider.note().contains("1 oversized"),
            "{}",
            provider.note()
        );
        // Snapshot scan cap: a valid entry past the scan bound
        // (behind a flood of sensitive entries) is not shown,
        // and the hidden count stops at the bound.
        let mut entries: Vec<crabby_clipboard::Entry> = (0..MAX_CLIPBOARD_SNAPSHOT_SCAN)
            .map(|i| {
                let mut e = clip_entry_for_test(i as u64, "ordinary");
                e.sensitive = true;
                e
            })
            .collect();
        entries.push(clip_entry_for_test(999_999, "past the scan cap"));
        let provider = ClipboardProvider::from_history(history_for_test(entries), NOW);
        assert!(provider.items("").is_empty());
        assert!(
            provider
                .note()
                .contains(&format!("{MAX_CLIPBOARD_SNAPSHOT_SCAN} sensitive")),
            "{}",
            provider.note()
        );
    }

    #[test]
    fn clipboard_non_matching_entries_are_not_returned() {
        let provider = ClipboardProvider::injected(vec![
            "alpha meeting note".into(),
            "beta shopping list".into(),
        ]);
        assert!(provider.items("zebraunicorn").is_empty());
        let items = provider.items("alpha");
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].action,
            ItemAction::CopyText("alpha meeting note".into())
        );
    }

    fn clip_entry_for_test(id: u64, text: &str) -> crabby_clipboard::Entry {
        crabby_clipboard::Entry {
            id,
            kind: crabby_clipboard::classify(text),
            text: text.to_string(),
            pinned: false,
            created_unix: NOW,
            source: crabby_clipboard::Source::Captured,
            sensitive: false,
            copy_count: 0,
        }
    }

    fn history_for_test(entries: Vec<crabby_clipboard::Entry>) -> crabby_clipboard::History {
        let mut history = crabby_clipboard::History::default();
        history.entries = entries;
        history
    }
}

#[cfg(test)]
mod search6_tests {
    use super::*;

    #[test]
    fn password_is_short_value_sensitive() {
        assert!(looks_sensitive("password is hunter2"));
        assert!(!looks_sensitive("password policy document"));
    }

    #[test]
    fn ascii_contains_near_match() {
        assert!(contains_ascii_case_insensitive(b"xxAbCyy", b"abc"));
        assert!(!contains_ascii_case_insensitive(
            b"aaaaaaaaaaaaaaaaaaaa",
            b"aaaaaaaaaaaaaaaaaaab"
        ));
    }
}

#[cfg(test)]
mod chief1141_lowercase_audit_tests {
    use super::*;

    #[test]
    fn kind_statics_equal_formatted_probe_fields() {
        // The static keyword/subtitle tables must spell
        // exactly what the per-entry format/lowercase did,
        // for every kind and pinned state.
        for kind in crabby_clipboard::EntryKind::ALL {
            assert_eq!(
                clipboard_kind_keyword(kind),
                kind.label().to_ascii_lowercase(),
                "{kind:?}"
            );
            for pinned in [false, true] {
                assert_eq!(
                    clipboard_probe_subtitle(kind, pinned),
                    format!(
                        "Clipboard · {}{} · Enter copies",
                        kind.label(),
                        if pinned { " · Pinned" } else { "" }
                    ),
                    "{kind:?} pinned={pinned}"
                );
            }
        }
    }

    #[test]
    fn ascii_find_equals_lowercased_find_across_corpus() {
        // In-place ASCII search must report exactly the
        // positions the old whole-text lowercase copy did,
        // including around non-ASCII text and at offsets.
        let haystacks = [
            "",
            "hello",
            "HeLLo WORLD hello",
            "Äpfel GHP_token ΟΔΟΣ sk-test",
            "aaaaaab",
            "Authorization: Basic abc",
            "İstanbul PASSWORD",
            "x://user:pass@host",
        ];
        let needles = [
            "hello",
            "ghp_",
            "sk-",
            "authorization:",
            "password",
            "://",
            "aaaab",
            "missing",
        ];
        for haystack in haystacks {
            let lower = haystack.to_ascii_lowercase();
            for needle in needles {
                // Callers only ever pass char-boundary
                // offsets (0, or past an ASCII match).
                for from in [0usize, 1, 3, haystack.len()]
                    .into_iter()
                    .filter(|from| haystack.is_char_boundary(*from))
                {
                    let want = lower
                        .get(from..)
                        .and_then(|rest| rest.find(needle).map(|off| from + off));
                    assert_eq!(
                        find_ascii_case_insensitive(haystack.as_bytes(), needle.as_bytes(), from),
                        want,
                        "{haystack:?} needle {needle:?} from {from}"
                    );
                }
                assert_eq!(
                    contains_ascii_case_insensitive_str(haystack, needle),
                    lower.contains(needle),
                    "{haystack:?} needle {needle:?}"
                );
            }
        }
    }

    #[test]
    fn looks_sensitive_unchanged_without_lowercase_copy() {
        // Mixed-case spellings of every shape the lowered
        // copy used to catch, plus the boundary/case rules
        // that must not widen.
        for text in [
            "token: GHP_1234567890abcdefghij",
            "AKIA1234567890AB",
            "AIza1234567890abcdefghij",
            "-----BEGIN PRIVATE KEY-----",
            "-----begin rsa private key-----",
            "Authorization: Basic dXNlcjpwYXNzd29yZA==",
            "AUTHORIZATION: BASIC dXNlcjpwYXNzd29yZA==",
            "bearer abcdefghij123456",
            "BEARER abcdefghij123456",
            "postgres://user:secretpass@host/db",
            "API_KEY=whatever",
            "Password is hunter2",
            "ghp_\u{200b}1234567890abcdefghij",
        ] {
            assert!(looks_sensitive(text), "{text:?}");
        }
        for text in [
            "task-1234567890abcdefghij",
            "akia1234567890ab",
            "aiza1234567890abcdefghij",
            "the password field is empty",
            "basic cooking recipes for dinner",
            "https://example.com/path",
            "quarterly report and meeting notes",
            "",
        ] {
            assert!(!looks_sensitive(text), "{text:?}");
        }
    }

    #[test]
    fn clipboard_non_ascii_body_tokens_fold_once_and_match_exactly() {
        // Non-ASCII tokens match against the folded entry
        // prefix (reused buffer, whole-string sigma
        // semantics): a final-sigma query finds the
        // capital-sigma entry, negated non-ASCII tokens
        // exclude, and ASCII tokens still match raw.
        let entry = |id: u64, text: &str| crabby_clipboard::Entry {
            id,
            kind: crabby_clipboard::classify(text),
            text: text.to_string(),
            pinned: false,
            created_unix: 1_797_372_330,
            source: crabby_clipboard::Source::Captured,
            sensitive: false,
            copy_count: 0,
        };
        let mut history = crabby_clipboard::History::default();
        history.entries = vec![
            entry(1, "weekly sync\nnotes about ΟΔΟΣ and STRASSE"),
            entry(2, "plain meeting notes"),
        ];
        let provider = ClipboardProvider::from_history(history, 1_797_372_330);
        // Query token folds whole-string: "οδος" (final
        // sigma) is in "ΟΔΟΣ".to_lowercase().
        let hits = provider.items("οδος");
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].id, "clipboard:1");
        // Sharp-s does not fold to ss in to_lowercase:
        // "straße" must not body-match "STRASSE".
        assert!(provider.items("straße").is_empty());
        // Negated non-ASCII token excludes on body.
        let hits = provider.items("notes -οδος");
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].id, "clipboard:2");
        // Title/keyword side still scores borrowed fields:
        // the kind keyword finds both text entries.
        let hits = provider.items("text");
        assert_eq!(hits.len(), 2, "{hits:?}");
    }
}

#[cfg(test)]
mod chief1241_lane2_tests {
    use super::*;

    /// The pre-bounded preview (clone whole line, recount,
    /// re-collect at cap) as reference.
    fn reference_preview(text: &str) -> String {
        let mut body = String::new();
        let mut truncated = false;
        for (i, line) in text.lines().enumerate() {
            if i >= CLIPBOARD_PREVIEW_MAX_LINES {
                truncated = true;
                break;
            }
            if i > 0 {
                body.push('\n');
            }
            body.push_str(line);
            if body.chars().count() > CLIPBOARD_PREVIEW_MAX_CHARS {
                body = body.chars().take(CLIPBOARD_PREVIEW_MAX_CHARS).collect();
                truncated = true;
                break;
            }
        }
        if truncated {
            body.push_str("\n… (preview truncated; Enter copies the full entry)");
        }
        body
    }

    #[test]
    fn bounded_preview_equals_reference_across_corpus() {
        let mut corpus: Vec<String> = vec![
            String::new(),
            "one line".into(),
            "a\nb\nc".into(),
            "trailing\n".into(),
            "\n\n\n".into(),
            "x".repeat(CLIPBOARD_PREVIEW_MAX_CHARS),
            "x".repeat(CLIPBOARD_PREVIEW_MAX_CHARS + 1),
            // One huge line: never cloned whole any more.
            "y".repeat(262_144),
            // Multibyte at the cap boundary.
            "é".repeat(CLIPBOARD_PREVIEW_MAX_CHARS + 10),
            format!("{}\nsecond", "z".repeat(CLIPBOARD_PREVIEW_MAX_CHARS)),
            format!("{}\n", "z".repeat(CLIPBOARD_PREVIEW_MAX_CHARS - 1)),
            format!("{}\n\nthird", "z".repeat(CLIPBOARD_PREVIEW_MAX_CHARS)),
            // Exactly the line cap, and one past it.
            (0..CLIPBOARD_PREVIEW_MAX_LINES)
                .map(|i| format!("line {i}"))
                .collect::<Vec<_>>()
                .join("\n"),
            (0..CLIPBOARD_PREVIEW_MAX_LINES + 1)
                .map(|i| format!("line {i}"))
                .collect::<Vec<_>>()
                .join("\n"),
            // Many long lines crossing the char cap mid-line.
            (0..30)
                .map(|i| format!("line {i} {}", "x".repeat(100)))
                .collect::<Vec<_>>()
                .join("\n"),
            // CRLF: lines() strips \r; preserved.
            "alpha\r\nbeta\r\ngamma".into(),
        ];
        corpus.push("word ".repeat(50_000));
        for text in &corpus {
            assert_eq!(
                clipboard_preview_body(text),
                reference_preview(text),
                "text {:.60?}",
                text
            );
        }
    }

    #[test]
    fn probe_statics_fold_once_and_score_like_per_entry_fields() {
        // Every kind/pinned combo: the shared folded
        // statics score identically to folding the probe
        // subtitle/keywords fresh per entry.
        let mut statics = ClipboardProbeStatics::default();
        for kind in crabby_clipboard::EntryKind::ALL {
            for pinned in [false, true] {
                let (subtitle, keywords) = statics.get(kind, pinned);
                for query in [
                    "clipboard",
                    "copy paste",
                    "enter copies",
                    "\"enter copies\"",
                    "pinned",
                    "clipboard -pinned",
                    "-copy",
                    "zzzz",
                ] {
                    let tokens = crate::model::prepare_tokens(&crate::model::tokenize_query(query));
                    let title = crate::model::PreparedField::new("some entry title");
                    let mut borrowed = crate::model::PreparedFields::with_prepared_fields(
                        &title, subtitle, keywords,
                    );
                    let probe_keywords = ["copy", "paste", clipboard_kind_keyword(kind)];
                    let mut lazy = crate::model::PreparedFields::new(
                        "some entry title",
                        clipboard_probe_subtitle(kind, pinned),
                        &probe_keywords,
                    );
                    assert_eq!(
                        crate::model::score_fields_prepared(
                            &tokens,
                            Category::Clipboard,
                            &mut borrowed
                        ),
                        crate::model::score_fields_prepared(
                            &tokens,
                            Category::Clipboard,
                            &mut lazy
                        ),
                        "{kind:?} pinned={pinned} query {query:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn clipboard_large_snapshot_static_queries_unchanged() {
        // 1,000 entries (snapshot cap): kind-keyword and
        // pinned-subtitle queries still match through the
        // shared statics, capped and ordered as before.
        let entry = |id: u64, text: String, pinned: bool| crabby_clipboard::Entry {
            id,
            kind: crabby_clipboard::classify(&text),
            text,
            pinned,
            created_unix: 1_797_372_330,
            source: crabby_clipboard::Source::Captured,
            sensitive: false,
            copy_count: 0,
        };
        let mut history = crabby_clipboard::History::default();
        history.entries = (1..=1_000u64)
            .map(|i| entry(i, format!("unique entry number {i}"), i % 10 == 0))
            .collect();
        let provider = ClipboardProvider::from_history(history, 1_797_372_330);
        let hits = provider.items("text");
        assert_eq!(hits.len(), 100);
        assert_eq!(hits[0].id, "clipboard:1");
        // "pinned" appears only in pinned probe subtitles.
        let hits = provider.items("pinned");
        assert_eq!(hits.len(), 100);
        assert!(hits.iter().all(|h| h.subtitle.contains("Pinned")));
        // Body matching still answers multi-token queries
        // over the whole snapshot, capped as before.
        assert_eq!(provider.items("unique entry").len(), 100);
    }
}

#[cfg(test)]
mod chief1341_lane2_tests {
    use super::*;

    #[test]
    fn clipboard_title_fold_cached_per_snapshot_scores_like_fresh() {
        // The snapshot's cached title fold must score
        // exactly like folding the title fresh, for every
        // entry and query shape (expansion included).
        let provider = ClipboardProvider::injected(vec![
            "Quarterly report draft".into(),
            "Straße fest notes".into(),
            "fooBarBaz snippet".into(),
        ]);
        let state = provider.state.borrow();
        assert_eq!(state.entries.len(), 3);
        for entry in &state.entries {
            for query in ["quarterly", "qtrly", "strasse", "fbb", "zzzz", ""] {
                let prepared = crate::model::PreparedQuery::new(query);
                assert_eq!(
                    prepared.score(&entry.title_prepared),
                    prepared.score(&crate::model::PreparedField::new(&entry.title)),
                    "title {:?} query {query:?}",
                    entry.title
                );
            }
        }
        drop(state);
        // Title-only hits (no contiguous body match) still
        // surface through the cached fold, identically on
        // repeated keystrokes.
        for query in ["qtrly", "strasse", "fbb"] {
            let first: Vec<String> = provider.items(query).iter().map(|i| i.id.clone()).collect();
            let second: Vec<String> = provider.items(query).iter().map(|i| i.id.clone()).collect();
            assert_eq!(first.len(), 1, "query {query:?}");
            assert_eq!(first, second, "query {query:?}");
        }
    }

    #[test]
    fn chief2341_ascii_contains_near_match_linear() {
        let hay = "a".repeat(65_536);
        assert!(!contains_ascii_case_insensitive(
            hay.as_bytes(),
            format!("{}b", "a".repeat(511)).as_bytes()
        ));
        let hay = format!("{}B", "A".repeat(65_535));
        assert!(contains_ascii_case_insensitive(
            hay.as_bytes(),
            format!("{}b", "a".repeat(511)).as_bytes()
        ));
        assert!(!contains_ascii_case_insensitive(b"abc", b""));
        assert!(contains_ascii_case_insensitive(b"xxAbCyy", b"ABC"));
    }
}
