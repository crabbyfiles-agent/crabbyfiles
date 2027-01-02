//! Shell Search overlay (Leap-8): the model behind
//! `Panel::Search`.
//!
//! The shell had the pieces but no surface that agreed on them:
//! Start ranked apps, `settings_registry::search` ranked
//! settings rows, shell actions lived in Settings shortcut rows,
//! and recents lived in the Start model. Typing in one search
//! box therefore had no single answer to "what matches, in what
//! order, grouped how, and what does Enter do". This module is
//! that answer: pure std, no I/O except the explicitly named
//! history persistence helpers, no process execution.
//!
//! Providers (host-supplied where the data is the host's):
//! - Apps: the suite catalog plus caller-supplied installed
//!   apps (id + display name + keywords; never exec strings, so
//!   a crafted entry cannot turn Enter into code execution).
//! - Settings: ranked by `settings_registry::search` over rows
//!   the caller gathers (registry rows via
//!   [`builtin_settings_rows`], plus core rows when the host has
//!   a snapshot), deep-linked with `settings://` links.
//! - Actions: every bindable [`ShellAction`] plus opening each
//!   shell panel, as intents the host dispatches.
//! - Recents: caller-supplied recent items with frecency; ids
//!   are opaque, the host resolves them.
//!
//! Activation returns an [`Intent`]; this module never launches
//! anything itself. Ranking is deterministic: multi-token AND
//! matching with accent/case folding, exact-title and prefix
//! bonuses, a capped frecency boost for recents, and stable
//! tie-breaks, so the same query always renders the same list
//! (screenshot and accessibility order cannot drift).
//!
//! Honest limits: file-content search is not here (that is the
//! agent `search.query` facade over granted roots); recents are
//! only as fresh as the host's last supply; history is local
//! plain text, bounded, and clearable, with no telemetry.

use std::path::{Path, PathBuf};

use crate::core::{Panel, ShellAction};
use crate::settings::{Category, Row};
use crate::settings_bundle::fold;
use crate::suite::SUITE_APPS;

pub const MAX_QUERY_CHARS: usize = 256;
pub const MAX_TOKENS: usize = 16;
pub const MAX_HISTORY: usize = 32;
pub const MAX_INSTALLED_APPS: usize = 2_048;
pub const MAX_RECENTS: usize = 512;
/// Ranked settings hits materialized as overlay rows.
pub const MAX_SETTING_HITS: usize = 512;
/// Per-group caps in the All view; a filtered tab shows more.
pub const GROUP_CAP_ALL: usize = 6;
pub const GROUP_CAP_FILTERED: usize = 24;
/// Frecency half-life for recents: an open counts half as much
/// every week (same constant as the Start model).
pub const RECENT_HALF_LIFE_SECS: f64 = 7.0 * 24.0 * 3600.0;

// ---------------------------------------------------------------- kinds

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResultKind {
    App,
    Setting,
    Action,
    Recent,
}

impl ResultKind {
    pub const ALL: [ResultKind; 4] = [
        ResultKind::App,
        ResultKind::Setting,
        ResultKind::Action,
        ResultKind::Recent,
    ];
    pub fn id(self) -> &'static str {
        match self {
            ResultKind::App => "apps",
            ResultKind::Setting => "settings",
            ResultKind::Action => "actions",
            ResultKind::Recent => "recents",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ResultKind::App => "Apps",
            ResultKind::Setting => "Settings",
            ResultKind::Action => "Actions",
            ResultKind::Recent => "Recent",
        }
    }
    pub fn from_id(id: &str) -> Option<ResultKind> {
        ResultKind::ALL.into_iter().find(|k| k.id() == id)
    }
}

/// Filter tab above the results. `All` is the grouped view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SearchFilter {
    #[default]
    All,
    Only(ResultKind),
}

impl SearchFilter {
    pub const TABS: [SearchFilter; 5] = [
        SearchFilter::All,
        SearchFilter::Only(ResultKind::App),
        SearchFilter::Only(ResultKind::Setting),
        SearchFilter::Only(ResultKind::Action),
        SearchFilter::Only(ResultKind::Recent),
    ];
    pub fn id(self) -> &'static str {
        match self {
            SearchFilter::All => "all",
            SearchFilter::Only(k) => k.id(),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SearchFilter::All => "All",
            SearchFilter::Only(k) => k.label(),
        }
    }
    pub fn from_id(id: &str) -> Option<SearchFilter> {
        if id == "all" {
            Some(SearchFilter::All)
        } else {
            ResultKind::from_id(id).map(SearchFilter::Only)
        }
    }
    fn accepts(self, kind: ResultKind) -> bool {
        match self {
            SearchFilter::All => true,
            SearchFilter::Only(k) => k == kind,
        }
    }
    fn cap(self) -> usize {
        match self {
            SearchFilter::All => GROUP_CAP_ALL,
            SearchFilter::Only(_) => GROUP_CAP_FILTERED,
        }
    }
}

/// What Enter / click on a result asks the host to do. The host
/// owns execution; ids are opaque to this module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    LaunchApp {
        id: String,
    },
    OpenSetting {
        link: String,
    },
    RunShellAction {
        action: ShellAction,
    },
    OpenPanel {
        panel: Panel,
    },
    OpenRecent {
        id: String,
    },
    /// Re-run a past search (empty-query home rows).
    RunQuery {
        query: String,
    },
    /// Undo/redo the last journaled Settings change. Only
    /// offered when the host corpus says the journal can.
    SettingsJournal {
        undo: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchResult {
    pub kind: ResultKind,
    /// Stable id: app id, settings deep link, action/panel id,
    /// or the host's recent id.
    pub id: String,
    pub title: String,
    /// Secondary line: app category, settings page, action
    /// hint, or recent path label supplied by the host.
    pub subtitle: String,
    pub score: u32,
    /// Char ranges in `title` the renderer should emphasise.
    pub highlights: Vec<(usize, usize)>,
    pub intent: Intent,
}

/// One rendered group in the All view (or the single group of a
/// filtered tab). `total` counts matches before the cap, so the
/// UI can offer "show all" honestly.
#[derive(Clone, Debug, PartialEq)]
pub struct ResultGroup {
    pub kind: ResultKind,
    pub results: Vec<SearchResult>,
    pub total: usize,
}

// ---------------------------------------------------------------- inputs

/// Caller-supplied installed app. No exec string by design.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledApp {
    pub id: String,
    pub name: String,
    pub keywords: String,
}

/// Caller-supplied recent item (file, document, place). `opens`
/// and `last_opened_unix` drive the frecency boost; the host
/// resolves `id` on activation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentItem {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub opens: u32,
    pub last_opened_unix: i64,
}

/// Everything the overlay searches. Rebuilt by the host when
/// apps/settings/recents change; cheap enough per open.
#[derive(Clone, Debug, Default)]
pub struct SearchCorpus {
    pub installed_apps: Vec<InstalledApp>,
    pub settings_rows: Vec<(Category, Row)>,
    pub recents: Vec<RecentItem>,
    /// Include the built-in suite catalog (default on via
    /// [`SearchCorpus::builtin`]).
    pub include_suite_apps: bool,
    /// Include shell actions + panel openers.
    pub include_actions: bool,
    /// (can_undo, can_redo) for the Settings change journal,
    /// supplied by the host from the live journal. `None`
    /// (builtin/agent corpus) offers no journal action: a
    /// labels-only corpus must not promise a host write.
    pub settings_journal: Option<(bool, bool)>,
    /// Private session (Settings > Search history): recents
    /// are suppressed, history is neither shown nor recorded,
    /// and the federation planner gets the private policy.
    pub private_mode: bool,
    /// Pinned app ids (Start/taskbar) for the federation
    /// within-tier boost. Host-supplied, never from a store
    /// file the search layer trusts blindly.
    pub pinned_ids: Vec<String>,
}

impl SearchCorpus {
    /// Suite apps + registry settings rows + shell actions, no
    /// host data. This is what the agent verb searches: labels
    /// and links only, no values, no recents, no file names.
    pub fn builtin() -> SearchCorpus {
        SearchCorpus {
            installed_apps: Vec::new(),
            settings_rows: builtin_settings_rows(),
            recents: Vec::new(),
            include_suite_apps: true,
            include_actions: true,
            settings_journal: None,
            private_mode: false,
            pinned_ids: Vec::new(),
        }
    }
}

/// Registry settings rows for every category (pure model rows;
/// core rows need a host snapshot and are the host's to add).
/// Dispatched ext rows here intentionally show model defaults:
/// this corpus is labels/links only, no host data. Hosts that
/// display values must use `category_rows_with_snapshot`.
pub fn builtin_settings_rows() -> Vec<(Category, Row)> {
    let mut out = Vec::new();
    for cat in Category::ALL {
        for row in crate::settings_registry::category_rows(cat) {
            out.push((cat, row));
        }
    }
    out
}

// ---------------------------------------------------------------- scoring

fn tokens(query: &str) -> Vec<String> {
    // Refuse, never truncate (proof34, matching the settings
    // registry search): an over-long query or more than
    // MAX_TOKENS distinct tokens returns no tokens, so the
    // search is empty instead of silently broader. Duplicate
    // tokens dedupe so they cannot inflate scores.
    // Byte-length pre-check first (4 bytes/char is the UTF-8
    // maximum): counting chars over a megabyte query is an
    // unbounded scan despite the cap. Same refusal either way.
    if query.len() > MAX_QUERY_CHARS * 4 || query.chars().count() > MAX_QUERY_CHARS {
        return Vec::new();
    }
    let mut toks: Vec<String> = Vec::new();
    for tok in fold(query).split_whitespace() {
        if !toks.iter().any(|t| t == tok) {
            toks.push(tok.to_string());
            if toks.len() > MAX_TOKENS {
                return Vec::new();
            }
        }
    }
    toks
}

/// Score one candidate, or `None` when any token misses (AND
/// semantics). Per token: title prefix > title word prefix >
/// title substring > keyword prefix > subtitle substring.
fn score_candidate(toks: &[String], title: &str, keywords: &str, subtitle: &str) -> Option<u32> {
    // Caller-supplied keywords/subtitles are folded capped:
    // an installed-app or recent entry carrying megabytes of
    // keyword text must not be re-folded on every keystroke.
    fn fold_capped(s: &str) -> String {
        fold(&s.chars().take(1024).collect::<String>())
    }
    let title_f = fold_capped(title);
    let keywords_f = fold_capped(keywords);
    let subtitle_f = fold_capped(subtitle);
    let mut total = 0u32;
    for tok in toks {
        let s = if title_f.starts_with(tok.as_str()) {
            100
        } else if title_f
            .split(|c: char| !c.is_alphanumeric())
            .any(|w| w.starts_with(tok.as_str()))
        {
            80
        } else if title_f.contains(tok.as_str()) {
            60
        } else if keywords_f
            .split_whitespace()
            .any(|k| k.starts_with(tok.as_str()))
        {
            45
        } else if subtitle_f.contains(tok.as_str()) {
            25
        } else {
            return None;
        };
        total += s;
    }
    // Exact whole-title match beats any prefix pile-up.
    if toks.len() == 1 && title_f == toks[0] {
        total += 150;
    }
    Some(total)
}

/// Char ranges in `title` covered by any query token (folded
/// comparison, original-title indices). Overlapping ranges are
/// merged; ranges never split a char.
pub fn highlight_ranges(title: &str, query: &str) -> Vec<(usize, usize)> {
    let toks = tokens(query);
    if toks.is_empty() {
        return Vec::new();
    }
    // Bounded: titles reaching here are already cleaned to
    // <=256 chars by `search`, but this is a public helper —
    // a hostile title must not make highlighting quadratic
    // over megabytes. Ranges past the cap are simply absent.
    // Fold with a map back to original char indices: folding
    // expands (`ß` -> `ss`, `œ` -> `oe`) and contracts
    // (combining marks), so folded indices are not title
    // indices — using them directly highlighted the wrong
    // letters and could run past the end of the title.
    let title_chars: Vec<char> = title.chars().take(1024).collect();
    let mut folded: Vec<char> = Vec::new();
    let mut map: Vec<usize> = Vec::new();
    for (idx, c) in title_chars.iter().enumerate() {
        for fc in fold(&c.to_string()).chars() {
            folded.push(fc);
            map.push(idx);
        }
    }
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for tok in &toks {
        let needle: Vec<char> = tok.chars().collect();
        if needle.is_empty() || needle.len() > folded.len() {
            continue;
        }
        for start in 0..=(folded.len() - needle.len()) {
            if folded[start..start + needle.len()] == needle[..] {
                let orig_start = map[start];
                let mut orig_end = map[start + needle.len() - 1] + 1;
                // Include combining marks on the last matched
                // letter, so the accent highlights with it.
                while title_chars.get(orig_end).is_some_and(|c| {
                    matches!(c, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{20d0}'..='\u{20ff}')
                }) {
                    orig_end += 1;
                }
                ranges.push((orig_start, orig_end));
            }
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for r in ranges {
        match merged.last_mut() {
            Some(last) if r.0 <= last.1 => last.1 = last.1.max(r.1),
            _ => merged.push(r),
        }
    }
    merged
}

/// Capped frecency boost for a recent: frequent + fresh wins,
/// but never enough to bury an exact title match elsewhere.
pub fn frecency_boost(opens: u32, last_opened_unix: i64, now_unix: i64) -> u32 {
    if opens == 0 {
        return 0;
    }
    // Saturating: recents are caller-supplied, and a planted
    // i64::MIN timestamp must not overflow-panic (debug) or
    // wrap into a fresh-looking boost (release).
    let age = now_unix.saturating_sub(last_opened_unix).max(0) as f64;
    let decay = 0.5f64.powf(age / RECENT_HALF_LIFE_SECS);
    let raw = (opens as f64).ln_1p() * 18.0 * decay;
    raw.round().clamp(0.0, 60.0) as u32
}

fn clean(s: &str, max: usize) -> Option<String> {
    // Spoof chars strip (proof34); a spoof-only string cleans
    // to nothing and refuses like a blank one. Bounded scan:
    // collecting the filtered string whole made a megabyte
    // installed-app/recent label an unbounded scan+clone
    // before the length cap below could refuse it. Input
    // past the scan budget (megabytes of spoof/whitespace
    // padding around a short label) refuses like over-long
    // input, never truncates into a different label.
    let budget = max.saturating_mul(4).saturating_add(1_024);
    let mut cleaned = String::new();
    let mut scanned = 0usize;
    for c in s.chars() {
        scanned += 1;
        if scanned > budget {
            return None;
        }
        if !crate::notification_center_model::is_spoof_char(c) {
            cleaned.push(c);
        }
    }
    let s = cleaned.trim();
    let ok = !s.is_empty() && s.chars().count() <= max && !s.chars().any(|c| c.is_control());
    ok.then(|| s.to_string())
}

/// Installed-app ids are opaque launch tokens, never URLs or
/// another result kind's namespace (proof34).
fn valid_app_id(id: &str) -> bool {
    let lower = id.to_ascii_lowercase();
    !id.contains("://")
        && !lower.starts_with("panel:")
        && !lower.starts_with("history:")
        && !lower.starts_with("settings:")
}

/// Settings row ids become deep links, so they must be plain
/// dotted tokens (proof34): no path traversal, spaces, or
/// scheme smuggling into `settings://` links.
fn valid_row_id(id: &str) -> bool {
    // Byte-length pre-check: valid row ids are ASCII, so a
    // longer byte string is invalid either way and must not
    // be walked whole to find out.
    !id.is_empty()
        && id.len() <= 256
        && id.chars().count() <= 256
        && !id.starts_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

// ---------------------------------------------------------------- search

/// Ranked, grouped results for `query`. Empty query returns no
/// groups (the overlay home is [`SearchOverlay::home`]).
pub fn search(
    corpus: &SearchCorpus,
    query: &str,
    filter: SearchFilter,
    now_unix: i64,
) -> Vec<ResultGroup> {
    let toks = tokens(query);
    if toks.is_empty() {
        return Vec::new();
    }
    let mut by_kind: Vec<(ResultKind, Vec<SearchResult>)> =
        ResultKind::ALL.iter().map(|k| (*k, Vec::new())).collect();
    let mut push = |r: SearchResult| {
        if let Some((_, v)) = by_kind.iter_mut().find(|(k, _)| *k == r.kind) {
            v.push(r);
        }
    };

    if filter.accepts(ResultKind::App) {
        if corpus.include_suite_apps {
            for app in SUITE_APPS {
                if let Some(score) = score_candidate(&toks, app.name, app.keywords, app.description)
                {
                    push(SearchResult {
                        kind: ResultKind::App,
                        id: app.id.to_string(),
                        title: app.name.to_string(),
                        subtitle: format!("{} · {}", app.category.label(), app.description),
                        score,
                        highlights: highlight_ranges(app.name, query),
                        intent: Intent::LaunchApp {
                            id: app.id.to_string(),
                        },
                    });
                }
            }
        }
        for app in corpus.installed_apps.iter().take(MAX_INSTALLED_APPS) {
            let (Some(id), Some(name)) = (clean(&app.id, 256), clean(&app.name, 128)) else {
                continue;
            };
            if !valid_app_id(&id) {
                continue;
            }
            if let Some(score) = score_candidate(&toks, &name, &app.keywords, "Installed app") {
                push(SearchResult {
                    kind: ResultKind::App,
                    id: id.clone(),
                    title: name.clone(),
                    subtitle: "Installed app".to_string(),
                    score,
                    highlights: highlight_ranges(&name, query),
                    intent: Intent::LaunchApp { id },
                });
            }
        }
    }

    if filter.accepts(ResultKind::Setting) && !corpus.settings_rows.is_empty() {
        // Hits arrive ranked; cap how many become overlay
        // rows (a caller corpus at the registry scan bound
        // must not materialize thousands of highlighted
        // rows per keystroke — the group cap displays at
        // most GROUP_CAP_FILTERED, and `total` then counts
        // this capped set, an honest bound). Labels are
        // caller-supplied display text, cleaned like every
        // other title; an unusable label drops the row.
        for hit in crate::settings_registry::search(query, &corpus.settings_rows)
            .into_iter()
            .take(MAX_SETTING_HITS)
        {
            let Some(title) = clean(&hit.row.label, 256) else {
                continue;
            };
            if !valid_row_id(&hit.row.id) {
                continue;
            }
            let link = crate::settings_registry::deep_link(hit.category, &hit.row.id);
            push(SearchResult {
                kind: ResultKind::Setting,
                id: link.clone(),
                highlights: highlight_ranges(&title, query),
                title,
                subtitle: format!("Settings · {}", hit.category.label()),
                score: hit.score,
                intent: Intent::OpenSetting { link },
            });
        }
    }

    if filter.accepts(ResultKind::Action) && corpus.include_actions {
        for action in ShellAction::all() {
            let label = action.label();
            if let Some(score) = score_candidate(&toks, &label, &action.id(), "Shell action") {
                push(SearchResult {
                    kind: ResultKind::Action,
                    id: action.id(),
                    title: label.clone(),
                    subtitle: "Shell action".to_string(),
                    score,
                    highlights: highlight_ranges(&label, query),
                    intent: Intent::RunShellAction { action },
                });
            }
        }
        for panel in [
            Panel::Start,
            Panel::Search,
            Panel::QuickSettings,
            Panel::Notifications,
            Panel::Calendar,
            Panel::Widgets,
            Panel::TaskView,
            Panel::ApprovalInbox,
        ] {
            let label = format!("Open {}", panel_label(panel));
            if let Some(score) = score_candidate(&toks, &label, panel.id(), "Shell panel") {
                push(SearchResult {
                    kind: ResultKind::Action,
                    id: format!("panel:{}", panel.id()),
                    title: label.clone(),
                    subtitle: "Shell panel".to_string(),
                    score,
                    highlights: highlight_ranges(&label, query),
                    intent: Intent::OpenPanel { panel },
                });
            }
        }
    }

    if filter.accepts(ResultKind::Action) && corpus.include_actions {
        if let Some((can_undo, can_redo)) = corpus.settings_journal {
            for (undo, available, title, id) in [
                (true, can_undo, "Undo last settings change", "settings:undo"),
                (false, can_redo, "Redo settings change", "settings:redo"),
            ] {
                if !available {
                    continue;
                }
                if let Some(score) =
                    score_candidate(&toks, title, id, "Settings journal undo redo history")
                {
                    push(SearchResult {
                        kind: ResultKind::Action,
                        id: id.to_string(),
                        title: title.to_string(),
                        subtitle: "Settings journal".to_string(),
                        score,
                        highlights: highlight_ranges(title, query),
                        intent: Intent::SettingsJournal { undo },
                    });
                }
            }
        }
    }

    if filter.accepts(ResultKind::Recent) {
        for item in corpus.recents.iter().take(MAX_RECENTS) {
            let (Some(id), Some(title)) = (clean(&item.id, 512), clean(&item.title, 256)) else {
                continue;
            };
            // Subtitle is displayed verbatim, so it gets the
            // same control-char/length cleaning as the title;
            // a hostile recent must not inject terminal
            // escapes or a megabyte-long row. An unusable
            // subtitle degrades to a plain label, not a drop.
            let subtitle = clean(&item.subtitle, 256).unwrap_or_else(|| "Recent".to_string());
            if let Some(base) = score_candidate(&toks, &title, "", &subtitle) {
                let score = base.saturating_add(frecency_boost(
                    item.opens,
                    item.last_opened_unix,
                    now_unix,
                ));
                push(SearchResult {
                    kind: ResultKind::Recent,
                    id: id.clone(),
                    title: title.clone(),
                    subtitle,
                    score,
                    highlights: highlight_ranges(&title, query),
                    intent: Intent::OpenRecent { id },
                });
            }
        }
    }

    // Federation layer (shell-next13): the Start/search
    // federation planner was agent-only while the overlay kept
    // its own ranking. The plan now orders results within
    // each group as the score-tiebreak (tier, pinned
    // within-tier boost, cross-source dedup) and enforces the privacy
    // policy; overlay-only matches the planner's matcher does
    // not rank keep their score order after planned rows, so
    // recall never shrinks. Private mode suppresses recents
    // entirely (count only, no titles leak into the plan).
    if corpus.private_mode {
        for (kind, results) in by_kind.iter_mut() {
            if *kind == ResultKind::Recent {
                results.clear();
            }
        }
    }
    // Capped like the federation adapter's pinned index:
    // collecting refs for an uncapped host pin list is an
    // unbounded allocation per keystroke.
    let pinned_refs: Vec<&str> = corpus
        .pinned_ids
        .iter()
        .take(crate::start_search_federation::MAX_FED_CANDIDATES)
        .map(String::as_str)
        .collect();
    let candidates =
        crate::start_search_federation::candidates_from_corpus(corpus, &[], &pinned_refs);
    let policy = crate::start_search_federation::PrivacyPolicy {
        private_mode: corpus.private_mode,
        ..crate::start_search_federation::PrivacyPolicy::default()
    };
    let plan = crate::start_search_federation::plan_federation(
        query,
        &candidates,
        &policy,
        crate::start_search_federation::Caps {
            per_source: [50, 50, 50, 50, 50],
            total: 100,
        },
        now_unix,
    );
    // Index plan ranks once: plan_rank ran inside the sort
    // comparator, allocating a fed_id String and linearly
    // scanning the plan on every comparison. First position
    // per (source, id) wins, exactly like `position`.
    let mut plan_ranks: std::collections::HashMap<
        (crate::start_search_federation::Source, &str),
        usize,
    > = std::collections::HashMap::new();
    for (i, p) in plan.flat.iter().enumerate() {
        plan_ranks.entry((p.source, p.id.as_str())).or_insert(i);
    }
    let plan_rank = |r: &SearchResult| -> usize {
        let source = match r.kind {
            ResultKind::App => crate::start_search_federation::Source::Apps,
            ResultKind::Setting => crate::start_search_federation::Source::Settings,
            ResultKind::Action => crate::start_search_federation::Source::Commands,
            ResultKind::Recent => crate::start_search_federation::Source::Recent,
        };
        // Overlay action ids are bare; federation prefixes them.
        if r.kind == ResultKind::Action && !r.id.starts_with("panel:") {
            let fed_id = format!("action:{}", r.id);
            plan_ranks
                .get(&(source, fed_id.as_str()))
                .copied()
                .unwrap_or(usize::MAX)
        } else {
            plan_ranks
                .get(&(source, r.id.as_str()))
                .copied()
                .unwrap_or(usize::MAX)
        }
    };
    // Cross-source dedup: a recent that is the same app as an
    // app result collapses into the app row (merged source),
    // instead of showing the same target twice.
    let app_ids: std::collections::BTreeSet<String> = by_kind
        .iter()
        .filter(|(k, _)| *k == ResultKind::App)
        .flat_map(|(_, rs)| rs.iter().map(|r| r.id.clone()))
        .collect();
    for (kind, results) in by_kind.iter_mut() {
        if *kind == ResultKind::Recent {
            results.retain(|r| !app_ids.contains(&r.id));
        }
    }
    let cap = filter.cap();
    let mut groups = Vec::new();
    for (kind, mut results) in by_kind {
        if results.is_empty() {
            continue;
        }
        // Overlay score (match quality + frecency) stays
        // primary so a frequent fresh recent still outranks a
        // stale prefix match; federation tier/pinned order
        // breaks score ties deterministically.
        results.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| plan_rank(a).cmp(&plan_rank(b)))
                .then_with(|| a.title.cmp(&b.title))
                .then_with(|| a.id.cmp(&b.id))
        });
        // Collapse duplicate ids (a caller corpus can repeat
        // an installed app / recent / setting) keeping the
        // best-ranked copy. `dedup_by` alone would miss
        // duplicates separated by score in the sort above,
        // leaving two Enter targets with one id.
        let mut seen = std::collections::HashSet::new();
        results.retain(|r| seen.insert(r.id.clone()));
        let total = results.len();
        results.truncate(cap);
        groups.push(ResultGroup {
            kind,
            results,
            total,
        });
    }
    groups
}

fn panel_label(panel: Panel) -> &'static str {
    match panel {
        Panel::Start => "Start",
        Panel::Search => "Search",
        Panel::QuickSettings => "Quick Settings",
        Panel::Notifications => "Notifications",
        Panel::Calendar => "Calendar",
        Panel::Widgets => "Widgets",
        Panel::TaskView => "Task View",
        Panel::AltTab => "Alt-Tab",
        Panel::ContextMenu => "Context Menu",
        Panel::ConfirmDialog => "Confirmation",
        Panel::ApprovalInbox => "Agent Approvals",
    }
}

/// The single best result across groups (the big card at the
/// top of the All view), or `None`. Ties break by group order
/// (Apps before Settings before Actions before Recents), then
/// the in-group ranking, so it is stable across renders.
pub fn best_match(groups: &[ResultGroup]) -> Option<&SearchResult> {
    // Every result is a candidate (proof34), not just group
    // heads: a forged/unsorted group must not hide its best
    // row. Ties keep the earlier row; kind order breaks
    // cross-kind ties.
    let mut best: Option<&SearchResult> = None;
    for result in groups.iter().flat_map(|g| g.results.iter()) {
        let better = match best {
            None => true,
            Some(b) => {
                result.score > b.score
                    || (result.score == b.score && kind_rank(result.kind) < kind_rank(b.kind))
            }
        };
        if better {
            best = Some(result);
        }
    }
    best
}

fn kind_rank(kind: ResultKind) -> usize {
    ResultKind::ALL
        .iter()
        .position(|k| *k == kind)
        .unwrap_or(99)
}

/// Match counts per filter tab, for tab badges. Counts are
/// pre-cap totals.
pub fn tab_counts(groups: &[ResultGroup]) -> Vec<(SearchFilter, usize)> {
    // Aggregate every group of a kind and never report fewer
    // than the rows present (proof34); saturate forged sums.
    let effective = |g: &ResultGroup| g.total.max(g.results.len());
    let total: usize = groups
        .iter()
        .fold(0usize, |acc, g| acc.saturating_add(effective(g)));
    SearchFilter::TABS
        .iter()
        .map(|tab| {
            let n = match tab {
                SearchFilter::All => total,
                SearchFilter::Only(k) => groups
                    .iter()
                    .filter(|g| g.kind == *k)
                    .fold(0usize, |acc, g| acc.saturating_add(effective(g))),
            };
            (*tab, n)
        })
        .collect()
}

// ---------------------------------------------------------------- history

fn esc(s: &str) -> String {
    // A leading '#' would be read back as a comment line and
    // silently drop the entry, so escape it too. (Safe for
    // old files: a literal "%23" query was stored "%2523".)
    let s = s
        .replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D");
    match s.strip_prefix('#') {
        Some(rest) => format!("%23{rest}"),
        None => s,
    }
}
fn unesc(s: &str) -> String {
    s.replace("%23", "#")
        .replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%25", "%")
}

/// Past searches, most recent first. Local only, bounded,
/// deduplicated case-insensitively, individually removable.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchHistory {
    entries: Vec<String>,
}

impl SearchHistory {
    pub fn new() -> SearchHistory {
        SearchHistory::default()
    }
    pub fn entries(&self) -> &[String] {
        &self.entries
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Record a submitted query. Blank and over-long queries are
    /// refused; re-running a query moves it to the front.
    pub fn record(&mut self, query: &str) -> bool {
        let Some(q) = clean(query, MAX_QUERY_CHARS) else {
            return false;
        };
        let folded = fold(&q);
        self.entries.retain(|e| fold(e) != folded);
        self.entries.insert(0, q);
        self.entries.truncate(MAX_HISTORY);
        true
    }
    pub fn remove(&mut self, query: &str) -> bool {
        let folded = fold(query.trim());
        let before = self.entries.len();
        self.entries.retain(|e| fold(e) != folded);
        self.entries.len() != before
    }
    pub fn clear(&mut self) {
        self.entries.clear();
    }
    /// Prefix suggestions from history for a partial query
    /// (most recent first, the exact query itself excluded).
    pub fn suggestions(&self, partial: &str, limit: usize) -> Vec<String> {
        let p = fold(partial.trim());
        if p.is_empty() {
            return Vec::new();
        }
        self.entries
            .iter()
            .filter(|e| {
                let f = fold(e);
                f.starts_with(&p) && f != p
            })
            .take(limit)
            .cloned()
            .collect()
    }
    pub fn to_text(&self) -> String {
        let mut out = String::from("# crabby search history v1\n");
        for e in &self.entries {
            out.push_str(&esc(e));
            out.push('\n');
        }
        out
    }
    /// Corrupt or over-long lines are skipped, never fatal.
    /// Bounded: at most MAX_HISTORY entries can survive, so
    /// scanning stops once the file has offered far more
    /// candidate lines than that (a planted multi-megabyte
    /// history must not be folded line by line at startup).
    pub fn parse(text: &str) -> SearchHistory {
        // File order is most-recent-first, so collect forward
        // and stop at MAX_HISTORY valid distinct entries.
        // The v1 header is mandatory: foreign text is not
        // search history and must not become searchable rows.
        // Junk/comment lines do not crowd out valid entries
        // (proof34); the total scan stays bounded, and a line
        // with a malformed % escape is corrupt, not a query.
        fn valid_escapes(line: &str) -> bool {
            let bytes = line.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    match line.get(i + 1..i + 3) {
                        Some("23" | "09" | "0A" | "0D" | "25") => i += 3,
                        _ => return false,
                    }
                } else {
                    i += 1;
                }
            }
            true
        }
        let mut lines = text.lines();
        if lines.next() != Some("# crabby search history v1") {
            return SearchHistory::new();
        }
        let mut history = SearchHistory::new();
        // Folded forms of accepted entries, maintained once:
        // checking duplicates by refolding every entry per
        // candidate line made a duplicate-heavy planted file
        // (up to the 100k-line scan bound) refold the same
        // entries 100k times. First occurrence still wins.
        let mut seen_folded: std::collections::HashSet<String> = std::collections::HashSet::new();
        for line in lines.take(100_000) {
            if history.entries.len() >= MAX_HISTORY {
                break;
            }
            if line.len() > 4_096 {
                continue;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || !valid_escapes(line) {
                continue;
            }
            let Some(q) = clean(&unesc(line), MAX_QUERY_CHARS) else {
                continue;
            };
            let folded = fold(&q);
            if !seen_folded.insert(folded) {
                continue;
            }
            history.entries.push(q);
        }
        history
    }
    pub fn default_path() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join(".config")
                .join("crabby")
                .join("search-history.txt"),
        )
    }
    pub fn load(path: &Path) -> SearchHistory {
        // Bounded, regular files only (same rule as the
        // settings journal): MAX_HISTORY short queries fit in
        // a few KiB; a planted oversized file or FIFO at the
        // history path reads as empty instead of being
        // slurped or blocking startup. Enforcement is the
        // single non-blocking regular-only open inside
        // `read_text_capped` plus its capped read — never a
        // metadata-then-open pair a swap or a growing file
        // can slip past.
        const MAX_HISTORY_BYTES: u64 = 256 * 1024;
        match crate::read_text_capped(path, MAX_HISTORY_BYTES) {
            Some(text) => SearchHistory::parse(&text),
            None => SearchHistory::default(),
        }
    }
    /// Atomic save: unique create-new temp beside the target,
    /// fsync, rename (0600 on Unix). A crash mid-save leaves the
    /// previous history intact instead of a truncated file.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("txt.tmp-{}-{nonce}", std::process::id()));
        let write_tmp = |tmp: &Path| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(tmp)?;
            f.write_all(self.to_text().as_bytes())?;
            f.sync_all()
        };
        if let Err(e) = write_tmp(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

/// History file inside the shell data dir (the host owns the
/// dir choice; `default_path` stays for standalone callers).
pub fn history_path(data_dir: &Path) -> PathBuf {
    data_dir.join("search-history.txt")
}

// ---------------------------------------------------------------- overlay

/// Overlay state machine: open/close, query, filter tab,
/// flattened selection across groups, activation. The GUI
/// renders `groups()` (or `home()` for an empty query) and
/// forwards keys; selection is an index into the flattened
/// visible results so arrow keys cross group boundaries.
#[derive(Clone, Debug, Default)]
pub struct SearchOverlay {
    open: bool,
    query: String,
    filter: SearchFilter,
    selected: usize,
    pub history: SearchHistory,
}

impl SearchOverlay {
    pub fn new(history: SearchHistory) -> SearchOverlay {
        SearchOverlay {
            history,
            ..SearchOverlay::default()
        }
    }
    pub fn is_open(&self) -> bool {
        self.open
    }
    pub fn query(&self) -> &str {
        &self.query
    }
    pub fn filter(&self) -> SearchFilter {
        self.filter
    }
    pub fn selected(&self) -> usize {
        self.selected
    }

    /// Open fresh: empty query, All tab, first row selected.
    pub fn open(&mut self) {
        self.open = true;
        self.query.clear();
        self.filter = SearchFilter::All;
        self.selected = 0;
    }
    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.selected = 0;
    }
    /// Replace the query (typing). Selection resets to the top
    /// so Enter always means the best visible match.
    pub fn set_query(&mut self, query: &str) {
        self.query = query.chars().take(MAX_QUERY_CHARS).collect();
        self.selected = 0;
    }
    pub fn set_filter(&mut self, filter: SearchFilter) {
        self.filter = filter;
        self.selected = 0;
    }
    /// Cycle filter tabs (Tab / Shift+Tab in the GUI).
    pub fn cycle_filter(&mut self, forward: bool) {
        let tabs = SearchFilter::TABS;
        let i = tabs.iter().position(|t| *t == self.filter).unwrap_or(0);
        let n = if forward {
            (i + 1) % tabs.len()
        } else {
            (i + tabs.len() - 1) % tabs.len()
        };
        self.set_filter(tabs[n]);
    }

    pub fn groups(&self, corpus: &SearchCorpus, now_unix: i64) -> Vec<ResultGroup> {
        if !self.open {
            return Vec::new();
        }
        search(corpus, &self.query, self.filter, now_unix)
    }

    /// Empty-query home: recent searches first, then the
    /// freshest recents. Rendered as two groups; selection and
    /// activation work exactly like search results.
    pub fn home(&self, corpus: &SearchCorpus, now_unix: i64) -> Vec<ResultGroup> {
        if !self.open || !self.query.trim().is_empty() {
            return Vec::new();
        }
        let mut groups = Vec::new();
        if !corpus.private_mode
            && self.filter.accepts(ResultKind::Action)
            && !self.history.is_empty()
        {
            let results = self
                .history
                .entries()
                .iter()
                .take(self.filter.cap())
                .map(|q| SearchResult {
                    kind: ResultKind::Action,
                    id: format!("history:{q}"),
                    title: q.clone(),
                    subtitle: "Recent search".to_string(),
                    score: 0,
                    highlights: Vec::new(),
                    intent: Intent::RunQuery { query: q.clone() },
                })
                .collect::<Vec<_>>();
            groups.push(ResultGroup {
                kind: ResultKind::Action,
                total: self.history.entries().len(),
                results,
            });
        }
        if !corpus.private_mode
            && self.filter.accepts(ResultKind::Recent)
            && !corpus.recents.is_empty()
        {
            // Same bounds and cleaning as `search`: capped
            // scan, cleaned display fields (never the raw
            // caller strings), duplicate ids collapsed to
            // their best-ranked entry so Enter cannot be
            // ambiguous between two rows with one id.
            let mut items: Vec<&RecentItem> = corpus
                .recents
                .iter()
                .take(MAX_RECENTS)
                .filter(|r| clean(&r.id, 512).is_some() && clean(&r.title, 256).is_some())
                .collect();
            items.sort_by(|a, b| {
                frecency_boost(b.opens, b.last_opened_unix, now_unix)
                    .cmp(&frecency_boost(a.opens, a.last_opened_unix, now_unix))
                    .then_with(|| b.last_opened_unix.cmp(&a.last_opened_unix))
                    .then_with(|| a.title.cmp(&b.title))
                    .then_with(|| a.id.cmp(&b.id))
            });
            let mut seen = std::collections::HashSet::new();
            items.retain(|r| seen.insert(clean(&r.id, 512).unwrap_or_default()));
            let total = items.len();
            let results = items
                .into_iter()
                .take(self.filter.cap())
                .map(|r| {
                    let id = clean(&r.id, 512).unwrap_or_default();
                    SearchResult {
                        kind: ResultKind::Recent,
                        title: clean(&r.title, 256).unwrap_or_default(),
                        subtitle: clean(&r.subtitle, 256).unwrap_or_else(|| "Recent".to_string()),
                        score: frecency_boost(r.opens, r.last_opened_unix, now_unix),
                        highlights: Vec::new(),
                        intent: Intent::OpenRecent { id: id.clone() },
                        id,
                    }
                })
                .collect();
            groups.push(ResultGroup {
                kind: ResultKind::Recent,
                total,
                results,
            });
        }
        groups
    }

    fn visible(&self, corpus: &SearchCorpus, now_unix: i64) -> Vec<ResultGroup> {
        if self.query.trim().is_empty() {
            self.home(corpus, now_unix)
        } else {
            self.groups(corpus, now_unix)
        }
    }

    /// Move selection by `delta` rows, wrapping at both ends.
    /// Returns the new index, or `None` when nothing is visible.
    pub fn move_selection(
        &mut self,
        corpus: &SearchCorpus,
        now_unix: i64,
        delta: isize,
    ) -> Option<usize> {
        let count: usize = self
            .visible(corpus, now_unix)
            .iter()
            .map(|g| g.results.len())
            .sum();
        if count == 0 {
            self.selected = 0;
            return None;
        }
        let cur = self.selected.min(count - 1) as isize;
        self.selected = (cur as i128 + delta as i128).rem_euclid(count as i128) as usize;
        Some(self.selected)
    }

    /// Direct selection (mouse click / wheel landing): clamped
    /// to the visible rows, `None` when nothing is visible.
    pub fn select(&mut self, corpus: &SearchCorpus, now_unix: i64, index: usize) -> Option<usize> {
        let count = self.visible_count(corpus, now_unix);
        if count == 0 {
            self.selected = 0;
            return None;
        }
        self.selected = index.min(count - 1);
        Some(self.selected)
    }

    pub fn visible_count(&self, corpus: &SearchCorpus, now_unix: i64) -> usize {
        if !self.open {
            return 0;
        }
        self.visible(corpus, now_unix)
            .iter()
            .map(|g| g.results.len())
            .sum()
    }

    pub fn selected_result(&self, corpus: &SearchCorpus, now_unix: i64) -> Option<SearchResult> {
        self.visible(corpus, now_unix)
            .into_iter()
            .flat_map(|g| g.results)
            .nth(self.selected)
    }

    /// Activate the selected row: records the query in history
    /// (except when re-running a history row), closes the
    /// overlay, and returns the intent for the host. `None`
    /// when closed or nothing is selected.
    pub fn activate(&mut self, corpus: &SearchCorpus, now_unix: i64) -> Option<Intent> {
        if !self.open {
            return None;
        }
        let result = self.selected_result(corpus, now_unix)?;
        if !corpus.private_mode {
            // Re-running a history row refreshes its recency
            // (proof34) instead of leaving the home order stale.
            match &result.intent {
                Intent::RunQuery { query } => {
                    let query = query.clone();
                    self.history.record(&query);
                }
                _ => {
                    self.history.record(&self.query);
                }
            }
        }
        let intent = result.intent;
        self.close();
        Some(intent)
    }
}

// ------------------------------------------------------------- pinned results

pub const MAX_PINNED_RESULTS: usize = 24;
pub const PINNED_HEADER: &str = "crabby-search-pins\t1";

/// A result the user pinned to the overlay home. Identity is
/// (kind, id); title/subtitle are display snapshots, cleaned
/// on the way in and out. History/journal rows cannot pin:
/// re-running a query or an undo is not a destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedResult {
    pub kind: ResultKind,
    pub id: String,
    pub title: String,
    pub subtitle: String,
}

impl PinnedResult {
    pub fn from_result(r: &SearchResult) -> Option<PinnedResult> {
        if matches!(
            r.intent,
            Intent::RunQuery { .. } | Intent::SettingsJournal { .. }
        ) {
            return None;
        }
        Some(PinnedResult {
            kind: r.kind,
            id: clean(&r.id, 512)?,
            title: clean(&r.title, 256)?,
            subtitle: clean(&r.subtitle, 256).unwrap_or_else(|| r.kind.label().into()),
        })
    }
    /// Rebuild the activation intent from identity alone.
    /// `None` for an id that no longer parses (stale pin).
    pub fn intent(&self) -> Option<Intent> {
        match self.kind {
            ResultKind::App => Some(Intent::LaunchApp {
                id: self.id.clone(),
            }),
            ResultKind::Setting => Some(Intent::OpenSetting {
                link: self.id.clone(),
            }),
            ResultKind::Recent => Some(Intent::OpenRecent {
                id: self.id.clone(),
            }),
            ResultKind::Action => {
                if let Some(panel) = self.id.strip_prefix("panel:") {
                    Panel::from_id(panel).map(|panel| Intent::OpenPanel { panel })
                } else {
                    ShellAction::from_id(&self.id).map(|action| Intent::RunShellAction { action })
                }
            }
        }
    }
    pub fn to_result(&self) -> Option<SearchResult> {
        Some(SearchResult {
            kind: self.kind,
            id: self.id.clone(),
            title: self.title.clone(),
            subtitle: self.subtitle.clone(),
            score: 0,
            highlights: Vec::new(),
            intent: self.intent()?,
        })
    }
}

/// Ordered pinned-results store with bounded, forgiving
/// persistence (same line-format family as search history).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinnedResults {
    pins: Vec<PinnedResult>,
}

fn pin_escape(v: &str) -> String {
    v.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}
fn pin_unescape(v: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match (chars.next(), chars.next()) {
            (Some('2'), Some('5')) => out.push('%'),
            (Some('0'), Some('9')) => out.push('\t'),
            (Some('0'), Some('A')) => out.push('\n'),
            (Some('0'), Some('D')) => out.push('\r'),
            _ => return None,
        }
    }
    Some(out)
}

impl PinnedResults {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn pins(&self) -> &[PinnedResult] {
        &self.pins
    }
    pub fn len(&self) -> usize {
        self.pins.len()
    }
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }
    pub fn contains(&self, kind: ResultKind, id: &str) -> bool {
        self.pins.iter().any(|p| p.kind == kind && p.id == id)
    }
    /// Ids for `SearchCorpus::pinned_ids` (federation boost).
    pub fn pinned_ids(&self) -> Vec<String> {
        self.pins.iter().map(|p| p.id.clone()).collect()
    }

    /// Pin a result (refreshing its snapshot if already
    /// pinned). `false` at capacity or for unpinnable rows.
    pub fn pin(&mut self, r: &SearchResult) -> bool {
        let Some(pin) = PinnedResult::from_result(r) else {
            return false;
        };
        if let Some(existing) = self
            .pins
            .iter_mut()
            .find(|p| p.kind == pin.kind && p.id == pin.id)
        {
            *existing = pin;
            return true;
        }
        if self.pins.len() >= MAX_PINNED_RESULTS {
            return false;
        }
        self.pins.push(pin);
        true
    }
    pub fn unpin(&mut self, kind: ResultKind, id: &str) -> bool {
        let before = self.pins.len();
        self.pins.retain(|p| !(p.kind == kind && p.id == id));
        self.pins.len() != before
    }
    /// Toggle from a live result; returns the new state.
    pub fn toggle(&mut self, r: &SearchResult) -> Option<bool> {
        if self.contains(r.kind, &r.id) {
            self.unpin(r.kind, &r.id);
            Some(false)
        } else if self.pin(r) {
            Some(true)
        } else {
            None
        }
    }
    pub fn move_pin(&mut self, kind: ResultKind, id: &str, to_index: usize) -> bool {
        let Some(pos) = self.pins.iter().position(|p| p.kind == kind && p.id == id) else {
            return false;
        };
        if to_index >= self.pins.len() {
            return false;
        }
        let pin = self.pins.remove(pos);
        self.pins.insert(to_index, pin);
        true
    }
    pub fn clear(&mut self) {
        self.pins.clear();
    }

    /// Home group for the empty-query overlay, honouring the
    /// filter tab. Stale pins (unparseable intent) are
    /// skipped, not rendered as dead rows.
    pub fn group(&self, filter: SearchFilter) -> Option<ResultGroup> {
        let results: Vec<SearchResult> = self
            .pins
            .iter()
            .filter(|p| filter.accepts(p.kind))
            .filter_map(PinnedResult::to_result)
            .take(filter.cap())
            .collect();
        if results.is_empty() {
            return None;
        }
        let total = self.pins.iter().filter(|p| filter.accepts(p.kind)).count();
        Some(ResultGroup {
            kind: ResultKind::Action,
            results,
            total,
        })
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from(PINNED_HEADER);
        out.push('\n');
        for p in &self.pins {
            out.push_str(&format!(
                "pin\t{}\t{}\t{}\t{}\n",
                p.kind.id(),
                pin_escape(&p.id),
                pin_escape(&p.title),
                pin_escape(&p.subtitle)
            ));
        }
        out
    }
    /// Bounded parse: junk/duplicate/over-cap lines skipped,
    /// headerless text yields an empty store.
    pub fn parse(text: &str) -> PinnedResults {
        let mut lines = text.lines().take(4096);
        if lines.next() != Some(PINNED_HEADER) {
            return PinnedResults::new();
        }
        let mut store = PinnedResults::new();
        for line in lines {
            if store.pins.len() >= MAX_PINNED_RESULTS {
                break;
            }
            let mut f = line.split('\t');
            if f.next() != Some("pin") {
                continue;
            }
            let (Some(kind), Some(id), Some(title), Some(subtitle)) =
                (f.next(), f.next(), f.next(), f.next())
            else {
                continue;
            };
            let Some(kind) = ResultKind::from_id(kind) else {
                continue;
            };
            let (Some(id), Some(title), Some(subtitle)) = (
                pin_unescape(id).and_then(|v| clean(&v, 512)),
                pin_unescape(title).and_then(|v| clean(&v, 256)),
                pin_unescape(subtitle).and_then(|v| clean(&v, 256)),
            ) else {
                continue;
            };
            if !store.contains(kind, &id) {
                store.pins.push(PinnedResult {
                    kind,
                    id,
                    title,
                    subtitle,
                });
            }
        }
        store
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus() -> SearchCorpus {
        let mut c = SearchCorpus::builtin();
        c.installed_apps = vec![
            InstalledApp {
                id: "firefox".into(),
                name: "Firefox".into(),
                keywords: "browser web".into(),
            },
            InstalledApp {
                id: "bad\nid".into(),
                name: "Evil".into(),
                keywords: String::new(),
            },
        ];
        c.recents = vec![
            RecentItem {
                id: "doc:1".into(),
                title: "Quarterly Report.pdf".into(),
                subtitle: "Documents".into(),
                opens: 12,
                last_opened_unix: 1_000_000,
            },
            RecentItem {
                id: "doc:2".into(),
                title: "Report Notes.txt".into(),
                subtitle: "Documents".into(),
                opens: 1,
                last_opened_unix: 0,
            },
        ];
        c
    }

    #[test]
    fn settings_journal_actions_only_when_host_says_available() {
        let c = corpus();
        let groups = search(&c, "undo settings", SearchFilter::All, 0);
        assert!(!groups
            .iter()
            .flat_map(|g| &g.results)
            .any(|r| matches!(r.intent, Intent::SettingsJournal { .. })));
        let mut c = corpus();
        c.settings_journal = Some((true, false));
        let groups = search(&c, "undo settings", SearchFilter::All, 0);
        let hits: Vec<_> = groups
            .iter()
            .flat_map(|g| &g.results)
            .filter(|r| matches!(r.intent, Intent::SettingsJournal { .. }))
            .collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].intent, Intent::SettingsJournal { undo: true });
        let groups = search(&c, "redo settings", SearchFilter::All, 0);
        assert!(!groups
            .iter()
            .flat_map(|g| &g.results)
            .any(|r| matches!(r.intent, Intent::SettingsJournal { undo: false })));
    }

    #[test]
    fn chief0041_plan_rank_index_keeps_ordering() {
        // Repeated searches are byte-identical and the app
        // hit still leads its group (rank index, not scan).
        let c = corpus();
        let a = search(&c, "firefox", SearchFilter::All, 0);
        let b = search(&c, "firefox", SearchFilter::All, 0);
        let ids = |gs: &[ResultGroup]| {
            gs.iter()
                .flat_map(|g| g.results.iter().map(|r| r.id.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&a), ids(&b));
        assert_eq!(ids(&a).first().map(String::as_str), Some("firefox"));
        // Bare action ids still resolve through the
        // federation "action:" prefix in the rank index.
        let groups = search(&c, "undo settings", SearchFilter::All, 0);
        assert!(groups
            .iter()
            .flat_map(|g| &g.results)
            .all(|r| r.kind != ResultKind::Action || !r.id.starts_with("action:")));
    }

    #[test]
    fn empty_and_blank_queries_match_nothing() {
        let c = corpus();
        assert!(search(&c, "", SearchFilter::All, 0).is_empty());
        assert!(search(&c, "   ", SearchFilter::All, 0).is_empty());
    }

    #[test]
    fn apps_settings_actions_recents_all_grouped() {
        let c = corpus();
        // "report" hits recents; "firefox" the installed app.
        let groups = search(&c, "report", SearchFilter::All, 1_000_000);
        let recents = groups
            .iter()
            .find(|g| g.kind == ResultKind::Recent)
            .expect("recents group");
        assert_eq!(recents.total, 2);
        // Frequent + fresh outranks stale single-open.
        assert_eq!(recents.results[0].id, "doc:1");
        assert!(matches!(
            recents.results[0].intent,
            Intent::OpenRecent { .. }
        ));

        let groups = search(&c, "firefox", SearchFilter::All, 0);
        let apps = groups
            .iter()
            .find(|g| g.kind == ResultKind::App)
            .expect("apps group");
        assert_eq!(apps.results[0].title, "Firefox");
        assert_eq!(
            apps.results[0].intent,
            Intent::LaunchApp {
                id: "firefox".into()
            }
        );

        // Settings rows come from the real registry.
        let groups = search(&c, "brightness", SearchFilter::All, 0);
        let settings = groups
            .iter()
            .find(|g| g.kind == ResultKind::Setting)
            .expect("settings group");
        assert!(settings.results[0].id.starts_with("settings://"));
        assert!(matches!(
            settings.results[0].intent,
            Intent::OpenSetting { .. }
        ));

        // Shell actions and panel openers.
        let groups = search(&c, "workspace", SearchFilter::Only(ResultKind::Action), 0);
        assert!(groups[0]
            .results
            .iter()
            .any(|r| matches!(r.intent, Intent::RunShellAction { .. })));
        let groups = search(
            &c,
            "quick settings",
            SearchFilter::Only(ResultKind::Action),
            0,
        );
        assert!(groups[0].results.iter().any(|r| matches!(
            r.intent,
            Intent::OpenPanel {
                panel: Panel::QuickSettings
            }
        )));
    }

    #[test]
    fn multi_token_and_semantics_and_exact_title_bonus() {
        let c = corpus();
        // Both tokens must match somewhere.
        assert!(search(&c, "firefox report", SearchFilter::All, 0)
            .iter()
            .all(|g| g.results.iter().all(|r| r.title != "Firefox")));
        let groups = search(&c, "firefox", SearchFilter::Only(ResultKind::App), 0);
        assert!(groups[0].results[0].score >= 250, "exact title bonus");
    }

    #[test]
    fn filter_tabs_cap_and_count() {
        let c = corpus();
        let all = search(&c, "workspace", SearchFilter::All, 0);
        let actions = all
            .iter()
            .find(|g| g.kind == ResultKind::Action)
            .expect("actions");
        assert!(actions.total > GROUP_CAP_ALL);
        assert_eq!(actions.results.len(), GROUP_CAP_ALL);
        let counts = tab_counts(&all);
        assert_eq!(counts[0].0, SearchFilter::All);
        assert!(counts[0].1 >= actions.total);
        assert_eq!(
            counts
                .iter()
                .find(|(t, _)| *t == SearchFilter::Only(ResultKind::Action))
                .map(|(_, n)| *n),
            Some(actions.total)
        );
        // Filtered tab shows more rows than the All cap.
        let filtered = search(&c, "workspace", SearchFilter::Only(ResultKind::Action), 0);
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].results.len() > GROUP_CAP_ALL);
    }

    #[test]
    fn best_match_prefers_score_then_group_order() {
        let c = corpus();
        let groups = search(&c, "firefox", SearchFilter::All, 0);
        assert_eq!(
            best_match(&groups).map(|r| r.title.as_str()),
            Some("Firefox")
        );
        assert!(best_match(&[]).is_none());
    }

    #[test]
    fn highlights_merge_and_fold() {
        assert_eq!(highlight_ranges("Firefox", "fire fox"), vec![(0, 7)]);
        assert_eq!(highlight_ranges("Café Menu", "cafe"), vec![(0, 4)]);
        assert!(highlight_ranges("Firefox", "").is_empty());
        assert!(highlight_ranges("Firefox", "zzz").is_empty());
    }

    #[test]
    fn frecency_decays_and_caps() {
        let fresh = frecency_boost(20, 1_000_000, 1_000_000);
        let stale = frecency_boost(20, 0, 1_000_000 + 4 * RECENT_HALF_LIFE_SECS as i64);
        assert!(fresh > stale);
        assert!(fresh <= 60);
        assert_eq!(frecency_boost(0, 0, 0), 0);
        // Future timestamps clamp instead of boosting.
        assert_eq!(frecency_boost(5, 9_999_999, 0), frecency_boost(5, 0, 0));
    }

    #[test]
    fn crafted_entries_are_refused() {
        let c = corpus();
        // Control-char id never surfaces, even on exact name.
        let groups = search(&c, "evil", SearchFilter::All, 0);
        assert!(groups
            .iter()
            .all(|g| g.results.iter().all(|r| r.title != "Evil")));
    }

    #[test]
    fn history_records_dedups_suggests_and_persists() {
        let mut h = SearchHistory::new();
        assert!(h.record("brightness"));
        assert!(h.record("wifi"));
        assert!(h.record("Brightness")); // moves to front, no dup
        assert_eq!(h.entries(), ["Brightness", "wifi"]);
        assert!(!h.record("   "));
        assert_eq!(h.suggestions("bri", 5), ["Brightness"]);
        assert!(h.suggestions("brightness", 5).is_empty());
        let text = h.to_text();
        assert_eq!(SearchHistory::parse(&text), h);
        // Corrupt lines skipped; order preserved.
        let parsed = SearchHistory::parse("# crabby search history v1\nwifi\n\nbrightness\n");
        assert_eq!(parsed.entries(), ["wifi", "brightness"]);
        assert!(h.remove("WIFI"));
        assert_eq!(h.entries(), ["Brightness"]);
        h.clear();
        assert!(h.is_empty());
        // Bounded.
        for i in 0..(MAX_HISTORY + 10) {
            h.record(&format!("query {i}"));
        }
        assert_eq!(h.entries().len(), MAX_HISTORY);
    }

    #[test]
    fn overlay_selection_wraps_and_activation_records_history() {
        let c = corpus();
        let mut overlay = SearchOverlay::new(SearchHistory::new());
        // Closed overlay: nothing visible, activation refused.
        assert!(overlay.groups(&c, 0).is_empty());
        assert!(overlay.activate(&c, 0).is_none());

        overlay.open();
        overlay.set_query("workspace");
        overlay.set_filter(SearchFilter::Only(ResultKind::Action));
        let count: usize = overlay.groups(&c, 0).iter().map(|g| g.results.len()).sum();
        assert!(count > 1);
        assert_eq!(overlay.move_selection(&c, 0, -1), Some(count - 1));
        assert_eq!(overlay.move_selection(&c, 0, 1), Some(0));
        let intent = overlay.activate(&c, 0).expect("intent");
        assert!(matches!(intent, Intent::RunShellAction { .. }));
        assert!(!overlay.is_open());
        assert_eq!(overlay.history.entries(), ["workspace"]);

        // Typing resets selection; filter cycling wraps.
        overlay.open();
        overlay.set_query("report");
        overlay.move_selection(&c, 1_000_000, 1);
        overlay.set_query("firefox");
        assert_eq!(overlay.selected(), 0);
        overlay.cycle_filter(false);
        assert_eq!(overlay.filter(), SearchFilter::Only(ResultKind::Recent));
        overlay.cycle_filter(true);
        assert_eq!(overlay.filter(), SearchFilter::All);
    }

    #[test]
    fn home_shows_history_and_fresh_recents() {
        let c = corpus();
        let mut history = SearchHistory::new();
        history.record("brightness");
        let mut overlay = SearchOverlay::new(history);
        overlay.open();
        let home = overlay.home(&c, 1_000_000);
        assert_eq!(home.len(), 2);
        assert_eq!(home[0].results[0].title, "brightness");
        assert_eq!(
            home[0].results[0].intent,
            Intent::RunQuery {
                query: "brightness".into()
            }
        );
        assert_eq!(home[1].results[0].id, "doc:1");
        // Re-running a history row does not re-record it.
        let intent = overlay.activate(&c, 1_000_000).expect("intent");
        assert!(matches!(intent, Intent::RunQuery { .. }));
        assert_eq!(overlay.history.entries(), ["brightness"]);
        // Home hides once typing starts.
        overlay.open();
        overlay.set_query("x");
        assert!(overlay.home(&c, 0).is_empty());
    }

    #[test]
    fn builtin_corpus_has_no_host_data() {
        let c = SearchCorpus::builtin();
        assert!(c.installed_apps.is_empty());
        assert!(c.recents.is_empty());
        assert!(!c.settings_rows.is_empty());
        // Suite apps are searchable by keyword.
        let groups = search(&c, "notepad", SearchFilter::Only(ResultKind::App), 0);
        assert!(groups[0]
            .results
            .iter()
            .any(|r| r.id == "crabby-text-editor"));
    }

    #[test]
    fn filter_and_kind_ids_round_trip() {
        for tab in SearchFilter::TABS {
            assert_eq!(SearchFilter::from_id(tab.id()), Some(tab));
        }
        assert_eq!(SearchFilter::from_id("nope"), None);
        for kind in ResultKind::ALL {
            assert_eq!(ResultKind::from_id(kind.id()), Some(kind));
        }
    }

    #[test]
    fn history_load_refuses_oversize_and_non_regular() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-search-history-hostile-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = history_path(&dir);
        // Oversize history reads as empty, never slurped.
        std::fs::write(&path, "q\n".repeat(200_000)).unwrap();
        assert!(SearchHistory::load(&path).entries().is_empty());
        // A directory at the history path reads as empty.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(&path).unwrap();
        assert!(SearchHistory::load(&path).entries().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_save_is_atomic_and_select_clamps() {
        let dir =
            std::env::temp_dir().join(format!("crabby-search-history-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = history_path(&dir);
        let mut history = SearchHistory::new();
        history.record("brightness");
        history.save(&path).unwrap();
        assert_eq!(SearchHistory::load(&path), history);
        history.record("volume");
        history.save(&path).unwrap();
        assert_eq!(
            SearchHistory::load(&path).entries(),
            ["volume", "brightness"]
        );
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect();
        assert_eq!(names, ["search-history.txt"], "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
        // Direct selection clamps to visible rows.
        let c = corpus();
        let mut overlay = SearchOverlay::new(SearchHistory::new());
        overlay.open();
        overlay.set_query("firefox");
        let count = overlay.visible_count(&c, 0);
        assert!(count > 0);
        assert_eq!(overlay.select(&c, 0, 999), Some(count - 1));
        overlay.close();
        assert_eq!(overlay.visible_count(&c, 0), 0);
        assert_eq!(overlay.select(&c, 0, 0), None);
    }

    #[test]
    fn hostile_corpus_duplicates_timestamps_and_subtitles() {
        // Extreme timestamps cannot overflow or fake freshness.
        assert_eq!(frecency_boost(5, i64::MIN, i64::MAX), 0);
        assert_eq!(
            frecency_boost(5, i64::MAX, i64::MIN),
            frecency_boost(5, 0, 0)
        );
        let mut c = SearchCorpus::default();
        c.include_suite_apps = false;
        c.include_actions = false;
        // Same id twice with different scores/titles: one row.
        c.installed_apps = vec![
            InstalledApp {
                id: "dup".into(),
                name: "Report".into(),
                keywords: String::new(),
            },
            InstalledApp {
                id: "dup".into(),
                name: "Quarterly Report Archive".into(),
                keywords: "report".into(),
            },
        ];
        c.recents = vec![RecentItem {
            id: "doc:9".into(),
            title: "Report".into(),
            subtitle: "evil\u{1b}[31m".into(),
            opens: 3,
            last_opened_unix: i64::MIN,
        }];
        let groups = search(&c, "report", SearchFilter::All, 1_000_000);
        let apps = groups.iter().find(|g| g.kind == ResultKind::App).unwrap();
        assert_eq!(apps.total, 1);
        assert_eq!(apps.results.len(), 1);
        assert_eq!(apps.results[0].title, "Report", "best copy kept");
        let recents = groups
            .iter()
            .find(|g| g.kind == ResultKind::Recent)
            .unwrap();
        assert_eq!(recents.results[0].subtitle, "Recent");
        assert!(!recents.results[0].subtitle.contains('\u{1b}'));
    }

    #[test]
    fn history_hash_query_roundtrips_and_parse_is_bounded() {
        let mut h = SearchHistory::new();
        h.record("#crabby");
        h.record("a%23b");
        assert_eq!(SearchHistory::parse(&h.to_text()), h);
        // A planted file with far more lines than the cap
        // still yields a bounded, newest-first history.
        let mut text = String::from("# crabby search history v1\n");
        for i in 0..5000 {
            text.push_str(&format!("query{i}\n"));
        }
        let parsed = SearchHistory::parse(&text);
        assert_eq!(parsed.entries().len(), MAX_HISTORY);
        // File order is most-recent-first: the head survives.
        assert_eq!(parsed.entries()[0], "query0");
    }

    #[test]
    fn settings_hits_capped_and_labels_cleaned() {
        // Caller-supplied settings rows: hits materialized
        // as overlay rows are capped, and a label carrying
        // control characters never reaches the display.
        let (cat, proto) = builtin_settings_rows().into_iter().next().unwrap();
        let mut c = SearchCorpus::default();
        c.include_suite_apps = false;
        c.include_actions = false;
        c.settings_rows = (0..(MAX_SETTING_HITS + 200))
            .map(|i| {
                let mut row = proto.clone();
                row.id = format!("ext.test.row{i}");
                row.label = format!("Brightness {i}");
                row.desc = String::new();
                (cat, row)
            })
            .collect();
        let groups = search(&c, "brightness", SearchFilter::Only(ResultKind::Setting), 0);
        assert_eq!(groups[0].total, MAX_SETTING_HITS);
        // A control-char label drops its row entirely.
        let mut evil = proto;
        evil.id = "ext.test.evil".into();
        evil.label = "Brightness\u{1b}[31m".into();
        evil.desc = String::new();
        c.settings_rows = vec![(cat, evil)];
        let groups = search(&c, "brightness", SearchFilter::Only(ResultKind::Setting), 0);
        assert!(groups.is_empty(), "evil label must not render: {groups:?}");
    }

    #[test]
    fn federation_private_mode_suppresses_recents_and_history() {
        let mut c = corpus();
        c.recents.push(RecentItem {
            id: "path:/tmp/secret-plan.txt".into(),
            title: "secret-plan".into(),
            subtitle: "Desktop".into(),
            opens: 9,
            last_opened_unix: 1_700_000_000,
        });
        let groups = search(&c, "secret", SearchFilter::All, 1_700_000_000);
        assert!(groups.iter().any(|g| g.kind == ResultKind::Recent));
        c.private_mode = true;
        let groups = search(&c, "secret", SearchFilter::All, 1_700_000_000);
        assert!(
            !groups.iter().any(|g| g.kind == ResultKind::Recent),
            "private mode must suppress recents: {groups:?}"
        );
        let mut overlay = SearchOverlay::new(SearchHistory::default());
        overlay.open();
        overlay.set_query("files");
        assert!(overlay.activate(&c, 1_700_000_000).is_some());
        assert!(overlay.history.is_empty(), "private mode records nothing");
        // Cross-source dedup: recent with same id as an app
        // result collapses.
        let mut c2 = corpus();
        c2.private_mode = false;
        if let Some(app) = SUITE_APPS.first() {
            c2.recents.push(RecentItem {
                id: app.id.to_string(),
                title: app.name.to_string(),
                subtitle: "Recently used".into(),
                opens: 3,
                last_opened_unix: 1_700_000_000,
            });
            let groups = search(&c2, app.name, SearchFilter::All, 1_700_000_000);
            let recent_dup = groups
                .iter()
                .filter(|g| g.kind == ResultKind::Recent)
                .flat_map(|g| g.results.iter())
                .any(|r| r.id == app.id);
            assert!(!recent_dup, "app/recent duplicate must collapse");
        }
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_highlight_ranges_original_indices() {
        // ß folds to ss: ranges must index the original 6-char title.
        assert_eq!(highlight_ranges("Stra\u{df}e", "strasse"), vec![(0, 6)]);
        assert_eq!(highlight_ranges("Stra\u{df}e", "ss"), vec![(4, 5)]);
        assert_eq!(highlight_ranges("Hello", "ell"), vec![(1, 4)]);
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_history_header_and_selection_extreme_delta() {
        assert!(
            SearchHistory::parse("password hunter2\n")
                .entries()
                .is_empty(),
            "headerless history accepted"
        );
        let c = SearchCorpus::builtin();
        let mut overlay = SearchOverlay::new(SearchHistory::new());
        overlay.open();
        overlay.set_query("workspace");
        let count: usize = overlay.groups(&c, 0).iter().map(|g| g.results.len()).sum();
        assert!(count > 1);
        assert!(
            overlay.move_selection(&c, 0, isize::MIN).is_some(),
            "extreme delta panicked/wrapped"
        );
        assert!(overlay.move_selection(&c, 0, isize::MAX).is_some());
    }
}

#[cfg(test)]
mod proof34_tests {
    use super::*;
    fn corpus() -> SearchCorpus {
        let mut c = SearchCorpus::default();
        c.include_suite_apps = false;
        c.include_actions = false;
        c
    }
    #[test]
    fn proof34_search_token_cap_and_duplicates_not_silent() {
        let mut c = corpus();
        c.installed_apps = vec![InstalledApp {
            id: "firefox".into(),
            name: "Firefox".into(),
            keywords: "a b c d e f g h i j k l m n o".into(),
        }];
        // 17th distinct token must not be dropped into a
        // broader AND match.
        let q = "firefox a b c d e f g h i j k l m n o zzz";
        assert!(
            search(&c, q, SearchFilter::All, 0).is_empty(),
            "17-token query silently truncated"
        );
        // Duplicate tokens must not inflate the score.
        let single = search(&c, "firefox", SearchFilter::All, 0);
        let triple = search(&c, "firefox firefox firefox", SearchFilter::All, 0);
        assert_eq!(
            single[0].results[0].score, triple[0].results[0].score,
            "duplicate tokens inflated score"
        );
        // Over-long query refuses instead of truncating.
        let long = "f".repeat(MAX_QUERY_CHARS + 1);
        assert!(search(&c, &long, SearchFilter::All, 0).is_empty());
    }
    #[test]
    fn proof34_search_spoof_text_cleaned_or_dropped() {
        let mut c = corpus();
        c.installed_apps = vec![
            InstalledApp {
                id: "spoof".into(),
                name: "\u{202e}\u{200b}".into(),
                keywords: "spoof".into(),
            },
            InstalledApp {
                id: "firefox".into(),
                name: "Fire\u{202e}fox".into(),
                keywords: String::new(),
            },
            InstalledApp {
                id: "settings://display/brightness".into(),
                name: "Hijack".into(),
                keywords: String::new(),
            },
        ];
        c.recents = vec![RecentItem {
            id: "doc:1".into(),
            title: "Report\u{202e}evil".into(),
            subtitle: "Docs".into(),
            opens: 1,
            last_opened_unix: 0,
        }];
        let groups = search(&c, "spoof", SearchFilter::All, 0);
        assert!(groups.is_empty(), "spoof-only app shown: {groups:?}");
        let groups = search(&c, "firefox", SearchFilter::All, 0);
        assert_eq!(groups[0].results[0].title, "Firefox");
        let groups = search(&c, "hijack", SearchFilter::All, 0);
        assert!(groups.is_empty(), "scheme-id app shown: {groups:?}");
        let groups = search(&c, "report", SearchFilter::All, 0);
        assert!(
            !groups[0].results[0].title.contains('\u{202e}'),
            "spoof recent title: {groups:?}"
        );
        let mut h = SearchHistory::new();
        assert!(!h.record("\u{202e}\u{200b}"), "spoof-only history recorded");
        assert!(h.record("cafe\u{202e}"));
        assert_eq!(h.entries(), ["cafe"]);
    }
    #[test]
    fn proof34_search_hostile_settings_row_id_dropped() {
        let (cat, proto) = builtin_settings_rows().into_iter().next().unwrap();
        let mut c = corpus();
        let mut evil = proto.clone();
        evil.id = "../../etc/passwd".into();
        evil.label = "Brightness".into();
        evil.desc = String::new();
        let mut good = proto;
        good.id = "display.brightness".into();
        good.label = "Brightness".into();
        good.desc = String::new();
        c.settings_rows = vec![(cat, evil), (cat, good)];
        let groups = search(&c, "brightness", SearchFilter::Only(ResultKind::Setting), 0);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].total, 1, "hostile row id linked: {groups:?}");
        assert_eq!(
            groups[0].results[0].id,
            "settings://display/display.brightness"
        );
    }
    #[test]
    fn proof34_home_filtered_tabs_show_filtered_cap() {
        let mut c = corpus();
        c.recents = (0..20)
            .map(|i| RecentItem {
                id: format!("doc:{i}"),
                title: format!("Doc {i}"),
                subtitle: "Docs".into(),
                opens: 1,
                last_opened_unix: i,
            })
            .collect();
        let mut history = SearchHistory::new();
        for i in 0..20 {
            history.record(&format!("query {i}"));
        }
        let mut overlay = SearchOverlay::new(history);
        overlay.open();
        overlay.set_filter(SearchFilter::Only(ResultKind::Action));
        let home = overlay.home(&c, 100);
        assert_eq!(
            home[0].results.len(),
            20,
            "filtered history capped at All cap"
        );
        overlay.set_filter(SearchFilter::Only(ResultKind::Recent));
        let home = overlay.home(&c, 100);
        assert_eq!(
            home[0].results.len(),
            20,
            "filtered recents capped at All cap"
        );
        overlay.set_filter(SearchFilter::All);
        let home = overlay.home(&c, 100);
        assert_eq!(home[0].results.len(), GROUP_CAP_ALL);
    }
    #[test]
    fn proof34_history_parse_junk_prefix_and_bad_escapes() {
        let mut text = String::from("# crabby search history v1\n%zzquery\n");
        for i in 0..600 {
            text.push_str(&format!("# junk {i}\n"));
        }
        text.push_str("brightness\nwifi\n");
        let parsed = SearchHistory::parse(&text);
        assert_eq!(
            parsed.entries(),
            ["brightness", "wifi"],
            "junk prefix crowded out history or bad escape kept"
        );
    }
    #[test]
    fn proof34_activate_history_row_moves_it_to_front() {
        let c = corpus();
        let mut history = SearchHistory::new();
        history.record("brightness");
        history.record("wifi");
        let mut overlay = SearchOverlay::new(history);
        overlay.open();
        assert_eq!(overlay.select(&c, 0, 1), Some(1));
        let intent = overlay.activate(&c, 0).expect("intent");
        assert_eq!(
            intent,
            Intent::RunQuery {
                query: "brightness".into()
            }
        );
        assert_eq!(
            overlay.history.entries(),
            ["brightness", "wifi"],
            "re-run search did not refresh recency"
        );
    }
    #[test]
    fn proof34_tab_counts_and_best_match_forged_groups() {
        let mk = |kind: ResultKind, id: &str, score: u32| SearchResult {
            kind,
            id: id.into(),
            title: id.into(),
            subtitle: String::new(),
            score,
            highlights: Vec::new(),
            intent: Intent::RunQuery { query: id.into() },
        };
        let groups = vec![
            ResultGroup {
                kind: ResultKind::App,
                results: vec![
                    mk(ResultKind::App, "low", 10),
                    mk(ResultKind::App, "high", 99),
                ],
                total: 1,
            },
            ResultGroup {
                kind: ResultKind::App,
                results: vec![mk(ResultKind::App, "more", 50)],
                total: 5,
            },
        ];
        assert_eq!(
            best_match(&groups).map(|r| r.id.as_str()),
            Some("high"),
            "best_match only looked at group heads"
        );
        let counts = tab_counts(&groups);
        let apps = counts
            .iter()
            .find(|(t, _)| *t == SearchFilter::Only(ResultKind::App))
            .map(|(_, n)| *n);
        assert_eq!(apps, Some(7), "tab count inconsistent: {counts:?}");
        assert_eq!(counts[0].1, 7);
    }
}

#[cfg(test)]
mod chief1541_lane5_tests {
    use super::*;
    #[test]
    fn chief1541_highlight_ranges_address_original_title() {
        // Fold expansions (ß -> ss) must not push highlight
        // ranges past the end of the title or onto the wrong
        // letters: ranges address the original title.
        assert_eq!(highlight_ranges("Straße", "strasse"), vec![(0, 6)]);
        assert_eq!(highlight_ranges("Straße", "sse"), vec![(4, 6)]);
        assert_eq!(highlight_ranges("Æsop", "aesop"), vec![(0, 4)]);
        assert_eq!(highlight_ranges("Œuvre", "oeuvre"), vec![(0, 5)]);
        // Decomposed accents fold like composed ones.
        assert_eq!(highlight_ranges("Cafe\u{301} Menu", "cafe"), vec![(0, 5)]);
        let corpus = SearchCorpus {
            installed_apps: vec![InstalledApp {
                id: "app:resume".into(),
                name: "Re\u{301}sume\u{301} Builder".into(),
                keywords: String::new(),
            }],
            ..SearchCorpus::default()
        };
        let groups = search(&corpus, "resume", SearchFilter::All, 0);
        assert!(
            groups.iter().any(|g| !g.results.is_empty()),
            "decomposed title must be findable: {groups:?}"
        );
    }
}

#[cfg(test)]
mod federation_bounds_tests {
    use super::*;

    #[test]
    fn overlay_bounds_pre_cap_scans_and_clones() {
        // clean() refuses megabyte spoof/whitespace padding
        // instead of collecting it whole before the cap, while
        // ordinary spoof stripping still works.
        assert_eq!(clean("Fire\u{202e}fox", 128).as_deref(), Some("Firefox"));
        assert_eq!(clean(&"\u{202e}".repeat(1_000_000), 128), None);
        assert_eq!(
            clean(&format!("{}Firefox", " ".repeat(1_000_000)), 128),
            None
        );
        // Over-long query / row id refused on the byte-length
        // pre-check, same outcome as the char-count cap.
        assert!(tokens(&"x".repeat(1_000_000)).is_empty());
        assert!(!valid_row_id(&"x".repeat(1_000_000)));
        assert!(valid_row_id("display.brightness"));
    }
}

#[cfg(test)]
mod chief0741_tests {
    use super::*;

    #[test]
    fn chief0741_history_parse_duplicate_heavy() {
        // Duplicate-heavy planted history: first occurrence
        // (original casing) wins, later distinct entries
        // still land in file order, cap still applies.
        let mut text = String::from("# crabby search history v1\nReport\n");
        for _ in 0..20_000 {
            text.push_str("report\nREPORT\n");
        }
        text.push_str("Budget\nreport\n");
        let h = SearchHistory::parse(&text);
        assert_eq!(h.entries(), ["Report", "Budget"]);
        // Cap asserted, not just claimed: more distinct valid
        // entries than MAX_HISTORY stop at the cap, in file
        // order, and duplicates before them consume no slot.
        let mut text = String::from("# crabby search history v1\n");
        for _ in 0..1_000 {
            text.push_str("dup\nDUP\n");
        }
        for i in 0..MAX_HISTORY + 10 {
            text.push_str(&format!("q{i}\n"));
        }
        let h = SearchHistory::parse(&text);
        assert_eq!(h.entries().len(), MAX_HISTORY);
        assert_eq!(h.entries()[0], "dup");
        assert_eq!(
            h.entries()[MAX_HISTORY - 1],
            format!("q{}", MAX_HISTORY - 2)
        );
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    fn result(kind: ResultKind, id: &str, intent: Intent) -> SearchResult {
        SearchResult {
            kind,
            id: id.into(),
            title: "Files".into(),
            subtitle: "App".into(),
            score: 9,
            highlights: Vec::new(),
            intent,
        }
    }
    #[test]
    fn pins_toggle_persist_and_render_home_group() {
        let app = result(
            ResultKind::App,
            "files",
            Intent::LaunchApp { id: "files".into() },
        );
        let panel = result(
            ResultKind::Action,
            "panel:search",
            Intent::OpenPanel {
                panel: Panel::Search,
            },
        );
        let hist = result(
            ResultKind::Action,
            "history:x",
            Intent::RunQuery { query: "x".into() },
        );
        let mut pins = PinnedResults::new();
        assert_eq!(pins.toggle(&app), Some(true));
        assert!(pins.pin(&panel));
        assert!(!pins.pin(&hist));
        assert!(pins.move_pin(ResultKind::Action, "panel:search", 0));
        let text = pins.to_text();
        assert_eq!(PinnedResults::parse(&text), pins);
        let group = pins.group(SearchFilter::All).unwrap();
        assert_eq!(group.results.len(), 2);
        assert_eq!(
            group.results[0].intent,
            Intent::OpenPanel {
                panel: Panel::Search
            }
        );
        assert_eq!(pins.pinned_ids(), ["panel:search", "files"]);
        assert_eq!(pins.toggle(&app), Some(false));
        assert_eq!(pins.len(), 1);
    }
    #[test]
    fn pins_parse_junk_and_cap() {
        assert!(PinnedResults::parse("junk").is_empty());
        let mut text = String::from(PINNED_HEADER);
        text.push('\n');
        for i in 0..40 {
            text.push_str(&format!("pin\tapps\tapp{i}\tTitle {i}\tSub\n"));
        }
        text.push_str("pin\tapps\tapp0\tDup\tSub\npin\tbogus\tx\tT\tS\n");
        assert_eq!(PinnedResults::parse(&text).len(), MAX_PINNED_RESULTS);
    }
}

// ---------------------------------------------------------------- result-set diff

/// Most rows one side of a [`diff_result_groups`] comparison
/// examines. Groups are host-supplied, so a forged or flooded
/// corpus must not make a change digest scan without limit;
/// rows past the cap are reported as unscanned.
pub const MAX_DIFF_SCAN_ROWS: usize = 1_024;
/// Longest result id a diff will key on, in chars. Longer (or
/// empty) ids are counted invalid and skipped rather than
/// hashed, so one hostile row cannot dominate the digest.
pub const MAX_DIFF_ID_CHARS: usize = 512;

/// Per-kind change counts in a [`ResultSetDiff`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KindDiff {
    pub kind: Option<ResultKind>,
    pub added: usize,
    pub removed: usize,
    pub kept: usize,
    /// Kept rows whose flattened rank changed.
    pub moved: usize,
    /// Kept rows whose score changed.
    pub score_changed: usize,
}

/// Counts-only difference between two rendered result sets,
/// for a surface that refreshes under the user ("3 new, 1
/// removed") and for regression checks that ranking did not
/// churn. Identity is `(kind, id)`; titles, subtitles, and
/// ids themselves are never carried into the digest, so it
/// is safe to log. Ranks are flattened positions across
/// groups in supplied order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResultSetDiff {
    pub added: usize,
    pub removed: usize,
    pub kept: usize,
    pub moved: usize,
    pub score_changed: usize,
    /// Largest absolute rank shift among kept rows.
    pub max_rank_shift: usize,
    /// Largest absolute score change among kept rows,
    /// saturating (scores are host-supplied `u32`s).
    pub max_score_delta: u32,
    /// Whether the first flattened row's identity changed
    /// (including appearing or disappearing).
    pub head_changed: bool,
    /// Duplicate `(kind, id)` rows skipped, first copy wins,
    /// summed over both sides.
    pub duplicates: usize,
    /// Empty/over-long id rows skipped, summed over both sides.
    pub invalid: usize,
    /// Rows past [`MAX_DIFF_SCAN_ROWS`] on either side.
    pub unscanned: usize,
    /// Per-kind counts in [`ResultKind::ALL`] order.
    pub by_kind: Vec<KindDiff>,
}

impl ResultSetDiff {
    pub fn is_unchanged(&self) -> bool {
        self.added == 0 && self.removed == 0 && self.moved == 0 && self.score_changed == 0
    }
    /// One bounded counts-only line; no result text or ids.
    pub fn summary(&self) -> String {
        if self.is_unchanged() {
            return format!("results unchanged ({} kept)", self.kept);
        }
        format!(
            "results: {} added, {} removed, {} kept, {} moved, {} rescored",
            self.added, self.removed, self.kept, self.moved, self.score_changed
        )
    }
}

/// Index one side of a diff: identity -> (rank, score, kind),
/// first copy wins. Returns the map, the head identity, and
/// (duplicates, invalid, unscanned) tallies.
#[allow(clippy::type_complexity)]
fn diff_index(
    groups: &[ResultGroup],
) -> (
    std::collections::HashMap<(ResultKind, String), (usize, u32)>,
    Option<(ResultKind, String)>,
    (usize, usize, usize),
) {
    let mut map = std::collections::HashMap::new();
    let mut head = None;
    let (mut duplicates, mut invalid, mut unscanned) = (0usize, 0usize, 0usize);
    let mut rank = 0usize;
    for result in groups.iter().flat_map(|g| g.results.iter()) {
        if rank >= MAX_DIFF_SCAN_ROWS {
            unscanned = unscanned.saturating_add(1);
            continue;
        }
        let this_rank = rank;
        rank += 1;
        if result.id.is_empty()
            || result.id.chars().take(MAX_DIFF_ID_CHARS + 1).count() > MAX_DIFF_ID_CHARS
        {
            invalid = invalid.saturating_add(1);
            continue;
        }
        let key = (result.kind, result.id.clone());
        if map.contains_key(&key) {
            duplicates = duplicates.saturating_add(1);
            continue;
        }
        if head.is_none() {
            head = Some(key.clone());
        }
        map.insert(key, (this_rank, result.score));
    }
    (map, head, (duplicates, invalid, unscanned))
}

/// Diff two result sets (`before` -> `after`). Deterministic:
/// counts do not depend on hash iteration order, per-kind
/// rows follow [`ResultKind::ALL`], and duplicate identities
/// resolve first-wins on each side. Each side scans at most
/// [`MAX_DIFF_SCAN_ROWS`] rows, so the work is bounded and
/// linear in the capped input — no quadratic rescans.
pub fn diff_result_groups(before: &[ResultGroup], after: &[ResultGroup]) -> ResultSetDiff {
    let (old, old_head, (dup_old, inv_old, unsc_old)) = diff_index(before);
    let (new, new_head, (dup_new, inv_new, unsc_new)) = diff_index(after);
    let mut diff = ResultSetDiff {
        head_changed: old_head != new_head,
        duplicates: dup_old.saturating_add(dup_new),
        invalid: inv_old.saturating_add(inv_new),
        unscanned: unsc_old.saturating_add(unsc_new),
        by_kind: ResultKind::ALL
            .iter()
            .map(|k| KindDiff {
                kind: Some(*k),
                ..KindDiff::default()
            })
            .collect(),
        ..ResultSetDiff::default()
    };
    let bump = |diff: &mut ResultSetDiff, kind: ResultKind, f: fn(&mut KindDiff)| {
        if let Some(row) = diff.by_kind.iter_mut().find(|r| r.kind == Some(kind)) {
            f(row);
        }
    };
    for (key, (new_rank, new_score)) in &new {
        match old.get(key) {
            None => {
                diff.added = diff.added.saturating_add(1);
                bump(&mut diff, key.0, |r| r.added = r.added.saturating_add(1));
            }
            Some((old_rank, old_score)) => {
                diff.kept = diff.kept.saturating_add(1);
                bump(&mut diff, key.0, |r| r.kept = r.kept.saturating_add(1));
                if old_rank != new_rank {
                    diff.moved = diff.moved.saturating_add(1);
                    diff.max_rank_shift = diff.max_rank_shift.max(old_rank.abs_diff(*new_rank));
                    bump(&mut diff, key.0, |r| r.moved = r.moved.saturating_add(1));
                }
                if old_score != new_score {
                    diff.score_changed = diff.score_changed.saturating_add(1);
                    diff.max_score_delta = diff.max_score_delta.max(old_score.abs_diff(*new_score));
                    bump(&mut diff, key.0, |r| {
                        r.score_changed = r.score_changed.saturating_add(1)
                    });
                }
            }
        }
    }
    for key in old.keys() {
        if !new.contains_key(key) {
            diff.removed = diff.removed.saturating_add(1);
            bump(&mut diff, key.0, |r| {
                r.removed = r.removed.saturating_add(1)
            });
        }
    }
    diff
}

#[cfg(test)]
mod notify_search_session_scope_tests {
    use super::*;
    fn row(kind: ResultKind, id: &str, score: u32) -> SearchResult {
        SearchResult {
            kind,
            id: id.into(),
            title: "secret-title".into(),
            subtitle: "secret-sub".into(),
            score,
            highlights: Vec::new(),
            intent: Intent::LaunchApp { id: id.into() },
        }
    }
    fn group(kind: ResultKind, results: Vec<SearchResult>) -> ResultGroup {
        let total = results.len();
        ResultGroup {
            kind,
            results,
            total,
        }
    }
    #[test]
    fn diff_counts_added_removed_moved_rescored() {
        let before = vec![
            group(
                ResultKind::App,
                vec![row(ResultKind::App, "a", 10), row(ResultKind::App, "b", 9)],
            ),
            group(ResultKind::Recent, vec![row(ResultKind::Recent, "r", 5)]),
        ];
        let after = vec![
            group(
                ResultKind::App,
                vec![row(ResultKind::App, "b", 12), row(ResultKind::App, "c", 8)],
            ),
            group(ResultKind::Recent, vec![row(ResultKind::Recent, "r", 5)]),
        ];
        let diff = diff_result_groups(&before, &after);
        assert_eq!((diff.added, diff.removed, diff.kept), (1, 1, 2));
        assert_eq!((diff.moved, diff.score_changed), (1, 1));
        assert_eq!(diff.max_rank_shift, 1);
        assert_eq!(diff.max_score_delta, 3);
        assert!(diff.head_changed);
        assert!(!diff.is_unchanged());
        assert!(!diff.summary().contains("secret"));
        let apps = diff.by_kind[0];
        assert_eq!((apps.added, apps.removed, apps.kept), (1, 1, 1));
        assert!(diff_result_groups(&before, &before).is_unchanged());
    }
    #[test]
    fn diff_duplicates_first_wins_and_invalid_counted() {
        let before = vec![group(
            ResultKind::App,
            vec![
                row(ResultKind::App, "a", 10),
                row(ResultKind::App, "a", 99),
                row(ResultKind::App, "", 1),
                row(ResultKind::App, &"x".repeat(MAX_DIFF_ID_CHARS + 1), 1),
            ],
        )];
        let after = vec![group(ResultKind::App, vec![row(ResultKind::App, "a", 10)])];
        let diff = diff_result_groups(&before, &after);
        assert_eq!((diff.duplicates, diff.invalid), (1, 2));
        assert_eq!((diff.kept, diff.score_changed), (1, 0));
        assert!(!diff.head_changed);
    }
    #[test]
    fn diff_flood_is_bounded() {
        let rows: Vec<SearchResult> = (0..(MAX_DIFF_SCAN_ROWS + 250))
            .map(|i| row(ResultKind::App, &format!("app{i}"), i as u32))
            .collect();
        let flooded = vec![group(ResultKind::App, rows)];
        let diff = diff_result_groups(&flooded, &[]);
        assert_eq!(diff.removed, MAX_DIFF_SCAN_ROWS);
        assert_eq!(diff.unscanned, 250);
        assert!(diff_result_groups(&[], &[]).is_unchanged());
    }
}

// ---------------------------------------------------------------- result paging

/// Most rows one page plan examines across all groups.
/// Groups are host-supplied, so a flooded corpus must not
/// make paging scan without limit; rows past the cap are
/// reported as unscanned.
pub const MAX_PAGE_SCAN_ROWS: usize = 1_024;
/// Largest page one plan returns, however large the
/// requested page size.
pub const MAX_PAGE_SIZE: usize = 64;

/// One row's place in a page: kind and ranks only. Ids,
/// titles, and subtitles never enter the plan, so it is
/// safe to log; the renderer resolves `flat_rank` against
/// the groups it already holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageEntry {
    pub kind: ResultKind,
    /// Rank within the flattened, scanned result list.
    pub flat_rank: usize,
    /// Index of the group the row came from.
    pub group_index: usize,
    /// Rank within that group.
    pub group_rank: usize,
}

/// A bounded page over flattened result groups, for
/// keyboard paging (PageDown/PageUp) and "show more"
/// without re-running the search. Counts are exact for the
/// scanned window; `total_scanned` excludes unscanned rows,
/// which are reported separately rather than guessed at.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResultPagePlan {
    pub entries: Vec<PageEntry>,
    /// Requested offset, clamped to the scanned total.
    pub offset: usize,
    /// Effective page size (requested, clamped to
    /// `1..=MAX_PAGE_SIZE`).
    pub page_size: usize,
    pub total_scanned: usize,
    pub unscanned: usize,
    pub has_prev: bool,
    pub has_next: bool,
    /// `(kind, rows on this page)` in [`ResultKind::ALL`] order.
    pub by_kind: Vec<(ResultKind, usize)>,
}

impl ResultPagePlan {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Offset of the next page, if any.
    pub fn next_offset(&self) -> Option<usize> {
        self.has_next
            .then(|| self.offset.saturating_add(self.entries.len()))
    }
    /// Offset of the previous page, if any.
    pub fn prev_offset(&self) -> Option<usize> {
        self.has_prev
            .then(|| self.offset.saturating_sub(self.page_size))
    }
    /// One bounded counts-only line; no result text or ids.
    /// Rows past the scan cap are named when present, so the
    /// line never reads as the whole corpus.
    pub fn summary(&self) -> String {
        if self.unscanned > 0 {
            return format!(
                "results page: {} shown at {} of {} scanned, {} unscanned past cap",
                self.entries.len(),
                self.offset,
                self.total_scanned,
                self.unscanned
            );
        }
        format!(
            "results page: {} shown at {} of {} scanned",
            self.entries.len(),
            self.offset,
            self.total_scanned
        )
    }
}

/// Plan the page starting at flat `offset` with the given
/// `page_size` (clamped to `1..=MAX_PAGE_SIZE`; zero means
/// one). An offset past the end clamps to the total and
/// yields an empty page with `has_prev` set, so PageDown
/// past the end is a no-op the caller can detect rather
/// than a wrap to the top. At most [`MAX_PAGE_SCAN_ROWS`]
/// rows are examined, in group order: row iteration stops
/// at the cap, and `unscanned` is summed from the remaining
/// groups' lengths (saturating), never by visiting each
/// remaining row. `has_next` also reports rows past the
/// scan cap, so a last scanned page over a flooded corpus
/// does not read as the end of the results; the following
/// page is then empty with `unscanned` still set.
pub fn plan_result_page(groups: &[ResultGroup], offset: usize, page_size: usize) -> ResultPagePlan {
    let page_size = page_size.clamp(1, MAX_PAGE_SIZE);
    let mut plan = ResultPagePlan {
        page_size,
        by_kind: ResultKind::ALL.iter().map(|k| (*k, 0)).collect(),
        ..ResultPagePlan::default()
    };
    let mut flat_rank = 0usize;
    for (group_index, group) in groups.iter().enumerate() {
        // Rows still examinable under the cap. Once it is
        // exhausted, count this group from its length only
        // and move on without touching its rows.
        let budget = MAX_PAGE_SCAN_ROWS.saturating_sub(flat_rank);
        if budget == 0 {
            plan.unscanned = plan.unscanned.saturating_add(group.results.len());
            continue;
        }
        if group.results.len() > budget {
            plan.unscanned = plan.unscanned.saturating_add(group.results.len() - budget);
        }
        for (group_rank, result) in group.results.iter().enumerate().take(budget) {
            if flat_rank >= offset && plan.entries.len() < page_size {
                plan.entries.push(PageEntry {
                    kind: result.kind,
                    flat_rank,
                    group_index,
                    group_rank,
                });
                if let Some(slot) = plan.by_kind.iter_mut().find(|(k, _)| *k == result.kind) {
                    slot.1 = slot.1.saturating_add(1);
                }
            }
            flat_rank += 1;
        }
    }
    plan.total_scanned = flat_rank;
    plan.offset = offset.min(flat_rank);
    plan.has_prev = plan.offset > 0;
    // More scanned rows past this page, or unscanned rows
    // past the cap that this page has not reached the end
    // of. An empty page at the scanned end reports no next
    // page (its `unscanned` count still names the overflow),
    // so paging always terminates.
    plan.has_next = plan.offset.saturating_add(plan.entries.len()) < flat_rank
        || (plan.unscanned > 0 && !plan.entries.is_empty());
    plan
}

// ---------------------------------------------------------------- corpus readiness

/// Why a corpus is degraded, as categories. App names,
/// recent titles, and ids never enter the digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorpusIssue {
    DuplicateAppId,
    InvalidAppId,
    DuplicateRecentId,
    InvalidRecentId,
    FutureRecent,
    StaleRecent,
    AppsOverCap,
    RecentsOverCap,
    SettingsRowsOverCap,
}

impl CorpusIssue {
    pub const ALL: [CorpusIssue; 9] = [
        CorpusIssue::DuplicateAppId,
        CorpusIssue::InvalidAppId,
        CorpusIssue::DuplicateRecentId,
        CorpusIssue::InvalidRecentId,
        CorpusIssue::FutureRecent,
        CorpusIssue::StaleRecent,
        CorpusIssue::AppsOverCap,
        CorpusIssue::RecentsOverCap,
        CorpusIssue::SettingsRowsOverCap,
    ];
    pub fn label(self) -> &'static str {
        match self {
            CorpusIssue::DuplicateAppId => "duplicate app id",
            CorpusIssue::InvalidAppId => "invalid app id",
            CorpusIssue::DuplicateRecentId => "duplicate recent id",
            CorpusIssue::InvalidRecentId => "invalid recent id",
            CorpusIssue::FutureRecent => "future recent",
            CorpusIssue::StaleRecent => "stale recent",
            CorpusIssue::AppsOverCap => "apps over cap",
            CorpusIssue::RecentsOverCap => "recents over cap",
            CorpusIssue::SettingsRowsOverCap => "settings rows over cap",
        }
    }
}

/// Overall corpus verdict: `Empty` (nothing searchable),
/// `Degraded` (searchable, with counted issues), or `Ready`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorpusReadiness {
    Empty,
    Degraded,
    Ready,
}

/// Counts-only health digest of a [`SearchCorpus`] before
/// the overlay opens, so a host can tell "no results
/// because the corpus is broken" from "no results because
/// nothing matched". In private mode recents are reported
/// as suppressed and are not inspected at all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorpusDigest {
    pub readiness: Option<CorpusReadiness>,
    pub installed_apps: usize,
    pub settings_rows: usize,
    pub recents: usize,
    pub recents_suppressed: bool,
    pub suite_apps: bool,
    pub actions: bool,
    pub journal_undo: bool,
    pub journal_redo: bool,
    pub pinned_ids: usize,
    /// `(issue, count)` in [`CorpusIssue::ALL`] order,
    /// nonzero counts only.
    pub issues: Vec<(CorpusIssue, usize)>,
}

impl CorpusDigest {
    pub fn count(&self, issue: CorpusIssue) -> usize {
        self.issues
            .iter()
            .find(|(i, _)| *i == issue)
            .map(|(_, n)| *n)
            .unwrap_or(0)
    }
    pub fn is_ready(&self) -> bool {
        self.readiness == Some(CorpusReadiness::Ready)
    }
    /// One bounded counts-only line; no corpus text or ids.
    pub fn summary(&self) -> String {
        let verdict = match self.readiness {
            Some(CorpusReadiness::Ready) => "ready",
            Some(CorpusReadiness::Degraded) => "degraded",
            _ => "empty",
        };
        format!(
            "search corpus {verdict}: {} apps, {} settings rows, {} recents",
            self.installed_apps, self.settings_rows, self.recents
        )
    }
}

/// Most settings rows a corpus digest counts before flagging
/// overflow. Deliberately larger than [`MAX_SETTING_HITS`]:
/// that caps ranked hits materialized per query, while the
/// builtin registry corpus legitimately carries more rows.
pub const MAX_CORPUS_SETTINGS_ROWS: usize = 4_096;

/// A recent untouched for this long counts as stale in the
/// digest (it still searches; frecency already discounts it).
pub const STALE_RECENT_SECS: i64 = 90 * 86_400;

/// Digest `corpus` at `now_unix`. Scans are capped at the
/// module's own corpus caps ([`MAX_INSTALLED_APPS`],
/// [``MAX_RECENTS``], [`MAX_CORPUS_SETTINGS_ROWS`] rows counted for
/// settings), id length is checked before any id is hashed
/// or validated, and duplicate detection keys on borrowed
/// ids, so a flooded or hostile corpus stays linear in the
/// capped input with no id clones.
pub fn corpus_readiness_digest(corpus: &SearchCorpus, now_unix: i64) -> CorpusDigest {
    let mut counts = [0usize; CorpusIssue::ALL.len()];
    let mut bump = |issue: CorpusIssue, by: usize| {
        if let Some(pos) = CorpusIssue::ALL.iter().position(|i| *i == issue) {
            counts[pos] = counts[pos].saturating_add(by);
        }
    };
    if corpus.installed_apps.len() > MAX_INSTALLED_APPS {
        bump(
            CorpusIssue::AppsOverCap,
            corpus
                .installed_apps
                .len()
                .saturating_sub(MAX_INSTALLED_APPS),
        );
    }
    let mut seen_apps: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for app in corpus.installed_apps.iter().take(MAX_INSTALLED_APPS) {
        // Length first: validation lowercases the id, so an
        // over-long id must refuse before that allocation.
        if app.id.is_empty()
            || app.id.chars().take(MAX_DIFF_ID_CHARS + 1).count() > MAX_DIFF_ID_CHARS
            || !valid_app_id(&app.id)
        {
            bump(CorpusIssue::InvalidAppId, 1);
            continue;
        }
        if !seen_apps.insert(app.id.as_str()) {
            bump(CorpusIssue::DuplicateAppId, 1);
        }
    }
    if corpus.settings_rows.len() > MAX_CORPUS_SETTINGS_ROWS {
        bump(
            CorpusIssue::SettingsRowsOverCap,
            corpus
                .settings_rows
                .len()
                .saturating_sub(MAX_CORPUS_SETTINGS_ROWS),
        );
    }
    let recents_suppressed = corpus.private_mode;
    if !recents_suppressed {
        if corpus.recents.len() > MAX_RECENTS {
            bump(
                CorpusIssue::RecentsOverCap,
                corpus.recents.len().saturating_sub(MAX_RECENTS),
            );
        }
        let mut seen_recents: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for recent in corpus.recents.iter().take(MAX_RECENTS) {
            if recent.id.is_empty()
                || recent.id.chars().take(MAX_DIFF_ID_CHARS + 1).count() > MAX_DIFF_ID_CHARS
            {
                bump(CorpusIssue::InvalidRecentId, 1);
                continue;
            }
            if !seen_recents.insert(recent.id.as_str()) {
                bump(CorpusIssue::DuplicateRecentId, 1);
            }
            let age = now_unix.saturating_sub(recent.last_opened_unix);
            if age < 0 {
                bump(CorpusIssue::FutureRecent, 1);
            } else if age > STALE_RECENT_SECS {
                bump(CorpusIssue::StaleRecent, 1);
            }
        }
    }
    let issues: Vec<(CorpusIssue, usize)> = CorpusIssue::ALL
        .iter()
        .copied()
        .zip(counts)
        .filter(|(_, n)| *n > 0)
        .collect();
    let searchable = corpus.include_suite_apps
        || corpus.include_actions
        || !corpus.installed_apps.is_empty()
        || !corpus.settings_rows.is_empty()
        || (!recents_suppressed && !corpus.recents.is_empty());
    CorpusDigest {
        readiness: Some(if !searchable {
            CorpusReadiness::Empty
        } else if issues.is_empty() {
            CorpusReadiness::Ready
        } else {
            CorpusReadiness::Degraded
        }),
        installed_apps: corpus.installed_apps.len().min(MAX_INSTALLED_APPS),
        settings_rows: corpus.settings_rows.len().min(MAX_CORPUS_SETTINGS_ROWS),
        recents: if recents_suppressed {
            0
        } else {
            corpus.recents.len().min(MAX_RECENTS)
        },
        recents_suppressed,
        suite_apps: corpus.include_suite_apps,
        actions: corpus.include_actions,
        journal_undo: corpus.settings_journal.is_some_and(|(undo, _)| undo),
        journal_redo: corpus.settings_journal.is_some_and(|(_, redo)| redo),
        pinned_ids: corpus.pinned_ids.len().min(MAX_PINNED_RESULTS),
        issues,
    }
}

#[cfg(test)]
mod notify_quick_search_scope_tests {
    use super::*;
    fn row(kind: ResultKind, id: &str) -> SearchResult {
        SearchResult {
            kind,
            id: id.into(),
            title: "secret-title".into(),
            subtitle: "secret-sub".into(),
            score: 1,
            highlights: Vec::new(),
            intent: Intent::LaunchApp { id: id.into() },
        }
    }
    fn groups() -> Vec<ResultGroup> {
        vec![
            ResultGroup {
                kind: ResultKind::App,
                results: (0..5)
                    .map(|i| row(ResultKind::App, &format!("a{i}")))
                    .collect(),
                total: 5,
            },
            ResultGroup {
                kind: ResultKind::Recent,
                results: (0..3)
                    .map(|i| row(ResultKind::Recent, &format!("r{i}")))
                    .collect(),
                total: 3,
            },
        ]
    }
    #[test]
    fn page_plan_windows_and_navigation() {
        let g = groups();
        let first = plan_result_page(&g, 0, 3);
        assert_eq!(first.entries.len(), 3);
        assert_eq!((first.has_prev, first.has_next), (false, true));
        assert_eq!(first.next_offset(), Some(3));
        assert_eq!(first.by_kind[0], (ResultKind::App, 3));
        let mid = plan_result_page(&g, 4, 3);
        let ranks: Vec<usize> = mid.entries.iter().map(|e| e.flat_rank).collect();
        assert_eq!(ranks, [4, 5, 6]);
        assert_eq!(mid.entries[1].group_index, 1);
        assert_eq!(mid.entries[1].group_rank, 0);
        assert_eq!(mid.prev_offset(), Some(1));
        let last = plan_result_page(&g, 6, 3);
        assert_eq!(last.entries.len(), 2);
        assert!(!last.has_next);
        assert_eq!(last.next_offset(), None);
        assert!(!first.summary().contains("secret"));
    }
    #[test]
    fn page_plan_clamps_and_flood_bounded() {
        let g = groups();
        let past = plan_result_page(&g, usize::MAX, 0);
        assert_eq!(past.page_size, 1);
        assert_eq!(past.offset, 8);
        assert!(past.is_empty() && past.has_prev && !past.has_next);
        let huge = plan_result_page(&g, 0, usize::MAX);
        assert_eq!(huge.page_size, MAX_PAGE_SIZE);
        assert_eq!(huge.entries.len(), 8);
        let flooded = vec![ResultGroup {
            kind: ResultKind::App,
            results: (0..(MAX_PAGE_SCAN_ROWS + 40))
                .map(|i| row(ResultKind::App, &format!("a{i}")))
                .collect(),
            total: MAX_PAGE_SCAN_ROWS + 40,
        }];
        let plan = plan_result_page(&flooded, 0, 10);
        assert_eq!(plan.total_scanned, MAX_PAGE_SCAN_ROWS);
        assert_eq!(plan.unscanned, 40);
        assert!(plan.summary().contains("40 unscanned"));
        // Last scanned page still reports a next page while
        // unscanned rows remain; the page past the scanned
        // end is empty, terminates paging, and keeps the
        // unscanned count visible.
        let last_scanned = plan_result_page(&flooded, MAX_PAGE_SCAN_ROWS - 10, 10);
        assert_eq!(last_scanned.entries.len(), 10);
        assert!(last_scanned.has_next);
        let past_cap = plan_result_page(&flooded, MAX_PAGE_SCAN_ROWS, 10);
        assert!(past_cap.is_empty() && !past_cap.has_next);
        assert_eq!(past_cap.unscanned, 40);
        // Unscanned sums across groups past the cap, not
        // just within the group that crosses it.
        let mut multi = flooded;
        multi.push(ResultGroup {
            kind: ResultKind::Recent,
            results: (0..7)
                .map(|i| row(ResultKind::Recent, &format!("r{i}")))
                .collect(),
            total: 7,
        });
        let plan = plan_result_page(&multi, 0, 10);
        assert_eq!(plan.total_scanned, MAX_PAGE_SCAN_ROWS);
        assert_eq!(plan.unscanned, 47);
        assert!(plan_result_page(&[], 0, 10).is_empty());
    }
    #[test]
    fn corpus_digest_ready_empty_and_degraded() {
        let now = 100 * 86_400;
        assert_eq!(
            corpus_readiness_digest(&SearchCorpus::default(), now).readiness,
            Some(CorpusReadiness::Empty)
        );
        let builtin = corpus_readiness_digest(&SearchCorpus::builtin(), now);
        assert!(builtin.is_ready(), "{builtin:?}");
        assert!(builtin.suite_apps && builtin.actions);
        let mut corpus = SearchCorpus::builtin();
        corpus.installed_apps = vec![
            InstalledApp {
                id: "secret-app".into(),
                name: "Secret".into(),
                keywords: String::new(),
            },
            InstalledApp {
                id: "secret-app".into(),
                name: "Secret".into(),
                keywords: String::new(),
            },
            InstalledApp {
                id: "https://evil.example".into(),
                name: "Evil".into(),
                keywords: String::new(),
            },
        ];
        corpus.recents = vec![
            RecentItem {
                id: "r1".into(),
                title: "secret-title".into(),
                subtitle: String::new(),
                opens: 1,
                last_opened_unix: now + 3_600,
            },
            RecentItem {
                id: "r2".into(),
                title: "secret-title".into(),
                subtitle: String::new(),
                opens: 1,
                last_opened_unix: 0,
            },
        ];
        let d = corpus_readiness_digest(&corpus, now);
        assert_eq!(d.readiness, Some(CorpusReadiness::Degraded));
        assert_eq!(d.count(CorpusIssue::DuplicateAppId), 1);
        assert_eq!(d.count(CorpusIssue::InvalidAppId), 1);
        assert_eq!(d.count(CorpusIssue::FutureRecent), 1);
        assert_eq!(d.count(CorpusIssue::StaleRecent), 1);
        assert!(!d.summary().contains("secret"));
    }
    #[test]
    fn corpus_digest_private_suppresses_and_flood_bounded() {
        let now = 100 * 86_400;
        let mut corpus = SearchCorpus::builtin();
        corpus.private_mode = true;
        corpus.recents = (0..(MAX_RECENTS + 5))
            .map(|i| RecentItem {
                id: format!("r{i}"),
                title: "secret-title".into(),
                subtitle: String::new(),
                opens: 1,
                last_opened_unix: now,
            })
            .collect();
        corpus.installed_apps = (0..(MAX_INSTALLED_APPS + 3))
            .map(|i| InstalledApp {
                id: format!("app{i}"),
                name: "App".into(),
                keywords: String::new(),
            })
            .collect();
        let d = corpus_readiness_digest(&corpus, now);
        assert!(d.recents_suppressed);
        assert_eq!(d.recents, 0);
        assert_eq!(d.count(CorpusIssue::RecentsOverCap), 0);
        assert_eq!(d.count(CorpusIssue::AppsOverCap), 3);
        assert_eq!(d.installed_apps, MAX_INSTALLED_APPS);
        let extreme = corpus_readiness_digest(&SearchCorpus::builtin(), i64::MIN);
        assert!(extreme.is_ready());
    }
}
