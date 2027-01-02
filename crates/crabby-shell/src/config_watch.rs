//! Live reload of the shared settings document.
//!
//! `settings.toml` is shared: the explorer, the extension
//! settings modules, agents, and a user with a text editor
//! all write it while the shell runs. Before this module
//! the shell only re-read it after its *own* writes, so an
//! external edit (theme, density, multitasking Alt-Tab
//! prefs, ...) landed on restart and looked ignored.
//!
//! [`ConfigWatcher`] polls the file on the shell's existing
//! loop cadence (no new thread, no OS watcher to leak):
//!
//! - **Content fingerprint, not mtime**: length + FNV-1a
//!   hash of the bytes, so an edit inside one mtime tick
//!   still lands and a touch that changes nothing does not
//!   trigger a reload.
//! - **Debounced**: a new fingerprint must stay stable for
//!   [`CONFIG_DEBOUNCE_MS`] before it is reported, so a
//!   half-written file (editor truncating, then writing)
//!   is never parsed mid-save. Atomic temp+rename writers
//!   (our own) simply look stable immediately after the
//!   quiet period.
//! - **Corrupt is reported once and kept out**: a present
//!   but unparseable/oversized/non-UTF-8 file yields
//!   [`ConfigReload::Corrupt`] once per distinct content;
//!   the shell keeps its current settings and never
//!   overwrites the file. Fixing the file is a new
//!   fingerprint and reloads normally.
//! - **Deleted is not a reset**: [`ConfigReload::Deleted`]
//!   is reported once; live settings stay as they are and
//!   the next save recreates the file. Recreating it (even
//!   with identical content) reloads.
//! - **Deferrable**: while a confirmation dialog is open
//!   the shell polls with `defer = true`; a ready change
//!   waits instead of yanking values out from under the
//!   dialog, then applies on the next undeferred poll.
//!
//! The shell diffs a [`ConfigReload::Changed`] document
//! against live state before announcing it, so the shell's
//! own saves (which change the file but not the values)
//! reload silently. No telemetry; the file is only read.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use foundation::Config;

/// How often the shell polls the settings file. Bounded
/// read (see [`MAX_CONFIG_BYTES`]); the file is normally a
/// few KB.
pub const CONFIG_POLL_MS: u64 = 500;
/// Quiet period a new fingerprint must survive before it
/// is reported as a reload.
pub const CONFIG_DEBOUNCE_MS: u64 = 350;
/// Same bound as the checked whole-document loader: a
/// larger file is refused, never partially applied.
pub const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;

/// One debounced external change to the settings file.
#[derive(Debug)]
pub enum ConfigReload {
    /// New parseable document. The shell diffs it against
    /// live state; identical values mean the change was the
    /// shell's own save and apply silently.
    Changed(Config),
    /// Present but unusable (corrupt, oversized, or not
    /// UTF-8). Keep current settings; do not overwrite.
    Corrupt { detail: String },
    /// The file was deleted. Keep current settings; the
    /// next save recreates it.
    Deleted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fingerprint {
    Missing,
    Present {
        len: u64,
        hash: u64,
    },
    /// Present but over the size bound; fingerprinted by
    /// length plus a head/tail hash (never read whole), so
    /// a same-length replacement is distinct content and
    /// re-reports Corrupt (proof20).
    Oversized {
        len: u64,
        hash: u64,
    },
    /// Present but unreadable (directory, FIFO/device,
    /// permission, transient I/O). Distinct from `Missing`:
    /// reporting it as Deleted would be a false "the file
    /// was deleted" for a file that is right there.
    Unreadable,
}

fn fnv1a(bytes: &[u8]) -> u64 {
    foundation::checksum::fnv1a64(bytes)
}

struct Snapshot {
    fingerprint: Fingerprint,
    bytes: Option<Vec<u8>>,
}

fn snapshot(path: &Path) -> Snapshot {
    let unreadable = Snapshot {
        fingerprint: Fingerprint::Unreadable,
        bytes: None,
    };
    // Non-blocking regular-only open (shared core helper):
    // a FIFO or device planted at the settings path must
    // refuse promptly, never block the shell loop on
    // open/read (a symlink to /dev/zero would otherwise be
    // read in full every poll). Symlinks to regular files
    // (dotfile setups) still work.
    let mut file = match crate::core::open_regular_nonblocking(path, true) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Snapshot {
                fingerprint: Fingerprint::Missing,
                bytes: None,
            }
        }
        Err(_) => return unreadable,
    };
    match file.metadata() {
        Ok(meta) if meta.is_file() => {
            if meta.len() > MAX_CONFIG_BYTES {
                let len = meta.len();
                let mut head = vec![0u8; 8192];
                let head_len = match file.read(&mut head) {
                    Ok(n) => n,
                    Err(_) => return unreadable,
                };
                head.truncate(head_len);
                let mut tail = vec![0u8; 8192];
                let tail_len = if file
                    .seek(SeekFrom::Start(len.saturating_sub(8192)))
                    .is_err()
                {
                    return unreadable;
                } else {
                    match file.read(&mut tail) {
                        Ok(n) => n,
                        Err(_) => return unreadable,
                    }
                };
                tail.truncate(tail_len);
                let mut hash = fnv1a(&len.to_le_bytes());
                for b in head.iter().chain(tail.iter()) {
                    hash ^= u64::from(*b);
                    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                }
                return Snapshot {
                    fingerprint: Fingerprint::Oversized { len, hash },
                    bytes: None,
                };
            }
        }
        _ => return unreadable,
    }
    let mut bytes = Vec::new();
    if file
        .by_ref()
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return unreadable;
    }
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        let len = bytes.len() as u64;
        let head = &bytes[..bytes.len().min(8192)];
        let tail = &bytes[bytes.len().saturating_sub(8192)..];
        let mut hash = fnv1a(&len.to_le_bytes());
        for b in head.iter().chain(tail.iter()) {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        return Snapshot {
            fingerprint: Fingerprint::Oversized { len, hash },
            bytes: None,
        };
    }
    Snapshot {
        fingerprint: Fingerprint::Present {
            len: bytes.len() as u64,
            hash: fnv1a(&bytes),
        },
        bytes: Some(bytes),
    }
}

/// Polling watcher over one settings file. `now_ms` is
/// injected so debounce behaviour is unit-tested without
/// sleeping; the shell passes its loop clock.
pub struct ConfigWatcher {
    path: PathBuf,
    known: Fingerprint,
    pending: Option<(Fingerprint, u64)>,
}

impl ConfigWatcher {
    /// Start watching; the file's current state is the
    /// baseline and produces no event.
    pub fn new(path: PathBuf) -> Self {
        let known = snapshot(&path).fingerprint;
        Self {
            path,
            known,
            pending: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Adopt the file's current state as known without an
    /// event (after a whole-document write the shell has
    /// already applied, e.g. profile apply).
    pub fn note_current(&mut self) {
        self.known = snapshot(&self.path).fingerprint;
        self.pending = None;
    }

    /// Poll once. Returns a reload event only when a new
    /// fingerprint has been stable for the debounce period
    /// and `defer` is false.
    pub fn poll(&mut self, now_ms: u64, defer: bool) -> Option<ConfigReload> {
        let snap = snapshot(&self.path);
        if snap.fingerprint == self.known {
            self.pending = None;
            return None;
        }
        match self.pending {
            Some((fp, since)) if fp == snap.fingerprint => {
                if now_ms < since {
                    // Clock stepped back past the arming time:
                    // re-arm from now instead of wedging the
                    // debounce until wall time catches up.
                    self.pending = Some((fp, now_ms));
                    return None;
                }
                if now_ms.saturating_sub(since) < CONFIG_DEBOUNCE_MS || defer {
                    return None;
                }
            }
            _ => {
                self.pending = Some((snap.fingerprint, now_ms));
                return None;
            }
        }
        // Stable past the debounce and not deferred: consume.
        self.pending = None;
        self.known = snap.fingerprint;
        Some(match snap.fingerprint {
            Fingerprint::Missing => ConfigReload::Deleted,
            Fingerprint::Unreadable => ConfigReload::Corrupt {
                detail: format!(
                    "{:?} is present but unreadable (not a regular file, or no permission); keeping current settings",
                    crate::core::bounded_path_echo(&self.path)
                ),
            },
            Fingerprint::Oversized { len, .. } => ConfigReload::Corrupt {
                detail: format!(
                    "{:?} exceeds {MAX_CONFIG_BYTES} bytes ({len}); keeping current settings",
                    crate::core::bounded_path_echo(&self.path)
                ),
            },
            Fingerprint::Present { .. } => {
                let bytes = snap.bytes.unwrap_or_default();
                match String::from_utf8(bytes) {
                    Err(_) => ConfigReload::Corrupt {
                        detail: format!(
                            "{:?} is not valid UTF-8; keeping current settings",
                            crate::core::bounded_path_echo(&self.path)
                        ),
                    },
                    Ok(text) => match Config::parse(&text) {
                        Ok(cfg) => ConfigReload::Changed(cfg),
                        Err(e) => ConfigReload::Corrupt {
                            detail: format!(
                                "{:?} changed on disk but is corrupt ({e}); \
                                 keeping current settings",
                                crate::core::bounded_path_echo(&self.path)
                            ),
                        },
                    },
                }
            }
        })
    }
}

// ---------------------------------------------------------- reload plan

/// Most individual changes a [`ReloadPlan`] lists. Counts
/// stay exact past the cap; only the listing truncates, so
/// a whole-document rewrite cannot flood a toast or log.
pub const MAX_RELOAD_PLAN_ENTRIES: usize = 128;
/// Most distinct top-level sections a plan names.
pub const MAX_RELOAD_PLAN_SECTIONS: usize = 32;
/// Most caller-supplied restart-required prefixes honoured.
pub const MAX_RESTART_PREFIXES: usize = 64;

/// How one settings key changed between two documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadChangeKind {
    Added,
    Removed,
    Changed,
}

impl ReloadChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ReloadChangeKind::Added => "added",
            ReloadChangeKind::Removed => "removed",
            ReloadChangeKind::Changed => "changed",
        }
    }
}

/// Whether a changed key can apply to the running shell or
/// only takes effect after a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadApply {
    Live,
    RestartRequired,
}

/// One changed key. Values are deliberately not carried:
/// the plan is shown in toasts/logs and settings values
/// can be sensitive; the shell reads values from the new
/// document itself when applying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReloadChange {
    /// Flattened dotted key (literal dots/backslashes in a
    /// segment are escaped, as in [`Config::flatten`]).
    pub key: String,
    pub kind: ReloadChangeKind,
    pub apply: ReloadApply,
}

/// Digest of what an external settings edit actually
/// changed, split into live-apply vs restart-required.
///
/// This is the user-visible half of a reload: the watcher
/// reports a new document, the shell diffs it against live
/// state with [`ReloadPlan::between`], and can then stay
/// silent for its own saves (empty plan), announce "theme
/// changed" for a live edit, or warn that some keys need a
/// restart instead of silently ignoring them until then.
///
/// Restart classification is the caller's: it passes the
/// key prefixes its subsystems only read at startup (e.g.
/// `shell.startup`). A prefix matches a whole segment
/// boundary — `shell` matches `shell.theme` but not
/// `shellx.theme`. Prefixes are matched against the
/// flattened (escaped) key spelling.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReloadPlan {
    /// Listed changes, sorted by key, capped at
    /// [`MAX_RELOAD_PLAN_ENTRIES`].
    pub changes: Vec<ReloadChange>,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub live_count: usize,
    pub restart_count: usize,
    /// Changes counted but not listed past the cap.
    pub truncated: usize,
    /// Distinct top-level sections touched, sorted, capped
    /// at [`MAX_RELOAD_PLAN_SECTIONS`].
    pub sections: Vec<String>,
}

impl ReloadPlan {
    /// Diff two documents. Pure and deterministic: equal
    /// documents always yield an empty plan.
    pub fn between(old: &Config, new: &Config, restart_prefixes: &[&str]) -> ReloadPlan {
        let prefixes: Vec<&str> = restart_prefixes
            .iter()
            .take(MAX_RESTART_PREFIXES)
            .copied()
            .filter(|p| !p.is_empty())
            .collect();
        let old_flat: std::collections::BTreeMap<String, foundation::ConfigValue> =
            old.flatten().into_iter().collect();
        let new_flat: std::collections::BTreeMap<String, foundation::ConfigValue> =
            new.flatten().into_iter().collect();
        let mut plan = ReloadPlan::default();
        let mut sections: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        // Union of both key sets, in sorted order.
        let mut keys: Vec<&String> = old_flat.keys().chain(new_flat.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let kind = match (old_flat.get(key), new_flat.get(key)) {
                (None, Some(_)) => ReloadChangeKind::Added,
                (Some(_), None) => ReloadChangeKind::Removed,
                (Some(a), Some(b)) if a != b => ReloadChangeKind::Changed,
                _ => continue,
            };
            match kind {
                ReloadChangeKind::Added => plan.added += 1,
                ReloadChangeKind::Removed => plan.removed += 1,
                ReloadChangeKind::Changed => plan.changed += 1,
            }
            let apply = if prefixes.iter().any(|p| {
                key == p
                    || key
                        .strip_prefix(p)
                        .is_some_and(|rest| rest.starts_with('.'))
            }) {
                plan.restart_count += 1;
                ReloadApply::RestartRequired
            } else {
                plan.live_count += 1;
                ReloadApply::Live
            };
            if sections.len() < MAX_RELOAD_PLAN_SECTIONS {
                sections.insert(top_level_section(key));
            }
            if plan.changes.len() < MAX_RELOAD_PLAN_ENTRIES {
                plan.changes.push(ReloadChange {
                    key: key.clone(),
                    kind,
                    apply,
                });
            } else {
                plan.truncated += 1;
            }
        }
        plan.sections = sections.into_iter().collect();
        plan
    }

    /// Plan for a watcher event: only a `Changed` document
    /// has a plan; `Corrupt`/`Deleted` keep live settings
    /// and change nothing.
    pub fn for_reload(
        old: &Config,
        reload: &ConfigReload,
        restart_prefixes: &[&str],
    ) -> Option<ReloadPlan> {
        match reload {
            ConfigReload::Changed(new) => Some(Self::between(old, new, restart_prefixes)),
            ConfigReload::Corrupt { .. } | ConfigReload::Deleted => None,
        }
    }

    /// Total changed keys, listed or truncated.
    pub fn total(&self) -> usize {
        self.added
            .saturating_add(self.removed)
            .saturating_add(self.changed)
    }

    /// Nothing actually changed — the shell's own save, or
    /// a formatting-only edit. Apply silently.
    pub fn is_empty(&self) -> bool {
        self.total() == 0
    }

    pub fn needs_restart(&self) -> bool {
        self.restart_count > 0
    }

    pub fn live_changes(&self) -> impl Iterator<Item = &ReloadChange> {
        self.changes.iter().filter(|c| c.apply == ReloadApply::Live)
    }

    pub fn restart_changes(&self) -> impl Iterator<Item = &ReloadChange> {
        self.changes
            .iter()
            .filter(|c| c.apply == ReloadApply::RestartRequired)
    }

    /// One-line, value-free summary for a toast or log,
    /// e.g. `3 settings changed (2 apply now, 1 needs a
    /// restart) in personalization, shell`.
    pub fn summary(&self) -> String {
        if self.is_empty() {
            return "No settings changed".to_string();
        }
        let noun = if self.total() == 1 {
            "setting"
        } else {
            "settings"
        };
        let mut out = format!(
            "{} {noun} changed ({} apply now, {} need{} a restart)",
            self.total(),
            self.live_count,
            self.restart_count,
            if self.restart_count == 1 { "s" } else { "" }
        );
        if !self.sections.is_empty() {
            let shown: Vec<&str> = self.sections.iter().take(4).map(String::as_str).collect();
            out.push_str(" in ");
            out.push_str(&shown.join(", "));
            let extra = self.sections.len().saturating_sub(shown.len());
            if extra > 0 {
                out.push_str(&format!(" and {extra} more"));
            }
        }
        out
    }
}

/// First dotted segment of a flattened key, honouring the
/// `\.` / `\\` escaping `flatten` emits.
fn top_level_section(key: &str) -> String {
    let mut out = String::new();
    let mut chars = key.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next) => out.push(next),
                None => out.push('\\'),
            },
            '.' => break,
            other => out.push(other),
        }
    }
    out
}

// ---------------------------------------------------------- document digest

/// Most sections a [`ConfigDigest`] lists individually.
/// Totals stay exact past the cap; only the listing
/// truncates, so a generated document cannot flood a
/// support report or settings page.
pub const MAX_DIGEST_SECTIONS: usize = 64;
/// Longest section name a digest echoes, characters.
pub const MAX_DIGEST_SECTION_CHARS: usize = 64;

/// Per-section shape of a settings document: how many keys
/// and of what kinds. Values are never carried.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SectionDigest {
    /// Top-level section name, cleaned for display
    /// (control/spoof characters stripped, capped).
    pub section: String,
    pub keys: usize,
    pub strings: usize,
    pub numbers: usize,
    pub bools: usize,
    pub arrays: usize,
    /// Inline tables / nested tables flattened as leaves.
    pub tables: usize,
}

/// Value-free shape of a whole settings document, for the
/// settings "about this file" view and for comparing two
/// machines' documents in a support report without sharing
/// any setting values.
///
/// `structure_hash` covers only flattened key names and
/// value *kinds* — deliberately not values, whose hash
/// would let a reader guess low-entropy secrets offline.
/// Two documents with the same keys and kinds hash equal
/// even when every value differs; that is the point, and
/// the summary says "structure" so nobody mistakes it for
/// a content fingerprint. Use [`ReloadPlan`] to see what
/// actually changed between two documents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigDigest {
    pub total_keys: usize,
    pub strings: usize,
    pub numbers: usize,
    pub bools: usize,
    pub arrays: usize,
    pub tables: usize,
    /// Deepest flattened key, in segments (1 = top-level
    /// key with no section).
    pub max_key_depth: usize,
    /// Sections listed, largest first (ties by name),
    /// capped at [`MAX_DIGEST_SECTIONS`].
    pub sections: Vec<SectionDigest>,
    /// Distinct sections counted but not listed.
    pub truncated_sections: usize,
    /// FNV-1a over sorted `key + kind` pairs. Structure
    /// only; see the type docs.
    pub structure_hash: u64,
}

impl ConfigDigest {
    /// Digest one document. Pure and deterministic.
    pub fn of(config: &Config) -> ConfigDigest {
        use foundation::ConfigValue;
        let mut flat = config.flatten();
        flat.sort_by(|a, b| a.0.cmp(&b.0));
        let mut digest = ConfigDigest {
            structure_hash: fnv1a(b"crabby-config-structure-v1"),
            ..ConfigDigest::default()
        };
        let mut by_section: std::collections::BTreeMap<String, SectionDigest> =
            std::collections::BTreeMap::new();
        for (key, value) in &flat {
            digest.total_keys += 1;
            let kind: u8 = match value {
                ConfigValue::String(_) => {
                    digest.strings += 1;
                    b's'
                }
                ConfigValue::Integer(_) | ConfigValue::Float(_) => {
                    digest.numbers += 1;
                    b'n'
                }
                ConfigValue::Bool(_) => {
                    digest.bools += 1;
                    b'b'
                }
                ConfigValue::Array(_) => {
                    digest.arrays += 1;
                    b'a'
                }
                ConfigValue::Table(_) => {
                    digest.tables += 1;
                    b't'
                }
            };
            digest.max_key_depth = digest.max_key_depth.max(key_depth(key));
            // Hash key + kind only, never the value.
            let mut h = digest.structure_hash;
            for byte in key.bytes().chain([0xff, kind, 0xfe]) {
                h ^= u64::from(byte);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            digest.structure_hash = h;
            let section =
                by_section
                    .entry(top_level_section(key))
                    .or_insert_with(|| SectionDigest {
                        section: clean_digest_section(&top_level_section(key)),
                        ..SectionDigest::default()
                    });
            section.keys += 1;
            match kind {
                b's' => section.strings += 1,
                b'n' => section.numbers += 1,
                b'b' => section.bools += 1,
                b'a' => section.arrays += 1,
                _ => section.tables += 1,
            }
        }
        let mut sections: Vec<SectionDigest> = by_section.into_values().collect();
        sections.sort_by(|a, b| b.keys.cmp(&a.keys).then_with(|| a.section.cmp(&b.section)));
        digest.truncated_sections = sections.len().saturating_sub(MAX_DIGEST_SECTIONS);
        sections.truncate(MAX_DIGEST_SECTIONS);
        digest.sections = sections;
        digest
    }

    /// Whether two documents have identical structure
    /// (same keys and kinds), regardless of values.
    pub fn same_structure(&self, other: &ConfigDigest) -> bool {
        self.structure_hash == other.structure_hash && self.total_keys == other.total_keys
    }

    /// One-line, value-free summary, e.g. `42 settings in
    /// 5 sections (largest: shell, 18 keys), structure
    /// 9f3c…`. The hash prefix is for eyeball comparison;
    /// use [`ConfigDigest::same_structure`] to decide.
    pub fn summary(&self) -> String {
        if self.total_keys == 0 {
            return "No settings".to_string();
        }
        let noun = if self.total_keys == 1 {
            "setting"
        } else {
            "settings"
        };
        let distinct = self.sections.len() + self.truncated_sections;
        let mut out = format!("{} {noun} in {distinct} sections", self.total_keys);
        if let Some(largest) = self.sections.first() {
            out.push_str(&format!(
                " (largest: {}, {} keys)",
                largest.section, largest.keys
            ));
        }
        out.push_str(&format!(", structure {:08x}", self.structure_hash as u32));
        out
    }
}

/// Segments in a flattened key, honouring `\.` escaping.
fn key_depth(key: &str) -> usize {
    let mut depth = 1usize;
    let mut chars = key.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let _ = chars.next();
            }
            '.' => depth = depth.saturating_add(1),
            _ => {}
        }
    }
    depth
}

/// Section name safe to echo: control and bidi/format
/// spoof characters stripped, capped, never empty.
fn clean_digest_section(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}'
                        | '\u{feff}'
                )
        })
        .take(MAX_DIGEST_SECTION_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "(unnamed)".to_string()
    } else {
        cleaned.to_string()
    }
}

#[cfg(test)]
mod config_digest_tests {
    use super::*;

    fn cfg(text: &str) -> Config {
        Config::parse(text).unwrap()
    }

    #[test]
    fn digest_counts_kinds_sections_and_depth() {
        let doc = cfg(
            "top = 1\n[personalization]\ntheme = \"dark\"\nscale = 1.5\n\
             [shell.bar]\nheight = 40\npinned = [\"a\", \"b\"]\nvisible = true\n",
        );
        let d = ConfigDigest::of(&doc);
        assert_eq!(d.total_keys, 6);
        assert_eq!((d.strings, d.numbers, d.bools, d.arrays), (1, 3, 1, 1));
        assert_eq!(d.max_key_depth, 3, "shell.bar.height");
        // Largest section first; ties broken by name.
        assert_eq!(d.sections[0].section, "shell");
        assert_eq!(d.sections[0].keys, 3);
        assert_eq!(d.sections[1].section, "personalization");
        assert_eq!(d.truncated_sections, 0);
        assert!(
            d.summary().starts_with("6 settings in 3 sections"),
            "{}",
            d.summary()
        );
        // Empty document digests cleanly.
        let empty = ConfigDigest::of(&cfg(""));
        assert_eq!(empty.total_keys, 0);
        assert_eq!(empty.summary(), "No settings");
    }

    #[test]
    fn digest_is_value_free_and_structure_only() {
        let a = cfg("[account]\nname = \"alice\"\nlevel = 1\n");
        let b = cfg("[account]\nname = \"a-much-longer-secret-value\"\nlevel = 99\n");
        let (da, db) = (ConfigDigest::of(&a), ConfigDigest::of(&b));
        // Same keys/kinds: same structure, and no value text
        // anywhere in the digest or its summary.
        assert!(da.same_structure(&db));
        assert!(!format!("{da:?}").contains("alice"));
        assert!(!db.summary().contains("secret"));
        // A kind change or an extra key changes structure.
        let c = cfg("[account]\nname = \"alice\"\nlevel = \"one\"\n");
        assert!(!da.same_structure(&ConfigDigest::of(&c)));
        let e = cfg("[account]\nname = \"alice\"\nlevel = 1\nextra = true\n");
        assert!(!da.same_structure(&ConfigDigest::of(&e)));
    }

    #[test]
    fn digest_listing_caps_but_totals_stay_exact() {
        let mut text = String::new();
        for i in 0..(MAX_DIGEST_SECTIONS + 10) {
            text.push_str(&format!("[s{i:03}]\nk = {i}\n"));
        }
        let d = ConfigDigest::of(&cfg(&text));
        assert_eq!(d.total_keys, MAX_DIGEST_SECTIONS + 10);
        assert_eq!(d.sections.len(), MAX_DIGEST_SECTIONS);
        assert_eq!(d.truncated_sections, 10);
        // Hostile section names are cleaned before echoing
        // (the parser itself refuses such a section name,
        // so exercise the cleaner directly).
        assert_eq!(clean_digest_section("bad\u{202e}name\n"), "badname");
        assert_eq!(clean_digest_section("\u{202e}"), "(unnamed)");
        assert_eq!(
            clean_digest_section(&"x".repeat(200)).chars().count(),
            MAX_DIGEST_SECTION_CHARS
        );
    }
}

#[cfg(test)]
mod reload_plan_tests {
    use super::*;

    fn cfg(text: &str) -> Config {
        Config::parse(text).unwrap()
    }

    #[test]
    fn plan_classifies_added_removed_changed_and_restart() {
        let old = cfg("[personalization]\ntheme = \"dark\"\ndensity = \"cozy\"\n\
             [shell.startup]\nmode = \"fast\"\n[shell]\nbar = \"top\"\n");
        let new = cfg("[personalization]\ntheme = \"light\"\naccent = \"blue\"\n\
             [shell.startup]\nmode = \"safe\"\n[shell]\nbar = \"top\"\n");
        let plan = ReloadPlan::between(&old, &new, &["shell.startup"]);
        assert_eq!((plan.added, plan.removed, plan.changed), (1, 1, 2));
        assert_eq!((plan.live_count, plan.restart_count), (3, 1));
        assert!(plan.needs_restart());
        assert_eq!(plan.sections, vec!["personalization", "shell"]);
        let restart: Vec<&str> = plan.restart_changes().map(|c| c.key.as_str()).collect();
        assert_eq!(restart, vec!["shell.startup.mode"]);
        assert_eq!(plan.live_changes().count(), 3);
        // Sorted by key, deterministic.
        let keys: Vec<&str> = plan.changes.iter().map(|c| c.key.as_str()).collect();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(keys, sorted);
        assert_eq!(
            plan.summary(),
            "4 settings changed (3 apply now, 1 needs a restart) in personalization, shell"
        );
    }

    #[test]
    fn own_save_and_prefix_boundary() {
        let doc = cfg("[shellx]\ntheme = \"dark\"\n[shell]\nbar = \"top\"\n");
        // Identical document: empty plan, silent apply.
        let plan = ReloadPlan::between(&doc, &doc, &["shell"]);
        assert!(plan.is_empty());
        assert_eq!(plan.summary(), "No settings changed");
        // `shell` prefix must not match the `shellx` section.
        let new = cfg("[shellx]\ntheme = \"light\"\n[shell]\nbar = \"bottom\"\n");
        let plan = ReloadPlan::between(&doc, &new, &["shell", ""]);
        assert_eq!(plan.restart_count, 1);
        assert_eq!(plan.restart_changes().next().unwrap().key, "shell.bar");
        // Corrupt/Deleted events have no plan.
        assert!(ReloadPlan::for_reload(&doc, &ConfigReload::Deleted, &[]).is_none());
        assert!(
            ReloadPlan::for_reload(&doc, &ConfigReload::Corrupt { detail: "x".into() }, &[])
                .is_none()
        );
        assert!(ReloadPlan::for_reload(&doc, &ConfigReload::Changed(new), &[]).is_some());
    }

    #[test]
    fn plan_listing_caps_but_counts_stay_exact() {
        let mut text = String::from("[bulk]\n");
        for i in 0..300 {
            text.push_str(&format!("k{i} = {i}\n"));
        }
        let plan = ReloadPlan::between(&cfg(""), &cfg(&text), &[]);
        assert_eq!(plan.total(), 300);
        assert_eq!(plan.added, 300);
        assert_eq!(plan.changes.len(), MAX_RELOAD_PLAN_ENTRIES);
        assert_eq!(plan.truncated, 300 - MAX_RELOAD_PLAN_ENTRIES);
        assert_eq!(plan.sections, vec!["bulk"]);
        // Excess restart prefixes are bounded, not scanned.
        let many: Vec<&str> = vec!["bulk"; MAX_RESTART_PREFIXES + 50];
        let plan = ReloadPlan::between(&cfg(""), &cfg(&text), &many);
        assert_eq!(plan.restart_count, 300);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_clock_step_back_does_not_wedge_debounce() {
        let path = temp_path("clockback");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        // Arm the debounce at a far-future clock reading, then
        // the loop clock steps back (restart / correction).
        assert!(w.poll(1_000_000, false).is_none());
        assert!(w.poll(2_000, false).is_none());
        match w.poll(2_000 + CONFIG_DEBOUNCE_MS, false) {
            Some(ConfigReload::Changed(cfg)) => {
                assert_eq!(cfg.get_string("personalization.theme"), Some("light"));
            }
            other => panic!("expected Changed after clock step back, got {other:?}"),
        }
    }
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-config-watch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("settings.toml")
    }

    fn poll_until(w: &mut ConfigWatcher, start: u64) -> Option<ConfigReload> {
        // First poll arms the debounce, second (past it) fires.
        let _ = w.poll(start, false);
        w.poll(start + CONFIG_DEBOUNCE_MS + 1, false)
    }

    #[test]
    fn external_edit_reloads_after_debounce() {
        let path = temp_path("edit");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        // Baseline: no event.
        assert!(w.poll(1_000, false).is_none());
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        // Inside the debounce window: nothing yet.
        assert!(w.poll(2_000, false).is_none());
        assert!(w.poll(2_000 + CONFIG_DEBOUNCE_MS - 1, false).is_none());
        match w.poll(2_000 + CONFIG_DEBOUNCE_MS, false) {
            Some(ConfigReload::Changed(cfg)) => {
                assert_eq!(cfg.get_string("personalization.theme"), Some("light"));
            }
            other => panic!("expected Changed, got {other:?}"),
        }
        // Consumed: no repeat event for the same content.
        assert!(w.poll(9_000, false).is_none());
        // A touch with identical content is not a reload.
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        assert!(poll_until(&mut w, 10_000).is_none());
    }

    #[test]
    fn half_written_file_is_never_parsed() {
        let path = temp_path("half");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        // Editor truncates, then writes the real content
        // inside the debounce window.
        std::fs::write(&path, "").unwrap();
        assert!(w.poll(1_000, false).is_none());
        std::fs::write(&path, "[personalization]\ntheme = \"glass\"\n").unwrap();
        assert!(w.poll(1_100, false).is_none());
        match w.poll(1_100 + CONFIG_DEBOUNCE_MS, false) {
            Some(ConfigReload::Changed(cfg)) => {
                assert_eq!(cfg.get_string("personalization.theme"), Some("glass"));
            }
            other => panic!("expected Changed(glass), got {other:?}"),
        }
    }

    #[test]
    fn corrupt_reported_once_then_fix_reloads() {
        let path = temp_path("corrupt");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        std::fs::write(&path, "this is [not toml").unwrap();
        match poll_until(&mut w, 1_000) {
            Some(ConfigReload::Corrupt { detail }) => {
                assert!(detail.contains("keeping current settings"), "{detail}");
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
        // Same corrupt content does not re-report.
        assert!(poll_until(&mut w, 5_000).is_none());
        // Fixing the file reloads.
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        assert!(matches!(
            poll_until(&mut w, 9_000),
            Some(ConfigReload::Changed(_))
        ));
    }

    #[test]
    fn deleted_is_reported_once_and_recreate_reloads() {
        let path = temp_path("deleted");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            poll_until(&mut w, 1_000),
            Some(ConfigReload::Deleted)
        ));
        assert!(poll_until(&mut w, 5_000).is_none());
        // Recreated with the identical content: still a
        // reload (the shell kept live state meanwhile).
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        assert!(matches!(
            poll_until(&mut w, 9_000),
            Some(ConfigReload::Changed(_))
        ));
    }

    #[test]
    fn deferred_change_waits_for_dialog() {
        let path = temp_path("defer");
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        std::fs::write(&path, "[personalization]\ntheme = \"light\"\n").unwrap();
        assert!(w.poll(1_000, true).is_none());
        // Past debounce but deferred: still held.
        assert!(w.poll(1_000 + CONFIG_DEBOUNCE_MS + 500, true).is_none());
        // Dialog closed: applies immediately, no new debounce.
        assert!(matches!(
            w.poll(1_000 + CONFIG_DEBOUNCE_MS + 600, false),
            Some(ConfigReload::Changed(_))
        ));
    }

    #[test]
    fn created_file_and_note_current() {
        let path = temp_path("created");
        let mut w = ConfigWatcher::new(path.clone());
        assert!(w.poll(1_000, false).is_none());
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        assert!(matches!(
            poll_until(&mut w, 2_000),
            Some(ConfigReload::Changed(_))
        ));
        // Own whole-document write adopted via note_current
        // produces no event.
        std::fs::write(&path, "[personalization]\ntheme = \"glass\"\n").unwrap();
        w.note_current();
        assert!(poll_until(&mut w, 9_000).is_none());
    }
}

#[cfg(test)]
mod proof3_tests {
    use super::*;
    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-config-watch-p3-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("settings.toml")
    }
    fn poll_until(w: &mut ConfigWatcher, start: u64) -> Option<ConfigReload> {
        let _ = w.poll(start, false);
        w.poll(start + CONFIG_DEBOUNCE_MS + 1, false)
    }
    #[test]
    fn fifo_and_directory_are_corrupt_never_deleted_or_hang() {
        // Directory in place of the settings file.
        let path = temp_path("dir-as-file");
        std::fs::create_dir_all(&path).unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        // Baseline is unreadable; replacing with a real file reloads.
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::write(&path, "[personalization]\ntheme = \"dark\"\n").unwrap();
        assert!(matches!(
            poll_until(&mut w, 1_000),
            Some(ConfigReload::Changed(_))
        ));
        // Now replace the file with a directory: Corrupt, not Deleted.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(&path).unwrap();
        match poll_until(&mut w, 5_000) {
            Some(ConfigReload::Corrupt { .. }) => {}
            other => panic!("expected Corrupt for directory, got {other:?}"),
        }
        #[cfg(unix)]
        {
            // FIFO: snapshot must return promptly, not block on open.
            let fifo = temp_path("fifo");
            let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc_mkfifo(c.as_ptr()) }, 0);
            let mut w = ConfigWatcher::new(fifo.clone());
            match poll_until(&mut w, 9_000) {
                None | Some(ConfigReload::Corrupt { .. }) => {}
                other => panic!("expected no Deleted for FIFO, got {other:?}"),
            }
        }
    }
    #[cfg(unix)]
    unsafe fn libc_mkfifo(path: *const std::os::raw::c_char) -> i32 {
        extern "C" {
            fn mkfifo(path: *const std::os::raw::c_char, mode: u32) -> i32;
        }
        unsafe { mkfifo(path, 0o644) }
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_config_same_len_oversized_replacement_recorrupts() {
        let dir = std::env::temp_dir().join(format!("crabby-proof20-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("settings.toml");
        std::fs::write(&path, "x = 1\n").unwrap();
        let mut w = ConfigWatcher::new(path.clone());
        let big = (MAX_CONFIG_BYTES as usize) + 10;
        std::fs::write(&path, vec![b'a'; big]).unwrap();
        assert!(w.poll(0, false).is_none());
        assert!(matches!(
            w.poll(1_000, false),
            Some(ConfigReload::Corrupt { .. })
        ));
        std::fs::write(&path, vec![b'b'; big]).unwrap();
        assert!(w.poll(2_000, false).is_none());
        let second = w.poll(3_000, false);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(second, Some(ConfigReload::Corrupt { .. })),
            "same-length distinct oversized content never re-reported"
        );
    }
}

#[cfg(test)]
mod path_echo_pin_tests {
    use super::*;
    use std::path::PathBuf;

    fn hostile_path() -> PathBuf {
        PathBuf::from(format!("/tmp/\n\u{1b}{}", "x".repeat(100_000)))
    }

    fn assert_bounded_row(row: &str) {
        assert!(row.len() < 600, "row grew to {} bytes", row.len());
        assert!(row.contains('…'), "missing truncation marker: {row}");
        assert!(!row.contains('\u{1b}'), "raw ESC in row: {row:?}");
        assert!(!row.contains('\n'), "raw LF in row: {row:?}");
    }

    #[test]
    fn corrupt_detail_bounds_hostile_path() {
        let mut watcher = ConfigWatcher::new(PathBuf::from("/tmp/crabby-config-watch-pin-absent"));
        watcher.path = hostile_path();
        assert!(watcher.poll(0, false).is_none());
        let detail = match watcher.poll(CONFIG_DEBOUNCE_MS + 1, false) {
            Some(ConfigReload::Corrupt { detail }) => detail,
            other => panic!("expected corrupt detail, got {other:?}"),
        };
        assert_bounded_row(&detail);
        // Fresh watcher: /tmp shares the hostile path's
        // Unreadable fingerprint, so reusing the first watcher
        // would (correctly) report no change.
        let mut watcher = ConfigWatcher::new(PathBuf::from("/tmp/crabby-config-watch-pin-absent"));
        watcher.path = PathBuf::from("/tmp");
        assert!(watcher.poll(10_000, false).is_none());
        let detail = match watcher.poll(10_000 + CONFIG_DEBOUNCE_MS + 1, false) {
            Some(ConfigReload::Corrupt { detail }) => detail,
            other => panic!("expected corrupt detail, got {other:?}"),
        };
        assert!(
            detail.starts_with("\"/tmp\" is present but unreadable"),
            "{detail}"
        );
    }
}

// ---------------------------------------------------------- poll planning

/// Slowest poll cadence the planner will ever ask for,
/// however long a corrupt streak runs: a fixed settings
/// file must still be noticed within half a minute.
pub const MAX_CONFIG_POLL_BACKOFF_MS: u64 = 30_000;

/// Most reload events one history digest scans. Longer
/// histories report `truncated` instead of being walked
/// whole on every settings-page render.
pub const MAX_RELOAD_HISTORY_EVENTS: usize = 256;

/// What the shell loop should do about the settings file
/// at this instant, decided purely from injected clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigPollAction {
    /// Poll now: cadence elapsed and nothing defers it.
    PollNow,
    /// Nothing is due yet; sleep the loop normally.
    Wait,
    /// A change is likely ready but a dialog defers it;
    /// keep polling at the base cadence so it applies the
    /// moment the dialog closes.
    DeferredWait,
    /// Repeated corrupt reads: back off so a broken file
    /// is not re-read and re-reported every loop tick.
    BackoffWait,
}

/// Poll decision plus the delay until the next poll is
/// due. All times are the caller's monotonic milliseconds;
/// the planner itself never reads a clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigPollPlan {
    pub action: ConfigPollAction,
    /// Milliseconds until the next poll is due; zero when
    /// the action is [`ConfigPollAction::PollNow`].
    pub next_poll_in_ms: u64,
    /// Cadence in force for this decision (base, or the
    /// backed-off interval during a corrupt streak).
    pub cadence_ms: u64,
    /// A debounced change is pending stability.
    pub change_pending: bool,
}

impl ConfigPollPlan {
    pub fn summary(&self) -> &'static str {
        match self.action {
            ConfigPollAction::PollNow => "poll settings now",
            ConfigPollAction::Wait => "settings poll not due",
            ConfigPollAction::DeferredWait => "settings change deferred by dialog",
            ConfigPollAction::BackoffWait => "settings poll backing off (corrupt file)",
        }
    }
}

/// Backed-off cadence for a corrupt streak: the base poll
/// interval doubled per consecutive corrupt report, capped
/// at [`MAX_CONFIG_POLL_BACKOFF_MS`]. The shift is clamped
/// before it is applied, so a forged streak count cannot
/// overflow or ask for an unbounded sleep.
fn corrupt_backoff_ms(corrupt_streak: u32) -> u64 {
    if corrupt_streak == 0 {
        return CONFIG_POLL_MS;
    }
    let shift = corrupt_streak.saturating_sub(1).min(6);
    CONFIG_POLL_MS
        .saturating_mul(1u64 << shift)
        .min(MAX_CONFIG_POLL_BACKOFF_MS)
}

/// Decide the next settings poll from the loop clock.
///
/// - `last_poll_ms`: when the watcher last polled.
/// - `pending_since_ms`: when the watcher first saw the
///   current unreported fingerprint, if any. A pending
///   change shortens the wait to the debounce horizon so
///   it lands promptly once stable, and a deferred pending
///   change reports [`ConfigPollAction::DeferredWait`]
///   instead of pretending nothing is waiting.
/// - `defer`: a confirmation dialog is open.
/// - `corrupt_streak`: consecutive corrupt reports; two or
///   more back the cadence off (see [`corrupt_backoff_ms`]).
///
/// Clock steps backwards are treated as "due now" rather
/// than wedging the watcher until wall time catches up,
/// mirroring the debounce re-arm in [`ConfigWatcher::poll`].
pub fn plan_config_poll(
    now_ms: u64,
    last_poll_ms: u64,
    pending_since_ms: Option<u64>,
    defer: bool,
    corrupt_streak: u32,
) -> ConfigPollPlan {
    let cadence_ms = corrupt_backoff_ms(corrupt_streak);
    let change_pending = pending_since_ms.is_some();
    if defer && change_pending {
        // The change may already be stable; only the dialog
        // holds it. Re-check at the base cadence so closing
        // the dialog applies it without a backoff delay.
        return ConfigPollPlan {
            action: ConfigPollAction::DeferredWait,
            next_poll_in_ms: CONFIG_POLL_MS,
            cadence_ms: CONFIG_POLL_MS,
            change_pending,
        };
    }
    if now_ms < last_poll_ms {
        return ConfigPollPlan {
            action: ConfigPollAction::PollNow,
            next_poll_in_ms: 0,
            cadence_ms,
            change_pending,
        };
    }
    let since_poll = now_ms.saturating_sub(last_poll_ms);
    // A pending change is due at its debounce horizon even
    // if the plain cadence has not elapsed; whichever
    // deadline is sooner wins, computed saturatingly.
    let mut due_in = cadence_ms.saturating_sub(since_poll);
    if let Some(since) = pending_since_ms {
        let stable_in = since
            .saturating_add(CONFIG_DEBOUNCE_MS)
            .saturating_sub(now_ms);
        due_in = due_in.min(stable_in);
    }
    if due_in == 0 {
        ConfigPollPlan {
            action: ConfigPollAction::PollNow,
            next_poll_in_ms: 0,
            cadence_ms,
            change_pending,
        }
    } else {
        ConfigPollPlan {
            action: if corrupt_streak >= 2 {
                ConfigPollAction::BackoffWait
            } else {
                ConfigPollAction::Wait
            },
            next_poll_in_ms: due_in,
            cadence_ms,
            change_pending,
        }
    }
}

/// Kind of one watcher report, stripped of its payload so
/// a history can be kept and digested without retaining
/// documents or corrupt-detail strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigReloadEventKind {
    Changed,
    Corrupt,
    Deleted,
}

impl From<&ConfigReload> for ConfigReloadEventKind {
    fn from(reload: &ConfigReload) -> Self {
        match reload {
            ConfigReload::Changed(_) => ConfigReloadEventKind::Changed,
            ConfigReload::Corrupt { .. } => ConfigReloadEventKind::Corrupt,
            ConfigReload::Deleted => ConfigReloadEventKind::Deleted,
        }
    }
}

/// Payload-free digest of a reload-event history (oldest
/// first): counts by kind, the current corrupt streak a
/// poll planner should back off on, and flap counts that
/// distinguish an editor fighting the shell from a single
/// honest edit. Counts cover the scanned prefix only;
/// `truncated` flags an unscanned tail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigReloadHistoryDigest {
    pub scanned: usize,
    pub truncated: bool,
    pub changed: usize,
    pub corrupt: usize,
    pub deleted: usize,
    /// Corrupt reports since the last non-corrupt report.
    pub corrupt_streak: usize,
    pub longest_corrupt_streak: usize,
    /// Changed immediately after corrupt/deleted: the file
    /// recovered (or was recreated) after being unusable.
    pub recoveries: usize,
    /// Deleted immediately after changed/corrupt, or the
    /// reverse, in quick succession: something is cycling
    /// the file rather than editing it.
    pub delete_flaps: usize,
    pub last: Option<ConfigReloadEventKind>,
}

impl ConfigReloadHistoryDigest {
    /// Whether the history looks like a file being fought
    /// over rather than edited: repeated corruption or
    /// delete/recreate cycling.
    pub fn looks_contended(&self) -> bool {
        self.longest_corrupt_streak >= 3 || self.delete_flaps >= 3
    }

    pub fn summary(&self) -> String {
        format!(
            "{} reloads ({} changed, {} corrupt, {} deleted){}",
            self.scanned,
            self.changed,
            self.corrupt,
            self.deleted,
            if self.truncated {
                ", more unscanned"
            } else {
                ""
            }
        )
    }
}

/// Digest a reload history in one bounded pass. Only the
/// first [`MAX_RELOAD_HISTORY_EVENTS`] events are scanned,
/// so a flood history costs the cap, not its length; the
/// streak/flap state is O(1) regardless of input size.
pub fn config_reload_history_digest(events: &[ConfigReloadEventKind]) -> ConfigReloadHistoryDigest {
    use ConfigReloadEventKind::{Changed, Corrupt, Deleted};
    let mut digest = ConfigReloadHistoryDigest {
        truncated: events.len() > MAX_RELOAD_HISTORY_EVENTS,
        ..ConfigReloadHistoryDigest::default()
    };
    let mut previous: Option<ConfigReloadEventKind> = None;
    for &event in events.iter().take(MAX_RELOAD_HISTORY_EVENTS) {
        digest.scanned += 1;
        match event {
            Changed => {
                digest.changed += 1;
                if matches!(previous, Some(Corrupt | Deleted)) {
                    digest.recoveries += 1;
                }
                digest.corrupt_streak = 0;
            }
            Corrupt => {
                digest.corrupt += 1;
                digest.corrupt_streak += 1;
                digest.longest_corrupt_streak =
                    digest.longest_corrupt_streak.max(digest.corrupt_streak);
            }
            Deleted => {
                digest.deleted += 1;
                digest.corrupt_streak = 0;
            }
        }
        // A delete flap is a delete landing right after any
        // other report, or a report right after a delete
        // that was itself preceded by activity — counted
        // once per delete/recreate cycle edge.
        if event == Deleted && previous.is_some() {
            digest.delete_flaps += 1;
        }
        previous = Some(event);
        digest.last = Some(event);
    }
    digest
}

#[cfg(test)]
mod config_poll_history_tests {
    use super::ConfigReloadEventKind::{Changed, Corrupt, Deleted};
    use super::*;

    #[test]
    fn poll_plan_cadence_and_pending_horizon() {
        // Fresh poll: wait the base cadence.
        let plan = plan_config_poll(1_000, 1_000, None, false, 0);
        assert_eq!(plan.action, ConfigPollAction::Wait);
        assert_eq!(plan.next_poll_in_ms, CONFIG_POLL_MS);
        // Cadence elapsed: poll now.
        let plan = plan_config_poll(1_000 + CONFIG_POLL_MS, 1_000, None, false, 0);
        assert_eq!(plan.action, ConfigPollAction::PollNow);
        assert_eq!(plan.next_poll_in_ms, 0);
        // Pending change pulls the deadline in to its
        // debounce horizon, sooner than the plain cadence.
        let plan = plan_config_poll(1_100, 1_000, Some(1_000), false, 0);
        assert!(plan.change_pending);
        assert_eq!(plan.next_poll_in_ms, CONFIG_DEBOUNCE_MS - 100);
        // Pending and stable: due even inside the cadence.
        let plan = plan_config_poll(1_000 + CONFIG_DEBOUNCE_MS, 1_000, Some(1_000), false, 0);
        assert_eq!(plan.action, ConfigPollAction::PollNow);
        // Clock stepped backwards: due, never wedged.
        assert_eq!(
            plan_config_poll(500, 1_000, None, false, 0).action,
            ConfigPollAction::PollNow
        );
    }

    #[test]
    fn poll_plan_defer_and_corrupt_backoff() {
        // Deferred pending change waits at base cadence.
        let plan = plan_config_poll(5_000, 0, Some(4_000), true, 0);
        assert_eq!(plan.action, ConfigPollAction::DeferredWait);
        assert_eq!(plan.next_poll_in_ms, CONFIG_POLL_MS);
        assert!(plan.summary().contains("deferred"));
        // One corrupt report does not back off; a streak
        // doubles the cadence, capped, however forged.
        assert_eq!(
            plan_config_poll(0, 0, None, false, 1).cadence_ms,
            CONFIG_POLL_MS
        );
        let plan = plan_config_poll(0, 0, None, false, 3);
        assert_eq!(plan.action, ConfigPollAction::BackoffWait);
        assert_eq!(plan.cadence_ms, CONFIG_POLL_MS * 4);
        let plan = plan_config_poll(0, 0, None, false, u32::MAX);
        assert_eq!(plan.cadence_ms, MAX_CONFIG_POLL_BACKOFF_MS);
        assert_eq!(plan.next_poll_in_ms, MAX_CONFIG_POLL_BACKOFF_MS);
    }

    #[test]
    fn reload_history_counts_streaks_and_recovery() {
        let events = [
            Changed, Corrupt, Corrupt, Corrupt, Changed, Deleted, Changed,
        ];
        let digest = config_reload_history_digest(&events);
        assert_eq!(digest.scanned, 7);
        assert_eq!((digest.changed, digest.corrupt, digest.deleted), (3, 3, 1));
        assert_eq!(digest.longest_corrupt_streak, 3);
        assert_eq!(digest.corrupt_streak, 0);
        assert_eq!(digest.recoveries, 2);
        assert_eq!(digest.delete_flaps, 1);
        assert_eq!(digest.last, Some(Changed));
        assert!(digest.looks_contended());
        assert!(digest.summary().contains("7 reloads"));
        // Kind projection drops payloads, keeps the kind.
        assert_eq!(ConfigReloadEventKind::from(&ConfigReload::Deleted), Deleted);
        assert_eq!(
            ConfigReloadEventKind::from(&ConfigReload::Corrupt {
                detail: "secret-ish detail".into()
            }),
            Corrupt
        );
    }

    #[test]
    fn reload_history_flood_is_bounded() {
        let events = vec![Corrupt; 100_000];
        let digest = config_reload_history_digest(&events);
        assert_eq!(digest.scanned, MAX_RELOAD_HISTORY_EVENTS);
        assert!(digest.truncated);
        assert_eq!(digest.corrupt_streak, MAX_RELOAD_HISTORY_EVENTS);
        assert!(digest.summary().contains("more unscanned"));
        let empty = config_reload_history_digest(&[]);
        assert_eq!(empty.scanned, 0);
        assert_eq!(empty.last, None);
        assert!(!empty.looks_contended());
    }
}
