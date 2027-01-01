//! Explorer "Send to" service: send a selection to a shortcut
//! on the Desktop, a copy in Documents / a removable drive / a
//! custom folder, a compressed (ZIP) folder, or a mail
//! recipient as an `.eml` draft with attachments.
//!
//! Shape mirrors the other Explorer services: a pure planner
//! ([`plan_send_to`]) validates the selection and destination
//! and resolves collision-unique output names up front, then
//! [`execute_send_to`] performs the work and returns a per-item
//! report. Nothing is ever overwritten: outputs that appear
//! between plan and execute are re-uniquified at write time
//! (shortcut `UniqueName`, copy `Rename`, `create_new` loops
//! for the single-file outputs).
//!
//! Honest limits: the mail destination writes an RFC 5322
//! `.eml` draft (`X-Unsent: 1`, MIME multipart with base64
//! attachments) into the destination folder; opening it in a
//! mail client is the host's job, and no mail is sent here.
//! Folders cannot be mail attachments (compress first), and
//! total attachment size is capped at
//! [`MAIL_DRAFT_MAX_BYTES`]. Custom destinations are a small
//! line-oriented store ([`CustomDestinations`]) the host
//! persists; entries are validated on add and re-checked at
//! plan time, so a drive that vanished refuses by name instead
//! of writing somewhere unexpected.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use crate::archive::ZipStreamWriter;
use crate::links::{
    lexical_absolute, suggested_link_name, write_shortcut_file, LinkConflict, ShortcutFile,
};
use crate::ops::{copy_path_report, ConflictPolicy};

/// Most sources one Send-to operation accepts. The GUI
/// selection and the agent verb both stay far below this; the
/// cap exists so a hostile caller cannot turn one request into
/// unbounded work.
pub const MAX_SEND_TO_SOURCES: usize = 4096;
/// Most entries (files + folders) one compressed-folder walk
/// will add. Planning refuses past this instead of producing a
/// silently partial archive.
pub const MAX_SEND_TO_TREE_ENTRIES: usize = 200_000;
/// Attachment budget for a mail draft (25 MiB), matching the
/// common provider limit; the draft itself is a bit larger
/// after base64.
pub const MAIL_DRAFT_MAX_BYTES: u64 = 25 * 1024 * 1024;
/// Most custom destinations the store keeps.
pub const MAX_CUSTOM_DESTINATIONS: usize = 32;
/// Store file size cap on load (paths are short; anything
/// bigger is not our file).
const MAX_STORE_BYTES: u64 = 256 * 1024;

/// What a Send-to destination does with the selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendToKind {
    /// One shortcut file per source in the destination folder
    /// (`.lnk` on Windows, `.desktop` elsewhere).
    Shortcut,
    /// Copy each source into the destination folder.
    Copy,
    /// One ZIP archive of the whole selection in the
    /// destination folder.
    Compressed,
    /// One `.eml` draft with the sources as attachments in
    /// the destination folder. Files only.
    MailDraft,
}

impl SendToKind {
    /// Stable machine tag (`shortcut|copy|compressed|mail_draft`).
    pub fn tag(self) -> &'static str {
        match self {
            SendToKind::Shortcut => "shortcut",
            SendToKind::Copy => "copy",
            SendToKind::Compressed => "compressed",
            SendToKind::MailDraft => "mail_draft",
        }
    }

    pub fn from_tag(tag: &str) -> Option<SendToKind> {
        match tag {
            "shortcut" => Some(SendToKind::Shortcut),
            "copy" => Some(SendToKind::Copy),
            "compressed" => Some(SendToKind::Compressed),
            "mail_draft" => Some(SendToKind::MailDraft),
            _ => None,
        }
    }

    /// Short human label for menus and reports.
    pub fn label(self) -> &'static str {
        match self {
            SendToKind::Shortcut => "Shortcut",
            SendToKind::Copy => "Copy",
            SendToKind::Compressed => "Compressed folder",
            SendToKind::MailDraft => "Mail recipient",
        }
    }
}

/// One destination the user can pick: what happens, where the
/// output lands, and the label the host shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendToDestination {
    pub kind: SendToKind,
    pub dir: PathBuf,
    pub label: String,
}

/// Why a Send-to plan was refused. Typed so hosts can localize
/// or branch without parsing prose; `Display` is the fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendToRefusal {
    EmptySelection,
    TooManySources {
        count: usize,
        cap: usize,
    },
    MissingSource(PathBuf),
    MissingDestination(PathBuf),
    DestinationNotDirectory(PathBuf),
    /// Destination folder is a source folder or inside one:
    /// copying/compressing would recurse into its own output.
    DestinationInsideSource {
        source: PathBuf,
        dest: PathBuf,
    },
    /// A source has no file name to derive an output from
    /// (filesystem root, `..`).
    SourceHasNoName(PathBuf),
    MailDraftFolder(PathBuf),
    MailDraftTooLarge {
        bytes: u64,
        cap: u64,
    },
    TreeTooLarge {
        entries: usize,
        cap: usize,
    },
    CustomStoreFull {
        cap: usize,
    },
    CustomDestinationInvalid {
        path: PathBuf,
        reason: String,
    },
}

impl std::fmt::Display for SendToRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendToRefusal::EmptySelection => write!(f, "nothing selected to send"),
            SendToRefusal::TooManySources { count, cap } => {
                write!(f, "{count} items selected, over the {cap} item limit")
            }
            SendToRefusal::MissingSource(path) => {
                write!(f, "source no longer exists: {}", path.display())
            }
            SendToRefusal::MissingDestination(path) => {
                write!(f, "destination folder no longer exists: {}", path.display())
            }
            SendToRefusal::DestinationNotDirectory(path) => {
                write!(f, "destination is not a folder: {}", path.display())
            }
            SendToRefusal::DestinationInsideSource { source, dest } => write!(
                f,
                "destination {} is inside the source folder {}",
                dest.display(),
                source.display()
            ),
            SendToRefusal::SourceHasNoName(path) => {
                write!(f, "cannot send this item: {}", path.display())
            }
            SendToRefusal::MailDraftFolder(path) => write!(
                f,
                "folders cannot be mail attachments; compress first: {}",
                path.display()
            ),
            SendToRefusal::MailDraftTooLarge { bytes, cap } => write!(
                f,
                "attachments total {bytes} bytes, over the {cap} byte mail limit"
            ),
            SendToRefusal::TreeTooLarge { entries, cap } => write!(
                f,
                "selection contains over {cap} entries ({entries} seen); send it in parts"
            ),
            SendToRefusal::CustomStoreFull { cap } => {
                write!(f, "custom destination list is full ({cap} folders)")
            }
            SendToRefusal::CustomDestinationInvalid { path, reason } => {
                write!(f, "invalid destination {}: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for SendToRefusal {}

/// A validated Send-to operation with collision-unique planned
/// outputs. `outputs` has one entry per source for
/// shortcut/copy, and exactly one entry for compressed/mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendToPlan {
    pub kind: SendToKind,
    pub dest_dir: PathBuf,
    pub sources: Vec<PathBuf>,
    pub outputs: Vec<PathBuf>,
    /// Source bytes the operation will read. Exact for mail;
    /// walked total for compressed; top-level sum for copy
    /// (folder contents are counted by the copy engine in the
    /// report); zero for shortcuts.
    pub total_bytes: u64,
}

/// Outcome for one source (or the single combined output).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendToItemReport {
    pub source: Option<PathBuf>,
    pub output: Option<PathBuf>,
    pub ok: bool,
    pub detail: String,
    pub bytes: u64,
}

/// Per-item outcome of [`execute_send_to`]. Partial success is
/// normal (one unreadable file must not lose the rest); the
/// caller decides how to present `failed` items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendToReport {
    pub kind: SendToKind,
    pub dest_dir: PathBuf,
    pub items: Vec<SendToItemReport>,
}

impl SendToReport {
    pub fn succeeded(&self) -> usize {
        self.items.iter().filter(|item| item.ok).count()
    }

    pub fn failed(&self) -> usize {
        self.items.iter().filter(|item| !item.ok).count()
    }

    pub fn is_complete(&self) -> bool {
        self.failed() == 0
    }

    /// Outputs that actually landed (for undo/audit),
    /// deduplicated: a partially successful combined output
    /// (kept archive) still landed, and several sources can
    /// share one combined output path.
    pub fn outputs(&self) -> Vec<PathBuf> {
        let mut outputs: Vec<PathBuf> = Vec::new();
        for item in &self.items {
            if let Some(output) = &item.output {
                if !outputs.contains(output) {
                    outputs.push(output.clone());
                }
            }
        }
        outputs
    }

    pub fn summary(&self) -> String {
        let ok = self.succeeded();
        let failed = self.failed();
        if failed == 0 {
            format!(
                "Sent {ok} item{} to {}",
                if ok == 1 { "" } else { "s" },
                self.dest_dir.display()
            )
        } else {
            format!(
                "Sent {ok} item{} to {}; {failed} failed",
                if ok == 1 { "" } else { "s" },
                self.dest_dir.display()
            )
        }
    }
}

fn source_name(source: &Path) -> Option<String> {
    source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty() && name != "." && name != "..")
}

/// Canonical form for containment comparisons, falling back to
/// lexical absolute when the path cannot be canonicalized
/// (broken symlink source for a shortcut).
fn comparable(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| lexical_absolute(path))
}

/// `name`, `name (1)`, `name (2)`, ... inside `dir`, free both
/// on disk and in `taken` (compared case-insensitively, since
/// Windows/macOS filesystems fold case). The suffix goes
/// before the final extension, matching Explorer.
fn unique_output(dir: &Path, name: &str, taken: &HashSet<String>) -> PathBuf {
    let candidate = dir.join(name);
    if !taken.contains(&name.to_lowercase()) && fs::symlink_metadata(&candidate).is_err() {
        return candidate;
    }
    let path = Path::new(name);
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.to_string());
    let ext = path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    for n in 1.. {
        let candidate_name = format!("{stem} ({n}){ext}");
        let candidate = dir.join(&candidate_name);
        if !taken.contains(&candidate_name.to_lowercase())
            && fs::symlink_metadata(&candidate).is_err()
        {
            return candidate;
        }
    }
    unreachable!("unique name search is unbounded")
}

/// Walk one source tree counting entries and file bytes,
/// without following symlinked directories. Symlinked files
/// count at their target size (their content is what a copy
/// or archive would carry). Returns `(entries, bytes)`;
/// stops early once `entries` passes `cap`.
fn walk_totals(source: &Path, cap: usize) -> (usize, u64) {
    let mut entries = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![source.to_path_buf()];
    while let Some(path) = stack.pop() {
        entries += 1;
        if entries > cap {
            return (entries, bytes);
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::metadata(&path) {
                if target.is_file() {
                    bytes = bytes.saturating_add(target.len());
                }
            }
        } else if meta.is_dir() {
            if let Ok(read) = fs::read_dir(&path) {
                for item in read.flatten() {
                    stack.push(item.path());
                }
            }
        } else if meta.is_file() {
            bytes = bytes.saturating_add(meta.len());
        }
    }
    (entries, bytes)
}

/// Validate a Send-to operation and resolve its outputs.
/// Nothing is written here.
pub fn plan_send_to(
    sources: &[PathBuf],
    destination: &SendToDestination,
) -> Result<SendToPlan, SendToRefusal> {
    if sources.is_empty() {
        return Err(SendToRefusal::EmptySelection);
    }
    if sources.len() > MAX_SEND_TO_SOURCES {
        return Err(SendToRefusal::TooManySources {
            count: sources.len(),
            cap: MAX_SEND_TO_SOURCES,
        });
    }
    let dest_dir = lexical_absolute(&destination.dir);
    match fs::metadata(&dest_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(SendToRefusal::DestinationNotDirectory(dest_dir)),
        Err(_) => return Err(SendToRefusal::MissingDestination(dest_dir)),
    }

    // Deduplicate the selection, preserving order.
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut unique_sources: Vec<PathBuf> = Vec::new();
    for source in sources {
        let source = lexical_absolute(source);
        if seen.insert(source.clone()) {
            unique_sources.push(source);
        }
    }

    let dest_comparable = comparable(&dest_dir);
    let mut total_bytes = 0u64;
    for source in &unique_sources {
        let Some(_name) = source_name(source) else {
            return Err(SendToRefusal::SourceHasNoName(source.clone()));
        };
        // A shortcut can point at a broken symlink; every other
        // kind needs readable content, so the target must exist.
        let exists = match destination.kind {
            SendToKind::Shortcut => fs::symlink_metadata(source).is_ok(),
            _ => fs::metadata(source).is_ok(),
        };
        if !exists {
            return Err(SendToRefusal::MissingSource(source.clone()));
        }
        let is_dir = fs::metadata(source).map(|m| m.is_dir()).unwrap_or(false);
        if is_dir {
            let source_comparable = comparable(source);
            if dest_comparable == source_comparable
                || dest_comparable.starts_with(&source_comparable)
            {
                return Err(SendToRefusal::DestinationInsideSource {
                    source: source.clone(),
                    dest: dest_dir.clone(),
                });
            }
        }
        match destination.kind {
            SendToKind::Shortcut => {}
            SendToKind::Copy => {
                if let Ok(meta) = fs::metadata(source) {
                    if meta.is_file() {
                        total_bytes = total_bytes.saturating_add(meta.len());
                    }
                }
            }
            SendToKind::Compressed => {
                let (entries, bytes) = walk_totals(source, MAX_SEND_TO_TREE_ENTRIES);
                if entries > MAX_SEND_TO_TREE_ENTRIES {
                    return Err(SendToRefusal::TreeTooLarge {
                        entries,
                        cap: MAX_SEND_TO_TREE_ENTRIES,
                    });
                }
                total_bytes = total_bytes.saturating_add(bytes);
            }
            SendToKind::MailDraft => {
                let meta = fs::metadata(source)
                    .map_err(|_| SendToRefusal::MissingSource(source.clone()))?;
                if meta.is_dir() {
                    return Err(SendToRefusal::MailDraftFolder(source.clone()));
                }
                if !meta.is_file() {
                    return Err(SendToRefusal::MailDraftFolder(source.clone()));
                }
                total_bytes = total_bytes.saturating_add(meta.len());
            }
        }
    }
    if destination.kind == SendToKind::MailDraft && total_bytes > MAIL_DRAFT_MAX_BYTES {
        return Err(SendToRefusal::MailDraftTooLarge {
            bytes: total_bytes,
            cap: MAIL_DRAFT_MAX_BYTES,
        });
    }

    let mut taken: HashSet<String> = HashSet::new();
    let mut outputs: Vec<PathBuf> = Vec::new();
    match destination.kind {
        SendToKind::Shortcut => {
            let ext = if cfg!(windows) { "lnk" } else { "desktop" };
            for source in &unique_sources {
                let name = format!("{}.{ext}", suggested_link_name(source, true));
                let output = unique_output(&dest_dir, &name, &taken);
                if let Some(file_name) = output.file_name() {
                    taken.insert(file_name.to_string_lossy().to_lowercase());
                }
                outputs.push(output);
            }
        }
        SendToKind::Copy => {
            for source in &unique_sources {
                let name = source_name(source).expect("validated above");
                let output = unique_output(&dest_dir, &name, &taken);
                if let Some(file_name) = output.file_name() {
                    taken.insert(file_name.to_string_lossy().to_lowercase());
                }
                outputs.push(output);
            }
        }
        SendToKind::Compressed => {
            let name = if unique_sources.len() == 1 {
                let source = &unique_sources[0];
                let stem = if fs::metadata(source).map(|m| m.is_dir()).unwrap_or(false) {
                    source_name(source).expect("validated above")
                } else {
                    source
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "Archive".to_string())
                };
                format!("{stem}.zip")
            } else {
                "Archive.zip".to_string()
            };
            outputs.push(unique_output(&dest_dir, &name, &taken));
        }
        SendToKind::MailDraft => {
            let name = if unique_sources.len() == 1 {
                let stem = unique_sources[0]
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Attachment".to_string());
                format!("{stem}.eml")
            } else {
                "Attachments.eml".to_string()
            };
            outputs.push(unique_output(&dest_dir, &name, &taken));
        }
    }

    Ok(SendToPlan {
        kind: destination.kind,
        dest_dir,
        sources: unique_sources,
        outputs,
        total_bytes,
    })
}

/// Execute a validated plan. Never overwrites: every output is
/// re-uniquified at write time if its planned name was taken
/// after planning.
pub fn execute_send_to(plan: &SendToPlan) -> SendToReport {
    let items = match plan.kind {
        SendToKind::Shortcut => execute_shortcuts(plan),
        SendToKind::Copy => execute_copies(plan),
        SendToKind::Compressed => execute_compressed(plan),
        SendToKind::MailDraft => execute_mail_draft(plan),
    };
    SendToReport {
        kind: plan.kind,
        dest_dir: plan.dest_dir.clone(),
        items,
    }
}

fn execute_shortcuts(plan: &SendToPlan) -> Vec<SendToItemReport> {
    plan.sources
        .iter()
        .zip(&plan.outputs)
        .map(|(source, output)| {
            let is_dir = fs::metadata(source).map(|m| m.is_dir()).unwrap_or(false);
            let working_directory = if is_dir {
                Some(source.to_string_lossy().into_owned())
            } else {
                source
                    .parent()
                    .map(|parent| parent.to_string_lossy().into_owned())
            };
            let shortcut = ShortcutFile {
                name: source_name(source).unwrap_or_default(),
                target: source.to_string_lossy().into_owned(),
                working_directory,
                arguments: None,
                icon: None,
                comment: None,
            };
            match write_shortcut_file(output, &shortcut, None, is_dir, LinkConflict::UniqueName) {
                Ok(actual) => SendToItemReport {
                    source: Some(source.clone()),
                    output: Some(actual),
                    ok: true,
                    detail: "shortcut created".to_string(),
                    bytes: 0,
                },
                Err(error) => SendToItemReport {
                    source: Some(source.clone()),
                    output: None,
                    ok: false,
                    detail: error.to_string(),
                    bytes: 0,
                },
            }
        })
        .collect()
}

fn execute_copies(plan: &SendToPlan) -> Vec<SendToItemReport> {
    let cancel = AtomicBool::new(false);
    plan.sources
        .iter()
        .zip(&plan.outputs)
        .map(|(source, output)| {
            match copy_path_report(source, output, ConflictPolicy::Rename, &cancel, &mut |_| {}) {
                Ok(report) => {
                    let ok = report.is_complete() && report.destination.is_some();
                    SendToItemReport {
                        source: Some(source.clone()),
                        output: report.destination,
                        ok,
                        detail: if ok {
                            format!("copied {} file(s)", report.files_copied)
                        } else {
                            report
                                .failures
                                .first()
                                .map(|failure| failure.message.clone())
                                .unwrap_or_else(|| "copy incomplete".to_string())
                        },
                        bytes: report.bytes_copied,
                    }
                }
                Err(error) => SendToItemReport {
                    source: Some(source.clone()),
                    output: None,
                    ok: false,
                    detail: error.to_string(),
                    bytes: 0,
                },
            }
        })
        .collect()
}

/// Create `planned` with `create_new`, re-uniquifying the name
/// if it was taken after planning. Returns the file and the
/// path actually created.
fn create_unique_file(planned: &Path) -> io::Result<(fs::File, PathBuf)> {
    let dir = planned.parent().unwrap_or_else(|| Path::new("."));
    let name = planned
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_string());
    let mut taken: HashSet<String> = HashSet::new();
    for _ in 0..10_000 {
        let candidate = unique_output(dir, &name, &taken);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((file, candidate)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if let Some(file_name) = candidate.file_name() {
                    taken.insert(file_name.to_string_lossy().to_lowercase());
                }
            }
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not find a free output name",
    ))
}

fn modified_unix(path: &Path) -> Option<i64> {
    fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs() as i64)
}

/// Extensions whose content is already compressed; storing
/// them avoids burning CPU for no size win.
fn already_compressed(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "zip"
            | "7z"
            | "gz"
            | "xz"
            | "bz2"
            | "zst"
            | "rar"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "mp4"
            | "mkv"
            | "mp3"
            | "ogg"
            | "flac"
            | "pdf"
            | "docx"
            | "xlsx"
            | "pptx"
    )
}

/// Whether an archive entry name is safe for other tools to
/// extract: after treating `\\` as a separator (the ZIP
/// writer normalizes it to `/`), no segment may be empty,
/// `.`, `..`, or a drive prefix (`C:`). A Linux file named
/// `..\\..\\evil.txt` must never become a zip-slip entry.
/// Segments are judged after stripping trailing dots and
/// spaces, which Win32 path normalization removes per
/// component: `.. `, `...`, `.. .`, and `. ` would extract
/// as `..` or `.` in Windows tools, so they are refused
/// with the plain spellings.
fn zip_entry_name_safe(entry_name: &str) -> bool {
    if entry_name.is_empty() {
        return false;
    }
    entry_name
        .replace('\\', "/")
        .split('/')
        .enumerate()
        .all(|(index, segment)| {
            let stripped = segment.trim_end_matches(['.', ' ']);
            !stripped.is_empty()
                && stripped != "."
                && stripped != ".."
                // Drive prefix, bare (`C:`) or drive-relative
                // (`C:evil.txt`), only matters at the root.
                && !(index == 0
                    && segment.len() >= 2
                    && segment.as_bytes()[0].is_ascii_alphabetic()
                    && segment.as_bytes()[1] == b':')
        })
}

fn execute_compressed(plan: &SendToPlan) -> Vec<SendToItemReport> {
    let planned = &plan.outputs[0];
    let (file, actual) = match create_unique_file(planned) {
        Ok(pair) => pair,
        Err(error) => {
            return plan
                .sources
                .iter()
                .map(|source| SendToItemReport {
                    source: Some(source.clone()),
                    output: None,
                    ok: false,
                    detail: error.to_string(),
                    bytes: 0,
                })
                .collect();
        }
    };
    let mut writer = ZipStreamWriter::new(io::BufWriter::new(file));
    // Root entry names must be unique inside the archive even
    // when two sources share a name from different folders.
    let mut used_roots: HashSet<String> = HashSet::new();
    let mut budget = MAX_SEND_TO_TREE_ENTRIES;
    let mut entries_added = 0usize;
    let mut items: Vec<SendToItemReport> = Vec::new();
    for source in &plan.sources {
        let root_name = source_name(source).unwrap_or_else(|| "item".to_string());
        let mut entry_root = root_name.clone();
        for n in 1.. {
            if used_roots.insert(entry_root.to_lowercase()) {
                break;
            }
            entry_root = format!("{root_name} ({n})");
        }
        let mut failure: Option<String> = None;
        let mut bytes = 0u64;
        // Stack of (disk path, archive name).
        let mut stack: Vec<(PathBuf, String)> = vec![(source.clone(), entry_root)];
        while let Some((path, entry_name)) = stack.pop() {
            if budget == 0 {
                failure = Some("archive entry limit reached".to_string());
                break;
            }
            budget -= 1;
            if !zip_entry_name_safe(&entry_name) {
                failure = Some(format!(
                    "skipped unsafe archive entry name for {}",
                    path.display()
                ));
                continue;
            }
            // Match the planner's walk: never descend a
            // symlinked directory (it could point at a large
            // outside tree or an ancestor cycle the plan
            // counted as one entry). A symlinked file is
            // archived at its target content, as planned.
            let link_meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) => {
                    failure = Some(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            if link_meta.file_type().is_symlink()
                && fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false)
            {
                failure = Some(format!("skipped symlinked folder: {}", path.display()));
                continue;
            }
            let meta = match fs::metadata(&path) {
                Ok(meta) => meta,
                Err(error) => {
                    failure = Some(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            if meta.is_dir() {
                match writer.add_dir_with_mtime(&entry_name, modified_unix(&path)) {
                    Ok(()) => entries_added += 1,
                    Err(error) => {
                        failure = Some(error.to_string());
                        break;
                    }
                }
                match fs::read_dir(&path) {
                    Ok(read) => {
                        let mut children: Vec<PathBuf> =
                            read.flatten().map(|item| item.path()).collect();
                        children.sort();
                        for child in children.into_iter().rev() {
                            let child_name = source_name(&child).unwrap_or_default();
                            stack.push((child, format!("{entry_name}/{child_name}")));
                        }
                    }
                    Err(error) => {
                        failure = Some(format!("{}: {error}", path.display()));
                    }
                }
            } else if meta.is_file() {
                match foundation::fs::open_regular_nonblocking(&path, true) {
                    Ok(mut reader) => {
                        let compress = !already_compressed(&entry_name);
                        match writer.add_file_reader(
                            &entry_name,
                            &mut reader,
                            compress,
                            modified_unix(&path),
                        ) {
                            Ok(written) => {
                                entries_added += 1;
                                bytes = bytes.saturating_add(written);
                            }
                            Err(error) => {
                                failure = Some(error.to_string());
                                break;
                            }
                        }
                    }
                    Err(error) => {
                        failure = Some(format!("{}: {error}", path.display()));
                    }
                }
            } else {
                failure = Some(format!("not a regular file: {}", path.display()));
            }
        }
        items.push(SendToItemReport {
            source: Some(source.clone()),
            output: Some(actual.clone()),
            ok: failure.is_none(),
            detail: failure.unwrap_or_else(|| "added to archive".to_string()),
            bytes,
        });
    }
    match writer.finish().and_then(|mut inner| inner.flush()) {
        // Partial success keeps the archive: entries that
        // landed stay usable even when a sibling failed.
        Ok(()) if entries_added > 0 => items,
        Ok(()) => {
            // Nothing was added: remove the empty ZIP rather
            // than leaving it behind.
            let _ = fs::remove_file(&actual);
            for item in &mut items {
                item.output = None;
            }
            items
        }
        Err(error) => {
            let _ = fs::remove_file(&actual);
            for item in &mut items {
                item.ok = false;
                item.output = None;
                item.detail = format!("archive write failed: {error}");
            }
            items
        }
    }
}

/// RFC 2047 encoded-word for a header value that is not plain
/// printable ASCII; plain values pass through (CR/LF stripped
/// so a file name can never inject headers).
fn header_value(value: &str) -> String {
    let clean: String = value.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    if clean.is_ascii() && clean.chars().all(|c| !c.is_control()) {
        clean
    } else {
        format!(
            "=?UTF-8?B?{}?=",
            crate::net::base64_encode(clean.as_bytes())
        )
    }
}

/// `filename="..."` parameter, plus RFC 5987 `filename*` when
/// the name is not plain ASCII. Quotes/backslashes/controls
/// are replaced in the ASCII fallback.
fn filename_params(name: &str) -> String {
    let fallback: String = name
        .chars()
        .map(|c| {
            if c.is_ascii() && !c.is_control() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if fallback == name {
        format!("filename=\"{fallback}\"")
    } else {
        let encoded: String = name
            .bytes()
            .map(|byte| {
                let c = byte as char;
                if c.is_ascii_alphanumeric() || "!#$&+-.^_`|~".contains(c) {
                    c.to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect();
        format!("filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
    }
}

/// One attachment name as it may appear in the draft's
/// text/plain body: control characters (CR/LF above all)
/// become `_`, so a hostile file name can never start a new
/// line and forge a MIME part under the real boundary.
fn body_name(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect()
}

fn execute_mail_draft(plan: &SendToPlan) -> Vec<SendToItemReport> {
    // Read attachments first, bounded: a file that grew past
    // the budget after planning fails the whole draft instead
    // of producing a partial one.
    let mut attachments: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total = 0u64;
    for source in &plan.sources {
        let name = source_name(source).unwrap_or_else(|| "attachment".to_string());
        let read = foundation::fs::open_regular_nonblocking(source, true).and_then(|file| {
            let mut bytes = Vec::new();
            file.take(MAIL_DRAFT_MAX_BYTES + 1)
                .read_to_end(&mut bytes)?;
            Ok(bytes)
        });
        match read {
            Ok(bytes) => {
                total = total.saturating_add(bytes.len() as u64);
                if total > MAIL_DRAFT_MAX_BYTES {
                    return plan
                        .sources
                        .iter()
                        .map(|source| SendToItemReport {
                            source: Some(source.clone()),
                            output: None,
                            ok: false,
                            detail: SendToRefusal::MailDraftTooLarge {
                                bytes: total,
                                cap: MAIL_DRAFT_MAX_BYTES,
                            }
                            .to_string(),
                            bytes: 0,
                        })
                        .collect();
                }
                attachments.push((name, bytes));
            }
            Err(error) => {
                return plan
                    .sources
                    .iter()
                    .map(|item_source| SendToItemReport {
                        source: Some(item_source.clone()),
                        output: None,
                        ok: false,
                        detail: if item_source == source {
                            format!("{}: {error}", source.display())
                        } else {
                            "draft not written".to_string()
                        },
                        bytes: 0,
                    })
                    .collect();
            }
        }
    }

    let names: Vec<&str> = attachments.iter().map(|(name, _)| name.as_str()).collect();
    let subject = if names.len() == 1 {
        names[0].to_string()
    } else {
        format!("{} and {} more", names[0], names.len() - 1)
    };
    // Boundary derived from the attachment set; base64 bodies
    // cannot contain it ('-' is outside the base64 alphabet).
    let boundary = format!(
        "crabby-send-to-{}",
        &crate::sha256::sha256_hex(subject.as_bytes())[..24]
    );
    let mut eml = String::new();
    eml.push_str("X-Unsent: 1\r\n");
    eml.push_str("MIME-Version: 1.0\r\n");
    eml.push_str(&format!("Subject: {}\r\n", header_value(&subject)));
    eml.push_str(&format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
    ));
    eml.push_str(&format!("--{boundary}\r\n"));
    eml.push_str("Content-Type: text/plain; charset=utf-8\r\n\r\n");
    let body_names: Vec<String> = names.iter().map(|name| body_name(name)).collect();
    eml.push_str(&format!("Attached: {}\r\n", body_names.join(", ")));
    for (name, bytes) in &attachments {
        let mime = name
            .rsplit_once('.')
            .and_then(|(_, ext)| crate::open_with::mime_for_extension(ext))
            .unwrap_or("application/octet-stream");
        eml.push_str(&format!("\r\n--{boundary}\r\n"));
        eml.push_str(&format!(
            "Content-Type: {mime}; {}\r\n",
            filename_params(name).replacen("filename", "name", 1)
        ));
        eml.push_str("Content-Transfer-Encoding: base64\r\n");
        eml.push_str(&format!(
            "Content-Disposition: attachment; {}\r\n\r\n",
            filename_params(name)
        ));
        let encoded = crate::net::base64_encode(bytes);
        for chunk in encoded.as_bytes().chunks(76) {
            eml.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            eml.push_str("\r\n");
        }
    }
    eml.push_str(&format!("\r\n--{boundary}--\r\n"));

    let planned = &plan.outputs[0];
    match create_unique_file(planned).and_then(|(mut file, actual)| {
        file.write_all(eml.as_bytes())?;
        file.sync_all()?;
        Ok(actual)
    }) {
        Ok(actual) => plan
            .sources
            .iter()
            .zip(&attachments)
            .map(|(source, (_, bytes))| SendToItemReport {
                source: Some(source.clone()),
                output: Some(actual.clone()),
                ok: true,
                detail: "attached to mail draft".to_string(),
                bytes: bytes.len() as u64,
            })
            .collect(),
        Err(error) => plan
            .sources
            .iter()
            .map(|source| SendToItemReport {
                source: Some(source.clone()),
                output: None,
                ok: false,
                detail: error.to_string(),
                bytes: 0,
            })
            .collect(),
    }
}

/// One store line for `path`. Ordinary paths stay raw (so
/// stores written by older builds, Windows drive/UNC paths
/// included, keep loading). A path containing a control
/// character or leading/trailing whitespace — legal in a
/// Linux folder name — is written in escaped form: a `\e`
/// marker (which no raw absolute path starts with) plus
/// `\\`, `\/`, `\n`, `\r`, `\t`, `\s` escapes for every
/// separator and special character, and `\u{...}` for any
/// other whitespace or control character, so one entry can
/// never split into two lines, be trimmed into a different
/// folder on reload, or smuggle in a destination the user
/// never added. Unix, drive, and UNC paths all roundtrip
/// through the same form.
fn encode_store_line(path: &str) -> String {
    if path.trim() == path
        && !path
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return path.to_string();
    }
    let mut out = String::from("\\e");
    for c in path.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '/' => out.push_str("\\/"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ' ' => out.push_str("\\s"),
            // Every remaining character `trim` would remove
            // (trailing tab-adjacent whitespace such as
            // vertical tab or NBSP included) and every other
            // control character is escaped too, so the
            // encoded line never starts or ends with a
            // character the parser trims away.
            other if other.is_whitespace() || other.is_control() => {
                out.push_str(&format!("\\u{{{:x}}}", other as u32));
            }
            other => out.push(other),
        }
    }
    out
}

/// Inverse of [`encode_store_line`]; raw lines (Unix,
/// drive, and UNC absolute paths included) pass through.
fn decode_store_line(line: &str) -> Result<String, ()> {
    let Some(escaped) = line.strip_prefix("\\e") else {
        return Ok(line.to_string());
    };
    let mut out = String::new();
    let mut chars = escaped.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('s') => out.push(' '),
            Some('u') => {
                // `\u{...}` carries only the whitespace and
                // control characters the encoder emits; any
                // other code point is a malformed line.
                if chars.next() != Some('{') {
                    return Err(());
                }
                let mut hex = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(digit) if digit.is_ascii_hexdigit() && hex.len() < 6 => {
                            hex.push(digit);
                        }
                        _ => return Err(()),
                    }
                }
                let code = u32::from_str_radix(&hex, 16).map_err(|_| ())?;
                let decoded = char::from_u32(code).ok_or(())?;
                if !(decoded.is_whitespace() || decoded.is_control()) {
                    return Err(());
                }
                out.push(decoded);
            }
            _ => return Err(()),
        }
    }
    Ok(out)
}

/// User-managed custom Send-to folders, persisted by the host
/// as one absolute path per line (`#` comments allowed).
/// Entries are deduplicated and capped at
/// [`MAX_CUSTOM_DESTINATIONS`]; a folder that later vanishes
/// stays listed (so the user can see and remove it) but plan
/// time refuses it by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomDestinations {
    entries: Vec<PathBuf>,
}

impl CustomDestinations {
    pub fn new() -> CustomDestinations {
        CustomDestinations {
            entries: Vec::new(),
        }
    }

    pub fn entries(&self) -> &[PathBuf] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Parse the store text. Malformed lines (relative paths,
    /// duplicates, over-cap extras) are skipped and reported
    /// in the returned issue list; valid entries still load.
    pub fn parse(text: &str) -> (CustomDestinations, Vec<String>) {
        let mut store = CustomDestinations::new();
        let mut issues = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Issue strings name the line number only, never
            // echo the (possibly hostile) line content.
            let decoded = match decode_store_line(line) {
                Ok(decoded) => decoded,
                Err(()) => {
                    issues.push(format!("line {}: invalid escaped path", index + 1));
                    continue;
                }
            };
            let path = PathBuf::from(decoded);
            if !path.is_absolute() {
                issues.push(format!("line {}: not an absolute path", index + 1));
                continue;
            }
            if store.contains(&path) {
                issues.push(format!("line {}: duplicate destination", index + 1));
                continue;
            }
            if store.entries.len() >= MAX_CUSTOM_DESTINATIONS {
                issues.push(format!(
                    "line {}: over the {MAX_CUSTOM_DESTINATIONS} destination cap",
                    index + 1
                ));
                continue;
            }
            store.entries.push(path);
        }
        (store, issues)
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("# CrabbyFiles Send-to custom destinations\n");
        for entry in &self.entries {
            out.push_str(&encode_store_line(&entry.to_string_lossy()));
            out.push('\n');
        }
        out
    }

    fn contains(&self, path: &Path) -> bool {
        let wanted = comparable(path);
        self.entries
            .iter()
            .any(|entry| comparable(entry) == wanted || entry == path)
    }

    /// Add a folder. Returns `Ok(true)` when added, `Ok(false)`
    /// when it was already present.
    pub fn add(&mut self, path: &Path) -> Result<bool, SendToRefusal> {
        let path = lexical_absolute(path);
        match fs::metadata(&path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(SendToRefusal::CustomDestinationInvalid {
                    path,
                    reason: "not a folder".to_string(),
                })
            }
            Err(_) => {
                return Err(SendToRefusal::CustomDestinationInvalid {
                    path,
                    reason: "folder does not exist".to_string(),
                })
            }
        }
        if self.contains(&path) {
            return Ok(false);
        }
        if self.entries.len() >= MAX_CUSTOM_DESTINATIONS {
            return Err(SendToRefusal::CustomStoreFull {
                cap: MAX_CUSTOM_DESTINATIONS,
            });
        }
        self.entries.push(path);
        Ok(true)
    }

    /// Remove a folder by path. Returns true when an entry was
    /// removed.
    pub fn remove(&mut self, path: &Path) -> bool {
        let wanted = comparable(path);
        let before = self.entries.len();
        self.entries
            .retain(|entry| comparable(entry) != wanted && entry != path);
        self.entries.len() != before
    }

    /// Entries that no longer resolve to a folder, with the
    /// reason, so hosts can mark them instead of hiding them.
    pub fn validate(&self) -> Vec<(PathBuf, String)> {
        self.entries
            .iter()
            .filter_map(|entry| match fs::metadata(entry) {
                Ok(meta) if meta.is_dir() => None,
                Ok(_) => Some((entry.clone(), "not a folder".to_string())),
                Err(_) => Some((entry.clone(), "folder does not exist".to_string())),
            })
            .collect()
    }

    /// Load from `path`; a missing/unreadable/oversized file is
    /// an empty store (same stance as the association store).
    pub fn load_from(path: &Path) -> CustomDestinations {
        match foundation::fs::read_bytes_bounded(path, MAX_STORE_BYTES, true) {
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(text) => CustomDestinations::parse(&text).0,
                Err(_) => CustomDestinations::new(),
            },
            Ok(None) | Err(_) => CustomDestinations::new(),
        }
    }

    /// Persist via write-to-temp + rename in the same
    /// directory, so a crash mid-save cannot truncate the
    /// previous store. Creates parent directories.
    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        // Unique create_new temp in the same directory: a
        // planted symlink at a predictable temp name must
        // never redirect the write.
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        let stem = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "send-to".to_string());
        let mut tmp = PathBuf::new();
        let mut file = None;
        for _ in 0..100 {
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let name = format!(".{stem}.tmp-{}-{n}", std::process::id());
            tmp = match dir {
                Some(dir) => dir.join(name),
                None => PathBuf::from(name),
            };
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
            {
                Ok(opened) => {
                    file = Some(opened);
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        let Some(mut file) = file else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not create a temporary store file",
            ));
        };
        let written = file
            .write_all(self.serialize().as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = written {
            let _ = fs::remove_file(&tmp);
            return Err(error);
        }
        if let Err(error) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn destination(kind: SendToKind, dir: &Path) -> SendToDestination {
        SendToDestination {
            kind,
            dir: dir.to_path_buf(),
            label: kind.label().to_string(),
        }
    }

    #[test]
    fn plan_refuses_empty_missing_and_inside() {
        let dir = TempDir::new("send-to-plan");
        let dest = dir.mkdir("dest");
        let source_dir = dir.mkdir("source");
        let file = dir.write("source/report.txt", b"hello");

        assert_eq!(
            plan_send_to(&[], &destination(SendToKind::Copy, &dest)),
            Err(SendToRefusal::EmptySelection)
        );
        assert!(matches!(
            plan_send_to(
                &[dir.path().join("nope.txt")],
                &destination(SendToKind::Copy, &dest)
            ),
            Err(SendToRefusal::MissingSource(_))
        ));
        assert!(matches!(
            plan_send_to(
                std::slice::from_ref(&file),
                &destination(SendToKind::Copy, &dir.path().join("gone"))
            ),
            Err(SendToRefusal::MissingDestination(_))
        ));
        assert!(matches!(
            plan_send_to(
                std::slice::from_ref(&file),
                &destination(SendToKind::Copy, &file)
            ),
            Err(SendToRefusal::DestinationNotDirectory(_))
        ));
        // Destination inside (or equal to) a source folder.
        let inner = dir.mkdir("source/inner");
        assert!(matches!(
            plan_send_to(
                std::slice::from_ref(&source_dir),
                &destination(SendToKind::Copy, &inner)
            ),
            Err(SendToRefusal::DestinationInsideSource { .. })
        ));
        assert!(matches!(
            plan_send_to(
                std::slice::from_ref(&source_dir),
                &destination(SendToKind::Compressed, &source_dir)
            ),
            Err(SendToRefusal::DestinationInsideSource { .. })
        ));
        // Sibling destination is fine.
        assert!(plan_send_to(
            std::slice::from_ref(&source_dir),
            &destination(SendToKind::Copy, &dest)
        )
        .is_ok());
    }

    #[test]
    fn copy_plan_uniquifies_and_execute_never_overwrites() {
        let dir = TempDir::new("send-to-copy");
        let dest = dir.mkdir("dest");
        let a = dir.write("a/report.txt", b"from a");
        let b = dir.write("b/report.txt", b"from b");
        dir.write("dest/report.txt", b"existing");

        let plan = plan_send_to(&[a, b], &destination(SendToKind::Copy, &dest)).unwrap();
        let names: Vec<String> = plan
            .outputs
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["report (1).txt", "report (2).txt"]);

        // A file appearing at a planned name after planning is
        // not overwritten; the copy lands under the next name.
        dir.write("dest/report (1).txt", b"racer");
        let report = execute_send_to(&plan);
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(fs::read(dest.join("report.txt")).unwrap(), b"existing");
        assert_eq!(fs::read(dest.join("report (1).txt")).unwrap(), b"racer");
        let landed: Vec<String> = report
            .outputs()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(landed.len(), 2);
        assert!(landed.iter().all(|name| name != "report (1).txt"));
        let contents: HashSet<Vec<u8>> = report
            .outputs()
            .iter()
            .map(|p| fs::read(p).unwrap())
            .collect();
        assert!(contents.contains(&b"from a".to_vec()));
        assert!(contents.contains(&b"from b".to_vec()));
    }

    #[test]
    fn shortcut_roundtrips_through_parser() {
        let dir = TempDir::new("send-to-shortcut");
        let desktop = dir.mkdir("Desktop");
        let file = dir.write("docs/report.pdf", b"%PDF-fake");
        let folder = dir.mkdir("Photos");

        let plan = plan_send_to(
            &[file.clone(), folder.clone()],
            &destination(SendToKind::Shortcut, &desktop),
        )
        .unwrap();
        let report = execute_send_to(&plan);
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.outputs().len(), 2);
        for (output, source) in report.outputs().iter().zip([&file, &folder]) {
            let parsed = crate::links::read_shortcut_file(output).unwrap();
            assert_eq!(
                Path::new(&parsed.target),
                lexical_absolute(source).as_path(),
                "shortcut {output:?} must point at its source"
            );
        }
        // Sending again uniquifies instead of overwriting.
        let plan = plan_send_to(
            std::slice::from_ref(&file),
            &destination(SendToKind::Shortcut, &desktop),
        )
        .unwrap();
        assert_ne!(plan.outputs[0], report.outputs()[0]);
        let report = execute_send_to(&plan);
        assert!(report.is_complete(), "{report:?}");
    }

    #[test]
    fn compressed_zip_roundtrip() {
        let dir = TempDir::new("send-to-zip");
        let dest = dir.mkdir("dest");
        let folder = dir.mkdir("Photos");
        dir.write("Photos/cat.txt", b"cat");
        dir.write("Photos/nested/dog.txt", b"dog dog dog");
        dir.mkdir("Photos/empty");
        let loose = dir.write("notes.txt", b"loose notes");
        // Same-named source from another parent: root names in
        // the archive must not collide.
        let other = dir.write("elsewhere/notes.txt", b"other notes");

        let plan = plan_send_to(
            &[folder, loose, other],
            &destination(SendToKind::Compressed, &dest),
        )
        .unwrap();
        assert_eq!(plan.outputs.len(), 1);
        assert_eq!(
            plan.outputs[0].file_name().unwrap().to_string_lossy(),
            "Archive.zip"
        );
        let report = execute_send_to(&plan);
        assert!(report.is_complete(), "{report:?}");
        let archive = &report.outputs()[0];
        let data = fs::read(archive).unwrap();
        let entries = crate::archive::list_zip(&data).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"Photos/"), "{names:?}");
        assert!(names.contains(&"Photos/cat.txt"), "{names:?}");
        assert!(names.contains(&"Photos/nested/dog.txt"), "{names:?}");
        assert!(names.contains(&"Photos/empty/"), "{names:?}");
        assert!(names.contains(&"notes.txt"), "{names:?}");
        assert!(names.contains(&"notes.txt (1)"), "{names:?}");
        let cat = entries.iter().find(|e| e.name == "Photos/cat.txt").unwrap();
        assert_eq!(crate::archive::read_zip_entry(&data, cat).unwrap(), b"cat");
        let dog = entries
            .iter()
            .find(|e| e.name == "Photos/nested/dog.txt")
            .unwrap();
        assert_eq!(
            crate::archive::read_zip_entry(&data, dog).unwrap(),
            b"dog dog dog"
        );
    }

    #[test]
    fn mail_draft_eml_with_attachments() {
        let dir = TempDir::new("send-to-mail");
        let dest = dir.mkdir("drafts");
        let a = dir.write("hello.txt", b"hello attachment");
        let b = dir.write("data.bin", &[0u8, 1, 2, 3, 255]);

        let plan = plan_send_to(&[a, b], &destination(SendToKind::MailDraft, &dest)).unwrap();
        assert_eq!(
            plan.outputs[0].file_name().unwrap().to_string_lossy(),
            "Attachments.eml"
        );
        let report = execute_send_to(&plan);
        assert!(report.is_complete(), "{report:?}");
        let eml = fs::read_to_string(&report.outputs()[0]).unwrap();
        assert!(eml.contains("X-Unsent: 1\r\n"), "{eml}");
        assert!(eml.contains("Subject: hello.txt and 1 more\r\n"), "{eml}");
        assert!(eml.contains("Content-Disposition: attachment; filename=\"hello.txt\""));
        assert!(eml.contains("Content-Disposition: attachment; filename=\"data.bin\""));
        // Attachment bodies are base64 of the exact bytes.
        assert!(eml.contains(&crate::net::base64_encode(b"hello attachment")));
        assert!(eml.contains(&crate::net::base64_encode(&[0u8, 1, 2, 3, 255])));
        assert!(eml.trim_end().ends_with("--"));
    }

    #[test]
    fn mail_draft_refuses_folders_and_oversize() {
        let dir = TempDir::new("send-to-mail-refuse");
        let dest = dir.mkdir("drafts");
        let folder = dir.mkdir("Photos");
        assert!(matches!(
            plan_send_to(
                std::slice::from_ref(&folder),
                &destination(SendToKind::MailDraft, &dest)
            ),
            Err(SendToRefusal::MailDraftFolder(_))
        ));
        // Sparse file over the cap: metadata size is what the
        // planner judges, no need to write 25 MiB of content.
        let big = dir.path().join("big.bin");
        let file = fs::File::create(&big).unwrap();
        file.set_len(MAIL_DRAFT_MAX_BYTES + 1).unwrap();
        drop(file);
        assert!(matches!(
            plan_send_to(
                std::slice::from_ref(&big),
                &destination(SendToKind::MailDraft, &dest)
            ),
            Err(SendToRefusal::MailDraftTooLarge { .. })
        ));
    }

    #[test]
    fn custom_destinations_store_roundtrip_and_caps() {
        let dir = TempDir::new("send-to-store");
        let one = dir.mkdir("one");
        let two = dir.mkdir("two");
        let mut store = CustomDestinations::new();
        assert!(store.add(&one).unwrap());
        assert!(store.add(&two).unwrap());
        // Duplicate add is a no-op, not an error.
        assert!(!store.add(&one).unwrap());
        assert_eq!(store.len(), 2);
        // Missing folder and plain file refuse by name.
        assert!(matches!(
            store.add(&dir.path().join("gone")),
            Err(SendToRefusal::CustomDestinationInvalid { .. })
        ));
        let file = dir.write("file.txt", b"x");
        assert!(matches!(
            store.add(&file),
            Err(SendToRefusal::CustomDestinationInvalid { .. })
        ));

        let text = store.serialize();
        let (parsed, issues) = CustomDestinations::parse(&text);
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!(parsed, store);

        // Parse reports relative/duplicate lines, keeps valid.
        let messy = format!(
            "# comment\nrelative/path\n{}\n{}\n",
            one.display(),
            one.display()
        );
        let (parsed, issues) = CustomDestinations::parse(&messy);
        assert_eq!(parsed.len(), 1);
        assert_eq!(issues.len(), 2, "{issues:?}");

        // Persistence roundtrip through disk.
        let store_path = dir.path().join("config/send-to.txt");
        store.save_to(&store_path).unwrap();
        assert_eq!(CustomDestinations::load_from(&store_path), store);
        assert!(CustomDestinations::load_from(&dir.path().join("absent.txt")).is_empty());

        // Cap: filling to MAX refuses the next add.
        let mut full = CustomDestinations::new();
        for index in 0..MAX_CUSTOM_DESTINATIONS {
            let folder = dir.mkdir(&format!("cap-{index}"));
            assert!(full.add(&folder).unwrap());
        }
        let extra = dir.mkdir("cap-extra");
        assert!(matches!(
            full.add(&extra),
            Err(SendToRefusal::CustomStoreFull { .. })
        ));

        // Remove + validate a vanished entry.
        assert!(store.remove(&one));
        assert!(!store.remove(&one));
        let gone = dir.mkdir("gone-soon");
        assert!(store.add(&gone).unwrap());
        fs::remove_dir(&gone).unwrap();
        let invalid = store.validate();
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid[0].0, lexical_absolute(&gone));
    }

    #[test]
    fn mail_body_cannot_forge_mime_part() {
        let dir = TempDir::new("send-to-mail-forge");
        let dest = dir.mkdir("drafts");
        let first = dir.write("hello.txt", b"hi");
        // Boundary derives from the subject, which names only
        // the first attachment; a hostile later name carrying
        // CRLF + the real boundary must not inject a part.
        let subject = "hello.txt and 1 more";
        let boundary = format!(
            "crabby-send-to-{}",
            &crate::sha256::sha256_hex(subject.as_bytes())[..24]
        );
        let hostile = format!("evil\r\n--{boundary}\r\nContent-Type: text/html\r\n\r\nforged.txt");
        let second = dir.write(&hostile, b"payload");
        let plan =
            plan_send_to(&[first, second], &destination(SendToKind::MailDraft, &dest)).unwrap();
        let report = execute_send_to(&plan);
        assert!(report.is_complete(), "{report:?}");
        let eml = fs::read_to_string(&report.outputs()[0]).unwrap();
        assert!(!eml.contains("\r\nContent-Type: text/html"), "{eml}");
        // Exactly the real delimiters: text part, two
        // attachments, closing delimiter.
        let delimiters = eml
            .lines()
            .filter(|line| {
                line.trim_end() == format!("--{boundary}")
                    || line.trim_end() == format!("--{boundary}--")
            })
            .count();
        assert_eq!(delimiters, 4, "{eml}");
    }

    #[test]
    fn compressed_rejects_backslash_traversal_entries() {
        assert!(!zip_entry_name_safe("..\\..\\evil.txt"));
        assert!(!zip_entry_name_safe("folder/../../evil.txt"));
        assert!(!zip_entry_name_safe("/absolute.txt"));
        assert!(!zip_entry_name_safe("C:/evil.txt"));
        assert!(!zip_entry_name_safe("C:evil.txt"));
        assert!(!zip_entry_name_safe("folder//gap.txt"));
        // Win32 strips trailing dots/spaces per component,
        // so these spellings extract as `..` or `.` there.
        assert!(!zip_entry_name_safe("Photos/.. /evil.txt"));
        assert!(!zip_entry_name_safe("Photos/.../evil.txt"));
        assert!(!zip_entry_name_safe("Photos/.. ./evil.txt"));
        assert!(!zip_entry_name_safe("Photos/. /evil.txt"));
        assert!(!zip_entry_name_safe(".. /evil.txt"));
        assert!(!zip_entry_name_safe("Photos/..."));
        assert!(zip_entry_name_safe("folder/notes.txt"));
        assert!(zip_entry_name_safe("notes.txt (1)"));
        assert!(zip_entry_name_safe("folder/.hidden/file.txt"));
        assert!(zip_entry_name_safe("folder/..hidden/file.txt"));
        assert!(zip_entry_name_safe("folder/notes.../file.txt"));

        let dir = TempDir::new("send-to-zip-slip");
        let dest = dir.mkdir("dest");
        let folder = dir.mkdir("Photos");
        dir.write("Photos/good.txt", b"good");
        dir.write("Photos/..\\..\\evil.txt", b"evil");
        dir.write("Photos/...", b"dots");
        let plan = plan_send_to(
            std::slice::from_ref(&folder),
            &destination(SendToKind::Compressed, &dest),
        )
        .unwrap();
        let report = execute_send_to(&plan);
        // The unsafe child fails the item but the partial
        // archive with the good entry is kept.
        assert_eq!(report.failed(), 1, "{report:?}");
        assert_eq!(report.outputs().len(), 1, "{report:?}");
        let data = fs::read(&report.outputs()[0]).unwrap();
        let entries = crate::archive::list_zip(&data).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"Photos/good.txt"), "{names:?}");
        assert!(
            names
                .iter()
                .all(|name| !name.contains("evil") && !name.contains("..")),
            "{names:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn compressed_skips_symlinked_dirs_and_keeps_partial() {
        let dir = TempDir::new("send-to-zip-symlink");
        let dest = dir.mkdir("dest");
        let folder = dir.mkdir("Photos");
        dir.write("Photos/good.txt", b"good");
        let outside = dir.mkdir("outside");
        dir.write("outside/secret.txt", b"secret");
        std::os::unix::fs::symlink(&outside, folder.join("linked")).unwrap();
        // Ancestor cycle: planned as one entry, must not be
        // walked at execute time either.
        std::os::unix::fs::symlink(dir.path(), folder.join("cycle")).unwrap();

        let plan = plan_send_to(
            std::slice::from_ref(&folder),
            &destination(SendToKind::Compressed, &dest),
        )
        .unwrap();
        let report = execute_send_to(&plan);
        assert_eq!(report.failed(), 1, "{report:?}");
        assert!(
            report.items[0].detail.contains("symlinked folder"),
            "{report:?}"
        );
        assert_eq!(report.outputs().len(), 1, "{report:?}");
        let data = fs::read(&report.outputs()[0]).unwrap();
        let entries = crate::archive::list_zip(&data).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"Photos/good.txt"), "{names:?}");
        assert!(
            names.iter().all(|name| !name.contains("secret")),
            "{names:?}"
        );
    }

    #[test]
    fn custom_store_newline_path_roundtrips_without_injection() {
        let dir = TempDir::new("send-to-store-newline");
        // A folder whose path contains a newline followed by
        // an absolute-looking fragment.
        let parent = dir.mkdir("mine\n");
        let target = parent.join("etc");
        fs::create_dir(&target).unwrap();
        let mut store = CustomDestinations::new();
        assert!(store.add(&target).unwrap());
        let text = store.serialize();
        // One entry line, no bare fragment line.
        assert_eq!(text.lines().count(), 2, "{text:?}");
        let (parsed, issues) = CustomDestinations::parse(&text);
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!(parsed, store);
        assert_eq!(parsed.entries(), [lexical_absolute(&target)]);
        // Raw legacy lines still load, invalid escapes are
        // reported without echoing the line.
        let legacy = format!("{}\n\\e/bad\\qescape\n", dir.path().display());
        let (parsed, issues) = CustomDestinations::parse(&legacy);
        assert_eq!(parsed.len(), 1);
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert!(!issues[0].contains("bad"), "{issues:?}");
        // Escaped form roundtrips every absolute shape,
        // including drive/UNC paths and trailing space.
        // Trailing non-space whitespace (tab, vertical tab,
        // NBSP, line separator) must not be trimmed into a
        // different folder on reload either.
        for path in [
            "/tmp/mine\n/etc",
            "C:\\My Folder\\trail ",
            "\\\\server\\share\nfolder",
            "/tmp/ lead",
            "/tmp/foo\t",
            "/tmp/foo\u{b}",
            "/tmp/foo\u{a0}",
            "/tmp/foo\u{2028}",
            "/tmp/foo\u{3000}",
            "\t/tmp/foo",
            "/tmp/a\tb",
        ] {
            let line = encode_store_line(path);
            assert!(!line.contains('\n'), "{line:?}");
            assert_eq!(line.trim(), line, "{line:?}");
            assert_eq!(decode_store_line(&line).unwrap(), path);
            // The full parse path (which trims each line)
            // reloads the same folder, not a trimmed one.
            if path.starts_with('/') {
                let (parsed, issues) = CustomDestinations::parse(&format!("{line}\n"));
                assert!(issues.is_empty(), "{path:?}: {issues:?}");
                assert_eq!(parsed.entries(), [PathBuf::from(path)]);
            }
        }
        // Malformed `\u` escapes are refused, including one
        // smuggling a separator the encoder never emits.
        for line in [
            "\\e/tmp\\u{2f}etc",
            "\\e/tmp\\u{}",
            "\\e/tmp\\u{zz}",
            "\\e/tmp\\u{a0",
        ] {
            assert!(decode_store_line(line).is_err(), "{line:?}");
        }
        // Real folders whose names end in a tab or NBSP
        // survive a serialize/parse roundtrip unchanged.
        #[cfg(unix)]
        {
            let mut store = CustomDestinations::new();
            for name in ["tabbed\t", "nbsp\u{a0}"] {
                let folder = dir.mkdir(name);
                assert!(store.add(&folder).unwrap());
            }
            let (parsed, issues) = CustomDestinations::parse(&store.serialize());
            assert!(issues.is_empty(), "{issues:?}");
            assert_eq!(parsed, store);
        }
        // Ordinary paths stay raw; raw UNC is not escaped.
        assert_eq!(encode_store_line("C:\\My Folder"), "C:\\My Folder");
        assert_eq!(
            decode_store_line("\\\\server\\share").unwrap(),
            "\\\\server\\share"
        );
    }

    #[cfg(unix)]
    #[test]
    fn custom_store_save_ignores_planted_temp_symlink() {
        let dir = TempDir::new("send-to-store-symlink");
        let folder = dir.mkdir("one");
        let mut store = CustomDestinations::new();
        assert!(store.add(&folder).unwrap());
        let store_path = dir.path().join("send-to.txt");
        let victim = dir.write("victim.txt", b"untouched");
        std::os::unix::fs::symlink(&victim, store_path.with_extension("tmp")).unwrap();
        store.save_to(&store_path).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(CustomDestinations::load_from(&store_path), store);
    }

    #[test]
    fn kind_tags_roundtrip() {
        for kind in [
            SendToKind::Shortcut,
            SendToKind::Copy,
            SendToKind::Compressed,
            SendToKind::MailDraft,
        ] {
            assert_eq!(SendToKind::from_tag(kind.tag()), Some(kind));
        }
        assert_eq!(SendToKind::from_tag("teleport"), None);
    }
}
