//! Crabby Settings: Storage page model (volumes, cleanup, Storage
//! Sense, save locations, disk links, agent permissions/audit).
//!
//! Pure std, no new dependencies, and deliberately *not* wired into
//! `lib.rs` yet: the shell renders this model generically once the
//! Storage category lands in `settings.rs`. It compiles and tests
//! standalone (`rustc --test settings_storage.rs`).
//!
//! Honesty / safety rules baked into the model:
//! - Volume usage comes from `/proc/mounts` plus `statvfs(2)` on
//!   Linux (direct FFI, same oversized-buffer approach as
//!   `crabby-diskmgr`); other platforms report "unknown", never a
//!   guessed number.
//! - Cleanup recommendations are advisory. Nothing here deletes
//!   anything; it only plans, and plans exclude symlinks, recent
//!   files, temp-directory roots themselves, and anything outside
//!   a recognised temp/cache/trash location.
//! - An agent may scan and recommend freely, may delete temp/trash
//!   only within its permission + byte cap, and may *never* format
//!   or repartition a disk, even if a hand-edited config says
//!   "allow" (validation flags it, `sanitized()` downgrades it,
//!   and `authorize()` still refuses).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// Owed verification, named in every bundle report: real-hardware
/// storage smoke on Windows/macOS/Linux (volume readout, cleanup
/// and Storage Sense apply/read-back, save-location relocation,
/// eject/format links, screen-reader announcement).
/// Owner: chief/hardware. Not claimed done; offline model tests
/// only here.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware storage smoke on Windows/macOS/Linux; owner chief/hardware";

/// Hostile-input caps: forged structs and parsed text are judged
/// by length/count before scanning, cloning, or allocating, so no
/// sink here is unbounded. Benign values sit far below every cap.
pub const MAX_MOUNTS: usize = 1024;
pub const MAX_TEMP_PLAN_ENTRIES: usize = 4096;
pub const MAX_AUDIT_ENTRIES: usize = 4096;
pub const MAX_STORAGE_ROWS: usize = 1024;
const MAX_PATH_BYTES: usize = 4096;
const MAX_FIELD_BYTES: usize = 4096;
const MAX_OPTIONS: usize = 128;
const MAX_OPTION_BYTES: usize = 256;
const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONFIG_KEY_BYTES: usize = 4096;
const MAX_CONFIG_KEY_ORDINARY_BYTES: usize = 128;
const MAX_CONFIG_KEY_EXCESS_SCAN_BYTES: usize = 256 * 1024;
const MAX_LINE_BYTES: usize = 8192;
const MAX_SCAN_BYTES: usize = 1024 * 1024;

/// Unicode general category Cf (format) characters, by range.
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
        | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}'
        | '\u{08e2}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}' | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}')
}

/// Whole invisible/default-ignorable class: Cf, variation
/// selectors, tags (whole U+E0000..=U+E0FFF block), alphanumeric
/// fillers (U+115F/U+1160/U+3164/U+FFA0), Braille blank, Khmer
/// inherent, grapheme joiner, unassigned Specials, Zl/Zp.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180d}'
            | '\u{2028}'..='\u{2029}' | '\u{2065}' | '\u{2800}'
            | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}' | '\u{e0000}'..='\u{e0fff}')
}

fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

fn tail_hash(bytes: &[u8]) -> u64 {
    // Hash only bounded head/tail material plus true length, so
    // distinct floods stay distinct without scanning them whole.
    let mut hash: u64 = 0xcbf29ce484222325;
    let head = &bytes[..bytes.len().min(256)];
    let tail = &bytes[bytes.len().saturating_sub(256)..];
    for b in head.iter().chain(tail).copied() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash ^= bytes.len() as u64;
    hash.wrapping_mul(0x100000001b3)
}

/// Render at most `max_chars` clean chars; overflow or forbidden
/// characters keep a neutralised head, the true byte length, and
/// a tail hash. Benign in-cap text is exact. Judged from a
/// bounded prefix plus byte length, never a whole flood.
fn bounded_render(text: &str, max_chars: usize) -> String {
    let mut count = 0usize;
    let mut clean = true;
    for c in text.chars().take(max_chars.saturating_add(1)) {
        count += 1;
        if c.is_control() || is_invisible_char(c) {
            clean = false;
        }
    }
    if clean && count <= max_chars {
        return text.to_string();
    }
    let head_chars = (max_chars / 2).max(8);
    let mut head = String::new();
    for c in text.chars().take(head_chars) {
        if c.is_control() || is_invisible_char(c) {
            head.push('\u{fffd}');
        } else {
            head.push(c);
        }
    }
    format!(
        "{head}...({} bytes, {:016x})",
        text.len(),
        tail_hash(text.as_bytes())
    )
}

/// Bounded path rendering judged by byte length before any
/// lossy conversion clones it.
fn bounded_render_path(path: &Path, max_chars: usize) -> String {
    let len = path.as_os_str().len();
    if len > MAX_PATH_BYTES {
        #[cfg(unix)]
        let hash = {
            use std::os::unix::ffi::OsStrExt;
            tail_hash(path.as_os_str().as_bytes())
        };
        #[cfg(not(unix))]
        let hash = len as u64;
        return format!("...({len} bytes, {hash:016x})");
    }
    bounded_render(&path.to_string_lossy(), max_chars)
}

/// Identity tokens (filesystem types, command names): visible
/// alphanumeric start, then alphanumerics and `._-+`, bounded.
fn valid_identity(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        && !text.contains("..")
}

/// A mount point we will display, clone, or hand to an executor:
/// absolute, bounded, no control/invisible spoofing, no `..`.
fn valid_mount_point(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_PATH_BYTES
        && text.starts_with('/')
        && !has_forbidden_text_char(text)
        && (text == "/" || text.chars().any(|c| c.is_alphanumeric()))
        && !text.split('/').any(|seg| seg == "..")
}

fn valid_source(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_FIELD_BYTES
        && !has_forbidden_text_char(text)
        && text
            .chars()
            .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
}

fn valid_options(options: &[String]) -> bool {
    options.len() <= MAX_OPTIONS
        && options
            .iter()
            .all(|o| o.len() <= MAX_OPTION_BYTES && !has_forbidden_text_char(o))
}

fn valid_mount(m: &MountEntry) -> bool {
    valid_source(&m.source)
        && valid_mount_point(&m.mount_point)
        && valid_identity(&m.fs_type)
        && valid_options(&m.options)
}

fn path_len_ok(path: &Path) -> bool {
    path.as_os_str().len() <= MAX_PATH_BYTES
}

/// Binary units, labelled honestly (GiB, not GB).
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

fn pct_of(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 * 100.0 / whole as f64) as f32
    }
}

// ---------- /proc/mounts parsing ----------

#[derive(Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub source: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
    pub dump: u32,
    pub pass: u32,
}

/// Kernel filesystems that are not storage a user manages.
pub const PSEUDO_FS: [&str; 20] = [
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "mqueue",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "bpf",
    "configfs",
    "fusectl",
    "hugetlbfs",
    "autofs",
    "binfmt_misc",
    "nsfs",
    "ramfs",
    "rpc_pipefs",
];

const NETWORK_FS: [&str; 8] = [
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "sshfs",
    "fuse.sshfs",
    "9p",
    "ceph",
];

impl std::fmt::Debug for MountEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountEntry")
            .field("source", &bounded_render(&self.source, 256))
            .field("mount_point", &bounded_render(&self.mount_point, 256))
            .field("fs_type", &bounded_render(&self.fs_type, 64))
            .field("options_len", &self.options.len())
            .field(
                "options",
                &self
                    .options
                    .iter()
                    .take(16)
                    .map(|o| bounded_render(o, 64))
                    .collect::<Vec<_>>(),
            )
            .field("dump", &self.dump)
            .field("pass", &self.pass)
            .finish()
    }
}

impl MountEntry {
    pub fn read_only(&self) -> bool {
        // Restrictive on flood/forgery: an options list too large
        // to judge, a read-only segment in any spelling the
        // kernel or a forger might use, or a forbidden character
        // all read as read-only rather than writable.
        if self.options.len() > MAX_OPTIONS {
            return true;
        }
        self.options.iter().any(|o| {
            o.len() > MAX_OPTION_BYTES
                || has_forbidden_text_char(o)
                || o.split(',').any(|seg| {
                    seg.eq_ignore_ascii_case("ro")
                        || seg
                            .chars()
                            .filter(|c| !is_invisible_char(*c) && !c.is_control())
                            .collect::<String>()
                            .eq_ignore_ascii_case("ro")
                })
        })
    }
    pub fn is_pseudo(&self) -> bool {
        // An identity we cannot validate is not a user volume.
        !valid_identity(&self.fs_type) || PSEUDO_FS.contains(&self.fs_type.as_str())
    }
    pub fn is_network(&self) -> bool {
        !valid_identity(&self.fs_type) || NETWORK_FS.contains(&self.fs_type.as_str())
    }
    /// tmpfs is real (RAM-backed) storage but not a disk volume.
    pub fn is_tmpfs(&self) -> bool {
        self.fs_type == "tmpfs"
    }
    /// Heuristic only: udisks mounts removable media here.
    pub fn is_removable_hint(&self) -> bool {
        ["/media/", "/run/media/", "/mnt/"]
            .iter()
            .any(|p| self.mount_point.starts_with(p))
    }
    pub fn is_system_mount(&self) -> bool {
        !valid_mount_point(&self.mount_point)
            || self.is_pseudo()
            || matches!(
                self.mount_point.as_str(),
                "/dev" | "/proc" | "/sys" | "/run" | "/dev/pts" | "/dev/shm"
            )
    }
    pub fn display_name(&self) -> String {
        if self.mount_point == "/" {
            format!("System ({})", bounded_render(&self.source, 128))
        } else if self.mount_point.len() <= MAX_PATH_BYTES {
            match Path::new(&self.mount_point)
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
            {
                Some(name) => bounded_render(name, 128),
                None => bounded_render(&self.mount_point, 128),
            }
        } else {
            bounded_render(&self.mount_point, 128)
        }
    }
}

/// `/proc/mounts` escapes space/tab/newline/backslash as octal
/// (`\040` etc.). Invalid escapes are left as-is.
pub fn unescape_mount_field(s: &str) -> String {
    if s.len() > MAX_FIELD_BYTES {
        // Refuse before allocating: an over-long field is not a
        // mount identity, and truncating it could invent one.
        return String::new();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') as u32 * 64
                + (bytes[i + 2] - b'0') as u32 * 8
                + (bytes[i + 3] - b'0') as u32;
            out.push(v as u8);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse `/proc/mounts`: `source target fstype options dump pass`.
/// Malformed lines are skipped, never a panic.
pub fn parse_proc_mounts(text: &str) -> Vec<MountEntry> {
    let mut out: Vec<MountEntry> = Vec::new();
    for line in text.lines() {
        if out.len() >= MAX_MOUNTS {
            break;
        }
        // Judge length before splitting/cloning any field.
        if line.len() > MAX_LINE_BYTES {
            continue;
        }
        let mut f = line.split_whitespace();
        let (Some(source), Some(mount_point), Some(fs_type), Some(options)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        if source.len() > MAX_FIELD_BYTES
            || mount_point.len() > MAX_FIELD_BYTES
            || !valid_identity(fs_type)
        {
            continue;
        }
        let mut opts: Vec<String> = Vec::new();
        let mut opts_ok = true;
        for o in options.split(',') {
            if opts.len() >= MAX_OPTIONS || o.len() > MAX_OPTION_BYTES {
                opts_ok = false;
                break;
            }
            opts.push(o.to_string());
        }
        if !opts_ok {
            continue;
        }
        let entry = MountEntry {
            source: unescape_mount_field(source),
            mount_point: unescape_mount_field(mount_point),
            fs_type: fs_type.to_string(),
            options: opts,
            dump: f.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            pass: f.next().and_then(|v| v.parse().ok()).unwrap_or(0),
        };
        // Decoded control/invisible identities never enter the
        // model, however they were octal-escaped.
        if valid_mount(&entry) {
            out.push(entry);
        }
    }
    out
}

/// Volumes worth showing on a Storage page: no pseudo filesystems,
/// overmounts collapse to the last entry for a mount point (that is
/// the one actually visible), root first then by mount point.
/// Bind mounts of one source at several points are kept (each is a
/// real place files can go) unless `dedupe_source` is set.
pub fn visible_volumes(mounts: &[MountEntry], include_tmpfs: bool) -> Vec<MountEntry> {
    let mut by_point: BTreeMap<&str, &MountEntry> = BTreeMap::new();
    for m in mounts {
        // Length/identity judged before any clone; the map is
        // capped, while an overmount of a known point still
        // updates it (last wins) past the cap.
        if !valid_mount(m) || m.is_pseudo() || (m.is_tmpfs() && !include_tmpfs) {
            continue;
        }
        if by_point.len() >= MAX_MOUNTS && !by_point.contains_key(m.mount_point.as_str()) {
            continue;
        }
        by_point.insert(m.mount_point.as_str(), m); // last wins
    }
    let mut out: Vec<MountEntry> = by_point.into_values().cloned().collect();
    out.sort_by(|a, b| {
        (a.mount_point != "/")
            .cmp(&(b.mount_point != "/"))
            .then(a.mount_point.cmp(&b.mount_point))
    });
    out
}

/// Longest-prefix mount containing `path` (component-wise, so
/// `/home2` is not under `/home`).
pub fn mount_for_path<'a>(mounts: &'a [MountEntry], path: &Path) -> Option<&'a MountEntry> {
    if !path_len_ok(path) {
        return None;
    }
    let mut best: Option<&MountEntry> = None;
    for m in mounts {
        if !valid_mount_point(&m.mount_point) || !path.starts_with(&m.mount_point) {
            continue;
        }
        // Longest prefix; ties keep the last (visible overmount).
        if best.is_none_or(|b| m.mount_point.len() >= b.mount_point.len()) {
            best = Some(m);
        }
    }
    best
}

// ---------- statvfs-like usage ----------

/// The `statvfs(2)` fields the Storage page needs, in block units.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatVfsRaw {
    pub block_size: u64,       // f_bsize
    pub fragment_size: u64,    // f_frsize (unit for block counts)
    pub blocks: u64,           // f_blocks
    pub blocks_free: u64,      // f_bfree (incl. reserved)
    pub blocks_available: u64, // f_bavail (unprivileged)
    pub files: u64,            // f_files (inodes)
    pub files_free: u64,       // f_ffree
    pub files_available: u64,  // f_favail
    pub name_max: u64,         // f_namemax
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpacePressure {
    Ok,
    Watch,    // < 20% available
    Low,      // < 10% available
    Critical, // < 2% available
}

impl SpacePressure {
    pub fn label(self) -> &'static str {
        match self {
            SpacePressure::Ok => "OK",
            SpacePressure::Watch => "Getting full",
            SpacePressure::Low => "Low space",
            SpacePressure::Critical => "Critically low",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VolumeUsage {
    pub total_bytes: u64,
    /// Free including root-reserved blocks.
    pub free_bytes: u64,
    /// Free an unprivileged user can actually use.
    pub available_bytes: u64,
    pub used_bytes: u64,
    /// free - available (ext4 root reserve etc.).
    pub reserved_bytes: u64,
    pub inodes_total: u64,
    pub inodes_available: u64,
}

impl VolumeUsage {
    /// `None` for a degenerate report (zero fragment size / blocks)
    /// rather than inventing a 0-byte volume.
    pub fn from_statvfs(raw: &StatVfsRaw) -> Option<VolumeUsage> {
        let unit = if raw.fragment_size > 0 {
            raw.fragment_size
        } else {
            raw.block_size
        };
        if unit == 0 || raw.blocks == 0 {
            return None;
        }
        let total = raw.blocks.saturating_mul(unit);
        let free = raw.blocks_free.min(raw.blocks).saturating_mul(unit);
        let avail = raw
            .blocks_available
            .min(raw.blocks_free)
            .saturating_mul(unit);
        Some(VolumeUsage {
            total_bytes: total,
            free_bytes: free,
            available_bytes: avail,
            used_bytes: total.saturating_sub(free),
            reserved_bytes: free.saturating_sub(avail),
            inodes_total: raw.files,
            inodes_available: raw.files_available.min(raw.files),
        })
    }
    pub fn used_pct(&self) -> f32 {
        pct_of(self.used_bytes, self.total_bytes)
    }
    pub fn available_pct(&self) -> f32 {
        pct_of(self.available_bytes, self.total_bytes)
    }
    pub fn pressure(&self) -> SpacePressure {
        let p = self.available_pct();
        if self.total_bytes == 0 || p < 2.0 {
            SpacePressure::Critical
        } else if p < 10.0 {
            SpacePressure::Low
        } else if p < 20.0 {
            SpacePressure::Watch
        } else {
            SpacePressure::Ok
        }
    }
    /// Inode exhaustion looks like a full disk with bytes to spare.
    pub fn inode_pressure(&self) -> Option<SpacePressure> {
        if self.inodes_total == 0 {
            return None;
        }
        let p = pct_of(self.inodes_available, self.inodes_total);
        Some(if p < 2.0 {
            SpacePressure::Critical
        } else if p < 10.0 {
            SpacePressure::Low
        } else if p < 20.0 {
            SpacePressure::Watch
        } else {
            SpacePressure::Ok
        })
    }
    pub fn summary(&self) -> String {
        format!(
            "{} used of {} ({} available)",
            human_bytes(self.used_bytes),
            human_bytes(self.total_bytes),
            human_bytes(self.available_bytes)
        )
    }
}

/// Live `statvfs(2)` for a path. Linux/64-bit only; `None`
/// elsewhere or on error, so callers show "unknown".
pub fn probe_statvfs(path: &Path) -> Option<StatVfsRaw> {
    if !path_len_ok(path) {
        return None;
    }
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        // glibc/musl `struct statvfs` begins with unsigned-long
        // fields f_bsize, f_frsize, f_blocks, f_bfree, f_bavail,
        // f_files, f_ffree, f_favail, f_fsid, f_flag, f_namemax.
        // Only those are read; the buffer is oversized so either
        // libc's full struct fits. (Same approach as diskmgr.)
        #[repr(C)]
        struct Statvfs {
            fields: [u64; 16],
        }
        extern "C" {
            fn statvfs(path: *const std::os::raw::c_char, buf: *mut Statvfs) -> i32;
        }
        let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut buf = Statvfs { fields: [0; 16] };
        if unsafe { statvfs(cpath.as_ptr(), &mut buf) } != 0 {
            return None;
        }
        let f = buf.fields;
        // Sanity: a layout mismatch must read as "unknown".
        if f[0] == 0 || f[2] == 0 || f[3] > f[2] {
            return None;
        }
        Some(StatVfsRaw {
            block_size: f[0],
            fragment_size: f[1],
            blocks: f[2],
            blocks_free: f[3],
            blocks_available: f[4],
            files: f[5],
            files_free: f[6],
            files_available: f[7],
            name_max: f[10],
        })
    }
    #[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
    {
        let _ = path;
        None
    }
}

#[derive(Clone, PartialEq)]
pub struct Volume {
    pub mount: MountEntry,
    pub usage: Option<VolumeUsage>,
}

impl std::fmt::Debug for Volume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Volume")
            .field("mount", &self.mount)
            .field("usage", &self.usage)
            .finish()
    }
}

impl Volume {
    pub fn label(&self) -> String {
        format!(
            "{} · {} · {}",
            self.mount.display_name(),
            bounded_render(&self.mount.mount_point, 256),
            bounded_render(&self.mount.fs_type, 64)
        )
    }
}

/// Read the live system: `/proc/mounts` + statvfs per visible
/// volume. Empty (not guessed) where `/proc/mounts` is absent.
pub fn sample_volumes(include_tmpfs: bool) -> Vec<Volume> {
    let Some(text) = crate::read_text_capped(Path::new("/proc/mounts"), 4 * 1024 * 1024) else {
        return Vec::new();
    };
    visible_volumes(&parse_proc_mounts(&text), include_tmpfs)
        .into_iter()
        .map(|mount| {
            let usage = probe_statvfs(Path::new(&mount.mount_point))
                .and_then(|raw| VolumeUsage::from_statvfs(&raw));
            Volume { mount, usage }
        })
        .collect()
}

// ---------- usage by category ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UsageCategory {
    Apps,
    Documents,
    Pictures,
    Videos,
    Music,
    Downloads,
    Desktop,
    TempAndCache,
    Trash,
    System,
    Other,
}

impl UsageCategory {
    pub const ALL: [UsageCategory; 11] = [
        UsageCategory::Apps,
        UsageCategory::Documents,
        UsageCategory::Pictures,
        UsageCategory::Videos,
        UsageCategory::Music,
        UsageCategory::Downloads,
        UsageCategory::Desktop,
        UsageCategory::TempAndCache,
        UsageCategory::Trash,
        UsageCategory::System,
        UsageCategory::Other,
    ];
    pub fn label(self) -> &'static str {
        match self {
            UsageCategory::Apps => "Installed apps",
            UsageCategory::Documents => "Documents",
            UsageCategory::Pictures => "Pictures",
            UsageCategory::Videos => "Videos",
            UsageCategory::Music => "Music",
            UsageCategory::Downloads => "Downloads",
            UsageCategory::Desktop => "Desktop",
            UsageCategory::TempAndCache => "Temporary files & cache",
            UsageCategory::Trash => "Trash",
            UsageCategory::System => "System",
            UsageCategory::Other => "Other",
        }
    }
    /// User content must never be auto-cleaned, only reported.
    pub fn is_user_content(self) -> bool {
        matches!(
            self,
            UsageCategory::Documents
                | UsageCategory::Pictures
                | UsageCategory::Videos
                | UsageCategory::Music
                | UsageCategory::Downloads
                | UsageCategory::Desktop
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CategoryUsage {
    pub category: UsageCategory,
    pub bytes: u64,
    pub file_count: u64,
}

impl Default for UsageCategory {
    fn default() -> Self {
        UsageCategory::Other
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct CategoryBreakdown {
    /// Non-zero categories, largest first.
    pub entries: Vec<CategoryUsage>,
    pub accounted_bytes: u64,
    /// Volume used bytes no category claimed (may be 0).
    pub unaccounted_bytes: u64,
}

impl std::fmt::Debug for CategoryBreakdown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CategoryBreakdown")
            .field("entries_len", &self.entries.len())
            .field("entries", &self.entries.iter().take(16).collect::<Vec<_>>())
            .field("accounted_bytes", &self.accounted_bytes)
            .field("unaccounted_bytes", &self.unaccounted_bytes)
            .finish()
    }
}

pub fn summarize_categories(
    usage: &[CategoryUsage],
    volume: Option<&VolumeUsage>,
) -> CategoryBreakdown {
    let mut merged: BTreeMap<UsageCategory, CategoryUsage> = BTreeMap::new();
    for u in usage {
        let e = merged.entry(u.category).or_insert(CategoryUsage {
            category: u.category,
            ..Default::default()
        });
        e.bytes = e.bytes.saturating_add(u.bytes);
        e.file_count = e.file_count.saturating_add(u.file_count);
    }
    let mut entries: Vec<CategoryUsage> = merged.into_values().filter(|e| e.bytes > 0).collect();
    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.category.cmp(&b.category)));
    // Saturating: per-category merges already saturate, and
    // unvalidated pub byte counts across categories must not
    // panic the summary (accounted is a display total).
    let accounted: u64 = entries
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.bytes));
    CategoryBreakdown {
        unaccounted_bytes: volume
            .map(|v| v.used_bytes.saturating_sub(accounted))
            .unwrap_or(0),
        entries,
        accounted_bytes: accounted,
    }
}

impl CategoryBreakdown {
    pub fn share_pct(&self, e: &CategoryUsage) -> f32 {
        pct_of(e.bytes, self.accounted_bytes)
    }
}

// ---------- temporary files ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TempKind {
    SystemTemp,   // /tmp, /var/tmp
    UserCache,    // ~/.cache (general)
    BrowserCache, // ~/.cache/<browser>
    ThumbnailCache,
    Trash,        // ~/.local/share/Trash
    Logs,         // /var/log, ~/.local/state/*/log
    CrashDumps,   // /var/crash, coredump dirs
    PackageCache, // /var/cache/apt|pacman|dnf, ~/.cache/pip etc.
    Other,
}

impl TempKind {
    pub fn label(self) -> &'static str {
        match self {
            TempKind::SystemTemp => "System temporary files",
            TempKind::UserCache => "App cache",
            TempKind::BrowserCache => "Browser cache",
            TempKind::ThumbnailCache => "Thumbnail cache",
            TempKind::Trash => "Trash",
            TempKind::Logs => "Log files",
            TempKind::CrashDumps => "Crash dumps",
            TempKind::PackageCache => "Package cache",
            TempKind::Other => "Other temporary files",
        }
    }
    /// Safe to clear without asking about each file (age still applies).
    pub fn is_regenerable(self) -> bool {
        matches!(
            self,
            TempKind::SystemTemp
                | TempKind::UserCache
                | TempKind::BrowserCache
                | TempKind::ThumbnailCache
                | TempKind::PackageCache
                | TempKind::CrashDumps
        )
    }
}

/// Classify a path as a known temp/cache/trash location, or `None`
/// (not ours to clean). `home` enables the per-user locations.
pub fn classify_temp_path(path: &Path, home: Option<&Path>) -> Option<TempKind> {
    // Judge lengths before any lossy conversion or clone.
    if !path_len_ok(path) || home.is_some_and(|h| !path_len_ok(h)) {
        return None;
    }
    let owned;
    let raw = path.to_string_lossy();
    let p: &str = if raw.contains('\\') {
        owned = raw.replace('\\', "/");
        &owned
    } else {
        &raw
    };
    // Parent traversal is never a temp location (proof29):
    // `/tmp/../home/...` must not classify as regenerable.
    if p.split('/').any(|seg| seg == "..") {
        return None;
    }
    let under = |root: &str| {
        p == root
            || (p.len() > root.len() && p.starts_with(root) && p.as_bytes()[root.len()] == b'/')
    };
    if under("/var/cache/apt") || under("/var/cache/pacman") || under("/var/cache/dnf") {
        return Some(TempKind::PackageCache);
    }
    if under("/var/crash") || under("/var/lib/systemd/coredump") {
        return Some(TempKind::CrashDumps);
    }
    if under("/var/log") {
        return Some(TempKind::Logs);
    }
    if under("/tmp") || under("/var/tmp") {
        return Some(TempKind::SystemTemp);
    }
    if let Some(home) = home {
        if !home.is_absolute() {
            return None;
        }
        let h_owned;
        let h_raw = home.to_string_lossy();
        let h: &str = if h_raw.contains('\\') {
            h_owned = h_raw.replace('\\', "/");
            &h_owned
        } else {
            &h_raw
        };
        let h = h.trim_end_matches('/');
        if h.is_empty() || h.split('/').any(|seg| seg == "..") {
            return None;
        }
        let rel = p.strip_prefix(h)?.strip_prefix('/')?;
        let mut seg = rel.split('/');
        return match (seg.next(), seg.next(), seg.next(), seg.next()) {
            (Some(".local"), Some("share"), Some("Trash"), _) => Some(TempKind::Trash),
            (Some(".cache"), Some("thumbnails"), _, _) => Some(TempKind::ThumbnailCache),
            (Some(".cache"), Some(app), _, _)
                if matches!(
                    app,
                    "mozilla"
                        | "chromium"
                        | "google-chrome"
                        | "BraveSoftware"
                        | "vivaldi"
                        | "microsoft-edge"
                ) =>
            {
                Some(TempKind::BrowserCache)
            }
            (Some(".cache"), Some(app), _, _)
                if matches!(app, "pip" | "yarn" | "pnpm" | "cargo") =>
            {
                Some(TempKind::PackageCache)
            }
            (Some(".cache"), _, _, _) => Some(TempKind::UserCache),
            (Some(".local"), Some("state"), Some(_), Some("log")) => Some(TempKind::Logs),
            _ => None,
        };
    }
    None
}

#[derive(Clone, PartialEq)]
pub struct TempEntry {
    pub path: PathBuf,
    pub bytes: u64,
    /// Unix seconds; `None` = unknown age (never auto-deleted).
    pub modified_unix: Option<i64>,
    pub is_symlink: bool,
    pub is_dir: bool,
    pub kind: TempKind,
}

impl std::fmt::Debug for TempEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempEntry")
            .field("path", &bounded_render_path(&self.path, 256))
            .field("bytes", &self.bytes)
            .field("modified_unix", &self.modified_unix)
            .field("is_symlink", &self.is_symlink)
            .field("is_dir", &self.is_dir)
            .field("kind", &self.kind)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TempPolicy {
    pub min_age_secs: i64,
    /// Directories are planned only when the caller scanned them
    /// recursively and vouches for the contents.
    pub allow_dirs: bool,
}

impl Default for TempPolicy {
    fn default() -> Self {
        TempPolicy {
            min_age_secs: 7 * 86_400,
            allow_dirs: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    TooRecent,
    Symlink,
    UnknownAge,
    FutureTimestamp,
    Directory,
    /// The temp root itself (`/tmp`, `~/.cache`) or `/`.
    RootItself,
    NotTempLocation,
}

impl SkipReason {
    pub fn label(self) -> &'static str {
        match self {
            SkipReason::TooRecent => "too recent",
            SkipReason::Symlink => "symlink (not followed)",
            SkipReason::UnknownAge => "unknown age",
            SkipReason::FutureTimestamp => "timestamp in the future",
            SkipReason::Directory => "directory (not scanned)",
            SkipReason::RootItself => "temp root itself",
            SkipReason::NotTempLocation => "not a temp location",
        }
    }
}

fn is_temp_root(path: &Path, home: Option<&Path>) -> bool {
    if !path_len_ok(path) {
        return true;
    }
    let p = path.to_string_lossy();
    if matches!(
        p.as_ref(),
        "/" | "/tmp"
            | "/var/tmp"
            | "/var/log"
            | "/var/cache"
            | "/var/cache/apt"
            | "/var/cache/pacman"
            | "/var/cache/dnf"
            | "/var/crash"
            | "/var/lib/systemd/coredump"
    ) {
        return true;
    }
    if let Some(h) = home {
        if !path_len_ok(h) {
            return true;
        }
        // Fixed roots plus per-app cache/log roots: deleting the
        // root itself is never part of a cleanup plan, even when
        // directories are vouched for.
        let fixed = [
            ".cache",
            ".local/share/Trash",
            ".local/share/Trash/files",
            ".local/share/Trash/info",
            ".cache/thumbnails",
        ];
        if fixed.iter().any(|r| path == h.join(r)) {
            return true;
        }
        if let Ok(rel) = path.strip_prefix(h) {
            let seg: Vec<&str> = rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(os) => os.to_str(),
                    _ => None,
                })
                .collect();
            if matches!(seg.as_slice(), [".cache", _])
                || matches!(seg.as_slice(), [".local", "state", _, "log"])
            {
                return true;
            }
        }
    }
    false
}

/// Why an entry may not be auto-cleaned, or `Ok(())` if it may.
/// This is a plan check only; deletion itself is the caller's job
/// and must re-check (TOCTOU) before unlinking.
pub fn temp_eligible(
    e: &TempEntry,
    now_unix: i64,
    policy: &TempPolicy,
    home: Option<&Path>,
) -> Result<(), SkipReason> {
    if !path_len_ok(&e.path) || e.path.components().count() <= 1 || is_temp_root(&e.path, home) {
        return Err(SkipReason::RootItself);
    }
    if classify_temp_path(&e.path, home).is_none() {
        return Err(SkipReason::NotTempLocation);
    }
    if e.is_symlink {
        return Err(SkipReason::Symlink);
    }
    if e.is_dir && !policy.allow_dirs {
        return Err(SkipReason::Directory);
    }
    match e.modified_unix {
        None => Err(SkipReason::UnknownAge),
        Some(m) if m > now_unix => Err(SkipReason::FutureTimestamp),
        Some(m) if now_unix.saturating_sub(m) < policy.min_age_secs.max(0) => {
            Err(SkipReason::TooRecent)
        }
        Some(_) => Ok(()),
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct TempPlan {
    pub eligible: Vec<TempEntry>,
    pub reclaimable_bytes: u64,
    /// (reason, count, bytes) for everything held back.
    pub skipped: Vec<(SkipReason, u64, u64)>,
    pub by_kind: Vec<(TempKind, u64, u64)>, // kind, count, bytes (eligible)
}

impl std::fmt::Debug for TempPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TempPlan")
            .field("eligible_len", &self.eligible.len())
            .field(
                "eligible",
                &self.eligible.iter().take(16).collect::<Vec<_>>(),
            )
            .field("reclaimable_bytes", &self.reclaimable_bytes)
            .field("skipped", &self.skipped)
            .field("by_kind", &self.by_kind)
            .finish()
    }
}

pub fn plan_temp_cleanup(
    entries: &[TempEntry],
    now_unix: i64,
    policy: &TempPolicy,
    home: Option<&Path>,
) -> TempPlan {
    let mut plan = TempPlan::default();
    let mut skipped: BTreeMap<&'static str, (SkipReason, u64, u64)> = BTreeMap::new();
    let mut kinds: BTreeMap<&'static str, (TempKind, u64, u64)> = BTreeMap::new();
    // Bounded top-K selection judged over every entry before
    // cloning any of them: a flood of small entries cannot drop
    // a larger valid tail, and clones never exceed the cap.
    // (bytes, reverse index, entry) in a min-heap by bytes.
    let mut heap: std::collections::BinaryHeap<
        std::cmp::Reverse<(u64, std::cmp::Reverse<usize>, usize)>,
    > = std::collections::BinaryHeap::new();
    for (idx, e) in entries.iter().enumerate() {
        match temp_eligible(e, now_unix, policy, home) {
            Ok(()) => {
                // Kind is re-derived from the path, never trusted
                // from a forged entry.
                let kind = classify_temp_path(&e.path, home).unwrap_or(TempKind::Other);
                plan.reclaimable_bytes = plan.reclaimable_bytes.saturating_add(e.bytes);
                let k = kinds.entry(kind.label()).or_insert((kind, 0, 0));
                k.1 = k.1.saturating_add(1);
                k.2 = k.2.saturating_add(e.bytes);
                if heap.len() < MAX_TEMP_PLAN_ENTRIES {
                    heap.push(std::cmp::Reverse((e.bytes, std::cmp::Reverse(idx), idx)));
                } else if heap
                    .peek()
                    .is_some_and(|std::cmp::Reverse((min_bytes, _, _))| e.bytes > *min_bytes)
                {
                    heap.pop();
                    heap.push(std::cmp::Reverse((e.bytes, std::cmp::Reverse(idx), idx)));
                }
            }
            Err(reason) => {
                let s = skipped.entry(reason.label()).or_insert((reason, 0, 0));
                s.1 = s.1.saturating_add(1);
                s.2 = s.2.saturating_add(e.bytes);
            }
        }
    }
    let mut chosen: Vec<usize> = heap
        .into_iter()
        .map(|std::cmp::Reverse((_, _, idx))| idx)
        .collect();
    chosen.sort_unstable();
    plan.eligible = chosen.into_iter().map(|i| entries[i].clone()).collect();
    plan.eligible.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    plan.skipped = skipped.into_values().collect();
    plan.by_kind = kinds.into_values().collect();
    plan.by_kind.sort_by(|a, b| b.2.cmp(&a.2));
    plan
}

// ---------- cleanup recommendations ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    /// Regenerable; clearing loses nothing.
    Safe,
    /// Probably fine, but a human should glance first.
    Review,
    /// User content; never auto-delete.
    Caution,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::Safe => "Safe",
            Risk::Review => "Review first",
            Risk::Caution => "Your files",
        }
    }
}

/// What a scan found. All byte counts are measured by the caller;
/// this model only turns them into recommendations.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CleanupScan {
    pub temp_bytes: u64,
    pub cache_bytes: u64,
    pub thumbnail_bytes: u64,
    pub trash_bytes: u64,
    pub log_bytes: u64,
    pub crash_dump_bytes: u64,
    pub package_cache_bytes: u64,
    pub old_downloads_bytes: u64,
    pub old_downloads_count: u64,
    pub large_files_bytes: u64,
    pub large_files_count: u64,
    pub duplicate_bytes: u64,
    pub duplicate_count: u64,
    pub volume: Option<VolumeUsage>,
}

#[derive(Clone, PartialEq)]
pub struct Recommendation {
    pub id: &'static str,
    pub title: String,
    pub detail: String,
    pub reclaimable_bytes: u64,
    pub risk: Risk,
    pub action: AgentAction,
    /// Higher = do first (bytes, boosted when space is critical).
    pub priority: u64,
}

impl std::fmt::Debug for Recommendation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recommendation")
            .field("id", &bounded_render(self.id, 64))
            .field("title", &bounded_render(&self.title, 128))
            .field("detail", &bounded_render(&self.detail, 256))
            .field("reclaimable_bytes", &self.reclaimable_bytes)
            .field("risk", &self.risk)
            .field("action", &self.action)
            .field("priority", &self.priority)
            .finish()
    }
}

impl Recommendation {
    pub fn requires_confirmation(&self) -> bool {
        self.risk != Risk::Safe || self.action.always_requires_confirmation()
    }
}

pub const DEFAULT_MIN_RECOMMEND_BYTES: u64 = 100 * 1024 * 1024;

/// Recommendations at or above `min_bytes`, largest first. User
/// content (old downloads, large files, duplicates) is only ever
/// *reported* with `Risk::Caution`; it is never marked safe.
pub fn cleanup_recommendations(scan: &CleanupScan, min_bytes: u64) -> Vec<Recommendation> {
    let critical = scan
        .volume
        .map(|v| v.pressure() == SpacePressure::Critical)
        .unwrap_or(false);
    // When the disk is critical, surface smaller wins too.
    let floor = if critical { min_bytes / 10 } else { min_bytes };
    let mut out = Vec::new();
    let mut push = |id, title: &str, detail: String, bytes: u64, risk, action| {
        if bytes >= floor && bytes > 0 {
            out.push(Recommendation {
                id,
                title: title.to_string(),
                detail,
                reclaimable_bytes: bytes,
                risk,
                action,
                priority: if critical {
                    bytes.saturating_mul(2)
                } else {
                    bytes
                },
            });
        }
    };
    push(
        "cleanup.temp",
        "Temporary files",
        "Files in /tmp and app temp folders; apps recreate them.".into(),
        scan.temp_bytes,
        Risk::Safe,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.cache",
        "App & browser cache",
        "Cached data apps can rebuild; first launch may be slower.".into(),
        scan.cache_bytes,
        Risk::Safe,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.thumbnails",
        "Thumbnail cache",
        "Preview images; regenerated as you browse folders.".into(),
        scan.thumbnail_bytes,
        Risk::Safe,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.trash",
        "Empty the Trash",
        "Files already deleted once; emptying is permanent.".into(),
        scan.trash_bytes,
        Risk::Review,
        AgentAction::EmptyTrash,
    );
    push(
        "cleanup.logs",
        "Old log files",
        "System and app logs beyond the retention window.".into(),
        scan.log_bytes,
        Risk::Review,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.crash_dumps",
        "Crash dumps",
        "Core dumps from crashed apps; only useful for debugging.".into(),
        scan.crash_dump_bytes,
        Risk::Safe,
        AgentAction::DeleteTempFiles,
    );
    push(
        "cleanup.package_cache",
        "Package cache",
        "Downloaded package files; re-downloaded if reinstalled.".into(),
        scan.package_cache_bytes,
        Risk::Safe,
        AgentAction::ClearPackageCache,
    );
    push(
        "cleanup.old_downloads",
        "Old downloads",
        format!(
            "{} file(s) in Downloads untouched for a long time. \
             These are your files; review before deleting.",
            scan.old_downloads_count
        ),
        scan.old_downloads_bytes,
        Risk::Caution,
        AgentAction::DeleteDownloads,
    );
    push(
        "cleanup.large_files",
        "Large files",
        format!(
            "{} very large file(s). Review each one; nothing is \
             deleted automatically.",
            scan.large_files_count
        ),
        scan.large_files_bytes,
        Risk::Caution,
        AgentAction::DeleteLargeFiles,
    );
    push(
        "cleanup.duplicates",
        "Duplicate files",
        format!(
            "{} duplicate copy/copies. Keep at least one of each; \
             review before deleting.",
            scan.duplicate_count
        ),
        scan.duplicate_bytes,
        Risk::Caution,
        AgentAction::DeleteDuplicates,
    );
    out.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.id.cmp(b.id)));
    out
}

/// (safe-to-clear bytes, needs-review bytes) across recommendations.
pub fn reclaimable_totals(recs: &[Recommendation]) -> (u64, u64) {
    let mut safe = 0u64;
    let mut review = 0u64;
    for r in recs {
        if r.requires_confirmation() {
            review = review.saturating_add(r.reclaimable_bytes);
        } else {
            safe = safe.saturating_add(r.reclaimable_bytes);
        }
    }
    (safe, review)
}

// ---------- Storage Sense (automatic cleanup) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cadence {
    Daily,
    Weekly,
    Monthly,
    LowSpaceOnly,
}

impl Cadence {
    pub fn label(self) -> &'static str {
        match self {
            Cadence::Daily => "Every day",
            Cadence::Weekly => "Every week",
            Cadence::Monthly => "Every month",
            Cadence::LowSpaceOnly => "Only when space is low",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Cadence::Daily => "daily",
            Cadence::Weekly => "weekly",
            Cadence::Monthly => "monthly",
            Cadence::LowSpaceOnly => "low-space",
        }
    }
    pub fn from_str(s: &str) -> Option<Cadence> {
        if s.len() > 32 {
            return None;
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "daily" => Some(Cadence::Daily),
            "weekly" => Some(Cadence::Weekly),
            "monthly" => Some(Cadence::Monthly),
            "low-space" | "lowspace" | "low_space" => Some(Cadence::LowSpaceOnly),
            _ => None,
        }
    }
    fn interval_secs(self) -> Option<i64> {
        match self {
            Cadence::Daily => Some(86_400),
            Cadence::Weekly => Some(7 * 86_400),
            Cadence::Monthly => Some(30 * 86_400),
            Cadence::LowSpaceOnly => None,
        }
    }
}

/// Automatic cleanup preferences. `None` day counts mean "never".
/// Downloads default to never: they are user files.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StorageSense {
    pub enabled: bool,
    pub cadence: Cadence,
    pub delete_temp_after_days: Option<u32>,
    pub empty_trash_after_days: Option<u32>,
    pub delete_downloads_after_days: Option<u32>,
    pub clean_package_cache: bool,
    /// Notify (and wait) before a scheduled run deletes anything.
    pub notify_before: bool,
    /// Available-space % at/below which a run triggers early.
    pub low_space_threshold_pct: u8,
}

impl Default for StorageSense {
    fn default() -> Self {
        StorageSense {
            enabled: false,
            cadence: Cadence::Weekly,
            delete_temp_after_days: Some(30),
            empty_trash_after_days: Some(30),
            delete_downloads_after_days: None,
            clean_package_cache: false,
            notify_before: true,
            low_space_threshold_pct: 10,
        }
    }
}

fn valid_days(d: Option<u32>) -> Option<u32> {
    // Forged 0 / absurd ages are "never", never "delete now".
    d.filter(|n| (1..=3650).contains(n))
}

impl StorageSense {
    pub fn any_action_enabled(&self) -> bool {
        valid_days(self.delete_temp_after_days).is_some()
            || valid_days(self.empty_trash_after_days).is_some()
            || valid_days(self.delete_downloads_after_days).is_some()
            || self.clean_package_cache
    }
    /// Due? Low space overrides the schedule; a clock that went
    /// backwards never triggers a run.
    pub fn should_run(
        &self,
        now_unix: i64,
        last_run_unix: Option<i64>,
        available_pct: Option<f32>,
    ) -> bool {
        if !self.enabled || !self.any_action_enabled() {
            return false;
        }
        if let Some(p) = available_pct {
            // Non-finite / out-of-range percentages never trigger
            // a deletion run; the threshold is judged in range.
            if p.is_finite()
                && (0.0..=100.0).contains(&p)
                && p <= self.low_space_threshold_pct.clamp(1, 50) as f32
            {
                return true;
            }
        }
        match (self.cadence.interval_secs(), last_run_unix) {
            (None, _) => false, // low-space only, and space is fine
            (Some(_), None) => true,
            (Some(interval), Some(last)) => {
                now_unix >= last && now_unix.saturating_sub(last) >= interval
            }
        }
    }
    pub fn temp_policy(&self) -> Option<TempPolicy> {
        valid_days(self.delete_temp_after_days).map(|d| TempPolicy {
            min_age_secs: d as i64 * 86_400,
            allow_dirs: false,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlannedAction {
    pub action: AgentAction,
    pub bytes: u64,
    pub requires_confirmation: bool,
}

/// What a Storage Sense run would do, given a scan. Downloads are
/// always confirmation-gated even when a day count is set.
pub fn storage_sense_plan(sense: &StorageSense, scan: &CleanupScan) -> Vec<PlannedAction> {
    let mut out = Vec::new();
    if !sense.enabled {
        return out;
    }
    let confirm = sense.notify_before;
    if valid_days(sense.delete_temp_after_days).is_some() {
        let bytes = scan
            .temp_bytes
            .saturating_add(scan.cache_bytes)
            .saturating_add(scan.thumbnail_bytes)
            .saturating_add(scan.crash_dump_bytes);
        if bytes > 0 {
            out.push(PlannedAction {
                action: AgentAction::DeleteTempFiles,
                bytes,
                requires_confirmation: confirm,
            });
        }
    }
    if valid_days(sense.empty_trash_after_days).is_some() && scan.trash_bytes > 0 {
        out.push(PlannedAction {
            action: AgentAction::EmptyTrash,
            bytes: scan.trash_bytes,
            // Destructive cleanup is never auto-allowed, whatever
            // notify_before says.
            requires_confirmation: true,
        });
    }
    if sense.clean_package_cache && scan.package_cache_bytes > 0 {
        out.push(PlannedAction {
            action: AgentAction::ClearPackageCache,
            bytes: scan.package_cache_bytes,
            requires_confirmation: confirm,
        });
    }
    if valid_days(sense.delete_downloads_after_days).is_some() && scan.old_downloads_bytes > 0 {
        out.push(PlannedAction {
            action: AgentAction::DeleteDownloads,
            bytes: scan.old_downloads_bytes,
            requires_confirmation: true, // user files: always
        });
    }
    out
}

// ---------- save locations ("where new content is saved") ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SaveKind {
    Apps,
    Documents,
    Pictures,
    Music,
    Videos,
    Downloads,
    Screenshots,
    OfflineContent,
}

impl SaveKind {
    pub const ALL: [SaveKind; 8] = [
        SaveKind::Apps,
        SaveKind::Documents,
        SaveKind::Pictures,
        SaveKind::Music,
        SaveKind::Videos,
        SaveKind::Downloads,
        SaveKind::Screenshots,
        SaveKind::OfflineContent,
    ];
    pub fn label(self) -> &'static str {
        match self {
            SaveKind::Apps => "New apps",
            SaveKind::Documents => "New documents",
            SaveKind::Pictures => "New pictures",
            SaveKind::Music => "New music",
            SaveKind::Videos => "New videos",
            SaveKind::Downloads => "New downloads",
            SaveKind::Screenshots => "Screenshots",
            SaveKind::OfflineContent => "Offline content",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            SaveKind::Apps => "apps",
            SaveKind::Documents => "documents",
            SaveKind::Pictures => "pictures",
            SaveKind::Music => "music",
            SaveKind::Videos => "videos",
            SaveKind::Downloads => "downloads",
            SaveKind::Screenshots => "screenshots",
            SaveKind::OfflineContent => "offline",
        }
    }
    pub fn from_key(s: &str) -> Option<SaveKind> {
        if s.len() > 32 {
            return None;
        }
        SaveKind::ALL.iter().copied().find(|k| k.key() == s.trim())
    }
    fn default_subdir(self) -> &'static str {
        match self {
            SaveKind::Apps => ".local/share/applications-data",
            SaveKind::Documents => "Documents",
            SaveKind::Pictures => "Pictures",
            SaveKind::Music => "Music",
            SaveKind::Videos => "Videos",
            SaveKind::Downloads => "Downloads",
            SaveKind::Screenshots => "Pictures/Screenshots",
            SaveKind::OfflineContent => ".local/share/offline",
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct SaveLocations {
    assignments: BTreeMap<SaveKind, PathBuf>,
}

impl std::fmt::Debug for SaveLocations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut map = f.debug_map();
        for (kind, path) in self.assignments.iter().take(16) {
            map.entry(kind, &bounded_render_path(path, 256));
        }
        map.finish()
    }
}

impl SaveLocations {
    pub fn defaults_for_home(home: &Path) -> SaveLocations {
        // A forged home is judged before it is cloned per kind.
        let base: &Path = if path_len_ok(home) && !has_forbidden_text_char(&home.to_string_lossy())
        {
            home
        } else {
            Path::new("")
        };
        SaveLocations {
            assignments: SaveKind::ALL
                .iter()
                .map(|k| (*k, base.join(k.default_subdir())))
                .collect(),
        }
    }
    pub fn get(&self, kind: SaveKind) -> Option<&Path> {
        self.assignments.get(&kind).map(PathBuf::as_path)
    }
    /// Set after validation; on error the old value is kept.
    pub fn set(&mut self, kind: SaveKind, base: PathBuf, volumes: &[Volume]) -> Result<(), String> {
        validate_save_path(&base, volumes)?;
        self.assignments.insert(kind, base);
        Ok(())
    }
    pub fn iter(&self) -> impl Iterator<Item = (SaveKind, &Path)> {
        self.assignments.iter().map(|(k, v)| (*k, v.as_path()))
    }
}

const SYSTEM_DIRS: [&str; 10] = [
    "/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev", "/run", "/var/lib",
];

/// A save location must be absolute, free of `..`, outside system
/// directories, and on a known writable non-pseudo volume with at
/// least some space available. (Existence/creatability is checked
/// by the caller at apply time; this is the model-level gate.)
pub fn validate_save_path(base: &Path, volumes: &[Volume]) -> Result<(), String> {
    // Refuse before cloning or formatting anything: length and
    // identity first, bounded rendering in every message.
    if !path_len_ok(base) {
        return Err(format!(
            "{} is too long to be a save location",
            bounded_render_path(base, 128)
        ));
    }
    let shown = bounded_render_path(base, 256);
    if has_forbidden_text_char(&base.to_string_lossy()) {
        return Err(format!("{shown} contains invisible or control characters"));
    }
    if !base.is_absolute() {
        return Err(format!("{shown} is not an absolute path"));
    }
    if base.components().count() <= 1 {
        return Err(format!("{shown} is a filesystem root"));
    }
    if base.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("{shown} contains '..'"));
    }
    if SYSTEM_DIRS.iter().any(|d| base.starts_with(d)) {
        return Err(format!("{shown} is a system directory"));
    }
    // Longest-prefix volume by reference (no mount clones);
    // ties keep the last, matching visible overmounts.
    let mut best: Option<&Volume> = None;
    for v in volumes {
        if !valid_mount_point(&v.mount.mount_point) || !base.starts_with(&v.mount.mount_point) {
            continue;
        }
        if best.is_none_or(|b| v.mount.mount_point.len() >= b.mount.mount_point.len()) {
            best = Some(v);
        }
    }
    let Some(volume) = best else {
        return Err(format!("no known volume contains {shown}"));
    };
    let mount = &volume.mount;
    if mount.is_pseudo() {
        return Err(format!("{shown} is on a system filesystem"));
    }
    if mount.read_only() {
        return Err(format!(
            "{shown} is on read-only volume {}",
            bounded_render(&mount.mount_point, 128)
        ));
    }
    if let Some(u) = &volume.usage {
        if u.available_bytes == 0 {
            return Err(format!(
                "volume {} is full",
                bounded_render(&mount.mount_point, 128)
            ));
        }
    }
    Ok(())
}

// ---------- disks links / external tools ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskLinkKind {
    OpenInFiles,
    DiskUtility,
    PartitionManager,
    SmartHealth,
    Format,
    Eject,
}

#[derive(Clone, PartialEq)]
pub struct DiskLink {
    pub kind: DiskLinkKind,
    pub label: String,
    pub description: String,
    /// External program to launch, if any (never a shell string).
    pub command: Option<String>,
    pub mount_point: String,
    pub requires_admin: bool,
    pub destructive: bool,
}

/// Command names we will ever suggest launching: bare names only,
/// no paths, flags, or shell metacharacters.
impl std::fmt::Debug for DiskLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskLink")
            .field("kind", &self.kind)
            .field("label", &bounded_render(&self.label, 128))
            .field("description", &bounded_render(&self.description, 256))
            .field(
                "command",
                &self.command.as_deref().map(|c| bounded_render(c, 64)),
            )
            .field("mount_point", &bounded_render(&self.mount_point, 256))
            .field("requires_admin", &self.requires_admin)
            .field("destructive", &self.destructive)
            .finish()
    }
}

pub fn is_safe_command_name(name: &str) -> bool {
    // Bare identity only: no leading flag/dot, no `..`, bounded
    // before scanning.
    valid_identity(name)
}

/// Links for one volume, given which external tools are installed.
/// Format is only ever a link into a disk utility (with admin +
/// destructive flags for the UI to warn on); Crabby never builds a
/// `mkfs` command itself.
pub fn disk_links(volume: &Volume, available_tools: &[&str]) -> Vec<DiskLink> {
    // Refuse before cloning a forged mount point into links an
    // executor might turn into argv.
    if !valid_mount(&volume.mount) {
        return Vec::new();
    }
    let mp = volume.mount.mount_point.clone();
    // One pass over the tool list, exact known names only.
    let (mut gnome_disks, mut partitionmanager, mut smartctl, mut udisksctl) =
        (false, false, false, false);
    for t in available_tools {
        match *t {
            "gnome-disks" => gnome_disks = true,
            "partitionmanager" => partitionmanager = true,
            "smartctl" => smartctl = true,
            "udisksctl" => udisksctl = true,
            _ => {}
        }
    }
    let has = |t: &str| match t {
        "gnome-disks" => gnome_disks,
        "partitionmanager" => partitionmanager,
        "smartctl" => smartctl,
        "udisksctl" => udisksctl,
        _ => false,
    };
    let mut out = vec![DiskLink {
        kind: DiskLinkKind::OpenInFiles,
        label: "Open in Files".into(),
        description: format!("Browse {}", bounded_render(&mp, 256)),
        command: Some("crabbyfiles".into()),
        mount_point: mp.clone(),
        requires_admin: false,
        destructive: false,
    }];
    if has("gnome-disks") {
        out.push(DiskLink {
            kind: DiskLinkKind::DiskUtility,
            label: "Disk utility".into(),
            description: "Volumes, SMART data, benchmarks (GNOME Disks)".into(),
            command: Some("gnome-disks".into()),
            mount_point: mp.clone(),
            requires_admin: false,
            destructive: false,
        });
        out.push(DiskLink {
            kind: DiskLinkKind::SmartHealth,
            label: "Drive health (SMART)".into(),
            description: "Self-test and attributes in GNOME Disks".into(),
            command: Some("gnome-disks".into()),
            mount_point: mp.clone(),
            requires_admin: false,
            destructive: false,
        });
        out.push(DiskLink {
            kind: DiskLinkKind::Format,
            label: "Format…".into(),
            description: "Erases the volume. Opens GNOME Disks; \
                          Crabby does not format directly."
                .into(),
            command: Some("gnome-disks".into()),
            mount_point: mp.clone(),
            requires_admin: true,
            destructive: true,
        });
    } else if has("partitionmanager") {
        out.push(DiskLink {
            kind: DiskLinkKind::PartitionManager,
            label: "Partition manager".into(),
            description: "Partitions and filesystems (KDE Partition Manager)".into(),
            command: Some("partitionmanager".into()),
            mount_point: mp.clone(),
            requires_admin: true,
            destructive: false,
        });
        out.push(DiskLink {
            kind: DiskLinkKind::Format,
            label: "Format…".into(),
            description: "Erases the volume. Opens KDE Partition \
                          Manager; Crabby does not format directly."
                .into(),
            command: Some("partitionmanager".into()),
            mount_point: mp.clone(),
            requires_admin: true,
            destructive: true,
        });
    }
    if has("smartctl") && !has("gnome-disks") {
        out.push(DiskLink {
            kind: DiskLinkKind::SmartHealth,
            label: "Drive health (SMART)".into(),
            description: "smartctl health summary".into(),
            command: Some("smartctl".into()),
            mount_point: mp.clone(),
            requires_admin: true,
            destructive: false,
        });
    }
    if volume.mount.is_removable_hint() && !volume.mount.read_only() {
        out.push(DiskLink {
            kind: DiskLinkKind::Eject,
            label: "Eject".into(),
            description: "Safely remove this volume".into(),
            command: has("udisksctl").then(|| "udisksctl".to_string()),
            mount_point: mp,
            requires_admin: false,
            destructive: false,
        });
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmartStatus {
    Passed,
    Failed,
    Unknown,
}

/// Parse the health line of `smartctl -H` output. Anything
/// unrecognised is `Unknown`, never assumed healthy.
pub fn parse_smart_health(text: &str) -> SmartStatus {
    let mut scanned = 0usize;
    for line in text.lines() {
        scanned = scanned.saturating_add(line.len());
        if scanned > MAX_SCAN_BYTES {
            return SmartStatus::Unknown;
        }
        // Judge length before lowercasing/cloning the line.
        if line.len() > MAX_LINE_BYTES {
            continue;
        }
        let l = line.to_ascii_lowercase();
        if l.contains("overall-health") || l.contains("smart health status") {
            // Whole-word result tokens only, failure first: a
            // substring scan read "FAILED! … has not passed" as
            // Passed because "passed" was checked first.
            let words: Vec<&str> = l
                .split(|c: char| !c.is_ascii_alphabetic())
                .filter(|w| !w.is_empty())
                .collect();
            if words.iter().any(|w| matches!(*w, "failed" | "failing")) {
                return SmartStatus::Failed;
            }
            let negated = words
                .windows(2)
                .any(|w| matches!(w[0], "not" | "never") && matches!(w[1], "passed" | "ok"));
            if !negated && words.iter().any(|w| matches!(*w, "passed" | "ok")) {
                return SmartStatus::Passed;
            }
            return SmartStatus::Unknown;
        }
    }
    SmartStatus::Unknown
}

// ---------- agent actions, permissions, audit ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentAction {
    ScanVolumes,
    RecommendCleanup,
    DeleteTempFiles,
    EmptyTrash,
    ClearPackageCache,
    DeleteDownloads,
    DeleteLargeFiles,
    DeleteDuplicates,
    ChangeSaveLocation,
    EjectVolume,
    FormatVolume,
    PartitionDisk,
}

impl AgentAction {
    pub const ALL: [AgentAction; 12] = [
        AgentAction::ScanVolumes,
        AgentAction::RecommendCleanup,
        AgentAction::DeleteTempFiles,
        AgentAction::EmptyTrash,
        AgentAction::ClearPackageCache,
        AgentAction::DeleteDownloads,
        AgentAction::DeleteLargeFiles,
        AgentAction::DeleteDuplicates,
        AgentAction::ChangeSaveLocation,
        AgentAction::EjectVolume,
        AgentAction::FormatVolume,
        AgentAction::PartitionDisk,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentAction::ScanVolumes => "Scan volumes",
            AgentAction::RecommendCleanup => "Recommend cleanup",
            AgentAction::DeleteTempFiles => "Delete temporary files",
            AgentAction::EmptyTrash => "Empty Trash",
            AgentAction::ClearPackageCache => "Clear package cache",
            AgentAction::DeleteDownloads => "Delete old downloads",
            AgentAction::DeleteLargeFiles => "Delete large files",
            AgentAction::DeleteDuplicates => "Delete duplicates",
            AgentAction::ChangeSaveLocation => "Change save location",
            AgentAction::EjectVolume => "Eject volume",
            AgentAction::FormatVolume => "Format volume",
            AgentAction::PartitionDisk => "Partition disk",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            AgentAction::ScanVolumes => "scan",
            AgentAction::RecommendCleanup => "recommend",
            AgentAction::DeleteTempFiles => "delete_temp",
            AgentAction::EmptyTrash => "empty_trash",
            AgentAction::DeleteDownloads => "delete_downloads",
            AgentAction::DeleteLargeFiles => "delete_large",
            AgentAction::DeleteDuplicates => "delete_duplicates",
            AgentAction::ChangeSaveLocation => "change_save_location",
            AgentAction::EjectVolume => "eject",
            AgentAction::FormatVolume => "format",
            AgentAction::PartitionDisk => "partition",
            AgentAction::ClearPackageCache => "clear_package_cache",
        }
    }
    pub fn from_key(s: &str) -> Option<AgentAction> {
        if s.len() > 32 {
            return None;
        }
        AgentAction::ALL
            .iter()
            .copied()
            .find(|a| a.key() == s.trim())
    }
    pub fn risk(self) -> Risk {
        match self {
            AgentAction::ScanVolumes
            | AgentAction::RecommendCleanup
            | AgentAction::DeleteTempFiles
            | AgentAction::ClearPackageCache => Risk::Safe,
            AgentAction::EmptyTrash
            | AgentAction::ChangeSaveLocation
            | AgentAction::EjectVolume => Risk::Review,
            AgentAction::DeleteDownloads
            | AgentAction::DeleteLargeFiles
            | AgentAction::DeleteDuplicates
            | AgentAction::FormatVolume
            | AgentAction::PartitionDisk => Risk::Caution,
        }
    }
    /// Deletes user content or is irreversible.
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            AgentAction::DeleteDownloads
                | AgentAction::DeleteLargeFiles
                | AgentAction::DeleteDuplicates
                | AgentAction::FormatVolume
                | AgentAction::PartitionDisk
        )
    }
    /// An agent may never do this, whatever the config says.
    pub fn agent_forbidden(self) -> bool {
        matches!(self, AgentAction::FormatVolume | AgentAction::PartitionDisk)
    }
    pub fn always_requires_confirmation(self) -> bool {
        self.is_destructive()
            || matches!(
                self,
                AgentAction::EmptyTrash | AgentAction::ChangeSaveLocation
            )
    }
    pub fn deletes_bytes(self) -> bool {
        matches!(
            self,
            AgentAction::DeleteTempFiles
                | AgentAction::EmptyTrash
                | AgentAction::ClearPackageCache
                | AgentAction::DeleteDownloads
                | AgentAction::DeleteLargeFiles
                | AgentAction::DeleteDuplicates
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Deny,
    Ask,
    Allow,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Deny => "deny",
            Permission::Ask => "ask",
            Permission::Allow => "allow",
        }
    }
    pub fn from_str(s: &str) -> Option<Permission> {
        if s.len() > 16 {
            return None;
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "deny" => Some(Permission::Deny),
            "ask" => Some(Permission::Ask),
            "allow" => Some(Permission::Allow),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct AgentPolicy {
    permissions: BTreeMap<AgentAction, Permission>,
    /// Cap on bytes one unattended (Allow) deletion may reclaim.
    pub max_auto_delete_bytes: u64,
    pub require_audit: bool,
}

impl std::fmt::Debug for AgentPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentPolicy")
            .field("permissions", &self.permissions)
            .field("max_auto_delete_bytes", &self.max_auto_delete_bytes)
            .field("require_audit", &self.require_audit)
            .finish()
    }
}

impl Default for AgentPolicy {
    fn default() -> Self {
        let mut permissions = BTreeMap::new();
        for a in AgentAction::ALL {
            permissions.insert(
                a,
                match a {
                    AgentAction::ScanVolumes | AgentAction::RecommendCleanup => Permission::Allow,
                    AgentAction::FormatVolume | AgentAction::PartitionDisk => Permission::Deny,
                    _ => Permission::Ask,
                },
            );
        }
        AgentPolicy {
            permissions,
            max_auto_delete_bytes: 1024 * 1024 * 1024,
            require_audit: true,
        }
    }
}

impl AgentPolicy {
    pub fn permission(&self, action: AgentAction) -> Permission {
        self.permissions
            .get(&action)
            .copied()
            .unwrap_or(Permission::Ask)
    }
    pub fn set_permission(&mut self, action: AgentAction, p: Permission) {
        self.permissions.insert(action, p);
    }
    pub fn iter(&self) -> impl Iterator<Item = (AgentAction, Permission)> + '_ {
        AgentAction::ALL.iter().map(|a| (*a, self.permission(*a)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionOutcome {
    Allowed,
    NeedsConfirmation,
    Denied,
}

#[derive(Clone, PartialEq)]
pub struct Decision {
    pub outcome: DecisionOutcome,
    pub reason: String,
}

impl std::fmt::Debug for Decision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decision")
            .field("outcome", &self.outcome)
            .field("reason", &bounded_render(&self.reason, 256))
            .finish()
    }
}

/// Gate one agent action. `user_confirmed` means the user approved
/// this specific action (with its byte count) in the UI.
/// Rules, in order: forbidden actions are always denied to an
/// agent; Deny blocks the agent (user does it manually); Allow is
/// downgraded to Ask for destructive/always-confirm actions and
/// when the byte cap is exceeded; Ask needs confirmation.
pub fn authorize(
    policy: &AgentPolicy,
    action: AgentAction,
    bytes: u64,
    user_confirmed: bool,
) -> Decision {
    let deny = |reason: &str| Decision {
        outcome: DecisionOutcome::Denied,
        reason: reason.to_string(),
    };
    if action.agent_forbidden() {
        return deny("agents may never format or partition disks; use a disk utility manually");
    }
    match policy.permission(action) {
        Permission::Deny => deny("permission is deny; the user must do this manually"),
        Permission::Ask => {
            if user_confirmed {
                Decision {
                    outcome: DecisionOutcome::Allowed,
                    reason: "user confirmed".into(),
                }
            } else {
                Decision {
                    outcome: DecisionOutcome::NeedsConfirmation,
                    reason: "permission is ask".into(),
                }
            }
        }
        Permission::Allow => {
            if action.always_requires_confirmation() && !user_confirmed {
                Decision {
                    outcome: DecisionOutcome::NeedsConfirmation,
                    reason: "this action always requires confirmation".into(),
                }
            } else if action.deletes_bytes()
                && bytes > policy.max_auto_delete_bytes
                && !user_confirmed
            {
                Decision {
                    outcome: DecisionOutcome::NeedsConfirmation,
                    reason: format!(
                        "{} exceeds the {} unattended-deletion cap",
                        human_bytes(bytes),
                        human_bytes(policy.max_auto_delete_bytes)
                    ),
                }
            } else {
                Decision {
                    outcome: DecisionOutcome::Allowed,
                    reason: "permission is allow".into(),
                }
            }
        }
    }
}

#[derive(Clone, PartialEq)]
pub struct AuditEntry {
    pub unix: i64,
    pub actor: String,
    pub action: AgentAction,
    pub target: String,
    pub bytes: u64,
    pub outcome: DecisionOutcome,
    pub detail: String,
}

impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("unix", &self.unix)
            .field("actor", &bounded_render(&self.actor, 128))
            .field("action", &self.action)
            .field("target", &bounded_render(&self.target, 256))
            .field("bytes", &self.bytes)
            .field("outcome", &self.outcome)
            .field("detail", &bounded_render(&self.detail, 256))
            .finish()
    }
}

/// Neutralise and bound one audit field judged from a bounded
/// prefix: control/invisible characters (including bidi, tags,
/// fillers, Braille blank) become spaces so a crafted path
/// cannot forge lines or spoof the reader, credential-shaped
/// assignments are redacted whole, and at most 256 chars are
/// kept with true length + tail hash on overflow.
fn audit_clean(s: &str) -> String {
    // Credential judgement on the bounded folded prefix: a
    // credential key segment followed by an assignment marker.
    // Benign prose naming the topic without assigning a value
    // (password policy, token count) stays exact.
    let prefix: String = s.chars().take(512).collect();
    let folded: String = prefix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();
    let has_assignment = prefix.contains('=') || prefix.contains(':');
    if has_assignment {
        const NEEDLES: [&str; 16] = [
            "password",
            "passwd",
            "passphrase",
            "passcode",
            "secret",
            "token",
            "apikey",
            "api key",
            "authorization",
            "cookie",
            "session",
            "credential",
            "privatekey",
            "private key",
            "accesskey",
            "authkey",
        ];
        if NEEDLES.iter().any(|n| folded.contains(n)) {
            return "[redacted]".to_string();
        }
    }
    let mut out = String::new();
    let mut truncated = false;
    for (i, c) in s.chars().enumerate() {
        if i >= 256 {
            truncated = true;
            break;
        }
        if c.is_control() || is_invisible_char(c) {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    let out = out.trim().to_string();
    if truncated {
        format!(
            "{out}...({} bytes, {:016x})",
            s.len(),
            tail_hash(s.as_bytes())
        )
    } else {
        out
    }
}

impl AuditEntry {
    /// One TSV line: unix, actor, action-key, target, bytes,
    /// outcome, detail. Control characters are neutralised so a
    /// crafted path cannot forge extra audit lines.
    pub fn to_line(&self) -> String {
        let outcome = match self.outcome {
            DecisionOutcome::Allowed => "allowed",
            DecisionOutcome::NeedsConfirmation => "needs-confirmation",
            DecisionOutcome::Denied => "denied",
        };
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.unix,
            audit_clean(&self.actor),
            self.action.key(),
            audit_clean(&self.target),
            self.bytes,
            outcome,
            audit_clean(&self.detail)
        )
    }
    pub fn parse_line(line: &str) -> Option<AuditEntry> {
        // Judge length before splitting/cloning any field.
        if line.len() > MAX_LINE_BYTES {
            return None;
        }
        let f: Vec<&str> = line.trim_end_matches(['\n', '\r']).split('\t').collect();
        if f.len() != 7
            || f.iter().any(|field| field.len() > 2048)
            || [f[1], f[3], f[6]]
                .iter()
                .any(|field| has_forbidden_text_char(field))
        {
            return None;
        }
        Some(AuditEntry {
            unix: f[0].parse().ok()?,
            actor: f[1].to_string(),
            action: AgentAction::from_key(f[2])?,
            target: f[3].to_string(),
            bytes: f[4].parse().ok()?,
            outcome: match f[5] {
                "allowed" => DecisionOutcome::Allowed,
                "needs-confirmation" => DecisionOutcome::NeedsConfirmation,
                "denied" => DecisionOutcome::Denied,
                _ => return None,
            },
            detail: f[6].to_string(),
        })
    }
}

#[derive(Clone)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    pub max: usize,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("entries_len", &self.entries.len())
            .field("entries", &self.entries.iter().take(16).collect::<Vec<_>>())
            .field("max", &self.max)
            .finish()
    }
}

impl Default for AuditLog {
    fn default() -> Self {
        AuditLog {
            entries: Vec::new(),
            max: 500,
        }
    }
}

impl AuditLog {
    pub fn record(&mut self, mut entry: AuditEntry) {
        // Stored entries are bounded/redacted at the gate, so no
        // later sink (text, Debug, summary) can flood or leak.
        entry.actor = audit_clean(&entry.actor);
        entry.target = audit_clean(&entry.target);
        entry.detail = audit_clean(&entry.detail);
        self.entries.push(entry);
        let max = self.max.clamp(1, MAX_AUDIT_ENTRIES);
        if self.entries.len() > max {
            self.entries.drain(..self.entries.len() - max);
        }
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// (allowed, needs-confirmation, denied, bytes reclaimed allowed)
    pub fn summary(&self) -> (u64, u64, u64, u64) {
        let (mut a, mut n, mut d, mut bytes) = (0, 0, 0, 0u64);
        for e in &self.entries {
            match e.outcome {
                DecisionOutcome::Allowed => {
                    a += 1;
                    if e.action.deletes_bytes() {
                        bytes = bytes.saturating_add(e.bytes);
                    }
                }
                DecisionOutcome::NeedsConfirmation => n += 1,
                DecisionOutcome::Denied => d += 1,
            }
        }
        (a, n, d, bytes)
    }
    pub fn to_text(&self) -> String {
        self.entries
            .iter()
            .map(|e| e.to_line())
            .collect::<Vec<_>>()
            .join("\n")
    }
    pub fn parse_text(text: &str) -> AuditLog {
        // Keep only the last bounded window of line references
        // before parsing/cloning any of them, so a flood cannot
        // make recording quadratic and the valid tail survives.
        let mut window: std::collections::VecDeque<&str> = std::collections::VecDeque::new();
        for line in text.lines() {
            if line.len() > MAX_LINE_BYTES {
                continue;
            }
            if window.len() >= MAX_AUDIT_ENTRIES {
                window.pop_front();
            }
            window.push_back(line);
        }
        let mut log = AuditLog::default();
        for line in window {
            if let Some(e) = AuditEntry::parse_line(line) {
                log.record(e);
            }
        }
        log
    }
}

// ---------- persisted config + validation ----------

#[derive(Clone, PartialEq)]
pub struct StorageSettings {
    pub sense: StorageSense,
    pub save_locations: SaveLocations,
    pub agent: AgentPolicy,
    pub low_space_warn_pct: u8,
    pub cleanup_min_recommend_bytes: u64,
    pub show_system_volumes: bool,
}

impl std::fmt::Debug for StorageSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageSettings")
            .field("sense", &self.sense)
            .field("save_locations", &self.save_locations)
            .field("agent", &self.agent)
            .field("low_space_warn_pct", &self.low_space_warn_pct)
            .field(
                "cleanup_min_recommend_bytes",
                &self.cleanup_min_recommend_bytes,
            )
            .field("show_system_volumes", &self.show_system_volumes)
            .finish()
    }
}

/// Fold a config key to its identity: case, separators,
/// fullwidth/circled forms, common confusables, combining
/// marks, and invisible/default-ignorable characters are all
/// dropped or mapped, so a respelled restrictive key judges as
/// itself and cannot bypass first-wins duplicate protection.
/// Caller bounds the input length before folding.
fn fold_config_key(key: &str) -> String {
    let mut out = String::new();
    for c in key.chars() {
        if c.is_control() || is_invisible_char(c) {
            continue;
        }
        // Combining marks: a mark on a visible base folds to the
        // base; a combining-only spelling folds to nothing.
        if matches!(c,
            '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
            | '\u{0591}'..='\u{05bd}' | '\u{0610}'..='\u{061a}'
            | '\u{064b}'..='\u{065f}' | '\u{0670}'
            | '\u{06d6}'..='\u{06dc}' | '\u{0e31}'
            | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
            | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
        {
            continue;
        }
        let mapped = match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            '\u{24b6}'..='\u{24cf}' => {
                char::from_u32(c as u32 - 0x24b6 + u32::from(b'a')).unwrap_or(c)
            }
            '\u{24d0}'..='\u{24e9}' => {
                char::from_u32(c as u32 - 0x24d0 + u32::from(b'a')).unwrap_or(c)
            }
            // Cyrillic / Greek lookalikes of Latin letters.
            '\u{0430}' | '\u{03b1}' => 'a',
            '\u{0435}' | '\u{03b5}' => 'e',
            '\u{043e}' | '\u{03bf}' => 'o',
            '\u{0440}' | '\u{03c1}' => 'p',
            '\u{0441}' => 'c',
            '\u{0445}' | '\u{03c7}' => 'x',
            '\u{0443}' => 'y',
            '\u{0456}' | '\u{0458}' => 'i',
            '\u{0455}' => 's',
            '\u{04bb}' => 'h',
            '\u{043a}' => 'k',
            '\u{043c}' => 'm',
            '\u{043d}' => 'h',
            '\u{0442}' => 't',
            '\u{0432}' => 'b',
            '\u{0433}' => 'r',
            '\u{0434}' => 'd',
            '\u{0437}' => '3',
            '\u{043b}' => 'n',
            '\u{043f}' => 'n',
            '\u{0444}' => 'o',
            '\u{0446}' => 'u',
            '\u{0447}' => '4',
            '\u{0448}' => 'w',
            '\u{0449}' => 'w',
            '\u{044a}' => 'b',
            '\u{044b}' => 'b',
            '\u{044c}' => 'b',
            '\u{044d}' => 'e',
            '\u{044e}' => 'o',
            '\u{044f}' => 'r',
            '\u{0410}' => 'a',
            '\u{0412}' => 'b',
            '\u{0415}' => 'e',
            '\u{041a}' => 'k',
            '\u{041c}' => 'm',
            '\u{041d}' => 'h',
            '\u{041e}' => 'o',
            '\u{0420}' => 'p',
            '\u{0421}' => 'c',
            '\u{0422}' => 't',
            '\u{0425}' => 'x',
            // Accented Latin folds to its base letter.
            '\u{00e0}'..='\u{00e5}' | '\u{00c0}'..='\u{00c5}' => 'a',
            '\u{00e8}'..='\u{00eb}' | '\u{00c8}'..='\u{00cb}' => 'e',
            '\u{00ec}'..='\u{00ef}' | '\u{00cc}'..='\u{00cf}' => 'i',
            '\u{00f2}'..='\u{00f6}' | '\u{00d2}'..='\u{00d6}' => 'o',
            '\u{00f9}'..='\u{00fc}' | '\u{00d9}'..='\u{00dc}' => 'u',
            '\u{00fd}' | '\u{00ff}' | '\u{00dd}' => 'y',
            '\u{00f1}' | '\u{00d1}' => 'n',
            '\u{00e7}' | '\u{00c7}' => 'c',
            _ => c,
        };
        if mapped.is_ascii_alphanumeric() {
            out.push(mapped.to_ascii_lowercase());
        }
        // Every separator / punctuation spelling is dropped.
    }
    out
}

/// Folded identity -> canonical key, including save/agent keys.
fn canonical_storage_key(folded: &str) -> Option<&'static str> {
    Some(match folded {
        "storagesenseenabled" => "storage_sense.enabled",
        "storagesensecadence" => "storage_sense.cadence",
        "storagesensetempdays" => "storage_sense.temp_days",
        "storagesensetrashdays" => "storage_sense.trash_days",
        "storagesensedownloadsdays" => "storage_sense.downloads_days",
        "storagesensepackagecache" => "storage_sense.package_cache",
        "storagesensenotifybefore" => "storage_sense.notify_before",
        "storagesenselowspacepct" => "storage_sense.low_space_pct",
        "storagelowspacewarnpct" => "storage.low_space_warn_pct",
        "cleanupminrecommendbytes" => "cleanup.min_recommend_bytes",
        "uishowsystemvolumes" => "ui.show_system_volumes",
        "agentmaxautodeletebytes" => "agent.max_auto_delete_bytes",
        "agentrequireaudit" => "agent.require_audit",
        "saveapps" => "save.apps",
        "savedocuments" => "save.documents",
        "savepictures" => "save.pictures",
        "savemusic" => "save.music",
        "savevideos" => "save.videos",
        "savedownloads" => "save.downloads",
        "savescreenshots" => "save.screenshots",
        "saveoffline" => "save.offline",
        "agentscan" => "agent.scan",
        "agentrecommend" => "agent.recommend",
        "agentdeletetemp" => "agent.delete_temp",
        "agentemptytrash" => "agent.empty_trash",
        "agentclearpackagecache" => "agent.clear_package_cache",
        "agentdeletedownloads" => "agent.delete_downloads",
        "agentdeletelarge" => "agent.delete_large",
        "agentdeleteduplicates" => "agent.delete_duplicates",
        "agentchangesavelocation" => "agent.change_save_location",
        "agenteject" => "agent.eject",
        "agentformat" => "agent.format",
        "agentpartition" => "agent.partition",
        _ => return None,
    })
}

/// Apply one judged config key. `exact` is the canonical
/// spelling; a respelled key or a wrong-typed/flooded value
/// (`value: None`) yields the restrictive candidate. First
/// occurrence sets, duplicates merge most-restrictive, and
/// save locations keep the first exact valid value.
fn apply_storage_key(
    s: &mut StorageSettings,
    seen: &mut std::collections::HashSet<&'static str>,
    canon: &'static str,
    exact: bool,
    value: Option<&str>,
) {
    let first = seen.insert(canon);
    let boolean = |v: Option<&str>| -> Option<bool> {
        let v = v?;
        if v.len() > 16 {
            return None;
        }
        match v.to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" => Some(true),
            "false" | "no" | "off" => Some(false),
            _ => None,
        }
    };
    let days = |v: Option<&str>| -> Option<Option<u32>> {
        let v = v?;
        if v.len() > 16 {
            return None;
        }
        if v.eq_ignore_ascii_case("never") {
            return Some(None);
        }
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        v.parse::<u32>().ok().map(|n| (n > 0).then_some(n))
    };
    let uint = |v: Option<&str>| -> Option<u64> {
        let v = v?;
        if v.is_empty() || v.len() > 20 || !v.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        v.parse::<u64>().ok()
    };
    // Boolean keys: restrictive value + merge direction.
    let bool_key = |restrictive: bool| -> bool {
        if exact {
            boolean(value).unwrap_or(restrictive)
        } else {
            restrictive
        }
    };
    match canon {
        "storage_sense.enabled" => {
            let c = bool_key(false);
            s.sense.enabled = if first { c } else { s.sense.enabled && c };
        }
        "storage_sense.package_cache" => {
            let c = bool_key(false);
            s.sense.clean_package_cache = if first {
                c
            } else {
                s.sense.clean_package_cache && c
            };
        }
        "ui.show_system_volumes" => {
            let c = bool_key(false);
            s.show_system_volumes = if first { c } else { s.show_system_volumes && c };
        }
        "storage_sense.notify_before" => {
            let c = bool_key(true);
            s.sense.notify_before = if first { c } else { s.sense.notify_before || c };
        }
        "agent.require_audit" => {
            let c = bool_key(true);
            s.agent.require_audit = if first { c } else { s.agent.require_audit || c };
        }
        "storage_sense.cadence" => {
            let rank = |c: Cadence| match c {
                Cadence::Daily => 0,
                Cadence::Weekly => 1,
                Cadence::Monthly => 2,
                Cadence::LowSpaceOnly => 3,
            };
            let candidate = if exact {
                value.and_then(Cadence::from_str).unwrap_or(Cadence::Weekly)
            } else {
                Cadence::LowSpaceOnly
            };
            if first || rank(candidate) > rank(s.sense.cadence) {
                s.sense.cadence = candidate;
            }
        }
        "storage_sense.temp_days" | "storage_sense.trash_days" | "storage_sense.downloads_days" => {
            let candidate = if exact {
                days(value).unwrap_or(None)
            } else {
                None
            };
            let slot = match canon {
                "storage_sense.temp_days" => &mut s.sense.delete_temp_after_days,
                "storage_sense.trash_days" => &mut s.sense.empty_trash_after_days,
                _ => &mut s.sense.delete_downloads_after_days,
            };
            *slot = if first {
                candidate
            } else {
                match (*slot, candidate) {
                    (None, _) | (_, None) => None,
                    (Some(a), Some(b)) => Some(a.max(b)),
                }
            };
        }
        "storage_sense.low_space_pct" => {
            let candidate = if exact {
                uint(value).and_then(|n| u8::try_from(n).ok()).unwrap_or(1)
            } else {
                1
            };
            s.sense.low_space_threshold_pct = if first {
                candidate
            } else {
                s.sense.low_space_threshold_pct.min(candidate)
            };
        }
        "storage.low_space_warn_pct" => {
            let candidate = if exact {
                uint(value).and_then(|n| u8::try_from(n).ok()).unwrap_or(50)
            } else {
                50
            };
            // Warning threshold is not a deletion gate; first
            // value wins (proof29 pin).
            if first {
                s.low_space_warn_pct = candidate;
            }
        }
        "cleanup.min_recommend_bytes" => {
            let candidate = if exact {
                uint(value).unwrap_or(u64::MAX)
            } else {
                u64::MAX
            };
            s.cleanup_min_recommend_bytes = if first {
                candidate
            } else {
                s.cleanup_min_recommend_bytes.max(candidate)
            };
        }
        "agent.max_auto_delete_bytes" => {
            let candidate = if exact { uint(value).unwrap_or(0) } else { 0 };
            s.agent.max_auto_delete_bytes = if first {
                candidate
            } else {
                s.agent.max_auto_delete_bytes.min(candidate)
            };
        }
        _ if canon.starts_with("save.") => {
            if first && exact {
                if let (Some(kind), Some(v)) = (SaveKind::from_key(&canon[5..]), value) {
                    // Stored as-is when bounded and clean;
                    // validate() reports bad paths instead of
                    // dropping them. Flooded/invisible values
                    // keep the default and block duplicates.
                    if !v.is_empty() && v.len() <= MAX_PATH_BYTES && !has_forbidden_text_char(v) {
                        s.save_locations.assignments.insert(kind, PathBuf::from(v));
                    }
                }
            }
        }
        _ if canon.starts_with("agent.") => {
            if let Some(action) = AgentAction::from_key(&canon[6..]) {
                let rank = |p: Permission| match p {
                    Permission::Deny => 0,
                    Permission::Ask => 1,
                    Permission::Allow => 2,
                };
                let parsed = value.and_then(Permission::from_str);
                let candidate = if exact {
                    parsed.unwrap_or(Permission::Deny)
                } else {
                    // Respelled permission keys can restrict but
                    // never grant unattended allow.
                    match parsed {
                        Some(Permission::Allow) => Permission::Ask,
                        Some(p) => p,
                        None => Permission::Deny,
                    }
                };
                let current = s.agent.permission(action);
                if first || rank(candidate) < rank(current) {
                    s.agent.set_permission(action, candidate);
                }
            }
        }
        _ => {}
    }
}

impl StorageSettings {
    pub fn defaults_for_home(home: &Path) -> StorageSettings {
        StorageSettings {
            sense: StorageSense::default(),
            save_locations: SaveLocations::defaults_for_home(home),
            agent: AgentPolicy::default(),
            low_space_warn_pct: 10,
            cleanup_min_recommend_bytes: DEFAULT_MIN_RECOMMEND_BYTES,
            show_system_volumes: false,
        }
    }

    /// Plain `key=value` text (same style as ShellConfig).
    /// Unknown keys are inert. Restrictive keys judge by folded
    /// identity (case/separator/fullwidth/combining/invisible/
    /// confusable respellings are the same key), a respelled or
    /// wrong-typed restrictive value fails closed, and duplicate
    /// keys merge most-restrictive (proof29: an appended
    /// duplicate can never loosen agent permissions, audit,
    /// Storage Sense, or save locations; save locations keep
    /// the first value). Day counts: `0` or `never` means never.
    /// Floods are judged by length/aggregate budget before
    /// folding or cloning; exhausting a budget resets to the
    /// restrictive defaults rather than shielding a later key.
    pub fn parse(text: &str, home: &Path) -> StorageSettings {
        let mut s = StorageSettings::defaults_for_home(home);
        if text.len() > MAX_CONFIG_BYTES {
            return s;
        }
        let mut seen: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
        let mut excess_key_bytes = 0usize;
        for line in text.lines() {
            // Judge length before trimming/splitting a flood line.
            if line.len() > MAX_LINE_BYTES {
                // A known restrictive key with a flooded value
                // still judges (fail-closed); anything else is
                // inert. The key candidate is bounded first.
                let mut head_end = MAX_CONFIG_KEY_BYTES.min(line.len());
                while head_end > 0 && !line.is_char_boundary(head_end) {
                    head_end -= 1;
                }
                let head = &line[..head_end];
                if let Some(eq) = head.find('=') {
                    let raw_key = head[..eq].trim();
                    if raw_key.len() <= MAX_CONFIG_KEY_BYTES {
                        let folded = fold_config_key(raw_key);
                        if let Some(canon) = canonical_storage_key(&folded) {
                            apply_storage_key(&mut s, &mut seen, canon, raw_key == canon, None);
                        }
                    }
                }
                continue;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((raw_key, raw_value)) = line.split_once('=') else {
                continue;
            };
            let (raw_key, value) = (raw_key.trim(), raw_value.trim());
            if raw_key.len() > MAX_CONFIG_KEY_BYTES {
                // Identity cannot be judged within bound: reset
                // restrictive rather than let dropped material
                // shield or smuggle a restrictive key.
                return StorageSettings::defaults_for_home(home);
            }
            if raw_key.len() > MAX_CONFIG_KEY_ORDINARY_BYTES {
                excess_key_bytes = excess_key_bytes.saturating_add(raw_key.len());
                if excess_key_bytes > MAX_CONFIG_KEY_EXCESS_SCAN_BYTES {
                    return StorageSettings::defaults_for_home(home);
                }
            }
            let folded = fold_config_key(raw_key);
            let Some(canon) = canonical_storage_key(&folded) else {
                continue; // unknown keys are inert, never stored
            };
            let exact = raw_key == canon;
            // Value judged by length before parsing/cloning.
            let value = (value.len() <= MAX_FIELD_BYTES).then_some(value);
            apply_storage_key(&mut s, &mut seen, canon, exact, value);
        }
        s
    }

    pub fn to_text(&self) -> String {
        let days = |d: Option<u32>| d.map(|n| n.to_string()).unwrap_or_else(|| "never".into());
        let mut out = format!(
            "# Crabby storage settings\n\
             storage_sense.enabled={}\n\
             storage_sense.cadence={}\n\
             storage_sense.temp_days={}\n\
             storage_sense.trash_days={}\n\
             storage_sense.downloads_days={}\n\
             storage_sense.package_cache={}\n\
             storage_sense.notify_before={}\n\
             storage_sense.low_space_pct={}\n\
             storage.low_space_warn_pct={}\n\
             cleanup.min_recommend_bytes={}\n\
             ui.show_system_volumes={}\n\
             agent.max_auto_delete_bytes={}\n\
             agent.require_audit={}\n",
            self.sense.enabled,
            self.sense.cadence.as_str(),
            days(self.sense.delete_temp_after_days),
            days(self.sense.empty_trash_after_days),
            days(self.sense.delete_downloads_after_days),
            self.sense.clean_package_cache,
            self.sense.notify_before,
            self.sense.low_space_threshold_pct,
            self.low_space_warn_pct,
            self.cleanup_min_recommend_bytes,
            self.show_system_volumes,
            self.agent.max_auto_delete_bytes,
            self.agent.require_audit,
        );
        for (kind, path) in self.save_locations.iter() {
            // Serializer output is bounded and reparses to the
            // same settings: a forged path that is over-long or
            // carries control/invisible characters (which could
            // smuggle a second config line) is omitted, so the
            // reparse keeps the default for that kind.
            if !path_len_ok(path) {
                continue;
            }
            let text = path.to_string_lossy();
            if text.is_empty() || text.trim() != text || has_forbidden_text_char(&text) {
                continue;
            }
            out.push_str(&format!("save.{}={text}\n", kind.key()));
        }
        for (action, p) in self.agent.iter() {
            out.push_str(&format!("agent.{}={}\n", action.key(), p.as_str()));
        }
        out
    }

    /// Problems a human should see. Errors are unsafe/invalid
    /// values; warnings are legal but probably unintended.
    pub fn validate(&self, volumes: &[Volume]) -> Vec<ConfigIssue> {
        let mut issues: Vec<ConfigIssue> = Vec::new();
        macro_rules! err {
            ($key:expr, $msg:expr $(,)?) => {
                issues.push(ConfigIssue {
                    key: $key.to_string(),
                    severity: Severity::Error,
                    message: $msg,
                })
            };
        }
        macro_rules! warn {
            ($key:expr, $msg:expr $(,)?) => {
                issues.push(ConfigIssue {
                    key: $key.to_string(),
                    severity: Severity::Warning,
                    message: $msg,
                })
            };
        }
        for (action, p) in self.agent.iter() {
            if p == Permission::Allow && action.agent_forbidden() {
                err!(
                    &format!("agent.{}", action.key()),
                    format!("{} cannot be 'allow': agents never do this", action.label()),
                );
            } else if p == Permission::Allow && action.is_destructive() {
                err!(
                    &format!("agent.{}", action.key()),
                    format!(
                        "{} deletes user files and cannot be unattended 'allow'",
                        action.label()
                    ),
                );
            }
        }
        if !self.agent.require_audit {
            warn!(
                "agent.require_audit",
                "agent storage actions will not be audited".into(),
            );
        }
        if self.agent.max_auto_delete_bytes == 0
            && self
                .agent
                .iter()
                .any(|(a, p)| p == Permission::Allow && a.deletes_bytes())
        {
            warn!(
                "agent.max_auto_delete_bytes",
                "cap is 0, so every allowed deletion will ask first".into(),
            );
        }
        if self.agent.max_auto_delete_bytes > 100 * 1024 * 1024 * 1024 {
            warn!(
                "agent.max_auto_delete_bytes",
                format!(
                    "unattended-deletion cap is very large ({})",
                    human_bytes(self.agent.max_auto_delete_bytes)
                ),
            );
        }
        let day_ranges = [
            ("storage_sense.temp_days", self.sense.delete_temp_after_days),
            (
                "storage_sense.trash_days",
                self.sense.empty_trash_after_days,
            ),
            (
                "storage_sense.downloads_days",
                self.sense.delete_downloads_after_days,
            ),
        ];
        for (key, d) in day_ranges {
            if let Some(n) = d {
                if n > 3650 {
                    err!(key, format!("{n} days is out of range (1..=3650)"));
                }
            }
        }
        if let Some(n) = self.sense.delete_downloads_after_days {
            warn!(
                "storage_sense.downloads_days",
                format!(
                    "downloads older than {n} day(s) will be offered \
                     for deletion; they are your files"
                ),
            );
        }
        if self.sense.enabled && !self.sense.any_action_enabled() {
            warn!(
                "storage_sense.enabled",
                "Storage Sense is on but every cleanup action is off".into(),
            );
        }
        if !(1..=50).contains(&self.sense.low_space_threshold_pct) {
            err!("storage_sense.low_space_pct", "must be 1..=50".into());
        }
        if !(1..=50).contains(&self.low_space_warn_pct) {
            err!("storage.low_space_warn_pct", "must be 1..=50".into());
        }
        if self.cleanup_min_recommend_bytes > 10 * 1024 * 1024 * 1024 {
            warn!(
                "cleanup.min_recommend_bytes",
                "recommendation floor is over 10 GiB; most wins will be hidden".into(),
            );
        }
        for (kind, path) in self.save_locations.iter() {
            if let Err(e) = validate_save_path(path, volumes) {
                err!(&format!("save.{}", kind.key()), e);
            }
        }
        issues
    }

    /// Clamp/downgrade anything unsafe so a hand-edited config can
    /// never put the shell in a dangerous state. Save paths are
    /// left alone (validation reports them; silently moving a
    /// user's Documents folder would be worse).
    pub fn sanitized(mut self) -> StorageSettings {
        for (action, p) in self.agent.iter().collect::<Vec<_>>() {
            if p == Permission::Allow && (action.agent_forbidden() || action.is_destructive()) {
                self.agent.set_permission(
                    action,
                    if action.agent_forbidden() {
                        Permission::Deny
                    } else {
                        Permission::Ask
                    },
                );
            }
        }
        self.sense.low_space_threshold_pct = self.sense.low_space_threshold_pct.clamp(1, 50);
        self.low_space_warn_pct = self.low_space_warn_pct.clamp(1, 50);
        // Forged 0 is "never", not "delete after a day".
        let clamp_days = |d: Option<u32>| d.and_then(|n| (n > 0).then(|| n.min(3650)));
        self.agent.max_auto_delete_bytes = self
            .agent
            .max_auto_delete_bytes
            .min(100 * 1024 * 1024 * 1024);
        self.sense.delete_temp_after_days = clamp_days(self.sense.delete_temp_after_days);
        self.sense.empty_trash_after_days = clamp_days(self.sense.empty_trash_after_days);
        self.sense.delete_downloads_after_days = clamp_days(self.sense.delete_downloads_after_days);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, PartialEq)]
pub struct ConfigIssue {
    pub key: String,
    pub severity: Severity,
    pub message: String,
}

// ---------- row model the shell renders ----------

#[derive(Clone, PartialEq)]
pub struct StorageRow {
    pub id: String,
    pub label: String,
    pub desc: String,
    pub value: String,
    /// 0..=1 usage bar fraction, when meaningful.
    pub frac: Option<f32>,
}

impl std::fmt::Debug for ConfigIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigIssue")
            .field("key", &bounded_render(&self.key, 128))
            .field("severity", &self.severity)
            .field("message", &bounded_render(&self.message, 256))
            .finish()
    }
}

impl std::fmt::Debug for StorageRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageRow")
            .field("id", &bounded_render(&self.id, 128))
            .field("label", &bounded_render(&self.label, 128))
            .field("desc", &bounded_render(&self.desc, 256))
            .field("value", &bounded_render(&self.value, 256))
            .field("frac", &self.frac)
            .finish()
    }
}

pub fn storage_rows(
    volumes: &[Volume],
    settings: &StorageSettings,
    scan: Option<&CleanupScan>,
) -> Vec<StorageRow> {
    let mut rows = Vec::new();
    for v in volumes {
        if rows.len() >= MAX_STORAGE_ROWS {
            break;
        }
        // Forged volume identities are judged before formatting
        // a row id/label from them.
        if !valid_mount(&v.mount) {
            continue;
        }
        let (value, frac) = match &v.usage {
            Some(u) => (
                format!("{} · {}", u.summary(), u.pressure().label()),
                Some((u.used_pct() / 100.0).clamp(0.0, 1.0)),
            ),
            None => ("Usage unknown".to_string(), None),
        };
        rows.push(StorageRow {
            id: format!(
                "storage.volume.{}",
                bounded_render(&v.mount.mount_point, 128)
            ),
            label: v.label(),
            desc: if v.mount.read_only() {
                "Read-only volume".into()
            } else if v.mount.is_network() {
                "Network volume".into()
            } else if v.mount.is_removable_hint() {
                "Removable volume".into()
            } else {
                "Local volume".into()
            },
            value,
            frac,
        });
    }
    if let Some(scan) = scan {
        let recs = cleanup_recommendations(scan, settings.cleanup_min_recommend_bytes);
        let (safe, review) = reclaimable_totals(&recs);
        rows.push(StorageRow {
            id: "storage.cleanup".into(),
            label: "Cleanup recommendations".into(),
            desc: format!("{} recommendation(s)", recs.len()),
            value: format!(
                "{} safe to clear · {} needs review",
                human_bytes(safe),
                human_bytes(review)
            ),
            frac: None,
        });
        rows.push(StorageRow {
            id: "storage.temp".into(),
            label: "Temporary files".into(),
            desc: "Temp, cache, thumbnails and crash dumps".into(),
            value: human_bytes(
                scan.temp_bytes
                    .saturating_add(scan.cache_bytes)
                    .saturating_add(scan.thumbnail_bytes)
                    .saturating_add(scan.crash_dump_bytes),
            ),
            frac: None,
        });
    }
    rows.push(StorageRow {
        id: "storage.sense".into(),
        label: "Storage Sense".into(),
        desc: if settings.sense.enabled {
            format!(
                "{} · temp {} · trash {} · downloads {}",
                settings.sense.cadence.label(),
                settings
                    .sense
                    .delete_temp_after_days
                    .map(|d| format!("{d}d"))
                    .unwrap_or_else(|| "never".into()),
                settings
                    .sense
                    .empty_trash_after_days
                    .map(|d| format!("{d}d"))
                    .unwrap_or_else(|| "never".into()),
                settings
                    .sense
                    .delete_downloads_after_days
                    .map(|d| format!("{d}d"))
                    .unwrap_or_else(|| "never".into()),
            )
        } else {
            "Automatic cleanup is off".into()
        },
        value: if settings.sense.enabled { "On" } else { "Off" }.into(),
        frac: None,
    });
    for (kind, path) in settings.save_locations.iter() {
        rows.push(StorageRow {
            id: format!("storage.save.{}", kind.key()),
            label: kind.label().into(),
            desc: "Where new content is saved".into(),
            value: bounded_render_path(path, 256),
            frac: None,
        });
    }
    let allowed = settings
        .agent
        .iter()
        .filter(|(_, p)| *p == Permission::Allow)
        .count();
    let denied = settings
        .agent
        .iter()
        .filter(|(_, p)| *p == Permission::Deny)
        .count();
    rows.push(StorageRow {
        id: "storage.agent".into(),
        label: "Agent storage permissions".into(),
        desc: format!(
            "Unattended deletion cap {} · audit {}",
            human_bytes(settings.agent.max_auto_delete_bytes),
            if settings.agent.require_audit {
                "on"
            } else {
                "off"
            }
        ),
        value: format!("{allowed} allowed · {denied} denied · rest ask"),
        frac: None,
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vol(mp: &str, fs: &str, opts: &str) -> Volume {
        Volume {
            mount: MountEntry {
                source: "/dev/sda1".into(),
                mount_point: mp.into(),
                fs_type: fs.into(),
                options: opts.split(',').map(str::to_string).collect(),
                dump: 0,
                pass: 0,
            },
            usage: VolumeUsage::from_statvfs(&StatVfsRaw {
                block_size: 4096,
                fragment_size: 4096,
                blocks: 1_000_000,
                blocks_free: 400_000,
                blocks_available: 350_000,
                files: 100_000,
                files_free: 60_000,
                files_available: 60_000,
                name_max: 255,
            }),
        }
    }

    #[test]
    fn mounts_parse_unescape_and_filter() {
        let text = "\
proc /proc proc rw,nosuid 0 0
/dev/sda2 / ext4 rw,relatime 0 1
/dev/sdb1 /media/roshan/My\\040Drive vfat rw 0 0
tmpfs /run tmpfs rw,nosuid 0 0
server:/share /mnt/share nfs4 rw 0 0
/dev/sda2 / ext4 ro 0 1
garbage line
";
        let mounts = parse_proc_mounts(text);
        assert_eq!(mounts.len(), 6);
        assert_eq!(mounts[2].mount_point, "/media/roshan/My Drive");
        assert!(mounts[2].is_removable_hint());
        assert!(mounts[4].is_network());
        let vis = visible_volumes(&mounts, false);
        // proc + tmpfs dropped, overmounted / collapses to last (ro).
        assert_eq!(vis.len(), 3);
        assert_eq!(vis[0].mount_point, "/");
        assert!(vis[0].read_only());
        assert_eq!(visible_volumes(&mounts, true).len(), 4);
        // Component-wise prefix: /home2 is not under /home.
        let home = vec![vol("/home", "ext4", "rw").mount];
        assert!(mount_for_path(&home, Path::new("/home2/x")).is_none());
        assert!(mount_for_path(&home, Path::new("/home/roshan")).is_some());
    }

    #[test]
    fn statvfs_usage_math_and_pressure() {
        let u = vol("/", "ext4", "rw").usage.unwrap();
        assert_eq!(u.total_bytes, 1_000_000 * 4096);
        assert_eq!(u.used_bytes, 600_000 * 4096);
        assert_eq!(u.reserved_bytes, 50_000 * 4096);
        assert!((u.used_pct() - 60.0).abs() < 0.01);
        assert_eq!(u.pressure(), SpacePressure::Ok);
        assert_eq!(u.inode_pressure(), Some(SpacePressure::Ok));
        let full = VolumeUsage::from_statvfs(&StatVfsRaw {
            fragment_size: 4096,
            blocks: 100,
            blocks_free: 1,
            blocks_available: 1,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(full.pressure(), SpacePressure::Critical);
        assert!(VolumeUsage::from_statvfs(&StatVfsRaw::default()).is_none());
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        // Live probe: on Linux CI / must resolve; elsewhere None.
        #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
        {
            let raw = probe_statvfs(Path::new("/")).expect("statvfs /");
            assert!(VolumeUsage::from_statvfs(&raw).unwrap().total_bytes > 0);
            assert!(probe_statvfs(Path::new("/nonexistent-crabby-xyz")).is_none());
        }
    }

    #[test]
    fn categories_merge_sort_unaccounted() {
        let usage = vec![
            CategoryUsage {
                category: UsageCategory::Documents,
                bytes: 300,
                file_count: 3,
            },
            CategoryUsage {
                category: UsageCategory::Documents,
                bytes: 100,
                file_count: 1,
            },
            CategoryUsage {
                category: UsageCategory::Videos,
                bytes: 600,
                file_count: 2,
            },
            CategoryUsage {
                category: UsageCategory::Music,
                bytes: 0,
                file_count: 0,
            },
        ];
        let volume = VolumeUsage {
            used_bytes: 1500,
            ..Default::default()
        };
        let b = summarize_categories(&usage, Some(&volume));
        assert_eq!(b.entries.len(), 2);
        assert_eq!(b.entries[0].category, UsageCategory::Videos);
        assert_eq!(b.accounted_bytes, 1000);
        assert_eq!(b.unaccounted_bytes, 500);
        assert!((b.share_pct(&b.entries[0]) - 60.0).abs() < 0.01);
        assert!(UsageCategory::Documents.is_user_content());
        assert!(!UsageCategory::TempAndCache.is_user_content());
    }

    #[test]
    fn categories_accounted_saturates_across_categories() {
        // Per-category merges saturate, but the cross-category
        // accounted total must too: two unvalidated pub byte
        // counts near u64::MAX must not panic the summary.
        let usage = vec![
            CategoryUsage {
                category: UsageCategory::Documents,
                bytes: u64::MAX,
                file_count: 1,
            },
            CategoryUsage {
                category: UsageCategory::Videos,
                bytes: u64::MAX,
                file_count: 1,
            },
        ];
        let b = summarize_categories(&usage, None);
        assert_eq!(b.accounted_bytes, u64::MAX);
        assert_eq!(b.unaccounted_bytes, 0);
    }

    #[test]
    fn temp_classify_and_plan_safety() {
        let home = Path::new("/home/roshan");
        assert_eq!(
            classify_temp_path(Path::new("/tmp/x"), Some(home)),
            Some(TempKind::SystemTemp)
        );
        assert_eq!(
            classify_temp_path(Path::new("/home/roshan/.cache/mozilla/a"), Some(home)),
            Some(TempKind::BrowserCache)
        );
        assert_eq!(
            classify_temp_path(
                Path::new("/home/roshan/.local/share/Trash/files/a"),
                Some(home)
            ),
            Some(TempKind::Trash)
        );
        assert_eq!(
            classify_temp_path(Path::new("/home/roshan/Documents/a"), Some(home)),
            None
        );
        assert_eq!(
            classify_temp_path(Path::new("/etc/passwd"), Some(home)),
            None
        );

        let now = 1_000_000_000;
        let old = Some(now - 30 * 86_400);
        let mk = |p: &str, bytes, mtime, symlink, dir| TempEntry {
            path: PathBuf::from(p),
            bytes,
            modified_unix: mtime,
            is_symlink: symlink,
            is_dir: dir,
            kind: classify_temp_path(Path::new(p), Some(home)).unwrap_or(TempKind::Other),
        };
        let entries = vec![
            mk("/tmp/old.bin", 1000, old, false, false),
            mk("/tmp/recent.bin", 500, Some(now - 60), false, false),
            mk("/tmp/link", 9999, old, true, false),
            mk("/tmp", 9999, old, false, true),
            mk("/home/roshan/Documents/keep", 9999, old, false, false),
            mk("/home/roshan/.cache/app/blob", 2000, None, false, false),
            mk("/var/log/app.log", 3000, old, false, false),
        ];
        let plan = plan_temp_cleanup(&entries, now, &TempPolicy::default(), Some(home));
        assert_eq!(plan.reclaimable_bytes, 4000);
        assert_eq!(plan.eligible.len(), 2);
        let reasons: Vec<SkipReason> = plan.skipped.iter().map(|s| s.0).collect();
        for r in [
            SkipReason::TooRecent,
            SkipReason::Symlink,
            SkipReason::RootItself,
            SkipReason::NotTempLocation,
            SkipReason::UnknownAge,
        ] {
            assert!(reasons.contains(&r), "missing {r:?}");
        }
    }

    #[test]
    fn recommendations_risk_and_floor() {
        let scan = CleanupScan {
            temp_bytes: 500 * 1024 * 1024,
            trash_bytes: 300 * 1024 * 1024,
            old_downloads_bytes: 900 * 1024 * 1024,
            old_downloads_count: 4,
            thumbnail_bytes: 10 * 1024 * 1024, // below floor
            ..Default::default()
        };
        let recs = cleanup_recommendations(&scan, DEFAULT_MIN_RECOMMEND_BYTES);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0].id, "cleanup.old_downloads");
        assert_eq!(recs[0].risk, Risk::Caution);
        assert!(recs[0].requires_confirmation());
        let (safe, review) = reclaimable_totals(&recs);
        assert_eq!(safe, 500 * 1024 * 1024);
        assert_eq!(review, 1200 * 1024 * 1024);
        // Critical volume lowers the floor so thumbnails appear.
        let mut crit = scan;
        crit.volume = VolumeUsage::from_statvfs(&StatVfsRaw {
            fragment_size: 4096,
            blocks: 100,
            blocks_free: 1,
            blocks_available: 1,
            ..Default::default()
        });
        assert_eq!(
            cleanup_recommendations(&crit, DEFAULT_MIN_RECOMMEND_BYTES).len(),
            4
        );
    }

    #[test]
    fn storage_sense_schedule_and_plan() {
        let mut sense = StorageSense {
            enabled: true,
            ..Default::default()
        };
        let now = 1_000_000_000;
        assert!(sense.should_run(now, None, Some(50.0)));
        assert!(!sense.should_run(now, Some(now - 86_400), Some(50.0))); // weekly
        assert!(sense.should_run(now, Some(now - 8 * 86_400), Some(50.0)));
        assert!(sense.should_run(now, Some(now), Some(5.0))); // low space overrides
        assert!(!sense.should_run(now, Some(now + 9999), Some(50.0))); // clock skew
        sense.cadence = Cadence::LowSpaceOnly;
        assert!(!sense.should_run(now, None, Some(50.0)));
        assert!(sense.should_run(now, None, Some(10.0)));
        sense.enabled = false;
        assert!(!sense.should_run(now, None, Some(1.0)));

        sense.enabled = true;
        sense.delete_downloads_after_days = Some(90);
        let scan = CleanupScan {
            temp_bytes: 100,
            trash_bytes: 50,
            old_downloads_bytes: 999,
            ..Default::default()
        };
        let plan = storage_sense_plan(&sense, &scan);
        assert_eq!(plan.len(), 3);
        let dl = plan
            .iter()
            .find(|p| p.action == AgentAction::DeleteDownloads)
            .unwrap();
        assert!(dl.requires_confirmation);
    }

    // Unix absolute-path model (/data, /home/...).
    #[cfg(unix)]
    #[test]
    fn save_locations_validation() {
        let volumes = vec![vol("/", "ext4", "rw"), vol("/media/usb", "vfat", "ro")];
        let home = Path::new("/home/roshan");
        let mut locs = SaveLocations::defaults_for_home(home);
        assert_eq!(
            locs.get(SaveKind::Documents),
            Some(Path::new("/home/roshan/Documents"))
        );
        assert!(locs
            .set(SaveKind::Videos, PathBuf::from("/data/Videos"), &volumes)
            .is_ok());
        for bad in [
            "relative/path",
            "/home/roshan/../etc",
            "/etc/crabby",
            "/media/usb/Videos", // read-only volume
            "/proc/x",
        ] {
            assert!(
                locs.set(SaveKind::Videos, PathBuf::from(bad), &volumes)
                    .is_err(),
                "{bad} should be rejected"
            );
        }
        // Failed sets keep the previous value.
        assert_eq!(locs.get(SaveKind::Videos), Some(Path::new("/data/Videos")));
    }

    #[test]
    fn disk_links_and_smart() {
        let usb = vol("/media/roshan/USB", "vfat", "rw");
        let links = disk_links(&usb, &["gnome-disks", "udisksctl", "evil;rm"]);
        let kinds: Vec<DiskLinkKind> = links.iter().map(|l| l.kind).collect();
        assert!(kinds.contains(&DiskLinkKind::OpenInFiles));
        assert!(kinds.contains(&DiskLinkKind::SmartHealth));
        assert!(kinds.contains(&DiskLinkKind::Eject));
        let fmt = links
            .iter()
            .find(|l| l.kind == DiskLinkKind::Format)
            .unwrap();
        assert!(fmt.destructive && fmt.requires_admin);
        assert_eq!(fmt.command.as_deref(), Some("gnome-disks"));
        // No tools installed: only Open in Files (+ eject w/o command).
        let bare = disk_links(&usb, &[]);
        assert!(bare.iter().all(|l| l.kind != DiskLinkKind::Format));
        assert!(!is_safe_command_name("gnome-disks; rm -rf /"));
        assert!(!is_safe_command_name("/usr/bin/gnome-disks"));
        assert!(is_safe_command_name("gnome-disks"));

        assert_eq!(
            parse_smart_health("SMART overall-health self-assessment test result: PASSED\n"),
            SmartStatus::Passed
        );
        assert_eq!(
            parse_smart_health("SMART Health Status: OK\n"),
            SmartStatus::Passed
        );
        assert_eq!(
            parse_smart_health("SMART overall-health self-assessment test result: FAILED!\n"),
            SmartStatus::Failed
        );
        assert_eq!(parse_smart_health("no health line\n"), SmartStatus::Unknown);
    }

    #[test]
    fn agent_permissions_and_audit() {
        let mut policy = AgentPolicy::default();
        assert_eq!(
            authorize(&policy, AgentAction::ScanVolumes, 0, false).outcome,
            DecisionOutcome::Allowed
        );
        assert_eq!(
            authorize(&policy, AgentAction::DeleteTempFiles, 100, false).outcome,
            DecisionOutcome::NeedsConfirmation
        );
        assert_eq!(
            authorize(&policy, AgentAction::DeleteTempFiles, 100, true).outcome,
            DecisionOutcome::Allowed
        );
        // Forbidden even if config + user say yes.
        policy.set_permission(AgentAction::FormatVolume, Permission::Allow);
        assert_eq!(
            authorize(&policy, AgentAction::FormatVolume, 0, true).outcome,
            DecisionOutcome::Denied
        );
        // Allow + over cap -> ask; Allow + destructive -> ask.
        policy.set_permission(AgentAction::DeleteTempFiles, Permission::Allow);
        policy.max_auto_delete_bytes = 1000;
        assert_eq!(
            authorize(&policy, AgentAction::DeleteTempFiles, 2000, false).outcome,
            DecisionOutcome::NeedsConfirmation
        );
        policy.set_permission(AgentAction::DeleteDownloads, Permission::Allow);
        assert_eq!(
            authorize(&policy, AgentAction::DeleteDownloads, 10, false).outcome,
            DecisionOutcome::NeedsConfirmation
        );
        policy.set_permission(AgentAction::EmptyTrash, Permission::Deny);
        assert_eq!(
            authorize(&policy, AgentAction::EmptyTrash, 10, true).outcome,
            DecisionOutcome::Denied
        );

        let mut log = AuditLog {
            max: 2,
            ..Default::default()
        };
        let entry = |action, outcome, bytes, target: &str| AuditEntry {
            unix: 42,
            actor: "agent".into(),
            action,
            target: target.into(),
            bytes,
            outcome,
            detail: "test".into(),
        };
        log.record(entry(
            AgentAction::DeleteTempFiles,
            DecisionOutcome::Allowed,
            100,
            "/tmp/a\nforged\tline",
        ));
        let line = log.entries()[0].to_line();
        assert_eq!(line.lines().count(), 1);
        assert_eq!(AuditEntry::parse_line(&line).unwrap().bytes, 100);
        log.record(entry(
            AgentAction::FormatVolume,
            DecisionOutcome::Denied,
            0,
            "/dev/sda",
        ));
        log.record(entry(
            AgentAction::EmptyTrash,
            DecisionOutcome::Allowed,
            50,
            "trash",
        ));
        assert_eq!(log.entries().len(), 2); // capped, oldest dropped
        assert_eq!(log.summary(), (1, 0, 1, 50));
        assert_eq!(AuditLog::parse_text(&log.to_text()).entries().len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn config_round_trip_validate_sanitize() {
        let home = Path::new("/home/roshan");
        let volumes = vec![vol("/", "ext4", "rw")];
        let mut s = StorageSettings::defaults_for_home(home);
        s.sense.enabled = true;
        s.sense.delete_downloads_after_days = Some(90);
        s.agent
            .set_permission(AgentAction::DeleteTempFiles, Permission::Allow);
        let back = StorageSettings::parse(&s.to_text(), home);
        assert_eq!(back, s);
        // Downloads auto-delete is a warning, not an error.
        let issues = s.validate(&volumes);
        assert!(issues
            .iter()
            .any(|i| i.key == "storage_sense.downloads_days" && i.severity == Severity::Warning));
        assert!(!issues.iter().any(|i| i.severity == Severity::Error));

        // Hostile hand-edited config: flagged, then sanitized.
        let bad = StorageSettings::parse(
            "agent.format=allow\nagent.delete_downloads=allow\n\
             agent.require_audit=false\nstorage_sense.low_space_pct=99\n\
             storage_sense.temp_days=99999\nsave.documents=relative/path\n\
             bogus.key=1\nstorage_sense.cadence=hourly\n",
            home,
        );
        let issues = bad.validate(&volumes);
        for key in ["agent.format", "agent.delete_downloads", "save.documents"] {
            assert!(
                issues
                    .iter()
                    .any(|i| i.key == key && i.severity == Severity::Error),
                "missing error for {key}: {issues:?}"
            );
        }
        let clean = bad.sanitized();
        assert_eq!(
            clean.agent.permission(AgentAction::FormatVolume),
            Permission::Deny
        );
        assert_eq!(
            clean.agent.permission(AgentAction::DeleteDownloads),
            Permission::Ask
        );
        assert_eq!(clean.sense.low_space_threshold_pct, 50);
        assert_eq!(clean.sense.delete_temp_after_days, Some(3650));
        assert_eq!(clean.sense.cadence, Cadence::Weekly); // invalid -> default
    }

    #[test]
    fn rows_cover_volumes_sense_save_agent() {
        let home = Path::new("/home/roshan");
        let settings = StorageSettings::defaults_for_home(home);
        let scan = CleanupScan {
            temp_bytes: 200 * 1024 * 1024,
            ..Default::default()
        };
        let rows = storage_rows(&[vol("/", "ext4", "rw")], &settings, Some(&scan));
        assert!(rows
            .iter()
            .any(|r| r.id == "storage.volume./" && r.frac.is_some()));
        assert!(rows.iter().any(|r| r.id == "storage.cleanup"));
        assert!(rows
            .iter()
            .any(|r| r.id == "storage.sense" && r.value == "Off"));
        assert_eq!(
            rows.iter()
                .filter(|r| r.id.starts_with("storage.save."))
                .count(),
            SaveKind::ALL.len()
        );
        assert!(rows.iter().any(|r| r.id == "storage.agent"));
    }
}

// ---------------------------------------------------------------------
// Backend executor: apply storage settings + read host volumes
// ---------------------------------------------------------------------
//
// Linux: GNOME privacy old-trash/old-temp gsettings with read-back
// (the host's own Storage-Sense equivalent) and
// `xdg-user-dirs-update --set` for save locations. macOS: Finder
// remove-old-trash-items (fixed 30 days; other cadences are
// refused, not approximated). Windows Storage Sense policy values
// are undocumented bitfields and are refused rather than guessed.
// Volume readout is a real `df -kP` / `fsutil volume diskfree`
// parse, never fabricated numbers.

use crate::settings_backends::{valid_host_path, CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

fn xdg_user_dir(kind: SaveKind) -> Option<&'static str> {
    Some(match kind {
        SaveKind::Documents => "DOCUMENTS",
        SaveKind::Pictures => "PICTURES",
        SaveKind::Music => "MUSIC",
        SaveKind::Videos => "VIDEOS",
        SaveKind::Downloads => "DOWNLOAD",
        SaveKind::Apps | SaveKind::Screenshots | SaveKind::OfflineContent => return None,
    })
}

pub fn apply_storage_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &StorageSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            let priv_ = "org.gnome.desktop.privacy";
            // Forged ages (0 / absurd) never reach the host:
            // they read as "never", not "delete now".
            let trash_days = valid_days(s.sense.empty_trash_after_days);
            let temp_days = valid_days(s.sense.delete_temp_after_days);
            a.gsettings_bool(
                runner,
                "remove old trash files",
                priv_,
                "remove-old-trash-files",
                s.sense.enabled && trash_days.is_some(),
            );
            a.gsettings_bool(
                runner,
                "remove old temp files",
                priv_,
                "remove-old-temp-files",
                s.sense.enabled && temp_days.is_some(),
            );
            // GNOME has one shared age; use the longer (more
            // restrictive) so neither class deletes earlier
            // than configured.
            if let Some(days) = trash_days.max(temp_days) {
                a.gsettings(
                    runner,
                    "old files age (days)",
                    priv_,
                    "old-files-age",
                    &days.to_string(),
                );
            }
            for (kind, path) in s.save_locations.iter() {
                let label = format!("save location {kind:?}");
                match xdg_user_dir(kind) {
                    Some(dir) => {
                        // Judge length/identity before cloning
                        // into argv; system/root/traversal paths
                        // are refused here, not just by the host
                        // path check.
                        let p = if path_len_ok(path) {
                            path.to_string_lossy().into_owned()
                        } else {
                            String::new()
                        };
                        let safe = valid_host_path(&p)
                            && !has_forbidden_text_char(&p)
                            && !p.split('/').any(|seg| seg == "..")
                            && path.components().count() > 1
                            && !SYSTEM_DIRS.iter().any(|d| path.starts_with(d));
                        if safe {
                            a.command(runner, &label, &["xdg-user-dirs-update", "--set", dir, &p]);
                        } else {
                            a.leg_refused(&label, "path is not absolute/safe");
                        }
                    }
                    None => a.leg_refused(
                        &label,
                        "no XDG user-dir for this kind; Crabby-only location",
                    ),
                }
            }
            a.leg_refused(
                "storage sense cadence / package cache",
                "GNOME cleanup is age-based only; cadence/cache are Crabby scheduler features",
            );
            if valid_days(s.sense.delete_downloads_after_days).is_some() {
                a.leg_refused(
                    "delete downloads after days",
                    "GNOME has no downloads-age cleanup; Crabby scheduler feature",
                );
            }
        }
        OsKind::Windows => {
            a.leg_refused(
                "storage sense",
                "StoragePolicy registry values are undocumented bitfields; not guessed",
            );
            a.leg_refused(
                "save locations",
                "Windows known-folder relocation has no stock unprivileged command",
            );
        }
        OsKind::MacOs => {
            match s.sense.empty_trash_after_days {
                Some(30) if s.sense.enabled => a.defaults_bool(
                    runner,
                    "remove old trash items (30 days)",
                    "com.apple.finder",
                    "FXRemoveOldTrashItems",
                    true,
                ),
                Some(_) if s.sense.enabled => a.leg_refused(
                    "empty trash after days",
                    "Finder only offers a fixed 30 days; other values not approximated",
                ),
                _ => a.defaults_bool(
                    runner,
                    "remove old trash items",
                    "com.apple.finder",
                    "FXRemoveOldTrashItems",
                    false,
                ),
            }
            a.leg_refused(
                "save locations",
                "macOS save locations are per-app; no global defaults key",
            );
            a.leg_refused(
                "storage sense cadence / temp cleanup",
                "no macOS equivalent; Crabby scheduler feature",
            );
        }
        OsKind::Other => {
            a.leg_refused("storage settings", "no host backend known for this OS");
        }
    }
    a.finish("Storage")
}

#[derive(Clone, PartialEq, Eq)]
pub struct HostVolume {
    pub filesystem: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl std::fmt::Debug for HostVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostVolume")
            .field("filesystem", &bounded_render(&self.filesystem, 256))
            .field("mount_point", &bounded_render(&self.mount_point, 256))
            .field("total_bytes", &self.total_bytes)
            .field("available_bytes", &self.available_bytes)
            .finish()
    }
}

/// Parse `df -kP` (POSIX, 1K blocks, one line per filesystem).
pub fn parse_df_kp(text: &str) -> Vec<HostVolume> {
    let mut out: Vec<HostVolume> = Vec::new();
    let mut scanned = 0usize;
    for line in text.lines().skip(1) {
        if out.len() >= MAX_MOUNTS {
            break;
        }
        scanned = scanned.saturating_add(line.len());
        if scanned > MAX_SCAN_BYTES {
            break;
        }
        // Judge length before splitting/joining/cloning fields.
        if line.len() > MAX_LINE_BYTES {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().take(64).collect();
        if cols.len() < 6 {
            continue;
        }
        let (Ok(total_k), Ok(avail_k)) = (cols[1].parse::<u64>(), cols[3].parse::<u64>()) else {
            continue;
        };
        // Mount point may contain spaces: everything from col 5,
        // bounded by the judged line length.
        let mount_point = cols[5..].join(" ");
        if !valid_source(cols[0]) || !valid_mount_point(&mount_point) {
            continue;
        }
        let total_bytes = total_k.saturating_mul(1024);
        out.push(HostVolume {
            filesystem: cols[0].to_string(),
            mount_point,
            total_bytes,
            available_bytes: avail_k.saturating_mul(1024).min(total_bytes),
        });
    }
    out
}

/// Parse `fsutil volume diskfree C:` output (labelled byte counts).
pub fn parse_fsutil_diskfree(text: &str, drive: &str) -> Option<HostVolume> {
    // Drive identity judged before cloning it into the result.
    if drive.is_empty()
        || drive.len() > 16
        || has_forbidden_text_char(drive)
        || !drive.chars().any(|c| c.is_alphanumeric())
    {
        return None;
    }
    // Duplicate labels merge most-restrictive (smallest counts)
    // so a repeated line cannot inflate free space.
    let grab = |label: &str| -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut scanned = 0usize;
        for l in text.lines() {
            scanned = scanned.saturating_add(l.len());
            if scanned > MAX_SCAN_BYTES {
                break;
            }
            if l.len() > MAX_LINE_BYTES {
                continue;
            }
            let Some((k, v)) = l.split_once(':') else {
                continue;
            };
            if k.trim().eq_ignore_ascii_case(label) {
                let v = v.trim();
                if v.len() > 32 {
                    continue;
                }
                if let Ok(n) = v.replace(',', "").parse::<u64>() {
                    best = Some(best.map_or(n, |b: u64| b.min(n)));
                }
            }
        }
        best
    };
    let total_bytes = grab("Total # of bytes")?;
    Some(HostVolume {
        filesystem: drive.to_string(),
        mount_point: drive.to_string(),
        total_bytes,
        available_bytes: grab("Total # of free bytes")?.min(total_bytes),
    })
}

/// Real volume readout; empty when the tool does not answer.
pub fn read_host_volumes(runner: &dyn CommandRunner, os: OsKind) -> Vec<HostVolume> {
    let run = |argv: &[&str]| -> Option<String> {
        let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        match runner.run(&owned) {
            Ok(out) if out.success => Some(out.stdout),
            _ => None,
        }
    };
    match os {
        OsKind::Linux | OsKind::MacOs => run(&["df", "-kP"])
            .map(|t| parse_df_kp(&t))
            .unwrap_or_default(),
        OsKind::Windows => run(&["fsutil", "volume", "diskfree", "C:"])
            .and_then(|t| parse_fsutil_diskfree(&t, "C:"))
            .into_iter()
            .collect(),
        OsKind::Other => Vec::new(),
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};
    use std::path::Path;

    #[test]
    fn linux_storage_legs() {
        let mut s = StorageSettings::defaults_for_home(Path::new("/home/ros"));
        s.sense.enabled = true;
        s.sense.empty_trash_after_days = Some(30);
        let probe = apply_storage_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(probe
            .attempted
            .iter()
            .any(|a| a[0] == "xdg-user-dirs-update"));
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[0] == "gsettings" && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            } else {
                let refs: Vec<&str> = argv.iter().map(|x| x.as_str()).collect();
                mock = mock.on(&refs, CommandOutput::ok(""));
            }
        }
        let out = apply_storage_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.status, HostStatus::Partial, "{}", out.message);
        assert!(out.applied_legs >= 8, "{}", out.message);
    }

    #[test]
    fn windows_mac_storage_honesty() {
        let mut s = StorageSettings::defaults_for_home(Path::new("/Users/ros"));
        s.sense.enabled = true;
        s.sense.empty_trash_after_days = Some(7);
        let out = apply_storage_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.message.contains("fixed 30 days"), "{}", out.message);
        s.sense.empty_trash_after_days = Some(30);
        let mock = MockRunner::new().on(
            &[
                "defaults",
                "write",
                "com.apple.finder",
                "FXRemoveOldTrashItems",
                "-bool",
                "true",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_storage_with(&mock, OsKind::MacOs, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);

        let out = apply_storage_with(&MockRunner::new(), OsKind::Windows, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(out.attempted.is_empty());
    }

    #[test]
    fn volume_parsers() {
        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                  /dev/sda1 1000000 400000 600000 40% /\n\
                  tmpfs 200000 0 200000 0% /run/user/1000\n\
                  /dev/sdb1 500 100 400 20% /media/My Passport\n";
        let vols = parse_df_kp(df);
        assert_eq!(vols.len(), 3);
        assert_eq!(vols[0].total_bytes, 1_000_000 * 1024);
        assert_eq!(vols[2].mount_point, "/media/My Passport");
        let mock = MockRunner::new().on(&["df", "-kP"], CommandOutput::ok(df));
        assert_eq!(read_host_volumes(&mock, OsKind::Linux).len(), 3);
        assert!(read_host_volumes(&MockRunner::new(), OsKind::Linux).is_empty());

        let fs = "Total # of free bytes        : 123,456\n\
                  Total # of bytes             : 987,654\n\
                  Total # of avail free bytes  : 123,456\n";
        let v = parse_fsutil_diskfree(fs, "C:").unwrap();
        assert_eq!((v.total_bytes, v.available_bytes), (987_654, 123_456));
        assert_eq!(parse_fsutil_diskfree("nope", "C:"), None);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_smart_not_passed_is_not_passed() {
        let text =
            "SMART overall-health self-assessment test result: FAILED! Disk has not passed\n";
        assert_eq!(parse_smart_health(text), SmartStatus::Failed);
    }
}

#[cfg(test)]
mod proof29_tests {
    use super::*;

    fn home() -> PathBuf {
        PathBuf::from("/home/u")
    }

    #[test]
    fn proof29_duplicate_agent_keys_cannot_loosen() {
        let s = StorageSettings::parse(
            "agent.delete_temp=deny\nagent.delete_temp=allow\n\
             agent.empty_trash=deny\nagent.empty_trash=allow\n\
             agent.require_audit=true\nagent.require_audit=false\n\
             agent.max_auto_delete_bytes=0\nagent.max_auto_delete_bytes=999999999999\n",
            &home(),
        );
        assert_eq!(
            s.agent.permission(AgentAction::DeleteTempFiles),
            Permission::Deny,
            "duplicate upgraded delete_temp to allow"
        );
        assert_eq!(
            s.agent.permission(AgentAction::EmptyTrash),
            Permission::Deny
        );
        assert!(s.agent.require_audit, "duplicate dropped audit");
        assert_eq!(s.agent.max_auto_delete_bytes, 0);
        assert_eq!(
            authorize(&s.agent, AgentAction::DeleteTempFiles, 1, false).outcome,
            DecisionOutcome::Denied
        );
    }

    #[test]
    fn proof29_duplicate_sense_keys_cannot_enable_deletion() {
        let s = StorageSettings::parse(
            "storage_sense.enabled=false\nstorage_sense.enabled=true\n\
             storage_sense.notify_before=true\nstorage_sense.notify_before=false\n\
             storage_sense.temp_days=never\nstorage_sense.temp_days=1\n\
             storage_sense.downloads_days=never\nstorage_sense.downloads_days=1\n\
             storage_sense.package_cache=false\nstorage_sense.package_cache=true\n",
            &home(),
        );
        assert!(!s.sense.enabled, "duplicate enabled Storage Sense");
        assert!(s.sense.notify_before, "duplicate dropped notify");
        assert_eq!(s.sense.delete_temp_after_days, None);
        assert_eq!(s.sense.delete_downloads_after_days, None);
        assert!(!s.sense.clean_package_cache);
    }

    #[test]
    fn proof29_duplicate_save_and_scalar_keys_first_wins() {
        let s = StorageSettings::parse(
            "save.documents=/home/u/Documents\nsave.documents=/etc\n\
             save.downloads=/home/u/Downloads\nsave.downloads=/home/u/.ssh\n\
             ui.show_system_volumes=false\nui.show_system_volumes=true\n\
             storage.low_space_warn_pct=10\nstorage.low_space_warn_pct=50\n",
            &home(),
        );
        assert_eq!(
            s.save_locations.get(SaveKind::Documents),
            Some(Path::new("/home/u/Documents")),
            "duplicate redirected Documents"
        );
        assert_eq!(
            s.save_locations.get(SaveKind::Downloads),
            Some(Path::new("/home/u/Downloads"))
        );
        assert!(!s.show_system_volumes);
        assert_eq!(s.low_space_warn_pct, 10);
    }

    #[test]
    fn proof29_temp_classification_refuses_parent_traversal() {
        // A `..` segment must not launder a user file into a
        // regenerable temp location.
        let home = home();
        for p in [
            "/tmp/../home/u/Documents/report.txt",
            "/var/tmp/../../home/u/Documents/report.txt",
            "/home/u/.cache/../../Documents/report.txt",
            "/home/u/.local/share/Trash/../../Documents/report.txt",
        ] {
            assert_eq!(
                classify_temp_path(Path::new(p), Some(&home)),
                None,
                "traversal path classified as temp: {p}"
            );
            let entry = TempEntry {
                path: PathBuf::from(p),
                bytes: 10,
                modified_unix: Some(0),
                is_symlink: false,
                is_dir: false,
                kind: TempKind::SystemTemp,
            };
            assert!(
                temp_eligible(&entry, 10_000_000, &TempPolicy::default(), Some(&home)).is_err(),
                "traversal entry eligible for cleanup: {p}"
            );
        }
        // Genuine temp paths still classify.
        assert_eq!(
            classify_temp_path(Path::new("/tmp/build/out.o"), Some(&home)),
            Some(TempKind::SystemTemp)
        );
    }
}

#[cfg(test)]
mod storage_hardening_tests {
    use super::*;
    use crate::settings_backends::MockRunner;
    use crate::settings_personalization::OsKind;

    #[test]
    fn storage_folded_keys_wrong_typed_and_serializer_pins() {
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        let home = Path::new("/home/u");
        // Respelled restrictive keys judge as themselves and can
        // restrict but never grant: fullwidth, Cyrillic
        // confusable, invisible, combining, separator spellings.
        for text in [
            "\u{ff41}gent.delete_temp=allow\n",
            "\u{0430}gent.delete_temp=allow\n",
            "agent.delete\u{200b}_temp=allow\n",
            "agent.dele\u{0301}te_temp=allow\n",
            "agent-delete-temp=allow\n",
            "AGENT.DELETE_TEMP=allow\n",
        ] {
            let s = StorageSettings::parse(text, home);
            assert_eq!(
                s.agent.permission(AgentAction::DeleteTempFiles),
                Permission::Ask,
                "respelled key granted allow: {text:?}"
            );
        }
        // Folded deny blocks a later exact allow; exact allow
        // then folded deny merges most-restrictive.
        let s = StorageSettings::parse(
            "\u{0430}gent.delete_temp=deny\nagent.delete_temp=allow\n",
            home,
        );
        assert_eq!(
            s.agent.permission(AgentAction::DeleteTempFiles),
            Permission::Deny
        );
        let s = StorageSettings::parse("agent.delete_temp=allow\nagent-delete-temp=deny\n", home);
        assert_eq!(
            s.agent.permission(AgentAction::DeleteTempFiles),
            Permission::Deny
        );
        // Wrong-typed restrictive values fail closed.
        let s = StorageSettings::parse(
            "storage_sense.enabled=1\n\
             storage_sense.notify_before=banana\n\
             storage_sense.package_cache=\u{ff54}rue\n\
             storage_sense.temp_days=banana\n\
             storage_sense.downloads_days=\u{ff11}\n\
             agent.require_audit=0\n\
             agent.max_auto_delete_bytes=1_000\n\
             agent.empty_trash=allowed\n\
             ui.show_system_volumes=yesno\n",
            home,
        );
        assert!(!s.sense.enabled);
        assert!(s.sense.notify_before);
        assert!(!s.sense.clean_package_cache);
        assert_eq!(s.sense.delete_temp_after_days, None);
        assert_eq!(s.sense.delete_downloads_after_days, None);
        assert!(s.agent.require_audit);
        assert_eq!(s.agent.max_auto_delete_bytes, 0);
        assert_eq!(
            s.agent.permission(AgentAction::EmptyTrash),
            Permission::Deny
        );
        assert!(!s.show_system_volumes);
        // Duplicates merge most-restrictive; benign exact values
        // still apply on first occurrence.
        let s = StorageSettings::parse(
            "storage_sense.enabled=true\nstorage_sense.enabled=false\n\
             storage_sense.temp_days=7\nstorage_sense.temp_days=30\n\
             agent.max_auto_delete_bytes=100\nagent.max_auto_delete_bytes=1000\n\
             agent.delete_temp=allow\nagent.delete_temp=ask\n",
            home,
        );
        assert!(!s.sense.enabled);
        assert_eq!(s.sense.delete_temp_after_days, Some(30));
        assert_eq!(s.agent.max_auto_delete_bytes, 100);
        assert_eq!(
            s.agent.permission(AgentAction::DeleteTempFiles),
            Permission::Ask
        );
        // Folded save key cannot redirect; exact first wins.
        let s = StorageSettings::parse("save-documents=/etc\nsave.documents=/home/u/Docs\n", home);
        assert_eq!(
            s.save_locations.get(SaveKind::Documents),
            Some(Path::new("/home/u/Documents"))
        );
        // Serializer: forged newline/huge save paths are omitted,
        // output is bounded, and reparse cannot smuggle allow.
        let mut forged = StorageSettings::defaults_for_home(home);
        forged.save_locations.assignments.insert(
            SaveKind::Documents,
            PathBuf::from("/home/u/Docs\nagent.format=allow"),
        );
        forged.save_locations.assignments.insert(
            SaveKind::Downloads,
            PathBuf::from(format!("/{}", "x".repeat(100_000))),
        );
        let text = forged.to_text();
        assert!(text.len() < 4096, "serializer flood: {}", text.len());
        let back = StorageSettings::parse(&text, home);
        assert_ne!(
            back.agent.permission(AgentAction::FormatVolume),
            Permission::Allow
        );
        assert_eq!(
            back.save_locations.get(SaveKind::Documents),
            Some(Path::new("/home/u/Documents"))
        );
        // Audit: credential assignments redacted, benign topic
        // prose exact, invisible/control neutralised, bounded.
        let mut log = AuditLog::default();
        log.record(AuditEntry {
            unix: 1,
            actor: "agent\u{202e}\u{115f}".into(),
            action: AgentAction::DeleteTempFiles,
            target: "/tmp/x".into(),
            bytes: 1,
            outcome: DecisionOutcome::Allowed,
            detail: "password=hunter2".into(),
        });
        log.record(AuditEntry {
            unix: 2,
            actor: "agent".into(),
            action: AgentAction::RecommendCleanup,
            target: "/tmp".into(),
            bytes: 0,
            outcome: DecisionOutcome::Allowed,
            detail: "password policy reviewed".into(),
        });
        let text = log.to_text();
        assert!(!text.contains("hunter2"), "credential leaked: {text}");
        assert!(text.contains("[redacted]"));
        assert!(text.contains("password policy reviewed"));
        assert!(!text.chars().any(is_invisible_char));
        assert!(AuditEntry::parse_line(&"x".repeat(100_000)).is_none());
        // Forged Storage Sense ages never auto-delete; trash
        // plan always confirms even with notify off.
        let sense = StorageSense {
            enabled: true,
            delete_temp_after_days: Some(0),
            empty_trash_after_days: Some(0),
            delete_downloads_after_days: None,
            clean_package_cache: false,
            notify_before: false,
            ..Default::default()
        };
        assert!(!sense.any_action_enabled());
        assert!(sense.temp_policy().is_none());
        assert!(!sense.should_run(1_000_000, None, Some(-5.0)));
        let scan = CleanupScan {
            temp_bytes: 100,
            trash_bytes: 100,
            ..Default::default()
        };
        assert!(storage_sense_plan(&sense, &scan).is_empty());
        let sense = StorageSense {
            empty_trash_after_days: Some(30),
            ..sense
        };
        let plan = storage_sense_plan(&sense, &scan);
        assert_eq!(plan.len(), 1);
        assert!(plan[0].requires_confirmation);
        let low = StorageSense {
            cadence: Cadence::LowSpaceOnly,
            ..sense
        };
        assert!(!low.should_run(1_000_000, None, Some(f32::NAN)));
        assert!(!low.should_run(1_000_000, None, Some(f32::INFINITY)));
    }

    #[test]
    fn storage_floods_bounded_sinks_and_executor_pins() {
        let home = Path::new("/home/u");
        // Mount parse/visible/rows/df floods stay capped, and a
        // valid tail after garbage still judges.
        let mut mounts_text = String::new();
        for i in 0..5000 {
            mounts_text.push_str(&format!("/dev/sd{i} /mnt/v{i} ext4 rw 0 0\n"));
        }
        assert!(parse_proc_mounts(&mounts_text).len() <= MAX_MOUNTS);
        let forged = MountEntry {
            source: "x".repeat(100_000),
            mount_point: format!("/{}", "y".repeat(100_000)),
            fs_type: "ext4\u{200b}".into(),
            options: vec!["rw".into(); 5000],
            dump: 0,
            pass: 0,
        };
        assert!(forged.is_pseudo());
        assert!(forged.read_only());
        assert!(visible_volumes(&[forged.clone()], false).is_empty());
        assert!(disk_links(
            &Volume {
                mount: forged.clone(),
                usage: None
            },
            &["gnome-disks"]
        )
        .is_empty());
        let dbg = format!("{forged:?}");
        assert!(dbg.len() < 2048, "Debug flood: {}", dbg.len());
        assert!(!dbg.chars().any(is_invisible_char));
        assert!(!is_safe_command_name("-rf"));
        assert!(!is_safe_command_name(".."));
        assert!(is_safe_command_name("gnome-disks"));
        // Temp plan: top-K judged before cloning, valid large
        // tail survives a small-entry flood, kind re-derived.
        let now = 1_000_000_000;
        let mut entries: Vec<TempEntry> = (0..5000)
            .map(|i| TempEntry {
                path: PathBuf::from(format!("/tmp/f{i}")),
                bytes: 1,
                modified_unix: Some(now - 30 * 86_400),
                is_symlink: false,
                is_dir: false,
                kind: TempKind::Trash,
            })
            .collect();
        entries.push(TempEntry {
            path: PathBuf::from("/tmp/big-tail"),
            bytes: 999_999,
            modified_unix: Some(now - 30 * 86_400),
            is_symlink: false,
            is_dir: false,
            kind: TempKind::Trash,
        });
        let plan = plan_temp_cleanup(&entries, now, &TempPolicy::default(), Some(home));
        assert!(plan.eligible.len() <= MAX_TEMP_PLAN_ENTRIES);
        assert_eq!(plan.eligible[0].bytes, 999_999);
        assert_eq!(plan.reclaimable_bytes, 5000 + 999_999);
        assert!(plan
            .by_kind
            .iter()
            .any(|(k, _, _)| *k == TempKind::SystemTemp));
        // Root-itself and timestamp overflow never panic/delete.
        let root = TempEntry {
            path: PathBuf::from("/home/u/.cache/mozilla"),
            bytes: 10,
            modified_unix: Some(0),
            is_symlink: false,
            is_dir: true,
            kind: TempKind::BrowserCache,
        };
        let dirs = TempPolicy {
            min_age_secs: 0,
            allow_dirs: true,
        };
        assert_eq!(
            temp_eligible(&root, now, &dirs, Some(home)),
            Err(SkipReason::RootItself)
        );
        let ancient = TempEntry {
            path: PathBuf::from("/tmp/ancient"),
            modified_unix: Some(i64::MIN),
            is_dir: false,
            ..root.clone()
        };
        assert!(temp_eligible(&ancient, i64::MAX, &TempPolicy::default(), Some(home)).is_ok());
        // Audit flood: bounded window, valid tail survives.
        let mut audit_text = String::new();
        for i in 0..5000 {
            audit_text.push_str(&format!("{i}\tagent\tscan\t/tmp\t0\tallowed\tok\n"));
        }
        audit_text.push_str("9999\tagent\tscan\t/tail\t0\tdenied\tlast\n");
        let log = AuditLog::parse_text(&audit_text);
        assert!(log.entries().len() <= 500);
        assert_eq!(log.entries().last().unwrap().target, "/tail");
        // Config unknown-key flood cannot shield a restrictive
        // tail; an invisible-padded key cannot grant allow.
        let mut cfg = String::new();
        for i in 0..20_000 {
            cfg.push_str(&format!("bogus{i}=1\n"));
        }
        cfg.push_str("agent.delete_temp=deny\n");
        let s = StorageSettings::parse(&cfg, home);
        assert_eq!(
            s.agent.permission(AgentAction::DeleteTempFiles),
            Permission::Deny
        );
        let padded = format!("agent.delete_temp{}=allow\n", "\u{200b}".repeat(5000));
        let s = StorageSettings::parse(&padded, home);
        assert_ne!(
            s.agent.permission(AgentAction::DeleteTempFiles),
            Permission::Allow
        );
        // SMART/df forged floods and inconsistent counts.
        let smart = format!("{}\nSMART overall-health: PASSED\n", "x".repeat(100_000));
        assert_eq!(parse_smart_health(&smart), SmartStatus::Passed);
        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                  /dev/sda1 100 0 999999 0% /\n";
        let vols = parse_df_kp(df);
        assert_eq!(vols[0].available_bytes, vols[0].total_bytes);
        // Executor: forged ages and system save paths never
        // reach argv; shared GNOME age is the longer one.
        let mut s = StorageSettings::defaults_for_home(home);
        s.sense.enabled = true;
        s.sense.empty_trash_after_days = Some(7);
        s.sense.delete_temp_after_days = Some(30);
        s.save_locations
            .assignments
            .insert(SaveKind::Documents, PathBuf::from("/etc/docs"));
        let out = apply_storage_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(
            out.attempted
                .iter()
                .any(|a| a.last().is_some_and(|v| v == "30")
                    && a.iter().any(|v| v == "old-files-age"))
        );
        assert!(!out
            .attempted
            .iter()
            .flatten()
            .any(|a| a == "/etc/docs" || a == "7"));
        s.sense.empty_trash_after_days = Some(0);
        s.sense.delete_temp_after_days = Some(0);
        let out = apply_storage_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(!out.attempted.iter().flatten().any(|a| a == "old-files-age"));
        assert!(out.attempted.iter().any(|a| {
            a.iter().any(|v| v == "remove-old-trash-files")
                && a.last().is_some_and(|v| v == "false")
        }));
        // Bounded error rendering for a forged save path.
        let volumes = vec![Volume {
            mount: MountEntry {
                source: "/dev/sda1".into(),
                mount_point: "/".into(),
                fs_type: "ext4".into(),
                options: vec!["rw".into()],
                dump: 0,
                pass: 0,
            },
            usage: None,
        }];
        let err = validate_save_path(
            &PathBuf::from(format!("/{}", "z".repeat(100_000))),
            &volumes,
        )
        .unwrap_err();
        assert!(err.len() < 512, "error flood: {}", err.len());
        assert!(validate_save_path(Path::new("/"), &volumes).is_err());
        // Benign twins stay exact.
        assert_eq!(
            classify_temp_path(Path::new("/tmp/build/out.o"), Some(home)),
            Some(TempKind::SystemTemp)
        );
        let benign = StorageSettings::parse(
            "storage_sense.enabled=true\nagent.delete_temp=allow\n",
            home,
        );
        assert!(benign.sense.enabled);
        assert_eq!(
            benign.agent.permission(AgentAction::DeleteTempFiles),
            Permission::Allow
        );
    }
}

// ---------- scope: pressure digest, cleanup goal plan, scan diff ----------

fn pressure_rank(p: SpacePressure) -> u8 {
    match p {
        SpacePressure::Ok => 0,
        SpacePressure::Watch => 1,
        SpacePressure::Low => 2,
        SpacePressure::Critical => 3,
    }
}

/// Fleet-wide space picture over sampled volumes, for a
/// settings header: worst pressure wins, unknown-usage and
/// pseudo/network mounts are counted honestly instead of
/// being folded into disk totals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumePressureDigest {
    pub volumes_considered: usize,
    pub volumes_truncated: usize,
    pub with_usage: usize,
    pub unknown_usage: usize,
    pub read_only: usize,
    pub network: usize,
    pub tmpfs: usize,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub worst_pressure: Option<SpacePressure>,
    /// Bounded mount point of the most-pressured volume with
    /// known usage (ties: least available bytes, then path).
    pub tightest_mount: Option<String>,
    pub headline: String,
}

pub fn volume_pressure_digest(volumes: &[Volume]) -> VolumePressureDigest {
    let mut d = VolumePressureDigest {
        volumes_truncated: volumes.len().saturating_sub(MAX_STORAGE_ROWS),
        ..Default::default()
    };
    let mut tightest: Option<(u8, u64, String)> = None;
    for volume in volumes.iter().take(MAX_STORAGE_ROWS) {
        d.volumes_considered += 1;
        if volume.mount.read_only() {
            d.read_only += 1;
        }
        if volume.mount.is_network() {
            d.network += 1;
        }
        if volume.mount.is_tmpfs() {
            d.tmpfs += 1;
        }
        let Some(usage) = volume.usage else {
            d.unknown_usage += 1;
            continue;
        };
        d.with_usage += 1;
        d.total_bytes = d.total_bytes.saturating_add(usage.total_bytes);
        d.used_bytes = d.used_bytes.saturating_add(usage.used_bytes);
        d.available_bytes = d.available_bytes.saturating_add(usage.available_bytes);
        let pressure = usage.pressure();
        if d.worst_pressure
            .is_none_or(|w| pressure_rank(pressure) > pressure_rank(w))
        {
            d.worst_pressure = Some(pressure);
        }
        let mount = bounded_render(&volume.mount.mount_point, 256);
        let key = (pressure_rank(pressure), usage.available_bytes, mount);
        let better = match &tightest {
            None => true,
            Some((rank, avail, path)) => {
                key.0 > *rank
                    || (key.0 == *rank && (key.1 < *avail || (key.1 == *avail && key.2 < *path)))
            }
        };
        if better {
            tightest = Some(key);
        }
    }
    d.tightest_mount = tightest.map(|(_, _, path)| path);
    d.headline = match (d.with_usage, d.worst_pressure) {
        (0, _) => "Storage usage unknown".to_string(),
        (_, Some(p)) => format!(
            "{} available of {} across {} volume(s); worst: {}",
            human_bytes(d.available_bytes),
            human_bytes(d.total_bytes),
            d.with_usage,
            p.label()
        ),
        _ => "Storage usage unknown".to_string(),
    };
    d
}

/// Ordered plan to free at least `goal_bytes`: safest
/// recommendations first (safe, then review, then user
/// files), largest first within a risk band, stopping as
/// soon as the goal is met so nothing extra is proposed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CleanupGoalPlan {
    pub goal_bytes: u64,
    pub planned_bytes: u64,
    pub goal_met: bool,
    /// Recommendation ids in execution order (bounded).
    pub step_ids: Vec<String>,
    pub safe_bytes: u64,
    pub confirmation_bytes: u64,
    pub shortfall_bytes: u64,
    pub headline: String,
}

pub fn cleanup_goal_plan(recs: &[Recommendation], goal_bytes: u64) -> CleanupGoalPlan {
    let mut ordered: Vec<&Recommendation> = recs
        .iter()
        .take(256)
        .filter(|r| r.reclaimable_bytes > 0)
        .collect();
    let risk_rank = |r: &Recommendation| match r.risk {
        Risk::Safe => 0u8,
        Risk::Review => 1,
        Risk::Caution => 2,
    };
    ordered.sort_by(|a, b| {
        risk_rank(a)
            .cmp(&risk_rank(b))
            .then(b.reclaimable_bytes.cmp(&a.reclaimable_bytes))
            .then(a.id.cmp(b.id))
    });
    let mut plan = CleanupGoalPlan {
        goal_bytes,
        ..Default::default()
    };
    if goal_bytes == 0 {
        plan.goal_met = true;
        plan.headline = "No cleanup needed".to_string();
        return plan;
    }
    for rec in ordered {
        if plan.planned_bytes >= goal_bytes || plan.step_ids.len() >= 64 {
            break;
        }
        plan.planned_bytes = plan.planned_bytes.saturating_add(rec.reclaimable_bytes);
        if rec.requires_confirmation() {
            plan.confirmation_bytes = plan
                .confirmation_bytes
                .saturating_add(rec.reclaimable_bytes);
        } else {
            plan.safe_bytes = plan.safe_bytes.saturating_add(rec.reclaimable_bytes);
        }
        plan.step_ids.push(bounded_render(rec.id, 64));
    }
    plan.goal_met = plan.planned_bytes >= goal_bytes;
    plan.shortfall_bytes = goal_bytes.saturating_sub(plan.planned_bytes);
    plan.headline = if plan.goal_met {
        format!(
            "Free {} in {} step(s) to reach {}",
            human_bytes(plan.planned_bytes),
            plan.step_ids.len(),
            human_bytes(goal_bytes)
        )
    } else {
        format!(
            "Only {} reclaimable; {} short of {}",
            human_bytes(plan.planned_bytes),
            human_bytes(plan.shortfall_bytes),
            human_bytes(goal_bytes)
        )
    };
    plan
}

/// Change between two cleanup scans (e.g. before/after a
/// cleanup run, or week over week). Signed deltas saturate
/// instead of wrapping on forged byte counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CleanupScanDiff {
    pub temp_delta: i64,
    pub cache_delta: i64,
    pub trash_delta: i64,
    pub log_delta: i64,
    pub package_cache_delta: i64,
    pub old_downloads_delta: i64,
    pub large_files_delta: i64,
    pub duplicate_delta: i64,
    /// Sum of the tracked reclaimable buckets, before/after.
    pub reclaimable_before: u64,
    pub reclaimable_after: u64,
    pub reclaimable_delta: i64,
    /// Available-space change when both scans carry a volume.
    pub available_delta: Option<i64>,
}

fn scan_reclaimable(scan: &CleanupScan) -> u64 {
    [
        scan.temp_bytes,
        scan.cache_bytes,
        scan.thumbnail_bytes,
        scan.trash_bytes,
        scan.log_bytes,
        scan.crash_dump_bytes,
        scan.package_cache_bytes,
        scan.old_downloads_bytes,
        scan.large_files_bytes,
        scan.duplicate_bytes,
    ]
    .iter()
    .fold(0u64, |acc, b| acc.saturating_add(*b))
}

fn byte_delta(after: u64, before: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

pub fn cleanup_scan_diff(before: &CleanupScan, after: &CleanupScan) -> CleanupScanDiff {
    let reclaimable_before = scan_reclaimable(before);
    let reclaimable_after = scan_reclaimable(after);
    CleanupScanDiff {
        temp_delta: byte_delta(after.temp_bytes, before.temp_bytes),
        cache_delta: byte_delta(after.cache_bytes, before.cache_bytes),
        trash_delta: byte_delta(after.trash_bytes, before.trash_bytes),
        log_delta: byte_delta(after.log_bytes, before.log_bytes),
        package_cache_delta: byte_delta(after.package_cache_bytes, before.package_cache_bytes),
        old_downloads_delta: byte_delta(after.old_downloads_bytes, before.old_downloads_bytes),
        large_files_delta: byte_delta(after.large_files_bytes, before.large_files_bytes),
        duplicate_delta: byte_delta(after.duplicate_bytes, before.duplicate_bytes),
        reclaimable_before,
        reclaimable_after,
        reclaimable_delta: byte_delta(reclaimable_after, reclaimable_before),
        available_delta: match (before.volume, after.volume) {
            (Some(b), Some(a)) => Some(byte_delta(a.available_bytes, b.available_bytes)),
            _ => None,
        },
    }
}

impl CleanupScanDiff {
    /// True when reclaimable space shrank (a cleanup landed)
    /// without available space also shrinking.
    pub fn improved(&self) -> bool {
        self.reclaimable_delta < 0 && self.available_delta.is_none_or(|d| d >= 0)
    }
    pub fn headline(&self) -> String {
        if self.reclaimable_delta < 0 {
            format!(
                "{} less to reclaim than before",
                human_bytes(self.reclaimable_delta.unsigned_abs())
            )
        } else if self.reclaimable_delta > 0 {
            format!(
                "{} more to reclaim than before",
                human_bytes(self.reclaimable_delta as u64)
            )
        } else {
            "Reclaimable space unchanged".to_string()
        }
    }
}

#[cfg(test)]
mod sst_scope_tests {
    use super::*;

    fn volume(mount: &str, fs: &str, total: u64, available: u64) -> Volume {
        Volume {
            mount: MountEntry {
                source: "/dev/sda1".into(),
                mount_point: mount.into(),
                fs_type: fs.into(),
                options: vec!["rw".into()],
                dump: 0,
                pass: 0,
            },
            usage: Some(VolumeUsage {
                total_bytes: total,
                free_bytes: available,
                available_bytes: available,
                used_bytes: total.saturating_sub(available),
                reserved_bytes: 0,
                inodes_total: 0,
                inodes_available: 0,
            }),
        }
    }

    #[test]
    fn sst_pressure_digest_worst_and_tightest() {
        let vols = vec![
            volume("/", "ext4", 1000, 500),
            volume("/data", "ext4", 1000, 50),
            volume("/run/user", "tmpfs", 100, 90),
        ];
        let d = volume_pressure_digest(&vols);
        assert_eq!(d.with_usage, 3);
        assert_eq!(d.tmpfs, 1);
        assert_eq!(d.worst_pressure, Some(SpacePressure::Low));
        assert_eq!(d.tightest_mount.as_deref(), Some("/data"));
        assert_eq!(d.available_bytes, 640);
        let empty = volume_pressure_digest(&[]);
        assert_eq!(empty.worst_pressure, None);
        assert!(empty.headline.contains("unknown"));
    }

    #[test]
    fn sst_cleanup_goal_plan_safest_first_and_stops() {
        let scan = CleanupScan {
            temp_bytes: 300,
            trash_bytes: 400,
            old_downloads_bytes: 10_000,
            old_downloads_count: 2,
            ..Default::default()
        };
        let recs = cleanup_recommendations(&scan, 1);
        let plan = cleanup_goal_plan(&recs, 500);
        assert!(plan.goal_met);
        assert_eq!(plan.step_ids, vec!["cleanup.temp", "cleanup.trash"]);
        assert_eq!(plan.safe_bytes, 300);
        assert_eq!(plan.confirmation_bytes, 400);
        let impossible = cleanup_goal_plan(&recs, u64::MAX);
        assert!(!impossible.goal_met);
        assert!(impossible.shortfall_bytes > 0);
        assert!(cleanup_goal_plan(&recs, 0).goal_met);
    }

    #[test]
    fn sst_scan_diff_signed_and_saturating() {
        let before = CleanupScan {
            temp_bytes: 1000,
            trash_bytes: u64::MAX,
            ..Default::default()
        };
        let after = CleanupScan {
            temp_bytes: 250,
            trash_bytes: 0,
            ..Default::default()
        };
        let diff = cleanup_scan_diff(&before, &after);
        assert_eq!(diff.temp_delta, -750);
        assert_eq!(diff.trash_delta, i64::MIN);
        assert!(diff.reclaimable_delta < 0);
        assert!(diff.improved());
        assert!(diff.headline().contains("less to reclaim"));
        assert_eq!(diff.available_delta, None);
    }
}
