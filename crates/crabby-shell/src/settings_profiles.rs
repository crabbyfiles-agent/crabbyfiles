//! Settings Leap-4 depth: named Settings profiles and
//! per-display recall.
//!
//! `settings_bundle` already exports/imports/resets the whole
//! settings document; what was missing is *named, switchable*
//! snapshots ("Work", "Presentation", "Low vision evening") and
//! remembering which profile + per-monitor tweaks belong to a
//! monitor set, so docking/undocking restores them instead of
//! leaving the last arrangement's scale/brightness behind.
//!
//! A profile is a bounded map of settings key -> string value
//! (the same flattened shape export uses). Sensitive keys (see
//! `settings_bundle::is_sensitive_key`) are refused at capture,
//! import and apply-plan time, so a profile can never flip
//! auto-login, sensors or agent permissions — switching profiles
//! is a comfort feature, not a security-posture change. Applying
//! is a *plan* (changed keys only); the integrator writes it
//! through the normal settings path and reports honestly.
//! Pure std, no telemetry, corrupt lines skipped on load.
//!
//! Hardening, following the established Settings bundle pattern:
//! identities and text are judged against the complete
//! invisible/default-ignorable class and refused (never
//! sanitized into a different identity); folded respellings of
//! sensitive keys restrict and never grant, in either duplicate
//! order; every scan, clone, echo, `Debug` render and serializer
//! is bounded with an aggregate budget, judging before capping
//! so padding cannot shield hostile material; benign in-cap
//! input round-trips exactly. There is no audit or executor /
//! argv surface in this module; credential material is refused
//! at entry and redacted from every echo that could carry it.
//! Real-hardware verification is owed, not claimed: see
//! [`TESTING_BACKLOG_OWED`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use foundation::{Config, ConfigValue};

use crate::settings_bundle::{self, is_sensitive_key};

/// Owed verification, named in every bundle report:
/// real-hardware profiles smoke on Windows/macOS/Linux
/// (profile capture/switch/apply and per-display recall on
/// dock/undock). Owner: chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str = "real-hardware profiles smoke on \
    Windows/macOS/Linux (profile capture/switch/apply, per-display recall \
    on dock/undock); owner chief/hardware; not claimed done";

pub const MAX_PROFILES: usize = 32;
pub const MAX_KEYS_PER_PROFILE: usize = 1024;
pub const MAX_DISPLAY_SETS: usize = 32;
pub const MAX_MONITORS_PER_SET: usize = 32;
pub const MAX_NAME_CHARS: usize = 48;
pub const MAX_KEY_BYTES: usize = 160;
pub const MAX_VALUE_CHARS: usize = 4096;
pub const MAX_MONITOR_ID_BYTES: usize = 128;

/// Aggregate budgets. A settings scalar profile is small; the
/// caps sit far above any benign profile while keeping floods
/// bounded linear and the serializer reparseable.
const MAX_PROFILE_BYTES: usize = 256 * 1024;
const MAX_SNAPSHOT_SCAN: usize = 8192;
const MAX_REFUSED: usize = 64;
const MAX_IMPORT_BYTES: usize = 512 * 1024;
const MAX_STORE_BYTES: usize = 32 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_STORE_LINES: usize = 64 * 1024;
const MAX_IDENTITY_BYTES: usize = 512;
const MAX_MONITOR_SCAN: usize = 256;
const MAX_OVERRIDE_SCAN: usize = 64;
const MAX_FLATTEN_SCAN: usize = 8192;
const MAX_FLATTEN_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------- invisible class

/// Unicode general category Cf (format) characters, by range.
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061c}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}'
        | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}'
    )
}

/// Whole invisible/default-ignorable class: Cf, variation
/// selectors, tags (whole U+E0000..=U+E0FFF block), alphanumeric
/// fillers (U+115F/U+1160/U+3164/U+FFA0), Braille blank U+2800,
/// Khmer inherent, grapheme joiner, unassigned Specials, and
/// Zl/Zp separators. Judged wherever identity or text is
/// judged; material in this class is refused, never stripped
/// into a different identity.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180d}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2065}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

/// Identity judgement: at least one visible alphanumeric.
/// Invisible-only or punctuation-only identities are refused.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
        .take(MAX_IDENTITY_BYTES)
        .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
}

// ---------------------------------------------------------- bounded rendering

fn sanitize(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .filter(|c| !c.is_control() && !is_invisible_char(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn tail_hash(text: &str) -> u64 {
    // Hash only bounded head/tail material; the true length in
    // the rendered suffix keeps distinct floods distinct.
    let bytes = text.as_bytes();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes
        .iter()
        .take(256)
        .chain(bytes[bytes.len().saturating_sub(256)..].iter())
    {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Render at most `max_chars` clean chars; overflow keeps head,
/// true byte length, and a tail hash. Benign in-cap text with no
/// control/invisible material is exact.
fn bounded_render(text: &str, max_chars: usize) -> String {
    if text.len() <= max_chars.saturating_mul(4).saturating_add(128)
        && text.chars().take(max_chars + 1).count() <= max_chars
        && !has_forbidden_text_char(text)
    {
        return text.to_string();
    }
    let head = sanitize(text, max_chars);
    format!("{head}...({} bytes, {:016x})", text.len(), tail_hash(text))
}

/// Bound a hostile string before echoing it in a message/Debug.
pub fn bounded_echo(text: &str) -> String {
    bounded_render(text, 32)
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len())
        .take(MAX_IDENTITY_BYTES * 16)
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Bounded echo that never carries credential material: URL
/// userinfo and password/secret/token spellings redact whole.
fn redacted_render(text: &str, max_chars: usize) -> String {
    if settings_bundle::value_has_url_credentials(text)
        || [
            "password",
            "passwd",
            "passphrase",
            "secret",
            "token",
            "credential",
        ]
        .iter()
        .any(|n| contains_ascii_case_insensitive(text, n))
    {
        return "[redacted]".to_string();
    }
    bounded_render(text, max_chars)
}

fn bounded_debug_items<T>(items: &[T], render: impl Fn(&T) -> String) -> Vec<String> {
    let mut out: Vec<String> = items.iter().take(8).map(|i| render(i)).collect();
    if items.len() > 8 {
        out.push(format!("...({} total)", items.len()));
    }
    out
}

/// Append a refusal, capping the list; overflow is counted and
/// summarized by `finish_refusals`, never silently dropped.
fn push_refused(refused: &mut Vec<String>, overflow: &mut usize, reason: String) {
    if refused.len() < MAX_REFUSED {
        refused.push(reason);
    } else {
        *overflow = overflow.saturating_add(1);
    }
}

fn finish_refusals(refused: &mut Vec<String>, overflow: usize) {
    if overflow > 0 {
        refused.push(format!("...and {overflow} more refused entr(ies)"));
    }
}

// ---------------------------------------------------------- folded config keys

fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{0610}'..='\u{061a}'
        | '\u{064b}'..='\u{065f}' | '\u{0670}'
        | '\u{06d6}'..='\u{06dc}' | '\u{0e31}'
        | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
        | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
}

/// One folded config character, or `None` for a separator /
/// punctuation spelling. Invisible and combining material is
/// dropped by the caller without splitting the segment, so
/// padding cannot shield a restrictive respelling.
fn fold_config_char(c: char) -> Option<char> {
    let mapped = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{24b6}'..='\u{24cf}' => char::from_u32(c as u32 - 0x24b6 + u32::from(b'a')).unwrap_or(c),
        '\u{24d0}'..='\u{24e9}' => char::from_u32(c as u32 - 0x24d0 + u32::from(b'a')).unwrap_or(c),
        '\u{249c}'..='\u{24b5}' => char::from_u32(c as u32 - 0x249c + u32::from(b'a')).unwrap_or(c),
        '\u{2460}'..='\u{2468}' => char::from_u32(c as u32 - 0x2460 + u32::from(b'1')).unwrap_or(c),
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
        Some(mapped.to_ascii_lowercase())
    } else {
        None
    }
}

/// Folded segments of a config key: case, separator, fullwidth,
/// circled, combining, invisible, Cyrillic/Greek-confusable and
/// accented respellings all fold to the same segments. Scan
/// drops never count toward the output cap; the scan itself is
/// byte-capped by callers before judgement.
fn folded_segments(key: &str) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut prev_lower_or_digit = false;
    for c in key.chars() {
        if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
            continue;
        }
        match fold_config_char(c) {
            Some(mapped) => {
                // camelCase boundary, judged on the original
                // spelling before folding lowercases it.
                if c.is_uppercase() && prev_lower_or_digit && !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                prev_lower_or_digit = mapped.is_ascii_lowercase() || mapped.is_ascii_digit();
                if current.len() < 64 {
                    current.push(mapped);
                }
            }
            None => {
                prev_lower_or_digit = false;
                if !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
            }
        }
        if segments.len() > 256 {
            break;
        }
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

/// Restrict-never-grant: a folded respelling of a sensitive key
/// is sensitive, however it is spelled. Whole-segment matching
/// is inherited from the bundle checker, so `keyboard`,
/// `author` and `shipping` stay benign; separator-split and
/// separator-joined phrase spellings (`auto.log.in`,
/// `agentaccess`) restrict too.
fn folded_sensitive_key(key: &str) -> bool {
    if is_sensitive_key(key) {
        return true;
    }
    let segments = folded_segments(key);
    if segments.is_empty() {
        return false;
    }
    if is_sensitive_key(&segments.join(".")) {
        return true;
    }
    const JOINED_PHRASES: &[&str] = &[
        "agentaccess",
        "autologin",
        "remotedesktop",
        "nearbydiscoverable",
        "activityhistory",
        "signin",
        "passcode",
        "password",
    ];
    let joined: String = segments.concat();
    if JOINED_PHRASES.contains(&joined.as_str()) || is_sensitive_key(&joined) {
        return true;
    }
    // Separator-split spellings (`cam-era`, `c.a.m.e.r.a`,
    // `micro-phone`): any contiguous segment join that spells
    // a sensitive word or phrase restricts. Whole-word joins
    // only, so `key.board`/`pass.port`/`auth.or` stay benign.
    for start in 0..segments.len() {
        let mut joined = String::new();
        for segment in &segments[start..] {
            if joined.len() + segment.len() > 24 {
                break;
            }
            joined.push_str(segment);
            if joined.len() > segment.len()
                && (JOINED_PHRASES.contains(&joined.as_str()) || is_sensitive_key(&joined))
            {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------- identity

fn clean_name(name: &str) -> Option<String> {
    // Judge before clone/scan: an over-long flood is refused on
    // byte length alone, without walking or copying it.
    if name.len() > MAX_IDENTITY_BYTES {
        return None;
    }
    let name = name.trim();
    let ok = (1..=MAX_NAME_CHARS).contains(&name.chars().count())
        && !has_forbidden_text_char(name)
        && has_visible_alphanumeric(name);
    ok.then(|| name.to_string())
}

fn slug(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

/// Judged identity lookup: invisible/control material or a
/// punctuation-only spelling never sanitizes into an existing
/// profile id. Benign names and ids resolve exactly as before.
fn lookup_id(name_or_id: &str) -> Option<String> {
    if name_or_id.len() > MAX_IDENTITY_BYTES {
        return None;
    }
    let trimmed = name_or_id.trim();
    if trimmed.is_empty() || has_forbidden_text_char(trimmed) || !has_visible_alphanumeric(trimmed)
    {
        return None;
    }
    let id = slug(trimmed);
    (!id.is_empty()).then_some(id)
}

fn esc(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('=', "%3D")
        // Comma joins the monitor fingerprint (proof16):
        // an id containing one must not split into two.
        .replace(',', "%2C")
}

fn unesc(s: &str) -> String {
    s.replace("%09", "\t")
        .replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%3D", "=")
        .replace("%2C", ",")
        .replace("%25", "%")
}

/// Bounded regular-file read: a planted FIFO must not
/// block load and an oversized file must not be slurped.
fn read_bounded_text(path: &Path) -> Option<String> {
    // Single non-blocking regular-only open: a metadata-
    // then-open pair lets a swap to a FIFO block load.
    let buf = crate::core::read_bytes_bounded(path, MAX_STORE_BYTES as u64, true)?;
    String::from_utf8(buf).ok()
}

/// Unique create_new temp + rename, owner-only on Unix: a
/// predictable/direct write would let a pre-planted symlink
/// redirect the truncate onto another file.
fn write_private_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    if text.len() > MAX_STORE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "serialized profiles exceed the store budget",
        ));
    }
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
        f.write_all(text.as_bytes())?;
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

/// Validate one key/value pair for a profile. Returns the refusal
/// reason; sensitive keys are refused, never silently dropped,
/// so capture/import can tell the user exactly what was excluded.
/// Refusals echo only a bounded key, never the value.
pub fn validate_entry(key: &str, value: &str) -> Result<(), String> {
    // Judge floods on byte length before scanning or cloning:
    // a valid key is at most MAX_KEY_BYTES and a valid value at
    // most MAX_VALUE_CHARS (4 bytes each); generous slack lets
    // folded respellings and padding be judged, not shielded.
    if key.len() > MAX_IDENTITY_BYTES * 16 {
        return Err(format!("invalid settings key {}", bounded_echo(key.trim())));
    }
    if value.len() > MAX_VALUE_CHARS * 4 {
        return Err(format!("invalid value for {}", bounded_echo(key.trim())));
    }
    let key = key.trim();
    // Folded sensitive judgement first, so every respelling of
    // a sensitive key is named sensitive, not merely invalid.
    if folded_sensitive_key(key) {
        return Err(format!(
            "{} is sensitive and cannot live in a profile",
            bounded_echo(key)
        ));
    }
    // Settings keys are dotted ascii identifiers; anything
    // else (slashes, invisible/format chars, empty segments)
    // is not a key a profile may carry into a merge.
    if key.is_empty()
        || key.len() > MAX_KEY_BYTES
        || key.split('.').any(|seg| seg.is_empty())
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("invalid settings key {}", bounded_echo(key)));
    }
    if value.chars().take(MAX_VALUE_CHARS + 1).count() > MAX_VALUE_CHARS
        || value
            .chars()
            .any(|c| (c.is_control() && c != '\t') || is_invisible_char(c))
    {
        return Err(format!("invalid value for {}", bounded_echo(key)));
    }
    if settings_bundle::value_has_url_credentials(value) {
        return Err(format!(
            "{} carries URL credentials and cannot live in a profile",
            bounded_echo(key)
        ));
    }
    Ok(())
}

#[derive(Clone, PartialEq, Eq)]
pub struct SettingsProfile {
    pub name: String,
    pub values: BTreeMap<String, String>,
    /// Unix seconds of last capture/update (0 = unknown).
    pub updated_unix: i64,
}

impl SettingsProfile {
    pub fn id(&self) -> String {
        slug(&self.name)
    }
    /// One bounded, credential-redacted display row.
    pub fn row(&self) -> String {
        format!(
            "{} ({} setting(s), updated {})",
            bounded_render(&self.name, 48),
            self.values.len(),
            self.updated_unix
        )
    }
}

/// Manual bounded Debug: forged pub fields (flood names/values,
/// credential values) never render unbounded or unredacted.
impl fmt::Debug for SettingsProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let items: Vec<String> = self
            .values
            .iter()
            .take(8)
            .map(|(k, v)| format!("{}={}", bounded_echo(k), redacted_render(v, 32)))
            .collect();
        let mut values = items;
        if self.values.len() > 8 {
            values.push(format!("...({} total)", self.values.len()));
        }
        f.debug_struct("SettingsProfile")
            .field("name", &bounded_render(&self.name, 48))
            .field("values", &values)
            .field("updated_unix", &self.updated_unix)
            .finish()
    }
}

/// Keys whose value differs between two snapshots, sorted.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProfileDiff {
    pub changed: Vec<(String, Option<String>, String)>, // key, current, profile
    pub unchanged: usize,
}

impl ProfileDiff {
    pub fn is_empty(&self) -> bool {
        self.changed.is_empty()
    }
    pub fn summary(&self) -> String {
        if self.changed.is_empty() {
            "no changes".into()
        } else {
            format!(
                "{} setting(s) would change, {} already match",
                self.changed.len(),
                self.unchanged
            )
        }
    }
    /// Bounded, credential-redacted rows for display: at most
    /// 32 changed entries plus a total-count row on overflow.
    pub fn rows(&self) -> Vec<String> {
        let mut rows: Vec<String> = self
            .changed
            .iter()
            .take(32)
            .map(|(key, current, profile)| {
                format!(
                    "{}: {} -> {}",
                    bounded_echo(key),
                    current
                        .as_deref()
                        .map(|v| redacted_render(v, 48))
                        .unwrap_or_else(|| "(unset)".to_string()),
                    redacted_render(profile, 48)
                )
            })
            .collect();
        if self.changed.len() > 32 {
            rows.push(format!("...({} total)", self.changed.len()));
        }
        rows
    }
}

impl fmt::Debug for ProfileDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileDiff")
            .field("changed", &self.rows())
            .field("unchanged", &self.unchanged)
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProfileStore {
    profiles: Vec<SettingsProfile>,
    active: Option<String>, // profile id
}

impl fmt::Debug for ProfileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileStore")
            .field(
                "profiles",
                &bounded_debug_items(&self.profiles, |p| p.row()),
            )
            .field("active", &self.active.as_deref().map(|a| bounded_echo(a)))
            .finish()
    }
}

impl ProfileStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn profiles(&self) -> &[SettingsProfile] {
        &self.profiles
    }
    pub fn len(&self) -> usize {
        self.profiles.len()
    }
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }
    pub fn get(&self, name_or_id: &str) -> Option<&SettingsProfile> {
        let want = lookup_id(name_or_id)?;
        self.profiles
            .iter()
            .take(MAX_PROFILES)
            .find(|p| p.id() == want)
    }
    pub fn active(&self) -> Option<&SettingsProfile> {
        self.active.as_deref().and_then(|id| self.get(id))
    }
    pub fn active_id(&self) -> Option<&str> {
        self.active.as_deref()
    }

    /// Capture a snapshot under `name`. Sensitive/invalid entries
    /// are excluded and reported, never stored. Re-capturing an
    /// existing name replaces its values (that is the point of
    /// "update profile"); the active marker is untouched.
    ///
    /// Duplicates are most-restrictive in either order: if any
    /// spelling of a canonical key is refused (sensitive,
    /// credential-bearing, invisible, malformed), the key is
    /// tombstoned and no alias of it is stored. Among benign
    /// aliases the first wins. Scan, stored bytes and the
    /// refusal list all carry aggregate budgets.
    pub fn capture(
        &mut self,
        name: &str,
        snapshot: &BTreeMap<String, String>,
        now_unix: i64,
    ) -> Result<Vec<String>, String> {
        let name = clean_name(name).ok_or("profile name must be 1-48 printable characters")?;
        let id = slug(&name);
        if id.is_empty() {
            return Err("profile name needs at least one letter or digit".into());
        }
        // Judge capacity before scanning or cloning the snapshot.
        let replacing = self
            .profiles
            .iter()
            .take(MAX_PROFILES)
            .any(|p| p.id() == id);
        if !replacing && self.profiles.len() >= MAX_PROFILES {
            return Err(format!("at most {MAX_PROFILES} settings profiles"));
        }
        let mut values: BTreeMap<String, String> = BTreeMap::new();
        let mut tombstones: BTreeSet<String> = BTreeSet::new();
        let mut refused: Vec<String> = Vec::new();
        let mut overflow = 0usize;
        let mut stored_bytes = 0usize;
        for (key, value) in snapshot.iter().take(MAX_SNAPSHOT_SCAN) {
            let canonical = key.trim();
            match validate_entry(key, value) {
                Ok(()) => {
                    if tombstones.contains(canonical) {
                        push_refused(
                            &mut refused,
                            &mut overflow,
                            format!("duplicate profile key {} ignored", bounded_echo(canonical)),
                        );
                    } else if values.contains_key(canonical) {
                        push_refused(
                            &mut refused,
                            &mut overflow,
                            format!("duplicate profile key {} ignored", bounded_echo(canonical)),
                        );
                    } else if values.len() >= MAX_KEYS_PER_PROFILE {
                        push_refused(
                            &mut refused,
                            &mut overflow,
                            format!("{} (profile key limit)", bounded_echo(canonical)),
                        );
                    } else if stored_bytes
                        .saturating_add(canonical.len())
                        .saturating_add(value.len())
                        > MAX_PROFILE_BYTES
                    {
                        push_refused(
                            &mut refused,
                            &mut overflow,
                            format!("{} (profile size limit)", bounded_echo(canonical)),
                        );
                    } else {
                        stored_bytes = stored_bytes
                            .saturating_add(canonical.len())
                            .saturating_add(value.len());
                        values.insert(canonical.to_string(), value.clone());
                    }
                }
                Err(reason) => {
                    // Most-restrictive duplicate rule: a refused
                    // spelling tombstones the canonical key, so
                    // a benign alias in either order cannot grant
                    // what the refused spelling was denied.
                    if !canonical.is_empty() && canonical.len() <= MAX_KEY_BYTES {
                        tombstones.insert(canonical.to_string());
                        if let Some(removed) = values.remove(canonical) {
                            stored_bytes = stored_bytes
                                .saturating_sub(canonical.len())
                                .saturating_sub(removed.len());
                        }
                    }
                    push_refused(&mut refused, &mut overflow, reason);
                }
            }
        }
        if snapshot.len() > MAX_SNAPSHOT_SCAN {
            push_refused(
                &mut refused,
                &mut overflow,
                format!(
                    "...and {} snapshot entr(ies) past the scan limit ignored",
                    snapshot.len() - MAX_SNAPSHOT_SCAN
                ),
            );
        }
        finish_refusals(&mut refused, overflow);
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.id() == id) {
            existing.name = name;
            existing.values = values;
            existing.updated_unix = now_unix;
            return Ok(refused);
        }
        self.profiles.push(SettingsProfile {
            name,
            values,
            updated_unix: now_unix,
        });
        self.profiles.sort_by_key(|p| p.id());
        Ok(refused)
    }

    pub fn rename(&mut self, name_or_id: &str, new_name: &str) -> Result<(), String> {
        let new_name = clean_name(new_name).ok_or("invalid new name")?;
        let new_id = slug(&new_name);
        if new_id.is_empty() {
            return Err("profile name needs at least one letter or digit".into());
        }
        let old_id = lookup_id(name_or_id).ok_or("no such profile")?;
        if new_id != old_id && self.get(&new_id).is_some() {
            return Err(format!(
                "a profile named {} already exists",
                bounded_echo(&new_name)
            ));
        }
        let profile = self
            .profiles
            .iter_mut()
            .take(MAX_PROFILES)
            .find(|p| p.id() == old_id)
            .ok_or("no such profile")?;
        profile.name = new_name;
        if self.active.as_deref() == Some(old_id.as_str()) {
            self.active = Some(new_id);
        }
        self.profiles.sort_by_key(|p| p.id());
        Ok(())
    }

    pub fn duplicate(
        &mut self,
        name_or_id: &str,
        new_name: &str,
        now_unix: i64,
    ) -> Result<(), String> {
        // Judge the new identity, collision and capacity before
        // cloning the source profile.
        let new_name = clean_name(new_name).ok_or("invalid new name")?;
        if slug(&new_name).is_empty() {
            return Err("profile name needs at least one letter or digit".into());
        }
        if self.get(&new_name).is_some() {
            return Err("a profile with that name already exists".into());
        }
        if self.profiles.len() >= MAX_PROFILES {
            return Err(format!("at most {MAX_PROFILES} settings profiles"));
        }
        let source = self.get(name_or_id).ok_or("no such profile")?.clone();
        self.capture(&new_name, &source.values, now_unix)?;
        Ok(())
    }

    /// Deleting the active profile clears the active marker; the
    /// live settings themselves are not touched (no surprise reset).
    pub fn delete(&mut self, name_or_id: &str) -> bool {
        let Some(id) = lookup_id(name_or_id) else {
            return false;
        };
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id() != id);
        if self.active.as_deref() == Some(id.as_str()) {
            self.active = None;
        }
        self.profiles.len() != before
    }

    /// Diff a profile against the current flattened settings.
    pub fn diff(
        &self,
        name_or_id: &str,
        current: &BTreeMap<String, String>,
    ) -> Option<ProfileDiff> {
        let profile = self.get(name_or_id)?;
        let mut diff = ProfileDiff::default();
        for (key, value) in profile.values.iter().take(MAX_KEYS_PER_PROFILE) {
            match current.get(key) {
                Some(cur) if cur == value => diff.unchanged = diff.unchanged.saturating_add(1),
                cur => diff
                    .changed
                    .push((key.clone(), cur.cloned(), value.clone())),
            }
        }
        Some(diff)
    }

    /// Plan applying a profile: the changed key/value pairs to
    /// write, in key order. Marks the profile active only when
    /// the caller confirms via `mark_active` after writing, so a
    /// failed write never leaves a lying active marker.
    pub fn apply_plan(
        &self,
        name_or_id: &str,
        current: &BTreeMap<String, String>,
    ) -> Option<Vec<(String, String)>> {
        let diff = self.diff(name_or_id, current)?;
        Some(
            diff.changed
                .into_iter()
                .filter(|(key, _, value)| validate_entry(key, value).is_ok())
                .map(|(key, _, value)| (key, value))
                .collect(),
        )
    }

    pub fn mark_active(&mut self, name_or_id: &str) -> bool {
        match self.get(name_or_id) {
            Some(p) => {
                self.active = Some(p.id());
                true
            }
            None => false,
        }
    }
    pub fn clear_active(&mut self) {
        self.active = None;
    }

    /// Single-profile export text (shareable; sensitive keys were
    /// never stored, and are re-checked on import regardless).
    /// Bounded and injection-proof: a forged or stale store
    /// exports only entries capture would accept today, escaped
    /// so no value can forge a line, within the import budget.
    pub fn export_profile(&self, name_or_id: &str) -> Option<String> {
        let p = self.get(name_or_id)?;
        let name = clean_name(&p.name)?;
        let mut out = format!("# Crabby Settings profile v1\nname\t{}\n", esc(&name));
        for (k, v) in p.values.iter().take(MAX_KEYS_PER_PROFILE) {
            if validate_entry(k, v).is_err() {
                continue;
            }
            let line = format!("{}\t{}\n", esc(k.trim()), esc(v));
            if out.len().saturating_add(line.len()) > MAX_IMPORT_BYTES {
                break;
            }
            out.push_str(&line);
        }
        Some(out)
    }

    pub fn import_profile(&mut self, text: &str, now_unix: i64) -> Result<Vec<String>, String> {
        if text.len() > MAX_IMPORT_BYTES {
            return Err("profile file too large".into());
        }
        let mut name: Option<String> = None;
        let mut values: BTreeMap<String, String> = BTreeMap::new();
        let mut tombstones: BTreeSet<String> = BTreeSet::new();
        let mut refused: Vec<String> = Vec::new();
        let mut overflow = 0usize;
        let mut lines_seen = 0usize;
        for line in text.lines() {
            lines_seen = lines_seen.saturating_add(1);
            if lines_seen > MAX_KEYS_PER_PROFILE + 64 {
                push_refused(
                    &mut refused,
                    &mut overflow,
                    "profile lines past the scan limit ignored".into(),
                );
                break;
            }
            if line.len() > MAX_LINE_BYTES {
                push_refused(
                    &mut refused,
                    &mut overflow,
                    "oversized profile line ignored".into(),
                );
                continue;
            }
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('\t') else {
                continue;
            };
            if k == "name" {
                if name.is_none() {
                    name = Some(unesc(v));
                } else {
                    push_refused(
                        &mut refused,
                        &mut overflow,
                        "duplicate profile name line ignored".into(),
                    );
                }
                continue;
            }
            // Canonicalise the key first (proof21): capture
            // trims keys, so a padded spelling is the same key.
            // First benign value wins; a refused spelling in
            // either order tombstones the key (most-restrictive).
            let key = unesc(k).trim().to_string();
            let value = unesc(v);
            match validate_entry(&key, &value) {
                Ok(()) => {
                    if tombstones.contains(&key) || values.contains_key(&key) {
                        push_refused(
                            &mut refused,
                            &mut overflow,
                            format!("duplicate profile key {} ignored", bounded_echo(&key)),
                        );
                    } else if values.len() >= MAX_KEYS_PER_PROFILE {
                        push_refused(
                            &mut refused,
                            &mut overflow,
                            format!("{} (profile key limit)", bounded_echo(&key)),
                        );
                    } else {
                        values.insert(key, value);
                    }
                }
                Err(reason) => {
                    if !key.is_empty() && key.len() <= MAX_KEY_BYTES {
                        tombstones.insert(key.clone());
                        values.remove(&key);
                    }
                    push_refused(&mut refused, &mut overflow, reason);
                }
            }
        }
        let name = name.ok_or("profile file has no name line")?;
        let mut captured = self.capture(&name, &values, now_unix)?;
        captured.extend(refused);
        finish_refusals(&mut captured, overflow);
        Ok(captured)
    }

    /// Bounded, injection-proof serializer: only profiles and
    /// entries capture would accept today are written, escaped
    /// so no name/value can forge a line, first profile per id
    /// wins, and the output stays within the store budget so it
    /// always reparses. Benign in-cap stores round-trip exactly.
    pub fn serialize(&self) -> String {
        let mut out = String::from("# Crabby Settings profiles v1\n");
        let mut served_ids: BTreeSet<String> = BTreeSet::new();
        let mut body = String::new();
        for p in self.profiles.iter().take(MAX_PROFILES) {
            let Some(name) = clean_name(&p.name) else {
                continue;
            };
            let id = slug(&name);
            if id.is_empty() || !served_ids.insert(id) {
                continue;
            }
            let mut block = format!("profile\t{}\t{}\n", esc(&name), p.updated_unix);
            let mut stored_bytes = 0usize;
            for (k, v) in p.values.iter().take(MAX_KEYS_PER_PROFILE) {
                if validate_entry(k, v).is_err() {
                    continue;
                }
                let key = k.trim();
                if stored_bytes
                    .saturating_add(key.len())
                    .saturating_add(v.len())
                    > MAX_PROFILE_BYTES
                {
                    break;
                }
                stored_bytes = stored_bytes
                    .saturating_add(key.len())
                    .saturating_add(v.len());
                block.push_str(&format!("value\t{}\t{}\n", esc(key), esc(v)));
            }
            if body.len().saturating_add(block.len()) > MAX_STORE_BYTES {
                break;
            }
            body.push_str(&block);
        }
        if let Some(active) = &self.active {
            if served_ids.contains(active) {
                out.push_str(&format!("active\t{}\n", esc(active)));
            }
        }
        out.push_str(&body);
        out
    }

    pub fn deserialize(text: &str) -> ProfileStore {
        // Fail closed on floods: an over-budget document is not
        // partially trusted.
        if text.len() > MAX_STORE_BYTES {
            return ProfileStore::new();
        }
        let mut store = ProfileStore::new();
        // (name, updated, values, tombstones)
        type Current = (String, i64, BTreeMap<String, String>, BTreeSet<String>);
        let mut current: Option<Current> = None;
        let mut seen_profile_ids: BTreeSet<String> = BTreeSet::new();
        // First wins throughout: appended duplicate active /
        // profile / value lines must not flip stored state, and
        // a refused value spelling tombstones its key in either
        // order.
        let flush = |store: &mut ProfileStore,
                     current: &mut Option<Current>,
                     seen: &mut BTreeSet<String>| {
            if let Some((name, updated, values, _)) = current.take() {
                if seen.insert(slug(&name)) && store.get(&name).is_none() {
                    let _ = store.capture(&name, &values, updated);
                }
            }
        };
        for line in text.lines().take(MAX_STORE_LINES) {
            if line.len() > MAX_LINE_BYTES {
                continue;
            }
            let mut parts = line.split('\t');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some("active"), Some(id), None, None) => {
                    if store.active.is_none() {
                        store.active = Some(unesc(id));
                    }
                }
                (Some("profile"), Some(name), Some(updated), None) => {
                    flush(&mut store, &mut current, &mut seen_profile_ids);
                    // Numeric extremes saturate instead of
                    // wrapping or silently zeroing a huge stamp.
                    let updated =
                        updated
                            .parse::<i64>()
                            .unwrap_or_else(|_| match updated.parse::<i128>() {
                                Ok(n) => n.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
                                Err(_) => {
                                    if updated.trim_start().starts_with('-') {
                                        i64::MIN
                                    } else if updated
                                        .trim()
                                        .chars()
                                        .all(|c| c.is_ascii_digit() || c == '+')
                                        && updated.trim().len() > 1
                                    {
                                        i64::MAX
                                    } else {
                                        0
                                    }
                                }
                            });
                    current = Some((unesc(name), updated, BTreeMap::new(), BTreeSet::new()));
                }
                (Some("value"), Some(k), Some(v), None) => {
                    if let Some((_, _, values, tombstones)) = &mut current {
                        // Canonicalise before first-wins (proof26,
                        // as import already does): capture trims
                        // keys, so a padded spelling sorted first
                        // in the map and flipped the stored value.
                        let key = unesc(k).trim().to_string();
                        let value = unesc(v);
                        match validate_entry(&key, &value) {
                            Ok(()) => {
                                if !tombstones.contains(&key)
                                    && !values.contains_key(&key)
                                    && values.len() < MAX_KEYS_PER_PROFILE
                                {
                                    values.insert(key, value);
                                }
                            }
                            Err(_) => {
                                if !key.is_empty() && key.len() <= MAX_KEY_BYTES {
                                    tombstones.insert(key.clone());
                                    values.remove(&key);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        flush(&mut store, &mut current, &mut seen_profile_ids);
        // Active marker must name a real, judged profile.
        if store.active().is_none() {
            store.active = None;
        }
        store
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        write_private_atomic(path, &self.serialize())
    }
    pub fn load_from(path: &Path) -> ProfileStore {
        read_bounded_text(path)
            .map(|t| ProfileStore::deserialize(&t))
            .unwrap_or_default()
    }
}

/// Flatten a config document to the scalar string map a
/// profile stores. Arrays/tables cannot live in a profile;
/// they are reported in the second return value instead of
/// being silently dropped. Sensitive keys stay in the map
/// here so `capture` can refuse them by name. Scan, cloned
/// bytes and the skipped list are budget-bounded; anything
/// past a budget is reported, never silently truncated.
pub fn flatten_scalars(cfg: &Config) -> (BTreeMap<String, String>, Vec<String>) {
    let flat = cfg.flatten();
    let mut out = BTreeMap::new();
    let mut skipped = Vec::new();
    let mut overflow = 0usize;
    let mut cloned_bytes = 0usize;
    for (key, value) in flat.iter().take(MAX_FLATTEN_SCAN) {
        // Borrow: ConfigValue implements Drop (iterative
        // deep-drop in foundation), so fields cannot move out.
        let scalar: Option<String> = match value {
            ConfigValue::String(v) => {
                // Judge before clone: a value capture would
                // refuse for size is reported, not copied.
                if v.len() > MAX_VALUE_CHARS * 4 {
                    push_refused(
                        &mut skipped,
                        &mut overflow,
                        format!("{} (value too large for a profile)", bounded_echo(key)),
                    );
                    None
                } else {
                    Some(v.clone())
                }
            }
            ConfigValue::Bool(v) => Some(v.to_string()),
            ConfigValue::Integer(v) => Some(v.to_string()),
            ConfigValue::Float(v) => Some(v.to_string()),
            ConfigValue::Array(_) | ConfigValue::Table(_) => {
                push_refused(
                    &mut skipped,
                    &mut overflow,
                    format!("{} (not a scalar setting)", bounded_echo(key)),
                );
                None
            }
        };
        if let Some(scalar) = scalar {
            if cloned_bytes
                .saturating_add(key.len())
                .saturating_add(scalar.len())
                > MAX_FLATTEN_BYTES
            {
                push_refused(
                    &mut skipped,
                    &mut overflow,
                    format!("{} (flatten size limit)", bounded_echo(key)),
                );
            } else {
                cloned_bytes = cloned_bytes
                    .saturating_add(key.len())
                    .saturating_add(scalar.len());
                out.insert(key.clone(), scalar);
            }
        }
    }
    if flat.len() > MAX_FLATTEN_SCAN {
        push_refused(
            &mut skipped,
            &mut overflow,
            format!(
                "...and {} setting(s) past the scan limit ignored",
                flat.len() - MAX_FLATTEN_SCAN
            ),
        );
    }
    finish_refusals(&mut skipped, overflow);
    (out, skipped)
}

/// Merge an apply plan (changed key/value strings) into the
/// current document, restoring each value's type from the
/// current document when the key exists there (bool/int/
/// float stay typed; new keys infer bool/int, else string).
/// The merged document is validated through the bundle
/// import checker, so a profile can never store a value the
/// import path would refuse; on error nothing is returned
/// and the caller writes nothing.
///
/// The whole plan is judged (count, aggregate bytes, folded
/// sensitive keys, duplicates, strict typed parsing) before
/// the current document is cloned or anything is merged, so
/// a wrong-typed or restrictive entry fails closed in either
/// order and error echoes never carry credential material.
pub fn merged_config_for_plan(
    current: &Config,
    plan: &[(String, String)],
) -> Result<Config, String> {
    if plan.len() > MAX_KEYS_PER_PROFILE {
        return Err(format!(
            "plan has {} entries (max {MAX_KEYS_PER_PROFILE})",
            plan.len()
        ));
    }
    let mut typed_plan: Vec<(String, ConfigValue)> = Vec::with_capacity(plan.len());
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut plan_bytes = 0usize;
    for (key, value) in plan {
        plan_bytes = plan_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        if plan_bytes > MAX_PROFILE_BYTES {
            return Err("plan exceeds the profile size limit".into());
        }
        validate_entry(key, value)?;
        // Canonical key: a padded spelling is the same key,
        // for duplicate judgement and for the merge itself.
        let key = key.trim();
        if !seen.insert(key.to_string()) {
            return Err(format!("plan repeats key {}", bounded_echo(key)));
        }
        let typed = match current.get(key) {
            Some(ConfigValue::Bool(_)) => match value.as_str() {
                "true" => ConfigValue::Bool(true),
                "false" => ConfigValue::Bool(false),
                _ => {
                    return Err(format!(
                        "invalid boolean for {}: {}",
                        bounded_echo(key),
                        redacted_render(value, 32)
                    ))
                }
            },
            Some(ConfigValue::Integer(_)) => value
                .parse::<i64>()
                .map(ConfigValue::Integer)
                .map_err(|_| {
                    format!(
                        "invalid integer for {}: {}",
                        bounded_echo(key),
                        redacted_render(value, 32)
                    )
                })?,
            Some(ConfigValue::Float(_)) => value
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(ConfigValue::Float)
                .ok_or_else(|| {
                    format!(
                        "invalid number for {}: {}",
                        bounded_echo(key),
                        redacted_render(value, 32)
                    )
                })?,
            Some(ConfigValue::String(_)) => ConfigValue::String(value.clone()),
            Some(ConfigValue::Array(_)) | Some(ConfigValue::Table(_)) => {
                return Err(format!("{} is not a scalar setting", bounded_echo(key)));
            }
            None => match value.as_str() {
                "true" => ConfigValue::Bool(true),
                "false" => ConfigValue::Bool(false),
                _ => match value.parse::<i64>() {
                    Ok(n) => ConfigValue::Integer(n),
                    Err(_) => ConfigValue::String(value.clone()),
                },
            },
        };
        typed_plan.push((key.to_string(), typed));
    }
    let mut merged = current.clone();
    for (key, typed) in typed_plan {
        merged.set(&key, typed);
    }
    // Whole-document validation, same gate as bundle import.
    settings_bundle::import_preview(current, &merged.serialize())?;
    Ok(merged)
}

pub fn profiles_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings-profiles.txt")
}

// ---------------------------------------------------------- per-display recall

/// Per-monitor overrides remembered for one monitor set.
/// `None` = leave the global/profile value alone.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MonitorOverride {
    pub monitor_id: String,
    pub scale_pct: Option<u16>,
    pub brightness_pct: Option<u8>,
    pub night_light: Option<bool>,
    pub primary: bool,
}

impl MonitorOverride {
    /// Judge before clone: the id is length/invisible/visible-
    /// alphanumeric checked on the borrowed slice, never
    /// sanitized into a different monitor. Numeric extremes
    /// clamp to the honest display ranges.
    pub fn validated(mut self) -> Option<Self> {
        if self.monitor_id.len() > MAX_IDENTITY_BYTES {
            return None;
        }
        let id = self.monitor_id.trim();
        if id.is_empty()
            || id.len() > MAX_MONITOR_ID_BYTES
            || has_forbidden_text_char(id)
            || !has_visible_alphanumeric(id)
        {
            return None;
        }
        self.monitor_id = id.to_string();
        self.scale_pct = self.scale_pct.map(|s| s.clamp(50, 300));
        self.brightness_pct = self.brightness_pct.map(|b| b.min(100));
        Some(self)
    }
}

impl fmt::Debug for MonitorOverride {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MonitorOverride")
            .field("monitor_id", &bounded_render(&self.monitor_id, 64))
            .field("scale_pct", &self.scale_pct)
            .field("brightness_pct", &self.brightness_pct)
            .field("night_light", &self.night_light)
            .field("primary", &self.primary)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DisplaySetRecall {
    /// Sorted monitor ids forming the fingerprint.
    pub monitors: Vec<String>,
    pub profile_id: Option<String>,
    pub overrides: Vec<MonitorOverride>,
}

impl fmt::Debug for DisplaySetRecall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisplaySetRecall")
            .field(
                "monitors",
                &bounded_debug_items(&self.monitors, |m| bounded_render(m, 64)),
            )
            .field("profile_id", &self.profile_id.as_deref().map(bounded_echo))
            .field(
                "overrides",
                &bounded_debug_items(&self.overrides, |o| format!("{o:?}")),
            )
            .finish()
    }
}

impl DisplaySetRecall {
    /// Bounded fingerprint: at most `MAX_MONITOR_SCAN` ids are
    /// judged, invalid/invisible identities are refused (never
    /// sanitized), and at most `MAX_MONITORS_PER_SET` sorted
    /// distinct ids are kept.
    pub fn fingerprint(monitors: &[&str]) -> Vec<String> {
        let mut ids: Vec<String> = monitors
            .iter()
            .take(MAX_MONITOR_SCAN)
            .filter_map(|m| {
                if m.len() > MAX_IDENTITY_BYTES {
                    return None;
                }
                let id = m.trim();
                if id.is_empty()
                    || id.len() > MAX_MONITOR_ID_BYTES
                    || has_forbidden_text_char(id)
                    || !has_visible_alphanumeric(id)
                {
                    None
                } else {
                    Some(id.to_string())
                }
            })
            .collect();
        ids.sort();
        ids.dedup();
        ids.truncate(MAX_MONITORS_PER_SET);
        ids
    }
    /// How many of `present` this recall covers (for fallback).
    fn overlap(&self, present: &[String]) -> usize {
        self.monitors
            .iter()
            .take(MAX_MONITORS_PER_SET)
            .filter(|m| present.contains(m))
            .count()
    }
}

/// Remembers profile + overrides per monitor set. Resolution:
/// exact set wins; otherwise the remembered set covering the
/// most present monitors (ties: smaller set, i.e. closer match);
/// a recall covering none of the present monitors never applies.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DisplayRecallStore {
    sets: Vec<DisplaySetRecall>,
}

impl fmt::Debug for DisplayRecallStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisplayRecallStore")
            .field(
                "sets",
                &bounded_debug_items(&self.sets, |s| format!("{s:?}")),
            )
            .finish()
    }
}

impl DisplayRecallStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn sets(&self) -> &[DisplaySetRecall] {
        &self.sets
    }

    pub fn remember(
        &mut self,
        monitors: &[&str],
        profile_id: Option<&str>,
        overrides: Vec<MonitorOverride>,
    ) -> Result<(), String> {
        let fingerprint = DisplaySetRecall::fingerprint(monitors);
        if fingerprint.is_empty() {
            return Err("no monitors to remember".into());
        }
        // One override per monitor, first wins (proof21):
        // contradictory duplicates (incl. padded-id aliases)
        // must not both reach apply/serialize. Scan bounded.
        let mut seen_monitors: Vec<String> = Vec::new();
        let overrides: Vec<MonitorOverride> = overrides
            .into_iter()
            .take(MAX_OVERRIDE_SCAN)
            .filter_map(|o| o.validated())
            .filter(|o| fingerprint.contains(&o.monitor_id))
            .filter(|o| {
                let first = !seen_monitors.contains(&o.monitor_id);
                if first {
                    seen_monitors.push(o.monitor_id.clone());
                }
                first
            })
            .collect();
        // At most one primary; first marked wins.
        let mut seen_primary = false;
        let overrides: Vec<MonitorOverride> = overrides
            .into_iter()
            .map(|mut o| {
                if o.primary && seen_primary {
                    o.primary = false;
                }
                seen_primary |= o.primary;
                o
            })
            .collect();
        let recall = DisplaySetRecall {
            monitors: fingerprint.clone(),
            // A judged identity only: invisible material drops
            // the profile link instead of sanitizing into one.
            profile_id: profile_id.and_then(lookup_id),
            overrides,
        };
        if let Some(existing) = self.sets.iter_mut().find(|s| s.monitors == fingerprint) {
            *existing = recall;
            return Ok(());
        }
        if self.sets.len() >= MAX_DISPLAY_SETS {
            // Forget the oldest-remembered set rather than refusing:
            // the set in front of the user matters most.
            self.sets.remove(0);
        }
        self.sets.push(recall);
        Ok(())
    }

    pub fn resolve(&self, present: &[&str]) -> Option<&DisplaySetRecall> {
        let present = DisplaySetRecall::fingerprint(present);
        if present.is_empty() {
            return None;
        }
        let sets = &self.sets[..self.sets.len().min(MAX_DISPLAY_SETS)];
        if let Some(exact) = sets.iter().find(|s| s.monitors == present) {
            return Some(exact);
        }
        sets.iter()
            .filter(|s| s.overlap(&present) > 0)
            .max_by(|a, b| {
                a.overlap(&present)
                    .cmp(&b.overlap(&present))
                    .then(b.monitors.len().cmp(&a.monitors.len()))
            })
    }

    pub fn forget(&mut self, monitors: &[&str]) -> bool {
        let fingerprint = DisplaySetRecall::fingerprint(monitors);
        if fingerprint.is_empty() {
            return false;
        }
        let before = self.sets.len();
        self.sets.retain(|s| s.monitors != fingerprint);
        self.sets.len() != before
    }

    /// Bounded, injection-proof serializer: forged sets are
    /// re-judged (monitor identities, numeric clamps, one
    /// override per monitor, one primary, judged profile id)
    /// and escaped so no id can forge a line or split the
    /// fingerprint. Benign stores round-trip exactly.
    pub fn serialize(&self) -> String {
        let mut out = String::from("# Crabby display recall v1\n");
        let mut served: Vec<Vec<String>> = Vec::new();
        for set in self.sets.iter().take(MAX_DISPLAY_SETS) {
            let refs: Vec<&str> = set
                .monitors
                .iter()
                .take(MAX_MONITOR_SCAN)
                .map(|m| m.as_str())
                .collect();
            let fingerprint = DisplaySetRecall::fingerprint(&refs);
            if fingerprint.is_empty() || served.contains(&fingerprint) {
                continue;
            }
            served.push(fingerprint.clone());
            let profile_id = set.profile_id.as_deref().and_then(lookup_id);
            out.push_str(&format!(
                "set\t{}\t{}\n",
                fingerprint
                    .iter()
                    .map(|m| esc(m))
                    .collect::<Vec<_>>()
                    .join(","),
                esc(profile_id.as_deref().unwrap_or(""))
            ));
            let mut seen_monitors: Vec<String> = Vec::new();
            let mut seen_primary = false;
            for o in set.overrides.iter().take(MAX_OVERRIDE_SCAN) {
                let Some(mut o) = o.clone().validated() else {
                    continue;
                };
                if !fingerprint.contains(&o.monitor_id) || seen_monitors.contains(&o.monitor_id) {
                    continue;
                }
                seen_monitors.push(o.monitor_id.clone());
                if o.primary && seen_primary {
                    o.primary = false;
                }
                seen_primary |= o.primary;
                out.push_str(&format!(
                    "monitor\t{}\t{}\t{}\t{}\t{}\n",
                    esc(&o.monitor_id),
                    o.scale_pct.map(|v| v.to_string()).unwrap_or_default(),
                    o.brightness_pct.map(|v| v.to_string()).unwrap_or_default(),
                    o.night_light.map(|v| v.to_string()).unwrap_or_default(),
                    o.primary
                ));
            }
        }
        out
    }

    pub fn deserialize(text: &str) -> DisplayRecallStore {
        if text.len() > MAX_STORE_BYTES {
            return DisplayRecallStore::new();
        }
        let mut store = DisplayRecallStore::new();
        type Current = (Vec<String>, Option<String>, Vec<MonitorOverride>);
        let mut current: Option<Current> = None;
        let mut seen_sets: Vec<Vec<String>> = Vec::new();
        // First set wins: an appended duplicate set block must
        // not flip the remembered profile or overrides.
        let flush = |store: &mut DisplayRecallStore,
                     current: &mut Option<Current>,
                     seen: &mut Vec<Vec<String>>| {
            if let Some((monitors, profile, overrides)) = current.take() {
                let refs: Vec<&str> = monitors.iter().map(|s| s.as_str()).collect();
                let fingerprint = DisplaySetRecall::fingerprint(&refs);
                if !fingerprint.is_empty() && !seen.contains(&fingerprint) {
                    seen.push(fingerprint);
                    let _ = store.remember(&refs, profile.as_deref(), overrides);
                }
            }
        };
        for line in text.lines().take(8192) {
            if line.len() > MAX_LINE_BYTES {
                continue;
            }
            let mut parts = line.split('\t');
            match (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) {
                (Some("set"), Some(monitors), Some(profile), None, ..) => {
                    flush(&mut store, &mut current, &mut seen_sets);
                    // Split on separator commas first, then
                    // unescape each id (proof16). Count bounded
                    // before cloning ids.
                    let ids: Vec<String> = monitors
                        .split(',')
                        .take(MAX_MONITOR_SCAN)
                        .map(unesc)
                        .filter(|s| !s.is_empty())
                        .collect();
                    let profile = unesc(profile);
                    current = Some((ids, (!profile.is_empty()).then_some(profile), Vec::new()));
                }
                (
                    Some("monitor"),
                    Some(id),
                    Some(scale),
                    Some(bright),
                    Some(night),
                    Some(primary),
                    None,
                ) => {
                    if let Some((_, _, overrides)) = &mut current {
                        if overrides.len() < MAX_OVERRIDE_SCAN {
                            // Numeric extremes saturate then
                            // clamp in `validated`; wrong-typed
                            // booleans stay unset (strict).
                            overrides.push(MonitorOverride {
                                monitor_id: unesc(id),
                                scale_pct: parse_saturating_u16(scale),
                                brightness_pct: parse_saturating_u8(bright),
                                night_light: night.parse().ok(),
                                primary: primary == "true",
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        flush(&mut store, &mut current, &mut seen_sets);
        store
    }

    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        write_private_atomic(path, &self.serialize())
    }
    pub fn load_from(path: &Path) -> DisplayRecallStore {
        read_bounded_text(path)
            .map(|t| DisplayRecallStore::deserialize(&t))
            .unwrap_or_default()
    }
}

/// Strict unsigned parse with saturation: a huge digit string
/// clamps to the type maximum (then `validated` clamps to the
/// display range); anything non-numeric stays unset.
fn parse_saturating_u64(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut value: u64 = 0;
    for b in text.bytes() {
        value = value.saturating_mul(10).saturating_add(u64::from(b - b'0'));
    }
    Some(value)
}

fn parse_saturating_u16(text: &str) -> Option<u16> {
    parse_saturating_u64(text).map(|v| v.min(u64::from(u16::MAX)) as u16)
}

fn parse_saturating_u8(text: &str) -> Option<u8> {
    parse_saturating_u64(text).map(|v| v.min(u64::from(u8::MAX)) as u8)
}

pub fn display_recall_path(data_dir: &Path) -> PathBuf {
    data_dir.join("display-recall.txt")
}
#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn capture_refuses_sensitive_and_diff_plans() {
        let mut store = ProfileStore::new();
        let refused = store
            .capture(
                "Work",
                &snapshot(&[
                    ("personalization.theme", "dark"),
                    ("accounts.auto_login", "true"),
                    ("privacy.camera", "true"),
                    ("display.brightness", "70"),
                ]),
                100,
            )
            .unwrap();
        assert_eq!(refused.len(), 2);
        let profile = store.get("work").unwrap();
        assert_eq!(profile.values.len(), 2);
        assert!(!profile.values.contains_key("accounts.auto_login"));

        let current = snapshot(&[
            ("personalization.theme", "light"),
            ("display.brightness", "70"),
        ]);
        let diff = store.diff("Work", &current).unwrap();
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(
            store.apply_plan("work", &current).unwrap(),
            [("personalization.theme".into(), "dark".into())]
        );
        assert!(store.mark_active("Work"));
        assert_eq!(store.active().unwrap().name, "Work");
    }

    #[test]
    fn rename_duplicate_delete_export_import() {
        let mut store = ProfileStore::new();
        store
            .capture("Evening", &snapshot(&[("display.night_light", "true")]), 1)
            .unwrap();
        store.duplicate("evening", "Evening copy", 2).unwrap();
        assert!(store.duplicate("evening", "Evening copy", 3).is_err());
        store.mark_active("evening");
        store.rename("evening", "Night").unwrap();
        assert_eq!(store.active_id(), Some("night"));
        let text = store.export_profile("night").unwrap();
        let mut other = ProfileStore::new();
        // Tampered import trying to smuggle a sensitive key.
        let tampered = format!("{text}accounts.auto_login\ttrue\n");
        let refused = other.import_profile(&tampered, 5).unwrap();
        assert_eq!(refused.len(), 1);
        assert!(!other
            .get("night")
            .unwrap()
            .values
            .contains_key("accounts.auto_login"));
        assert!(store.delete("night"));
        assert_eq!(store.active_id(), None);
        assert!(!store.delete("night"));
    }

    #[test]
    fn profiles_persist_round_trip() {
        let mut store = ProfileStore::new();
        store
            .capture("Work = Desk", &snapshot(&[("a.b", "x=y\tz")]), 42)
            .unwrap();
        store.mark_active("work-desk");
        let back = ProfileStore::deserialize(&store.serialize());
        assert_eq!(back, store);
        let corrupt =
            ProfileStore::deserialize("junk\nactive\tnope\nprofile\tSolo\t7\nvalue\tk\tv\n");
        assert_eq!(corrupt.len(), 1);
        assert_eq!(corrupt.active_id(), None);
    }

    #[test]
    fn display_recall_exact_partial_and_none() {
        let mut store = DisplayRecallStore::new();
        store
            .remember(
                &["DP-1", "HDMI-1"],
                Some("Work"),
                vec![
                    MonitorOverride {
                        monitor_id: "DP-1".into(),
                        scale_pct: Some(999),
                        brightness_pct: Some(80),
                        night_light: None,
                        primary: true,
                    },
                    MonitorOverride {
                        monitor_id: "HDMI-1".into(),
                        scale_pct: Some(100),
                        brightness_pct: None,
                        night_light: Some(true),
                        primary: true, // second primary is demoted
                    },
                    MonitorOverride {
                        monitor_id: "GHOST".into(), // not in set: dropped
                        scale_pct: Some(100),
                        brightness_pct: None,
                        night_light: None,
                        primary: false,
                    },
                ],
            )
            .unwrap();
        store.remember(&["eDP-1"], Some("Travel"), vec![]).unwrap();
        let exact = store.resolve(&["HDMI-1", "DP-1"]).unwrap();
        assert_eq!(exact.profile_id.as_deref(), Some("work"));
        assert_eq!(exact.overrides.len(), 2);
        assert_eq!(exact.overrides[0].scale_pct, Some(300)); // clamped
        assert!(!exact.overrides[1].primary);
        // Undocked to just the laptop panel.
        assert_eq!(
            store.resolve(&["eDP-1"]).unwrap().profile_id.as_deref(),
            Some("travel")
        );
        // Partial: one known + one unknown monitor still recalls.
        assert_eq!(
            store
                .resolve(&["DP-1", "USB-C-9"])
                .unwrap()
                .profile_id
                .as_deref(),
            Some("work")
        );
        // Nothing known: never apply a stranger's arrangement.
        assert!(store.resolve(&["VGA-1"]).is_none());
        assert!(store.resolve(&[]).is_none());
        let back = DisplayRecallStore::deserialize(&store.serialize());
        assert_eq!(back, store);
        assert!(store.forget(&["eDP-1"]));
    }
    #[test]
    fn flatten_and_merge_round_trip_typed() {
        let mut cfg = Config::new();
        cfg.set("display.night_light", ConfigValue::Bool(false));
        cfg.set("power.sleep_min", ConfigValue::Integer(30));
        cfg.set("personalization.theme", ConfigValue::String("dark".into()));
        cfg.set(
            "ext.list",
            ConfigValue::Array(vec![ConfigValue::String("a".into())]),
        );
        let (flat, skipped) = flatten_scalars(&cfg);
        assert_eq!(flat["display.night_light"], "false");
        assert_eq!(flat["power.sleep_min"], "30");
        assert_eq!(skipped.len(), 1);
        let mut store = ProfileStore::new();
        let refused = store.capture("Work", &flat, 7).unwrap();
        assert!(refused.is_empty(), "{refused:?}");
        let mut live = cfg.clone();
        live.set("display.night_light", ConfigValue::Bool(true));
        live.set("power.sleep_min", ConfigValue::Integer(15));
        let (live_flat, _) = flatten_scalars(&live);
        let plan = store.apply_plan("Work", &live_flat).unwrap();
        assert_eq!(plan.len(), 2);
        let merged = merged_config_for_plan(&live, &plan).unwrap();
        assert_eq!(
            merged.get("display.night_light"),
            Some(&ConfigValue::Bool(false))
        );
        assert_eq!(
            merged.get("power.sleep_min"),
            Some(&ConfigValue::Integer(30))
        );
        let bad = vec![("personalization.theme".to_string(), "evil".to_string())];
        assert!(merged_config_for_plan(&live, &bad).is_err());
        let bad_bool = vec![("display.night_light".to_string(), "yes".to_string())];
        assert!(merged_config_for_plan(&live, &bad_bool).is_err());
    }

    #[test]
    fn proof4_profile_values_cannot_carry_url_credentials() {
        let mut store = ProfileStore::new();
        let values: BTreeMap<String, String> = [(
            "network.proxy".to_string(),
            "http://user:pass@host:8080".to_string(),
        )]
        .into_iter()
        .collect();
        let refused = store.capture("Work", &values, 1).unwrap();
        assert_eq!(refused.len(), 1);
        let exported = store.export_profile("Work").unwrap();
        assert!(!exported.contains("pass@host"), "{exported}");
        assert!(validate_entry("network.proxy", "http://user:pass@host").is_err());
        assert!(validate_entry("theme\u{202e}x", "dark").is_err());
    }

    #[test]
    fn proof4_import_profile_duplicates_first_wins() {
        let mut store = ProfileStore::new();
        let text = "# Crabby Settings profile v1\nname\tWork\n\
                    personalization.theme\tdark\npersonalization.theme\tlight\n\
                    name\tOther\n";
        let refused = store.import_profile(text, 1).unwrap();
        let profile = store.get("Work").unwrap();
        assert_eq!(
            profile
                .values
                .get("personalization.theme")
                .map(String::as_str),
            Some("dark")
        );
        assert!(!profile.values.contains_key("name"));
        assert!(!refused.is_empty(), "duplicates are reported");
    }

    #[test]
    fn proof4_deserialize_duplicates_first_wins() {
        let text = "# Crabby Settings profiles v1\nactive\twork\nactive\tother\n\
                    profile\tWork\t1\nvalue\tpersonalization.theme\tdark\n\
                    value\tpersonalization.theme\tlight\n\
                    profile\tWork!\t2\nvalue\tpersonalization.theme\tglass\n\
                    profile\tOther\t3\nvalue\tpersonalization.theme\tlight\n";
        let store = ProfileStore::deserialize(text);
        assert_eq!(store.active_id(), Some("work"));
        assert_eq!(
            store
                .get("Work")
                .unwrap()
                .values
                .get("personalization.theme")
                .map(String::as_str),
            Some("dark")
        );
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_display_recall_comma_monitor_id_round_trips() {
        let mut store = DisplayRecallStore::new();
        store
            .remember(
                &["DP-1,HDMI-1"],
                None,
                vec![MonitorOverride {
                    monitor_id: "DP-1,HDMI-1".into(),
                    scale_pct: Some(125),
                    brightness_pct: None,
                    night_light: None,
                    primary: true,
                }],
            )
            .unwrap();
        let back = DisplayRecallStore::deserialize(&store.serialize());
        assert_eq!(back.sets().len(), 1);
        assert_eq!(
            back.sets()[0].monitors,
            vec!["DP-1,HDMI-1".to_string()],
            "comma id split into two monitors"
        );
        assert_eq!(back.sets()[0].overrides.len(), 1, "override dropped");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_import_padded_duplicate_key_cannot_flip_value() {
        let mut store = ProfileStore::new();
        let text = "# Crabby Settings profile v1\nname\tWork\n personalization.theme \tdark\npersonalization.theme\tlight\n";
        store.import_profile(text, 1).unwrap();
        assert_eq!(
            store
                .get("work")
                .unwrap()
                .values
                .get("personalization.theme")
                .map(String::as_str),
            Some("dark"),
            "whitespace-aliased duplicate flipped the imported value"
        );
    }
    #[test]
    fn proof21_display_recall_duplicate_monitor_override_first_wins() {
        let mut store = DisplayRecallStore::new();
        store
            .remember(
                &["DP-1"],
                None,
                vec![
                    MonitorOverride {
                        monitor_id: "DP-1".into(),
                        scale_pct: Some(100),
                        brightness_pct: None,
                        night_light: None,
                        primary: true,
                    },
                    MonitorOverride {
                        monitor_id: " DP-1 ".into(),
                        scale_pct: Some(200),
                        brightness_pct: None,
                        night_light: None,
                        primary: true,
                    },
                ],
            )
            .unwrap();
        let recall = store.resolve(&["DP-1"]).unwrap();
        assert_eq!(
            recall.overrides.len(),
            1,
            "contradictory duplicate overrides kept: {:?}",
            recall.overrides
        );
        assert_eq!(recall.overrides[0].scale_pct, Some(100));
    }
    #[test]
    fn proof21_profile_name_bidi_spoof_refused() {
        let mut store = ProfileStore::new();
        assert!(store
            .capture("Work\u{202e}evil", &BTreeMap::new(), 1)
            .is_err());
        assert!(store.is_empty());
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_deserialize_padded_duplicate_key_cannot_flip_value() {
        let text = "profile\tWork\t1\n\
                    value\tpersonalization.theme\tdark\n\
                    value\t personalization.theme\tlight\n";
        let store = ProfileStore::deserialize(text);
        let work = store.get("Work").expect("profile stored");
        assert_eq!(
            work.values.get("personalization.theme").map(String::as_str),
            Some("dark"),
            "padded duplicate key beat the canonical first value"
        );
    }
}

#[cfg(test)]
mod pin_tests {
    use super::*;

    fn snapshot(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const INVISIBLES: &[char] = &[
        '\u{00ad}',
        '\u{034f}',
        '\u{061c}',
        '\u{115f}',
        '\u{1160}',
        '\u{17b4}',
        '\u{180e}',
        '\u{200b}',
        '\u{202e}',
        '\u{2028}',
        '\u{2029}',
        '\u{2060}',
        '\u{2065}',
        '\u{2800}',
        '\u{3164}',
        '\u{fe0f}',
        '\u{feff}',
        '\u{ffa0}',
        '\u{fff0}',
        '\u{fff9}',
        '\u{1bca0}',
        '\u{1d173}',
        '\u{e0001}',
        '\u{e0020}',
        '\u{e007f}',
        '\u{e00ff}',
        '\u{e0fff}',
    ];

    #[test]
    fn pin_invisible_class_refused_everywhere_benign_exact() {
        for c in INVISIBLES {
            assert!(is_invisible_char(*c), "U+{:04X} not in class", *c as u32);
            let mut store = ProfileStore::new();
            assert!(
                store
                    .capture(&format!("Wo{c}rk"), &BTreeMap::new(), 1)
                    .is_err(),
                "name with U+{:04X} accepted",
                *c as u32
            );
            assert!(
                validate_entry("personalization.theme", &format!("da{c}rk")).is_err(),
                "value with U+{:04X} accepted",
                *c as u32
            );
            assert!(validate_entry(&format!("a{c}b.c"), "dark").is_err());
            assert!(MonitorOverride {
                monitor_id: format!("DP{c}-1"),
                ..Default::default()
            }
            .validated()
            .is_none());
        }
        // Benign twins stay exact, unicode name included.
        let mut store = ProfileStore::new();
        let refused = store
            .capture(
                "Café Work",
                &snapshot(&[("personalization.theme", "dark")]),
                9,
            )
            .unwrap();
        assert!(refused.is_empty());
        assert_eq!(store.get("Café Work").unwrap().name, "Café Work");
        assert_eq!(
            store.get("Café Work").unwrap().values["personalization.theme"],
            "dark"
        );
    }

    #[test]
    fn pin_identity_never_sanitizes_into_another_profile() {
        let mut store = ProfileStore::new();
        store
            .capture("Work", &snapshot(&[("a.b", "dark")]), 1)
            .unwrap();
        store.mark_active("Work");
        for spoof in [
            "Work\u{3164}",
            "Work\u{2800}",
            "\u{115f}Work",
            "Work\u{e0020}",
            "---",
            "\u{3164}\u{ffa0}",
        ] {
            assert!(store.get(spoof).is_none(), "{spoof:?} resolved to Work");
            assert!(!store.mark_active(spoof));
            assert!(!store.delete(spoof));
            assert!(store.rename(spoof, "Other").is_err());
            assert!(store.diff(spoof, &BTreeMap::new()).is_none());
        }
        assert_eq!(store.active_id(), Some("work"));
        assert_eq!(store.len(), 1);
        // Punctuation-only and invisible-only names refused.
        assert!(store.capture("!!!", &BTreeMap::new(), 1).is_err());
        assert!(store.capture("\u{3164}", &BTreeMap::new(), 1).is_err());
    }

    #[test]
    fn pin_folded_sensitive_keys_restrict_never_grant() {
        let respellings = [
            "accounts.auto_login",
            "accounts.autoLogin",
            "accounts.autologin",
            "accounts.auto.log.in",
            "accounts.auto-login",
            "accounts.\u{ff41}uto_login", // fullwidth a
            "accounts.\u{24d0}uto_login", // circled a
            "accounts.\u{249c}uto_login", // parenthesized a
            "privacy.cam\u{0435}ra",      // Cyrillic e
            "privacy.c\u{03b1}mera",      // Greek alpha
            "privacy.c\u{00e0}mera",      // accented a
            "privacy.ca\u{0301}mera",     // combining acute
            "privacy.cam\u{200b}era",     // invisible padding
            "privacy.cam\u{3164}era",     // filler padding
            "privacy.cam-era",            // separator split
            "agent.access",
            "agentaccess",
            "remote.desktop",
            "remotedesktop",
            "ext.pass\u{200b}word",
            "ext.p\u{0430}ssword",
        ];
        for key in respellings {
            assert!(
                validate_entry(key, "true").is_err(),
                "folded sensitive {key:?} granted"
            );
            // Both duplicate orders: benign twin key cannot
            // launder the respelling into a stored profile.
            for pairs in [
                vec![(key, "true"), ("personalization.theme", "dark")],
                vec![("personalization.theme", "dark"), (key, "true")],
            ] {
                let mut store = ProfileStore::new();
                let refused = store.capture("Work", &snapshot(&pairs), 1).unwrap();
                assert_eq!(refused.len(), 1, "{key:?}");
                let profile = store.get("Work").unwrap();
                assert_eq!(profile.values.len(), 1);
                assert!(profile.values.contains_key("personalization.theme"));
            }
            // Import and plan surfaces refuse it too.
            let mut store = ProfileStore::new();
            let text = format!("name\tWork\n{key}\ttrue\n");
            let refused = store.import_profile(&text, 1).unwrap();
            assert_eq!(refused.len(), 1, "import {key:?}");
            assert!(store.get("Work").unwrap().values.is_empty());
            let plan = vec![(key.to_string(), "true".to_string())];
            assert!(merged_config_for_plan(&Config::new(), &plan).is_err());
        }
        // Benign lookalikes stay exact.
        for key in [
            "keyboard.layout",
            "author.name",
            "shipping.method",
            "display.brightness",
        ] {
            assert!(validate_entry(key, "dark").is_ok(), "{key} refused");
        }
    }

    #[test]
    fn pin_duplicate_refused_spelling_tombstones_both_orders() {
        // Capture: benign alias vs credential alias, either
        // sorted order (padding sorts first / last).
        for pairs in [
            vec![
                ("network.proxy", "http://host:8080"),
                (" network.proxy ", "http://user:pass@host"),
            ],
            vec![
                ("network.proxy", "http://user:pass@host"),
                (" network.proxy ", "http://host:8080"),
            ],
        ] {
            let mut store = ProfileStore::new();
            store.capture("Work", &snapshot(&pairs), 1).unwrap();
            assert!(
                !store
                    .get("Work")
                    .unwrap()
                    .values
                    .contains_key("network.proxy"),
                "tombstoned key granted: {pairs:?}"
            );
        }
        // Import and deserialize: same rule in either line order.
        for lines in [
            "network.proxy\thttp://host:8080\nnetwork.proxy\thttp://user:pass@host\n",
            "network.proxy\thttp://user:pass@host\nnetwork.proxy\thttp://host:8080\n",
        ] {
            let mut store = ProfileStore::new();
            store
                .import_profile(&format!("name\tWork\n{lines}"), 1)
                .unwrap();
            assert!(!store
                .get("Work")
                .unwrap()
                .values
                .contains_key("network.proxy"));
            let text = format!(
                "profile\tWork\t1\n{}",
                lines
                    .lines()
                    .map(|l| format!("value\t{l}\n"))
                    .collect::<String>()
            );
            let back = ProfileStore::deserialize(&text);
            assert!(!back
                .get("Work")
                .unwrap()
                .values
                .contains_key("network.proxy"));
        }
        // Benign duplicates keep the established first-wins.
        let mut store = ProfileStore::new();
        store
            .import_profile(
                "name\tWork\npersonalization.theme\tdark\npersonalization.theme\tlight\n",
                1,
            )
            .unwrap();
        assert_eq!(
            store.get("Work").unwrap().values["personalization.theme"],
            "dark"
        );
    }

    #[test]
    fn pin_bounded_debug_rows_and_errors_redact_credentials() {
        let flood = "x".repeat(100_000);
        let mut values = BTreeMap::new();
        values.insert(
            "network.proxy".to_string(),
            "http://user:pass@host".to_string(),
        );
        for i in 0..100 {
            values.insert(format!("key.{i}"), flood.clone());
        }
        let profile = SettingsProfile {
            name: flood.clone(),
            values,
            updated_unix: 1,
        };
        let debug = format!("{profile:?}");
        assert!(debug.len() < 2_000, "debug flood: {}", debug.len());
        assert!(!debug.contains("pass@host"), "{debug}");
        assert!(debug.contains("bytes"), "{debug}");
        assert!(profile.row().len() < 200);

        let diff = ProfileDiff {
            changed: (0..100)
                .map(|i| {
                    (
                        format!("key.{i}"),
                        Some("http://user:pass@host".to_string()),
                        flood.clone(),
                    )
                })
                .collect(),
            unchanged: usize::MAX,
        };
        let rows = diff.rows();
        assert_eq!(rows.len(), 33);
        assert!(rows
            .iter()
            .all(|r| r.len() < 300 && !r.contains("pass@host")));
        assert!(format!("{diff:?}").len() < 20_000);
        assert!(diff.summary().contains("100 setting(s)"));

        // Error echoes are bounded and value-free.
        let err = validate_entry(&flood, "dark").unwrap_err();
        assert!(err.len() < 200, "{err}");
        let err = validate_entry("a.b", &flood).unwrap_err();
        assert!(err.len() < 200 && !err.contains(&flood[..100]));
        let mut cfg = Config::new();
        cfg.set("display.night_light", ConfigValue::Bool(false));
        let plan = vec![(
            "display.night_light".to_string(),
            "http://user:pass@host".to_string(),
        )];
        let err = merged_config_for_plan(&cfg, &plan).unwrap_err();
        assert!(!err.contains("pass@host"), "{err}");
        assert!(bounded_echo("dark").eq("dark"));
        assert!(bounded_echo(&flood).contains("100000 bytes"));
    }

    #[test]
    fn pin_floods_and_aggregate_budgets_bounded() {
        // Snapshot flood: scan and refusals bounded.
        let mut snap = BTreeMap::new();
        for i in 0..20_000 {
            snap.insert(format!("bad key {i}"), "x".to_string());
        }
        snap.insert("personalization.theme".to_string(), "dark".to_string());
        let mut store = ProfileStore::new();
        let refused = store.capture("Work", &snap, 1).unwrap();
        assert!(refused.len() <= MAX_REFUSED + 2, "{}", refused.len());
        assert!(store.get("Work").unwrap().values.len() <= MAX_KEYS_PER_PROFILE);

        // Aggregate byte budget: many large benign values.
        let mut snap = BTreeMap::new();
        for i in 0..200 {
            snap.insert(format!("display.k{i}"), "y".repeat(4096));
        }
        let mut store = ProfileStore::new();
        store.capture("Work", &snap, 1).unwrap();
        let stored: usize = store
            .get("Work")
            .unwrap()
            .values
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum();
        assert!(stored <= MAX_PROFILE_BYTES, "{stored}");
        assert!(!store.get("Work").unwrap().values.is_empty());

        // Import/deserialize/plan floods fail bounded.
        let mut store = ProfileStore::new();
        assert!(store.import_profile(&"x".repeat(600_000), 1).is_err());
        let flood_text = "profile\tWork\t1\n".repeat(100_000);
        assert!(ProfileStore::deserialize(&flood_text).len() <= MAX_PROFILES);
        let plan: Vec<(String, String)> = (0..5_000)
            .map(|i| (format!("key.{i}"), "dark".to_string()))
            .collect();
        assert!(merged_config_for_plan(&Config::new(), &plan).is_err());

        // Monitor fingerprint flood bounded.
        let ids: Vec<String> = (0..5_000).map(|i| format!("DP-{i}")).collect();
        let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            DisplaySetRecall::fingerprint(&refs).len(),
            MAX_MONITORS_PER_SET
        );
    }

    #[test]
    fn pin_serializer_injection_proof_and_reparses() {
        let mut store = ProfileStore::new();
        store
            .capture(
                "Work = Desk, %1",
                &snapshot(&[("a.b", "x=y\tz%09"), ("c.d", "comma,equals=percent%")]),
                -5,
            )
            .unwrap();
        store.mark_active("work-desk-1");
        let back = ProfileStore::deserialize(&store.serialize());
        assert_eq!(back, store);
        let exported = store.export_profile("Work = Desk, %1").unwrap();
        let mut other = ProfileStore::new();
        other.import_profile(&exported, 3).unwrap();
        assert_eq!(
            other.get("Work = Desk, %1").unwrap().values,
            store.get("Work = Desk, %1").unwrap().values
        );

        // Forged store entries never serialize: sensitive,
        // credential, invisible and oversized material is
        // skipped, and the output reparses to the benign rest.
        let mut forged = ProfileStore::new();
        forged
            .capture("Work", &snapshot(&[("a.b", "dark")]), 1)
            .unwrap();
        forged.profiles[0]
            .values
            .insert("accounts.auto_login".into(), "true".into());
        forged.profiles[0]
            .values
            .insert("network.proxy".into(), "http://user:pass@host".into());
        forged.profiles[0]
            .values
            .insert("evil.key".into(), "x\nprofile\tHacked\t1".into());
        let text = forged.serialize();
        assert!(!text.contains("auto_login"), "{text}");
        assert!(!text.contains("pass@host"), "{text}");
        assert!(!text.contains("Hacked"), "{text}");
        let back = ProfileStore::deserialize(&text);
        assert_eq!(back.len(), 1);
        assert_eq!(back.get("Work").unwrap().values.len(), 1);
        let exported = forged.export_profile("Work").unwrap();
        assert!(!exported.contains("pass@host") && !exported.contains("Hacked"));

        // Appended duplicate profile/active/set lines cannot flip.
        let text = format!(
            "{}active\tother\nprofile\tWork = Desk, %1\t2\nvalue\ta.b\tlight\n",
            store.serialize()
        );
        let back = ProfileStore::deserialize(&text);
        assert_eq!(
            back.get("Work = Desk, %1").unwrap().values["a.b"],
            "x=y\tz%09"
        );
    }

    #[test]
    fn pin_display_recall_duplicates_and_identity() {
        // Appended duplicate set block cannot flip the recall.
        let text = "set\tDP-1\twork\nmonitor\tDP-1\t100\t80\ttrue\ttrue\n\
                    set\tDP-1\tother\nmonitor\tDP-1\t200\t10\tfalse\ttrue\n";
        let store = DisplayRecallStore::deserialize(text);
        let recall = store.resolve(&["DP-1"]).unwrap();
        assert_eq!(recall.profile_id.as_deref(), Some("work"));
        assert_eq!(recall.overrides[0].scale_pct, Some(100));

        // Invisible profile id drops the link, never sanitizes.
        let mut store = DisplayRecallStore::new();
        store
            .remember(&["DP-1"], Some("Work\u{3164}"), vec![])
            .unwrap();
        assert_eq!(store.resolve(&["DP-1"]).unwrap().profile_id, None);
        store.remember(&["DP-1"], Some("Work"), vec![]).unwrap();
        assert_eq!(
            store.resolve(&["DP-1"]).unwrap().profile_id.as_deref(),
            Some("work")
        );
        // Invisible monitor id never resolves to the real one.
        assert!(store.resolve(&["DP-1\u{2800}"]).is_none());
        assert!(!store.forget(&["DP-1\u{3164}"]));
        assert!(store.forget(&["DP-1"]));
    }

    #[test]
    fn pin_numeric_extremes_saturate_clamp_or_strict() {
        // Deserialize: huge scale/brightness saturate then clamp.
        let text = "set\tDP-1\t\nmonitor\tDP-1\t99999999999999999999\t\
                    99999999999999999999\tmaybe\tTRUE\n";
        let store = DisplayRecallStore::deserialize(text);
        let o = &store.resolve(&["DP-1"]).unwrap().overrides[0];
        assert_eq!(o.scale_pct, Some(300));
        assert_eq!(o.brightness_pct, Some(100));
        assert_eq!(o.night_light, None);
        assert!(!o.primary);
        // Wrong-typed numerics stay unset, benign exact.
        let text = "set\tDP-1\t\nmonitor\tDP-1\t-5\t1.5\ttrue\ttrue\n";
        let store = DisplayRecallStore::deserialize(text);
        let o = &store.resolve(&["DP-1"]).unwrap().overrides[0];
        assert_eq!(o.scale_pct, None);
        assert_eq!(o.brightness_pct, None);
        assert_eq!(o.night_light, Some(true));
        assert!(o.primary);

        // Updated stamps: extremes round-trip, overflow saturates.
        for stamp in [i64::MIN, -1, 0, 42, i64::MAX] {
            let mut store = ProfileStore::new();
            store.capture("Work", &BTreeMap::new(), stamp).unwrap();
            let back = ProfileStore::deserialize(&store.serialize());
            assert_eq!(back.get("Work").unwrap().updated_unix, stamp);
        }
        let back = ProfileStore::deserialize("profile\tWork\t99999999999999999999999\n");
        assert_eq!(back.get("Work").unwrap().updated_unix, i64::MAX);
        let back = ProfileStore::deserialize("profile\tWork\t-99999999999999999999999\n");
        assert_eq!(back.get("Work").unwrap().updated_unix, i64::MIN);
        let back = ProfileStore::deserialize("profile\tWork\tsoon\n");
        assert_eq!(back.get("Work").unwrap().updated_unix, 0);

        // Typed merge: extremes exact, overflow/non-finite strict.
        let mut cfg = Config::new();
        cfg.set("power.sleep_min", ConfigValue::Integer(30));
        cfg.set("display.scale", ConfigValue::Float(1.0));
        cfg.set("display.night_light", ConfigValue::Bool(false));
        let merged =
            merged_config_for_plan(&cfg, &[("power.sleep_min".into(), "15".to_string())]).unwrap();
        assert_eq!(
            merged.get("power.sleep_min"),
            Some(&ConfigValue::Integer(15))
        );
        for (key, value) in [
            ("power.sleep_min", "99999999999999999999999"),
            ("power.sleep_min", "-9223372036854775808"),
            ("power.sleep_min", "1.5"),
            ("display.scale", "NaN"),
            ("display.scale", "inf"),
            ("display.scale", "1e999"),
            ("display.night_light", "TRUE"),
            ("display.night_light", "1"),
        ] {
            assert!(
                merged_config_for_plan(&cfg, &[(key.into(), value.into())]).is_err(),
                "{key}={value} granted"
            );
        }
        // Duplicate plan keys fail in either order, padded too.
        for plan in [
            vec![
                ("a.b".into(), "dark".into()),
                (" a.b ".into(), "light".into()),
            ],
            vec![
                (" a.b ".into(), "light".into()),
                ("a.b".into(), "dark".into()),
            ],
        ] {
            assert!(merged_config_for_plan(&cfg, &plan).is_err());
        }
        // Benign typed merge exact.
        let merged = merged_config_for_plan(
            &cfg,
            &[
                ("display.scale".into(), "1.25".into()),
                ("display.night_light".into(), "true".into()),
            ],
        )
        .unwrap();
        assert_eq!(merged.get("display.scale"), Some(&ConfigValue::Float(1.25)));
        assert_eq!(
            merged.get("display.night_light"),
            Some(&ConfigValue::Bool(true))
        );
    }

    #[test]
    fn pin_flatten_bounded_and_benign_exact() {
        let mut cfg = Config::new();
        cfg.set("personalization.theme", ConfigValue::String("dark".into()));
        cfg.set("huge.value", ConfigValue::String("x".repeat(100_000)));
        let (flat, skipped) = flatten_scalars(&cfg);
        assert_eq!(flat["personalization.theme"], "dark");
        assert!(!flat.contains_key("huge.value"));
        assert_eq!(skipped.len(), 1);
    }

    #[test]
    fn pin_testing_backlog_owed_named_not_claimed() {
        assert!(TESTING_BACKLOG_OWED.contains("real-hardware profiles smoke"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("not claimed done"));
    }
}

// ---------- profile diff / apply-plan preview (scope bundle) ----------
//
// Pure, non-visual planning surface: preview exactly what
// applying a profile would do against the current flattened
// settings, without writing anything and without echoing any
// value. The existing `diff`/`apply_plan` answer "which pairs
// would be written"; this preview additionally classifies each
// entry (create / update / unchanged / refused), groups the
// would-change keys by their top-level settings area, and
// counts current keys the profile does not touch — the shape
// a confirmation dialog needs before the integrator writes.
// Sensitive or otherwise invalid forged entries are refused by
// the same `validate_entry` judgement capture uses, counted,
// and never named with their value. Every scan is capped and
// truncation is reported, never silently prefix-judged.

/// Hard cap on current-settings entries scanned for the
/// untouched-key count. Profile entries keep the existing
/// [`MAX_KEYS_PER_PROFILE`] cap.
pub const MAX_PROFILE_PREVIEW_CURRENT_SCAN: usize = 8192;

/// Hard cap on per-key steps materialised in the preview.
/// Counts stay exact past the cap; only the step list stops.
pub const MAX_PROFILE_PREVIEW_STEPS: usize = 64;

/// Hard cap on distinct top-level areas itemised in the
/// preview. Further areas fold into `areas_overflow`.
pub const MAX_PROFILE_PREVIEW_AREAS: usize = 32;

/// What applying one profile entry would do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileApplyAction {
    /// Key is unset today; applying would create it.
    Create,
    /// Key exists with a different value; applying overwrites.
    Update,
    /// Key already holds the profile value; no write.
    Unchanged,
    /// Entry failed validation (sensitive/invalid/forged);
    /// applying must skip it. Fail closed.
    Refused,
}

/// One previewed entry. Key names only — never values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileApplyStep {
    pub key: String,
    pub action: ProfileApplyAction,
}

/// Would-change count for one top-level settings area
/// (the first dotted segment of validated keys only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileAreaChange {
    pub area: String,
    pub creates: usize,
    pub updates: usize,
}

/// Bounded apply-plan preview for one profile. Planning only:
/// building it mutates neither the profile nor live settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileApplyPreview {
    /// Profile entries judged (after the per-profile cap).
    pub entries_scanned: usize,
    pub creates: usize,
    pub updates: usize,
    pub unchanged: usize,
    pub refused: usize,
    /// Current keys (within the scan cap) the profile does
    /// not mention at all; applying leaves them untouched.
    pub current_untouched: usize,
    /// Itemised steps, key order, capped; see `steps_overflow`.
    pub steps: Vec<ProfileApplyStep>,
    pub steps_overflow: usize,
    /// Would-change areas, most changes first then name order.
    pub areas: Vec<ProfileAreaChange>,
    pub areas_overflow: usize,
    /// True when any scan hit its cap, so counts describe a
    /// bounded prefix rather than the whole input.
    pub truncated: bool,
}

impl ProfileApplyPreview {
    /// Entries applying would actually write.
    pub fn would_write(&self) -> usize {
        self.creates.saturating_add(self.updates)
    }

    /// Applying is a no-op: nothing to write and nothing
    /// refused hiding behind the no-op.
    pub fn is_noop(&self) -> bool {
        self.would_write() == 0 && self.refused == 0 && !self.truncated
    }

    /// Safe to offer as a plain confirmation: no refused
    /// entries and no truncated judgement.
    pub fn clean(&self) -> bool {
        self.refused == 0 && !self.truncated
    }

    /// One-line counts-only summary; no keys, no values.
    pub fn summary(&self) -> String {
        format!(
            "{} create(s), {} update(s), {} unchanged, {} refused, \
             {} current key(s) untouched{}",
            self.creates,
            self.updates,
            self.unchanged,
            self.refused,
            self.current_untouched,
            if self.truncated { ", truncated" } else { "" },
        )
    }
}

/// Preview applying `profile` against `current` flattened
/// settings. Pure and bounded; see the module note above.
/// A forged profile (pub fields) is judged entry by entry:
/// sensitive/invalid entries are refused, never previewed as
/// writable, and their values never appear in the output.
pub fn plan_profile_apply_preview(
    profile: &SettingsProfile,
    current: &BTreeMap<String, String>,
) -> ProfileApplyPreview {
    let mut preview = ProfileApplyPreview {
        entries_scanned: 0,
        creates: 0,
        updates: 0,
        unchanged: 0,
        refused: 0,
        current_untouched: 0,
        steps: Vec::new(),
        steps_overflow: 0,
        areas: Vec::new(),
        areas_overflow: 0,
        truncated: profile.values.len() > MAX_KEYS_PER_PROFILE
            || current.len() > MAX_PROFILE_PREVIEW_CURRENT_SCAN,
    };
    let mut area_map: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    for (key, value) in profile.values.iter().take(MAX_KEYS_PER_PROFILE) {
        preview.entries_scanned = preview.entries_scanned.saturating_add(1);
        let action = if validate_entry(key, value).is_err() {
            preview.refused = preview.refused.saturating_add(1);
            ProfileApplyAction::Refused
        } else {
            match current.get(key.trim()) {
                None => {
                    preview.creates = preview.creates.saturating_add(1);
                    ProfileApplyAction::Create
                }
                Some(cur) if cur == value => {
                    preview.unchanged = preview.unchanged.saturating_add(1);
                    ProfileApplyAction::Unchanged
                }
                Some(_) => {
                    preview.updates = preview.updates.saturating_add(1);
                    ProfileApplyAction::Update
                }
            }
        };
        if matches!(
            action,
            ProfileApplyAction::Create | ProfileApplyAction::Update
        ) {
            // Validated keys only reach here, so the area is a
            // bounded dotted-identifier segment, safe to name.
            let area = key.trim().split('.').next().unwrap_or_default().to_string();
            let entry = area_map.entry(area).or_insert((0, 0));
            if action == ProfileApplyAction::Create {
                entry.0 = entry.0.saturating_add(1);
            } else {
                entry.1 = entry.1.saturating_add(1);
            }
        }
        if preview.steps.len() < MAX_PROFILE_PREVIEW_STEPS {
            // Refused keys are named only through the same
            // bounded echo every other surface uses.
            let shown = if action == ProfileApplyAction::Refused {
                bounded_echo(key.trim())
            } else {
                key.trim().to_string()
            };
            preview.steps.push(ProfileApplyStep { key: shown, action });
        } else {
            preview.steps_overflow = preview.steps_overflow.saturating_add(1);
        }
    }

    for key in current.keys().take(MAX_PROFILE_PREVIEW_CURRENT_SCAN) {
        if !profile.values.contains_key(key) {
            preview.current_untouched = preview.current_untouched.saturating_add(1);
        }
    }

    let mut areas: Vec<ProfileAreaChange> = area_map
        .into_iter()
        .map(|(area, (creates, updates))| ProfileAreaChange {
            area,
            creates,
            updates,
        })
        .collect();
    areas.sort_by(|a, b| {
        b.creates
            .saturating_add(b.updates)
            .cmp(&a.creates.saturating_add(a.updates))
            .then(a.area.cmp(&b.area))
    });
    if areas.len() > MAX_PROFILE_PREVIEW_AREAS {
        preview.areas_overflow = areas.len() - MAX_PROFILE_PREVIEW_AREAS;
        areas.truncate(MAX_PROFILE_PREVIEW_AREAS);
    }
    preview.areas = areas;
    preview
}

#[cfg(test)]
mod registry_profiles_scope_tests {
    use super::*;

    fn profile(pairs: &[(&str, &str)]) -> SettingsProfile {
        SettingsProfile {
            name: "Preview".into(),
            values: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            updated_unix: 0,
        }
    }

    #[test]
    fn scope_profile_preview_classifies_create_update_unchanged() {
        let p = profile(&[
            ("display.scale", "1.25"),
            ("display.theme", "dark"),
            ("sound.volume", "40"),
        ]);
        let current: BTreeMap<String, String> = [
            ("display.theme".to_string(), "dark".to_string()),
            ("sound.volume".to_string(), "10".to_string()),
            ("network.proxy".to_string(), "off".to_string()),
        ]
        .into_iter()
        .collect();
        let preview = plan_profile_apply_preview(&p, &current);
        assert_eq!(preview.entries_scanned, 3);
        assert_eq!(preview.creates, 1);
        assert_eq!(preview.updates, 1);
        assert_eq!(preview.unchanged, 1);
        assert_eq!(preview.refused, 0);
        assert_eq!(preview.would_write(), 2);
        assert_eq!(preview.current_untouched, 1);
        assert!(preview.clean());
        assert!(!preview.is_noop());
        assert_eq!(preview.steps.len(), 3);
        // Display area carries the create; sound the update.
        assert_eq!(preview.areas.len(), 2);
        assert!(preview
            .areas
            .iter()
            .any(|a| a.area == "display" && a.creates == 1 && a.updates == 0));
        assert!(preview
            .areas
            .iter()
            .any(|a| a.area == "sound" && a.creates == 0 && a.updates == 1));
        // No values anywhere in the preview.
        let rendered = format!("{preview:?} {}", preview.summary());
        assert!(!rendered.contains("1.25"));
        assert!(!rendered.contains("dark"));
    }

    #[test]
    fn scope_profile_preview_noop_and_refused_forged_entries() {
        let p = profile(&[("display.theme", "dark")]);
        let current: BTreeMap<String, String> = [("display.theme".to_string(), "dark".to_string())]
            .into_iter()
            .collect();
        let preview = plan_profile_apply_preview(&p, &current);
        assert!(preview.is_noop());
        assert_eq!(preview.would_write(), 0);

        // Forged profile carrying a sensitive key and an
        // invalid key: both refused, never writable, and the
        // sensitive value is never echoed.
        let forged = profile(&[
            ("accounts.auto_login", "yes-secret-value"),
            ("bad key!", "x"),
            ("display.theme", "light"),
        ]);
        let preview = plan_profile_apply_preview(&forged, &current);
        assert_eq!(preview.refused, 2);
        assert_eq!(preview.updates, 1);
        assert!(!preview.clean());
        assert!(!preview.is_noop());
        assert!(
            preview
                .steps
                .iter()
                .filter(|s| s.action == ProfileApplyAction::Refused)
                .count()
                == 2
        );
        let rendered = format!("{preview:?} {}", preview.summary());
        assert!(!rendered.contains("yes-secret-value"));
    }

    #[test]
    fn scope_profile_preview_flood_is_bounded_and_truncated() {
        let mut values = BTreeMap::new();
        for i in 0..MAX_KEYS_PER_PROFILE + 200 {
            values.insert(format!("area{i}.setting"), "v".to_string());
        }
        let p = SettingsProfile {
            name: "Flood".into(),
            values,
            updated_unix: 0,
        };
        let mut current = BTreeMap::new();
        for i in 0..MAX_PROFILE_PREVIEW_CURRENT_SCAN + 200 {
            current.insert(format!("cur{i}.setting"), "x".repeat(64));
        }
        let preview = plan_profile_apply_preview(&p, &current);
        assert!(preview.truncated);
        assert_eq!(preview.entries_scanned, MAX_KEYS_PER_PROFILE);
        assert_eq!(preview.steps.len(), MAX_PROFILE_PREVIEW_STEPS);
        assert_eq!(
            preview.steps_overflow,
            MAX_KEYS_PER_PROFILE - MAX_PROFILE_PREVIEW_STEPS
        );
        assert!(preview.areas.len() <= MAX_PROFILE_PREVIEW_AREAS);
        assert!(preview.areas_overflow > 0);
        assert!(preview.current_untouched <= MAX_PROFILE_PREVIEW_CURRENT_SCAN);
        assert!(!preview.clean());
    }
}
