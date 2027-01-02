//! Session-services status seam: a small counts-only
//! snapshot of a [`crate::session_services_loop::run_loop`]
//! run that other components (a status CLI, a tray applet, a
//! supervisor) can read without linking the loop or talking
//! to the running process.
//!
//! Format (fixed key order, tab-separated, trailing
//! newline):
//!
//! ```text
//! crabby-session-services-status<TAB>1|2
//! state<TAB>starting|running|finished
//! started_epoch_secs<TAB><i64>
//! updated_epoch_secs<TAB><i64>
//! ticks<TAB><u64>
//! executed<TAB><u64>
//! refusals<TAB><u64>
//! failures<TAB><u64>
//! family_blocks<TAB><u64>
//! family_gate_publishes<TAB><u64>
//! family_gate_errors<TAB><u64>
//! audit_errors<TAB><u64>
//! status_errors<TAB><u64>
//! next_wake_delay_secs<TAB><i64 >= 0, or empty for none>
//! dry_run<TAB>0|1
//! family_child_configured<TAB>0|1
//! writer_pid<TAB><u32 > 0>   (version 2 only, final line)
//! ```
//!
//! Version 1 (16 lines) is the legacy format and carries no
//! writer identity; version 2 (17 lines) appends
//! `writer_pid`, the pid of the process publishing the
//! snapshot, so a reader can tell a live writer from one
//! that died mid-run (see [`StatusFreshness`]). The header
//! version and the line count must agree: a version 1 header
//! with 17 lines, a version 2 header with 16, or any other
//! version is refused whole.
//!
//! Counts and flags only: no child names, titles, paths, or
//! secrets ever enter the file, so a reader needs no family
//! model to display it. [`SessionServicesStatus::parse`] is
//! strict — exact header, exact key order and set, canonical
//! decimals (no leading zeros, signs only where negative is
//! meaningful, no spaces), `updated_epoch_secs` never before
//! `started_epoch_secs`, and a 4096-byte input cap — so a
//! truncated, hand-edited, or foreign file is refused whole
//! rather than half-read. [`publish_status`] mirrors the
//! family-gate seam's guarded atomic write (same-directory
//! temp file plus rename, 0600 on unix, symlinked parent
//! components or target and non-regular targets refused,
//! victim intact on refusal), except the parent directory
//! must already exist: publishing never creates directories.
//! It also refuses a status [`SessionServicesStatus::parse`]
//! would reject, so the seam never holds an unparseable
//! snapshot. [`load_status`] is the bounded, regular-file
//! only, no-follow read.
//!
//! Honest limits: this is a snapshot, not liveness proof. A
//! `running` file whose process died stays `running` with a
//! stale `updated_epoch_secs`. Version 2's `writer_pid`
//! narrows that: [`SessionServicesStatus::freshness`] reports
//! `writer-gone` when no process with that pid exists under
//! the proc root, and `live` when one does. But a pid is not
//! an identity — if the writer died and the OS recycled its
//! pid for an unrelated process, the snapshot reads `live`
//! again, so `live` means "a process with this pid exists",
//! never "the writer is certainly alive". Pid existence is
//! read from the proc root, which does not cross pid
//! namespaces: a reader inside a container (or a different
//! namespace than the writer) can see a live writer as
//! gone, or an unrelated in-namespace process as the
//! writer, so `live` is weaker still for containerised
//! readers. The timestamp still bounds staleness either
//! way, but the age is advisory on its own: it only becomes
//! a verdict (`stale-age`) when a reader judges it against
//! a maximum age via
//! [`SessionServicesStatus::freshness_at`], and then only
//! for a non-terminal run; `next_wake` bounds when the next
//! update is due. A snapshot stamped further into the
//! future than [`FUTURE_STAMP_TOLERANCE_SECS`] is
//! `clock-skew`, not brand-new: writer and reader clocks
//! disagree, so no age computed from that stamp means
//! anything (a stamp within tolerance reads as age 0). A
//! `finished` snapshot is terminal, not stale: the loop
//! returned and published its final counts, so freshness
//! reports `finished` regardless of whether the writer pid
//! still exists, and its age growing is expected, not a
//! fault — it is never judged stale or clock-skewed. A
//! legacy version 1 snapshot has no pid to check and
//! reports `legacy`; only its timestamp speaks, and it is
//! likewise never judged stale or clock-skewed. Accepting
//! version 1 is a migration window, not a permanent
//! promise: a reader that requires a writer stamp can
//! refuse an unstamped snapshot (see
//! [`SessionServicesStatus::is_stamped`]) rather than judge
//! it. A failed publish cannot record itself in the file —
//! the loop counts it in `status_errors` and the next
//! successful publish carries the count. The file is
//! owner-only (0600) but not tamper-proof against the
//! account that owns it, same as the family-gate seam.

use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

/// Largest status file [`load_status`] will read and
/// largest input [`SessionServicesStatus::parse`] accepts.
/// A rendered status is a few hundred bytes; anything
/// bigger is not one.
const MAX_STATUS_BYTES: usize = 4096;

/// How far a snapshot's `updated_epoch_secs` may lie ahead
/// of the reader's clock before the verdict is
/// `clock-skew` instead of age 0. Covers ordinary clock
/// jitter and small NTP steps between writer and reader;
/// beyond it the stamp cannot be trusted to compute an
/// age at all.
pub const FUTURE_STAMP_TOLERANCE_SECS: u64 = 120;

/// Where a session-services run is in its lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionServicesState {
    /// Published before the first tick.
    Starting,
    /// Published after each tick.
    Running,
    /// Published when the loop returns.
    Finished,
}

impl SessionServicesState {
    /// The seam token for this state.
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionServicesState::Starting => "starting",
            SessionServicesState::Running => "running",
            SessionServicesState::Finished => "finished",
        }
    }

    fn from_token(token: &str) -> Option<SessionServicesState> {
        match token {
            "starting" => Some(SessionServicesState::Starting),
            "running" => Some(SessionServicesState::Running),
            "finished" => Some(SessionServicesState::Finished),
            _ => None,
        }
    }
}

/// How a snapshot stands relative to the process that
/// wrote it, as judged by
/// [`SessionServicesStatus::freshness`] and
/// [`SessionServicesStatus::freshness_at`]. This is a
/// reading of the snapshot plus the proc root at check
/// time, not proof about the writer: see the module docs
/// for the pid-reuse and pid-namespace caveats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusFreshness {
    /// Legacy version 1 snapshot: no writer pid recorded,
    /// so only the timestamp can speak to staleness.
    Legacy,
    /// A process with the writer pid exists under the proc
    /// root. A recycled pid can produce this after the real
    /// writer died.
    Live,
    /// No process with the writer pid exists under the proc
    /// root: the writer is gone and the snapshot is a
    /// leftover, however recent its timestamp.
    WriterGone,
    /// The loop returned and published its final counts.
    /// Terminal, not stale, whatever the writer pid does
    /// afterwards.
    Finished,
    /// `updated_epoch_secs` lies more than
    /// [`FUTURE_STAMP_TOLERANCE_SECS`] ahead of the
    /// reader's clock: writer and reader clocks disagree,
    /// so no age can be computed from this stamp.
    ClockSkew { ahead_secs: u64 },
    /// The writer appears live but a non-terminal run's
    /// snapshot is older than the maximum age the reader
    /// judged it against.
    StaleAge { age_secs: u64 },
}

impl StatusFreshness {
    /// The display token for this freshness.
    pub fn as_str(&self) -> &'static str {
        match self {
            StatusFreshness::Legacy => "legacy",
            StatusFreshness::Live => "live",
            StatusFreshness::WriterGone => "writer-gone",
            StatusFreshness::Finished => "finished",
            StatusFreshness::ClockSkew { .. } => "clock-skew",
            StatusFreshness::StaleAge { .. } => "stale-age",
        }
    }
}

/// One counts-only snapshot of a session-services run. The
/// counters mirror [`crate::session_services_loop::LoopSummary`]
/// cumulatively up to `updated_epoch_secs`; `status_errors`
/// counts failed publishes of this very seam (see the module
/// docs for why a failure only appears in a later snapshot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionServicesStatus {
    pub state: SessionServicesState,
    pub started_epoch_secs: i64,
    pub updated_epoch_secs: i64,
    pub ticks: u64,
    pub executed: u64,
    pub refusals: u64,
    pub failures: u64,
    pub family_blocks: u64,
    pub family_gate_publishes: u64,
    pub family_gate_errors: u64,
    pub audit_errors: u64,
    pub status_errors: u64,
    pub next_wake_delay_secs: Option<i64>,
    pub dry_run: bool,
    pub family_child_configured: bool,
    /// Pid of the publishing process (version 2), or `None`
    /// for a legacy version 1 snapshot that recorded none.
    pub writer_pid: Option<u32>,
}

impl SessionServicesStatus {
    /// Render the seam text: header line, then the fields in
    /// struct order as tab-separated key/value lines, with a
    /// trailing newline. `writer_pid: None` renders the
    /// legacy version 1 format byte-for-byte (16 lines);
    /// `Some(pid)` renders version 2: the same 15 field lines
    /// in the same order, plus a final `writer_pid` line (17
    /// lines). `next_wake_delay_secs: None` renders as an
    /// empty value; booleans render as `0`/`1`. Pure: renders
    /// whatever it is given, even a status [`Self::parse`]
    /// would refuse (see [`publish_status`], which validates
    /// before writing).
    pub fn render(&self) -> String {
        let next_wake = self
            .next_wake_delay_secs
            .map_or_else(String::new, |delay| delay.to_string());
        let (version, writer_pid_line) = match self.writer_pid {
            None => (1, String::new()),
            Some(pid) => (2, format!("writer_pid\t{pid}\n")),
        };
        format!(
            "crabby-session-services-status\t{version}\n\
             state\t{}\n\
             started_epoch_secs\t{}\n\
             updated_epoch_secs\t{}\n\
             ticks\t{}\n\
             executed\t{}\n\
             refusals\t{}\n\
             failures\t{}\n\
             family_blocks\t{}\n\
             family_gate_publishes\t{}\n\
             family_gate_errors\t{}\n\
             audit_errors\t{}\n\
             status_errors\t{}\n\
             next_wake_delay_secs\t{next_wake}\n\
             dry_run\t{}\n\
             family_child_configured\t{}\n\
             {writer_pid_line}",
            self.state.as_str(),
            self.started_epoch_secs,
            self.updated_epoch_secs,
            self.ticks,
            self.executed,
            self.refusals,
            self.failures,
            self.family_blocks,
            self.family_gate_publishes,
            self.family_gate_errors,
            self.audit_errors,
            self.status_errors,
            u8::from(self.dry_run),
            u8::from(self.family_child_configured),
        )
    }

    /// Parse seam text strictly: exact header, exact key
    /// order and set, canonical decimals, booleans only
    /// `0`/`1`, `next_wake_delay_secs` empty or a canonical
    /// non-negative integer, `updated_epoch_secs` not before
    /// `started_epoch_secs`, trailing newline required, and
    /// at most 4096 bytes of input. Version 1 is exactly 16
    /// lines and yields `writer_pid: None`; version 2 is
    /// exactly 17 lines ending in a canonical `writer_pid`
    /// (`> 0`, within `u32`). A version/line-count mismatch
    /// or any other version is refused whole, as is anything
    /// else malformed, with a reason.
    pub fn parse(text: &str) -> Result<SessionServicesStatus, String> {
        if text.len() > MAX_STATUS_BYTES {
            return Err(format!(
                "session-services status exceeds {MAX_STATUS_BYTES} bytes; refusing whole"
            ));
        }
        let Some(body) = text.strip_suffix('\n') else {
            return Err("session-services status has no trailing newline; refusing".into());
        };
        let lines: Vec<&str> = body.split('\n').collect();
        // Header version and line count must agree: v1 is
        // 16 lines with no writer pid, v2 is 17 with one.
        // Any other version refuses whole.
        let expected_lines = match lines[0] {
            "crabby-session-services-status\t1" => 16,
            "crabby-session-services-status\t2" => 17,
            _ => {
                return Err(format!(
                    "invalid session-services status header: {:?}",
                    crate::core::bounded_echo(&lines[0])
                ));
            }
        };
        if lines.len() != expected_lines {
            return Err(format!(
                "session-services status has {} lines, expected {expected_lines}; refusing",
                lines.len()
            ));
        }
        // Value of the line at `index`, whose key must be
        // exactly `key`: fixed order is part of the format,
        // so a swapped, renamed, or duplicated key refuses.
        let value = |index: usize, key: &str| -> Result<&str, String> {
            let Some((found_key, found_value)) = lines[index].split_once('\t') else {
                return Err(format!(
                    "session-services status line {} has no tab; refusing",
                    index + 1
                ));
            };
            if found_key != key {
                return Err(format!(
                    "session-services status line {} key is {found_key:?}, expected {key:?}; refusing",
                    index + 1, key = crate::core::bounded_echo(key), found_key = crate::core::bounded_echo(&found_key)));
            }
            if found_value.contains('\t') {
                return Err(format!(
                    "session-services status {key} value contains a tab; refusing"
                ));
            }
            Ok(found_value)
        };
        let state_token = value(1, "state")?;
        let state = SessionServicesState::from_token(state_token).ok_or_else(|| {
            format!(
                "invalid session-services state: {state_token:?}",
                state_token = crate::core::bounded_echo(&state_token)
            )
        })?;
        let started_epoch_secs = parse_canonical_i64(value(2, "started_epoch_secs")?)
            .map_err(|e| format!("started_epoch_secs: {e}"))?;
        let updated_epoch_secs = parse_canonical_i64(value(3, "updated_epoch_secs")?)
            .map_err(|e| format!("updated_epoch_secs: {e}"))?;
        if updated_epoch_secs < started_epoch_secs {
            return Err(format!(
                "updated_epoch_secs {updated_epoch_secs} is before started_epoch_secs {started_epoch_secs}; refusing"
            ));
        }
        let count = |index: usize, key: &str| -> Result<u64, String> {
            parse_canonical_u64(value(index, key)?).map_err(|e| format!("{key}: {e}"))
        };
        let next_wake_raw = value(13, "next_wake_delay_secs")?;
        let next_wake_delay_secs = if next_wake_raw.is_empty() {
            None
        } else {
            let delay = parse_canonical_i64(next_wake_raw)
                .map_err(|e| format!("next_wake_delay_secs: {e}"))?;
            if delay < 0 {
                return Err(format!(
                    "next_wake_delay_secs {delay} is negative; refusing"
                ));
            }
            Some(delay)
        };
        let flag = |index: usize, key: &str| -> Result<bool, String> {
            match value(index, key)? {
                "0" => Ok(false),
                "1" => Ok(true),
                other => Err(format!(
                    "{key}: invalid boolean {other:?} (0 or 1)",
                    other = crate::core::bounded_echo(other)
                )),
            }
        };
        // Version 2 only (17 lines): canonical decimal, a
        // real pid — never 0, never beyond u32.
        let writer_pid = if expected_lines == 17 {
            let raw = value(16, "writer_pid")?;
            let pid = parse_canonical_u64(raw).map_err(|e| format!("writer_pid: {e}"))?;
            if pid == 0 || pid > u64::from(u32::MAX) {
                return Err(format!(
                    "writer_pid: {pid} is not a valid pid (1..={}); refusing",
                    u32::MAX
                ));
            }
            Some(pid as u32)
        } else {
            None
        };
        // Lifecycle invariants (proof25): Starting is
        // published before the first tick, Running after
        // one, Finished has no next wake.
        let ticks = count(4, "ticks")?;
        match state {
            SessionServicesState::Starting
                if ticks != 0
                    || next_wake_delay_secs.is_some()
                    || updated_epoch_secs != started_epoch_secs =>
            {
                return Err("starting status carries tick state; refusing".into());
            }
            SessionServicesState::Running if ticks == 0 => {
                return Err("running status with no ticks; refusing".into());
            }
            SessionServicesState::Finished if next_wake_delay_secs.is_some() => {
                return Err("finished status carries a next wake; refusing".into());
            }
            _ => {}
        }
        Ok(SessionServicesStatus {
            state,
            started_epoch_secs,
            updated_epoch_secs,
            ticks,
            executed: count(5, "executed")?,
            refusals: count(6, "refusals")?,
            failures: count(7, "failures")?,
            family_blocks: count(8, "family_blocks")?,
            family_gate_publishes: count(9, "family_gate_publishes")?,
            family_gate_errors: count(10, "family_gate_errors")?,
            audit_errors: count(11, "audit_errors")?,
            status_errors: count(12, "status_errors")?,
            next_wake_delay_secs,
            dry_run: flag(14, "dry_run")?,
            family_child_configured: flag(15, "family_child_configured")?,
            writer_pid,
        })
    }

    /// Whether this snapshot carries a writer stamp
    /// (`writer_pid` recorded, version 2). Every legacy
    /// version 1 snapshot is unstamped. A reader closing
    /// the version 1 migration window refuses an unstamped
    /// snapshot on this rather than judging it.
    pub fn is_stamped(&self) -> bool {
        // Pid 0 is no stamp (proof25).
        self.writer_pid.is_some_and(|pid| pid > 0)
    }

    /// Judge this snapshot against the proc root (usually
    /// `/proc`), with no clock or maximum-age judgement:
    /// the stamp age stays advisory (see [`Self::age_secs`]).
    /// A `finished` snapshot is
    /// [`StatusFreshness::Finished`] regardless of pid —
    /// terminal, not stale. Otherwise a legacy snapshot with
    /// no writer pid is [`StatusFreshness::Legacy`], and a
    /// version 2 snapshot is [`StatusFreshness::Live`] when
    /// `proc_root/<writer_pid>` exists (by `symlink_metadata`,
    /// so any entry kind counts) and
    /// [`StatusFreshness::WriterGone`] when it does not.
    /// `Live` only proves a process with that pid exists; a
    /// recycled pid reads live after the real writer died
    /// (see the module docs). See [`Self::freshness_at`]
    /// for the clock-skew and stale-age verdicts.
    pub fn freshness(&self, proc_root: &Path) -> StatusFreshness {
        self.freshness_at(proc_root, self.updated_epoch_secs, None)
    }

    /// Judge this snapshot against the proc root (usually
    /// `/proc`) at `now_epoch_secs`. A `finished` snapshot
    /// is [`StatusFreshness::Finished`] always: terminal,
    /// never stale- or skew-judged, whatever the writer pid
    /// or clocks do afterwards. Otherwise a legacy snapshot
    /// with no writer pid is [`StatusFreshness::Legacy`],
    /// likewise never stale- or skew-judged. Otherwise a
    /// writer pid absent under the proc root is
    /// [`StatusFreshness::WriterGone`] — checked before the
    /// clock verdicts, since a dead writer is proven stale
    /// whatever the clocks say. Failing that, an
    /// `updated_epoch_secs` more than
    /// [`FUTURE_STAMP_TOLERANCE_SECS`] ahead of
    /// `now_epoch_secs` is [`StatusFreshness::ClockSkew`]
    /// (a stamp within tolerance reads as age 0); failing
    /// that, when `max_age_secs` is given and the age
    /// exceeds it, the verdict is
    /// [`StatusFreshness::StaleAge`] — an age exactly equal
    /// to the maximum is still [`StatusFreshness::Live`].
    /// Anything else is `Live`. Ages and ahead amounts
    /// saturate at the `i64` bounds rather than
    /// overflowing. `Live` only proves a process with that
    /// pid exists under the proc root; a recycled pid reads
    /// live after the real writer died, and the proc root
    /// does not cross pid namespaces (see the module docs).
    pub fn freshness_at(
        &self,
        proc_root: &Path,
        now_epoch_secs: i64,
        max_age_secs: Option<u64>,
    ) -> StatusFreshness {
        if self.state == SessionServicesState::Finished {
            return StatusFreshness::Finished;
        }
        let Some(pid) = self.writer_pid else {
            return StatusFreshness::Legacy;
        };
        if std::fs::symlink_metadata(proc_root.join(pid.to_string())).is_err() {
            return StatusFreshness::WriterGone;
        }
        let ahead_secs = self.updated_epoch_secs.saturating_sub(now_epoch_secs);
        if ahead_secs > FUTURE_STAMP_TOLERANCE_SECS as i64 {
            return StatusFreshness::ClockSkew {
                ahead_secs: ahead_secs as u64,
            };
        }
        // Negative age (stamp within tolerance ahead of the
        // reader) reads as age 0.
        let age_secs = self.age_secs(now_epoch_secs).max(0) as u64;
        if max_age_secs.is_some_and(|max| age_secs > max) {
            return StatusFreshness::StaleAge { age_secs };
        }
        StatusFreshness::Live
    }

    /// Seconds between the snapshot's `updated_epoch_secs`
    /// and `now_epoch_secs`, saturating at the `i64` bounds
    /// rather than overflowing. Negative when `now` is
    /// before the snapshot's update time — clock skew
    /// between writer and reader, or a hand-set clock — and
    /// returned as-is rather than clamped, so the skew stays
    /// visible to the caller.
    pub fn age_secs(&self, now_epoch_secs: i64) -> i64 {
        now_epoch_secs.saturating_sub(self.updated_epoch_secs)
    }
}

/// Canonical unsigned decimal: digits only, no sign, no
/// spaces, no leading zero unless the value is exactly `0`,
/// and within `u64`.
fn parse_canonical_u64(raw: &str) -> Result<u64, String> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(format!(
            "invalid canonical decimal {raw:?}",
            raw = crate::core::bounded_echo(&raw)
        ));
    }
    raw.parse::<u64>().map_err(|_| {
        format!(
            "decimal {raw:?} overflows u64",
            raw = crate::core::bounded_echo(&raw)
        )
    })
}

/// Canonical signed decimal: an optional `-` (never `+`),
/// then a canonical unsigned magnitude; `-0` is refused.
fn parse_canonical_i64(raw: &str) -> Result<i64, String> {
    let magnitude = raw.strip_prefix('-').unwrap_or(raw);
    if magnitude.is_empty()
        || !magnitude.bytes().all(|b| b.is_ascii_digit())
        || (magnitude.len() > 1 && magnitude.starts_with('0'))
        || raw == "-0"
    {
        return Err(format!(
            "invalid canonical decimal {raw:?}",
            raw = crate::core::bounded_echo(&raw)
        ));
    }
    raw.parse::<i64>().map_err(|_| {
        format!(
            "decimal {raw:?} overflows i64",
            raw = crate::core::bounded_echo(&raw)
        )
    })
}

/// Refuse when any component of `dir` is a `..`, a symlink,
/// a non-directory, or missing: the parent must already
/// exist as plain directories, so a planted link cannot
/// redirect the publish and publishing creates nothing.
/// Mirrors the applet backends' component guard, except
/// missing components refuse instead of being created later.
fn refuse_bad_parent_components(dir: &Path) -> io::Result<()> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        if comp == Component::ParentDir {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{:?} contains a parent-directory component; refusing",
                    crate::core::bounded_path_echo(&dir)
                ),
            ));
        }
        cur.push(comp.as_os_str());
        let md = std::fs::symlink_metadata(&cur).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "status parent {:?} does not exist or cannot be stat'ed: {e}",
                    crate::core::bounded_path_echo(&cur)
                ),
            )
        })?;
        if md.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{:?} is a symlink; refusing",
                    crate::core::bounded_path_echo(&cur)
                ),
            ));
        }
        if !md.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{:?} is not a directory; refusing",
                    crate::core::bounded_path_echo(&cur)
                ),
            ));
        }
    }
    Ok(())
}

/// Publish `status` to `path` with the guarded atomic write:
/// the parent directory must already exist as plain
/// directories (no symlinked components, no `..`), an
/// existing target must be a regular file (a symlink or
/// anything else is refused, victim intact), the snapshot
/// is written to a same-directory temp file (`create_new`,
/// 0600 on unix), synced, and renamed over the target. A
/// status [`SessionServicesStatus::parse`] would refuse
/// (`updated` before `started`, a negative next wake, a
/// `writer_pid` of 0) is an [`io::ErrorKind::InvalidInput`]
/// error and nothing is written, so the seam never holds an
/// unparseable snapshot — in either format version.
pub fn publish_status(path: &Path, status: &SessionServicesStatus) -> io::Result<()> {
    if status.updated_epoch_secs < status.started_epoch_secs {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "updated_epoch_secs {} is before started_epoch_secs {}; refusing to publish",
                status.updated_epoch_secs, status.started_epoch_secs
            ),
        ));
    }
    if let Some(delay) = status.next_wake_delay_secs {
        if delay < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("next_wake_delay_secs {delay} is negative; refusing to publish"),
            ));
        }
    }
    // Lifecycle invariants, as parse enforces (proof25).
    let lifecycle_ok = match status.state {
        SessionServicesState::Starting => {
            status.ticks == 0
                && status.next_wake_delay_secs.is_none()
                && status.updated_epoch_secs == status.started_epoch_secs
        }
        SessionServicesState::Running => status.ticks > 0,
        SessionServicesState::Finished => status.next_wake_delay_secs.is_none(),
    };
    if !lifecycle_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "status lifecycle state is inconsistent; refusing to publish",
        ));
    }
    if status.writer_pid == Some(0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "writer_pid 0 is not a valid pid; refusing to publish",
        ));
    }
    let Some(file_name) = path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{:?} has no file name; refusing",
                crate::core::bounded_path_echo(&path)
            ),
        ));
    };
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    refuse_bad_parent_components(dir)?;
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "{:?} is a symlink; refusing to write through it",
                        crate::core::bounded_path_echo(&path)
                    ),
                ));
            }
            if !md.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "{:?} is not a regular file; refusing",
                        crate::core::bounded_path_echo(&path)
                    ),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "could not stat {:?}: {e}",
                    crate::core::bounded_path_echo(&path)
                ),
            ));
        }
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{nonce}-{}",
        file_name.to_string_lossy(),
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let write_tmp = |tmp: &Path| -> io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The open mode is masked by umask; pin 0600
            // exactly before any content lands.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(status.render().as_bytes())?;
        file.sync_all()
    };
    if let Err(e) = write_tmp(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io::Error::new(
            e.kind(),
            format!(
                "could not write {:?}: {e}",
                crate::core::bounded_path_echo(&tmp)
            ),
        ));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io::Error::new(
            e.kind(),
            format!(
                "could not rename onto {:?}: {e}",
                crate::core::bounded_path_echo(&path)
            ),
        )
    })
}

/// Load and strictly parse the status at `path`: bounded to
/// 4096 bytes, regular files only, symlinks and fifos
/// refused rather than followed or blocked on
/// (`O_NOFOLLOW|O_NONBLOCK` on unix, so a swap after the
/// stat cannot redirect or hang the read), strict UTF-8,
/// then [`SessionServicesStatus::parse`]. A missing file is
/// an error, like any other refusal.
pub fn load_status(path: &Path) -> Result<SessionServicesStatus, String> {
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(format!(
                    "{:?} is a symlink; refusing to read it",
                    crate::core::bounded_path_echo(&path)
                ));
            }
            if !md.is_file() {
                return Err(format!(
                    "{:?} is not a regular file; refusing",
                    crate::core::bounded_path_echo(&path)
                ));
            }
        }
        Err(e) => {
            return Err(format!(
                "could not stat {:?}: {e}",
                crate::core::bounded_path_echo(&path)
            ));
        }
    }
    // Shared no-follow non-blocking regular-only open: even
    // if the path was swapped for a symlink or fifo after
    // the stat above, the open refuses the link and cannot
    // block. The stat keeps the steady-state wording; a
    // swapped-in non-regular file reads "could not open".
    let mut file = crate::core::open_regular_nonblocking(path, false).map_err(|e| {
        format!(
            "could not open {:?}: {e}",
            crate::core::bounded_path_echo(&path)
        )
    })?;
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_STATUS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            format!(
                "could not read {:?}: {e}",
                crate::core::bounded_path_echo(&path)
            )
        })?;
    if buf.len() > MAX_STATUS_BYTES {
        return Err(format!(
            "{:?} exceeds {MAX_STATUS_BYTES} bytes; refusing whole",
            crate::core::bounded_path_echo(&path)
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        format!(
            "{:?} is not valid UTF-8; refusing",
            crate::core::bounded_path_echo(&path)
        )
    })?;
    SessionServicesStatus::parse(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Unique temp directory, removed on drop (the
    /// session-services loop tests' fixture shape).
    struct TempDir {
        base: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let base = std::env::temp_dir().join(format!(
                "crabby-ssstatus-{tag}-{}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            std::fs::create_dir_all(&base).unwrap();
            TempDir { base }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn sample() -> SessionServicesStatus {
        SessionServicesStatus {
            state: SessionServicesState::Running,
            started_epoch_secs: 1_700_000_000,
            updated_epoch_secs: 1_700_000_120,
            ticks: 3,
            executed: 2,
            refusals: 1,
            failures: 0,
            family_blocks: 1,
            family_gate_publishes: 2,
            family_gate_errors: 1,
            audit_errors: 4,
            status_errors: 5,
            next_wake_delay_secs: Some(60),
            dry_run: true,
            family_child_configured: false,
            writer_pid: None,
        }
    }

    fn sample_v2() -> SessionServicesStatus {
        let mut status = sample();
        status.writer_pid = Some(4242);
        status
    }

    #[test]
    fn render_exact_bytes_and_parse_round_trip() {
        assert_eq!(SessionServicesState::Starting.as_str(), "starting");
        assert_eq!(SessionServicesState::Running.as_str(), "running");
        assert_eq!(SessionServicesState::Finished.as_str(), "finished");
        let status = sample();
        let text = status.render();
        assert_eq!(
            text,
            "crabby-session-services-status\t1\n\
             state\trunning\n\
             started_epoch_secs\t1700000000\n\
             updated_epoch_secs\t1700000120\n\
             ticks\t3\n\
             executed\t2\n\
             refusals\t1\n\
             failures\t0\n\
             family_blocks\t1\n\
             family_gate_publishes\t2\n\
             family_gate_errors\t1\n\
             audit_errors\t4\n\
             status_errors\t5\n\
             next_wake_delay_secs\t60\n\
             dry_run\t1\n\
             family_child_configured\t0\n"
        );
        assert_eq!(SessionServicesStatus::parse(&text).unwrap(), status);

        // None next wake renders as an empty value; negative
        // epochs (pre-1970) and zero are canonical.
        let mut status = sample();
        status.state = SessionServicesState::Finished;
        status.started_epoch_secs = -120;
        status.updated_epoch_secs = 0;
        status.next_wake_delay_secs = None;
        status.dry_run = false;
        status.family_child_configured = true;
        let text = status.render();
        assert!(text.contains("next_wake_delay_secs\t\n"), "{text:?}");
        assert!(text.contains("started_epoch_secs\t-120\n"), "{text:?}");
        assert_eq!(SessionServicesStatus::parse(&text).unwrap(), status);
    }

    #[test]
    fn parse_refuses_noncanonical_and_malformed() {
        let good = sample().render();
        let swapped = good.replace("ticks\t3\nexecuted\t2\n", "executed\t2\nticks\t3\n");
        let cases: Vec<String> = vec![
            // Header: version 2 over a 16-line body (version/
            // line-count mismatch), space separator, missing.
            good.replacen(
                "crabby-session-services-status\t1",
                "crabby-session-services-status\t2",
                1,
            ),
            good.replacen(
                "crabby-session-services-status\t1",
                "crabby-session-services-status 1",
                1,
            ),
            good.replacen("crabby-session-services-status\t1\n", "", 1),
            // No trailing newline; extra line; missing line;
            // blank line; CRLF.
            good.trim_end_matches('\n').to_string(),
            format!("{good}extra\t1\n"),
            good.replacen("ticks\t3\n", "", 1),
            good.replacen("ticks\t3\n", "ticks\t3\n\n", 1),
            good.replace('\n', "\r\n"),
            // Key order swapped; key renamed; key duplicated
            // over another; no tab; extra tab in value.
            swapped,
            good.replacen("ticks\t3", "tick\t3", 1),
            good.replacen("executed\t2", "ticks\t2", 1),
            good.replacen("ticks\t3", "ticks 3", 1),
            good.replacen("ticks\t3", "ticks\t3\t0", 1),
            // State token.
            good.replacen("state\trunning", "state\tRunning", 1),
            good.replacen("state\trunning", "state\tstopped", 1),
            good.replacen("state\trunning", "state\t", 1),
            // Canonical decimals: leading zeros, plus,
            // spaces, empty, sign on a count, overflow.
            good.replacen("ticks\t3", "ticks\t03", 1),
            good.replacen("ticks\t3", "ticks\t+3", 1),
            good.replacen("ticks\t3", "ticks\t 3", 1),
            good.replacen("ticks\t3", "ticks\t3 ", 1),
            good.replacen("ticks\t3", "ticks\t", 1),
            good.replacen("ticks\t3", "ticks\t-1", 1),
            good.replacen("ticks\t3", "ticks\t18446744073709551616", 1),
            good.replacen(
                "started_epoch_secs\t1700000000",
                "started_epoch_secs\t01700000000",
                1,
            ),
            good.replacen(
                "started_epoch_secs\t1700000000",
                "started_epoch_secs\t+1700000000",
                1,
            ),
            good.replacen(
                "started_epoch_secs\t1700000000",
                "started_epoch_secs\t9223372036854775808",
                1,
            ),
            good.replacen(
                "started_epoch_secs\t1700000000",
                "started_epoch_secs\t-0",
                1,
            ),
            // updated before started.
            good.replacen(
                "updated_epoch_secs\t1700000120",
                "updated_epoch_secs\t1699999999",
                1,
            ),
            // next wake: negative, leading zero, token.
            good.replacen("next_wake_delay_secs\t60", "next_wake_delay_secs\t-1", 1),
            good.replacen("next_wake_delay_secs\t60", "next_wake_delay_secs\t060", 1),
            good.replacen("next_wake_delay_secs\t60", "next_wake_delay_secs\tnone", 1),
            // Booleans only 0/1.
            good.replacen("dry_run\t1", "dry_run\t2", 1),
            good.replacen("dry_run\t1", "dry_run\ttrue", 1),
            good.replacen("dry_run\t1", "dry_run\t", 1),
            good.replacen(
                "family_child_configured\t0",
                "family_child_configured\t00",
                1,
            ),
            // Oversize input refuses whole.
            format!("{good}{}", "x".repeat(4096)),
            "x".repeat(4097),
            String::new(),
        ];
        for case in &cases {
            assert!(
                SessionServicesStatus::parse(case).is_err(),
                "must refuse: {case:?}"
            );
        }
        // Boundary values that must parse: u64/i64 extremes,
        // zero delay, updated == started.
        let mut status = sample();
        status.ticks = u64::MAX;
        status.started_epoch_secs = i64::MIN;
        status.updated_epoch_secs = i64::MIN;
        status.next_wake_delay_secs = Some(0);
        assert_eq!(
            SessionServicesStatus::parse(&status.render()).unwrap(),
            status
        );
    }

    #[test]
    fn v2_render_exact_bytes_round_trip_and_v1_legacy_parse() {
        // Version 2: header bumped, same 15 field lines in
        // the same order, final writer_pid line, 17 lines.
        let status = sample_v2();
        let text = status.render();
        assert_eq!(
            text,
            "crabby-session-services-status\t2\n\
             state\trunning\n\
             started_epoch_secs\t1700000000\n\
             updated_epoch_secs\t1700000120\n\
             ticks\t3\n\
             executed\t2\n\
             refusals\t1\n\
             failures\t0\n\
             family_blocks\t1\n\
             family_gate_publishes\t2\n\
             family_gate_errors\t1\n\
             audit_errors\t4\n\
             status_errors\t5\n\
             next_wake_delay_secs\t60\n\
             dry_run\t1\n\
             family_child_configured\t0\n\
             writer_pid\t4242\n"
        );
        assert_eq!(text.lines().count(), 17);
        assert_eq!(SessionServicesStatus::parse(&text).unwrap(), status);

        // The pid bounds parse: 1 and u32::MAX.
        for pid in [1, u32::MAX] {
            let mut status = sample();
            status.writer_pid = Some(pid);
            assert_eq!(
                SessionServicesStatus::parse(&status.render()).unwrap(),
                status
            );
        }

        // Legacy version 1 parses with writer_pid None, and
        // re-rendering the parsed snapshot reproduces the
        // version 1 bytes exactly (16 lines).
        let legacy_text = sample().render();
        assert_eq!(legacy_text.lines().count(), 16);
        let parsed = SessionServicesStatus::parse(&legacy_text).unwrap();
        assert_eq!(parsed.writer_pid, None);
        assert_eq!(parsed.render(), legacy_text);
    }

    #[test]
    fn parse_refuses_bad_writer_pid_and_version_mismatch() {
        let good = sample_v2().render();
        let cases: Vec<String> = vec![
            // writer_pid: zero, leading zero, beyond u32,
            // beyond u64, signed, empty, non-digits, spaces,
            // extra tab.
            good.replacen("writer_pid\t4242", "writer_pid\t0", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t04242", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t4294967296", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t18446744073709551616", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t-4242", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t+4242", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t42a2", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t 4242", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t4242 ", 1),
            good.replacen("writer_pid\t4242", "writer_pid\t4242\t0", 1),
            // Renamed final key; writer_pid not in final
            // position (swapped with the line above).
            good.replacen("writer_pid\t4242", "pid\t4242", 1),
            good.replacen(
                "family_child_configured\t0\nwriter_pid\t4242\n",
                "writer_pid\t4242\nfamily_child_configured\t0\n",
                1,
            ),
            // Version/line-count mismatches: v2 header with
            // the writer_pid line missing (16 lines), v1
            // header over the 17-line body, extra line on v2.
            good.replacen("writer_pid\t4242\n", "", 1),
            good.replacen(
                "crabby-session-services-status\t2",
                "crabby-session-services-status\t1",
                1,
            ),
            format!("{good}extra\t1\n"),
            // Any other version refuses whole, at either
            // line count.
            good.replacen(
                "crabby-session-services-status\t2",
                "crabby-session-services-status\t3",
                1,
            ),
            sample().render().replacen(
                "crabby-session-services-status\t1",
                "crabby-session-services-status\t0",
                1,
            ),
            sample().render().replacen(
                "crabby-session-services-status\t1",
                "crabby-session-services-status\t01",
                1,
            ),
        ];
        for case in &cases {
            assert!(
                SessionServicesStatus::parse(case).is_err(),
                "must refuse: {case:?}"
            );
        }
    }

    #[test]
    fn freshness_matrix_and_age_secs() {
        assert_eq!(StatusFreshness::Legacy.as_str(), "legacy");
        assert_eq!(StatusFreshness::Live.as_str(), "live");
        assert_eq!(StatusFreshness::WriterGone.as_str(), "writer-gone");
        assert_eq!(StatusFreshness::Finished.as_str(), "finished");

        // Fixture proc root: only pid 4242 "exists".
        let temp = TempDir::new("freshness");
        let proc_root = temp.base.join("proc");
        std::fs::create_dir_all(proc_root.join("4242")).unwrap();

        // Live: writer pid present under the proc root.
        let live = sample_v2();
        assert_eq!(live.freshness(&proc_root), StatusFreshness::Live);

        // Writer gone: pid absent.
        let mut gone = sample_v2();
        gone.writer_pid = Some(4243);
        assert_eq!(gone.freshness(&proc_root), StatusFreshness::WriterGone);

        // Legacy: no pid recorded, whatever the proc root
        // holds.
        assert_eq!(sample().freshness(&proc_root), StatusFreshness::Legacy);

        // Finished is terminal: reported finished with an
        // absent pid, a present pid, and no pid alike.
        let mut finished_gone = gone.clone();
        finished_gone.state = SessionServicesState::Finished;
        assert_eq!(
            finished_gone.freshness(&proc_root),
            StatusFreshness::Finished
        );
        let mut finished_live = live.clone();
        finished_live.state = SessionServicesState::Finished;
        assert_eq!(
            finished_live.freshness(&proc_root),
            StatusFreshness::Finished
        );
        let mut finished_legacy = sample();
        finished_legacy.state = SessionServicesState::Finished;
        assert_eq!(
            finished_legacy.freshness(&proc_root),
            StatusFreshness::Finished
        );

        // Age: plain difference, zero at the update instant,
        // negative under clock skew (now before updated),
        // saturating rather than overflowing at the bounds.
        let status = sample(); // updated_epoch_secs 1_700_000_120
        assert_eq!(status.age_secs(1_700_000_180), 60);
        assert_eq!(status.age_secs(1_700_000_120), 0);
        assert_eq!(status.age_secs(1_700_000_000), -120);
        assert_eq!(status.age_secs(i64::MIN), i64::MIN);
        let mut ancient = sample();
        ancient.updated_epoch_secs = i64::MIN;
        assert_eq!(ancient.age_secs(i64::MAX), i64::MAX);
    }

    #[test]
    fn freshness_at_clock_skew_beyond_tolerance_only() {
        assert_eq!(FUTURE_STAMP_TOLERANCE_SECS, 120);
        assert_eq!(
            StatusFreshness::ClockSkew { ahead_secs: 1 }.as_str(),
            "clock-skew"
        );
        assert_eq!(
            StatusFreshness::StaleAge { age_secs: 1 }.as_str(),
            "stale-age"
        );

        // Fixture proc root: only pid 4242 "exists".
        let temp = TempDir::new("freshness-skew");
        let proc_root = temp.base.join("proc");
        std::fs::create_dir_all(proc_root.join("4242")).unwrap();
        let live = sample_v2(); // updated_epoch_secs 1_700_000_120
        let updated = live.updated_epoch_secs;

        // Beyond tolerance: clock-skew, however tight a
        // maximum age is also judged.
        for max_age in [None, Some(0)] {
            assert_eq!(
                live.freshness_at(
                    &proc_root,
                    updated - FUTURE_STAMP_TOLERANCE_SECS as i64 - 1,
                    max_age
                ),
                StatusFreshness::ClockSkew {
                    ahead_secs: FUTURE_STAMP_TOLERANCE_SECS + 1
                }
            );
        }
        // At the tolerance boundary and inside it, a future
        // stamp still reads Live at age 0 — even against a
        // zero maximum age (age 0 is not over it).
        for ahead in [FUTURE_STAMP_TOLERANCE_SECS as i64, 60, 1] {
            assert_eq!(
                live.freshness_at(&proc_root, updated - ahead, Some(0)),
                StatusFreshness::Live,
                "ahead {ahead}"
            );
        }

        // Writer-gone beats skew: a dead writer is proven
        // stale whatever the clocks say.
        let mut gone = sample_v2();
        gone.writer_pid = Some(4243);
        assert_eq!(
            gone.freshness_at(&proc_root, updated - 10_000, Some(0)),
            StatusFreshness::WriterGone
        );

        // Ahead amount saturates rather than overflowing.
        let mut far_future = sample_v2();
        far_future.started_epoch_secs = i64::MAX;
        far_future.updated_epoch_secs = i64::MAX;
        assert_eq!(
            far_future.freshness_at(&proc_root, i64::MIN, None),
            StatusFreshness::ClockSkew {
                ahead_secs: i64::MAX as u64
            }
        );
    }

    #[test]
    fn freshness_at_stale_age_needs_max_age_and_boundary_is_live() {
        // Fixture proc root: only pid 4242 "exists".
        let temp = TempDir::new("freshness-stale");
        let proc_root = temp.base.join("proc");
        std::fs::create_dir_all(proc_root.join("4242")).unwrap();
        let live = sample_v2(); // updated_epoch_secs 1_700_000_120
        let now = live.updated_epoch_secs + 100;

        // Age over the maximum is stale-age, for starting
        // and running alike.
        for state in [
            SessionServicesState::Starting,
            SessionServicesState::Running,
        ] {
            let mut status = live.clone();
            status.state = state;
            assert_eq!(
                status.freshness_at(&proc_root, now, Some(60)),
                StatusFreshness::StaleAge { age_secs: 100 }
            );
            assert_eq!(
                status.freshness_at(&proc_root, now, Some(99)),
                StatusFreshness::StaleAge { age_secs: 100 }
            );
            // Age exactly equal to the maximum is still Live.
            assert_eq!(
                status.freshness_at(&proc_root, now, Some(100)),
                StatusFreshness::Live
            );
            // No maximum given: age is advisory only.
            assert_eq!(
                status.freshness_at(&proc_root, now, None),
                StatusFreshness::Live
            );
        }

        // Writer-gone beats stale-age too.
        let mut gone = sample_v2();
        gone.writer_pid = Some(4243);
        assert_eq!(
            gone.freshness_at(&proc_root, now, Some(0)),
            StatusFreshness::WriterGone
        );

        // Age saturates rather than overflowing.
        let mut ancient = sample_v2();
        ancient.started_epoch_secs = i64::MIN;
        ancient.updated_epoch_secs = i64::MIN;
        assert_eq!(
            ancient.freshness_at(&proc_root, i64::MAX, Some(0)),
            StatusFreshness::StaleAge {
                age_secs: i64::MAX as u64
            }
        );
    }

    #[test]
    fn freshness_at_finished_and_legacy_never_stale_or_skew() {
        // Fixture proc root: only pid 4242 "exists".
        let temp = TempDir::new("freshness-terminal");
        let proc_root = temp.base.join("proc");
        std::fs::create_dir_all(proc_root.join("4242")).unwrap();

        // Finished is terminal: never stale-age, never
        // clock-skew, with a live pid, a gone pid, or no
        // pid alike, however old or future-dated.
        for writer_pid in [Some(4242), Some(4243), None] {
            let mut finished = sample();
            finished.state = SessionServicesState::Finished;
            finished.writer_pid = writer_pid;
            let updated = finished.updated_epoch_secs;
            assert_eq!(
                finished.freshness_at(&proc_root, updated + 10_000, Some(0)),
                StatusFreshness::Finished
            );
            assert_eq!(
                finished.freshness_at(&proc_root, updated - 10_000, Some(0)),
                StatusFreshness::Finished
            );
        }

        // Legacy has no stamp to judge: never stale-age,
        // never clock-skew, however old or future-dated.
        let legacy = sample();
        let updated = legacy.updated_epoch_secs;
        assert_eq!(
            legacy.freshness_at(&proc_root, updated + 10_000, Some(0)),
            StatusFreshness::Legacy
        );
        assert_eq!(
            legacy.freshness_at(&proc_root, updated - 10_000, Some(0)),
            StatusFreshness::Legacy
        );
    }

    #[test]
    fn is_stamped_and_freshness_delegation_unchanged() {
        assert!(!sample().is_stamped());
        assert!(sample_v2().is_stamped());

        // freshness() keeps its pre-existing verdicts: it
        // is freshness_at at the stamp instant with no
        // maximum-age judgement.
        let temp = TempDir::new("freshness-delegate");
        let proc_root = temp.base.join("proc");
        std::fs::create_dir_all(proc_root.join("4242")).unwrap();
        let mut gone = sample_v2();
        gone.writer_pid = Some(4243);
        let mut finished = sample_v2();
        finished.state = SessionServicesState::Finished;
        for status in [sample(), sample_v2(), gone, finished] {
            assert_eq!(
                status.freshness(&proc_root),
                status.freshness_at(&proc_root, status.updated_epoch_secs, None)
            );
        }
        assert_eq!(sample_v2().freshness(&proc_root), StatusFreshness::Live);
    }

    #[test]
    fn publish_v2_round_trip_and_zero_pid_refused() {
        let temp = TempDir::new("publish-v2");
        let path = temp.base.join("status.txt");
        // Version 2 publishes and loads back whole.
        publish_status(&path, &sample_v2()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            sample_v2().render()
        );
        assert_eq!(load_status(&path).unwrap(), sample_v2());
        // Legacy version 1 still publishes over it.
        publish_status(&path, &sample()).unwrap();
        assert_eq!(load_status(&path).unwrap(), sample());
        // A zero writer pid is a status parse would refuse:
        // never published, existing snapshot intact.
        let mut zero_pid = sample_v2();
        zero_pid.writer_pid = Some(0);
        let error = publish_status(&path, &zero_pid).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(load_status(&path).unwrap(), sample());
    }

    #[test]
    fn publish_load_round_trip_mode_and_replace() {
        let temp = TempDir::new("roundtrip");
        let path = temp.base.join("session-services-status.txt");
        let status = sample();
        publish_status(&path, &status).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), status.render());
        assert_eq!(load_status(&path).unwrap(), status);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Republishing replaces the snapshot atomically and
        // leaves no temp file behind.
        let mut next = sample();
        next.state = SessionServicesState::Finished;
        next.next_wake_delay_secs = None;
        publish_status(&path, &next).unwrap();
        assert_eq!(load_status(&path).unwrap(), next);
        let entries: Vec<_> = std::fs::read_dir(&temp.base)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1, "{entries:?}");
    }

    #[test]
    fn publish_missing_parent_and_invalid_status_write_nothing() {
        let temp = TempDir::new("missing-parent");
        let path = temp.base.join("nope").join("status.txt");
        assert!(publish_status(&path, &sample()).is_err());
        assert!(!temp.base.join("nope").exists(), "parent not created");

        // A status parse would refuse is never published;
        // the existing snapshot stays intact.
        let path = temp.base.join("status.txt");
        publish_status(&path, &sample()).unwrap();
        let mut backwards = sample();
        backwards.updated_epoch_secs = backwards.started_epoch_secs - 1;
        let error = publish_status(&path, &backwards).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let mut negative_wake = sample();
        negative_wake.next_wake_delay_secs = Some(-1);
        assert!(publish_status(&path, &negative_wake).is_err());
        assert_eq!(load_status(&path).unwrap(), sample());

        // A directory as target is refused, left in place.
        let dir_target = temp.base.join("a-directory");
        std::fs::create_dir_all(&dir_target).unwrap();
        assert!(publish_status(&dir_target, &sample()).is_err());
        assert!(dir_target.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn publish_symlinked_target_and_parent_refused_victim_intact() {
        let temp = TempDir::new("symlink");
        let victim = temp.base.join("victim.txt");
        std::fs::write(&victim, "victim\n").unwrap();
        let path = temp.base.join("status.txt");
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        assert!(publish_status(&path, &sample()).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        // Loading through the symlink refuses too.
        assert!(load_status(&path).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");

        // Symlinked parent component: cannot redirect.
        let victim_dir = temp.base.join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        let linked_dir = temp.base.join("linked-dir");
        std::os::unix::fs::symlink(&victim_dir, &linked_dir).unwrap();
        assert!(publish_status(&linked_dir.join("status.txt"), &sample()).is_err());
        assert!(!victim_dir.join("status.txt").exists());
    }

    #[test]
    fn load_refuses_missing_oversize_and_non_utf8() {
        let temp = TempDir::new("load-refusals");
        assert!(load_status(&temp.base.join("missing.txt")).is_err());

        let oversize = temp.base.join("oversize.txt");
        std::fs::write(&oversize, "x".repeat(4097)).unwrap();
        assert!(load_status(&oversize).is_err());

        let non_utf8 = temp.base.join("non-utf8.txt");
        std::fs::write(&non_utf8, [0xff, 0xfe, b'\n']).unwrap();
        assert!(load_status(&non_utf8).is_err());

        // A directory is not a regular file.
        assert!(load_status(&temp.base).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn load_fifo_refused_without_blocking() {
        let temp = TempDir::new("fifo");
        let fifo = temp.base.join("status.fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        unsafe {
            assert_eq!(libc_mkfifo(c.as_ptr(), 0o600), 0);
        }
        // Would block forever if opened naively; the
        // regular-file check plus O_NONBLOCK refuse it.
        assert!(load_status(&fifo).is_err());
        // Publishing onto a fifo refuses as well.
        assert!(publish_status(&fifo, &sample()).is_err());
    }

    #[cfg(unix)]
    extern "C" {
        #[link_name = "mkfifo"]
        fn libc_mkfifo(path: *const std::os::raw::c_char, mode: u32) -> i32;
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    fn base() -> SessionServicesStatus {
        SessionServicesStatus {
            state: SessionServicesState::Running,
            started_epoch_secs: 100,
            updated_epoch_secs: 120,
            ticks: 3,
            executed: 2,
            refusals: 1,
            failures: 0,
            family_blocks: 0,
            family_gate_publishes: 0,
            family_gate_errors: 0,
            audit_errors: 0,
            status_errors: 0,
            next_wake_delay_secs: Some(60),
            dry_run: false,
            family_child_configured: false,
            writer_pid: Some(4242),
        }
    }
    #[test]
    fn proof25_lifecycle_invariants_and_zero_pid_not_stamped() {
        let mut zero = base();
        zero.writer_pid = Some(0);
        assert!(!zero.is_stamped());
        // Starting is published before the first tick.
        let mut starting = base();
        starting.state = SessionServicesState::Starting;
        assert!(SessionServicesStatus::parse(&starting.render()).is_err());
        starting.ticks = 0;
        starting.next_wake_delay_secs = None;
        starting.updated_epoch_secs = starting.started_epoch_secs;
        assert!(SessionServicesStatus::parse(&starting.render()).is_ok());
        // Running is published after a tick; Finished has no next wake.
        let mut running = base();
        running.ticks = 0;
        assert!(SessionServicesStatus::parse(&running.render()).is_err());
        let mut finished = base();
        finished.state = SessionServicesState::Finished;
        assert!(SessionServicesStatus::parse(&finished.render()).is_err());
        finished.next_wake_delay_secs = None;
        assert!(SessionServicesStatus::parse(&finished.render()).is_ok());
    }
}

#[cfg(test)]
mod path_echo_pin_tests {
    use super::*;
    use std::path::{Path, PathBuf};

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
    fn load_status_row_bounds_hostile_path() {
        let row = load_status(&hostile_path()).unwrap_err();
        assert_bounded_row(&row);
        let row = load_status(Path::new("/tmp")).unwrap_err();
        assert!(row.contains("\"/tmp\""), "{row}");
    }
}

/// Additive status digest, diff, history, and announcement
/// planners.
pub mod status_digest_planners {
    use super::{SessionServicesState, SessionServicesStatus, StatusFreshness};

    /// Most history entries scanned (the newest ones).
    pub const MAX_HISTORY_ENTRIES: usize = 256;
    /// Cap on the reported error rate, in per-mille of
    /// judged actions.
    pub const MAX_ERROR_PER_MILLE: u64 = 1_000_000;

    /// Overall run health as a digest reads it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StatusHealth {
        /// Live (or finished cleanly) with no error counts.
        Healthy,
        /// Running, but some error counter is non-zero.
        Degraded,
        /// Writer gone, clock-skewed, or stale: the
        /// snapshot cannot be trusted as current.
        Untrusted,
        /// Legacy snapshot: only its timestamp speaks.
        Legacy,
    }

    impl StatusHealth {
        pub fn as_str(&self) -> &'static str {
            match self {
                StatusHealth::Healthy => "healthy",
                StatusHealth::Degraded => "degraded",
                StatusHealth::Untrusted => "untrusted",
                StatusHealth::Legacy => "legacy",
            }
        }
    }

    /// Counts-only digest of one snapshot. `total_errors`
    /// saturates across the failure/error counters.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StatusDigest {
        pub health: StatusHealth,
        pub state: SessionServicesState,
        pub freshness: StatusFreshness,
        pub ticks: u64,
        pub total_errors: u64,
        pub error_per_mille: u64,
        pub runtime_secs: u64,
        pub has_next_wake: bool,
        pub stamped: bool,
    }

    impl StatusDigest {
        /// One token/count line; no snapshot text exists to
        /// echo, and the writer pid value is never printed.
        pub fn summary_line(&self) -> String {
            format!(
                "session-services-digest health={} state={} freshness={} ticks={} \
                 errors={} error-per-mille={} runtime-secs={} next-wake={} stamped={}",
                self.health.as_str(),
                self.state.as_str(),
                self.freshness.as_str(),
                self.ticks,
                self.total_errors,
                self.error_per_mille,
                self.runtime_secs,
                u8::from(self.has_next_wake),
                u8::from(self.stamped),
            )
        }
    }

    fn total_errors(status: &SessionServicesStatus) -> u64 {
        status
            .failures
            .saturating_add(status.family_gate_errors)
            .saturating_add(status.audit_errors)
            .saturating_add(status.status_errors)
    }

    /// Digest one snapshot against its judged freshness.
    pub fn digest_status(
        status: &SessionServicesStatus,
        freshness: StatusFreshness,
    ) -> StatusDigest {
        let errors = total_errors(status);
        let judged = status
            .executed
            .saturating_add(status.refusals)
            .saturating_add(status.failures);
        // u128 headroom keeps the scaling exact for any
        // u64 counters; the cap bounds the reported figure.
        let error_per_mille = if judged == 0 {
            0
        } else {
            ((u128::from(status.failures) * 1_000) / u128::from(judged))
                .min(u128::from(MAX_ERROR_PER_MILLE)) as u64
        };
        let health = match freshness {
            StatusFreshness::Legacy => StatusHealth::Legacy,
            StatusFreshness::WriterGone
            | StatusFreshness::ClockSkew { .. }
            | StatusFreshness::StaleAge { .. } => StatusHealth::Untrusted,
            StatusFreshness::Live | StatusFreshness::Finished => {
                if errors > 0 {
                    StatusHealth::Degraded
                } else {
                    StatusHealth::Healthy
                }
            }
        };
        StatusDigest {
            health,
            state: status.state,
            freshness,
            ticks: status.ticks,
            total_errors: errors,
            error_per_mille,
            runtime_secs: status
                .updated_epoch_secs
                .saturating_sub(status.started_epoch_secs)
                .max(0) as u64,
            has_next_wake: status.next_wake_delay_secs.is_some(),
            stamped: status.is_stamped(),
        }
    }

    /// Counter/state diff of two snapshots. Deltas
    /// saturate; regressions count backwards counters.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct StatusDiff {
        pub ticks_delta: u64,
        pub executed_delta: u64,
        pub failures_delta: u64,
        pub errors_delta: u64,
        pub counter_regressions: usize,
        pub state_changed: bool,
        pub writer_changed: bool,
        pub updated_regressed: bool,
        pub flags_changed: usize,
    }

    impl StatusDiff {
        /// Whether anything a reader would notice changed.
        pub fn is_quiet(&self) -> bool {
            self.ticks_delta == 0
                && self.failures_delta == 0
                && self.errors_delta == 0
                && self.counter_regressions == 0
                && !self.state_changed
                && !self.writer_changed
        }
    }

    /// Diff two snapshots, saturating throughout.
    pub fn diff_statuses(
        before: &SessionServicesStatus,
        after: &SessionServicesStatus,
    ) -> StatusDiff {
        let counters = [
            (before.ticks, after.ticks),
            (before.executed, after.executed),
            (before.refusals, after.refusals),
            (before.failures, after.failures),
            (before.family_blocks, after.family_blocks),
            (before.family_gate_publishes, after.family_gate_publishes),
            (before.family_gate_errors, after.family_gate_errors),
            (before.audit_errors, after.audit_errors),
            (before.status_errors, after.status_errors),
        ];
        StatusDiff {
            ticks_delta: after.ticks.saturating_sub(before.ticks),
            executed_delta: after.executed.saturating_sub(before.executed),
            failures_delta: after.failures.saturating_sub(before.failures),
            errors_delta: total_errors(after).saturating_sub(total_errors(before)),
            counter_regressions: counters.iter().filter(|(b, a)| a < b).count(),
            state_changed: before.state != after.state,
            writer_changed: before.writer_pid != after.writer_pid,
            updated_regressed: after.updated_epoch_secs < before.updated_epoch_secs,
            flags_changed: usize::from(before.dry_run != after.dry_run)
                + usize::from(before.family_child_configured != after.family_child_configured),
        }
    }

    /// Digest of a snapshot history (oldest first). Only
    /// the newest [`MAX_HISTORY_ENTRIES`] entries scan.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct StatusHistoryDigest {
        pub scanned: usize,
        pub starting: usize,
        pub running: usize,
        pub finished: usize,
        pub stamped: usize,
        pub state_transitions: usize,
        pub max_ticks: u64,
        pub total_failures: u64,
        pub truncated: bool,
    }

    /// Digest a snapshot history in one bounded pass.
    pub fn digest_status_history(history: &[SessionServicesStatus]) -> StatusHistoryDigest {
        let start = history.len().saturating_sub(MAX_HISTORY_ENTRIES);
        let window = &history[start..];
        let mut digest = StatusHistoryDigest {
            scanned: window.len(),
            truncated: start > 0,
            ..StatusHistoryDigest::default()
        };
        let mut previous: Option<SessionServicesState> = None;
        for status in window {
            match status.state {
                SessionServicesState::Starting => digest.starting += 1,
                SessionServicesState::Running => digest.running += 1,
                SessionServicesState::Finished => digest.finished += 1,
            }
            if status.is_stamped() {
                digest.stamped += 1;
            }
            if previous.is_some_and(|prev| prev != status.state) {
                digest.state_transitions += 1;
            }
            previous = Some(status.state);
            digest.max_ticks = digest.max_ticks.max(status.ticks);
            digest.total_failures = digest.total_failures.saturating_add(status.failures);
        }
        digest
    }

    /// One announcement line when the lifecycle state or
    /// judged freshness changed, or new failures appeared.
    pub fn plan_status_announcement(
        before: &SessionServicesStatus,
        before_freshness: StatusFreshness,
        after: &SessionServicesStatus,
        after_freshness: StatusFreshness,
    ) -> Option<String> {
        let diff = diff_statuses(before, after);
        if !diff.state_changed
            && before_freshness.as_str() == after_freshness.as_str()
            && diff.failures_delta == 0
        {
            return None;
        }
        Some(format!(
            "session services {} -> {} freshness={} new-failures={}",
            before.state.as_str(),
            after.state.as_str(),
            after_freshness.as_str(),
            diff.failures_delta
        ))
    }
}

#[cfg(test)]
mod status_digest_planner_tests {
    use super::status_digest_planners::*;
    use super::*;

    fn snapshot(state: SessionServicesState) -> SessionServicesStatus {
        SessionServicesStatus {
            state,
            started_epoch_secs: 1_000,
            updated_epoch_secs: 1_600,
            ticks: 10,
            executed: 90,
            refusals: 5,
            failures: 5,
            family_blocks: 0,
            family_gate_publishes: 3,
            family_gate_errors: 1,
            audit_errors: 0,
            status_errors: 2,
            next_wake_delay_secs: Some(30),
            dry_run: false,
            family_child_configured: true,
            writer_pid: Some(42),
        }
    }

    #[test]
    fn shell_scope_status_digest_health_and_rate() {
        let status = snapshot(SessionServicesState::Running);
        let digest = digest_status(&status, StatusFreshness::Live);
        assert_eq!(digest.health, StatusHealth::Degraded);
        assert_eq!(digest.total_errors, 8);
        assert_eq!(digest.error_per_mille, 50);
        assert_eq!(digest.runtime_secs, 600);
        assert!(digest.stamped && digest.has_next_wake);
        let line = digest.summary_line();
        assert!(line.len() < 220 && !line.contains("42"), "{line}");
        let gone = digest_status(&status, StatusFreshness::WriterGone);
        assert_eq!(gone.health, StatusHealth::Untrusted);
        let mut clean = snapshot(SessionServicesState::Finished);
        clean.failures = 0;
        clean.family_gate_errors = 0;
        clean.status_errors = 0;
        clean.next_wake_delay_secs = None;
        assert_eq!(
            digest_status(&clean, StatusFreshness::Finished).health,
            StatusHealth::Healthy
        );
    }

    #[test]
    fn shell_scope_status_diff_and_announcement() {
        let before = snapshot(SessionServicesState::Running);
        let mut after = before.clone();
        after.ticks = 12;
        after.failures = 7;
        after.state = SessionServicesState::Finished;
        after.next_wake_delay_secs = None;
        let diff = diff_statuses(&before, &after);
        assert_eq!(diff.ticks_delta, 2);
        assert_eq!(diff.failures_delta, 2);
        assert!(diff.state_changed && !diff.is_quiet());
        assert_eq!(diff.counter_regressions, 0);
        let line = plan_status_announcement(
            &before,
            StatusFreshness::Live,
            &after,
            StatusFreshness::Finished,
        )
        .unwrap();
        assert!(line.contains("running -> finished"), "{line}");
        assert!(!line.contains("42"), "{line}");
        // Routine tick progress stays quiet.
        let mut ticked = before.clone();
        ticked.ticks = 11;
        assert_eq!(
            plan_status_announcement(
                &before,
                StatusFreshness::Live,
                &ticked,
                StatusFreshness::Live
            ),
            None
        );
        // A backwards counter reads as a regression.
        let mut forged = before.clone();
        forged.executed = 1;
        assert_eq!(diff_statuses(&before, &forged).counter_regressions, 1);
    }

    #[test]
    fn shell_scope_status_flood_and_extreme_counters_saturate() {
        let mut extreme = snapshot(SessionServicesState::Running);
        extreme.ticks = u64::MAX;
        extreme.executed = u64::MAX;
        extreme.failures = u64::MAX;
        extreme.family_gate_errors = u64::MAX;
        extreme.audit_errors = u64::MAX;
        extreme.status_errors = u64::MAX;
        extreme.started_epoch_secs = i64::MIN;
        extreme.updated_epoch_secs = i64::MAX;
        let digest = digest_status(&extreme, StatusFreshness::Live);
        assert_eq!(digest.total_errors, u64::MAX);
        assert!(digest.error_per_mille <= MAX_ERROR_PER_MILLE);
        assert_eq!(digest.runtime_secs, i64::MAX as u64);
        let mut history: Vec<SessionServicesStatus> = (0..100_000)
            .map(|_| snapshot(SessionServicesState::Running))
            .collect();
        history.push(snapshot(SessionServicesState::Finished));
        let history_digest = digest_status_history(&history);
        assert_eq!(history_digest.scanned, MAX_HISTORY_ENTRIES);
        assert!(history_digest.truncated);
        assert_eq!(history_digest.finished, 1);
        assert_eq!(history_digest.running, MAX_HISTORY_ENTRIES - 1);
        assert_eq!(history_digest.state_transitions, 1);
        assert_eq!(
            history_digest.total_failures,
            5 * MAX_HISTORY_ENTRIES as u64
        );
    }
}

// ---------------------------------------------------------------------
// Shell scope bundle: wake-schedule planners over status snapshots.
// Pure and planning-only: no proc reads, no file I/O, no pid values
// retained or echoed. The history scan cap bounds iteration itself
// (`take`), and all epoch arithmetic saturates.
// ---------------------------------------------------------------------

/// Wake-schedule planners for session-services snapshots.
pub mod wake_planners {
    use super::{SessionServicesState, SessionServicesStatus};

    /// Most snapshots examined by one wake-history digest.
    /// The cap bounds iteration: snapshots past it are
    /// counted as omitted from the slice length (O(1)) and
    /// never scanned.
    pub const MAX_WAKE_HISTORY_SCAN: usize = 128;

    /// Where one snapshot's next wake stands at a reader's
    /// clock. Judged from `updated_epoch_secs` plus the
    /// recorded delay; this is schedule arithmetic on the
    /// snapshot, not liveness proof about the writer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum WakeStanding {
        /// Finished run: no wake is owed, whatever delay a
        /// forged snapshot carries.
        Terminal,
        /// Non-terminal run with no recorded next wake.
        NoWakeRecorded,
        /// Wake epoch is still ahead of the reader's clock.
        Scheduled { wake_epoch_secs: i64, in_secs: u64 },
        /// Wake epoch is exactly the reader's clock.
        Due { wake_epoch_secs: i64 },
        /// Wake epoch is behind the reader's clock: the
        /// loop is late publishing its next tick (or gone;
        /// freshness judgement stays with the caller).
        Overdue {
            wake_epoch_secs: i64,
            overdue_secs: u64,
        },
        /// A negative delay: a snapshot `parse` would
        /// refuse. Judged malformed, never scheduled.
        MalformedDelay,
    }

    impl WakeStanding {
        /// The display token for this standing.
        pub fn as_str(&self) -> &'static str {
            match self {
                WakeStanding::Terminal => "terminal",
                WakeStanding::NoWakeRecorded => "no-wake-recorded",
                WakeStanding::Scheduled { .. } => "scheduled",
                WakeStanding::Due { .. } => "due",
                WakeStanding::Overdue { .. } => "overdue",
                WakeStanding::MalformedDelay => "malformed-delay",
            }
        }

        /// Whether a surface should flag this standing.
        pub fn needs_attention(&self) -> bool {
            matches!(
                self,
                WakeStanding::Overdue { .. } | WakeStanding::MalformedDelay
            )
        }
    }

    /// Judge one snapshot's wake standing at
    /// `now_epoch_secs`. Epoch addition and differences
    /// saturate at the `i64` bounds, so extreme stamps or
    /// delays cannot overflow or panic.
    pub fn plan_wake_standing(status: &SessionServicesStatus, now_epoch_secs: i64) -> WakeStanding {
        if status.state == SessionServicesState::Finished {
            return WakeStanding::Terminal;
        }
        let Some(delay) = status.next_wake_delay_secs else {
            return WakeStanding::NoWakeRecorded;
        };
        if delay < 0 {
            return WakeStanding::MalformedDelay;
        }
        let wake_epoch_secs = status.updated_epoch_secs.saturating_add(delay);
        match wake_epoch_secs.cmp(&now_epoch_secs) {
            std::cmp::Ordering::Greater => WakeStanding::Scheduled {
                wake_epoch_secs,
                in_secs: wake_epoch_secs.saturating_sub(now_epoch_secs).max(0) as u64,
            },
            std::cmp::Ordering::Equal => WakeStanding::Due { wake_epoch_secs },
            std::cmp::Ordering::Less => WakeStanding::Overdue {
                wake_epoch_secs,
                overdue_secs: now_epoch_secs.saturating_sub(wake_epoch_secs).max(0) as u64,
            },
        }
    }

    /// Counts-only wake digest over a snapshot history.
    /// Contains no pid or text: safe to log verbatim.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct WakeHistoryDigest {
        /// Snapshots examined (at most
        /// [`MAX_WAKE_HISTORY_SCAN`], from the front).
        pub scanned: usize,
        /// Snapshots past the scan cap, never examined.
        pub omitted: usize,
        pub terminal: usize,
        pub no_wake_recorded: usize,
        pub scheduled: usize,
        pub due: usize,
        pub overdue: usize,
        pub malformed_delay: usize,
        /// Largest overdue amount among scanned snapshots,
        /// saturating; 0 when none is overdue.
        pub max_overdue_secs: u64,
        /// True when any snapshot was omitted.
        pub truncated: bool,
    }

    impl WakeHistoryDigest {
        /// Anything a human should look at.
        pub fn needs_attention(&self) -> bool {
            self.overdue > 0 || self.malformed_delay > 0 || self.truncated
        }

        /// One counts-only line; no pid value is printed.
        pub fn summary_line(&self) -> String {
            format!(
                "session-services-wake scanned={} omitted={} terminal={} \
                 no-wake={} scheduled={} due={} overdue={} \
                 malformed-delay={} max-overdue-secs={} truncated={}",
                self.scanned,
                self.omitted,
                self.terminal,
                self.no_wake_recorded,
                self.scheduled,
                self.due,
                self.overdue,
                self.malformed_delay,
                self.max_overdue_secs,
                u8::from(self.truncated),
            )
        }
    }

    /// Digest wake standings over a history in one bounded
    /// pass: iteration stops at [`MAX_WAKE_HISTORY_SCAN`]
    /// (`take`), and the omitted tail is counted from the
    /// slice length in O(1).
    pub fn digest_wake_history(
        history: &[SessionServicesStatus],
        now_epoch_secs: i64,
    ) -> WakeHistoryDigest {
        let mut digest = WakeHistoryDigest {
            omitted: history.len().saturating_sub(MAX_WAKE_HISTORY_SCAN),
            ..WakeHistoryDigest::default()
        };
        digest.truncated = digest.omitted > 0;
        for status in history.iter().take(MAX_WAKE_HISTORY_SCAN) {
            digest.scanned = digest.scanned.saturating_add(1);
            match plan_wake_standing(status, now_epoch_secs) {
                WakeStanding::Terminal => digest.terminal = digest.terminal.saturating_add(1),
                WakeStanding::NoWakeRecorded => {
                    digest.no_wake_recorded = digest.no_wake_recorded.saturating_add(1)
                }
                WakeStanding::Scheduled { .. } => {
                    digest.scheduled = digest.scheduled.saturating_add(1)
                }
                WakeStanding::Due { .. } => digest.due = digest.due.saturating_add(1),
                WakeStanding::Overdue { overdue_secs, .. } => {
                    digest.overdue = digest.overdue.saturating_add(1);
                    digest.max_overdue_secs = digest.max_overdue_secs.max(overdue_secs);
                }
                WakeStanding::MalformedDelay => {
                    digest.malformed_delay = digest.malformed_delay.saturating_add(1)
                }
            }
        }
        digest
    }
}

#[cfg(test)]
mod wake_planner_tests {
    use super::wake_planners::*;
    use super::*;

    fn snapshot(
        state: SessionServicesState,
        updated: i64,
        delay: Option<i64>,
    ) -> SessionServicesStatus {
        SessionServicesStatus {
            state,
            started_epoch_secs: updated,
            updated_epoch_secs: updated,
            ticks: 1,
            executed: 0,
            refusals: 0,
            failures: 0,
            family_blocks: 0,
            family_gate_publishes: 0,
            family_gate_errors: 0,
            audit_errors: 0,
            status_errors: 0,
            next_wake_delay_secs: delay,
            dry_run: false,
            family_child_configured: false,
            writer_pid: Some(4242),
        }
    }

    #[test]
    fn wake_standing_judges_schedule_boundaries() {
        let running = snapshot(SessionServicesState::Running, 1_000, Some(60));
        assert_eq!(
            plan_wake_standing(&running, 1_030),
            WakeStanding::Scheduled {
                wake_epoch_secs: 1_060,
                in_secs: 30
            }
        );
        assert_eq!(
            plan_wake_standing(&running, 1_060),
            WakeStanding::Due {
                wake_epoch_secs: 1_060
            }
        );
        let overdue = plan_wake_standing(&running, 1_100);
        assert_eq!(
            overdue,
            WakeStanding::Overdue {
                wake_epoch_secs: 1_060,
                overdue_secs: 40
            }
        );
        assert!(overdue.needs_attention());
        assert_eq!(overdue.as_str(), "overdue");

        // Finished is terminal even with a forged delay, a
        // missing delay is its own standing, and a negative
        // delay fails closed as malformed.
        assert_eq!(
            plan_wake_standing(
                &snapshot(SessionServicesState::Finished, 1_000, Some(60)),
                9_999
            ),
            WakeStanding::Terminal
        );
        assert_eq!(
            plan_wake_standing(&snapshot(SessionServicesState::Running, 1_000, None), 1_000),
            WakeStanding::NoWakeRecorded
        );
        assert_eq!(
            plan_wake_standing(
                &snapshot(SessionServicesState::Running, 1_000, Some(-5)),
                1_000
            ),
            WakeStanding::MalformedDelay
        );
    }

    #[test]
    fn wake_standing_saturates_at_epoch_extremes() {
        let far_future = snapshot(SessionServicesState::Running, i64::MAX, Some(i64::MAX));
        assert_eq!(
            plan_wake_standing(&far_future, i64::MIN),
            WakeStanding::Scheduled {
                wake_epoch_secs: i64::MAX,
                in_secs: i64::MAX as u64
            }
        );
        let far_past = snapshot(SessionServicesState::Running, i64::MIN, Some(0));
        assert_eq!(
            plan_wake_standing(&far_past, i64::MAX),
            WakeStanding::Overdue {
                wake_epoch_secs: i64::MIN,
                overdue_secs: i64::MAX as u64
            }
        );
    }

    #[test]
    fn wake_history_caps_iteration_and_counts_omitted() {
        let mut history: Vec<SessionServicesStatus> = (0..100_000)
            .map(|_| snapshot(SessionServicesState::Running, 1_000, Some(60)))
            .collect();
        history.push(snapshot(SessionServicesState::Finished, 1_000, None));
        let digest = digest_wake_history(&history, 1_100);
        assert_eq!(digest.scanned, MAX_WAKE_HISTORY_SCAN);
        assert_eq!(digest.omitted, 100_001 - MAX_WAKE_HISTORY_SCAN);
        assert_eq!(digest.overdue, MAX_WAKE_HISTORY_SCAN);
        assert_eq!(digest.terminal, 0);
        assert_eq!(digest.max_overdue_secs, 40);
        assert!(digest.truncated);
        assert!(digest.needs_attention());
        // Counts only: the writer pid never appears.
        assert!(!digest.summary_line().contains("4242"));

        let benign = vec![
            snapshot(SessionServicesState::Running, 1_000, Some(60)),
            snapshot(SessionServicesState::Finished, 1_000, None),
            snapshot(SessionServicesState::Starting, 1_000, None),
        ];
        let digest = digest_wake_history(&benign, 1_030);
        assert_eq!(digest.scanned, 3);
        assert_eq!(digest.scheduled, 1);
        assert_eq!(digest.terminal, 1);
        assert_eq!(digest.no_wake_recorded, 1);
        assert!(!digest.needs_attention());
    }
}
