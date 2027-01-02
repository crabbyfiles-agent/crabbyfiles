//! TZif timezone database: parse one IANA tzfile (the format of
//! `/usr/share/zoneinfo/<Zone>`, RFC 8536) and answer, for an epoch
//! second, the UTC offset, DST flag, and abbreviation in effect.
//!
//! Pure std, no dependencies. Parsing is bounded and hostile-safe:
//! input size and every count field are capped, all arithmetic is
//! checked or saturating, and malformed input (bad magic, truncated
//! blocks, absurd counts, out-of-range type or abbreviation indices,
//! non-increasing transitions, empty/control/spoof abbreviations) is a
//! named `Err`, never a panic. [`TzDatabase::load`] reads only a
//! regular file — symlink, FIFO, device, and directory are refused,
//! mirroring the bounded reads in
//! [`crate::settings_applet_backends`] — so a caller pointing at
//! `/etc/localtime` (usually a symlink) must resolve the link itself
//! and pass the real zone file.
//!
//! Semantics:
//!
//! - TZif versions 1, 2, 3, and 4 are accepted (v4 shares v3's
//!   layout). For v2+, the 32-bit v1 block is skipped (its lengths
//!   are validated, its contents are not) and the 64-bit block is
//!   authoritative.
//! - Before the first transition, the first non-DST type is used if
//!   one exists, else the first type — the standard tzcode rule.
//! - After the last transition, the POSIX TZ footer string (v2+)
//!   governs when present and well-formed: standard abbreviation and
//!   offset, optional DST abbreviation and offset (default one hour
//!   ahead of standard), and start/end rules in `Mm.w.d`, `Jn`, and
//!   `n` forms with an optional signed `/time` (default 02:00:00,
//!   may be negative or exceed 24 hours). Southern-hemisphere rules
//!   (start after end within a year) work. A malformed footer —
//!   including a DST abbreviation with no rules, for which POSIX
//!   leaves the default implementation-defined — is treated as
//!   absent rather than failing the parse: the last transition's
//!   type then stays in effect indefinitely. A file with no
//!   transitions at all is governed by its footer for every time.
//!   `<...>`-quoted footer abbreviations (e.g. `<-03>`) are kept
//!   as-is, angle brackets included.
//! - Leap-second records are parsed over and skipped, never
//!   applied: epoch seconds here are POSIX time, so a "right/"
//!   leap-second zone file reads the same as its POSIX twin and is
//!   off by the accumulated leap count against true UTC.
//!
//! Honest limits: this is one zone file, not a database — no zone
//! name lookup, no `/etc/localtime` resolution, no formatting of
//! local times. Offsets (type records and footer) are capped at
//! 24 hours in magnitude, which covers every real zone but rejects
//! theoretical larger values. Evaluation is exact for the
//! transition table and footer rules; it proves nothing about
//! whether the file on disk is current tzdata.

use std::io::Read;
use std::path::Path;

/// Hard cap on tzfile size. Real zone files are a few KiB (tens of
/// KiB with leap seconds); 1 MiB is generous headroom.
const MAX_TZIF_BYTES: u64 = 1024 * 1024;
/// Cap on transition records (real files: a few hundred).
const MAX_TRANSITIONS: u32 = 100_000;
/// Cap on local-time type records (real files: under a dozen).
const MAX_TYPES: u32 = 1_024;
/// Cap on the abbreviation character pool.
const MAX_ABBREV_CHARS: u32 = 65_536;
/// Cap on leap-second records (real count: a few dozen).
const MAX_LEAP_RECORDS: u32 = 10_000;
/// Cap on offset magnitude, seconds east/west of UTC.
const MAX_OFFSET_SECS: i64 = 24 * 60 * 60;
/// Cap on a footer rule `/time` magnitude (tzcode allows 167h).
const MAX_RULE_TIME_SECS: i64 = 167 * 60 * 60;

const HEADER_LEN: usize = 44;

/// One local-time type from the tzfile type table.
#[derive(Clone, Debug)]
struct TtInfo {
    /// Seconds east of UTC.
    offset: i64,
    is_dst: bool,
    abbrev: String,
}

/// A footer DST start/end rule: which local date, at what local
/// wall-clock time (seconds into the day; may be negative or
/// exceed a day).
#[derive(Clone, Debug)]
struct Rule {
    kind: RuleKind,
    time_secs: i64,
}

#[derive(Clone, Debug)]
enum RuleKind {
    /// `Mm.w.d`: month 1-12, week 1-5 (5 = last), weekday 0-6
    /// with Sunday = 0.
    MonthWeekDay { month: u32, week: u32, weekday: u32 },
    /// `Jn`: Julian day 1-365, February 29 never counted.
    JulianNoLeap(u32),
    /// `n`: zero-based day of year 0-365, February 29 counted.
    DayOfYear(u32),
}

/// Parsed POSIX TZ footer.
#[derive(Clone, Debug)]
struct PosixTz {
    std_abbrev: String,
    /// Seconds east of UTC (POSIX writes the negation; converted
    /// at parse time).
    std_offset: i64,
    dst: Option<DstRule>,
}

#[derive(Clone, Debug)]
struct DstRule {
    abbrev: String,
    /// Seconds east of UTC.
    offset: i64,
    /// Transition into DST; wall time is in standard offset.
    start: Rule,
    /// Transition back to standard; wall time is in DST offset.
    end: Rule,
}

/// A parsed TZif zone file. See the module docs for semantics and
/// limits.
#[derive(Clone, Debug)]
pub struct TzDatabase {
    /// `(epoch_secs, type_index)`, strictly increasing.
    transitions: Vec<(i64, usize)>,
    types: Vec<TtInfo>,
    /// Type used before the first transition (and for all times
    /// when there are no transitions and no usable footer).
    default_type: usize,
    footer: Option<PosixTz>,
}

/// The type in effect at an instant, borrowed from the database.
struct Resolved<'a> {
    offset: i64,
    is_dst: bool,
    abbrev: &'a str,
}

impl TzDatabase {
    /// Parse tzfile bytes. Bounded and panic-free on hostile
    /// input; every failure is a named error string.
    pub fn parse(bytes: &[u8]) -> Result<TzDatabase, String> {
        if bytes.len() as u64 > MAX_TZIF_BYTES {
            return Err(format!("tzfile exceeds {MAX_TZIF_BYTES} bytes; refusing"));
        }
        let header = Header::parse(bytes, 0)?;
        if header.version == 1 {
            let block = Block::parse(bytes, HEADER_LEN, &header, false)?;
            if block.end != bytes.len() {
                return Err("tzfile v1 has trailing bytes after its data block".to_string());
            }
            return Ok(Self::from_block(block, None));
        }
        // v2+: validate the v1 block's extent, then skip it; the
        // 64-bit block after the second header is authoritative.
        let v1_len = header.block_len(false)?;
        let second_header_at = HEADER_LEN
            .checked_add(v1_len)
            .ok_or_else(|| "tzfile v1 block length overflows".to_string())?;
        let header2 = Header::parse(bytes, second_header_at)?;
        if header2.version != header.version {
            return Err(format!(
                "tzfile second header version {} does not match first header version {}",
                header2.version, header.version
            ));
        }
        let block = Block::parse(bytes, second_header_at + HEADER_LEN, &header2, true)?;
        let footer = parse_footer(&bytes[block.end..]);
        Ok(Self::from_block(block, footer))
    }

    /// Load and parse a tzfile from disk. Only a regular file is
    /// read: a symlink, FIFO, device, or directory is refused
    /// rather than followed or blocked on, and the read is capped
    /// at [`MAX_TZIF_BYTES`]. The open also carries
    /// `O_NOFOLLOW|O_NONBLOCK` on Unix so a path swapped after the
    /// stat cannot redirect or stall the read.
    pub fn load(path: &Path) -> Result<TzDatabase, String> {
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
                if md.len() > MAX_TZIF_BYTES {
                    return Err(format!(
                        "{:?} exceeds {MAX_TZIF_BYTES} bytes; refusing whole",
                        crate::core::bounded_path_echo(&path)
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "could not stat {:?}: {e}",
                    crate::core::bounded_path_echo(&path)
                ))
            }
        }
        // Shared no-follow non-blocking regular-only open:
        // a swap after the stat above cannot redirect or
        // stall the read. The stat keeps the steady-state
        // wording; a swapped-in non-regular file reads
        // "could not open".
        let mut file = crate::core::open_regular_nonblocking(path, false).map_err(|e| {
            format!(
                "could not open {:?}: {e}",
                crate::core::bounded_path_echo(&path)
            )
        })?;
        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_TZIF_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| {
                format!(
                    "could not read {:?}: {e}",
                    crate::core::bounded_path_echo(&path)
                )
            })?;
        if bytes.len() as u64 > MAX_TZIF_BYTES {
            return Err(format!(
                "{:?} exceeds {MAX_TZIF_BYTES} bytes; refusing whole",
                crate::core::bounded_path_echo(&path)
            ));
        }
        Self::parse(&bytes).map_err(|e| format!("{:?}: {e}", crate::core::bounded_path_echo(&path)))
    }

    /// Seconds east of UTC in effect at `epoch_secs`.
    pub fn offset_at(&self, epoch_secs: i64) -> i64 {
        self.resolve(epoch_secs).offset
    }

    /// Whether daylight saving time is in effect at `epoch_secs`.
    pub fn is_dst_at(&self, epoch_secs: i64) -> bool {
        self.resolve(epoch_secs).is_dst
    }

    /// The zone abbreviation (e.g. `EST`, `EDT`) in effect at
    /// `epoch_secs`. Footer `<...>` forms keep their brackets.
    pub fn abbreviation_at(&self, epoch_secs: i64) -> &str {
        self.resolve(epoch_secs).abbrev
    }

    fn from_block(block: Block, footer: Option<PosixTz>) -> TzDatabase {
        // tzcode rule for times before the first transition: the
        // first non-DST type if one exists, else the first type.
        let default_type = block.types.iter().position(|t| !t.is_dst).unwrap_or(0);
        TzDatabase {
            transitions: block.transitions,
            types: block.types,
            default_type,
            footer,
        }
    }

    fn resolve(&self, epoch_secs: i64) -> Resolved<'_> {
        let after_last = match self.transitions.last() {
            Some(&(last_at, _)) => epoch_secs > last_at,
            None => true,
        };
        if after_last {
            if let Some(footer) = &self.footer {
                return footer.resolve(epoch_secs);
            }
        }
        let idx = match self
            .transitions
            .binary_search_by(|&(at, _)| at.cmp(&epoch_secs))
        {
            Ok(i) => self.transitions[i].1,
            Err(0) => self.default_type,
            Err(i) => self.transitions[i - 1].1,
        };
        let t = &self.types[idx];
        Resolved {
            offset: t.offset,
            is_dst: t.is_dst,
            abbrev: &t.abbrev,
        }
    }
}

/// One 44-byte TZif header.
struct Header {
    /// 1, 2, 3, or 4 (a NUL or `1` version byte is version 1).
    version: u8,
    isutcnt: u32,
    isstdcnt: u32,
    leapcnt: u32,
    timecnt: u32,
    typecnt: u32,
    charcnt: u32,
}

impl Header {
    fn parse(bytes: &[u8], at: usize) -> Result<Header, String> {
        let head = bytes
            .get(
                at..at
                    .checked_add(HEADER_LEN)
                    .ok_or("tzfile header offset overflows")?,
            )
            .ok_or_else(|| "tzfile is truncated inside a header".to_string())?;
        if &head[0..4] != b"TZif" {
            return Err("tzfile has bad magic (expected TZif)".to_string());
        }
        let version = match head[4] {
            0 | b'1' => 1,
            b'2' => 2,
            b'3' => 3,
            b'4' => 4,
            other => return Err(format!("tzfile has unsupported version byte {other:#04x}")),
        };
        let count = |i: usize| u32::from_be_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
        let header = Header {
            version,
            isutcnt: count(20),
            isstdcnt: count(24),
            leapcnt: count(28),
            timecnt: count(32),
            typecnt: count(36),
            charcnt: count(40),
        };
        if header.timecnt > MAX_TRANSITIONS {
            return Err(format!(
                "tzfile transition count {} exceeds cap {MAX_TRANSITIONS}",
                header.timecnt
            ));
        }
        if header.typecnt == 0 {
            return Err("tzfile declares zero local-time types".to_string());
        }
        if header.typecnt > MAX_TYPES {
            return Err(format!(
                "tzfile type count {} exceeds cap {MAX_TYPES}",
                header.typecnt
            ));
        }
        if header.charcnt == 0 {
            return Err("tzfile declares an empty abbreviation pool".to_string());
        }
        if header.charcnt > MAX_ABBREV_CHARS {
            return Err(format!(
                "tzfile abbreviation pool {} exceeds cap {MAX_ABBREV_CHARS}",
                header.charcnt
            ));
        }
        if header.leapcnt > MAX_LEAP_RECORDS {
            return Err(format!(
                "tzfile leap-second count {} exceeds cap {MAX_LEAP_RECORDS}",
                header.leapcnt
            ));
        }
        // RFC 8536: each indicator count is zero or equals typecnt.
        for (name, cnt) in [
            ("standard/wall", header.isstdcnt),
            ("UT/local", header.isutcnt),
        ] {
            if cnt != 0 && cnt != header.typecnt {
                return Err(format!(
                    "tzfile {name} indicator count {cnt} is neither zero nor the type count {}",
                    header.typecnt
                ));
            }
        }
        Ok(header)
    }

    /// Byte length of the data block following this header.
    /// `wide` selects the 64-bit (v2+) transition/leap layout.
    fn block_len(&self, wide: bool) -> Result<usize, String> {
        let transition_len: u64 = if wide { 8 } else { 4 };
        let leap_len: u64 = if wide { 12 } else { 8 };
        let total = u64::from(self.timecnt) * (transition_len + 1)
            + u64::from(self.typecnt) * 6
            + u64::from(self.charcnt)
            + u64::from(self.leapcnt) * leap_len
            + u64::from(self.isstdcnt)
            + u64::from(self.isutcnt);
        usize::try_from(total).map_err(|_| "tzfile data block length overflows".to_string())
    }
}

/// A parsed data block plus the offset just past it.
struct Block {
    transitions: Vec<(i64, usize)>,
    types: Vec<TtInfo>,
    end: usize,
}

impl Block {
    fn parse(bytes: &[u8], at: usize, header: &Header, wide: bool) -> Result<Block, String> {
        let len = header.block_len(wide)?;
        let end = at
            .checked_add(len)
            .ok_or_else(|| "tzfile data block length overflows".to_string())?;
        let data = bytes
            .get(at..end)
            .ok_or_else(|| "tzfile is truncated inside a data block".to_string())?;
        let mut cur = Cursor { data, pos: 0 };

        let mut times = Vec::with_capacity(header.timecnt as usize);
        for _ in 0..header.timecnt {
            times.push(if wide {
                cur.i64()?
            } else {
                i64::from(cur.i32()?)
            });
        }
        for pair in times.windows(2) {
            if pair[1] <= pair[0] {
                return Err(format!(
                    "tzfile transitions are not strictly increasing ({} then {})",
                    pair[0], pair[1]
                ));
            }
        }
        let mut transitions = Vec::with_capacity(times.len());
        for at in times {
            let idx = usize::from(cur.u8()?);
            if idx >= header.typecnt as usize {
                return Err(format!(
                    "tzfile transition type index {idx} is out of range ({} types)",
                    header.typecnt
                ));
            }
            transitions.push((at, idx));
        }

        // Type records first, abbreviation pool after; collect the
        // raw records, then resolve abbreviations against the pool.
        let mut raw_types = Vec::with_capacity(header.typecnt as usize);
        for _ in 0..header.typecnt {
            let offset = i64::from(cur.i32()?);
            if offset.abs() > MAX_OFFSET_SECS {
                return Err(format!(
                    "tzfile type offset {offset} exceeds 24 hours in magnitude"
                ));
            }
            let is_dst = match cur.u8()? {
                0 => false,
                1 => true,
                other => return Err(format!("tzfile type DST flag {other} is not 0 or 1")),
            };
            let abbrev_index = usize::from(cur.u8()?);
            raw_types.push((offset, is_dst, abbrev_index));
        }
        let pool = cur.take(header.charcnt as usize)?;
        let mut types = Vec::with_capacity(raw_types.len());
        for (offset, is_dst, abbrev_index) in raw_types {
            if abbrev_index >= pool.len() {
                return Err(format!(
                    "tzfile abbreviation index {abbrev_index} is out of range (pool is {} bytes)",
                    pool.len()
                ));
            }
            let tail = &pool[abbrev_index..];
            let nul = tail.iter().position(|&b| b == 0).ok_or_else(|| {
                "tzfile abbreviation is not NUL-terminated inside the pool".to_string()
            })?;
            let abbrev = std::str::from_utf8(&tail[..nul])
                .map_err(|_| "tzfile abbreviation is not valid UTF-8".to_string())?
                .to_string();
            // Abbreviations are rendered next to clock times: an
            // empty one, or one carrying control/bidi/format
            // spoof characters, is malformed, never displayed.
            if abbrev.is_empty()
                || abbrev.chars().any(|c| {
                    c.is_control()
                        || c.is_whitespace()
                        || matches!(
                            c,
                            '\u{200b}'..='\u{200f}'
                                | '\u{202a}'..='\u{202e}'
                                | '\u{2060}'..='\u{206f}'
                                | '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{061c}'
                                | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
                                | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
                        )
                })
            {
                return Err(
                    "tzfile abbreviation is empty or carries control/spoof characters".to_string(),
                );
            }
            types.push(TtInfo {
                offset,
                is_dst,
                abbrev,
            });
        }

        // Leap-second records and the indicator bytes are skipped,
        // never applied (see module docs). Their extent was
        // already bounds-checked by the block slice above.
        let leap_len = if wide { 12 } else { 8 };
        cur.skip(header.leapcnt as usize * leap_len)?;
        cur.skip(header.isstdcnt as usize)?;
        cur.skip(header.isutcnt as usize)?;
        debug_assert_eq!(cur.pos, data.len());
        Ok(Block {
            transitions,
            types,
            end,
        })
    }
}

/// Bounds-checked big-endian reader over one data block. Every
/// read is fallible; the block slice is pre-validated, so failures
/// here mean the header counts disagreed with the block length.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "tzfile data block offset overflows".to_string())?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| "tzfile is truncated inside a data block".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    fn skip(&mut self, n: usize) -> Result<(), String> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn i32(&mut self) -> Result<i32, String> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i64(&mut self) -> Result<i64, String> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

/// Extract and parse the POSIX TZ footer from the bytes after the
/// 64-bit block: `\n<TZ string>\n`. Anything else — absent, empty,
/// unframed, non-UTF-8, or a malformed TZ string — is treated as
/// no footer (see module docs).
fn parse_footer(rest: &[u8]) -> Option<PosixTz> {
    let inner = rest.strip_prefix(b"\n")?.strip_suffix(b"\n")?;
    if inner.is_empty() || inner.contains(&b'\n') {
        return None;
    }
    let text = std::str::from_utf8(inner).ok()?;
    PosixTz::parse(text)
}

impl PosixTz {
    /// Parse a POSIX TZ string. `None` on any malformation; the
    /// caller treats that as an absent footer.
    fn parse(text: &str) -> Option<PosixTz> {
        let mut p = TzParser {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let std_abbrev = p.abbrev()?;
        let std_offset = -p.offset(MAX_OFFSET_SECS)?;
        if p.at_end() {
            return Some(PosixTz {
                std_abbrev,
                std_offset,
                dst: None,
            });
        }
        let dst_abbrev = p.abbrev()?;
        // DST offset defaults to one hour ahead of standard.
        let dst_offset = match p.peek() {
            Some(b',') => std_offset.checked_add(3600)?,
            _ => -p.offset(MAX_OFFSET_SECS)?,
        };
        if dst_offset.abs() > MAX_OFFSET_SECS {
            return None;
        }
        // A DST abbreviation with no rules has only an
        // implementation-defined POSIX default; treat the footer
        // as malformed rather than inventing rules.
        p.expect(b',')?;
        let start = p.rule()?;
        p.expect(b',')?;
        let end = p.rule()?;
        if !p.at_end() {
            return None;
        }
        Some(PosixTz {
            std_abbrev,
            std_offset,
            dst: Some(DstRule {
                abbrev: dst_abbrev,
                offset: dst_offset,
                start,
                end,
            }),
        })
    }

    fn resolve(&self, epoch_secs: i64) -> Resolved<'_> {
        let std = Resolved {
            offset: self.std_offset,
            is_dst: false,
            abbrev: &self.std_abbrev,
        };
        let Some(dst) = &self.dst else {
            return std;
        };
        // Generate the start/end instants for the UTC year of the
        // epoch and its neighbours (a rule time can push an
        // instant across a year boundary), then take the latest
        // rule transition at or before the epoch. This handles
        // southern-hemisphere rules, where DST spans the new year,
        // with no special case.
        let (year, _, _) = civil_from_days(epoch_secs.div_euclid(86_400));
        let mut in_dst: Option<bool> = None;
        let mut latest = i64::MIN;
        for y in [year.saturating_sub(1), year, year.saturating_add(1)] {
            for (rule, offset_before, to_dst) in [
                (&dst.start, self.std_offset, true),
                (&dst.end, dst.offset, false),
            ] {
                let at = rule_instant(y, rule, offset_before);
                if at <= epoch_secs && at >= latest {
                    latest = at;
                    in_dst = Some(to_dst);
                }
            }
        }
        match in_dst {
            Some(true) => Resolved {
                offset: dst.offset,
                is_dst: true,
                abbrev: &dst.abbrev,
            },
            _ => std,
        }
    }
}

/// UTC epoch second of a rule firing in `year`: the rule date at
/// `rule.time_secs` wall-clock, read in `offset_before` (the offset
/// in effect just before the transition). Saturating, so extreme
/// epochs cannot overflow.
fn rule_instant(year: i64, rule: &Rule, offset_before: i64) -> i64 {
    let days = match rule.kind {
        RuleKind::MonthWeekDay {
            month,
            week,
            weekday,
        } => {
            let first = days_from_civil(year, month, 1);
            let first_weekday = weekday_of(first);
            let delta = (i64::from(weekday) - first_weekday).rem_euclid(7);
            let mut day = first
                .saturating_add(delta)
                .saturating_add(i64::from(week - 1) * 7);
            // Week 5 means the last such weekday: step back if the
            // fifth occurrence fell into the next month.
            if week == 5 {
                let (_, m, _) = civil_from_days(day);
                if m != month {
                    day = day.saturating_sub(7);
                }
            }
            day
        }
        RuleKind::JulianNoLeap(n) => {
            let mut day = days_from_civil(year, 1, 1).saturating_add(i64::from(n) - 1);
            if is_leap_year(year) && n >= 60 {
                day = day.saturating_add(1);
            }
            day
        }
        RuleKind::DayOfYear(n) => days_from_civil(year, 1, 1).saturating_add(i64::from(n)),
    };
    days.saturating_mul(86_400)
        .saturating_add(rule.time_secs)
        .saturating_sub(offset_before)
}

fn is_leap_year(year: i64) -> bool {
    foundation::time::days_in_month(year, 2) == 29
}

/// Weekday of an epoch day, Sunday = 0 (1970-01-01 was Thursday).
fn weekday_of(days: i64) -> i64 {
    (days.rem_euclid(7) + 4) % 7
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm; exact for any year whose day count fits `i64`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 {
        year.saturating_sub(1)
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let mp = i64::from((month + 9) % 12); // Mar=0 .. Feb=11
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

/// Inverse of [`days_from_civil`]: `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era.saturating_mul(400);
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; // Mar=0 .. Feb=11
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

/// Byte parser for a POSIX TZ footer string. Every failure is
/// `None` (malformed footer, treated as absent).
struct TzParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl TzParser<'_> {
    fn at_end(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, b: u8) -> Option<()> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    /// An abbreviation: `<...>`-quoted (kept as-is, brackets
    /// included) or at least three ASCII letters.
    fn abbrev(&mut self) -> Option<String> {
        if self.peek() == Some(b'<') {
            let start = self.pos;
            let close = self.bytes[self.pos..]
                .iter()
                .position(|&b| b == b'>')
                .map(|i| self.pos + i)?;
            let inner = &self.bytes[start + 1..close];
            // POSIX allows alphanumerics and `+`/`-` inside the
            // quotes; require at least one character.
            if inner.is_empty()
                || !inner
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'-')
            {
                return None;
            }
            self.pos = close + 1;
            return String::from_utf8(self.bytes[start..=close].to_vec()).ok();
        }
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_alphabetic()) {
            self.pos += 1;
        }
        if self.pos - start < 3 {
            return None;
        }
        String::from_utf8(self.bytes[start..self.pos].to_vec()).ok()
    }

    /// A POSIX offset/time value: optional sign, `hh[:mm[:ss]]`.
    /// Returns the value as written (for offsets, the caller
    /// negates: POSIX writes what is added to local time to get
    /// UTC). Magnitude must not exceed `max_secs`.
    fn offset(&mut self, max_secs: i64) -> Option<i64> {
        let sign = match self.peek() {
            Some(b'-') => {
                self.pos += 1;
                -1i64
            }
            Some(b'+') => {
                self.pos += 1;
                1
            }
            _ => 1,
        };
        let hours = self.number()?;
        let mut secs = hours.checked_mul(3600)?;
        for unit in [60i64, 1] {
            if self.peek() == Some(b':') {
                self.pos += 1;
                let part = self.number()?;
                if part > 59 {
                    return None;
                }
                secs = secs.checked_add(part * unit)?;
            } else {
                break;
            }
        }
        if secs > max_secs {
            return None;
        }
        Some(sign * secs)
    }

    /// A run of ASCII digits as a non-negative integer. Capped
    /// well below overflow; footer fields are small.
    fn number(&mut self) -> Option<i64> {
        let start = self.pos;
        let mut value: i64 = 0;
        while let Some(b) = self.peek() {
            if !b.is_ascii_digit() {
                break;
            }
            value = value.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
            if value > 1_000_000 {
                return None;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        Some(value)
    }

    /// One DST rule with optional `/time`.
    fn rule(&mut self) -> Option<Rule> {
        let kind = match self.peek()? {
            b'M' => {
                self.pos += 1;
                let month = self.number()?;
                self.expect(b'.')?;
                let week = self.number()?;
                self.expect(b'.')?;
                let weekday = self.number()?;
                if !(1..=12).contains(&month)
                    || !(1..=5).contains(&week)
                    || !(0..=6).contains(&weekday)
                {
                    return None;
                }
                RuleKind::MonthWeekDay {
                    month: month as u32,
                    week: week as u32,
                    weekday: weekday as u32,
                }
            }
            b'J' => {
                self.pos += 1;
                let n = self.number()?;
                if !(1..=365).contains(&n) {
                    return None;
                }
                RuleKind::JulianNoLeap(n as u32)
            }
            b'0'..=b'9' => {
                let n = self.number()?;
                if !(0..=365).contains(&n) {
                    return None;
                }
                RuleKind::DayOfYear(n as u32)
            }
            _ => return None,
        };
        let time_secs = if self.peek() == Some(b'/') {
            self.pos += 1;
            self.offset(MAX_RULE_TIME_SECS)?
        } else {
            2 * 3600
        };
        Some(Rule { kind, time_secs })
    }
}

// ------------------------------------------------- world clock / meetings

/// Most zones a world-clock digest or meeting search
/// considers; extras are ignored, never scanned.
pub const MAX_WORLD_CLOCK_ZONES: usize = 24;
/// Most common-hours windows a meeting search returns.
pub const MAX_MEETING_WINDOWS: usize = 32;
/// Longest meeting-search horizon, hours (one week).
pub const MAX_MEETING_HORIZON_HOURS: u32 = 7 * 24;
/// Label length cap in a world-clock digest, characters.
pub const MAX_ZONE_LABEL_CHARS: usize = 48;

/// One zone's row in a world-clock digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorldClockEntry {
    /// Caller label, cleaned (control/spoof chars stripped,
    /// capped); never empty.
    pub label: String,
    pub offset_secs: i64,
    pub abbreviation: String,
    pub is_dst: bool,
    /// Local wall-clock minute of day, 0..1440.
    pub local_minute_of_day: u32,
    /// Local calendar day minus the UTC calendar day at the
    /// same instant: -1, 0, or 1 for every real offset.
    pub day_shift: i64,
    /// This zone's offset minus the home zone's offset, so
    /// the UI can show "+5h from home" without re-deriving.
    pub diff_from_home_secs: i64,
}

impl WorldClockEntry {
    /// `HH:MM` local wall time.
    pub fn local_hhmm(&self) -> String {
        format!(
            "{:02}:{:02}",
            self.local_minute_of_day / 60,
            self.local_minute_of_day % 60
        )
    }
}

/// World-clock digest for `epoch_secs`: one row per zone
/// (capped at [`MAX_WORLD_CLOCK_ZONES`]), in caller order,
/// with offsets/abbreviations resolved through each zone's
/// transition table and footer rules. `home` indexes the
/// zone differences are measured from and clamps into
/// range. Pure; the caller owns zone names/files.
pub fn world_clock(
    zones: &[(&str, &TzDatabase)],
    epoch_secs: i64,
    home: usize,
) -> Vec<WorldClockEntry> {
    let zones = &zones[..zones.len().min(MAX_WORLD_CLOCK_ZONES)];
    if zones.is_empty() {
        return Vec::new();
    }
    let home_offset = zones[home.min(zones.len() - 1)].1.offset_at(epoch_secs);
    let utc_day = epoch_secs.div_euclid(86_400);
    zones
        .iter()
        .enumerate()
        .map(|(i, (label, db))| {
            let offset_secs = db.offset_at(epoch_secs);
            let local = epoch_secs.saturating_add(offset_secs);
            WorldClockEntry {
                label: clean_zone_label(label, i),
                offset_secs,
                abbreviation: db.abbreviation_at(epoch_secs).to_string(),
                is_dst: db.is_dst_at(epoch_secs),
                local_minute_of_day: (local.rem_euclid(86_400) / 60) as u32,
                day_shift: local
                    .div_euclid(86_400)
                    .saturating_sub(utc_day)
                    .clamp(-2, 2),
                diff_from_home_secs: offset_secs.saturating_sub(home_offset),
            }
        })
        .collect()
}

fn clean_zone_label(label: &str, index: usize) -> String {
    let cleaned: String = label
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
        .take(MAX_ZONE_LABEL_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        format!("Zone {}", index + 1)
    } else {
        cleaned.to_string()
    }
}

/// A stretch where every zone is inside working hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeetingWindow {
    pub start_epoch: i64,
    /// Exclusive end.
    pub end_epoch: i64,
}

impl MeetingWindow {
    pub fn duration_mins(&self) -> i64 {
        self.end_epoch.saturating_sub(self.start_epoch) / 60
    }
}

/// Find meeting windows: stretches within the next
/// `horizon_hours` (clamped 1..=[`MAX_MEETING_HORIZON_HOURS`])
/// where every zone's local time stays inside
/// `[work_start_minute, work_end_minute)` local minutes.
///
/// The horizon is scanned in `slot_mins` slots (clamped
/// 15..=240); a slot counts only if its first and last
/// second are inside working hours in every zone, so a
/// DST transition mid-slot is judged by the offsets
/// actually in effect. Consecutive good slots merge into
/// one window; at most [`MAX_MEETING_WINDOWS`] return.
/// An empty/invalid working-hours range, no zones, or
/// more than [`MAX_WORLD_CLOCK_ZONES`] zones yields no
/// windows rather than a guess.
pub fn common_hours(
    zones: &[&TzDatabase],
    start_epoch: i64,
    horizon_hours: u32,
    slot_mins: u32,
    work_start_minute: u16,
    work_end_minute: u16,
) -> Vec<MeetingWindow> {
    if zones.is_empty()
        || zones.len() > MAX_WORLD_CLOCK_ZONES
        || work_start_minute >= work_end_minute
        || work_end_minute > 1440
    {
        return Vec::new();
    }
    let horizon_mins = i64::from(horizon_hours.clamp(1, MAX_MEETING_HORIZON_HOURS)) * 60;
    let slot_mins = i64::from(slot_mins.clamp(15, 240)).min(horizon_mins);
    let slot_secs = slot_mins * 60;
    let inside = |epoch: i64| {
        zones.iter().all(|db| {
            let local_minute =
                (epoch.saturating_add(db.offset_at(epoch)).rem_euclid(86_400) / 60) as u16;
            local_minute >= work_start_minute && local_minute < work_end_minute
        })
    };
    let mut windows: Vec<MeetingWindow> = Vec::new();
    let mut open: Option<i64> = None;
    let mut elapsed_mins = 0i64;
    while elapsed_mins + slot_mins <= horizon_mins {
        let slot_start = start_epoch.saturating_add(elapsed_mins * 60);
        let slot_end = slot_start.saturating_add(slot_secs);
        let good = inside(slot_start) && inside(slot_end.saturating_sub(1));
        match (good, open) {
            (true, None) => open = Some(slot_start),
            (false, Some(start)) => {
                windows.push(MeetingWindow {
                    start_epoch: start,
                    end_epoch: slot_start,
                });
                open = None;
                if windows.len() >= MAX_MEETING_WINDOWS {
                    return windows;
                }
            }
            _ => {}
        }
        elapsed_mins += slot_mins;
    }
    if let Some(start) = open {
        if windows.len() < MAX_MEETING_WINDOWS {
            windows.push(MeetingWindow {
                start_epoch: start,
                end_epoch: start_epoch.saturating_add(elapsed_mins * 60),
            });
        }
    }
    windows
}

// ------------------------------------------------- transition forecast

/// Most transitions one forecast returns; a clock UI
/// shows the next change or two, never a decade.
pub const MAX_TRANSITION_FORECAST: usize = 32;

/// One upcoming clock change in a zone: at `at_epoch`
/// the offset/abbreviation switch from the `*_before`
/// values to the `*_after` values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TzTransition {
    pub at_epoch: i64,
    pub offset_before_secs: i64,
    pub offset_after_secs: i64,
    pub abbreviation_before: String,
    pub abbreviation_after: String,
    pub is_dst_after: bool,
}

impl TzTransition {
    /// Signed clock shift: positive springs forward,
    /// negative falls back.
    pub fn shift_secs(&self) -> i64 {
        self.offset_after_secs
            .saturating_sub(self.offset_before_secs)
    }

    /// One-line summary for a clock/calendar UI, e.g.
    /// `clocks move forward 1h to EDT (UTC-04:00)`.
    pub fn summary(&self) -> String {
        let shift = self.shift_secs();
        let direction = if shift > 0 {
            "forward"
        } else if shift < 0 {
            "back"
        } else {
            "sideways"
        };
        format!(
            "clocks move {direction} {} to {} (UTC{})",
            format_shift(shift),
            self.abbreviation_after,
            format_utc_offset(self.offset_after_secs)
        )
    }
}

/// `+05:30` / `-04:00` style offset, seconds shown only
/// when nonzero (historical LMT offsets).
fn format_utc_offset(offset_secs: i64) -> String {
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.saturating_abs();
    if abs % 60 == 0 {
        format!("{sign}{:02}:{:02}", abs / 3600, (abs % 3600) / 60)
    } else {
        format!(
            "{sign}{:02}:{:02}:{:02}",
            abs / 3600,
            (abs % 3600) / 60,
            abs % 60
        )
    }
}

/// `1h`, `30m`, `1h30m`, `45s` style shift magnitude.
fn format_shift(shift_secs: i64) -> String {
    let abs = shift_secs.saturating_abs();
    let (h, m, s) = (abs / 3600, (abs % 3600) / 60, abs % 60);
    let mut out = String::new();
    if h > 0 {
        out.push_str(&format!("{h}h"));
    }
    if m > 0 {
        out.push_str(&format!("{m}m"));
    }
    if s > 0 || out.is_empty() {
        out.push_str(&format!("{s}s"));
    }
    out
}

impl TzDatabase {
    /// The next clock change strictly after `from_epoch`,
    /// if the zone ever changes again.
    pub fn next_transition(&self, from_epoch: i64) -> Option<TzTransition> {
        self.upcoming_transitions(from_epoch, 1).into_iter().next()
    }

    /// Upcoming clock changes strictly after `from_epoch`,
    /// soonest first, at most `count` (clamped to
    /// [`MAX_TRANSITION_FORECAST`]).
    ///
    /// Sources, in order: the transition table, then —
    /// past the last table entry — the POSIX footer rules
    /// generated year by year, exactly as
    /// [`TzDatabase::offset_at`] resolves them. A table
    /// entry that changes nothing visible (same offset,
    /// abbreviation, and DST flag) is not a clock change
    /// and is skipped. A fixed zone, or one whose footer
    /// is absent/malformed past its table, returns what
    /// the table has and no invented changes. Pure and
    /// bounded: the footer scan covers at most
    /// `count + 3` years.
    pub fn upcoming_transitions(&self, from_epoch: i64, count: usize) -> Vec<TzTransition> {
        let count = count.min(MAX_TRANSITION_FORECAST);
        if count == 0 {
            return Vec::new();
        }
        let mut instants: Vec<i64> = self
            .transitions
            .iter()
            .map(|&(at, _)| at)
            .filter(|&at| at > from_epoch)
            .collect();
        // Footer rules govern past the last table entry
        // (or for all times with no table). Generate the
        // rule instants for a bounded span of years past
        // whichever is later: `from_epoch` or the table.
        if let Some(footer) = &self.footer {
            if let Some(dst) = &footer.dst {
                let threshold = match self.transitions.last() {
                    Some(&(last_at, _)) => from_epoch.max(last_at),
                    None => from_epoch,
                };
                let (year, _, _) = civil_from_days(threshold.div_euclid(86_400));
                let years = i64::try_from(count).unwrap_or(0).saturating_add(3);
                for y in year.saturating_sub(1)..=year.saturating_add(years) {
                    for (rule, offset_before) in
                        [(&dst.start, footer.std_offset), (&dst.end, dst.offset)]
                    {
                        let at = rule_instant(y, rule, offset_before);
                        if at > threshold {
                            instants.push(at);
                        }
                    }
                }
            }
        }
        instants.sort_unstable();
        instants.dedup();
        let mut out: Vec<TzTransition> = Vec::new();
        for at in instants {
            if out.len() >= count {
                break;
            }
            // `at > from_epoch >= i64::MIN`, so `at - 1`
            // cannot underflow; saturating for safety.
            let before = self.resolve(at.saturating_sub(1));
            let after = self.resolve(at);
            if before.offset == after.offset
                && before.is_dst == after.is_dst
                && before.abbrev == after.abbrev
            {
                continue;
            }
            out.push(TzTransition {
                at_epoch: at,
                offset_before_secs: before.offset,
                offset_after_secs: after.offset,
                abbreviation_before: before.abbrev.to_string(),
                abbreviation_after: after.abbrev.to_string(),
                is_dst_after: after.is_dst,
            });
        }
        out
    }
}

#[cfg(test)]
mod transition_forecast_tests {
    use super::*;

    /// Minimal v1 tzfile builder: types + transitions, no
    /// footer (mirrors the world-clock fixture style).
    fn zone(types: &[(i32, u8, &'static str)], transitions: &[(i64, u8)]) -> TzDatabase {
        let mut pool: Vec<u8> = Vec::new();
        let mut offsets = Vec::new();
        for (_, _, abbrev) in types {
            offsets.push(pool.len() as u8);
            pool.extend_from_slice(abbrev.as_bytes());
            pool.push(0);
        }
        let mut b = Vec::new();
        b.extend_from_slice(b"TZif");
        b.push(0);
        b.extend_from_slice(&[0u8; 15]);
        for count in [
            0u32,
            0,
            0,
            transitions.len() as u32,
            types.len() as u32,
            pool.len() as u32,
        ] {
            b.extend_from_slice(&count.to_be_bytes());
        }
        for (at, _) in transitions {
            b.extend_from_slice(&(*at as i32).to_be_bytes());
        }
        for (_, idx) in transitions {
            b.push(*idx);
        }
        for (i, (offset, is_dst, _)) in types.iter().enumerate() {
            b.extend_from_slice(&offset.to_be_bytes());
            b.push(*is_dst);
            b.push(offsets[i]);
        }
        b.extend_from_slice(&pool);
        TzDatabase::parse(&b).unwrap()
    }

    // 2026-03-08T07:00Z spring forward, 2026-11-01T06:00Z back.
    const SPRING: i64 = 1_772_953_200;
    const FALL: i64 = 1_793_512_800;
    const JAN: i64 = 1_768_478_400;

    fn new_york() -> TzDatabase {
        zone(
            &[(-5 * 3600, 0, "EST"), (-4 * 3600, 1, "EDT")],
            &[(SPRING, 1), (FALL, 0)],
        )
    }

    #[test]
    fn forecast_reads_table_in_order() {
        let db = new_york();
        let next = db.next_transition(JAN).unwrap();
        assert_eq!(next.at_epoch, SPRING);
        assert_eq!(next.shift_secs(), 3600);
        assert!(next.is_dst_after);
        assert_eq!(next.abbreviation_before, "EST");
        assert_eq!(next.abbreviation_after, "EDT");
        assert_eq!(next.summary(), "clocks move forward 1h to EDT (UTC-04:00)");
        // Strictly after: at the spring instant the next
        // change is the fall one, shifting back.
        let both = db.upcoming_transitions(JAN, 10);
        assert_eq!(both.len(), 2, "no footer, nothing invented");
        assert_eq!(db.next_transition(SPRING).unwrap().at_epoch, FALL);
        assert_eq!(both[1].shift_secs(), -3600);
        assert_eq!(both[1].summary(), "clocks move back 1h to EST (UTC-05:00)");
        assert!(db.next_transition(FALL).is_none());
        assert!(db.upcoming_transitions(JAN, 0).is_empty());
    }

    #[test]
    fn forecast_skips_noop_and_fixed_zones() {
        // A transition into an identical type is not a
        // clock change.
        let db = zone(
            &[(-5 * 3600, 0, "EST"), (-5 * 3600, 0, "EST")],
            &[(SPRING, 1)],
        );
        assert!(db.next_transition(JAN).is_none());
        // Fixed-offset zone never changes.
        let db = zone(&[(9 * 3600, 0, "JST")], &[]);
        assert!(db.upcoming_transitions(JAN, 5).is_empty());
        // Abbreviation-only change still counts.
        let db = zone(&[(0, 0, "GMT"), (0, 0, "UTC")], &[(SPRING, 1)]);
        let next = db.next_transition(JAN).unwrap();
        assert_eq!(next.shift_secs(), 0);
        assert_eq!(next.abbreviation_after, "UTC");
    }

    #[test]
    fn forecast_follows_footer_past_table() {
        // v2 file: one table transition, then EST5EDT
        // footer rules govern. Built byte-by-byte like the
        // main fixture: v1 block, second header, 64-bit
        // block, footer.
        let types: [(i32, u8, &str); 2] = [(-5 * 3600, 0, "EST"), (-4 * 3600, 1, "EDT")];
        let build = |wide: bool| {
            let mut pool: Vec<u8> = Vec::new();
            let mut offsets = Vec::new();
            for (_, _, abbrev) in &types {
                offsets.push(pool.len() as u8);
                pool.extend_from_slice(abbrev.as_bytes());
                pool.push(0);
            }
            let mut b = Vec::new();
            b.extend_from_slice(b"TZif");
            b.push(b'2');
            b.extend_from_slice(&[0u8; 15]);
            for count in [0u32, 0, 0, 1, 2, pool.len() as u32] {
                b.extend_from_slice(&count.to_be_bytes());
            }
            if wide {
                b.extend_from_slice(&SPRING.to_be_bytes());
            } else {
                b.extend_from_slice(&(SPRING as i32).to_be_bytes());
            }
            b.push(1);
            for (i, (offset, is_dst, _)) in types.iter().enumerate() {
                b.extend_from_slice(&offset.to_be_bytes());
                b.push(*is_dst);
                b.push(offsets[i]);
            }
            b.extend_from_slice(&pool);
            b
        };
        let mut bytes = build(false);
        bytes.extend_from_slice(&build(true));
        bytes.extend_from_slice(b"\nEST5EDT,M3.2.0,M11.1.0\n");
        let db = TzDatabase::parse(&bytes).unwrap();
        // Past the table, footer years keep alternating:
        // fall 2026, spring 2027, fall 2027, ...
        let forecast = db.upcoming_transitions(SPRING, 4);
        assert_eq!(forecast.len(), 4);
        assert_eq!(forecast[0].at_epoch, FALL);
        assert_eq!(forecast[0].abbreviation_after, "EST");
        assert_eq!(forecast[1].abbreviation_after, "EDT");
        assert!(forecast[1].at_epoch > forecast[0].at_epoch);
        assert_eq!(forecast[2].abbreviation_after, "EST");
        // Every forecast instant agrees with offset_at.
        for t in &forecast {
            assert_eq!(db.offset_at(t.at_epoch), t.offset_after_secs);
            assert_eq!(db.offset_at(t.at_epoch - 1), t.offset_before_secs);
        }
        // Count clamps; hostile epochs never panic.
        assert_eq!(
            db.upcoming_transitions(JAN, usize::MAX).len(),
            MAX_TRANSITION_FORECAST
        );
        let _ = db.upcoming_transitions(i64::MAX - 1, 4);
        let _ = db.upcoming_transitions(i64::MIN, 4);
    }
}

#[cfg(test)]
mod world_clock_tests {
    use super::*;

    /// Minimal v1 tzfile: one fixed-offset type, no
    /// transitions.
    fn fixed_zone(offset_secs: i32, abbrev: &'static str) -> TzDatabase {
        let mut b = Vec::new();
        b.extend_from_slice(b"TZif");
        b.push(0);
        b.extend_from_slice(&[0u8; 15]);
        for count in [0u32, 0, 0, 0, 1, (abbrev.len() + 1) as u32] {
            b.extend_from_slice(&count.to_be_bytes());
        }
        b.extend_from_slice(&offset_secs.to_be_bytes());
        b.push(0); // not DST
        b.push(0); // abbreviation index
        b.extend_from_slice(abbrev.as_bytes());
        b.push(0);
        TzDatabase::parse(&b).unwrap()
    }

    // 2026-01-15T20:00:00Z.
    const EVENING_UTC: i64 = 1_768_507_200;

    #[test]
    fn world_clock_rows_day_shift_and_home_diff() {
        let home = fixed_zone(-5 * 3600, "EST");
        let london = fixed_zone(0, "GMT");
        let tokyo = fixed_zone(9 * 3600, "JST");
        let rows = world_clock(
            &[("Home", &home), ("London", &london), ("Tokyo", &tokyo)],
            EVENING_UTC,
            0,
        );
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].local_hhmm(), "15:00");
        assert_eq!(rows[0].day_shift, 0);
        assert_eq!(rows[0].diff_from_home_secs, 0);
        assert_eq!(rows[1].local_hhmm(), "20:00");
        assert_eq!(rows[1].diff_from_home_secs, 5 * 3600);
        // 20:00 UTC is 05:00 tomorrow in Tokyo.
        assert_eq!(rows[2].local_hhmm(), "05:00");
        assert_eq!(rows[2].day_shift, 1);
        assert_eq!(rows[2].abbreviation, "JST");
        // Early UTC is still yesterday at home.
        let rows = world_clock(&[("Home", &home)], EVENING_UTC - 18 * 3600, 99);
        assert_eq!(rows[0].local_hhmm(), "21:00");
        assert_eq!(rows[0].day_shift, -1);
    }

    #[test]
    fn world_clock_caps_and_cleans_labels() {
        let zone = fixed_zone(0, "GMT");
        let many: Vec<(&str, &TzDatabase)> = (0..100).map(|_| ("Z", &zone)).collect();
        assert_eq!(
            world_clock(&many, EVENING_UTC, 0).len(),
            MAX_WORLD_CLOCK_ZONES
        );
        assert!(world_clock(&[], EVENING_UTC, 0).is_empty());
        let long = "x".repeat(200);
        let rows = world_clock(
            &[("Bad\u{202e}\nLabel", &zone), ("", &zone), (&long, &zone)],
            i64::MAX,
            0,
        );
        assert_eq!(rows[0].label, "BadLabel");
        assert_eq!(rows[1].label, "Zone 2");
        assert_eq!(rows[2].label.chars().count(), MAX_ZONE_LABEL_CHARS);
    }

    #[test]
    fn common_hours_overlap_merges_slots() {
        let est = fixed_zone(-5 * 3600, "EST");
        let gmt = fixed_zone(0, "GMT");
        // From 2026-01-15T00:00Z, 9–17 in both EST and GMT
        // overlaps 14:00–17:00 UTC each day.
        let midnight = EVENING_UTC - 20 * 3600;
        let windows = common_hours(&[&est, &gmt], midnight, 48, 30, 9 * 60, 17 * 60);
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].start_epoch, midnight + 14 * 3600);
        assert_eq!(windows[0].end_epoch, midnight + 17 * 3600);
        assert_eq!(windows[0].duration_mins(), 180);
        assert_eq!(windows[1].start_epoch, midnight + 38 * 3600);
        // Tokyo added: no 9–17 overlap with EST+GMT.
        let tokyo = fixed_zone(9 * 3600, "JST");
        assert!(common_hours(&[&est, &gmt, &tokyo], midnight, 48, 30, 9 * 60, 17 * 60).is_empty());
        // One zone, full-day working hours: one merged window.
        let windows = common_hours(&[&gmt], midnight, 24, 60, 0, 1440);
        assert_eq!(windows.len(), 1);
        assert_eq!(windows[0].duration_mins(), 24 * 60);
    }

    #[test]
    fn common_hours_bounds_and_invalid_inputs() {
        let gmt = fixed_zone(0, "GMT");
        // Invalid ranges / zone counts guess nothing.
        assert!(common_hours(&[], 0, 24, 30, 540, 1020).is_empty());
        assert!(common_hours(&[&gmt], 0, 24, 30, 1020, 540).is_empty());
        assert!(common_hours(&[&gmt], 0, 24, 30, 540, 1441).is_empty());
        let many: Vec<&TzDatabase> = (0..=MAX_WORLD_CLOCK_ZONES).map(|_| &gmt).collect();
        assert!(common_hours(&many, 0, 24, 30, 540, 1020).is_empty());
        // Hostile horizon/slot/epoch values clamp, never panic
        // or scan unboundedly.
        let windows = common_hours(&[&gmt], i64::MAX - 3600, u32::MAX, 0, 0, 1440);
        assert!(windows.len() <= MAX_MEETING_WINDOWS);
        let windows = common_hours(&[&gmt], 0, 0, u32::MAX, 0, 1440);
        assert_eq!(windows.len(), 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Synthetic TZif fixture builder (byte-by-byte) ----

    struct Fixture {
        version: u8, // 0 = v1 NUL byte, else b'2'..b'4'
        transitions: Vec<(i64, u8)>,
        /// (gmtoff, is_dst, abbrev)
        types: Vec<(i32, u8, &'static str)>,
        leaps: Vec<(i64, i32)>,
        footer: Option<&'static str>,
        indicators: bool,
    }

    impl Fixture {
        fn new(version: u8) -> Fixture {
            Fixture {
                version,
                transitions: Vec::new(),
                types: vec![(-5 * 3600, 0, "EST"), (-4 * 3600, 1, "EDT")],
                leaps: Vec::new(),
                footer: None,
                indicators: false,
            }
        }

        fn header(&self, wide: bool) -> Vec<u8> {
            let mut pool_len = 0usize;
            for (_, _, abbrev) in &self.types {
                pool_len += abbrev.len() + 1;
            }
            let (timecnt, leapcnt) = if wide || self.version == 0 {
                (self.transitions.len(), self.leaps.len())
            } else {
                // The v1 block of a v2+ file only carries what fits
                // in 32 bits; the builder writes a truncated copy.
                (
                    self.transitions
                        .iter()
                        .filter(|(at, _)| i32::try_from(*at).is_ok())
                        .count(),
                    self.leaps.len(),
                )
            };
            let mut out = Vec::new();
            out.extend_from_slice(b"TZif");
            out.push(self.version);
            out.extend_from_slice(&[0u8; 15]);
            let indicator = if self.indicators {
                self.types.len() as u32
            } else {
                0
            };
            for count in [
                indicator,
                indicator,
                leapcnt as u32,
                timecnt as u32,
                self.types.len() as u32,
                pool_len as u32,
            ] {
                out.extend_from_slice(&count.to_be_bytes());
            }
            out
        }

        fn block(&self, wide: bool) -> Vec<u8> {
            let transitions: Vec<(i64, u8)> = if wide || self.version == 0 {
                self.transitions.clone()
            } else {
                self.transitions
                    .iter()
                    .copied()
                    .filter(|(at, _)| i32::try_from(*at).is_ok())
                    .collect()
            };
            let mut out = Vec::new();
            for (at, _) in &transitions {
                if wide {
                    out.extend_from_slice(&at.to_be_bytes());
                } else {
                    out.extend_from_slice(&(*at as i32).to_be_bytes());
                }
            }
            for (_, idx) in &transitions {
                out.push(*idx);
            }
            let mut pool: Vec<u8> = Vec::new();
            let mut offsets = Vec::new();
            for (_, _, abbrev) in &self.types {
                offsets.push(pool.len() as u8);
                pool.extend_from_slice(abbrev.as_bytes());
                pool.push(0);
            }
            for (i, (gmtoff, is_dst, _)) in self.types.iter().enumerate() {
                out.extend_from_slice(&gmtoff.to_be_bytes());
                out.push(*is_dst);
                out.push(offsets[i]);
            }
            out.extend_from_slice(&pool);
            for (at, correction) in &self.leaps {
                if wide {
                    out.extend_from_slice(&at.to_be_bytes());
                } else {
                    out.extend_from_slice(&(*at as i32).to_be_bytes());
                }
                out.extend_from_slice(&correction.to_be_bytes());
            }
            if self.indicators {
                out.extend(std::iter::repeat_n(0u8, self.types.len() * 2));
            }
            out
        }

        fn build(&self) -> Vec<u8> {
            let mut out = self.header(false);
            out.extend_from_slice(&self.block(false));
            if self.version != 0 {
                out.extend_from_slice(&self.header(true));
                out.extend_from_slice(&self.block(true));
                if let Some(footer) = self.footer {
                    out.push(b'\n');
                    out.extend_from_slice(footer.as_bytes());
                    out.push(b'\n');
                }
            }
            out
        }
    }

    // America/New_York-like: spring forward 2026-03-08 07:00 UTC,
    // fall back 2026-11-01 06:00 UTC.
    const SPRING_2026: i64 = 1_772_953_200; // 2026-03-08T07:00:00Z
    const FALL_2026: i64 = 1_793_512_800; // 2026-11-01T06:00:00Z
    const JAN_2026: i64 = 1_768_478_400; // 2026-01-15T12:00:00Z
    const JUL_2026: i64 = 1_784_116_800; // 2026-07-15T12:00:00Z

    fn new_york(version: u8) -> Fixture {
        let mut f = Fixture::new(version);
        f.transitions = vec![(SPRING_2026, 1), (FALL_2026, 0)];
        f
    }

    #[test]
    fn v1_transitions_and_before_first() {
        let db = TzDatabase::parse(&new_york(0).build()).unwrap();
        // Before the first transition: first non-DST type (EST).
        assert_eq!(db.offset_at(JAN_2026), -5 * 3600);
        assert!(!db.is_dst_at(JAN_2026));
        assert_eq!(db.abbreviation_at(JAN_2026), "EST");
        assert_eq!(db.offset_at(SPRING_2026 - 1), -5 * 3600);
        // At the transition instant the new type applies.
        assert_eq!(db.offset_at(SPRING_2026), -4 * 3600);
        assert!(db.is_dst_at(SPRING_2026));
        assert_eq!(db.abbreviation_at(JUL_2026), "EDT");
        assert_eq!(db.offset_at(FALL_2026 - 1), -4 * 3600);
        assert_eq!(db.offset_at(FALL_2026), -5 * 3600);
        // No footer in v1: last type forever.
        assert_eq!(db.offset_at(FALL_2026 + 10 * 365 * 86_400), -5 * 3600);
    }

    #[test]
    fn v2_uses_64_bit_block_and_footer_after_last() {
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT,M3.2.0,M11.1.0");
        f.leaps = vec![(1_483_228_800, 27)];
        f.indicators = true;
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.offset_at(JAN_2026), -5 * 3600);
        assert_eq!(db.abbreviation_at(JUL_2026), "EDT");
        // Footer years beyond the table: 2040 winter/summer.
        assert_eq!(db.offset_at(2_210_241_600), -5 * 3600); // 2040-01-15
        assert_eq!(db.abbreviation_at(2_210_241_600), "EST");
        assert_eq!(db.offset_at(2_225_966_400), -4 * 3600); // 2040-07-15
        assert!(db.is_dst_at(2_225_966_400));
        // Footer transition instants in 2027: spring forward the
        // second Sunday of March (Mar 14) 02:00 EST = 07:00 UTC;
        // fall back the first Sunday of November (Nov 7) 02:00
        // EDT = 06:00 UTC.
        let spring_2027 = SPRING_2026 + 371 * 86_400; // 2027-03-14T07:00Z
        assert_eq!(db.offset_at(spring_2027 - 1), -5 * 3600);
        assert_eq!(db.offset_at(spring_2027), -4 * 3600);
        let fall_2027 = FALL_2026 + 371 * 86_400; // 2027-11-07T06:00Z
        assert_eq!(db.offset_at(fall_2027 - 1), -4 * 3600);
        assert_eq!(db.offset_at(fall_2027), -5 * 3600);
    }

    #[test]
    fn v3_and_v4_accepted() {
        for version in [b'3', b'4'] {
            let mut f = new_york(version);
            f.footer = Some("EST5EDT,M3.2.0,M11.1.0");
            let db = TzDatabase::parse(&f.build()).unwrap();
            assert_eq!(db.offset_at(JUL_2026), -4 * 3600, "version {version}");
        }
    }

    #[test]
    fn before_first_skips_dst_types() {
        // Type table ordered DST-first (as some historical files
        // are): before-first must still pick the non-DST type.
        let mut f = Fixture::new(b'2');
        f.types = vec![(-4 * 3600, 1, "EDT"), (-5 * 3600, 0, "EST")];
        f.transitions = vec![(SPRING_2026, 0), (FALL_2026, 1)];
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.abbreviation_at(JAN_2026), "EST");
        assert_eq!(db.abbreviation_at(JUL_2026), "EDT");
    }

    #[test]
    fn before_first_all_dst_uses_first_type() {
        let mut f = Fixture::new(0);
        f.types = vec![(-4 * 3600, 1, "EDT")];
        f.transitions = vec![(SPRING_2026, 0)];
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.abbreviation_at(JAN_2026), "EDT");
        assert!(db.is_dst_at(JAN_2026));
    }

    #[test]
    fn southern_hemisphere_footer() {
        // New Zealand-like: NZST +12, NZDT +13 from the last
        // Sunday of September 02:00 to the first Sunday of April
        // 03:00. Table ends in 2026; footer governs after.
        let mut f = Fixture::new(b'2');
        f.types = vec![(12 * 3600, 0, "NZST"), (13 * 3600, 1, "NZDT")];
        f.transitions = vec![(1_768_478_400, 1)]; // some 2026 instant
        f.footer = Some("NZST-12NZDT,M9.5.0,M4.1.0/3");
        let db = TzDatabase::parse(&f.build()).unwrap();
        // DST ends 2026-04-05 03:00 NZDT = 2026-04-04T14:00Z.
        assert_eq!(db.offset_at(1_775_311_199), 13 * 3600);
        assert_eq!(db.offset_at(1_775_311_200), 12 * 3600);
        assert_eq!(db.abbreviation_at(1_775_311_200), "NZST");
        // DST starts 2026-09-27 02:00 NZST = 2026-09-26T14:00Z.
        assert_eq!(db.offset_at(1_790_431_199), 12 * 3600);
        assert_eq!(db.offset_at(1_790_431_200), 13 * 3600);
        assert!(db.is_dst_at(1_790_431_200));
        // Mid-summer (January) is DST; mid-winter (July) is not.
        assert_eq!(db.offset_at(1_797_336_000), 13 * 3600); // 2026-12-15
        assert_eq!(db.offset_at(JUL_2026), 12 * 3600);
    }

    #[test]
    fn footer_julian_and_day_of_year_rules() {
        // Jn: J60 is March 1 every year (Feb 29 never counted).
        // Start J60/2 (02:00 EST = 07:00Z), end J305/2 (Nov 1 in
        // a non-leap year, 02:00 EDT = 06:00Z).
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT,J60,J305");
        let db = TzDatabase::parse(&f.build()).unwrap();
        // 2027-03-01T07:00Z and 2027-11-01T06:00Z.
        let start_2027 = 1_803_884_400;
        assert_eq!(db.offset_at(start_2027 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2027), -4 * 3600);
        let end_2027 = 1_825_048_800;
        assert_eq!(db.offset_at(end_2027 - 1), -4 * 3600);
        assert_eq!(db.offset_at(end_2027), -5 * 3600);
        // In leap year 2028, J60 is still March 1 (366 days on,
        // since 2028-02-29 falls in between).
        let start_2028 = start_2027 + 366 * 86_400;
        assert_eq!(db.offset_at(start_2028 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2028), -4 * 3600);

        // n form: day 59 is Feb 29 in a leap year, Mar 1 otherwise.
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT,59,304");
        let db = TzDatabase::parse(&f.build()).unwrap();
        // 2027 (non-leap): day 59 = Mar 1, same instant as J60.
        assert_eq!(db.offset_at(start_2027 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2027), -4 * 3600);
        // 2028 (leap): day 59 = Feb 29, one day earlier.
        assert_eq!(db.offset_at(start_2028 - 86_400 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2028 - 86_400), -4 * 3600);
    }

    #[test]
    fn footer_rule_times_and_explicit_dst_offset() {
        // Explicit DST offset and rule times beyond/before the
        // day: start at 24:00 (midnight ending the rule day),
        // end at -1:00 (23:00 the day before).
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT4,M3.2.0/24,M11.1.0/-1");
        let db = TzDatabase::parse(&f.build()).unwrap();
        // 2027 start: Mar 14 24:00 EST = Mar 15 05:00Z.
        let start_2027 = SPRING_2026 + 371 * 86_400 + 22 * 3600;
        assert_eq!(db.offset_at(start_2027 - 1), -5 * 3600);
        assert_eq!(db.offset_at(start_2027), -4 * 3600);
        // 2027 end: Nov 7 -1:00 EDT = Nov 7 03:00Z... wall clock
        // Nov 6 23:00 EDT = Nov 7 03:00 UTC.
        let end_2027 = FALL_2026 + 371 * 86_400 - 3 * 3600;
        assert_eq!(db.offset_at(end_2027 - 1), -4 * 3600);
        assert_eq!(db.offset_at(end_2027), -5 * 3600);
    }

    #[test]
    fn footer_fixed_offset_and_quoted_abbrev() {
        // No transitions, fixed footer: governs every time.
        let mut f = Fixture::new(b'2');
        f.types = vec![(-3 * 3600, 0, "-03")];
        f.footer = Some("<-03>3");
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.offset_at(0), -3 * 3600);
        assert_eq!(db.offset_at(JUL_2026), -3 * 3600);
        assert!(!db.is_dst_at(JUL_2026));
        // Quoted form kept as-is, brackets included.
        assert_eq!(db.abbreviation_at(JUL_2026), "<-03>");

        // Minutes/seconds offsets, POSIX sign inverted:
        // IST-5:30 means +5:30 east.
        let mut f = Fixture::new(b'2');
        f.types = vec![(5 * 3600 + 1800, 0, "IST")];
        f.footer = Some("IST-5:30");
        let db = TzDatabase::parse(&f.build()).unwrap();
        assert_eq!(db.offset_at(JUL_2026), 5 * 3600 + 1800);
    }

    #[test]
    fn malformed_footer_falls_back_to_last_type() {
        for footer in [
            "EST5EDT",                    // DST abbrev, no rules
            "EST5EDT,M3.2.0",             // one rule only
            "EST5EDT,M13.2.0,M11.1.0",    // month out of range
            "EST5EDT,M3.2.0,M11.1.0junk", // trailing garbage
            "E5",                         // abbrev too short
            "EST25",                      // offset over 24h
            "EST5EDT,J366,J1",            // Julian day out of range
            "",                           // empty footer
        ] {
            let mut f = new_york(b'2');
            f.footer = Some(footer);
            let db = TzDatabase::parse(&f.build())
                .unwrap_or_else(|e| panic!("footer {footer:?} should not fail parse: {e}"));
            // Last table type (EST after fall 2026) forever.
            assert_eq!(
                db.offset_at(JUL_2026 + 365 * 86_400),
                -5 * 3600,
                "footer {footer:?}"
            );
        }
    }

    #[test]
    fn hostile_inputs_error_not_panic() {
        let good = new_york(b'2').build();
        // Empty and truncated at several points.
        for cut in [0, 3, 4, 20, 43, 44, 60, good.len() / 2, good.len() - 1] {
            assert!(
                TzDatabase::parse(&good[..cut]).is_err(),
                "truncation at {cut} must error"
            );
        }
        // Bad magic.
        let mut bad = good.clone();
        bad[0] = b'X';
        assert!(TzDatabase::parse(&bad).unwrap_err().contains("magic"));
        // Unsupported version.
        let mut bad = good.clone();
        bad[4] = b'9';
        assert!(TzDatabase::parse(&bad).unwrap_err().contains("version"));
        // Absurd counts in the first header.
        for (at, what) in [
            (32, "transition"),
            (36, "type"),
            (40, "abbreviation"),
            (28, "leap"),
        ] {
            let mut bad = good.clone();
            bad[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            let err = TzDatabase::parse(&bad).unwrap_err();
            assert!(err.contains(what), "count at {at}: {err}");
        }
        // Zero types.
        let mut bad = good.clone();
        bad[36..40].copy_from_slice(&0u32.to_be_bytes());
        assert!(TzDatabase::parse(&bad).unwrap_err().contains("zero"));
        // Indicator count neither zero nor typecnt.
        let mut bad = good.clone();
        bad[24..28].copy_from_slice(&7u32.to_be_bytes());
        assert!(TzDatabase::parse(&bad).unwrap_err().contains("indicator"));
        // Oversized input.
        let huge = vec![0u8; (MAX_TZIF_BYTES + 1) as usize];
        assert!(TzDatabase::parse(&huge).unwrap_err().contains("exceeds"));
    }

    #[test]
    fn hostile_block_contents_error_not_panic() {
        // Out-of-range transition type index (v1: after header +
        // 2 i32 transitions).
        let mut bytes = new_york(0).build();
        bytes[HEADER_LEN + 8] = 9;
        assert!(TzDatabase::parse(&bytes)
            .unwrap_err()
            .contains("type index"));
        // Non-monotonic transitions: swap the two v1 times.
        let mut f = new_york(0);
        f.transitions = vec![(FALL_2026, 0), (SPRING_2026, 1)];
        assert!(TzDatabase::parse(&f.build())
            .unwrap_err()
            .contains("strictly increasing"));
        // Equal transitions are also rejected.
        let mut f = new_york(0);
        f.transitions = vec![(SPRING_2026, 1), (SPRING_2026, 0)];
        assert!(TzDatabase::parse(&f.build()).is_err());
        // Abbreviation index out of bounds (first type record:
        // header + transitions + indices, gmtoff 4 + isdst 1).
        let mut bytes = new_york(0).build();
        bytes[HEADER_LEN + 8 + 2 + 5] = 200;
        assert!(TzDatabase::parse(&bytes)
            .unwrap_err()
            .contains("abbreviation index"));
        // Invalid UTF-8 abbreviation.
        let mut bytes = new_york(0).build();
        let pool_at = HEADER_LEN + 8 + 2 + 12;
        bytes[pool_at] = 0xFF;
        assert!(TzDatabase::parse(&bytes).unwrap_err().contains("UTF-8"));
        // Abbreviation with no NUL in the pool.
        let mut bytes = new_york(0).build();
        for b in &mut bytes[pool_at..pool_at + 8] {
            *b = b'A';
        }
        assert!(TzDatabase::parse(&bytes)
            .unwrap_err()
            .contains("NUL-terminated"));
        // Bad DST flag.
        let mut bytes = new_york(0).build();
        bytes[HEADER_LEN + 8 + 2 + 4] = 2;
        assert!(TzDatabase::parse(&bytes).unwrap_err().contains("DST flag"));
        // Absurd gmtoff.
        let mut f = new_york(0);
        f.types[0].0 = i32::MAX;
        assert!(TzDatabase::parse(&f.build())
            .unwrap_err()
            .contains("24 hours"));
        // Trailing bytes after a v1 block.
        let mut bytes = new_york(0).build();
        bytes.push(0);
        assert!(TzDatabase::parse(&bytes).unwrap_err().contains("trailing"));
        // Second header magic/version mismatch.
        let mut f = new_york(b'2');
        f.footer = Some("EST5");
        let mut bytes = f.build();
        let second = HEADER_LEN + f.block(false).len();
        bytes[second] = b'X';
        assert!(TzDatabase::parse(&bytes).unwrap_err().contains("magic"));
        let mut bytes = f.build();
        bytes[second + 4] = b'3';
        assert!(TzDatabase::parse(&bytes)
            .unwrap_err()
            .contains("does not match"));
    }

    #[test]
    fn extreme_epochs_do_not_panic() {
        let mut f = new_york(b'2');
        f.footer = Some("EST5EDT,M3.2.0,M11.1.0");
        let db = TzDatabase::parse(&f.build()).unwrap();
        for epoch in [i64::MIN, i64::MIN + 1, -1, 0, i64::MAX - 1, i64::MAX] {
            let offset = db.offset_at(epoch);
            assert!(offset == -5 * 3600 || offset == -4 * 3600, "{epoch}");
            let _ = db.is_dst_at(epoch);
            let _ = db.abbreviation_at(epoch);
        }
    }

    #[test]
    fn civil_conversions_round_trip() {
        for (y, m, d) in [
            (1970, 1, 1),
            (1969, 12, 31),
            (2000, 2, 29),
            (1900, 3, 1),
            (2026, 3, 8),
            (1582, 10, 15),
            (1, 1, 1),
            (-400, 2, 29),
        ] {
            let days = days_from_civil(y, m, d);
            assert_eq!(civil_from_days(days), (y, m, d), "{y}-{m}-{d}");
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(weekday_of(0), 4); // Thursday
                                      // 2026-03-08 is a Sunday.
        assert_eq!(weekday_of(days_from_civil(2026, 3, 8)), 0);
    }

    #[test]
    fn load_refusals_and_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-tzdb-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cleanup = |dir: &Path| {
            let _ = std::fs::remove_dir_all(dir);
        };

        // Missing file.
        assert!(TzDatabase::load(&dir.join("nope")).is_err());
        // Directory.
        assert!(TzDatabase::load(&dir)
            .unwrap_err()
            .contains("not a regular file"));
        // Regular file round-trips.
        let zone = dir.join("New_York");
        std::fs::write(&zone, new_york(b'2').build()).unwrap();
        let db = TzDatabase::load(&zone).unwrap();
        assert_eq!(db.offset_at(JUL_2026), -4 * 3600);
        // Symlink refused even though the target is a valid zone.
        #[cfg(unix)]
        {
            let link = dir.join("localtime");
            std::os::unix::fs::symlink(&zone, &link).unwrap();
            assert!(TzDatabase::load(&link).unwrap_err().contains("symlink"));
        }
        // Oversized regular file refused whole.
        let big = dir.join("big");
        std::fs::write(&big, vec![0u8; (MAX_TZIF_BYTES + 1) as usize]).unwrap();
        assert!(TzDatabase::load(&big).unwrap_err().contains("exceeds"));
        // Garbage regular file: named parse error with the path.
        let junk = dir.join("junk");
        std::fs::write(&junk, b"not a tzfile at all, honestly").unwrap();
        assert!(TzDatabase::load(&junk).unwrap_err().contains("junk"));
        cleanup(&dir);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    fn v1_with_pool(pool: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 44];
        b[0..4].copy_from_slice(b"TZif");
        // typecnt = 1 at offset 36, charcnt at offset 40; all else zero.
        b[39] = 1;
        b[40..44].copy_from_slice(&(pool.len() as u32).to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // offset 0, not DST, abbrev index 0
        b.extend_from_slice(pool);
        b
    }

    #[test]
    fn proof13_tzif_abbreviation_cannot_be_empty_or_carry_spoof_chars() {
        assert!(
            TzDatabase::parse(&v1_with_pool(b"\0")).is_err(),
            "empty abbreviation accepted"
        );
        let spoof = "E\u{202e}ST\0".as_bytes();
        assert!(
            TzDatabase::parse(&v1_with_pool(spoof)).is_err(),
            "bidi abbreviation accepted"
        );
        assert!(
            TzDatabase::parse(&v1_with_pool(b"E\x01ST\0")).is_err(),
            "control abbreviation accepted"
        );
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
    fn load_row_bounds_hostile_path() {
        let row = TzDatabase::load(&hostile_path()).unwrap_err();
        assert_bounded_row(&row);
        let row = TzDatabase::load(Path::new("/tmp")).unwrap_err();
        assert!(row.contains("\"/tmp\""), "{row}");
    }
}

// ------------------------------------------------- local-time + year digest
//
// Two more pure planners over a parsed zone. The local
// wall-time resolver classifies a typed local time as
// unique, ambiguous (fall-back repeats it), or nonexistent
// (spring-forward skips it) before a calendar/alarm surface
// commits to an instant; the year digest summarises one
// calendar year of clock changes for a clock settings
// surface. Both are bounded: candidate offsets come from a
// capped type scan, the forecast cap bounds transitions,
// and abbreviations are capped before they leave.

/// Most type records scanned for candidate offsets when
/// resolving a local wall time (real zones: under a dozen).
pub const MAX_LOCAL_TIME_CANDIDATE_TYPES: usize = 128;
/// Most candidate instants one resolution returns.
pub const MAX_LOCAL_TIME_CANDIDATES: usize = 4;
/// Years a year digest accepts, inclusive.
pub const MIN_ZONE_DIGEST_YEAR: i64 = 1970;
pub const MAX_ZONE_DIGEST_YEAR: i64 = 2200;
/// Most distinct abbreviations a year digest lists.
pub const MAX_ZONE_DIGEST_ABBREVIATIONS: usize = 8;

/// How a local wall time maps to real instants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalTimeKind {
    /// Exactly one instant has this wall time.
    Unique,
    /// The wall time repeats (clocks fell back).
    Ambiguous,
    /// The wall time never occurs (clocks sprang forward),
    /// or no candidate offset could prove it occurs.
    Gap,
}

impl LocalTimeKind {
    pub fn id(self) -> &'static str {
        match self {
            LocalTimeKind::Unique => "unique",
            LocalTimeKind::Ambiguous => "ambiguous",
            LocalTimeKind::Gap => "gap",
        }
    }
}

/// One instant a wall time may mean.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalTimeCandidate {
    pub epoch_secs: i64,
    pub offset_secs: i64,
    pub is_dst: bool,
    /// Abbreviation in effect, capped; from the zone file.
    pub abbreviation: String,
}

/// Classification of one local wall time. `wall_epoch_secs`
/// is the wall time expressed as if it were UTC epoch
/// seconds (the usual naive-local encoding). Candidates
/// are soonest first; a `Gap` names the spring-forward
/// transition that skips the wall time when one is found
/// nearby, so the UI can offer the first valid time after
/// it instead of silently shifting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalTimeResolution {
    pub kind: LocalTimeKind,
    pub wall_epoch_secs: i64,
    pub candidates: Vec<LocalTimeCandidate>,
    pub gap_transition_epoch: Option<i64>,
    /// A cap was hit (type scan or candidate list), so a
    /// `Gap` verdict is "unproven", not proven nonexistent.
    pub truncated: bool,
}

impl LocalTimeResolution {
    pub fn summary(&self) -> String {
        format!(
            "local time {}: {} candidate instant(s){}",
            self.kind.id(),
            self.candidates.len(),
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

impl TzDatabase {
    /// Resolve a local wall time to the instant(s) it can
    /// mean in this zone. Every offset the zone can take
    /// (type table, capped, plus footer standard/DST) is
    /// tried and verified against `offset_at`, so a
    /// candidate is only returned when it truly displays
    /// as the requested wall time. Pure and bounded.
    pub fn resolve_local_wall_time(&self, wall_epoch_secs: i64) -> LocalTimeResolution {
        let mut offsets: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
        let mut truncated = self.types.len() > MAX_LOCAL_TIME_CANDIDATE_TYPES;
        for ty in self.types.iter().take(MAX_LOCAL_TIME_CANDIDATE_TYPES) {
            offsets.insert(ty.offset);
        }
        if let Some(footer) = &self.footer {
            offsets.insert(footer.std_offset);
            if let Some(dst) = &footer.dst {
                offsets.insert(dst.offset);
            }
        }
        let mut candidates: Vec<LocalTimeCandidate> = Vec::new();
        for offset in offsets {
            let Some(epoch_secs) = wall_epoch_secs.checked_sub(offset) else {
                continue;
            };
            if self.offset_at(epoch_secs) != offset {
                continue;
            }
            if candidates.iter().any(|c| c.epoch_secs == epoch_secs) {
                continue;
            }
            if candidates.len() >= MAX_LOCAL_TIME_CANDIDATES {
                truncated = true;
                continue;
            }
            candidates.push(LocalTimeCandidate {
                epoch_secs,
                offset_secs: offset,
                is_dst: self.is_dst_at(epoch_secs),
                abbreviation: self.abbreviation_at(epoch_secs).chars().take(16).collect(),
            });
        }
        candidates.sort_by_key(|c| c.epoch_secs);
        let kind = match candidates.len() {
            0 => LocalTimeKind::Gap,
            1 => LocalTimeKind::Unique,
            _ => LocalTimeKind::Ambiguous,
        };
        // For a gap, name the nearby spring-forward that
        // skips this wall time when the forecast finds one:
        // wall times in [at+before, at+after) never occur.
        let gap_transition_epoch = if kind == LocalTimeKind::Gap {
            self.upcoming_transitions(wall_epoch_secs.saturating_sub(2 * 86_400), 4)
                .into_iter()
                .find(|t| {
                    t.shift_secs() > 0
                        && wall_epoch_secs >= t.at_epoch.saturating_add(t.offset_before_secs)
                        && wall_epoch_secs < t.at_epoch.saturating_add(t.offset_after_secs)
                })
                .map(|t| t.at_epoch)
        } else {
            None
        };
        LocalTimeResolution {
            kind,
            wall_epoch_secs,
            candidates,
            gap_transition_epoch,
            truncated,
        }
    }

    /// Summarise this zone's clock behaviour over one
    /// calendar year (UTC year bounds): how many changes,
    /// which way, how long DST/standard time lasted, and
    /// the offset range. `None` outside
    /// `MIN_ZONE_DIGEST_YEAR..=MAX_ZONE_DIGEST_YEAR`.
    /// Transitions come from the capped forecast, so a
    /// forged zone with more changes than the forecast
    /// cap reports `truncated` and its durations cover
    /// only the segments the forecast proved.
    pub fn zone_year_digest(&self, year: i64) -> Option<ZoneYearDigest> {
        if !(MIN_ZONE_DIGEST_YEAR..=MAX_ZONE_DIGEST_YEAR).contains(&year) {
            return None;
        }
        let start = days_from_civil(year, 1, 1).saturating_mul(86_400);
        let end = days_from_civil(year + 1, 1, 1).saturating_mul(86_400);
        let forecast = self.upcoming_transitions(start.saturating_sub(1), MAX_TRANSITION_FORECAST);
        let truncated = forecast.len() >= MAX_TRANSITION_FORECAST
            && forecast
                .last()
                .is_some_and(|t| t.at_epoch < end.saturating_sub(86_400));
        let transitions: Vec<&TzTransition> = forecast
            .iter()
            .filter(|t| t.at_epoch >= start && t.at_epoch < end)
            .collect();

        let mut digest = ZoneYearDigest {
            year,
            transition_count: transitions.len(),
            spring_forward_count: 0,
            fall_back_count: 0,
            net_shift_secs: 0,
            dst_secs: 0,
            standard_secs: 0,
            min_offset_secs: i64::MAX,
            max_offset_secs: i64::MIN,
            distinct_offsets: 0,
            abbreviations: Vec::new(),
            truncated,
        };
        for t in &transitions {
            match t.shift_secs().cmp(&0) {
                std::cmp::Ordering::Greater => digest.spring_forward_count += 1,
                std::cmp::Ordering::Less => digest.fall_back_count += 1,
                std::cmp::Ordering::Equal => {}
            }
            digest.net_shift_secs = digest.net_shift_secs.saturating_add(t.shift_secs());
        }

        // Walk segments between proven boundaries; each
        // segment's offset/DST state is sampled at its
        // first instant, exactly as `offset_at` resolves.
        let mut boundaries: Vec<i64> = Vec::with_capacity(transitions.len() + 2);
        boundaries.push(start);
        boundaries.extend(transitions.iter().map(|t| t.at_epoch));
        boundaries.push(end);
        let mut seen_offsets: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
        for pair in boundaries.windows(2) {
            let (seg_start, seg_end) = (pair[0], pair[1]);
            if seg_end <= seg_start {
                continue;
            }
            let offset = self.offset_at(seg_start);
            seen_offsets.insert(offset);
            digest.min_offset_secs = digest.min_offset_secs.min(offset);
            digest.max_offset_secs = digest.max_offset_secs.max(offset);
            let duration = seg_end.saturating_sub(seg_start);
            if self.is_dst_at(seg_start) {
                digest.dst_secs = digest.dst_secs.saturating_add(duration);
            } else {
                digest.standard_secs = digest.standard_secs.saturating_add(duration);
            }
            let abbrev: String = self.abbreviation_at(seg_start).chars().take(16).collect();
            if !abbrev.is_empty()
                && digest.abbreviations.len() < MAX_ZONE_DIGEST_ABBREVIATIONS
                && !digest.abbreviations.contains(&abbrev)
            {
                digest.abbreviations.push(abbrev);
            }
        }
        digest.distinct_offsets = seen_offsets.len();
        if digest.min_offset_secs == i64::MAX {
            // No segment walked (cannot happen for a valid
            // year); report the start offset honestly.
            let offset = self.offset_at(start);
            digest.min_offset_secs = offset;
            digest.max_offset_secs = offset;
            digest.distinct_offsets = 1;
        }
        Some(digest)
    }
}

/// One calendar year of a zone's clock behaviour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneYearDigest {
    pub year: i64,
    pub transition_count: usize,
    pub spring_forward_count: usize,
    pub fall_back_count: usize,
    /// Sum of signed shifts; 0 for a normal DST year.
    pub net_shift_secs: i64,
    pub dst_secs: i64,
    pub standard_secs: i64,
    pub min_offset_secs: i64,
    pub max_offset_secs: i64,
    pub distinct_offsets: usize,
    /// Distinct abbreviations seen, capped, in first-seen
    /// order.
    pub abbreviations: Vec<String>,
    pub truncated: bool,
}

impl ZoneYearDigest {
    pub fn summary(&self) -> String {
        format!(
            "zone year {}: {} clock change(s) ({} forward, {} back), \
             {} day(s) on DST{}",
            self.year,
            self.transition_count,
            self.spring_forward_count,
            self.fall_back_count,
            self.dst_secs / 86_400,
            if self.truncated { ", truncated" } else { "" }
        )
    }
}

#[cfg(test)]
mod local_time_year_digest_tests {
    use super::*;

    /// Minimal v1 tzfile builder, mirroring the forecast
    /// fixture style: types + transitions, no footer.
    fn zone(types: &[(i32, u8, &'static str)], transitions: &[(i64, u8)]) -> TzDatabase {
        let mut pool: Vec<u8> = Vec::new();
        let mut offsets = Vec::new();
        for (_, _, abbrev) in types {
            offsets.push(pool.len() as u8);
            pool.extend_from_slice(abbrev.as_bytes());
            pool.push(0);
        }
        let mut b = Vec::new();
        b.extend_from_slice(b"TZif");
        b.push(0);
        b.extend_from_slice(&[0u8; 15]);
        for count in [
            0u32,
            0,
            0,
            transitions.len() as u32,
            types.len() as u32,
            pool.len() as u32,
        ] {
            b.extend_from_slice(&count.to_be_bytes());
        }
        for (at, _) in transitions {
            b.extend_from_slice(&(*at as i32).to_be_bytes());
        }
        for (_, idx) in transitions {
            b.push(*idx);
        }
        for (i, (offset, is_dst, _)) in types.iter().enumerate() {
            b.extend_from_slice(&offset.to_be_bytes());
            b.push(*is_dst);
            b.push(offsets[i]);
        }
        b.extend_from_slice(&pool);
        TzDatabase::parse(&b).unwrap()
    }

    // 2026-03-08T07:00Z spring forward, 2026-11-01T06:00Z
    // fall back, and a January instant, as in the forecast
    // tests.
    const SPRING: i64 = 1_772_953_200;
    const FALL: i64 = 1_793_512_800;
    const JAN: i64 = 1_768_478_400;
    const EST: i64 = -5 * 3600;
    const EDT: i64 = -4 * 3600;

    fn new_york() -> TzDatabase {
        zone(
            &[(EST as i32, 0, "EST"), (EDT as i32, 1, "EDT")],
            &[(SPRING, 1), (FALL, 0)],
        )
    }

    #[test]
    fn local_wall_time_unique_ambiguous_and_gap() {
        let db = new_york();
        // Winter wall time occurs once, at the EST instant.
        let unique = db.resolve_local_wall_time(JAN + EST);
        assert_eq!(unique.kind, LocalTimeKind::Unique);
        assert_eq!(unique.candidates.len(), 1);
        assert_eq!(unique.candidates[0].epoch_secs, JAN);
        assert_eq!(unique.candidates[0].abbreviation, "EST");
        assert!(!unique.candidates[0].is_dst);
        // 01:30 on fall-back day occurs twice, EDT then EST.
        let wall_ambiguous = FALL - 1800 + EDT;
        let ambiguous = db.resolve_local_wall_time(wall_ambiguous);
        assert_eq!(ambiguous.kind, LocalTimeKind::Ambiguous);
        assert_eq!(
            ambiguous
                .candidates
                .iter()
                .map(|c| c.epoch_secs)
                .collect::<Vec<_>>(),
            vec![FALL - 1800, FALL + 1800]
        );
        assert!(ambiguous.candidates[0].is_dst);
        assert!(!ambiguous.candidates[1].is_dst);
        // 02:30 on spring-forward day never occurs.
        let wall_gap = SPRING + EST + 1800;
        let gap = db.resolve_local_wall_time(wall_gap);
        assert_eq!(gap.kind, LocalTimeKind::Gap);
        assert!(gap.candidates.is_empty());
        assert_eq!(gap.gap_transition_epoch, Some(SPRING));
        assert!(gap.summary().contains("gap"));
    }

    #[test]
    fn local_wall_time_fixed_zone_and_extremes() {
        let db = zone(&[(5 * 3600 + 1800, 0, "IST")], &[]);
        let resolved = db.resolve_local_wall_time(JAN);
        assert_eq!(resolved.kind, LocalTimeKind::Unique);
        assert_eq!(resolved.candidates[0].epoch_secs, JAN - 19_800);
        assert_eq!(resolved.candidates[0].offset_secs, 19_800);
        // Extreme wall times never panic or wrap.
        for wall in [i64::MIN, i64::MAX] {
            let r = db.resolve_local_wall_time(wall);
            assert!(r.candidates.len() <= MAX_LOCAL_TIME_CANDIDATES);
        }
    }

    #[test]
    fn zone_year_digest_counts_dst_year() {
        let db = new_york();
        let digest = db.zone_year_digest(2026).unwrap();
        assert_eq!(digest.transition_count, 2);
        assert_eq!(
            (digest.spring_forward_count, digest.fall_back_count),
            (1, 1)
        );
        assert_eq!(digest.net_shift_secs, 0);
        assert_eq!((digest.min_offset_secs, digest.max_offset_secs), (EST, EDT));
        assert_eq!(digest.distinct_offsets, 2);
        assert_eq!(digest.abbreviations, vec!["EST", "EDT"]);
        // DST runs spring to fall; the year is fully split.
        assert_eq!(digest.dst_secs, FALL - SPRING);
        assert_eq!(digest.dst_secs + digest.standard_secs, 365 * 86_400);
        assert!(!digest.truncated);
        assert!(digest.summary().contains("2 clock change(s)"));
        // A year with no table transitions is all standard.
        let quiet = db.zone_year_digest(2027).unwrap();
        assert_eq!(quiet.transition_count, 0);
        assert_eq!(quiet.dst_secs, 0);
    }

    #[test]
    fn zone_year_digest_bounds_and_fixed_zone() {
        let db = zone(&[(3600, 0, "CET")], &[]);
        assert!(db.zone_year_digest(MIN_ZONE_DIGEST_YEAR - 1).is_none());
        assert!(db.zone_year_digest(MAX_ZONE_DIGEST_YEAR + 1).is_none());
        assert!(db.zone_year_digest(i64::MIN).is_none());
        let digest = db.zone_year_digest(2024).unwrap(); // leap year
        assert_eq!(digest.transition_count, 0);
        assert_eq!(digest.standard_secs, 366 * 86_400);
        assert_eq!(digest.distinct_offsets, 1);
        assert_eq!(digest.abbreviations, vec!["CET"]);
    }
}
