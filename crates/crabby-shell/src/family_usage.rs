//! Per-child daily screen-time usage accounting for Family.
//!
//! `settings_applet_consumers::family_decision` takes a
//! backend-supplied `used_mins`; this module is that backend
//! half. `family_launch_decision_now` is the app-identity
//! counterpart: it threads the exact app being launched into
//! `family_launch_decision`, so a non-empty allowed-apps list
//! is actually consulted (and corrupt family state stays
//! distinguishable from bedtime). It persists one total per child per calendar date in
//! `<settings dir>/applets/family-usage.txt` (beside the applet
//! state files, guarded the same way: bounded regular-file
//! read, symlinked parent/target refusal, atomic 0600 write)
//! and offers `record_usage` / `used_minutes` plus
//! `family_decision_now`, which feeds the tracked total into
//! `family_decision`.
//!
//! File format, one entry per line, sorted by child then date:
//!
//! ```text
//! child<TAB>YYYY-MM-DD<TAB>used_mins
//! ```
//!
//! Parsing is strict: a malformed line, an invalid child name
//! or date, a non-decimal or overflowing minute count, a
//! duplicate child/date pair, or an oversize file is corrupt
//! state and every entry point returns `Err` for it. Corrupt
//! state is never read as zero usage (that would silently
//! grant a fresh day) and `record_usage` never overwrites it
//! (that would destroy the evidence and reset the totals);
//! repairing or removing the file is a deliberate human act.
//! A missing file or missing entry honestly reads as zero.
//!
//! Dates are supplied by the caller as strict `YYYY-MM-DD`
//! strings (real calendar dates, leap years included); this
//! module never reads a clock, so "today" is whatever the
//! caller's local date says it is. Recording prunes entries
//! older than the [`RETENTION_DAYS`]-day window ending on the
//! recorded date; future-dated entries are kept.
//!
//! Honest limits: this is accounting only. Nothing here
//! observes a live session, proves the child is the one at
//! the keyboard, or enforces anything at login/lock — a
//! caller must tick `record_usage` while a session is active
//! (minutes between ticks, and minutes before a crash, are
//! simply not counted) and must act on `family_decision_now`;
//! that session watcher and the login/lock enforcement are
//! still owed. The state file is owner-only (0600) but not
//! tamper-proof against the account that owns it: a child
//! running as that account could edit or delete it, which
//! only a privileged helper could prevent. Read-modify-write
//! takes no lock, so concurrent recorders can lose an
//! increment; a single session watcher is assumed.

use std::io;
use std::path::{Path, PathBuf};

use crate::settings_applet_backends::{read_bounded_regular, write_atomic_0600, BackendRoots};
use crate::settings_applet_consumers::{
    family_decision, family_launch_decision, FamilyDecision, FamilyLaunchDecision,
};
use crate::settings_family;

/// Days of history kept, counting the recorded date itself:
/// recording prunes entries 31 or more days older than the
/// date being recorded.
pub const RETENTION_DAYS: i64 = 31;

/// Hard cap on stored entries. Retention bounds the dates and
/// the family model bounds the children, so a valid file is
/// far smaller; anything past this is corrupt or hostile.
const MAX_ENTRIES: usize = 1024;

pub fn usage_file(roots: &BackendRoots) -> PathBuf {
    roots.state_dir.join("family-usage.txt")
}

fn invalid_input(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

/// Child identity is case-insensitive, matching the family
/// model's child lookup and duplicate check: "Kid" and "kid"
/// are the same child, never two usage totals.
fn same_child(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn invalid_data(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Mirror of the family model's child-name rules, so a name
/// recorded here can always match a profile: non-empty, at
/// most `MAX_NAME_LEN` bytes, no control characters (tab and
/// newline included, which also keeps the line format safe),
/// no `=`/`:` (the model serialization's separators), and no
/// leading or trailing space.
fn validate_child(child: &str) -> io::Result<()> {
    let ok = !child.is_empty()
        && child.len() <= settings_family::MAX_NAME_LEN
        && child.chars().all(|c| {
            !c.is_control()
                && !settings_family::is_format_spoof(c)
                && !matches!(c, '\u{2028}' | '\u{2029}')
                && c != '='
                && c != ':'
        })
        && !child.starts_with(' ')
        && !child.ends_with(' ');
    if ok {
        Ok(())
    } else {
        Err(invalid_input(format!(
            "invalid child name: {child:?}",
            child = crate::core::bounded_echo(&child)
        )))
    }
}

fn is_leap_year(year: i64) -> bool {
    foundation::time::days_in_month(year, 2) == 29
}

/// Strict `YYYY-MM-DD` to a day count (days since 1970-01-01,
/// proleptic Gregorian), or `None` for anything that is not a
/// real calendar date in years 0001..=9999.
fn parse_date(date: &str) -> Option<i64> {
    let b = date.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<i64> {
        let mut n: i64 = 0;
        for &c in &b[range] {
            if !c.is_ascii_digit() {
                return None;
            }
            n = n * 10 + i64::from(c - b'0');
        }
        Some(n)
    };
    let year = digits(0..4)?;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    if year == 0 || !(1..=12).contains(&month) {
        return None;
    }
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap_year(year) => 29,
        _ => 28,
    };
    if day == 0 || day > month_days {
        return None;
    }
    // Days-from-civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn validate_date(date: &str) -> io::Result<i64> {
    parse_date(date).ok_or_else(|| {
        invalid_input(format!(
            "invalid date: {date:?} (YYYY-MM-DD)",
            date = crate::core::bounded_echo(&date)
        ))
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    child: String,
    date: String,
    days: i64,
    used_mins: u32,
}

/// Refuse when any existing component of `dir` is a symlink,
/// not a directory, or a `..`, mirroring the guarded write in
/// `settings_applet_backends` so reads cannot be redirected
/// through a planted link either. Missing components are fine.
fn refuse_symlinked_parent(dir: &Path) -> io::Result<()> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        if comp == std::path::Component::ParentDir {
            return Err(io::Error::other(format!(
                "{:?} contains a parent-directory component; refusing",
                crate::core::bounded_path_echo(&dir)
            )));
        }
        cur.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cur) {
            Ok(md) => {
                if md.file_type().is_symlink() {
                    return Err(io::Error::other(format!(
                        "{:?} is a symlink; refusing",
                        crate::core::bounded_path_echo(&cur)
                    )));
                }
                if !md.is_dir() {
                    return Err(io::Error::other(format!(
                        "{:?} is not a directory; refusing",
                        crate::core::bounded_path_echo(&cur)
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(io::Error::other(format!(
                    "could not stat {:?}: {e}",
                    crate::core::bounded_path_echo(&cur)
                )))
            }
        }
    }
    Ok(())
}

/// Load and strictly parse the usage state. A missing file is
/// empty state; anything present but malformed, oversize,
/// non-regular, or behind a symlink is an error, never a
/// silent zero.
fn load_entries(roots: &BackendRoots) -> io::Result<Vec<Entry>> {
    refuse_symlinked_parent(&roots.state_dir)?;
    let path = usage_file(roots);
    let Some(text) = read_bounded_regular(&path).map_err(io::Error::other)? else {
        return Ok(Vec::new());
    };
    let mut entries: Vec<Entry> = Vec::new();
    for line in text.lines() {
        let corrupt = |why: &str| {
            invalid_data(format!(
                "{:?} is corrupt ({why}); refusing to guess usage",
                crate::core::bounded_path_echo(&path)
            ))
        };
        let mut fields = line.split('\t');
        let (Some(child), Some(date), Some(mins), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(corrupt("line is not child<TAB>date<TAB>used_mins"));
        };
        validate_child(child).map_err(|_| corrupt("invalid child name"))?;
        let days = parse_date(date).ok_or_else(|| corrupt("invalid date"))?;
        // Canonical decimal only (proof36): a leading-zero
        // spelling is not what the writer emits.
        if mins.is_empty()
            || !mins.bytes().all(|c| c.is_ascii_digit())
            || (mins.len() > 1 && mins.starts_with('0'))
        {
            return Err(corrupt("used_mins is not a decimal count"));
        }
        let used_mins: u32 = mins.parse().map_err(|_| corrupt("used_mins overflows"))?;
        if entries
            .iter()
            .any(|e: &Entry| same_child(&e.child, child) && e.date == date)
        {
            return Err(corrupt("duplicate child/date entry"));
        }
        entries.push(Entry {
            child: child.to_string(),
            date: date.to_string(),
            days,
            used_mins,
        });
        if entries.len() > MAX_ENTRIES {
            return Err(corrupt("too many entries"));
        }
    }
    Ok(entries)
}

fn store_entries(roots: &BackendRoots, entries: &[Entry]) -> io::Result<()> {
    let mut sorted: Vec<&Entry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.child.cmp(&b.child).then_with(|| a.date.cmp(&b.date)));
    let mut out = String::new();
    for e in sorted {
        out.push_str(&format!("{}\t{}\t{}\n", e.child, e.date, e.used_mins));
    }
    write_atomic_0600(&usage_file(roots), &out).map_err(io::Error::other)
}

/// Add `add_mins` to `child`'s total for `date` and return
/// the new total. Addition saturates at `u32::MAX`. Entries
/// older than the retention window ending on `date` are
/// pruned in the same write. Invalid child/date and corrupt
/// existing state are errors; corrupt state is left untouched.
pub fn record_usage(
    roots: &BackendRoots,
    child: &str,
    date: &str,
    add_mins: u32,
) -> io::Result<u32> {
    validate_child(child)?;
    let days = validate_date(date)?;
    let mut entries = load_entries(roots)?;
    entries.retain(|e| days - e.days < RETENTION_DAYS);
    let total = match entries
        .iter_mut()
        .find(|e| same_child(&e.child, child) && e.date == date)
    {
        Some(e) => {
            e.used_mins = e.used_mins.saturating_add(add_mins);
            e.used_mins
        }
        None => {
            // Ghost profiles must not crowd out a real child
            // (proof36): at the cap, the oldest-dated entries
            // make room instead of a permanent refusal that
            // fails the recording child closed.
            while entries.len() >= MAX_ENTRIES {
                let oldest = entries
                    .iter()
                    .enumerate()
                    .min_by(|(_, a), (_, b)| {
                        a.days.cmp(&b.days).then_with(|| a.child.cmp(&b.child))
                    })
                    .map(|(i, _)| i)
                    .expect("entries non-empty at cap");
                entries.remove(oldest);
            }
            entries.push(Entry {
                child: child.to_string(),
                date: date.to_string(),
                days,
                used_mins: add_mins,
            });
            add_mins
        }
    };
    store_entries(roots, &entries)?;
    Ok(total)
}

/// Tracked minutes for `child` on `date`: zero when nothing
/// is recorded, `Err` on invalid input or corrupt state
/// (never a silent zero that would grant extra time).
pub fn used_minutes(roots: &BackendRoots, child: &str, date: &str) -> io::Result<u32> {
    validate_child(child)?;
    validate_date(date)?;
    let entries = load_entries(roots)?;
    Ok(entries
        .iter()
        .find(|e| same_child(&e.child, child) && e.date == date)
        .map(|e| e.used_mins)
        .unwrap_or(0))
}

/// `family_decision` fed with the tracked usage for `date`.
///
/// If the usage state cannot be read (corrupt, hostile, or an
/// invalid date from the caller), this fails closed by
/// deciding as if usage were `u32::MAX`: a child with a daily
/// cap reads `ScreenTimeExhausted`, while bedtime and
/// category checks still apply, an unlimited child is
/// unaffected, and an unknown child still reads `NoProfile`.
/// Corrupt accounting therefore never grants extra time, and
/// never locks out anyone the cap would not have limited.
pub fn family_decision_now(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    date: &str,
    category: Option<&str>,
) -> FamilyDecision {
    let used = used_minutes(roots, child, date).unwrap_or(u32::MAX);
    family_decision(roots, child, hour, used, category)
}

/// `family_launch_decision` fed with the tracked usage for
/// `date`, threading the exact `app` identity being launched
/// so the profile's allowed-apps list is consulted: a
/// non-empty list refuses any app not on it
/// ([`FamilyLaunchDecision::AppNotAllowed`]), an empty list
/// is documented unrestricted, and corrupt family state
/// fails closed as [`FamilyLaunchDecision::CorruptState`].
/// Corrupt usage accounting fails closed exactly as in
/// [`family_decision_now`] (decided as `u32::MAX` used).
pub fn family_launch_decision_now(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    date: &str,
    category: Option<&str>,
    app: &str,
) -> FamilyLaunchDecision {
    let used = used_minutes(roots, child, date).unwrap_or(u32::MAX);
    family_launch_decision(roots, child, hour, used, category, app)
}

/// Lossy mapping of a launch decision onto the legacy
/// [`FamilyDecision`] enum, mirroring
/// `settings_applet_consumers::family_decision`: corrupt
/// state reads as `Bedtime` (blocked) and an app refusal as
/// `CategoryBlocked(app)`. For surfaces that still speak the
/// legacy enum only; the launch decision is authoritative
/// wherever it is available.
pub fn legacy_decision(decision: &FamilyLaunchDecision) -> FamilyDecision {
    match decision {
        FamilyLaunchDecision::NoProfile => FamilyDecision::NoProfile,
        FamilyLaunchDecision::Allowed { remaining_mins } => FamilyDecision::Allowed {
            remaining_mins: *remaining_mins,
        },
        FamilyLaunchDecision::Bedtime | FamilyLaunchDecision::CorruptState(_) => {
            FamilyDecision::Bedtime
        }
        FamilyLaunchDecision::ScreenTimeExhausted => FamilyDecision::ScreenTimeExhausted,
        FamilyLaunchDecision::CategoryBlocked(cat) => FamilyDecision::CategoryBlocked(cat.clone()),
        FamilyLaunchDecision::AppNotAllowed(app) => FamilyDecision::CategoryBlocked(app.clone()),
    }
}

/// Most day samples one rollup folds in; extra input is
/// reported through `truncated`, never silently dropped.
pub const MAX_USAGE_ROLLUP_DAYS: usize = 512;

/// Rollup of `(used_mins, limit_mins)` day samples, for
/// panel/log surfaces that need totals without child
/// names or dates. Pure and additive: it reads no state
/// file and records nothing. A `None` limit is an
/// unlimited day; a zero limit is a fully blocked day.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyUsageRollupDigest {
    pub considered: u32,
    pub truncated: bool,
    pub total_used_mins: u64,
    pub max_used_mins: u32,
    pub zero_use_days: u32,
    pub unlimited_days: u32,
    /// Limited days at or over their limit.
    pub at_or_over_limit_days: u32,
    /// Limited days below the limit but at/above 90% of
    /// it (integer comparison, no float rounding).
    pub near_limit_days: u32,
    /// Mean used minutes over considered days, floored;
    /// 0 when nothing was considered.
    pub mean_used_mins: u64,
}

/// Fold day samples into a [`FamilyUsageRollupDigest`].
/// At most [`MAX_USAGE_ROLLUP_DAYS`] are considered and
/// totals saturate instead of wrapping.
pub fn family_usage_rollup_digest(days: &[(u32, Option<u32>)]) -> FamilyUsageRollupDigest {
    let mut digest = FamilyUsageRollupDigest {
        truncated: days.len() > MAX_USAGE_ROLLUP_DAYS,
        ..Default::default()
    };
    for &(used, limit) in days.iter().take(MAX_USAGE_ROLLUP_DAYS) {
        digest.considered = digest.considered.saturating_add(1);
        digest.total_used_mins = digest.total_used_mins.saturating_add(u64::from(used));
        digest.max_used_mins = digest.max_used_mins.max(used);
        if used == 0 {
            digest.zero_use_days = digest.zero_use_days.saturating_add(1);
        }
        match limit {
            None => {
                digest.unlimited_days = digest.unlimited_days.saturating_add(1);
            }
            Some(limit) if used >= limit => {
                digest.at_or_over_limit_days = digest.at_or_over_limit_days.saturating_add(1);
            }
            Some(limit) => {
                // used/limit >= 9/10, cross-multiplied in
                // u128 so huge counts cannot overflow.
                if u128::from(used) * 10 >= u128::from(limit) * 9 {
                    digest.near_limit_days = digest.near_limit_days.saturating_add(1);
                }
            }
        }
    }
    if digest.considered > 0 {
        digest.mean_used_mins = digest.total_used_mins / u64::from(digest.considered);
    }
    digest
}

/// How close one day's usage sits to its limit, for a
/// surface that shows proximity without naming a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyUsageProximityBand {
    Unlimited,
    /// Under half the limit used.
    Comfortable,
    /// Half to under 90% used.
    Approaching,
    /// 90% to under 100% used.
    NearLimit,
    /// At or over the limit (including a zero limit).
    Exhausted,
}

/// Planned proximity of `used_mins` to `limit_mins`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FamilyUsageProximityPlan {
    pub band: FamilyUsageProximityBand,
    /// Minutes left before the limit; `None` when
    /// unlimited, saturating at 0 once exhausted.
    pub remaining_mins: Option<u32>,
    /// Used share of the limit in basis points
    /// (0..=10_000, capped); `None` when unlimited.
    pub used_basis_points: Option<u32>,
}

/// Plan limit proximity for one day. Pure integer math:
/// the basis-point share is computed in `u128` and capped,
/// so hostile counts cannot overflow or panic.
pub fn family_usage_proximity_plan(
    used_mins: u32,
    limit_mins: Option<u32>,
) -> FamilyUsageProximityPlan {
    let Some(limit) = limit_mins else {
        return FamilyUsageProximityPlan {
            band: FamilyUsageProximityBand::Unlimited,
            remaining_mins: None,
            used_basis_points: None,
        };
    };
    let basis_points = if limit == 0 {
        10_000
    } else {
        ((u128::from(used_mins) * 10_000) / u128::from(limit)).min(10_000) as u32
    };
    let band = if used_mins >= limit {
        FamilyUsageProximityBand::Exhausted
    } else if basis_points >= 9_000 {
        FamilyUsageProximityBand::NearLimit
    } else if basis_points >= 5_000 {
        FamilyUsageProximityBand::Approaching
    } else {
        FamilyUsageProximityBand::Comfortable
    };
    FamilyUsageProximityPlan {
        band,
        remaining_mins: Some(limit.saturating_sub(used_mins)),
        used_basis_points: Some(basis_points),
    }
}

/// Retention outcome counts for entry ages, mirroring the
/// prune `record_usage` applies, without touching state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FamilyUsageRetentionPlan {
    pub considered: u32,
    pub truncated: bool,
    /// Entries inside the retention window, kept.
    pub kept: u32,
    /// Entries at/past the window, pruned on record.
    pub pruned: u32,
    /// Future-dated entries (negative age), kept as-is.
    pub future_dated: u32,
    /// Oldest age considered, when any entry was.
    pub oldest_age_days: Option<i64>,
}

/// Plan retention for `ages_days` (recorded date minus
/// entry date, per entry): an entry is pruned when its
/// age reaches [`RETENTION_DAYS`], exactly as recording
/// prunes. At most [`MAX_USAGE_ROLLUP_DAYS`] ages are
/// considered; extreme ages saturate the counts only.
pub fn family_usage_retention_plan(ages_days: &[i64]) -> FamilyUsageRetentionPlan {
    let mut plan = FamilyUsageRetentionPlan {
        truncated: ages_days.len() > MAX_USAGE_ROLLUP_DAYS,
        ..Default::default()
    };
    for &age in ages_days.iter().take(MAX_USAGE_ROLLUP_DAYS) {
        plan.considered = plan.considered.saturating_add(1);
        plan.oldest_age_days = Some(plan.oldest_age_days.map_or(age, |m| m.max(age)));
        if age < 0 {
            plan.future_dated = plan.future_dated.saturating_add(1);
            plan.kept = plan.kept.saturating_add(1);
        } else if age >= RETENTION_DAYS {
            plan.pruned = plan.pruned.saturating_add(1);
        } else {
            plan.kept = plan.kept.saturating_add(1);
        }
    }
    plan
}

#[cfg(test)]
mod family_scope_tests {
    use super::*;

    #[test]
    fn rollup_empty_and_mixed_days() {
        let empty = family_usage_rollup_digest(&[]);
        assert_eq!(empty.considered, 0);
        assert_eq!(empty.mean_used_mins, 0);
        let digest = family_usage_rollup_digest(&[
            (0, Some(60)),
            (54, Some(60)),
            (60, Some(60)),
            (90, Some(60)),
            (30, None),
            (10, Some(0)),
        ]);
        assert_eq!(digest.considered, 6);
        assert_eq!(digest.total_used_mins, 244);
        assert_eq!(digest.max_used_mins, 90);
        assert_eq!(digest.zero_use_days, 1);
        assert_eq!(digest.unlimited_days, 1);
        assert_eq!(digest.at_or_over_limit_days, 3);
        assert_eq!(digest.near_limit_days, 1);
        assert_eq!(digest.mean_used_mins, 40);
    }

    #[test]
    fn rollup_caps_input_and_saturates_totals() {
        let many = vec![(u32::MAX, Some(u32::MAX)); MAX_USAGE_ROLLUP_DAYS + 5];
        let digest = family_usage_rollup_digest(&many);
        assert!(digest.truncated);
        assert_eq!(digest.considered as usize, MAX_USAGE_ROLLUP_DAYS);
        assert_eq!(
            digest.total_used_mins,
            u64::from(u32::MAX) * MAX_USAGE_ROLLUP_DAYS as u64
        );
        assert_eq!(digest.at_or_over_limit_days as usize, MAX_USAGE_ROLLUP_DAYS);
    }

    #[test]
    fn proximity_bands_and_remaining() {
        let unlimited = family_usage_proximity_plan(500, None);
        assert_eq!(unlimited.band, FamilyUsageProximityBand::Unlimited);
        assert_eq!(unlimited.remaining_mins, None);
        assert_eq!(unlimited.used_basis_points, None);
        let comfortable = family_usage_proximity_plan(10, Some(60));
        assert_eq!(comfortable.band, FamilyUsageProximityBand::Comfortable);
        assert_eq!(comfortable.remaining_mins, Some(50));
        let approaching = family_usage_proximity_plan(30, Some(60));
        assert_eq!(approaching.band, FamilyUsageProximityBand::Approaching);
        assert_eq!(approaching.used_basis_points, Some(5_000));
        let near = family_usage_proximity_plan(54, Some(60));
        assert_eq!(near.band, FamilyUsageProximityBand::NearLimit);
        let exhausted = family_usage_proximity_plan(61, Some(60));
        assert_eq!(exhausted.band, FamilyUsageProximityBand::Exhausted);
        assert_eq!(exhausted.remaining_mins, Some(0));
        assert_eq!(exhausted.used_basis_points, Some(10_000));
    }

    #[test]
    fn proximity_handles_zero_limit_and_huge_counts() {
        let zero = family_usage_proximity_plan(0, Some(0));
        assert_eq!(zero.band, FamilyUsageProximityBand::Exhausted);
        assert_eq!(zero.used_basis_points, Some(10_000));
        let huge = family_usage_proximity_plan(u32::MAX, Some(1));
        assert_eq!(huge.used_basis_points, Some(10_000));
        let tiny_share = family_usage_proximity_plan(1, Some(u32::MAX));
        assert_eq!(tiny_share.band, FamilyUsageProximityBand::Comfortable);
        assert_eq!(tiny_share.used_basis_points, Some(0));
    }

    #[test]
    fn retention_plan_matches_prune_boundary() {
        let empty = family_usage_retention_plan(&[]);
        assert_eq!(empty.oldest_age_days, None);
        let plan = family_usage_retention_plan(&[-3, 0, RETENTION_DAYS - 1, RETENTION_DAYS, 400]);
        assert_eq!(plan.considered, 5);
        assert_eq!(plan.future_dated, 1);
        assert_eq!(plan.kept, 3);
        assert_eq!(plan.pruned, 2);
        assert_eq!(plan.oldest_age_days, Some(400));
        let many = vec![i64::MAX; MAX_USAGE_ROLLUP_DAYS + 1];
        let capped = family_usage_retention_plan(&many);
        assert!(capped.truncated);
        assert_eq!(capped.pruned as usize, MAX_USAGE_ROLLUP_DAYS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-familyusage-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    #[test]
    fn record_and_read_round_trip() {
        let r = roots("roundtrip");
        assert_eq!(used_minutes(&r, "Kid", "2026-12-18").unwrap(), 0);
        assert_eq!(record_usage(&r, "Kid", "2026-12-18", 15).unwrap(), 15);
        assert_eq!(record_usage(&r, "Kid", "2026-12-18", 10).unwrap(), 25);
        assert_eq!(record_usage(&r, "Jo", "2026-12-18", 5).unwrap(), 5);
        assert_eq!(record_usage(&r, "Kid", "2026-12-19", 3).unwrap(), 3);
        assert_eq!(used_minutes(&r, "Kid", "2026-12-18").unwrap(), 25);
        assert_eq!(used_minutes(&r, "Jo", "2026-12-18").unwrap(), 5);
        assert_eq!(used_minutes(&r, "Kid", "2026-12-20").unwrap(), 0);
        // Strict line format, sorted by child then date.
        let text = std::fs::read_to_string(usage_file(&r)).unwrap();
        assert_eq!(
            text,
            "Jo\t2026-12-18\t5\nKid\t2026-12-18\t25\nKid\t2026-12-19\t3\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(usage_file(&r))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn accumulation_saturates() {
        let r = roots("saturate");
        assert_eq!(
            record_usage(&r, "Kid", "2026-12-18", u32::MAX).unwrap(),
            u32::MAX
        );
        assert_eq!(record_usage(&r, "Kid", "2026-12-18", 1).unwrap(), u32::MAX);
        assert_eq!(used_minutes(&r, "Kid", "2026-12-18").unwrap(), u32::MAX);
    }

    #[test]
    fn old_dates_pruned_to_retention_window() {
        let r = roots("prune");
        record_usage(&r, "Kid", "2026-01-01", 10).unwrap();
        // 30 days later is inside the 31-day window: kept.
        record_usage(&r, "Kid", "2026-01-31", 10).unwrap();
        assert_eq!(used_minutes(&r, "Kid", "2026-01-01").unwrap(), 10);
        // 31 days after Jan 1: Jan 1 falls out of the window.
        record_usage(&r, "Kid", "2026-02-01", 10).unwrap();
        assert_eq!(used_minutes(&r, "Kid", "2026-01-01").unwrap(), 0);
        assert_eq!(used_minutes(&r, "Kid", "2026-01-31").unwrap(), 10);
        // A future-dated entry is never pruned by an older record.
        record_usage(&r, "Kid", "2027-06-01", 7).unwrap();
        record_usage(&r, "Kid", "2026-02-02", 1).unwrap();
        assert_eq!(used_minutes(&r, "Kid", "2027-06-01").unwrap(), 7);
    }

    #[test]
    fn invalid_child_and_date_refused() {
        let r = roots("invalid");
        for child in [
            "", "a\tb", "a\nb", "a\rb", "a\u{7}b", " Kid", "Kid ", "a=b", "a:b",
        ] {
            assert!(
                record_usage(&r, child, "2026-12-18", 1).is_err(),
                "{child:?}"
            );
            assert!(used_minutes(&r, child, "2026-12-18").is_err(), "{child:?}");
        }
        let long = "x".repeat(settings_family::MAX_NAME_LEN + 1);
        assert!(record_usage(&r, &long, "2026-12-18", 1).is_err());
        for date in [
            "",
            "2026-2-18",
            "20261218",
            "2026/12/18",
            "0000-01-01",
            "2026-00-10",
            "2026-13-01",
            "2026-01-00",
            "2026-01-32",
            "2026-04-31",
            "2026-02-29", // 2026 is not a leap year
            "1900-02-29", // century not divisible by 400
            "2026-12-18 ",
            " 2026-12-18",
        ] {
            assert!(record_usage(&r, "Kid", date, 1).is_err(), "{date:?}");
            assert!(used_minutes(&r, "Kid", date).is_err(), "{date:?}");
        }
        // Real leap days pass (the 2000 entry is then pruned
        // as far outside the 2024 record's retention window).
        assert_eq!(record_usage(&r, "Kid", "2000-02-29", 1).unwrap(), 1);
        assert_eq!(record_usage(&r, "Kid", "2024-02-29", 1).unwrap(), 1);
        // Invalid records before those created nothing.
        let text = std::fs::read_to_string(usage_file(&r)).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
    }

    #[test]
    fn corrupt_state_errors_and_is_left_untouched() {
        for (tag, body) in [
            ("garbage", "not a usage line\n"),
            ("bad-mins", "Kid\t2026-12-18\tmany\n"),
            ("neg-mins", "Kid\t2026-12-18\t-5\n"),
            ("overflow", "Kid\t2026-12-18\t4294967296\n"),
            ("bad-date", "Kid\t2026-02-29\t5\n"),
            ("bad-child", "a=b\t2026-12-18\t5\n"),
            ("extra-field", "Kid\t2026-12-18\t5\textra\n"),
            ("blank-line", "Kid\t2026-12-18\t5\n\n"),
            ("duplicate", "Kid\t2026-12-18\t5\nKid\t2026-12-18\t7\n"),
        ] {
            let r = roots(tag);
            std::fs::create_dir_all(&r.state_dir).unwrap();
            std::fs::write(usage_file(&r), body).unwrap();
            // Never a silent zero, and recording does not
            // overwrite (reset) the corrupt state.
            assert!(used_minutes(&r, "Kid", "2026-12-18").is_err(), "{tag}");
            assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err(), "{tag}");
            assert_eq!(std::fs::read_to_string(usage_file(&r)).unwrap(), body);
        }
        // Oversize state is refused whole by the bounded read.
        let r = roots("oversize");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(usage_file(&r), "x".repeat(1024 * 1024 + 1)).unwrap();
        assert!(used_minutes(&r, "Kid", "2026-12-18").is_err());
        assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err());
        // A directory at the state path is not a regular file.
        let r = roots("dirtarget");
        std::fs::create_dir_all(usage_file(&r)).unwrap();
        assert!(used_minutes(&r, "Kid", "2026-12-18").is_err());
        assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_target_and_parent_refused_victim_intact() {
        // Symlinked state file: neither read nor written through.
        let r = roots("symlink-target");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let victim = r.state_dir.parent().unwrap().join("victim.txt");
        std::fs::write(&victim, "Kid\t2026-12-18\t999\n").unwrap();
        std::os::unix::fs::symlink(&victim, usage_file(&r)).unwrap();
        assert!(used_minutes(&r, "Kid", "2026-12-18").is_err());
        assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err());
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "Kid\t2026-12-18\t999\n"
        );
        // Symlinked state dir: writes (and reads) cannot be
        // redirected into the victim directory.
        let r = roots("symlink-parent");
        let victim_dir = r.state_dir.parent().unwrap().join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::create_dir_all(r.state_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &r.state_dir).unwrap();
        assert!(used_minutes(&r, "Kid", "2026-12-18").is_err());
        assert!(record_usage(&r, "Kid", "2026-12-18", 1).is_err());
        assert!(!victim_dir.join("family-usage.txt").exists());
    }

    fn seed_family(r: &BackendRoots) {
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.bedtime = Some(settings_family::BedtimeWindow::new(20, 7).unwrap());
        kid.blocked_categories = vec!["games".into()];
        s.add_child(kid).unwrap();
        let mut teen =
            settings_family::ChildProfile::new("Teen", settings_family::AgeBand::Teen).unwrap();
        teen.blocked_categories = vec!["games".into()];
        s.add_child(teen).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "family"),
            s.to_text(),
        )
        .unwrap();
    }

    #[test]
    fn decision_now_tracks_usage_to_exhaustion() {
        let r = roots("decision");
        seed_family(&r);
        assert_eq!(
            family_decision_now(&r, "Ghost", 12, "2026-12-18", None),
            FamilyDecision::NoProfile
        );
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", None),
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        record_usage(&r, "Kid", "2026-12-18", 45).unwrap();
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", Some("school")),
            FamilyDecision::Allowed {
                remaining_mins: Some(15)
            }
        );
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", Some("games")),
            FamilyDecision::CategoryBlocked("games".into())
        );
        // Bedtime wins over remaining screen time.
        assert_eq!(
            family_decision_now(&r, "Kid", 21, "2026-12-18", None),
            FamilyDecision::Bedtime
        );
        record_usage(&r, "Kid", "2026-12-18", 15).unwrap();
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", None),
            FamilyDecision::ScreenTimeExhausted
        );
        // A new date starts fresh.
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-19", None),
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
    }

    #[test]
    fn launch_decision_now_threads_app_identity_and_fails_closed() {
        let r = roots("launch-decision");
        // Kid with an exact-match allowlist: Paint only.
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            s.to_text(),
        )
        .unwrap();
        // Allowed app passes with tracked remaining time.
        assert_eq!(
            family_launch_decision_now(&r, "Kid", 12, "2026-12-18", None, "Paint"),
            FamilyLaunchDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        // Disallowed app refused, exact-match only; the legacy
        // decision (no identity) cannot see the refusal, which
        // is exactly the unwired gap this closes.
        assert_eq!(
            family_launch_decision_now(&r, "Kid", 12, "2026-12-18", None, "Browser"),
            FamilyLaunchDecision::AppNotAllowed("Browser".into())
        );
        assert_eq!(
            family_launch_decision_now(&r, "Kid", 12, "2026-12-18", None, "paint"),
            FamilyLaunchDecision::AppNotAllowed("paint".into())
        );
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", None),
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        // Corrupt family state fails closed with its own
        // variant, never NoProfile/unrestricted, for any app.
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            "family.child=garbage\n",
        )
        .unwrap();
        for app in ["Paint", "Browser"] {
            assert!(matches!(
                family_launch_decision_now(&r, "Kid", 12, "2026-12-18", None, app),
                FamilyLaunchDecision::CorruptState(_)
            ));
        }
        // Legacy mapping stays blocked for both new variants.
        assert_eq!(
            legacy_decision(&FamilyLaunchDecision::AppNotAllowed("Browser".into())),
            FamilyDecision::CategoryBlocked("Browser".into())
        );
        assert_eq!(
            legacy_decision(&FamilyLaunchDecision::CorruptState("x".into())),
            FamilyDecision::Bedtime
        );
    }

    #[test]
    fn decision_now_fails_closed_on_corrupt_usage() {
        let r = roots("decision-corrupt");
        seed_family(&r);
        std::fs::write(usage_file(&r), "garbage\n").unwrap();
        // Capped child: exhausted, never a fresh day.
        assert_eq!(
            family_decision_now(&r, "Kid", 12, "2026-12-18", None),
            FamilyDecision::ScreenTimeExhausted
        );
        // Bedtime still wins; unlimited child unaffected except
        // category checks; unknown child still has no profile.
        assert_eq!(
            family_decision_now(&r, "Kid", 21, "2026-12-18", None),
            FamilyDecision::Bedtime
        );
        assert_eq!(
            family_decision_now(&r, "Teen", 12, "2026-12-18", None),
            FamilyDecision::Allowed {
                remaining_mins: None
            }
        );
        assert_eq!(
            family_decision_now(&r, "Teen", 12, "2026-12-18", Some("games")),
            FamilyDecision::CategoryBlocked("games".into())
        );
        assert_eq!(
            family_decision_now(&r, "Ghost", 12, "2026-12-18", None),
            FamilyDecision::NoProfile
        );
        // An invalid caller date fails closed the same way.
        let r2 = roots("decision-baddate");
        seed_family(&r2);
        assert_eq!(
            family_decision_now(&r2, "Kid", 12, "not-a-date", None),
            FamilyDecision::ScreenTimeExhausted
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-familyusage-proof15-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    #[test]
    fn proof15_case_variant_child_identity_not_split() {
        // The family model treats child names case-insensitively
        // (settings_family child lookup / duplicate check), so usage
        // accounting must too: recording as "Kid" and reading as
        // "kid" must not silently report a fresh zero day.
        let r = roots("case-variant");
        assert_eq!(record_usage(&r, "Kid", "2026-12-18", 30).unwrap(), 30);
        assert_eq!(
            used_minutes(&r, "kid", "2026-12-18").unwrap(),
            30,
            "case-variant lookup split the child's usage identity"
        );
        // A stored file holding both spellings for one date is a
        // duplicate child/date pair, i.e. corrupt, never two totals.
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(usage_file(&r), "Kid\t2026-12-18\t30\nkid\t2026-12-18\t5\n").unwrap();
        assert!(
            used_minutes(&r, "Kid", "2026-12-18").is_err(),
            "case-variant duplicate entries must be corrupt state"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_bidi_child_name_refused() {
        let base =
            std::env::temp_dir().join(format!("crabby-proof22-family-{}", std::process::id()));
        let roots = BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        };
        assert!(record_usage(&roots, "Kid\u{202e}", "2026-12-18", 15).is_err());
    }
}

#[cfg(test)]
mod proof36_tests {
    use super::*;
    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-proof36-usage-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }
    #[test]
    fn proof36_ghost_profiles_cannot_crowd_out_real_child() {
        let r = roots("ghost");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        // Fill the store to its cap with ghost children who
        // have no profile; the real child's minute must still
        // record (oldest ghost entries make room), never a
        // permanent refusal that fails the child closed.
        let mut body = String::new();
        for i in 0..1024 {
            body.push_str(&format!("Ghost{i}\t2026-12-18\t1\n"));
        }
        std::fs::write(usage_file(&r), body).unwrap();
        assert_eq!(
            record_usage(&r, "Kid", "2026-12-18", 5).unwrap(),
            5,
            "ghost crowd-out refused the real child"
        );
        assert_eq!(used_minutes(&r, "Kid", "2026-12-18").unwrap(), 5);
    }
    #[test]
    fn proof36_usage_minutes_canonical_only() {
        let r = roots("canonical");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        for body in [
            "Kid\t2026-12-18\t005\n",
            "Kid\t2026-12-18\t00\n",
            "Kid\u{2028}Evil\t2026-12-18\t5\n",
        ] {
            std::fs::write(usage_file(&r), body).unwrap();
            assert!(
                used_minutes(&r, "Kid", "2026-12-18").is_err(),
                "non-canonical usage row trusted: {body:?}"
            );
        }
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
    fn refusal_row_bounds_hostile_path() {
        let row = refuse_symlinked_parent(&hostile_path())
            .unwrap_err()
            .to_string();
        assert_bounded_row(&row);
        let file =
            std::env::temp_dir().join(format!("crabby-family-path-pin-{}", std::process::id()));
        std::fs::write(&file, b"x").unwrap();
        let row = refuse_symlinked_parent(&file).unwrap_err().to_string();
        let _ = std::fs::remove_file(&file);
        assert!(
            row.contains(&format!("{:?} is not a directory", file.to_string_lossy())),
            "{row}"
        );
    }
}
