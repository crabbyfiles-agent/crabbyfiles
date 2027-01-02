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

// ------------------------------------------------------------------
// Trend digest and budget-pace planner (additive model depth).
//
// Pure helpers over day samples a caller already holds: neither
// reads nor writes the usage state file, and neither takes a
// child name or date, so nothing sensitive can be echoed.

/// Direction of used minutes between the first and second
/// halves of an ordered day-sample sequence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FamilyUsageTrendBand {
    /// Fewer than two considered days: no direction is claimed.
    #[default]
    InsufficientData,
    /// Second-half mean is within 10% of the first-half mean
    /// (or both halves are zero).
    Steady,
    /// Second-half mean is more than 10% above the first half.
    Rising,
    /// Second-half mean is more than 10% below the first half.
    Falling,
}

impl FamilyUsageTrendBand {
    pub fn id(self) -> &'static str {
        match self {
            FamilyUsageTrendBand::InsufficientData => "insufficient-data",
            FamilyUsageTrendBand::Steady => "steady",
            FamilyUsageTrendBand::Rising => "rising",
            FamilyUsageTrendBand::Falling => "falling",
        }
    }
}

/// Trend and streak digest over ordered `(used_mins,
/// limit_mins)` day samples, oldest first. The split is at
/// `considered / 2`: the first half holds that many days, the
/// second half the rest, so an odd sequence puts the extra day
/// in the second half.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FamilyUsageTrendDigest {
    pub considered: u32,
    pub truncated: bool,
    pub total_used_mins: u64,
    pub first_half_days: u32,
    pub second_half_days: u32,
    pub first_half_used_mins: u64,
    pub second_half_used_mins: u64,
    /// Floored mean used minutes per half; 0 for an empty half.
    pub first_half_mean_mins: u64,
    pub second_half_mean_mins: u64,
    pub band: FamilyUsageTrendBand,
    /// Longest run of limited days at or over their limit.
    pub longest_at_or_over_streak: u32,
    /// At-or-over run ending at the last considered day.
    pub trailing_at_or_over_streak: u32,
    /// Longest run of zero-use days.
    pub longest_zero_use_streak: u32,
    /// Used minutes on the last considered day, if any.
    pub last_day_used_mins: Option<u32>,
}

impl FamilyUsageTrendDigest {
    /// One-line counts-only summary; echoes no input text.
    pub fn summary(&self) -> String {
        format!(
            "family usage trend ({}): {} day(s), {} used min, \
             longest at-limit streak {}{}",
            self.band.id(),
            self.considered,
            self.total_used_mins,
            self.longest_at_or_over_streak,
            if self.truncated { " (truncated)" } else { "" }
        )
    }
}

/// Fold ordered day samples into a [`FamilyUsageTrendDigest`].
/// At most [`MAX_USAGE_ROLLUP_DAYS`] days are considered and
/// totals saturate instead of wrapping. The band compares half
/// means by cross-multiplication in `u128`, so huge counts
/// cannot overflow: rising when `second_mean * 10` exceeds
/// `first_mean * 11` (with a zero first mean and any second-
/// half use counting as rising), falling symmetrically.
pub fn family_usage_trend_digest(days: &[(u32, Option<u32>)]) -> FamilyUsageTrendDigest {
    let considered = days.len().min(MAX_USAGE_ROLLUP_DAYS);
    let first_half = considered / 2;
    let mut digest = FamilyUsageTrendDigest {
        considered: considered.min(u32::MAX as usize) as u32,
        truncated: days.len() > MAX_USAGE_ROLLUP_DAYS,
        first_half_days: first_half.min(u32::MAX as usize) as u32,
        second_half_days: (considered - first_half).min(u32::MAX as usize) as u32,
        ..Default::default()
    };
    let mut at_or_over_streak: u32 = 0;
    let mut zero_streak: u32 = 0;
    for (index, &(used, limit)) in days.iter().take(considered).enumerate() {
        digest.total_used_mins = digest.total_used_mins.saturating_add(u64::from(used));
        if index < first_half {
            digest.first_half_used_mins =
                digest.first_half_used_mins.saturating_add(u64::from(used));
        } else {
            digest.second_half_used_mins =
                digest.second_half_used_mins.saturating_add(u64::from(used));
        }
        if limit.is_some_and(|limit| used >= limit) {
            at_or_over_streak = at_or_over_streak.saturating_add(1);
            digest.longest_at_or_over_streak =
                digest.longest_at_or_over_streak.max(at_or_over_streak);
        } else {
            at_or_over_streak = 0;
        }
        if used == 0 {
            zero_streak = zero_streak.saturating_add(1);
            digest.longest_zero_use_streak = digest.longest_zero_use_streak.max(zero_streak);
        } else {
            zero_streak = 0;
        }
        digest.last_day_used_mins = Some(used);
    }
    digest.trailing_at_or_over_streak = at_or_over_streak;
    if digest.first_half_days > 0 {
        digest.first_half_mean_mins =
            digest.first_half_used_mins / u64::from(digest.first_half_days);
    }
    if digest.second_half_days > 0 {
        digest.second_half_mean_mins =
            digest.second_half_used_mins / u64::from(digest.second_half_days);
    }
    digest.band = if considered < 2 {
        FamilyUsageTrendBand::InsufficientData
    } else {
        let first = u128::from(digest.first_half_mean_mins);
        let second = u128::from(digest.second_half_mean_mins);
        if second * 10 > first * 11 {
            FamilyUsageTrendBand::Rising
        } else if first * 10 > second * 11 {
            FamilyUsageTrendBand::Falling
        } else {
            FamilyUsageTrendBand::Steady
        }
    };
    digest
}

/// How today's pace projects against the daily limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FamilyUsagePaceBand {
    /// No limit: pace is not judged.
    Unlimited,
    /// No usable elapsed share yet (or a clamped-away input):
    /// no projection is claimed.
    #[default]
    InsufficientData,
    /// Projection lands at or under the limit.
    OnPace,
    /// Projection lands over the limit, not yet exhausted.
    OverPace,
    /// Already at or over the limit.
    Exhausted,
}

impl FamilyUsagePaceBand {
    pub fn id(self) -> &'static str {
        match self {
            FamilyUsagePaceBand::Unlimited => "unlimited",
            FamilyUsagePaceBand::InsufficientData => "insufficient-data",
            FamilyUsagePaceBand::OnPace => "on-pace",
            FamilyUsagePaceBand::OverPace => "over-pace",
            FamilyUsagePaceBand::Exhausted => "exhausted",
        }
    }
}

/// Planned pace for one day in progress.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FamilyUsagePacePlan {
    pub band: FamilyUsagePaceBand,
    /// The elapsed-share input exceeded 10_000 basis points
    /// and was clamped to a full day; the projection then
    /// equals current use and claims nothing beyond it.
    pub elapsed_clamped: bool,
    /// Minutes left before the limit; `None` when unlimited.
    pub remaining_mins: Option<u32>,
    /// Projected end-of-day use at the current pace,
    /// `used * 10_000 / elapsed_basis_points`, saturated to
    /// `u64`. `None` when unlimited or no elapsed share is
    /// known yet.
    pub projected_used_mins: Option<u64>,
    /// Projected minutes over the limit; 0 when on pace,
    /// `None` with no projection.
    pub projected_over_mins: Option<u64>,
    /// Even spread of the remaining budget over the rest of
    /// the day, in minutes per hour, floored. `None` when
    /// unlimited or no day remains.
    pub sustainable_mins_per_hour: Option<u32>,
}

/// Plan pace from `used_mins` so far, the day's `limit_mins`
/// (`None` = unlimited), how much of the day has elapsed in
/// basis points (0..=10_000; larger inputs clamp and are
/// flagged), and `day_remaining_mins` of wall-clock day left.
/// Pure integer math in `u128`; hostile counts cannot overflow
/// or panic, and a zero elapsed share never divides.
pub fn family_usage_pace_plan(
    used_mins: u32,
    limit_mins: Option<u32>,
    elapsed_basis_points: u32,
    day_remaining_mins: u32,
) -> FamilyUsagePacePlan {
    let elapsed_clamped = elapsed_basis_points > 10_000;
    let elapsed = elapsed_basis_points.min(10_000);
    let Some(limit) = limit_mins else {
        return FamilyUsagePacePlan {
            band: FamilyUsagePaceBand::Unlimited,
            elapsed_clamped,
            ..Default::default()
        };
    };
    let remaining = limit.saturating_sub(used_mins);
    let projected = if elapsed == 0 {
        None
    } else {
        let value = (u128::from(used_mins) * 10_000) / u128::from(elapsed);
        Some(value.min(u128::from(u64::MAX)) as u64)
    };
    let band = if used_mins >= limit {
        FamilyUsagePaceBand::Exhausted
    } else {
        match projected {
            None => FamilyUsagePaceBand::InsufficientData,
            Some(projected) if projected > u64::from(limit) => FamilyUsagePaceBand::OverPace,
            Some(_) => FamilyUsagePaceBand::OnPace,
        }
    };
    FamilyUsagePacePlan {
        band,
        elapsed_clamped,
        remaining_mins: Some(remaining),
        projected_used_mins: projected,
        projected_over_mins: projected.map(|projected| projected.saturating_sub(u64::from(limit))),
        sustainable_mins_per_hour: if day_remaining_mins == 0 {
            None
        } else {
            // remaining / (day_remaining / 60), floored, in
            // u128 so a huge budget over one minute is exact
            // before the u32 cap.
            let per_hour = (u128::from(remaining) * 60) / u128::from(day_remaining_mins);
            Some(per_hour.min(u128::from(u32::MAX)) as u32)
        },
    }
}

#[cfg(test)]
mod family_trend_pace_tests {
    use super::*;

    #[test]
    fn trend_bands_split_and_streaks() {
        let empty = family_usage_trend_digest(&[]);
        assert_eq!(empty.band, FamilyUsageTrendBand::InsufficientData);
        assert_eq!(empty.last_day_used_mins, None);
        let one = family_usage_trend_digest(&[(30, Some(60))]);
        assert_eq!(one.band, FamilyUsageTrendBand::InsufficientData);
        assert_eq!(one.first_half_days, 0);
        assert_eq!(one.second_half_days, 1);

        // Rising: first-half mean 10, second-half mean 50.
        let rising = family_usage_trend_digest(&[
            (10, Some(60)),
            (10, Some(60)),
            (60, Some(60)),
            (40, Some(60)),
        ]);
        assert_eq!(rising.band, FamilyUsageTrendBand::Rising);
        assert_eq!(rising.first_half_mean_mins, 10);
        assert_eq!(rising.second_half_mean_mins, 50);
        assert_eq!(rising.total_used_mins, 120);
        assert_eq!(rising.longest_at_or_over_streak, 1);
        assert_eq!(rising.trailing_at_or_over_streak, 0);
        assert_eq!(rising.last_day_used_mins, Some(40));

        // Falling with an odd count: extra day in second half.
        let falling = family_usage_trend_digest(&[
            (60, Some(60)),
            (60, Some(60)),
            (0, Some(60)),
            (0, None),
            (10, Some(60)),
        ]);
        assert_eq!(falling.band, FamilyUsageTrendBand::Falling);
        assert_eq!(falling.first_half_days, 2);
        assert_eq!(falling.second_half_days, 3);
        assert_eq!(falling.longest_at_or_over_streak, 2);
        assert_eq!(falling.longest_zero_use_streak, 2);

        // Within 10% either way is steady; all-zero is steady.
        let steady = family_usage_trend_digest(&[(100, None), (105, None)]);
        assert_eq!(steady.band, FamilyUsageTrendBand::Steady);
        let zeros = family_usage_trend_digest(&[(0, Some(60)), (0, Some(60))]);
        assert_eq!(zeros.band, FamilyUsageTrendBand::Steady);
        assert_eq!(zeros.longest_zero_use_streak, 2);
        // Any use after a zero first half is rising.
        let from_zero = family_usage_trend_digest(&[(0, None), (1, None)]);
        assert_eq!(from_zero.band, FamilyUsageTrendBand::Rising);
    }

    #[test]
    fn trend_caps_input_and_saturates() {
        let many = vec![(u32::MAX, Some(u32::MAX)); MAX_USAGE_ROLLUP_DAYS + 3];
        let digest = family_usage_trend_digest(&many);
        assert!(digest.truncated);
        assert_eq!(digest.considered as usize, MAX_USAGE_ROLLUP_DAYS);
        assert_eq!(
            digest.total_used_mins,
            u64::from(u32::MAX) * MAX_USAGE_ROLLUP_DAYS as u64
        );
        assert_eq!(
            digest.longest_at_or_over_streak as usize,
            MAX_USAGE_ROLLUP_DAYS
        );
        assert_eq!(digest.band, FamilyUsageTrendBand::Steady);
        assert!(digest.summary().contains("truncated"));
    }

    #[test]
    fn pace_projection_bands_and_budget_spread() {
        // Half the day gone, a quarter of the budget used.
        let on_pace = family_usage_pace_plan(15, Some(60), 5_000, 720);
        assert_eq!(on_pace.band, FamilyUsagePaceBand::OnPace);
        assert_eq!(on_pace.remaining_mins, Some(45));
        assert_eq!(on_pace.projected_used_mins, Some(30));
        assert_eq!(on_pace.projected_over_mins, Some(0));
        // 45 budget minutes over 12 remaining hours floors to 3.
        assert_eq!(on_pace.sustainable_mins_per_hour, Some(3));
        assert!(!on_pace.elapsed_clamped);

        // Quarter of the day gone, half the budget used.
        let over = family_usage_pace_plan(30, Some(60), 2_500, 1_080);
        assert_eq!(over.band, FamilyUsagePaceBand::OverPace);
        assert_eq!(over.projected_used_mins, Some(120));
        assert_eq!(over.projected_over_mins, Some(60));

        let exhausted = family_usage_pace_plan(60, Some(60), 5_000, 720);
        assert_eq!(exhausted.band, FamilyUsagePaceBand::Exhausted);
        assert_eq!(exhausted.remaining_mins, Some(0));
        assert_eq!(exhausted.sustainable_mins_per_hour, Some(0));

        let unlimited = family_usage_pace_plan(500, None, 5_000, 720);
        assert_eq!(unlimited.band, FamilyUsagePaceBand::Unlimited);
        assert_eq!(unlimited.projected_used_mins, None);
        assert_eq!(unlimited.remaining_mins, None);
    }

    #[test]
    fn pace_hostile_inputs_never_panic_or_wrap() {
        // No elapsed share: no projection, no division by zero.
        let early = family_usage_pace_plan(10, Some(60), 0, 1_440);
        assert_eq!(early.band, FamilyUsagePaceBand::InsufficientData);
        assert_eq!(early.projected_used_mins, None);
        assert_eq!(early.projected_over_mins, None);

        // Over-full elapsed share clamps and is flagged.
        let clamped = family_usage_pace_plan(10, Some(60), u32::MAX, 0);
        assert!(clamped.elapsed_clamped);
        assert_eq!(clamped.projected_used_mins, Some(10));
        assert_eq!(clamped.band, FamilyUsagePaceBand::OnPace);
        assert_eq!(clamped.sustainable_mins_per_hour, None);

        // Huge use in the first basis point projects exactly.
        let huge = family_usage_pace_plan(u32::MAX, Some(u32::MAX), 1, 1);
        assert_eq!(huge.band, FamilyUsagePaceBand::Exhausted);
        assert_eq!(huge.projected_used_mins, Some(u64::from(u32::MAX) * 10_000));

        // Zero limit is exhausted even with zero use.
        let zero_limit = family_usage_pace_plan(0, Some(0), 5_000, 720);
        assert_eq!(zero_limit.band, FamilyUsagePaceBand::Exhausted);
        assert_eq!(zero_limit.remaining_mins, Some(0));
    }
}
