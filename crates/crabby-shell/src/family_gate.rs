//! Family-gate seam: publish the current family decision for
//! one child as a small tab-separated file that other
//! components (login/lock/auth) can read without linking the
//! shell's family model.
//!
//! The seam lives at `<settings dir>/applets/family-gate.txt`
//! — that is `roots.state_dir.join("family-gate.txt")`, since
//! [`BackendRoots::state_dir`] already ends in `applets`
//! (beside `family-usage.txt`). It is written with the same
//! guarded atomic 0600 write as the other applet state files:
//! same-directory temp file plus rename, symlinked parent or
//! target refused, missing parents created.
//!
//! Format (fixed key order, tab-separated, trailing newline):
//!
//! ```text
//! crabby-family-gate 3
//! child<TAB><name>
//! date<TAB>YYYY-MM-DD
//! hour<TAB><0-23>
//! decision<TAB>allowed|bedtime|screen-time-exhausted|category-blocked|app-not-allowed|corrupt-state|no-profile
//! remaining-mins<TAB><N|none>
//! category<TAB><name|none>
//! app<TAB><name|none>
//! writer-pid<TAB><N>
//! updated-epoch-secs<TAB><N>
//! ```
//!
//! The stamp (writer pid + publish epoch, since v2) lets login/lock
//! judge freshness: the session loop refreshes an unchanged
//! verdict at least every 120s, and readers fail closed on a
//! clock-skewed or >600s-unrefreshed stamp. A one-shot CLI
//! publish is a snapshot whose writer exits at once; it stays
//! usable until it ages out.
//!
//! `remaining-mins` is a number only for `allowed` with a
//! known remainder; every other decision writes `none`.
//! `category` is the literal `none` only when no category was
//! supplied, so a real category named `none` is refused on
//! publish/render to keep the seam unambiguous. Child and
//! category names are non-empty, at most 64 bytes, and carry
//! no control characters (tab/newline included, which keeps
//! the line format safe).
//!
//! The `app` line (v3) records the exact app identity that
//! was checked against the child's allowed-apps list, or
//! `none` when the caller supplied no identity (a
//! session-level verdict; launch readers must then treat the
//! app as unchecked, not allowed). `app-not-allowed` and
//! `corrupt-state` come from
//! `settings_applet_consumers::FamilyLaunchDecision` via the
//! launch-aware publish functions; the legacy
//! [`FamilyDecision`] functions publish `app none` and cannot
//! express either (a legacy `Bedtime` may already be the
//! lossy mapping of corrupt state). App identities are
//! non-empty, at most 96 bytes (the family model's entry
//! cap), control-free, and not the reserved `none`.
//!
//! Honest limits: this publishes a decision snapshot; it does
//! not enforce anything, and the snapshot goes stale as time
//! passes or usage accrues — a reader must check the
//! date/hour it was computed for. The file is owner-only
//! (0600) but not tamper-proof against the account that owns
//! it, same as the usage record.

use std::io;
use std::path::PathBuf;

use crate::family_usage::{family_decision_now, family_launch_decision_now};
use crate::settings_applet_backends::{write_atomic_0600, BackendRoots};
use crate::settings_applet_consumers::{FamilyDecision, FamilyLaunchDecision};

/// Refresh cadence for an unchanged verdict; mirrors
/// `crabby_auth::family_gate::GATE_REFRESH_SECS` (readers
/// fail closed past 600s unrefreshed).
pub const GATE_REFRESH_SECS: u64 = 120;

/// Seam file path: `<settings dir>/applets/family-gate.txt`
/// (`state_dir` already is the `applets` directory).
pub fn family_gate_file(roots: &BackendRoots) -> PathBuf {
    roots.state_dir.join("family-gate.txt")
}

fn validate_name(what: &str, name: &str) -> Result<(), String> {
    // Bidi/zero-width identity is refused like the family
    // model refuses it (proof23).
    if name.is_empty()
        || name.len() > 64
        || name.trim() != name
        || name.chars().any(|c| {
            c.is_control()
                || crate::settings_bundle::is_bidi_or_zero_width(c)
                || matches!(c, '\u{2028}' | '\u{2029}')
                || (c.is_whitespace() && c != ' ')
        })
    {
        return Err(format!(
            "invalid {what}: {name:?} (non-empty, at most 64 bytes, no control characters)",
            name = crate::core::bounded_echo(name)
        ));
    }
    Ok(())
}

fn validate_app(app: Option<&str>) -> Result<(), String> {
    if let Some(app) = app {
        if app.is_empty()
            || app.len() > 96
            || app.trim() != app
            || app.chars().any(|c| {
                c.is_control()
                    || crate::settings_bundle::is_bidi_or_zero_width(c)
                    || matches!(c, '\u{2028}' | '\u{2029}')
                    || (c.is_whitespace() && c != ' ')
            })
        {
            return Err(format!(
                "invalid app: {app:?} (non-empty, at most 96 bytes, no control characters)",
                app = crate::core::bounded_echo(app)
            ));
        }
        if app.trim().eq_ignore_ascii_case("none") {
            return Err("invalid app: \"none\" is reserved for no identity checked".into());
        }
    }
    Ok(())
}

fn validate_category(category: Option<&str>) -> Result<(), String> {
    if let Some(category) = category {
        validate_name("category", category)?;
        if category.trim().eq_ignore_ascii_case("none") {
            return Err("invalid category: \"none\" is reserved for an absent category".into());
        }
    }
    Ok(())
}

fn is_leap_year(year: i64) -> bool {
    foundation::time::days_in_month(year, 2) == 29
}

/// Strict `YYYY-MM-DD` real calendar date (leap years
/// included, years 0001..=9999), mirroring `family_usage`.
fn validate_date(date: &str) -> Result<(), String> {
    let b = date.as_bytes();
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
    let parsed = if b.len() == 10 && b[4] == b'-' && b[7] == b'-' {
        match (digits(0..4), digits(5..7), digits(8..10)) {
            (Some(year), Some(month), Some(day)) => Some((year, month, day)),
            _ => None,
        }
    } else {
        None
    };
    let valid = match parsed {
        Some((year, month, day)) if year != 0 && (1..=12).contains(&month) => {
            let month_days = match month {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                _ if is_leap_year(year) => 29,
                _ => 28,
            };
            day >= 1 && day <= month_days
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid date: {date:?} (YYYY-MM-DD)",
            date = crate::core::bounded_echo(&date)
        ))
    }
}

fn validate_inputs(
    child: &str,
    date: &str,
    hour: u8,
    category: Option<&str>,
) -> Result<(), String> {
    validate_name("child", child)?;
    // A child the family model can never hold (=/: are its
    // serialization separators) or the reserved sentinel must
    // not publish a verdict readers would trust (proof36).
    if child.contains(['=', ':']) || child.eq_ignore_ascii_case("none") {
        return Err(format!(
            "invalid child: {child:?}",
            child = crate::core::bounded_echo(&child)
        ));
    }
    validate_date(date)?;
    if hour > 23 {
        return Err(format!("invalid hour: {hour} (0..=23)"));
    }
    validate_category(category)
}

/// Decision token and remaining minutes exactly as they
/// appear in the seam (`remaining-mins` is `Some` only for
/// `allowed` with a known remainder).
pub fn decision_token(decision: &FamilyDecision) -> (&'static str, Option<u32>) {
    match decision {
        FamilyDecision::Allowed { remaining_mins } => ("allowed", *remaining_mins),
        FamilyDecision::Bedtime => ("bedtime", None),
        FamilyDecision::ScreenTimeExhausted => ("screen-time-exhausted", None),
        FamilyDecision::CategoryBlocked(_) => ("category-blocked", None),
        FamilyDecision::NoProfile => ("no-profile", None),
    }
}

/// Decision token and remaining minutes for a launch
/// decision, including `app-not-allowed` and `corrupt-state`.
pub fn launch_decision_token(decision: &FamilyLaunchDecision) -> (&'static str, Option<u32>) {
    match decision {
        FamilyLaunchDecision::Allowed { remaining_mins } => ("allowed", *remaining_mins),
        FamilyLaunchDecision::Bedtime => ("bedtime", None),
        FamilyLaunchDecision::ScreenTimeExhausted => ("screen-time-exhausted", None),
        FamilyLaunchDecision::CategoryBlocked(_) => ("category-blocked", None),
        FamilyLaunchDecision::AppNotAllowed(_) => ("app-not-allowed", None),
        FamilyLaunchDecision::CorruptState(_) => ("corrupt-state", None),
        FamilyLaunchDecision::NoProfile => ("no-profile", None),
    }
}

/// Legacy decision as a launch decision. Lossy in reverse:
/// a legacy `Bedtime` that was the corrupt-state mapping
/// stays `bedtime` here, because the distinction was already
/// discarded upstream.
fn as_launch(decision: &FamilyDecision) -> FamilyLaunchDecision {
    match decision {
        FamilyDecision::NoProfile => FamilyLaunchDecision::NoProfile,
        FamilyDecision::Allowed { remaining_mins } => FamilyLaunchDecision::Allowed {
            remaining_mins: *remaining_mins,
        },
        FamilyDecision::Bedtime => FamilyLaunchDecision::Bedtime,
        FamilyDecision::ScreenTimeExhausted => FamilyLaunchDecision::ScreenTimeExhausted,
        FamilyDecision::CategoryBlocked(cat) => FamilyLaunchDecision::CategoryBlocked(cat.clone()),
    }
}

fn render_body_launch(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyLaunchDecision,
    category: Option<&str>,
    app: Option<&str>,
) -> Result<String, String> {
    validate_inputs(child, date, hour, category)?;
    validate_app(app)?;
    // Symmetrical with the app check below: a caller
    // category that disagrees with the blocked category in
    // the decision is refused, not silently overridden.
    if let FamilyLaunchDecision::CategoryBlocked(blocked) = decision {
        if let Some(supplied) = category {
            if supplied != blocked {
                return Err(format!(
                    "category mismatch: decision blocked {blocked:?}, caller supplied {supplied:?}",
                    supplied = crate::core::bounded_echo(&supplied),
                    blocked = crate::core::bounded_echo(blocked)
                ));
            }
        }
    }
    // Allowed with no minutes left (or an implausible
    // remainder) is a forged/false-ready verdict the real
    // decision path never produces.
    if let FamilyLaunchDecision::Allowed {
        remaining_mins: Some(remaining),
    } = decision
    {
        if *remaining == 0 || *remaining > 1440 {
            return Err(format!(
                "invalid remaining-mins {remaining} for an allowed decision"
            ));
        }
    }
    let effective_category = match decision {
        FamilyLaunchDecision::CategoryBlocked(blocked) => Some(blocked.as_str()),
        _ => category,
    };
    validate_category(effective_category)?;
    // The refused app carried by the decision is the identity
    // rendered; a caller-supplied identity that disagrees is
    // a programming error, refused rather than rendered
    // ambiguously.
    let effective_app = match decision {
        FamilyLaunchDecision::AppNotAllowed(refused) => {
            if let Some(supplied) = app {
                if supplied != refused {
                    return Err(format!(
                        "app identity mismatch: decision refused {refused:?}, caller supplied {supplied:?}", supplied = crate::core::bounded_echo(&supplied),
                        refused = crate::core::bounded_echo(refused)
                    ));
                }
            }
            Some(refused.as_str())
        }
        _ => app,
    };
    validate_app(effective_app)?;
    let (token, remaining) = launch_decision_token(decision);
    let remaining = remaining.map_or_else(|| "none".to_string(), |n| n.to_string());
    let category = effective_category.unwrap_or("none");
    let app = effective_app.unwrap_or("none");
    Ok(format!(
        "child\t{child}\n\
         date\t{date}\n\
         hour\t{hour}\n\
         decision\t{token}\n\
         remaining-mins\t{remaining}\n\
         category\t{category}\n\
         app\t{app}\n"
    ))
}

fn render_body(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
) -> Result<String, String> {
    render_body_launch(child, date, hour, &as_launch(decision), category, None)
}

/// Dedup key for an unchanged verdict: the seam body without
/// the stamp, so a refresh republishes only the stamp.
pub fn family_gate_dedup_key(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
) -> Result<String, String> {
    render_body(child, date, hour, decision, category)
}

/// [`family_gate_dedup_key`] for a launch decision with its
/// checked app identity (`None` = no identity supplied).
pub fn family_gate_launch_dedup_key(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyLaunchDecision,
    category: Option<&str>,
    app: Option<&str>,
) -> Result<String, String> {
    render_body_launch(child, date, hour, decision, category, app)
}

/// Render the v2 seam text with an explicit stamp. Pure:
/// validates every field and writes nothing. For
/// `CategoryBlocked`, the blocked category carried by the
/// decision is the one rendered (it is the category that was
/// checked); otherwise the supplied `category` is rendered,
/// or `none` when absent.
pub fn render_family_gate_stamped(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> Result<String, String> {
    render_family_gate_launch_stamped(
        child,
        date,
        hour,
        &as_launch(decision),
        category,
        None,
        writer_pid,
        updated_epoch_secs,
    )
}

/// [`render_family_gate_stamped`] for a launch decision with
/// its checked app identity. Pure: validates every field and
/// writes nothing.
#[allow(clippy::too_many_arguments)]
pub fn render_family_gate_launch_stamped(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyLaunchDecision,
    category: Option<&str>,
    app: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> Result<String, String> {
    if writer_pid == 0 {
        return Err("invalid writer-pid: 0 (must be >= 1)".into());
    }
    // Epoch 0 is never a real publish stamp; readers fail
    // closed on it, so rendering it is a false-ready seam
    // (proof36).
    if updated_epoch_secs == 0 {
        return Err("invalid updated-epoch-secs: 0".into());
    }
    let body = render_body_launch(child, date, hour, decision, category, app)?;
    Ok(format!(
        "crabby-family-gate 3\n{body}writer-pid\t{writer_pid}\n\
         updated-epoch-secs\t{updated_epoch_secs}\n"
    ))
}

fn now_epoch_secs() -> u64 {
    foundation::time::now_unix_u64()
}

/// Render stamped with this process and the current epoch.
pub fn render_family_gate(
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
) -> Result<String, String> {
    render_family_gate_stamped(
        child,
        date,
        hour,
        decision,
        category,
        std::process::id(),
        now_epoch_secs(),
    )
}

/// Publish an already-computed `decision` for `child` at
/// `date`/`hour` to [`family_gate_file`] with the guarded
/// atomic 0600 write, returning the rendered seam text (so a
/// caller that republishes on change can dedup against it).
/// Invalid input is an [`io::ErrorKind::InvalidInput`] error
/// and nothing is written. This is the publish half of
/// [`publish_family_gate`] for callers that already hold a
/// decision, such as the session-services tick.
pub fn publish_family_gate_decision(
    roots: &BackendRoots,
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
) -> io::Result<String> {
    publish_family_gate_decision_at(
        roots,
        child,
        date,
        hour,
        decision,
        category,
        std::process::id(),
        now_epoch_secs(),
    )
}

/// [`publish_family_gate_decision`] with an explicit stamp,
/// for the session loop (tick epoch) and tests.
#[allow(clippy::too_many_arguments)]
pub fn publish_family_gate_decision_at(
    roots: &BackendRoots,
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyDecision,
    category: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> io::Result<String> {
    publish_family_gate_launch_decision_at(
        roots,
        child,
        date,
        hour,
        &as_launch(decision),
        category,
        None,
        writer_pid,
        updated_epoch_secs,
    )
}

/// [`publish_family_gate_decision_at`] for a launch decision
/// with its checked app identity (`None` = no identity was
/// supplied; the seam then records `app none` and launch
/// readers treat every app as unchecked).
#[allow(clippy::too_many_arguments)]
pub fn publish_family_gate_launch_decision_at(
    roots: &BackendRoots,
    child: &str,
    date: &str,
    hour: u8,
    decision: &FamilyLaunchDecision,
    category: Option<&str>,
    app: Option<&str>,
    writer_pid: u32,
    updated_epoch_secs: u64,
) -> io::Result<String> {
    let text = render_family_gate_launch_stamped(
        child,
        date,
        hour,
        decision,
        category,
        app,
        writer_pid,
        updated_epoch_secs,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    write_atomic_0600(&family_gate_file(roots), &text).map_err(io::Error::other)?;
    Ok(text)
}

/// Compute the current decision for `child` at `date`/`hour`
/// (via `family_usage::family_decision_now`, so tracked usage
/// counts and corrupt usage fails closed) and publish it to
/// [`family_gate_file`] with the guarded atomic 0600 write.
/// Invalid input is an error and nothing is written. Returns
/// the decision that was published.
pub fn publish_family_gate(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    date: &str,
    category: Option<&str>,
) -> io::Result<FamilyDecision> {
    validate_inputs(child, date, hour, category)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let decision = family_decision_now(roots, child, hour, date, category);
    publish_family_gate_decision(roots, child, date, hour, &decision, category)?;
    Ok(decision)
}

/// Compute the current launch decision for `child` launching
/// exactly `app` at `date`/`hour` (via
/// `family_usage::family_launch_decision_now`, so tracked
/// usage counts, the allowed-apps list is consulted, and
/// corrupt family state publishes as `corrupt-state`) and
/// publish it, with the checked identity, to
/// [`family_gate_file`]. Invalid input is an error and
/// nothing is written. Returns the decision published.
pub fn publish_family_gate_launch(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    date: &str,
    category: Option<&str>,
    app: &str,
) -> io::Result<FamilyLaunchDecision> {
    validate_inputs(child, date, hour, category)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    validate_app(Some(app)).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let decision = family_launch_decision_now(roots, child, hour, date, category, app);
    publish_family_gate_launch_decision_at(
        roots,
        child,
        date,
        hour,
        &decision,
        category,
        Some(app),
        std::process::id(),
        now_epoch_secs(),
    )?;
    Ok(decision)
}

/// Most decisions one digest folds in; extra input is
/// reported through `truncated`, never silently dropped.
pub const MAX_GATE_DIGEST_DECISIONS: usize = 256;

/// Most hour samples one coverage summary folds in.
pub const MAX_GATE_COVERAGE_HOURS: usize = 512;

/// Age past which readers fail closed on an unrefreshed
/// gate stamp (see module docs).
pub const GATE_STALE_AFTER_SECS: u64 = 600;

/// Counts-only digest of a batch of launch decisions, for
/// panel/log surfaces that must not echo child, category,
/// or app names. Pure and additive: it judges nothing and
/// publishes nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyGateDecisionDigest {
    pub considered: u32,
    pub truncated: bool,
    pub allowed: u32,
    pub bedtime: u32,
    pub screen_time_exhausted: u32,
    pub category_blocked: u32,
    pub app_not_allowed: u32,
    pub corrupt_state: u32,
    pub no_profile: u32,
    /// Allowed decisions carrying a plausible remainder
    /// (1..=1440 minutes, the renderable range).
    pub allowed_with_remaining: u32,
    /// Allowed decisions whose remainder is absent.
    pub allowed_unbounded: u32,
    /// Allowed decisions with an implausible remainder
    /// (0 or over a day); the render path refuses these.
    pub allowed_anomalous_remaining: u32,
    pub min_remaining_mins: Option<u32>,
    pub max_remaining_mins: Option<u32>,
}

impl FamilyGateDecisionDigest {
    /// Decisions that block a session or launch. `no_profile`
    /// counts as blocked, matching the session watcher.
    pub fn blocked(&self) -> u32 {
        self.bedtime
            .saturating_add(self.screen_time_exhausted)
            .saturating_add(self.category_blocked)
            .saturating_add(self.app_not_allowed)
            .saturating_add(self.corrupt_state)
            .saturating_add(self.no_profile)
    }

    /// `(token, count)` pairs in the seam's fixed token
    /// order, including zero counts, so a surface can render
    /// a stable table without sorting or name echo.
    pub fn token_counts(&self) -> [(&'static str, u32); 7] {
        [
            ("allowed", self.allowed),
            ("bedtime", self.bedtime),
            ("screen-time-exhausted", self.screen_time_exhausted),
            ("category-blocked", self.category_blocked),
            ("app-not-allowed", self.app_not_allowed),
            ("corrupt-state", self.corrupt_state),
            ("no-profile", self.no_profile),
        ]
    }
}

/// Fold `decisions` into a [`FamilyGateDecisionDigest`].
/// At most [`MAX_GATE_DIGEST_DECISIONS`] are considered;
/// payload strings (blocked category, refused app, corrupt
/// detail) are counted by kind only and never copied out.
pub fn family_gate_decision_digest(decisions: &[FamilyLaunchDecision]) -> FamilyGateDecisionDigest {
    let mut digest = FamilyGateDecisionDigest {
        truncated: decisions.len() > MAX_GATE_DIGEST_DECISIONS,
        ..Default::default()
    };
    for decision in decisions.iter().take(MAX_GATE_DIGEST_DECISIONS) {
        digest.considered = digest.considered.saturating_add(1);
        match decision {
            FamilyLaunchDecision::Allowed { remaining_mins } => {
                digest.allowed = digest.allowed.saturating_add(1);
                match remaining_mins {
                    None => {
                        digest.allowed_unbounded = digest.allowed_unbounded.saturating_add(1);
                    }
                    Some(remaining) if (1..=1440).contains(remaining) => {
                        digest.allowed_with_remaining =
                            digest.allowed_with_remaining.saturating_add(1);
                        digest.min_remaining_mins = Some(
                            digest
                                .min_remaining_mins
                                .map_or(*remaining, |m| m.min(*remaining)),
                        );
                        digest.max_remaining_mins = Some(
                            digest
                                .max_remaining_mins
                                .map_or(*remaining, |m| m.max(*remaining)),
                        );
                    }
                    Some(_) => {
                        digest.allowed_anomalous_remaining =
                            digest.allowed_anomalous_remaining.saturating_add(1);
                    }
                }
            }
            FamilyLaunchDecision::Bedtime => {
                digest.bedtime = digest.bedtime.saturating_add(1);
            }
            FamilyLaunchDecision::ScreenTimeExhausted => {
                digest.screen_time_exhausted = digest.screen_time_exhausted.saturating_add(1);
            }
            FamilyLaunchDecision::CategoryBlocked(_) => {
                digest.category_blocked = digest.category_blocked.saturating_add(1);
            }
            FamilyLaunchDecision::AppNotAllowed(_) => {
                digest.app_not_allowed = digest.app_not_allowed.saturating_add(1);
            }
            FamilyLaunchDecision::CorruptState(_) => {
                digest.corrupt_state = digest.corrupt_state.saturating_add(1);
            }
            FamilyLaunchDecision::NoProfile => {
                digest.no_profile = digest.no_profile.saturating_add(1);
            }
        }
    }
    digest
}

/// Which hours of a day a set of gate samples covers, for
/// spotting schedule gaps without echoing any identity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FamilyGateHourCoverage {
    pub considered: u32,
    pub truncated: bool,
    /// Samples outside 0..=23; counted, never wrapped.
    pub invalid_hours: u32,
    /// Distinct valid hours present, 0..=24.
    pub covered_hours: u32,
    /// Valid hours with no sample, ascending.
    pub missing_hours: Vec<u8>,
    /// Longest run of consecutive covered hours; runs do
    /// not wrap past midnight.
    pub longest_covered_run: u32,
}

/// Summarize hour coverage of `hours`. At most
/// [`MAX_GATE_COVERAGE_HOURS`] samples are considered.
pub fn family_gate_hour_coverage(hours: &[u8]) -> FamilyGateHourCoverage {
    let mut seen = [false; 24];
    let mut coverage = FamilyGateHourCoverage {
        truncated: hours.len() > MAX_GATE_COVERAGE_HOURS,
        ..Default::default()
    };
    for &hour in hours.iter().take(MAX_GATE_COVERAGE_HOURS) {
        coverage.considered = coverage.considered.saturating_add(1);
        match seen.get_mut(usize::from(hour)) {
            Some(slot) => *slot = true,
            None => {
                coverage.invalid_hours = coverage.invalid_hours.saturating_add(1);
            }
        }
    }
    let mut run = 0u32;
    for (hour, &present) in seen.iter().enumerate() {
        if present {
            coverage.covered_hours = coverage.covered_hours.saturating_add(1);
            run = run.saturating_add(1);
            coverage.longest_covered_run = coverage.longest_covered_run.max(run);
        } else {
            run = 0;
            coverage.missing_hours.push(hour as u8);
        }
    }
    coverage
}

/// What a gate publisher should do next, planned purely
/// from the last stamp; planning publishes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyGateRefreshPlan {
    /// The verdict changed: publish immediately.
    PublishChanged,
    /// Unchanged but the stamp is at/past the refresh
    /// cadence (or already stale): republish the stamp.
    PublishRefresh { age_secs: u64, stale: bool },
    /// Unchanged and fresh: wait this many seconds.
    Wait { due_in_secs: u64 },
    /// The clock moved backwards past the stamp; readers
    /// fail closed on skew, so republish rather than wait.
    PublishClockSkew { skew_secs: u64 },
}

/// Plan the next gate publish from `last_published_epoch_secs`
/// (0 = never published), `now_epoch_secs`, and whether the
/// verdict body changed since the last publish.
pub fn family_gate_refresh_plan(
    last_published_epoch_secs: u64,
    now_epoch_secs: u64,
    verdict_changed: bool,
) -> FamilyGateRefreshPlan {
    if verdict_changed || last_published_epoch_secs == 0 {
        return FamilyGateRefreshPlan::PublishChanged;
    }
    if now_epoch_secs < last_published_epoch_secs {
        return FamilyGateRefreshPlan::PublishClockSkew {
            skew_secs: last_published_epoch_secs.saturating_sub(now_epoch_secs),
        };
    }
    let age_secs = now_epoch_secs.saturating_sub(last_published_epoch_secs);
    if age_secs >= GATE_REFRESH_SECS {
        FamilyGateRefreshPlan::PublishRefresh {
            age_secs,
            stale: age_secs > GATE_STALE_AFTER_SECS,
        }
    } else {
        FamilyGateRefreshPlan::Wait {
            due_in_secs: GATE_REFRESH_SECS.saturating_sub(age_secs),
        }
    }
}

#[cfg(test)]
mod family_scope_tests {
    use super::*;

    #[test]
    fn digest_empty_and_counts_without_payload_echo() {
        let empty = family_gate_decision_digest(&[]);
        assert_eq!(empty.considered, 0);
        assert_eq!(empty.blocked(), 0);
        assert_eq!(empty.min_remaining_mins, None);
        let digest = family_gate_decision_digest(&[
            FamilyLaunchDecision::Allowed {
                remaining_mins: Some(30),
            },
            FamilyLaunchDecision::Allowed {
                remaining_mins: None,
            },
            FamilyLaunchDecision::Allowed {
                remaining_mins: Some(0),
            },
            FamilyLaunchDecision::CategoryBlocked("games".into()),
            FamilyLaunchDecision::AppNotAllowed("example.app".into()),
            FamilyLaunchDecision::CorruptState("detail".into()),
            FamilyLaunchDecision::NoProfile,
        ]);
        assert_eq!(digest.considered, 7);
        assert_eq!(digest.allowed, 3);
        assert_eq!(digest.allowed_with_remaining, 1);
        assert_eq!(digest.allowed_unbounded, 1);
        assert_eq!(digest.allowed_anomalous_remaining, 1);
        assert_eq!(digest.blocked(), 4);
        assert_eq!(digest.token_counts()[0], ("allowed", 3));
        assert_eq!(digest.token_counts()[6], ("no-profile", 1));
    }

    #[test]
    fn digest_caps_input_and_tracks_remaining_range() {
        let many: Vec<FamilyLaunchDecision> = (0..300)
            .map(|i| FamilyLaunchDecision::Allowed {
                remaining_mins: Some((i % 60) + 1),
            })
            .collect();
        let digest = family_gate_decision_digest(&many);
        assert!(digest.truncated);
        assert_eq!(digest.considered as usize, MAX_GATE_DIGEST_DECISIONS);
        assert_eq!(digest.min_remaining_mins, Some(1));
        assert_eq!(digest.max_remaining_mins, Some(60));
    }

    #[test]
    fn hour_coverage_orders_missing_and_counts_invalid() {
        let coverage = family_gate_hour_coverage(&[9, 8, 8, 24, 255, 10, 20]);
        assert_eq!(coverage.considered, 7);
        assert_eq!(coverage.invalid_hours, 2);
        assert_eq!(coverage.covered_hours, 4);
        assert_eq!(coverage.longest_covered_run, 3);
        assert_eq!(coverage.missing_hours.first(), Some(&0));
        assert!(coverage
            .missing_hours
            .windows(2)
            .all(|pair| pair[0] < pair[1]));
        let empty = family_gate_hour_coverage(&[]);
        assert_eq!(empty.covered_hours, 0);
        assert_eq!(empty.missing_hours.len(), 24);
    }

    #[test]
    fn hour_coverage_caps_input() {
        let many = vec![3u8; MAX_GATE_COVERAGE_HOURS + 10];
        let coverage = family_gate_hour_coverage(&many);
        assert!(coverage.truncated);
        assert_eq!(coverage.considered as usize, MAX_GATE_COVERAGE_HOURS);
        assert_eq!(coverage.covered_hours, 1);
    }

    #[test]
    fn refresh_plan_covers_change_wait_refresh_stale_and_skew() {
        assert_eq!(
            family_gate_refresh_plan(1_000, 1_010, true),
            FamilyGateRefreshPlan::PublishChanged
        );
        assert_eq!(
            family_gate_refresh_plan(0, 1_010, false),
            FamilyGateRefreshPlan::PublishChanged
        );
        assert_eq!(
            family_gate_refresh_plan(1_000, 1_060, false),
            FamilyGateRefreshPlan::Wait { due_in_secs: 60 }
        );
        assert_eq!(
            family_gate_refresh_plan(1_000, 1_120, false),
            FamilyGateRefreshPlan::PublishRefresh {
                age_secs: 120,
                stale: false
            }
        );
        assert_eq!(
            family_gate_refresh_plan(1_000, 2_000, false),
            FamilyGateRefreshPlan::PublishRefresh {
                age_secs: 1_000,
                stale: true
            }
        );
        assert_eq!(
            family_gate_refresh_plan(1_000, 900, false),
            FamilyGateRefreshPlan::PublishClockSkew { skew_secs: 100 }
        );
        assert_eq!(
            family_gate_refresh_plan(u64::MAX, u64::MAX, false),
            FamilyGateRefreshPlan::Wait {
                due_in_secs: GATE_REFRESH_SECS
            }
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_family;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-familygate-{tag}-{}-{}",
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

    fn seed_family(r: &BackendRoots) {
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.bedtime = Some(settings_family::BedtimeWindow::new(20, 7).unwrap());
        kid.blocked_categories = vec!["games".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "family"),
            s.to_text(),
        )
        .unwrap();
    }

    #[test]
    fn render_exact_bytes_each_decision() {
        let cases: [(FamilyDecision, Option<&str>, &str, &str, &str); 6] = [
            (
                FamilyDecision::Allowed {
                    remaining_mins: Some(45),
                },
                Some("school"),
                "allowed",
                "45",
                "school",
            ),
            (
                FamilyDecision::Allowed {
                    remaining_mins: None,
                },
                None,
                "allowed",
                "none",
                "none",
            ),
            (FamilyDecision::Bedtime, None, "bedtime", "none", "none"),
            (
                FamilyDecision::ScreenTimeExhausted,
                Some("school"),
                "screen-time-exhausted",
                "none",
                "school",
            ),
            (
                FamilyDecision::CategoryBlocked("games".into()),
                Some("games"),
                "category-blocked",
                "none",
                "games",
            ),
            (
                FamilyDecision::NoProfile,
                None,
                "no-profile",
                "none",
                "none",
            ),
        ];
        for (decision, category, token, remaining, rendered_category) in cases {
            let text = render_family_gate_stamped(
                "Kid",
                "2026-12-18",
                12,
                &decision,
                category,
                4242,
                1_000_000,
            )
            .unwrap();
            assert_eq!(
                text,
                format!(
                    "crabby-family-gate 3\n\
                     child\tKid\n\
                     date\t2026-12-18\n\
                     hour\t12\n\
                     decision\t{token}\n\
                     remaining-mins\t{remaining}\n\
                     category\t{rendered_category}\n\
                     app\tnone\n\
                     writer-pid\t4242\n\
                     updated-epoch-secs\t1000000\n"
                ),
                "{decision:?}"
            );
        }
        // CategoryBlocked renders the blocked category even
        // when the caller passes none.
        let text = render_family_gate(
            "Kid",
            "2026-12-18",
            0,
            &FamilyDecision::CategoryBlocked("games".into()),
            None,
        )
        .unwrap();
        assert!(text.contains("category\tgames\n"), "{text:?}");
        assert!(text.starts_with("crabby-family-gate 3\n"), "{text:?}");
        assert!(text.contains("hour\t0\n"), "{text:?}");
    }

    #[test]
    fn render_rejects_invalid_inputs() {
        let allowed = FamilyDecision::Allowed {
            remaining_mins: Some(1),
        };
        for child in ["", "a\tb", "a\nb", "a\u{7}b"] {
            assert!(
                render_family_gate(child, "2026-12-18", 12, &allowed, None).is_err(),
                "{child:?}"
            );
        }
        assert!(render_family_gate(&"x".repeat(65), "2026-12-18", 12, &allowed, None).is_err());
        assert!(render_family_gate(&"x".repeat(64), "2026-12-18", 12, &allowed, None).is_ok());
        for category in ["", "none", "a\tb", "a\nb"] {
            assert!(
                render_family_gate("Kid", "2026-12-18", 12, &allowed, Some(category)).is_err(),
                "{category:?}"
            );
        }
        assert!(
            render_family_gate("Kid", "2026-12-18", 12, &allowed, Some(&"y".repeat(65))).is_err()
        );
        for date in [
            "",
            "2026-2-18",
            "2026/12/18",
            "2026-13-01",
            "2026-02-29",
            "2026-04-31",
            "0000-01-01",
            "2026-12-18x",
        ] {
            assert!(
                render_family_gate("Kid", date, 12, &allowed, None).is_err(),
                "{date:?}"
            );
        }
        // Leap day in a leap year is real.
        assert!(render_family_gate("Kid", "2028-02-29", 23, &allowed, None).is_ok());
        assert!(render_family_gate("Kid", "2026-12-18", 24, &allowed, None).is_err());
    }

    #[test]
    fn publish_round_trip_exact_content_and_mode() {
        let r = roots("roundtrip");
        seed_family(&r);
        let decision = publish_family_gate(&r, "Kid", 12, "2026-12-18", Some("school")).unwrap();
        assert_eq!(
            decision,
            FamilyDecision::Allowed {
                remaining_mins: Some(60)
            }
        );
        let path = family_gate_file(&r);
        assert_eq!(path, r.state_dir.join("family-gate.txt"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.starts_with(
                "crabby-family-gate 3\nchild\tKid\ndate\t2026-12-18\nhour\t12\n\
                 decision\tallowed\nremaining-mins\t60\ncategory\tschool\napp\tnone\nwriter-pid\t"
            ),
            "{text:?}"
        );
        assert!(text.contains("\nupdated-epoch-secs\t"), "{text:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Republishing replaces the snapshot atomically.
        let decision = publish_family_gate(&r, "Kid", 21, "2026-12-18", None).unwrap();
        assert_eq!(decision, FamilyDecision::Bedtime);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("decision\tbedtime\n"), "{text:?}");
        assert!(text.contains("remaining-mins\tnone\n"), "{text:?}");
        assert!(
            text.contains("category\tnone\napp\tnone\nwriter-pid\t"),
            "{text:?}"
        );
    }

    #[test]
    fn publish_no_profile() {
        let r = roots("noprofile");
        let decision = publish_family_gate(&r, "Ghost", 12, "2026-12-18", None).unwrap();
        assert_eq!(decision, FamilyDecision::NoProfile);
        let text = std::fs::read_to_string(family_gate_file(&r)).unwrap();
        assert!(
            text.starts_with(
                "crabby-family-gate 3\nchild\tGhost\ndate\t2026-12-18\nhour\t12\n\
                 decision\tno-profile\nremaining-mins\tnone\ncategory\tnone\napp\tnone\nwriter-pid\t"
            ),
            "{text:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn publish_symlinked_target_refused_victim_intact() {
        let r = roots("symlink-target");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let victim = r.state_dir.parent().unwrap().join("victim.txt");
        std::fs::write(&victim, "victim\n").unwrap();
        std::os::unix::fs::symlink(&victim, family_gate_file(&r)).unwrap();
        assert!(publish_family_gate(&r, "Kid", 12, "2026-12-18", None).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim\n");
        // Symlinked state dir: cannot redirect the write.
        let r = roots("symlink-parent");
        let victim_dir = r.state_dir.parent().unwrap().join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::create_dir_all(r.state_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &r.state_dir).unwrap();
        assert!(publish_family_gate(&r, "Kid", 12, "2026-12-18", None).is_err());
        assert!(!victim_dir.join("family-gate.txt").exists());
    }

    #[test]
    fn publish_invalid_input_writes_nothing() {
        let r = roots("invalid");
        seed_family(&r);
        for (child, hour, date, category) in [
            ("", 12, "2026-12-18", None),
            ("a\tb", 12, "2026-12-18", None),
            ("Kid", 24, "2026-12-18", None),
            ("Kid", 12, "2026-02-29", None),
            ("Kid", 12, "not-a-date", None),
            ("Kid", 12, "2026-12-18", Some("none")),
            ("Kid", 12, "2026-12-18", Some("")),
            ("Kid", 12, "2026-12-18", Some("a\nb")),
        ] {
            assert!(
                publish_family_gate(&r, child, hour, date, category).is_err(),
                "{child:?} {hour} {date:?} {category:?}"
            );
            assert!(!family_gate_file(&r).exists());
        }
        let long = "x".repeat(65);
        assert!(publish_family_gate(&r, &long, 12, "2026-12-18", None).is_err());
        assert!(!family_gate_file(&r).exists());
    }

    #[test]
    fn publish_decision_returns_rendered_text_and_validates() {
        let r = roots("publish-decision");
        // No profile seeded: the supplied decision is
        // published as-is, not recomputed.
        let decision = FamilyDecision::Allowed {
            remaining_mins: Some(9),
        };
        let text = publish_family_gate_decision_at(
            &r,
            "Kid",
            "2026-12-18",
            12,
            &decision,
            Some("school"),
            4242,
            1_000_000,
        )
        .unwrap();
        assert_eq!(
            text,
            render_family_gate_stamped(
                "Kid",
                "2026-12-18",
                12,
                &decision,
                Some("school"),
                4242,
                1_000_000
            )
            .unwrap()
        );
        // Dedup key ignores the stamp; pid 0 is refused.
        assert_eq!(
            family_gate_dedup_key("Kid", "2026-12-18", 12, &decision, Some("school")).unwrap(),
            "child\tKid\ndate\t2026-12-18\nhour\t12\ndecision\tallowed\n\
             remaining-mins\t9\ncategory\tschool\napp\tnone\n"
        );
        assert!(
            render_family_gate_stamped("Kid", "2026-12-18", 12, &decision, None, 0, 1_000_000)
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(family_gate_file(&r)).unwrap(), text);
        // Invalid input: InvalidInput, existing file untouched.
        let error =
            publish_family_gate_decision(&r, "Kid", "2026-02-29", 12, &decision, None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read_to_string(family_gate_file(&r)).unwrap(), text);
    }
    #[test]
    fn publish_launch_threads_app_identity_and_corrupt_state() {
        let r = roots("launch");
        // Kid: Paint-only allowlist, no bedtime/cap interference.
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            s.to_text(),
        )
        .unwrap();
        // Allowed app: identity recorded beside the verdict.
        let decision =
            publish_family_gate_launch(&r, "Kid", 12, "2026-12-18", None, "Paint").unwrap();
        assert_eq!(
            decision,
            FamilyLaunchDecision::Allowed {
                remaining_mins: None
            }
        );
        let text = std::fs::read_to_string(family_gate_file(&r)).unwrap();
        assert!(text.starts_with("crabby-family-gate 3\n"), "{text:?}");
        assert!(text.contains("decision\tallowed\n"), "{text:?}");
        assert!(text.contains("app\tPaint\n"), "{text:?}");
        // Disallowed app: refusal token plus exact identity.
        let decision =
            publish_family_gate_launch(&r, "Kid", 12, "2026-12-18", None, "Browser").unwrap();
        assert_eq!(
            decision,
            FamilyLaunchDecision::AppNotAllowed("Browser".into())
        );
        let text = std::fs::read_to_string(family_gate_file(&r)).unwrap();
        assert!(text.contains("decision\tapp-not-allowed\n"), "{text:?}");
        assert!(text.contains("app\tBrowser\n"), "{text:?}");
        // Corrupt family state publishes corrupt-state, not bedtime.
        std::fs::write(
            crate::settings_applet_backends::state_file(&r, "family"),
            "family.child=garbage\n",
        )
        .unwrap();
        let decision =
            publish_family_gate_launch(&r, "Kid", 12, "2026-12-18", None, "Paint").unwrap();
        assert!(matches!(decision, FamilyLaunchDecision::CorruptState(_)));
        let text = std::fs::read_to_string(family_gate_file(&r)).unwrap();
        assert!(text.contains("decision\tcorrupt-state\n"), "{text:?}");
        assert!(text.contains("app\tPaint\n"), "{text:?}");
        // Invalid/reserved/mismatched identities write nothing new.
        for app in ["", "none", "a\tb", &"x".repeat(97)] {
            assert!(
                publish_family_gate_launch(&r, "Kid", 12, "2026-12-18", None, app).is_err(),
                "{app:?}"
            );
            assert_eq!(std::fs::read_to_string(family_gate_file(&r)).unwrap(), text);
        }
        assert!(render_family_gate_launch_stamped(
            "Kid",
            "2026-12-18",
            12,
            &FamilyLaunchDecision::AppNotAllowed("Browser".into()),
            None,
            Some("Paint"),
            4242,
            1_000_000,
        )
        .is_err());
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_bidi_identity_and_sentinel_bypass_refused() {
        let d = FamilyDecision::Allowed {
            remaining_mins: Some(30),
        };
        assert!(
            render_family_gate_stamped("sam\u{202e}max", "2026-12-18", 12, &d, None, 0, 1_000_000)
                .is_err(),
            "bidi child name rendered into gate seam"
        );
        assert!(
            validate_app(Some("none\u{200b}")).is_err(),
            "zero-width sentinel bypass accepted"
        );
        assert!(validate_category(Some("games\u{202e}")).is_err());
    }
}

#[cfg(test)]
mod proof35_tests {
    use super::*;
    #[test]
    fn proof35_gate_category_mismatch_refused() {
        let d = FamilyLaunchDecision::CategoryBlocked("games".into());
        assert!(
            render_family_gate_launch_stamped(
                "Kid",
                "2026-12-18",
                12,
                &d,
                Some("school"),
                Some("Paint"),
                1,
                1_000_000
            )
            .is_err(),
            "category mismatch silently rendered the decision's category"
        );
    }
    #[test]
    fn proof35_gate_padded_sentinel_and_identity_refused() {
        let d = FamilyLaunchDecision::Allowed {
            remaining_mins: Some(30),
        };
        for (child, app) in [
            ("Kid", Some(" none")),
            ("Kid", Some("None")),
            (" Kid ", Some("Paint")),
        ] {
            assert!(
                render_family_gate_launch_stamped(
                    child,
                    "2026-12-18",
                    12,
                    &d,
                    None,
                    app,
                    1,
                    1_000_000
                )
                .is_err(),
                "padded/sentinel identity rendered: {child:?} {app:?}"
            );
        }
        assert!(
            render_family_gate_launch_stamped(
                "Kid\u{2028}Evil",
                "2026-12-18",
                12,
                &d,
                None,
                Some("Paint"),
                1,
                1_000_000
            )
            .is_err(),
            "line-separator identity rendered"
        );
    }
    #[test]
    fn proof35_gate_allowed_with_zero_remaining_refused() {
        let d = FamilyDecision::Allowed {
            remaining_mins: Some(0),
        };
        assert!(
            render_family_gate_stamped("Kid", "2026-12-18", 12, &d, None, 1, 1_000_000).is_err(),
            "allowed with zero minutes remaining rendered as ready"
        );
        let d = FamilyLaunchDecision::Allowed {
            remaining_mins: Some(0),
        };
        assert!(render_family_gate_launch_stamped(
            "Kid",
            "2026-12-18",
            12,
            &d,
            None,
            Some("Paint"),
            1,
            1_000_000
        )
        .is_err());
    }
}

#[cfg(test)]
mod proof36_tests {
    use super::*;
    #[test]
    fn proof36_gate_zero_stamp_and_impossible_child_refused() {
        let d = FamilyDecision::Allowed {
            remaining_mins: Some(30),
        };
        // Epoch 0 is never a real publish stamp; readers fail
        // closed on it, so rendering it is a false-ready seam.
        assert!(
            render_family_gate_stamped("Kid", "2026-12-18", 12, &d, None, 1, 0).is_err(),
            "zero publish stamp rendered"
        );
        // Child names the family model can never hold (=/:)
        // or the reserved sentinel must not publish Allowed.
        for child in ["a=b", "a:b", "none", "None"] {
            assert!(
                render_family_gate_stamped(child, "2026-12-18", 12, &d, None, 1, 1_000_000)
                    .is_err(),
                "impossible child identity rendered: {child:?}"
            );
        }
    }
    #[test]
    fn proof36_gate_publish_zero_stamp_writes_nothing() {
        let base = std::env::temp_dir().join(format!(
            "crabby-proof36-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let r = BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        };
        let d = FamilyDecision::Allowed {
            remaining_mins: Some(30),
        };
        let err = publish_family_gate_decision_at(&r, "Kid", "2026-12-18", 12, &d, None, 1, 0)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!family_gate_file(&r).exists());
    }
}

#[cfg(test)]
mod chief1541_lane5b_tests {
    use super::*;

    #[test]
    fn chief1541_now_epoch_secs_delegates_to_foundation() {
        // Sane wall clock (after 2023-11) and identical to
        // the foundation helper it now delegates to, modulo
        // a one-second tick between the two calls.
        let a = now_epoch_secs();
        let b = foundation::time::now_unix_u64();
        assert!(a > 1_700_000_000, "{a}");
        assert!(a.abs_diff(b) <= 1, "{a} vs {b}");
    }
}

/// Additive warning-schedule and stamp-batch planners.
/// Planning/digesting only: nothing is published, and no
/// child, category, or app name is ever echoed.
pub mod gate_warning_stamp_planners {
    use super::{launch_decision_token, GATE_REFRESH_SECS, GATE_STALE_AFTER_SECS};
    use crate::settings_applet_consumers::FamilyLaunchDecision;

    /// Remaining-minute marks at which a surface warns
    /// before screen time runs out, descending.
    pub const GATE_WARNING_MARKS_MINS: [u32; 5] = [60, 30, 15, 5, 1];
    /// Most stamps one batch digest folds in.
    pub const MAX_GATE_STAMP_BATCH: usize = 256;

    /// Warning schedule planned from one launch decision.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum FamilyGateWarningPlan {
        /// Blocked (or no profile): warn with this seam
        /// token now; there is no countdown to schedule.
        BlockedNow { token: &'static str },
        /// Allowed with no known remainder: no marks.
        AllowedUnbounded,
        /// Allowed with a plausible remainder. `warn_at`
        /// holds the marks still ahead (descending, each
        /// strictly below `remaining_mins`); `due_now` is
        /// true when the remainder is at or under the
        /// smallest mark, so a warning is already owed.
        AllowedCountdown {
            remaining_mins: u32,
            warn_at: Vec<u32>,
            due_now: bool,
        },
        /// Allowed with an implausible remainder (0 or over
        /// a day) the render path refuses: surface the
        /// anomaly instead of scheduling around it.
        AnomalousRemaining { remaining_mins: u32 },
    }

    /// Plan warnings for `decision`. Pure and bounded: the
    /// mark list is a fixed five entries, payload strings
    /// are never copied out.
    pub fn plan_family_gate_warnings(decision: &FamilyLaunchDecision) -> FamilyGateWarningPlan {
        match decision {
            FamilyLaunchDecision::Allowed { remaining_mins } => match remaining_mins {
                None => FamilyGateWarningPlan::AllowedUnbounded,
                Some(remaining) if (1..=1440).contains(remaining) => {
                    FamilyGateWarningPlan::AllowedCountdown {
                        remaining_mins: *remaining,
                        warn_at: GATE_WARNING_MARKS_MINS
                            .iter()
                            .copied()
                            .filter(|mark| mark < remaining)
                            .collect(),
                        due_now: *remaining <= GATE_WARNING_MARKS_MINS[4],
                    }
                }
                Some(remaining) => FamilyGateWarningPlan::AnomalousRemaining {
                    remaining_mins: *remaining,
                },
            },
            other => FamilyGateWarningPlan::BlockedNow {
                token: launch_decision_token(other).0,
            },
        }
    }

    /// Counts-only digest of a batch of gate stamps, each
    /// `(last_published_epoch_secs, now_epoch_secs)` with
    /// 0 meaning never published. Ages use saturating
    /// arithmetic; skewed stamps count separately and
    /// contribute no age.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct FamilyGateStampDigest {
        pub considered: u32,
        pub truncated: bool,
        pub never_published: u32,
        pub fresh: u32,
        pub refresh_due: u32,
        pub stale: u32,
        pub clock_skewed: u32,
        pub min_age_secs: Option<u64>,
        pub max_age_secs: Option<u64>,
    }

    impl FamilyGateStampDigest {
        /// Stamps a reader would fail closed on: stale,
        /// skewed, or never published.
        pub fn fail_closed(&self) -> u32 {
            self.stale
                .saturating_add(self.clock_skewed)
                .saturating_add(self.never_published)
        }
    }

    /// Fold `stamps` into a [`FamilyGateStampDigest`], at
    /// most [`MAX_GATE_STAMP_BATCH`] entries, in one pass.
    pub fn family_gate_stamp_digest(stamps: &[(u64, u64)]) -> FamilyGateStampDigest {
        let mut digest = FamilyGateStampDigest {
            truncated: stamps.len() > MAX_GATE_STAMP_BATCH,
            ..Default::default()
        };
        for &(published, now) in stamps.iter().take(MAX_GATE_STAMP_BATCH) {
            digest.considered = digest.considered.saturating_add(1);
            if published == 0 {
                digest.never_published = digest.never_published.saturating_add(1);
                continue;
            }
            if now < published {
                digest.clock_skewed = digest.clock_skewed.saturating_add(1);
                continue;
            }
            let age = now.saturating_sub(published);
            digest.min_age_secs = Some(digest.min_age_secs.map_or(age, |m| m.min(age)));
            digest.max_age_secs = Some(digest.max_age_secs.map_or(age, |m| m.max(age)));
            if age > GATE_STALE_AFTER_SECS {
                digest.stale = digest.stale.saturating_add(1);
            } else if age >= GATE_REFRESH_SECS {
                digest.refresh_due = digest.refresh_due.saturating_add(1);
            } else {
                digest.fresh = digest.fresh.saturating_add(1);
            }
        }
        digest
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn warning_plan_countdown_blocked_and_anomalous() {
            assert_eq!(
                plan_family_gate_warnings(&FamilyLaunchDecision::Allowed {
                    remaining_mins: Some(45)
                }),
                FamilyGateWarningPlan::AllowedCountdown {
                    remaining_mins: 45,
                    warn_at: vec![30, 15, 5, 1],
                    due_now: false,
                }
            );
            assert_eq!(
                plan_family_gate_warnings(&FamilyLaunchDecision::Allowed {
                    remaining_mins: Some(1)
                }),
                FamilyGateWarningPlan::AllowedCountdown {
                    remaining_mins: 1,
                    warn_at: vec![],
                    due_now: true,
                }
            );
            assert_eq!(
                plan_family_gate_warnings(&FamilyLaunchDecision::Allowed {
                    remaining_mins: None
                }),
                FamilyGateWarningPlan::AllowedUnbounded
            );
            for bad in [0, 1441, u32::MAX] {
                assert_eq!(
                    plan_family_gate_warnings(&FamilyLaunchDecision::Allowed {
                        remaining_mins: Some(bad)
                    }),
                    FamilyGateWarningPlan::AnomalousRemaining {
                        remaining_mins: bad
                    }
                );
            }
            // Blocked payloads surface as tokens only.
            let plan =
                plan_family_gate_warnings(&FamilyLaunchDecision::CategoryBlocked("games".into()));
            assert_eq!(
                plan,
                FamilyGateWarningPlan::BlockedNow {
                    token: "category-blocked"
                }
            );
            assert_eq!(
                plan_family_gate_warnings(&FamilyLaunchDecision::NoProfile),
                FamilyGateWarningPlan::BlockedNow {
                    token: "no-profile"
                }
            );
        }

        #[test]
        fn stamp_digest_boundaries_and_flood_cap() {
            let digest = family_gate_stamp_digest(&[
                (0, 1_000),
                (1_000, 1_000),
                (1_000, 1_000 + GATE_REFRESH_SECS),
                (1_000, 1_000 + GATE_STALE_AFTER_SECS),
                (1_000, 1_000 + GATE_STALE_AFTER_SECS + 1),
                (2_000, 1_000),
                (1, u64::MAX),
            ]);
            assert_eq!(digest.considered, 7);
            assert_eq!(digest.never_published, 1);
            assert_eq!(digest.fresh, 1);
            assert_eq!(digest.refresh_due, 2);
            assert_eq!(digest.stale, 2);
            assert_eq!(digest.clock_skewed, 1);
            assert_eq!(digest.fail_closed(), 4);
            assert_eq!(digest.min_age_secs, Some(0));
            assert_eq!(digest.max_age_secs, Some(u64::MAX - 1));
            assert_eq!(family_gate_stamp_digest(&[]).considered, 0);
            let flood = vec![(1_000u64, 1_010u64); 100_000];
            let digest = family_gate_stamp_digest(&flood);
            assert_eq!(digest.considered, MAX_GATE_STAMP_BATCH as u32);
            assert!(digest.truncated);
            assert_eq!(digest.fresh, MAX_GATE_STAMP_BATCH as u32);
        }
    }
}
