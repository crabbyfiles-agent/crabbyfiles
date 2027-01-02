//! Guarded audit log for `policy_gate` decisions.
//!
//! `settings_applet_consumers::policy_gate` answers whether a
//! policy allows something, but leaves no trace of who asked
//! or what was decided. This module is that trace: one strict
//! tab-separated line per decision in
//! `<settings dir>/applets/policy-audit.txt`, beside the applet
//! state files and guarded the same way (bounded regular-file
//! read, symlinked parent/target refusal, atomic 0600
//! rewrite).
//!
//! Line format:
//!
//! ```text
//! secs<TAB>actor<TAB>policy_id<TAB>verdict<TAB>value-or-dash
//! ```
//!
//! `verdict` is `allowed`, `denied`, or `unconfigured`; the
//! value field carries the `PolicyGate::Allowed` payload, or
//! `-` when there is none (always `-` for the other verdicts).
//! Fields are validated before anything is written: bounded
//! length, non-empty, no tab/newline/control characters, no
//! leading or trailing space, and a value of exactly `-` is
//! refused because it would be indistinguishable from "no
//! value". A field that fails validation is an error and
//! nothing is written — values are never sanitized into the
//! log, so the log never contains a rewritten version of what
//! was decided.
//!
//! The log is bounded: at most [`MAX_LINES`] lines and
//! [`MAX_BYTES`] bytes. Appending past either cap rotates by
//! dropping the oldest entries and keeping the newest half.
//! Parsing is strict, mirroring `family_usage`: a malformed
//! line, an oversize file, or more than [`MAX_LINES`] entries
//! is corrupt state, every entry point returns `Err`, and the
//! file is never overwritten — the evidence is preserved for
//! a human to inspect or remove. A missing file is an empty
//! log.
//!
//! Honest limits: the file is owner-only (0600) but not
//! tamper-proof against the account that owns it — that
//! account can edit, truncate, or delete it, and only a
//! privileged helper or an append-only store could prevent
//! that. Rotation deliberately discards old entries, so this
//! is a recent-decisions trace, not a permanent record.
//! Read-modify-write takes no lock, so concurrent recorders
//! can lose an entry. The session-services loop records
//! through [`record_decision`]; shell-next15 wired the read
//! side (Settings audit card, CLI, sensitive agent verb) and
//! confirmed pruning through `shell_surfaces`.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use crate::settings_applet_backends::{read_bounded_regular, write_atomic_0600, BackendRoots};
use crate::settings_applet_consumers::{policy_gate, PolicyGate};

/// Hard cap on log lines. Appending past it rotates to the
/// newest half; a pre-existing file past it is corrupt.
pub const MAX_LINES: usize = 1000;

/// Hard cap on log size in bytes. Appending past it rotates;
/// a pre-existing file past it is corrupt.
pub const MAX_BYTES: usize = 256 * 1024;

const MAX_ACTOR_LEN: usize = 64;
const MAX_POLICY_ID_LEN: usize = 128;
const MAX_VALUE_LEN: usize = 256;

pub fn audit_file(roots: &BackendRoots) -> PathBuf {
    roots.state_dir.join("policy-audit.txt")
}

fn invalid_input(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn invalid_data(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// One audited verdict, mirroring [`PolicyGate`]'s shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditVerdict {
    Allowed,
    Denied,
    Unconfigured,
}

impl AuditVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditVerdict::Allowed => "allowed",
            AuditVerdict::Denied => "denied",
            AuditVerdict::Unconfigured => "unconfigured",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "allowed" => Some(AuditVerdict::Allowed),
            "denied" => Some(AuditVerdict::Denied),
            "unconfigured" => Some(AuditVerdict::Unconfigured),
            _ => None,
        }
    }

    pub fn from_id(text: &str) -> Option<Self> {
        Self::parse(text)
    }
}

/// One parsed audit line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// Epoch seconds supplied by the caller.
    pub secs: i64,
    /// Who asked (a component or agent name, caller-chosen).
    pub actor: String,
    pub policy_id: String,
    pub verdict: AuditVerdict,
    /// The `Allowed` payload, when the gate carried one.
    pub value: Option<String>,
}

/// Field rules shared by writing and strict parsing, so a
/// line this module writes always parses and a line it parses
/// could have been written: non-empty, at most `max` bytes,
/// no control characters (tab and newline included, which
/// keeps the line format safe), no leading/trailing space.
fn validate_field(name: &str, value: &str, max: usize) -> io::Result<()> {
    let ok = !value.is_empty()
        && value.len() <= max
        && value.chars().all(|c| {
            !c.is_control()
                && !(c.is_whitespace() && c != ' ')
                && !matches!(c,
                    '\u{00ad}' | '\u{061c}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}'
                    | '\u{feff}' | '\u{fe00}'..='\u{fe0f}'
                    | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
        })
        && !value.starts_with(' ')
        && !value.ends_with(' ');
    if ok {
        Ok(())
    } else {
        Err(invalid_input(format!(
            "invalid audit {name}: {value:?}",
            value = crate::core::bounded_echo(value)
        )))
    }
}

fn validate_value(value: &str) -> io::Result<()> {
    validate_field("value", value, MAX_VALUE_LEN)?;
    if value == "-" {
        return Err(invalid_input(
            "invalid audit value: \"-\" is the no-value marker".into(),
        ));
    }
    Ok(())
}

/// Refuse when any existing component of `dir` is a symlink,
/// not a directory, or a `..`, mirroring `family_usage` so
/// reads cannot be redirected through a planted link either.
/// Missing components are fine.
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

/// Load and strictly parse the log. A missing file is an
/// empty log; anything present but malformed, oversize,
/// non-regular, or behind a symlink is an error.
fn load_entries(roots: &BackendRoots) -> io::Result<Vec<AuditEntry>> {
    refuse_symlinked_parent(&roots.state_dir)?;
    let path = audit_file(roots);
    let Some(text) = read_bounded_regular(&path).map_err(io::Error::other)? else {
        return Ok(Vec::new());
    };
    let corrupt = |why: &str| {
        invalid_data(format!(
            "{:?} is corrupt ({why}); refusing to guess audit history",
            crate::core::bounded_path_echo(&path)
        ))
    };
    if text.len() > MAX_BYTES {
        return Err(corrupt("log exceeds the byte cap"));
    }
    // Canonical lines only (proof25): the writer ends every
    // line with \n; CRLF, a missing final newline, or a
    // blank line is not a log this module wrote.
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(corrupt("log does not end with a newline"));
    }
    let mut entries: Vec<AuditEntry> = Vec::new();
    let body = text.strip_suffix('\n').unwrap_or(&text);
    for line in if body.is_empty() && text.is_empty() {
        Vec::new()
    } else {
        body.split('\n').collect()
    } {
        if line.is_empty() {
            return Err(corrupt("blank line"));
        }
        if line.ends_with('\r') {
            return Err(corrupt("CRLF line ending"));
        }
        let mut fields = line.split('\t');
        let (Some(secs), Some(actor), Some(policy_id), Some(verdict), Some(value), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(corrupt(
                "line is not secs<TAB>actor<TAB>policy_id<TAB>verdict<TAB>value",
            ));
        };
        if secs.is_empty()
            || !secs.bytes().all(|c| c.is_ascii_digit())
            || (secs.len() > 1 && secs.starts_with('0'))
        {
            return Err(corrupt("secs is not a canonical decimal count"));
        }
        let secs: i64 = secs.parse().map_err(|_| corrupt("secs overflows"))?;
        validate_field("actor", actor, MAX_ACTOR_LEN).map_err(|_| corrupt("invalid actor"))?;
        validate_field("policy_id", policy_id, MAX_POLICY_ID_LEN)
            .map_err(|_| corrupt("invalid policy_id"))?;
        let verdict = AuditVerdict::parse(verdict).ok_or_else(|| corrupt("invalid verdict"))?;
        let value = match (verdict, value) {
            (_, "-") => None,
            (AuditVerdict::Allowed, v) => {
                validate_value(v).map_err(|_| corrupt("invalid value"))?;
                Some(v.to_string())
            }
            // Only an allowed gate carries a value; anything
            // else was not written by this module.
            _ => return Err(corrupt("non-allowed verdict carries a value")),
        };
        entries.push(AuditEntry {
            secs,
            actor: actor.to_string(),
            policy_id: policy_id.to_string(),
            verdict,
            value,
        });
        if entries.len() > MAX_LINES {
            return Err(corrupt("log exceeds the line cap"));
        }
    }
    Ok(entries)
}

fn serialize(entries: &[AuditEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\n",
            e.secs,
            e.actor,
            e.policy_id,
            e.verdict.as_str(),
            e.value.as_deref().unwrap_or("-")
        ));
    }
    out
}

/// Append one decision to the audit log, rotating first if
/// the append would exceed the line or byte cap (oldest
/// entries dropped, newest half kept; the new entry is
/// always kept).
///
/// All fields are validated before the file is touched: an
/// invalid actor, policy id, value, or negative `now_secs`
/// is an error and nothing is written. A corrupt or hostile
/// existing log is likewise an error and is left untouched.
pub fn record_decision(
    roots: &BackendRoots,
    now_secs: i64,
    policy_id: &str,
    gate: &PolicyGate,
    actor: &str,
) -> io::Result<()> {
    if now_secs < 0 {
        return Err(invalid_input(format!(
            "invalid audit secs: {now_secs} (epoch seconds)"
        )));
    }
    validate_field("actor", actor, MAX_ACTOR_LEN)?;
    validate_field("policy_id", policy_id, MAX_POLICY_ID_LEN)?;
    let (verdict, value) = match gate {
        PolicyGate::Allowed(value) => {
            if let Some(value) = value {
                validate_value(value)?;
            }
            (AuditVerdict::Allowed, value.clone())
        }
        PolicyGate::Denied => (AuditVerdict::Denied, None),
        PolicyGate::Unconfigured => (AuditVerdict::Unconfigured, None),
    };
    let mut entries = load_entries(roots)?;
    entries.push(AuditEntry {
        secs: now_secs,
        actor: actor.to_string(),
        policy_id: policy_id.to_string(),
        verdict,
        value,
    });
    if entries.len() > MAX_LINES || serialize(&entries).len() > MAX_BYTES {
        let keep = (MAX_LINES / 2).min(entries.len());
        entries.drain(..entries.len() - keep);
        // Long lines can still exceed the byte cap at half
        // the line cap; shed oldest halves until it fits.
        // A single entry is far below the cap, so this ends
        // with at least the newest entry kept.
        while entries.len() > 1 && serialize(&entries).len() > MAX_BYTES {
            let keep = (entries.len() / 2).max(1);
            entries.drain(..entries.len() - keep);
        }
    }
    write_atomic_0600(&audit_file(roots), &serialize(&entries)).map_err(io::Error::other)
}

/// Every entry in the log, oldest first. A missing log reads
/// as empty; a corrupt one is an error, never a partial or
/// guessed history.
pub fn read_decisions(roots: &BackendRoots) -> io::Result<Vec<AuditEntry>> {
    load_entries(roots)
}

/// Keep only the newest `keep` decisions, returning how many
/// were removed. A corrupt/hostile log refuses and is left
/// untouched (evidence is never pruned away by guessing);
/// `keep` past the line cap refuses instead of silently
/// meaning "keep everything".
pub fn prune_decisions(roots: &BackendRoots, keep: usize) -> io::Result<usize> {
    if keep > MAX_LINES {
        return Err(invalid_input(format!(
            "invalid prune keep: {keep} (at most {MAX_LINES})"
        )));
    }
    let mut entries = load_entries(roots)?;
    if entries.len() <= keep {
        return Ok(0);
    }
    let removed = entries.len() - keep;
    entries.drain(..removed);
    write_atomic_0600(&audit_file(roots), &serialize(&entries)).map_err(io::Error::other)?;
    Ok(removed)
}

/// Decision counts split by verdict.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerdictCounts {
    pub allowed: usize,
    pub denied: usize,
    pub unconfigured: usize,
}

impl VerdictCounts {
    fn add(&mut self, verdict: AuditVerdict) {
        match verdict {
            AuditVerdict::Allowed => self.allowed = self.allowed.saturating_add(1),
            AuditVerdict::Denied => self.denied = self.denied.saturating_add(1),
            AuditVerdict::Unconfigured => self.unconfigured = self.unconfigured.saturating_add(1),
        }
    }

    pub fn total(&self) -> usize {
        self.allowed
            .saturating_add(self.denied)
            .saturating_add(self.unconfigured)
    }
}

/// Counts over a set of entries: overall by verdict, and
/// per policy id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditSummary {
    pub total: usize,
    pub by_verdict: VerdictCounts,
    pub by_policy: BTreeMap<String, VerdictCounts>,
}

pub fn summarize(entries: &[AuditEntry]) -> AuditSummary {
    let mut summary = AuditSummary::default();
    for entry in entries {
        summary.total += 1;
        summary.by_verdict.add(entry.verdict);
        summary
            .by_policy
            .entry(entry.policy_id.clone())
            .or_default()
            .add(entry.verdict);
    }
    summary
}

/// `agent_access_allowed` with an audit trail: consults the
/// `agent.access` gate once (only an explicit `Denied`
/// denies, exactly as `agent_access_allowed`), records the
/// decision under `actor`, and returns the verdict together
/// with the audit result.
///
/// An audit failure does not change the verdict — the gate
/// has already answered — but it is returned, not swallowed,
/// so a caller that requires a trail can fail closed on the
/// `Err` itself.
pub fn agent_access_audited(
    roots: &BackendRoots,
    now_secs: i64,
    actor: &str,
) -> (bool, io::Result<()>) {
    let gate = policy_gate(roots, "agent.access");
    let allowed = gate != PolicyGate::Denied;
    let audit = record_decision(roots, now_secs, "agent.access", &gate, actor);
    (allowed, audit)
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_bidi_actor_and_value_refused() {
        let r = roots("bidi");
        for actor in ["agent\u{202e}evil", "agent\u{200b}", "\u{2066}agent"] {
            assert!(
                record_decision(&r, 100, "agent.access", &PolicyGate::Denied, actor).is_err(),
                "{actor:?}"
            );
        }
        assert!(record_decision(
            &r,
            100,
            "agent.access",
            &PolicyGate::Allowed(Some("confirm\u{202e}".into())),
            "agent"
        )
        .is_err());
        assert!(!audit_file(&r).exists());
    }

    #[test]
    fn proof8_verdict_counts_saturate() {
        let counts = VerdictCounts {
            allowed: usize::MAX,
            denied: 1,
            unconfigured: 1,
        };
        assert_eq!(counts.total(), usize::MAX);
    }
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-policyaudit-{tag}-{}-{}",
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

    fn entry(
        secs: i64,
        actor: &str,
        policy_id: &str,
        verdict: AuditVerdict,
        value: Option<&str>,
    ) -> AuditEntry {
        AuditEntry {
            secs,
            actor: actor.to_string(),
            policy_id: policy_id.to_string(),
            verdict,
            value: value.map(str::to_string),
        }
    }

    #[test]
    fn record_and_read_round_trip() {
        let r = roots("roundtrip");
        // Missing log reads as empty; recording creates it.
        assert_eq!(read_decisions(&r).unwrap(), Vec::new());
        record_decision(
            &r,
            100,
            "agent.access",
            &PolicyGate::Allowed(Some("confirm".into())),
            "facade",
        )
        .unwrap();
        record_decision(
            &r,
            101,
            "agent.access",
            &PolicyGate::Allowed(None),
            "facade",
        )
        .unwrap();
        record_decision(&r, 102, "agent.access", &PolicyGate::Denied, "facade").unwrap();
        record_decision(
            &r,
            103,
            "no.such.policy",
            &PolicyGate::Unconfigured,
            "settings",
        )
        .unwrap();
        assert_eq!(
            read_decisions(&r).unwrap(),
            vec![
                entry(
                    100,
                    "facade",
                    "agent.access",
                    AuditVerdict::Allowed,
                    Some("confirm")
                ),
                entry(101, "facade", "agent.access", AuditVerdict::Allowed, None),
                entry(102, "facade", "agent.access", AuditVerdict::Denied, None),
                entry(
                    103,
                    "settings",
                    "no.such.policy",
                    AuditVerdict::Unconfigured,
                    None
                ),
            ]
        );
        // Strict line format, dash for no value.
        let text = std::fs::read_to_string(audit_file(&r)).unwrap();
        assert_eq!(
            text,
            "100\tfacade\tagent.access\tallowed\tconfirm\n\
             101\tfacade\tagent.access\tallowed\t-\n\
             102\tfacade\tagent.access\tdenied\t-\n\
             103\tsettings\tno.such.policy\tunconfigured\t-\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(audit_file(&r))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn rotation_by_lines_keeps_newest_half() {
        let r = roots("rotate-lines");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let mut seed = String::new();
        for secs in 0..MAX_LINES {
            seed.push_str(&format!("{secs}\tactor\tpolicy\tdenied\t-\n"));
        }
        std::fs::write(audit_file(&r), &seed).unwrap();
        // The append crosses the line cap: oldest half drops.
        record_decision(&r, 1000, "policy", &PolicyGate::Denied, "actor").unwrap();
        let entries = read_decisions(&r).unwrap();
        assert_eq!(entries.len(), MAX_LINES / 2);
        assert_eq!(entries.first().unwrap().secs, 501);
        assert_eq!(entries.last().unwrap().secs, 1000);
        // The log then grows normally again.
        record_decision(&r, 1001, "policy", &PolicyGate::Denied, "actor").unwrap();
        assert_eq!(read_decisions(&r).unwrap().len(), MAX_LINES / 2 + 1);
    }

    #[test]
    fn rotation_by_bytes_keeps_newest_within_cap() {
        let r = roots("rotate-bytes");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        // Longest valid fields, so the byte cap bites well
        // before the line cap.
        let actor = "a".repeat(MAX_ACTOR_LEN);
        let policy = "p".repeat(MAX_POLICY_ID_LEN);
        let value = "v".repeat(MAX_VALUE_LEN);
        let line = format!("100000\t{actor}\t{policy}\tallowed\t{value}\n");
        let count = MAX_BYTES / line.len();
        assert!(count < MAX_LINES, "byte cap must bite first: {count}");
        let seed = line.repeat(count);
        assert!(seed.len() <= MAX_BYTES);
        assert!(seed.len() + line.len() > MAX_BYTES);
        std::fs::write(audit_file(&r), &seed).unwrap();
        record_decision(
            &r,
            200_000,
            &policy,
            &PolicyGate::Allowed(Some(value)),
            &actor,
        )
        .unwrap();
        let text = std::fs::read_to_string(audit_file(&r)).unwrap();
        assert!(text.len() <= MAX_BYTES, "{} bytes", text.len());
        let entries = read_decisions(&r).unwrap();
        assert!(entries.len() < count + 1, "rotation dropped entries");
        assert_eq!(entries.last().unwrap().secs, 200_000);
    }

    #[test]
    fn corrupt_log_errors_and_is_left_untouched() {
        let mut cases: Vec<(&str, String)> = vec![
            ("garbage", "not an audit line\n".into()),
            ("bad-verdict", "100\tactor\tpolicy\tmaybe\t-\n".into()),
            ("denied-value", "100\tactor\tpolicy\tdenied\tyes\n".into()),
            (
                "unconfigured-value",
                "100\tactor\tpolicy\tunconfigured\tyes\n".into(),
            ),
            ("neg-secs", "-5\tactor\tpolicy\tdenied\t-\n".into()),
            ("bad-secs", "soon\tactor\tpolicy\tdenied\t-\n".into()),
            (
                "overflow-secs",
                "99999999999999999999\tactor\tpolicy\tdenied\t-\n".into(),
            ),
            (
                "extra-field",
                "100\tactor\tpolicy\tdenied\t-\textra\n".into(),
            ),
            ("missing-field", "100\tactor\tpolicy\tdenied\n".into()),
            ("blank-line", "100\tactor\tpolicy\tdenied\t-\n\n".into()),
            ("bad-actor", "100\t actor\tpolicy\tdenied\t-\n".into()),
            (
                "dash-value-allowed",
                "100\tactor\tpolicy\tallowed\t-\n".into(),
            ), // valid: no value
        ];
        // Oversize and over-line-cap logs are corrupt too.
        cases.push(("oversize", "x".repeat(MAX_BYTES + 1)));
        let mut many = String::new();
        for secs in 0..=MAX_LINES {
            many.push_str(&format!("{secs}\tactor\tpolicy\tdenied\t-\n"));
        }
        cases.push(("too-many-lines", many));
        for (tag, body) in cases {
            let r = roots(tag);
            std::fs::create_dir_all(&r.state_dir).unwrap();
            std::fs::write(audit_file(&r), &body).unwrap();
            if tag == "dash-value-allowed" {
                // The one valid case: allowed with no value.
                assert_eq!(read_decisions(&r).unwrap().len(), 1);
                continue;
            }
            assert!(read_decisions(&r).is_err(), "{tag}");
            assert!(
                record_decision(&r, 200, "policy", &PolicyGate::Denied, "actor").is_err(),
                "{tag}"
            );
            // Evidence preserved byte for byte.
            assert_eq!(
                std::fs::read_to_string(audit_file(&r)).unwrap(),
                body,
                "{tag}"
            );
        }
        // A directory at the log path is not a regular file.
        let r = roots("dirtarget");
        std::fs::create_dir_all(audit_file(&r)).unwrap();
        assert!(read_decisions(&r).is_err());
        assert!(record_decision(&r, 200, "policy", &PolicyGate::Denied, "actor").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_target_and_parent_refused_victim_intact() {
        let r = roots("symlink-target");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let victim = r.state_dir.parent().unwrap().join("victim.txt");
        std::fs::write(&victim, "100\tactor\tpolicy\tdenied\t-\n").unwrap();
        std::os::unix::fs::symlink(&victim, audit_file(&r)).unwrap();
        assert!(read_decisions(&r).is_err());
        assert!(record_decision(&r, 200, "policy", &PolicyGate::Denied, "actor").is_err());
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "100\tactor\tpolicy\tdenied\t-\n"
        );
        // Symlinked state dir: the log cannot be redirected
        // into the victim directory.
        let r = roots("symlink-parent");
        let victim_dir = r.state_dir.parent().unwrap().join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::create_dir_all(r.state_dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &r.state_dir).unwrap();
        assert!(read_decisions(&r).is_err());
        assert!(record_decision(&r, 200, "policy", &PolicyGate::Denied, "actor").is_err());
        assert!(!victim_dir.join("policy-audit.txt").exists());
    }

    #[test]
    fn sanitization_refusals_write_nothing() {
        let r = roots("sanitize");
        let long_actor = "a".repeat(MAX_ACTOR_LEN + 1);
        let long_policy = "p".repeat(MAX_POLICY_ID_LEN + 1);
        let long_value = "v".repeat(MAX_VALUE_LEN + 1);
        for actor in [
            "",
            "a\tb",
            "a\nb",
            "a\rb",
            "a\u{7}b",
            " actor",
            "actor ",
            &long_actor,
        ] {
            assert!(
                record_decision(&r, 100, "policy", &PolicyGate::Denied, actor).is_err(),
                "actor {actor:?}"
            );
        }
        for policy in ["", "a\tb", "a\nb", " policy", "policy ", &long_policy] {
            assert!(
                record_decision(&r, 100, policy, &PolicyGate::Denied, "actor").is_err(),
                "policy {policy:?}"
            );
        }
        for value in [
            "",
            "-",
            "a\tb",
            "a\nb",
            "a\u{7}b",
            " value",
            "value ",
            &long_value,
        ] {
            assert!(
                record_decision(
                    &r,
                    100,
                    "policy",
                    &PolicyGate::Allowed(Some(value.into())),
                    "actor",
                )
                .is_err(),
                "value {value:?}"
            );
        }
        assert!(record_decision(&r, -1, "policy", &PolicyGate::Denied, "actor").is_err());
        // Refusals never created the log.
        assert!(!audit_file(&r).exists());
        // And against an existing log they change nothing.
        record_decision(&r, 100, "policy", &PolicyGate::Denied, "actor").unwrap();
        let before = std::fs::read_to_string(audit_file(&r)).unwrap();
        assert!(record_decision(
            &r,
            101,
            "policy",
            &PolicyGate::Allowed(Some("a\tb".into())),
            "actor",
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(audit_file(&r)).unwrap(), before);
    }

    #[test]
    fn summary_counts_by_verdict_and_policy() {
        let entries = vec![
            entry(1, "a", "agent.access", AuditVerdict::Allowed, None),
            entry(2, "a", "agent.access", AuditVerdict::Denied, None),
            entry(3, "b", "agent.access", AuditVerdict::Denied, None),
            entry(4, "a", "other.policy", AuditVerdict::Unconfigured, None),
            entry(5, "a", "other.policy", AuditVerdict::Allowed, Some("x")),
        ];
        let s = summarize(&entries);
        assert_eq!(s.total, 5);
        assert_eq!(
            s.by_verdict,
            VerdictCounts {
                allowed: 2,
                denied: 2,
                unconfigured: 1
            }
        );
        assert_eq!(s.by_verdict.total(), 5);
        assert_eq!(
            s.by_policy["agent.access"],
            VerdictCounts {
                allowed: 1,
                denied: 2,
                unconfigured: 0
            }
        );
        assert_eq!(
            s.by_policy["other.policy"],
            VerdictCounts {
                allowed: 1,
                denied: 0,
                unconfigured: 1
            }
        );
        assert_eq!(summarize(&[]), AuditSummary::default());
    }

    fn seed_policy(r: &BackendRoots, state: crate::settings_policy::PolicyState) {
        let mut s = crate::settings_policy::PolicySettings::default();
        s.set
            .set(
                crate::settings_policy::PolicyScope::Computer,
                "agent.access",
                state,
            )
            .unwrap();
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(r, "policy"),
            s.to_text(),
        )
        .unwrap();
    }

    #[test]
    fn agent_access_audited_allowed_denied_unconfigured() {
        let r = roots("audited");
        // Unconfigured: allowed (confirmation-gated behaviour
        // preserved), and the audit line says unconfigured.
        let (allowed, audit) = agent_access_audited(&r, 100, "facade");
        assert!(allowed);
        audit.unwrap();
        seed_policy(&r, crate::settings_policy::PolicyState::Disabled);
        let (allowed, audit) = agent_access_audited(&r, 101, "facade");
        assert!(!allowed);
        audit.unwrap();
        seed_policy(&r, crate::settings_policy::PolicyState::Enabled(None));
        let (allowed, audit) = agent_access_audited(&r, 102, "facade");
        assert!(allowed);
        audit.unwrap();
        assert_eq!(
            read_decisions(&r).unwrap(),
            vec![
                entry(
                    100,
                    "facade",
                    "agent.access",
                    AuditVerdict::Unconfigured,
                    None
                ),
                entry(101, "facade", "agent.access", AuditVerdict::Denied, None),
                entry(102, "facade", "agent.access", AuditVerdict::Allowed, None),
            ]
        );
    }

    #[test]
    fn agent_access_audited_audit_failure_keeps_verdict() {
        let r = roots("audited-failure");
        seed_policy(&r, crate::settings_policy::PolicyState::Disabled);
        std::fs::write(audit_file(&r), "garbage\n").unwrap();
        // Denied stays denied; the audit error is surfaced,
        // not swallowed, and the corrupt log is untouched.
        let (allowed, audit) = agent_access_audited(&r, 100, "facade");
        assert!(!allowed);
        assert!(audit.is_err());
        assert_eq!(
            std::fs::read_to_string(audit_file(&r)).unwrap(),
            "garbage\n"
        );
        // An invalid actor likewise fails the audit only.
        let r2 = roots("audited-badactor");
        let (allowed, audit) = agent_access_audited(&r2, 100, "bad\tactor");
        assert!(allowed);
        assert!(audit.is_err());
        assert!(!audit_file(&r2).exists());
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    fn roots(tag: &str) -> BackendRoots {
        let base =
            std::env::temp_dir().join(format!("crabby-proof25-audit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }
    #[test]
    fn proof25_audit_log_canonical_lines_only() {
        for (tag, text) in [
            ("zeros", "007\tagent\tagent.access\tdenied\t-\n"),
            ("crlf", "7\tagent\tagent.access\tdenied\t-\r\n"),
            ("noeol", "7\tagent\tagent.access\tdenied\t-"),
            ("blank", "7\tagent\tagent.access\tdenied\t-\n\n"),
        ] {
            let r = roots(tag);
            std::fs::create_dir_all(&r.state_dir).unwrap();
            std::fs::write(audit_file(&r), text).unwrap();
            assert!(read_decisions(&r).is_err(), "{tag}");
            let _ = std::fs::remove_dir_all(r.state_dir.parent().unwrap());
        }
        let r = roots("nbsp");
        assert!(
            record_decision(&r, 7, "agent.access", &PolicyGate::Denied, "\u{a0}agent").is_err()
        );
        assert!(
            record_decision(&r, 7, "agent.access", &PolicyGate::Denied, "agent\u{a0}x").is_err()
        );
        assert!(!audit_file(&r).exists());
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
            std::env::temp_dir().join(format!("crabby-policy-path-pin-{}", std::process::id()));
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
// Coverage / drift digest (planning only, counts only).
//
// `summarize` answers "how many of each verdict, per policy
// id" and necessarily carries the policy ids themselves.
// This digest answers the Settings/audit-card question that
// must be safe to render anywhere: are the policies we
// expect to see actually being audited, is anything
// unexpected or malformed in the trace, and is the trace
// drifting (denials, unconfigured gates, out-of-order
// timestamps)? It carries counts and categories only — no
// actor, policy id, or value text is copied into the
// result, so a forged entry cannot smuggle free text into
// a summary surface through this path.
//
// Fail-closed and bounded: at most `MAX_COVERAGE_SCAN`
// entries and `MAX_COVERAGE_EXPECTED` expected ids are
// examined, distinct-policy tracking is capped, malformed
// entries (fields the log itself would refuse, or a value
// on a non-allowed verdict) never count as coverage, and
// anything past a cap is reported as omitted/indeterminate
// rather than silently treated as absent or present.

/// Entries examined by one coverage digest.
pub const MAX_COVERAGE_SCAN: usize = MAX_LINES;
/// Expected policy ids examined by one coverage digest.
pub const MAX_COVERAGE_EXPECTED: usize = 128;
/// Distinct policy ids tracked exactly; beyond this the
/// digest reports capped distinctness instead of growing.
pub const MAX_COVERAGE_DISTINCT: usize = 256;

/// Counts-only coverage/drift report over audit entries.
/// Contains no strings: safe to log or render verbatim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyCoverageDigest {
    /// Entries examined (at most `MAX_COVERAGE_SCAN`).
    pub scanned: usize,
    /// Entries past the scan cap, not examined.
    pub omitted_entries: usize,
    /// Scanned entries whose fields the log would refuse,
    /// or carrying a value on a non-allowed verdict.
    /// Excluded from every count below.
    pub malformed_entries: usize,
    pub by_verdict: VerdictCounts,
    /// Well-formed allowed entries carrying a value payload.
    pub entries_with_value: usize,
    /// Distinct well-formed policy ids tracked exactly
    /// (at most `MAX_COVERAGE_DISTINCT`).
    pub distinct_policies: usize,
    /// True when more distinct ids appeared than tracked;
    /// `distinct_policies` is then a lower bound and an
    /// expected id not found is indeterminate, not missing.
    pub distinct_capped: bool,
    /// Well-formed entries for ids past the distinct cap.
    pub untracked_policy_entries: usize,
    /// Distinct tracked policies with at least one denial.
    pub denied_policies: usize,
    /// Distinct tracked policies seen only as unconfigured.
    pub unconfigured_only_policies: usize,
    /// Unique expected ids examined (duplicates folded).
    pub expected_total: usize,
    /// Expected ids past the cap, not examined.
    pub expected_omitted: usize,
    /// Duplicate expected ids folded away.
    pub expected_duplicates: usize,
    /// Malformed expected ids (never counted as coverage).
    pub expected_malformed: usize,
    pub expected_present: usize,
    pub expected_missing: usize,
    /// Expected ids neither found nor provably missing
    /// because distinct tracking capped out.
    pub expected_indeterminate: usize,
    /// Well-formed entries whose policy is not expected.
    /// `None` when the expected list was truncated or
    /// malformed, so "unexpected" cannot be judged exactly.
    pub unexpected_entries: Option<usize>,
    /// Entries timestamped before their predecessor.
    pub out_of_order_entries: usize,
    pub oldest_secs: Option<i64>,
    pub newest_secs: Option<i64>,
}

impl PolicyCoverageDigest {
    /// Anything a human should look at: a missing expected
    /// policy, any denial, malformed/omitted input, or
    /// indeterminate coverage.
    pub fn needs_attention(&self) -> bool {
        self.expected_missing > 0
            || self.expected_indeterminate > 0
            || self.by_verdict.denied > 0
            || self.malformed_entries > 0
            || self.omitted_entries > 0
            || self.expected_omitted > 0
            || self.expected_malformed > 0
    }

    /// One-line counts-only summary; echoes no input text.
    pub fn summary(&self) -> String {
        format!(
            "policy audit coverage: {}/{} expected present, {} missing, \
             {} indeterminate; {} allowed, {} denied, {} unconfigured; \
             {} malformed, {} omitted",
            self.expected_present,
            self.expected_total,
            self.expected_missing,
            self.expected_indeterminate,
            self.by_verdict.allowed,
            self.by_verdict.denied,
            self.by_verdict.unconfigured,
            self.malformed_entries,
            self.omitted_entries,
        )
    }
}

/// Build the coverage/drift digest. Pure and planning-only:
/// reads `entries` and `expected_policy_ids`, mutates
/// nothing, performs no I/O.
pub fn policy_coverage_digest(
    entries: &[AuditEntry],
    expected_policy_ids: &[&str],
) -> PolicyCoverageDigest {
    let mut digest = PolicyCoverageDigest {
        scanned: entries.len().min(MAX_COVERAGE_SCAN),
        omitted_entries: entries.len().saturating_sub(MAX_COVERAGE_SCAN),
        expected_omitted: expected_policy_ids
            .len()
            .saturating_sub(MAX_COVERAGE_EXPECTED),
        ..PolicyCoverageDigest::default()
    };

    // Expected set first (bounded): malformed ids are counted
    // and dropped, duplicates folded, nothing echoed.
    let mut expected: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for id in expected_policy_ids.iter().take(MAX_COVERAGE_EXPECTED) {
        if validate_field("policy_id", id, MAX_POLICY_ID_LEN).is_err() {
            digest.expected_malformed += 1;
        } else if !expected.insert(id) {
            digest.expected_duplicates += 1;
        }
    }
    digest.expected_total = expected.len();
    let expected_exact = digest.expected_omitted == 0 && digest.expected_malformed == 0;
    let mut unexpected = 0usize;

    // Per-policy verdict bitmask, capped distinct tracking.
    const ALLOWED: u8 = 1;
    const DENIED: u8 = 2;
    const UNCONFIGURED: u8 = 4;
    let mut policies: BTreeMap<&str, u8> = BTreeMap::new();
    let mut previous_secs: Option<i64> = None;
    for entry in entries.iter().take(MAX_COVERAGE_SCAN) {
        let well_formed = validate_field("actor", &entry.actor, MAX_ACTOR_LEN).is_ok()
            && validate_field("policy_id", &entry.policy_id, MAX_POLICY_ID_LEN).is_ok()
            && match &entry.value {
                Some(value) => {
                    entry.verdict == AuditVerdict::Allowed
                        && value != "-"
                        && validate_field("value", value, MAX_VALUE_LEN).is_ok()
                }
                None => true,
            };
        if !well_formed {
            digest.malformed_entries += 1;
            continue;
        }
        digest.by_verdict.add(entry.verdict);
        if entry.value.is_some() {
            digest.entries_with_value += 1;
        }
        if let Some(prev) = previous_secs {
            if entry.secs < prev {
                digest.out_of_order_entries += 1;
            }
        }
        previous_secs = Some(entry.secs);
        digest.oldest_secs = Some(match digest.oldest_secs {
            Some(old) => old.min(entry.secs),
            None => entry.secs,
        });
        digest.newest_secs = Some(match digest.newest_secs {
            Some(new) => new.max(entry.secs),
            None => entry.secs,
        });
        if expected_exact && !expected.contains(entry.policy_id.as_str()) {
            unexpected += 1;
        }
        let bit = match entry.verdict {
            AuditVerdict::Allowed => ALLOWED,
            AuditVerdict::Denied => DENIED,
            AuditVerdict::Unconfigured => UNCONFIGURED,
        };
        if let Some(mask) = policies.get_mut(entry.policy_id.as_str()) {
            *mask |= bit;
        } else if policies.len() < MAX_COVERAGE_DISTINCT {
            policies.insert(entry.policy_id.as_str(), bit);
        } else {
            digest.distinct_capped = true;
            digest.untracked_policy_entries += 1;
        }
    }
    digest.distinct_policies = policies.len();
    digest.denied_policies = policies.values().filter(|m| **m & DENIED != 0).count();
    digest.unconfigured_only_policies = policies.values().filter(|m| **m == UNCONFIGURED).count();
    for id in &expected {
        if policies.contains_key(id) {
            digest.expected_present += 1;
        } else if digest.distinct_capped {
            // The id may sit in the untracked tail; claiming
            // it missing would be a fail-open guess.
            digest.expected_indeterminate += 1;
        } else {
            digest.expected_missing += 1;
        }
    }
    if expected_exact {
        digest.unexpected_entries = Some(unexpected);
    }
    digest
}

#[cfg(test)]
mod coverage_digest_tests {
    use super::*;

    fn e(secs: i64, policy: &str, verdict: AuditVerdict, value: Option<&str>) -> AuditEntry {
        AuditEntry {
            secs,
            actor: "shell".into(),
            policy_id: policy.into(),
            verdict,
            value: value.map(str::to_string),
        }
    }

    #[test]
    fn coverage_benign_exact_counts() {
        let entries = vec![
            e(100, "agent.access", AuditVerdict::Allowed, Some("confirm")),
            e(90, "agent.access", AuditVerdict::Denied, None),
            e(110, "network.outbound", AuditVerdict::Unconfigured, None),
            e(120, "telemetry.upload", AuditVerdict::Allowed, None),
        ];
        let d = policy_coverage_digest(
            &entries,
            &[
                "agent.access",
                "network.outbound",
                "camera.capture",
                "agent.access",
            ],
        );
        assert_eq!(d.scanned, 4);
        assert_eq!(d.omitted_entries, 0);
        assert_eq!(d.malformed_entries, 0);
        assert_eq!(d.by_verdict.allowed, 2);
        assert_eq!(d.by_verdict.denied, 1);
        assert_eq!(d.by_verdict.unconfigured, 1);
        assert_eq!(d.entries_with_value, 1);
        assert_eq!(d.distinct_policies, 3);
        assert!(!d.distinct_capped);
        assert_eq!(d.denied_policies, 1);
        assert_eq!(d.unconfigured_only_policies, 1);
        assert_eq!(d.expected_total, 3);
        assert_eq!(d.expected_duplicates, 1);
        assert_eq!(d.expected_present, 2);
        assert_eq!(d.expected_missing, 1);
        assert_eq!(d.expected_indeterminate, 0);
        assert_eq!(d.unexpected_entries, Some(1));
        assert_eq!(d.out_of_order_entries, 1);
        assert_eq!(d.oldest_secs, Some(90));
        assert_eq!(d.newest_secs, Some(120));
        assert!(d.needs_attention());
    }

    #[test]
    fn coverage_forged_oversized_and_malformed_fail_closed() {
        let mut entries: Vec<AuditEntry> = (0..MAX_COVERAGE_SCAN + 25)
            .map(|i| {
                e(
                    i as i64,
                    &format!("policy.{i}"),
                    AuditVerdict::Allowed,
                    None,
                )
            })
            .collect();
        // Malformed rows inside the scan window never count
        // as coverage for the policy they name.
        entries[0] = e(0, "wanted.policy", AuditVerdict::Denied, Some("smuggled"));
        entries[1] = AuditEntry {
            actor: "bad\tactor".into(),
            ..e(1, "wanted.policy", AuditVerdict::Allowed, None)
        };
        let expected: Vec<String> = (0..MAX_COVERAGE_EXPECTED + 3)
            .map(|i| format!("expected.{i}"))
            .collect();
        let refs: Vec<&str> = expected.iter().map(String::as_str).collect();
        let d = policy_coverage_digest(&entries, &refs);
        assert_eq!(d.scanned, MAX_COVERAGE_SCAN);
        assert_eq!(d.omitted_entries, 25);
        assert_eq!(d.malformed_entries, 2);
        assert_eq!(d.distinct_policies, MAX_COVERAGE_DISTINCT);
        assert!(d.distinct_capped);
        assert!(d.untracked_policy_entries > 0);
        assert_eq!(d.expected_omitted, 3);
        assert_eq!(d.expected_present, 0);
        // Distinct tracking capped: absence is indeterminate,
        // never reported as proven missing.
        assert_eq!(d.expected_missing, 0);
        assert_eq!(d.expected_indeterminate, MAX_COVERAGE_EXPECTED);
        assert_eq!(d.unexpected_entries, None);
    }

    #[test]
    fn coverage_never_echoes_sensitive_text() {
        let marker = "sensitive-marker-7f3a";
        let entries = vec![AuditEntry {
            secs: 5,
            actor: marker.into(),
            policy_id: format!("policy.{marker}"),
            verdict: AuditVerdict::Allowed,
            value: Some(marker.into()),
        }];
        let expected = format!("policy.{marker}");
        let d = policy_coverage_digest(&entries, &[expected.as_str()]);
        assert!(!format!("{d:?}").contains(marker));
        assert!(!d.summary().contains(marker));
        assert_eq!(d.expected_present, 1);
    }
}

// ---------------------------------------------------------------------
// Shell scope bundle: bounded actor-activity + verdict-trend planners.
// Pure and planning-only: no file I/O, no input text retained or
// echoed. Every scan cap bounds iteration itself (`take`), field
// lengths are judged before any character scan or comparison, and
// malformed entries fail closed (counted, never credited).
// ---------------------------------------------------------------------

/// Entries examined by one actor-activity digest.
pub const MAX_ACTOR_SCAN: usize = 512;
/// Distinct actors tracked exactly by one actor digest.
pub const MAX_ACTOR_DISTINCT: usize = 64;
/// Entries examined from each side of one verdict trend.
pub const MAX_TREND_SCAN: usize = 512;

/// Whether an in-memory entry is shaped like one the log
/// itself would have written. Length checks run first
/// (inside `validate_field`'s short-circuit chain), so a
/// hostile oversize field is refused without scanning it.
fn entry_well_formed(entry: &AuditEntry) -> bool {
    entry.secs >= 0
        && validate_field("actor", &entry.actor, MAX_ACTOR_LEN).is_ok()
        && validate_field("policy_id", &entry.policy_id, MAX_POLICY_ID_LEN).is_ok()
        && match &entry.value {
            Some(value) => {
                entry.verdict == AuditVerdict::Allowed
                    && value != "-"
                    && validate_field("value", value, MAX_VALUE_LEN).is_ok()
            }
            None => true,
        }
}

/// Counts-only activity report for one actor plus the
/// distinct-actor shape of the scanned window. Contains no
/// strings: safe to log or render verbatim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActorActivityDigest {
    /// Entries examined (at most [`MAX_ACTOR_SCAN`]).
    pub scanned: usize,
    /// Entries past the scan cap, never examined.
    pub omitted_entries: usize,
    /// Scanned entries the log would refuse; excluded from
    /// every count below.
    pub malformed_entries: usize,
    /// The queried actor name was itself invalid (empty,
    /// oversize, or carrying refused characters): nothing
    /// was matched against it, fail closed.
    pub actor_query_malformed: bool,
    /// Well-formed entries by the queried actor, by verdict.
    pub actor_by_verdict: VerdictCounts,
    /// Well-formed entries by everyone else.
    pub other_entries: usize,
    /// Distinct well-formed actors tracked exactly (at most
    /// [`MAX_ACTOR_DISTINCT`]).
    pub distinct_actors: usize,
    /// True when more distinct actors appeared than tracked;
    /// `distinct_actors` is then a lower bound.
    pub distinct_capped: bool,
    /// Well-formed entries from actors past the distinct cap.
    pub untracked_actor_entries: usize,
    /// Newest well-formed timestamp for the queried actor.
    pub actor_newest_secs: Option<i64>,
}

impl ActorActivityDigest {
    /// Anything a human should look at: a denial for the
    /// actor, malformed/omitted input, or a bad query.
    pub fn needs_attention(&self) -> bool {
        self.actor_by_verdict.denied > 0
            || self.malformed_entries > 0
            || self.omitted_entries > 0
            || self.actor_query_malformed
    }

    /// One-line counts-only summary; echoes no input text.
    pub fn summary(&self) -> String {
        format!(
            "policy audit actor: {} allowed, {} denied, {} unconfigured; \
             {} other, {} distinct actors; {} malformed, {} omitted",
            self.actor_by_verdict.allowed,
            self.actor_by_verdict.denied,
            self.actor_by_verdict.unconfigured,
            self.other_entries,
            self.distinct_actors,
            self.malformed_entries,
            self.omitted_entries,
        )
    }
}

/// Digest one actor's activity over a bounded window. The
/// scan stops at [`MAX_ACTOR_SCAN`] entries (`take`); the
/// omitted tail is counted from the slice length in O(1).
/// Actor equality is only ever judged between length-valid
/// names, and distinct tracking is capped, so hostile input
/// cannot force unbounded comparison work.
pub fn actor_activity_digest(entries: &[AuditEntry], actor: &str) -> ActorActivityDigest {
    let mut digest = ActorActivityDigest {
        scanned: entries.len().min(MAX_ACTOR_SCAN),
        omitted_entries: entries.len().saturating_sub(MAX_ACTOR_SCAN),
        actor_query_malformed: validate_field("actor", actor, MAX_ACTOR_LEN).is_err(),
        ..ActorActivityDigest::default()
    };
    let mut actors: Vec<&str> = Vec::new();
    for entry in entries.iter().take(MAX_ACTOR_SCAN) {
        if !entry_well_formed(entry) {
            digest.malformed_entries = digest.malformed_entries.saturating_add(1);
            continue;
        }
        if actors.contains(&entry.actor.as_str()) {
            // Already tracked exactly.
        } else if actors.len() < MAX_ACTOR_DISTINCT {
            actors.push(entry.actor.as_str());
        } else {
            digest.distinct_capped = true;
            digest.untracked_actor_entries = digest.untracked_actor_entries.saturating_add(1);
        }
        if !digest.actor_query_malformed && entry.actor == actor {
            digest.actor_by_verdict.add(entry.verdict);
            digest.actor_newest_secs = Some(match digest.actor_newest_secs {
                Some(newest) => newest.max(entry.secs),
                None => entry.secs,
            });
        } else {
            digest.other_entries = digest.other_entries.saturating_add(1);
        }
    }
    digest.distinct_actors = actors.len();
    digest
}

/// Verdict-mix movement between two bounded windows
/// (earlier vs later). Counts only; shares are per-mille
/// of well-formed entries, capped at 1000 by construction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerdictTrend {
    pub earlier_scanned: usize,
    pub later_scanned: usize,
    pub earlier_omitted: usize,
    pub later_omitted: usize,
    pub earlier_malformed: usize,
    pub later_malformed: usize,
    pub earlier_by_verdict: VerdictCounts,
    pub later_by_verdict: VerdictCounts,
    /// Denied share movement, later minus earlier, in
    /// per-mille points (saturating, within -1000..=1000).
    pub denied_share_delta_per_mille: i64,
    /// Later denied share strictly exceeds the earlier one
    /// and both windows held at least one well-formed entry:
    /// an empty window never reads as an improvement or a
    /// regression (fail closed).
    pub denied_share_rose: bool,
    /// Either window was cut by the scan cap, so the trend
    /// describes bounded prefixes, not whole inputs.
    pub truncated: bool,
}

impl VerdictTrend {
    /// One-line counts-only summary; echoes no input text.
    pub fn summary(&self) -> String {
        format!(
            "policy audit trend: denied {}/{} -> {}/{} \
             (share delta {} per-mille, rose={}); {} malformed, truncated={}",
            self.earlier_by_verdict.denied,
            self.earlier_by_verdict.total(),
            self.later_by_verdict.denied,
            self.later_by_verdict.total(),
            self.denied_share_delta_per_mille,
            u8::from(self.denied_share_rose),
            self.earlier_malformed.saturating_add(self.later_malformed),
            u8::from(self.truncated),
        )
    }
}

fn trend_window(entries: &[AuditEntry]) -> (VerdictCounts, usize, usize) {
    let mut counts = VerdictCounts::default();
    let mut malformed = 0usize;
    let mut scanned = 0usize;
    for entry in entries.iter().take(MAX_TREND_SCAN) {
        scanned = scanned.saturating_add(1);
        if entry_well_formed(entry) {
            counts.add(entry.verdict);
        } else {
            malformed = malformed.saturating_add(1);
        }
    }
    (counts, malformed, scanned)
}

fn denied_share_per_mille(counts: &VerdictCounts) -> Option<u64> {
    let total = counts.total();
    if total == 0 {
        None
    } else {
        // Both operands are cap-bounded counts; u128 keeps
        // the scaling exact regardless.
        Some(((u128::from(counts.denied as u64) * 1_000) / u128::from(total as u64)) as u64)
    }
}

/// Compare verdict mix between an earlier and a later
/// window. Each side scans at most [`MAX_TREND_SCAN`]
/// entries (`take` bounds iteration); omitted tails are
/// counted from slice lengths in O(1).
pub fn verdict_trend(earlier: &[AuditEntry], later: &[AuditEntry]) -> VerdictTrend {
    let (earlier_by_verdict, earlier_malformed, earlier_scanned) = trend_window(earlier);
    let (later_by_verdict, later_malformed, later_scanned) = trend_window(later);
    let earlier_omitted = earlier.len().saturating_sub(earlier_scanned);
    let later_omitted = later.len().saturating_sub(later_scanned);
    let (delta, rose) = match (
        denied_share_per_mille(&earlier_by_verdict),
        denied_share_per_mille(&later_by_verdict),
    ) {
        (Some(before), Some(after)) => {
            ((after as i64).saturating_sub(before as i64), after > before)
        }
        _ => (0, false),
    };
    VerdictTrend {
        earlier_scanned,
        later_scanned,
        earlier_omitted,
        later_omitted,
        earlier_malformed,
        later_malformed,
        earlier_by_verdict,
        later_by_verdict,
        denied_share_delta_per_mille: delta,
        denied_share_rose: rose,
        truncated: earlier_omitted > 0 || later_omitted > 0,
    }
}

#[cfg(test)]
mod actor_trend_planner_tests {
    use super::*;

    fn entry(secs: i64, actor: &str, verdict: AuditVerdict) -> AuditEntry {
        AuditEntry {
            secs,
            actor: actor.into(),
            policy_id: "agent.access".into(),
            verdict,
            value: None,
        }
    }

    #[test]
    fn actor_digest_counts_only_the_queried_actor() {
        let entries = vec![
            entry(10, "shell", AuditVerdict::Allowed),
            entry(20, "shell", AuditVerdict::Denied),
            entry(30, "settings", AuditVerdict::Allowed),
            entry(-1, "shell", AuditVerdict::Allowed),
        ];
        let digest = actor_activity_digest(&entries, "shell");
        assert_eq!(digest.scanned, 4);
        assert_eq!(digest.malformed_entries, 1);
        assert_eq!(digest.actor_by_verdict.allowed, 1);
        assert_eq!(digest.actor_by_verdict.denied, 1);
        assert_eq!(digest.other_entries, 1);
        assert_eq!(digest.distinct_actors, 2);
        assert_eq!(digest.actor_newest_secs, Some(20));
        assert!(digest.needs_attention());
        assert!(!digest.summary().contains("shell"));
    }

    #[test]
    fn actor_digest_flood_and_hostile_query_fail_closed() {
        let marker = "sensitive-marker-4d2b";
        let mut entries: Vec<AuditEntry> = (0..100_000)
            .map(|i| entry(i, &format!("actor-{i}"), AuditVerdict::Allowed))
            .collect();
        entries.push(AuditEntry {
            secs: 5,
            actor: format!("{marker}\u{202e}{}", "x".repeat(10_000)),
            policy_id: "agent.access".into(),
            verdict: AuditVerdict::Denied,
            value: Some(marker.into()),
        });
        let digest = actor_activity_digest(&entries, &format!("{marker}\u{200b}"));
        assert_eq!(digest.scanned, MAX_ACTOR_SCAN);
        assert_eq!(digest.omitted_entries, 100_001 - MAX_ACTOR_SCAN);
        assert!(digest.actor_query_malformed);
        assert_eq!(digest.actor_by_verdict.total(), 0);
        assert_eq!(digest.distinct_actors, MAX_ACTOR_DISTINCT);
        assert!(digest.distinct_capped);
        assert!(digest.untracked_actor_entries > 0);
        assert!(!format!("{digest:?}").contains(marker));
        assert!(!digest.summary().contains(marker));
    }

    #[test]
    fn verdict_trend_reports_denied_share_movement() {
        let earlier = vec![
            entry(1, "shell", AuditVerdict::Allowed),
            entry(2, "shell", AuditVerdict::Allowed),
            entry(3, "shell", AuditVerdict::Allowed),
            entry(4, "shell", AuditVerdict::Denied),
        ];
        let later = vec![
            entry(5, "shell", AuditVerdict::Allowed),
            entry(6, "shell", AuditVerdict::Denied),
            entry(7, "shell", AuditVerdict::Denied),
            entry(8, "shell", AuditVerdict::Denied),
        ];
        let trend = verdict_trend(&earlier, &later);
        assert_eq!(trend.denied_share_delta_per_mille, 500);
        assert!(trend.denied_share_rose);
        assert!(!trend.truncated);

        // Empty side: no verdict, never a guessed movement.
        let empty = verdict_trend(&[], &later);
        assert_eq!(empty.denied_share_delta_per_mille, 0);
        assert!(!empty.denied_share_rose);

        // Flooded sides scan only the cap on each side.
        let flood = vec![entry(1, "shell", AuditVerdict::Denied); 100_000];
        let trend = verdict_trend(&flood, &flood);
        assert_eq!(trend.earlier_scanned, MAX_TREND_SCAN);
        assert_eq!(trend.later_scanned, MAX_TREND_SCAN);
        assert_eq!(trend.earlier_omitted, 100_000 - MAX_TREND_SCAN);
        assert!(trend.truncated);
        assert_eq!(trend.denied_share_delta_per_mille, 0);
    }
}
