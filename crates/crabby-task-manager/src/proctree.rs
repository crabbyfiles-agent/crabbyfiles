//! Process-tree model: the one place that decides what a flat
//! sampler snapshot *means* as a tree.
//!
//! A snapshot is untrusted input even when our own sampler made
//! it: processes exit and pids are reused while `/proc` (or the
//! Windows process list) is being walked, and rows can arrive
//! duplicated, orphaned, self-parented, or in a ppid cycle.
//! Every consumer (tree view, subtree rollup, ancestor chain,
//! end-tree plan, agent guards) must agree on the same model,
//! or the UI can show one tree while an end-tree plan kills
//! another. The rules, applied identically everywhere:
//!
//! - **One pid, one process.** The first row for a pid wins;
//!   later duplicates are ignored by every model consumer
//!   (tree, counts, rollups, plans). Pid 0 is not a process
//!   (it is the kernel/idle placeholder) and is dropped.
//! - **A parent link must be plausible.** `ppid` naming a pid
//!   in the snapshot is not enough: when both start times are
//!   known (Linux `starttime`), a parent that started *after*
//!   the child cannot be its parent — the original parent
//!   exited and its pid was reused by a younger process. Such
//!   a child is an orphan (a root), never a descendant of the
//!   reused pid, so ending the reused pid's tree cannot kill
//!   an unrelated older process. When either start time is
//!   unknown (`0`, the Windows/macOS samplers today) the link
//!   is kept: absence of evidence is not evidence of reuse.
//!   A process is never its own parent.
//! - **Cycles are corrupt data, not a hang.** Consumers walk
//!   with a visited set; cycle members unreachable from a root
//!   are surfaced as extra roots (tree view) or visited once
//!   (rollups/plans), never looped on or duplicated.
//!
//! Nothing here signals a process; [`protected_reason`] only
//! classifies rows the end-task paths must refuse.

use std::collections::{HashMap, HashSet};

use crate::{ProcInfo, ProcRow};

/// Could `parent` actually be `child`'s parent in one snapshot?
/// See the module docs for the start-time (pid-reuse) rule.
pub fn parent_link_plausible(child: &ProcInfo, parent: &ProcInfo) -> bool {
    if child.pid == 0 || parent.pid == 0 || child.pid == parent.pid {
        return false;
    }
    if child.ppid != parent.pid {
        return false;
    }
    // Parent started after the child: the pid was reused.
    // Equal start ticks are fine (parent forks within the
    // same clock tick it started); unknown (0) on either side
    // keeps the link.
    !(child.start_ticks != 0 && parent.start_ticks != 0 && parent.start_ticks > child.start_ticks)
}

/// The canonical rows of a snapshot: first row per pid, pid 0
/// dropped, input order preserved.
pub fn canonical_refs<'a>(rows: &[&'a ProcRow]) -> Vec<&'a ProcRow> {
    // Capped at one sampler snapshot, like every other
    // consumer, in both dimensions: at most
    // `MAX_PROC_DIR_ITEMS` rows are *examined* (the bound
    // the `/proc` scan itself uses), so a flood of
    // duplicate/pid-0 rows cannot make the scan unbounded
    // just because the distinct cap is never met, and at
    // most `MAX_PROCESSES` distinct rows are kept, so the
    // seen-set and every allocation after it stay bounded.
    let mut seen: HashSet<u32> = HashSet::new();
    rows.iter()
        .take(crate::bounded::MAX_PROC_DIR_ITEMS)
        .copied()
        .filter(|r| r.proc.pid != 0 && seen.insert(r.proc.pid))
        .take(crate::bounded::MAX_PROCESSES)
        .collect()
}

/// [`canonical_refs`] over owned rows. The reference vector
/// is capped at the examined bound before it is built, so
/// an injected owned slice cannot allocate for all of it
/// either.
pub fn canonical_rows<'a>(rows: &'a [ProcRow]) -> Vec<&'a ProcRow> {
    canonical_refs(
        &rows
            .iter()
            .take(crate::bounded::MAX_PROC_DIR_ITEMS)
            .collect::<Vec<_>>(),
    )
}

/// pid -> canonical row. Build from [`canonical_rows`] output
/// (or any duplicate-free set); on duplicates the first wins,
/// matching the canonical rule, never the last.
pub fn index_by_pid<'a>(canonical: &[&'a ProcRow]) -> HashMap<u32, &'a ProcRow> {
    let mut by_pid: HashMap<u32, &'a ProcRow> = HashMap::new();
    for row in canonical {
        by_pid.entry(row.proc.pid).or_insert(row);
    }
    by_pid
}

/// The row `child`'s parent link actually resolves to, if any:
/// present in the snapshot *and* plausible (not a reused pid,
/// not itself, not pid 0).
pub fn effective_parent<'a>(
    child: &ProcRow,
    by_pid: &HashMap<u32, &'a ProcRow>,
) -> Option<&'a ProcRow> {
    let parent = by_pid.get(&child.proc.ppid)?;
    parent_link_plausible(&child.proc, &parent.proc).then_some(*parent)
}

/// parent pid -> children, plausible links only, children in
/// input order (so the caller's sort orders siblings).
pub fn children_map<'a>(canonical: &[&'a ProcRow]) -> HashMap<u32, Vec<&'a ProcRow>> {
    let by_pid = index_by_pid(canonical);
    let mut children: HashMap<u32, Vec<&'a ProcRow>> = HashMap::new();
    for row in canonical {
        if let Some(parent) = effective_parent(row, &by_pid) {
            children.entry(parent.proc.pid).or_default().push(row);
        }
    }
    children
}

/// Why this row must never be ended (or suspended/reniced)
/// from Task Manager, if it must not. `None` = the user's
/// call, with the OS still enforcing ownership/permissions.
///
/// - pid 0/1 and ourselves;
/// - parentless rows above pid 1: kernel threads on Linux,
///   the System process on Windows (real user processes
///   always have a parent in the snapshot; orphans are
///   reparented, not parentless);
/// - the well-known Windows critical processes by name
///   (`smss.exe`, `csrss.exe`, `wininit.exe`, `winlogon.exe`,
///   `services.exe`, `lsass.exe`, `System`, `Registry`).
///   Name matching is deliberately conservative: a user
///   process that borrows one of these names only protects
///   itself, and the OS would refuse the real ones anyway —
///   refusing here gives a clear message instead of a failed
///   `taskkill` and keeps an end-tree plan from being built
///   around a critical process at all.
pub fn protected_reason(row: &ProcRow, self_pid: u32) -> Option<&'static str> {
    let p = &row.proc;
    if p.pid <= 1 {
        return Some("system process");
    }
    if p.pid == self_pid {
        return Some("Crabby Task Manager itself");
    }
    if p.ppid == 0 {
        return Some("kernel/system process (no parent)");
    }
    // Compare the name Windows would see, generatively:
    // the basename, with invisible format characters
    // removed *throughout* (not only at the ends, so
    // `lsass\u{200b}.exe` is `lsass.exe`), tag characters
    // decoded, compatibility/fullwidth/math/small-cap/
    // accented/homoglyph spellings folded, any
    // alternate-data-stream suffix cut (`lsass.exe::$DATA`
    // and `lsass::$DATA` name the same file), trailing
    // separators/dots/spaces (stripped by Windows path
    // rules, so `lsass.exe/` and `lsass.exe\\` name the
    // same file) removed, and the `.exe` suffix matched
    // case-insensitively (`lsass.Exe`, `LSASS.EXE`, or no
    // suffix at all). A critical process under any of
    // these spellings is still the critical process; a
    // user process borrowing the name only protects
    // itself, as before.
    //
    // The name is bounded *before* normalisation, and
    // the examined work is capped, not merely the
    // candidate: a hostile megabyte name must not make
    // classification decode-scan every character of it
    // per row, but a long *path* to a critical basename
    // (`C:\\…\\lsass.exe`), a format-padded spelling
    // (`lsass` + invisible padding + `.exe`), trailing
    // separator/dot/space padding, and a long ADS stream
    // (`lsass.exe::$DATA…`) must still classify as
    // protected. So bounded candidates are collected
    // without decode-scanning the whole name:
    // - from the tail, scanning backwards over
    //   significant characters (format/combining dropped,
    //   tag characters decoded) until `MAX_NAME_CHARS`
    //   are collected — where a critical basename at the
    //   end of any long path sits, however the path or
    //   the padding before it is spelled;
    // - the basename itself, after the last path
    //   separator in the padding-trimmed name — where a
    //   critical stem sits when a long path before it, a
    //   long ADS stream after it, and trailing padding
    //   after that push it out of both end candidates;
    // - from the head, the first `2 * MAX_NAME_CHARS`
    //   significant characters — where an ADS stem sits
    //   when a long stream name pushes it out of the
    //   tail candidate.
    // Pure trailing padding (separators, dots, spaces,
    // format/combining characters) is skipped without
    // counting against the examined/decode budget, so a
    // long path plus `lsass.exe` plus 300k trailing dots
    // still judges the basename and a benign
    // `editor.exe` under the same padding still stands;
    // padding past its own generous cap fails closed
    // (protected) instead of expiring the judgement.
    // Each candidate scan otherwise examines at most
    // `MAX_EXAMINED_NAME_CHARS` characters, so per-row
    // decode work is constant however long the hostile
    // name is. Normalisation then runs on the bounded
    // candidates, and the basename is taken again for
    // encoded separators (`C:%5Clsass.exe`).
    let (tail, tail_incomplete) = bounded_name_tail(&p.name);
    if tail_incomplete || name_is_critical(&tail) {
        return Some("critical system process");
    }
    let (basename, basename_incomplete) = bounded_name_basename(&p.name);
    if basename_incomplete
        || basename
            .as_deref()
            .is_some_and(|candidate| candidate != tail && name_is_critical(candidate))
    {
        return Some("critical system process");
    }
    let head = bounded_name_head(&p.name);
    if head != tail && name_is_critical(&head) {
        return Some("critical system process");
    }
    None
}

/// Characters examined collecting one bounded name
/// candidate: enough to skip the verified padding
/// spellings (100k trailing dots/spaces, 100k format
/// characters inside the name) with headroom, capped so
/// a multi-megabyte hostile name costs the same per row
/// as a short one.
const MAX_EXAMINED_NAME_CHARS: usize = 262_144;

/// Pure trailing padding skipped without counting against
/// the examined/decode budget above: generous enough for
/// the multi-megabyte padding spellings, capped so the
/// skip itself is bounded per row. Past it the judgement
/// fails closed (protected) rather than expiring.
const MAX_TRAILING_PADDING_CHARS: usize = 2_097_152;

/// Is this bounded candidate a critical process name?
/// See [`protected_reason`].
fn name_is_critical(candidate: &str) -> bool {
    let normalized = crate::bounded::normalize_key(candidate);
    // Nested encoding past the linear decode budget: the
    // spelling a downstream decoder reads is not the one
    // in front of us, so classification fails closed
    // (protected) instead of expiring.
    if crate::bounded::has_decode_residue(&normalized) {
        return true;
    }
    let normalized = normalized.trim_end_matches(|c: char| {
        matches!(c, '/' | '\\' | '.' | ' ' | '\t') || crate::bounded::is_format_char(c)
    });
    let base = normalized.rsplit(['\\', '/']).next().unwrap_or(normalized);
    // Cut an ADS suffix at the first colon, but keep a
    // drive-relative name (`C:lsass.exe`) whole.
    let base = match base.split_once(':') {
        Some((drive, rest))
            if drive.len() == 1 && drive.chars().all(|c| c.is_ascii_alphabetic()) =>
        {
            rest.split(':').next().unwrap_or(rest)
        }
        Some((name, _stream)) => name,
        None => base,
    };
    let base = base.trim_matches(|c: char| c.is_whitespace() || c == '.');
    let stem = base.strip_suffix(".exe").unwrap_or(base);
    let stem = stem.trim_matches(|c: char| c.is_whitespace() || c == '.');
    // `services` bare is an ordinary name on Linux; only
    // `services.exe` is the Windows critical process. The
    // other stems are distinctive enough bare.
    const CRITICAL: [&str; 7] = [
        "System", "Registry", "smss", "csrss", "wininit", "winlogon", "lsass",
    ];
    let had_exe = stem.len() != base.len();
    CRITICAL.iter().any(|c| stem.eq_ignore_ascii_case(c))
        || (had_exe && stem.eq_ignore_ascii_case("services"))
}

/// The tail candidate: the last `MAX_NAME_CHARS`
/// significant characters of `name`, collected scanning
/// backwards so the examined work is capped (see
/// [`protected_reason`]). Trailing separators, dots,
/// spaces and format/combining characters are pure
/// padding: skipped without counting against the
/// examined budget (up to
/// `MAX_TRAILING_PADDING_CHARS`, past which the second
/// return value reports the judgement incomplete and the
/// caller fails closed), so trailing padding cannot
/// spend the budget before the basename is reached.
/// Format/combining characters throughout are dropped
/// and tag characters decoded, so a format-padded
/// critical stem is collected whole.
fn bounded_name_tail(name: &str) -> (String, bool) {
    let mut collected: Vec<char> = Vec::new();
    let mut started = false;
    let mut examined = 0usize;
    let mut padding = 0usize;
    for c in name.chars().rev() {
        if !started
            && (crate::bounded::is_combining_mark(c)
                || crate::bounded::decode_format_char(c)
                    .is_none_or(|decoded| matches!(decoded, '/' | '\\' | '.' | ' ' | '\t')))
        {
            padding += 1;
            if padding > MAX_TRAILING_PADDING_CHARS {
                return (String::new(), true);
            }
            continue;
        }
        examined += 1;
        if examined > MAX_EXAMINED_NAME_CHARS {
            break;
        }
        if crate::bounded::is_combining_mark(c) {
            continue;
        }
        let Some(decoded) = crate::bounded::decode_format_char(c) else {
            continue;
        };
        started = true;
        collected.push(decoded);
        if collected.len() >= crate::bounded::MAX_NAME_CHARS {
            break;
        }
    }
    (collected.iter().rev().collect(), false)
}

/// The basename candidate: the first `2 * MAX_NAME_CHARS`
/// significant characters after the last path separator
/// in the padding-trimmed name (see [`protected_reason`]).
/// Trailing padding is skipped under the same padding
/// cap as the tail candidate, with the same fail-closed
/// incomplete report past it; leading format/combining
/// padding inside the basename is likewise skipped
/// without counting against the examined budget. A name
/// with no separator is its own basename, judged from
/// its head here and from its tail by the tail
/// candidate, so a glued long prefix (`aaaa…lsass.exe`)
/// still stands as the ordinary name it is.
fn bounded_name_basename(name: &str) -> (Option<String>, bool) {
    let mut padding = 0usize;
    let mut trimmed_end = 0usize;
    for (at, c) in name.char_indices().rev() {
        if crate::bounded::is_combining_mark(c)
            || crate::bounded::decode_format_char(c)
                .is_none_or(|decoded| matches!(decoded, '/' | '\\' | '.' | ' ' | '\t'))
        {
            padding += 1;
            if padding > MAX_TRAILING_PADDING_CHARS {
                return (None, true);
            }
            continue;
        }
        trimmed_end = at + c.len_utf8();
        break;
    }
    if trimmed_end == 0 {
        return (None, false);
    }
    let trimmed = &name[..trimmed_end];
    let basename = match trimmed.rfind(['\\', '/']) {
        Some(at) => &trimmed[at + 1..],
        None => trimmed,
    };
    let mut candidate = String::new();
    let mut candidate_chars = 0usize;
    let mut examined = 0usize;
    let mut padding = 0usize;
    for c in basename.chars() {
        if candidate_chars == 0
            && (crate::bounded::is_combining_mark(c)
                || crate::bounded::decode_format_char(c).is_none())
        {
            padding += 1;
            if padding > MAX_TRAILING_PADDING_CHARS {
                return (None, true);
            }
            continue;
        }
        examined += 1;
        if examined > MAX_EXAMINED_NAME_CHARS {
            break;
        }
        if crate::bounded::is_combining_mark(c) {
            continue;
        }
        if let Some(decoded) = crate::bounded::decode_format_char(c) {
            candidate.push(decoded);
            candidate_chars += 1;
            if candidate_chars >= crate::bounded::MAX_NAME_CHARS * 2 {
                break;
            }
        }
    }
    (Some(candidate), false)
}

/// The head candidate: the first `2 * MAX_NAME_CHARS`
/// significant characters of `name`, for an ADS stem
/// (`lsass.exe::$DATA` + a long stream) that the tail
/// candidate cannot see. Examined work is capped the
/// same way; a long path's head is its drive/directory
/// prefix, which is not a critical basename.
fn bounded_name_head(name: &str) -> String {
    let mut candidate = String::new();
    let mut candidate_chars = 0usize;
    for c in name.chars().take(MAX_EXAMINED_NAME_CHARS) {
        if crate::bounded::is_combining_mark(c) {
            continue;
        }
        if let Some(decoded) = crate::bounded::decode_format_char(c) {
            candidate.push(decoded);
            candidate_chars += 1;
            if candidate_chars >= crate::bounded::MAX_NAME_CHARS * 2 {
                break;
            }
        }
    }
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insights::{ancestor_chain, rollup_by_name, state_counts, subtree_summary};
    use crate::{
        ancestors_of, children_of, descendant_count, end_tree_plan, filter_rows, sort_rows,
        tree_rows, SortKey,
    };

    fn row(pid: u32, ppid: u32, name: &str) -> ProcRow {
        ProcRow {
            proc: ProcInfo {
                pid,
                ppid,
                name: name.into(),
                state: 'S',
                ..Default::default()
            },
            cpu_pct: 0.0,
        }
    }

    fn started(mut r: ProcRow, start_ticks: u64) -> ProcRow {
        r.proc.start_ticks = start_ticks;
        r
    }

    #[test]
    fn reused_parent_pid_is_not_a_parent() {
        // Child started at tick 100; the process now holding
        // its ppid started at tick 500. The real parent died
        // and the pid was reused: no link anywhere.
        let rows = vec![
            started(row(10, 1, "init-child"), 10),
            started(row(20, 10, "old-child"), 100),
            started(row(30, 20, "grandchild"), 150),
        ];
        // Baseline: plausible links form the tree.
        assert_eq!(descendant_count(&rows, 10), 2);
        // Now pid 10 is a younger incarnation.
        let reused = vec![
            started(row(10, 1, "new-incarnation"), 500),
            started(row(20, 10, "old-child"), 100),
            started(row(30, 20, "grandchild"), 150),
        ];
        assert_eq!(children_of(&reused, 10).len(), 0);
        assert_eq!(descendant_count(&reused, 10), 0);
        assert_eq!(ancestors_of(&reused, 20), Vec::<u32>::new());
        assert_eq!(
            ancestor_chain(&reused, 30, 8),
            vec![(20, "old-child".into())]
        );
        let flat = tree_rows(&reused, &HashSet::new());
        assert_eq!(
            flat.iter()
                .map(|t| (t.row.proc.pid, t.depth))
                .collect::<Vec<_>>(),
            vec![(10, 0), (20, 0), (30, 1)],
            "orphaned by reuse = root, its own child still nested"
        );
        // Ending the reused pid's tree must not include the
        // unrelated older process.
        let plan = end_tree_plan(&reused, 10, 999).unwrap();
        assert_eq!(plan.targets.len(), 1);
        let sub = subtree_summary(&reused, 10, 8).unwrap();
        assert_eq!(sub.descendant_count, 0);
        // Equal start ticks and unknown start times keep links.
        let same_tick = vec![
            started(row(10, 1, "p"), 100),
            started(row(20, 10, "c"), 100),
        ];
        assert_eq!(descendant_count(&same_tick, 10), 1);
        let unknown = vec![started(row(10, 1, "p"), 500), row(20, 10, "c")];
        assert_eq!(descendant_count(&unknown, 10), 1);
        let unknown_parent = vec![row(10, 1, "p"), started(row(20, 10, "c"), 100)];
        assert_eq!(descendant_count(&unknown_parent, 10), 1);
    }

    #[test]
    fn duplicate_and_zero_pids_canonicalise_first_wins() {
        let mut first = row(10, 1, "first");
        first.cpu_pct = 5.0;
        first.proc.rss_kb = 100;
        let mut dup = row(10, 1, "duplicate");
        dup.cpu_pct = 500.0;
        dup.proc.rss_kb = 999_999;
        let rows = vec![
            row(1, 0, "init"),
            first,
            dup,
            row(0, 0, "idle"),
            row(11, 10, "child"),
            row(11, 10, "child-dup"),
        ];
        let flat = tree_rows(&rows, &HashSet::new());
        assert_eq!(
            flat.iter().map(|t| t.row.proc.pid).collect::<Vec<_>>(),
            vec![1, 10, 11],
            "each pid once, pid 0 dropped"
        );
        assert_eq!(flat[1].row.proc.name, "first");
        assert_eq!(flat[1].child_count, 1, "duplicate child not counted");
        assert_eq!(children_of(&rows, 10).len(), 1);
        assert_eq!(descendant_count(&rows, 1), 2);
        // Aggregation agrees with the tree: first row's numbers,
        // counted once.
        let sub = subtree_summary(&rows, 10, 8).unwrap();
        assert_eq!(sub.name, "first");
        assert_eq!(sub.cpu_pct, 5.0);
        assert_eq!(sub.rss_kb, 100);
        let roll = rollup_by_name(&rows);
        assert!(roll
            .iter()
            .all(|g| g.key != "duplicate" && g.key != "child-dup"));
        assert_eq!(state_counts(&rows).total(), 3);
        // A plan over duplicated rows targets each pid once.
        let plan = end_tree_plan(&rows, 10, 999).unwrap();
        assert_eq!(
            plan.targets.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            vec![11, 10]
        );
    }

    #[test]
    fn protected_classification() {
        assert!(protected_reason(&row(0, 0, "idle"), 999).is_some());
        assert!(protected_reason(&row(1, 0, "init"), 999).is_some());
        assert!(protected_reason(&row(999, 1, "self"), 999).is_some());
        // Kernel thread / Windows System shape: parentless.
        assert!(protected_reason(&row(2, 0, "kthreadd"), 999).is_some());
        assert!(protected_reason(&row(4, 0, "System"), 999).is_some());
        // Windows critical names, any case, even with a parent.
        for name in [
            "lsass.exe",
            "LSASS.EXE",
            "csrss.exe",
            "smss.exe",
            "wininit.exe",
        ] {
            assert!(
                protected_reason(&row(700, 4, name), 999).is_some(),
                "{name}"
            );
        }
        // Ordinary processes, including near-miss names.
        assert!(protected_reason(&row(700, 1, "editor"), 999).is_none());
        assert!(protected_reason(&row(700, 1, "lsass-helper"), 999).is_none());
        assert!(protected_reason(&row(700, 1, "services"), 999).is_none());
        // End-tree refuses a tree containing a protected member,
        // and a protected root, before any signalling.
        let rows = vec![row(10, 1, "shell"), row(11, 10, "lsass.exe")];
        assert!(end_tree_plan(&rows, 10, 999).is_err());
        assert!(end_tree_plan(&rows, 11, 999).is_err());
        let rows = vec![row(10, 1, "shell"), row(2, 10, "kthreadd")];
        // ppid says 10, so not parentless; name alone is not
        // critical on Linux. (A real kthreadd is pid 2 ppid 0.)
        assert!(end_tree_plan(&rows, 10, 999).is_ok());
    }

    /// Deterministic xorshift for the hostile corpus; no new
    /// dependency for a fuzz-style test.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            foundation::checksum::xorshift64_next(&mut self.0)
        }
        fn below(&mut self, n: u64) -> u64 {
            foundation::checksum::xorshift64_below(&mut self.0, n)
        }
    }

    /// Naive reference model, written straight from the module
    /// rules with plain scans (no maps): canonical rows, then
    /// parent/child relations by exhaustive search.
    fn naive_canonical(rows: &[ProcRow]) -> Vec<&ProcRow> {
        let mut out: Vec<&ProcRow> = Vec::new();
        for r in rows {
            if r.proc.pid != 0 && !out.iter().any(|o| o.proc.pid == r.proc.pid) {
                out.push(r);
            }
        }
        out
    }
    fn naive_parent<'a>(canon: &[&'a ProcRow], child: &ProcRow) -> Option<&'a ProcRow> {
        canon
            .iter()
            .copied()
            .find(|p| parent_link_plausible(&child.proc, &p.proc))
    }
    fn naive_descendants(canon: &[&ProcRow], root: u32) -> HashSet<u32> {
        let mut seen: HashSet<u32> = [root].into_iter().collect();
        loop {
            let mut grew = false;
            for r in canon {
                if !seen.contains(&r.proc.pid) {
                    if let Some(p) = naive_parent(canon, r) {
                        if seen.contains(&p.proc.pid) {
                            seen.insert(r.proc.pid);
                            grew = true;
                        }
                    }
                }
            }
            if !grew {
                break;
            }
        }
        seen.remove(&root);
        seen
    }

    #[test]
    fn hostile_snapshots_match_naive_model() {
        let mut rng = Rng(0xC0FF_EE12_3456_789A);
        for case in 0..300 {
            let n = 1 + rng.below(24) as usize;
            let mut rows: Vec<ProcRow> = Vec::new();
            for _ in 0..n {
                // Small pid space forces duplicates, cycles,
                // self-parents, orphans and pid 0.
                let pid = rng.below(14) as u32;
                let ppid = rng.below(14) as u32;
                let mut r = row(pid, ppid, &format!("p{pid}"));
                // Start ticks sometimes known, sometimes not,
                // so reused-parent links occur naturally.
                r.proc.start_ticks = match rng.below(3) {
                    0 => 0,
                    v => v * 100 + rng.below(50),
                };
                r.cpu_pct = rng.below(200) as f32;
                r.proc.rss_kb = rng.below(10_000);
                r.proc.threads = rng.below(8) as u32;
                rows.push(r);
            }
            let canon = naive_canonical(&rows);
            let canon_pids: HashSet<u32> = canon.iter().map(|r| r.proc.pid).collect();

            // Tree view: every canonical pid exactly once,
            // child_count honest, depth = parent depth + 1
            // except cycle-leftover roots at depth 0.
            let flat = tree_rows(&rows, &HashSet::new());
            let flat_pids: Vec<u32> = flat.iter().map(|t| t.row.proc.pid).collect();
            assert_eq!(
                flat_pids.iter().copied().collect::<HashSet<_>>(),
                canon_pids,
                "case {case}"
            );
            assert_eq!(
                flat_pids.len(),
                canon_pids.len(),
                "case {case}: dup emitted"
            );
            let depth_of: HashMap<u32, usize> =
                flat.iter().map(|t| (t.row.proc.pid, t.depth)).collect();
            for t in &flat {
                let naive_kids = canon
                    .iter()
                    .filter(|r| naive_parent(&canon, r).map(|p| p.proc.pid) == Some(t.row.proc.pid))
                    .count();
                assert_eq!(
                    t.child_count, naive_kids,
                    "case {case} pid {}",
                    t.row.proc.pid
                );
                if let Some(p) = naive_parent(&canon, t.row) {
                    // Either nested under its parent, or the
                    // parent is in its own subtree (cycle) and
                    // this row was surfaced as a leftover root.
                    assert!(
                        t.depth == depth_of[&p.proc.pid] + 1 || t.depth == 0,
                        "case {case} pid {} depth {} parent {} depth {}",
                        t.row.proc.pid,
                        t.depth,
                        p.proc.pid,
                        depth_of[&p.proc.pid]
                    );
                } else {
                    assert_eq!(t.depth, 0, "case {case}: orphan not root");
                }
            }

            for root in &canon {
                let pid = root.proc.pid;
                let naive = naive_descendants(&canon, pid);
                assert_eq!(
                    descendant_count(&rows, pid),
                    naive.len(),
                    "case {case} pid {pid}"
                );
                // Subtree aggregation vs naive sum (values are
                // small, so the documented caps never bite).
                let sub = subtree_summary(&rows, pid, usize::MAX).unwrap();
                assert_eq!(sub.descendant_count, naive.len(), "case {case} pid {pid}");
                let members: Vec<&&ProcRow> = canon
                    .iter()
                    .filter(|r| r.proc.pid == pid || naive.contains(&r.proc.pid))
                    .collect();
                assert_eq!(
                    sub.rss_kb,
                    members.iter().map(|m| m.proc.rss_kb).sum::<u64>(),
                    "case {case} pid {pid}"
                );
                assert_eq!(
                    sub.threads,
                    members.iter().map(|m| m.proc.threads as u64).sum::<u64>(),
                    "case {case} pid {pid}"
                );
                let naive_cpu: f32 = members.iter().map(|m| m.cpu_pct).sum();
                assert!(
                    (sub.cpu_pct - naive_cpu).abs() < 0.01,
                    "case {case} pid {pid}: {} vs {naive_cpu}",
                    sub.cpu_pct
                );
                // Ancestors vs naive chain.
                let mut naive_chain = Vec::new();
                let mut seen: HashSet<u32> = [pid].into_iter().collect();
                let mut cur = *root;
                while let Some(p) = naive_parent(&canon, cur) {
                    if !seen.insert(p.proc.pid) {
                        break;
                    }
                    naive_chain.push(p.proc.pid);
                    cur = p;
                }
                assert_eq!(
                    ancestors_of(&rows, pid),
                    naive_chain,
                    "case {case} pid {pid}"
                );
                // End-tree plan: either refused (protected
                // member / root) or exactly root+descendants,
                // children before parents, root last, unique.
                match end_tree_plan(&rows, pid, 999_999) {
                    Ok(plan) => {
                        let targets: Vec<u32> = plan.targets.iter().map(|(p, _)| *p).collect();
                        assert_eq!(targets.last(), Some(&pid), "case {case}");
                        let target_set: HashSet<u32> = targets.iter().copied().collect();
                        assert_eq!(target_set.len(), targets.len(), "case {case}: dup target");
                        let mut expect = naive.clone();
                        expect.insert(pid);
                        assert_eq!(target_set, expect, "case {case} pid {pid}");
                        let pos: HashMap<u32, usize> =
                            targets.iter().enumerate().map(|(i, p)| (*p, i)).collect();
                        for r in &canon {
                            if target_set.contains(&r.proc.pid) && r.proc.pid != pid {
                                if let Some(p) = naive_parent(&canon, r) {
                                    if target_set.contains(&p.proc.pid)
                                        && !naive_descendants(&canon, r.proc.pid)
                                            .contains(&p.proc.pid)
                                    {
                                        assert!(
                                            pos[&r.proc.pid] < pos[&p.proc.pid],
                                            "case {case}: child {} after parent {}",
                                            r.proc.pid,
                                            p.proc.pid
                                        );
                                    }
                                }
                            }
                        }
                        for t in &targets {
                            let r = canon.iter().find(|r| r.proc.pid == *t).unwrap();
                            assert!(
                                protected_reason(r, 999_999).is_none(),
                                "case {case}: protected pid {t} in plan"
                            );
                        }
                    }
                    Err(_) => {
                        // Refusal is only legitimate when the
                        // root or some descendant is protected
                        // (self is 999999, never present).
                        let any_protected = canon
                            .iter()
                            .filter(|r| r.proc.pid == pid || naive.contains(&r.proc.pid))
                            .any(|r| protected_reason(r, 999_999).is_some());
                        assert!(any_protected, "case {case} pid {pid}: unjustified refusal");
                    }
                }
            }
        }
    }

    #[test]
    fn sort_is_total_and_stable_with_hostile_cpu() {
        // NaN/inf cpu_pct must not break the comparator's total
        // order (NaN == everything is non-transitive) and must
        // sort deterministically: non-finite counts as 0,
        // +inf as the largest finite cap the tracker emits.
        let mut rows = vec![
            row(5, 1, "nan"),
            row(3, 1, "mid"),
            row(9, 1, "inf"),
            row(1, 1, "zero"),
            row(7, 1, "neg"),
            row(2, 1, "mid2"),
        ];
        rows[0].cpu_pct = f32::NAN;
        rows[1].cpu_pct = 50.0;
        rows[2].cpu_pct = f32::INFINITY;
        rows[3].cpu_pct = 0.0;
        rows[4].cpu_pct = -10.0;
        rows[5].cpu_pct = 50.0;
        sort_rows(&mut rows, SortKey::Cpu, true);
        let pids: Vec<u32> = rows.iter().map(|r| r.proc.pid).collect();
        assert_eq!(
            pids,
            vec![9, 3, 2, 5, 1, 7],
            "desc: inf, 50s by pid, nan=0, 0, neg"
        );
        // Idempotent and input-order independent for ties:
        // sorting the reversed list gives the same order.
        let mut again = rows.clone();
        again.reverse();
        sort_rows(&mut again, SortKey::Cpu, true);
        assert_eq!(again.iter().map(|r| r.proc.pid).collect::<Vec<_>>(), pids);
        sort_rows(&mut rows, SortKey::Cpu, false);
        assert_eq!(
            rows.iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
            vec![7, 1, 5, 2, 3, 9]
        );
        // Every key, both directions: a permutation, sorted,
        // and sorting again changes nothing.
        let mut rng = Rng(42);
        let base: Vec<ProcRow> = (0..60)
            .map(|i| {
                let mut r = row(100 + i, 1, &format!("n{}", rng.below(5)));
                r.cpu_pct = [f32::NAN, 0.0, 10.0, 10.0, f32::INFINITY][rng.below(5) as usize];
                r.proc.rss_kb = rng.below(4) * 100;
                r.proc.threads = rng.below(3) as u32;
                r.proc.ticks = rng.below(4) * 100;
                r
            })
            .collect();
        for key in [
            SortKey::Cpu,
            SortKey::Memory,
            SortKey::Name,
            SortKey::Pid,
            SortKey::Threads,
            SortKey::CpuTime,
        ] {
            for descending in [false, true] {
                let mut sorted = base.clone();
                sort_rows(&mut sorted, key, descending);
                let mut pids: Vec<u32> = sorted.iter().map(|r| r.proc.pid).collect();
                pids.sort_unstable();
                assert_eq!(pids, (100..160).collect::<Vec<_>>(), "{key:?} {descending}");
                let mut resort = sorted.clone();
                sort_rows(&mut resort, key, descending);
                assert_eq!(
                    resort.iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
                    sorted.iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
                    "{key:?} {descending} not idempotent"
                );
                // Filter preserves the sorted order (stable
                // subset), never reorders.
                let filtered = filter_rows(&sorted, "n1");
                let expect: Vec<u32> = sorted
                    .iter()
                    .filter(|r| r.proc.name == "n1")
                    .map(|r| r.proc.pid)
                    .collect();
                assert_eq!(
                    filtered.iter().map(|r| r.proc.pid).collect::<Vec<_>>(),
                    expect,
                    "{key:?} {descending} filter reordered"
                );
            }
        }
    }

    #[test]
    fn chief1041_canonical_cap_and_critical_name_spellings() {
        let rows: Vec<ProcRow> = (0..crate::bounded::MAX_PROCESSES as u32 + 100)
            .map(|i| row(i + 2, 1, "p"))
            .collect();
        assert_eq!(canonical_rows(&rows).len(), crate::bounded::MAX_PROCESSES);
        for name in [
            "lsass.exe",
            "LSASS.EXE",
            "lsass",
            "lsass.exe.",
            "lsass.exe ",
            "C:\\Windows\\System32\\lsass.exe",
            "lsass.exe\u{200b}",
            "smss.exe",
            "System",
        ] {
            assert!(
                protected_reason(&row(4242, 1, name), 999).is_some(),
                "{name:?} must be protected"
            );
        }
        for name in ["lsass-helper", "my-lsass.exe", "systemd", "registry-editor"] {
            assert!(
                protected_reason(&row(4242, 1, name), 999).is_none(),
                "{name:?} is not a critical process"
            );
        }
    }

    #[test]
    fn remy_2588_canonical_examined_cap_and_protected_spellings() {
        // (4) Examined rows are capped, not only distinct
        // rows: a duplicate/pid-0 flood cannot make the scan
        // unbounded, and a distinct row past the examined
        // bound is not reached.
        let mut rows: Vec<ProcRow> = (0..crate::bounded::MAX_PROC_DIR_ITEMS + 5)
            .map(|_| row(2, 1, "dup"))
            .collect();
        rows.push(row(999_999, 1, "late"));
        let canon = canonical_rows(&rows);
        assert_eq!(canon.len(), 1);
        assert_eq!(canon[0].proc.pid, 2);
        let mut rows: Vec<ProcRow> = (0..crate::bounded::MAX_PROC_DIR_ITEMS + 5)
            .map(|_| row(0, 0, "zero"))
            .collect();
        rows.push(row(999_999, 1, "late"));
        assert!(canonical_rows(&rows).is_empty());
        // Distinct rows inside the examined bound still land.
        let mut rows: Vec<ProcRow> = (0..10).map(|_| row(0, 0, "zero")).collect();
        rows.push(row(7, 1, "seven"));
        let canon = canonical_rows(&rows);
        assert_eq!(canon.len(), 1);
        assert_eq!(canon[0].proc.pid, 7);
        // (5) Protected-name spelling is generative:
        // case-insensitive suffix, format characters stripped
        // throughout, ADS suffix cut.
        for name in [
            "lsass.Exe",
            "lsass\u{200b}.exe",
            "lsass.exe::$DATA",
            "lsass::$DATA",
            "LSASS.EXE::$DATA",
            "services.Exe",
            "lsas\u{e0073}.exe",
        ] {
            assert!(
                protected_reason(&row(4242, 1, name), 999).is_some(),
                "{name:?} must be protected"
            );
        }
        for name in [
            "lsass-helper",
            "my-lsass.exe",
            "services",
            "systemd",
            "registry-editor",
            "lsass.exe.txt",
        ] {
            assert!(
                protected_reason(&row(4242, 1, name), 999).is_none(),
                "{name:?} is not a critical process"
            );
        }
        // Second-round must-fixes. (4) The name is bounded
        // before normalisation, and a long path to a
        // critical basename still classifies protected,
        // while a long benign path/name stands.
        let long_dir = "a".repeat(100_000);
        for name in [
            format!("C:\\{long_dir}\\lsass.exe"),
            format!("/{long_dir}/lsass.exe"),
            format!("C:%5C{long_dir}%5Clsass.exe"),
            format!("lsass.exe{}", ".".repeat(100_000)),
            format!("lsass.exe{}", " ".repeat(100_000)),
            format!("lsass{}.exe", "\u{200b}".repeat(100_000)),
            format!("lsass.exe::$DATA{}", "x".repeat(100_000)),
        ] {
            assert!(
                protected_reason(&row(4242, 1, &name), 999).is_some(),
                "long protected name must classify: {}…",
                &name[..name.len().min(40)]
            );
        }
        for name in [
            format!("C:\\{long_dir}\\editor.exe"),
            format!("/{long_dir}/lsass-helper.exe"),
            "a".repeat(100_000),
            format!("my-lsass-helper{}", "x".repeat(100_000)),
        ] {
            assert!(
                protected_reason(&row(4242, 1, &name), 999).is_none(),
                "long benign name must stand: {}…",
                &name[..name.len().min(40)]
            );
        }
        // (5) Critical-name spelling through the format/
        // combining/fold classes, and trailing separators.
        for name in [
            "ls\u{600}ass.exe",
            "ls\u{6dd}ass.exe",
            "ls\u{70f}ass.exe",
            "ls\u{890}ass.exe",
            "ls\u{8e2}ass.exe",
            "ls\u{fff9}ass.exe",
            "ls\u{110bd}ass.exe",
            "ls\u{13430}ass.exe",
            "lsa\u{301}ss.exe",
            // Mathematical bold, small-cap, accented and
            // Cyrillic-homoglyph spellings of `lsass`.
            "\u{1d425}\u{1d42c}\u{1d41a}\u{1d42c}\u{1d42c}.exe",
            "\u{29f}\u{a731}\u{1d00}\u{a731}\u{a731}.exe",
            "ls\u{e4}ss.exe",
            "winlog\u{f6}n.exe",
            "ls\u{430}ss.exe",
            "lsass.exe/",
            "lsass.exe\\",
            "C:\\Windows\\System32\\lsass.exe\\",
            "C:\\Windows\\System32\\lsass.exe/",
            "services.exe/",
        ] {
            assert!(
                protected_reason(&row(4242, 1, name), 999).is_some(),
                "{name:?} must be protected"
            );
        }
        for name in [
            "lsass-helper",
            "my-lsass.exe",
            "services",
            "services/",
            "editor.exe/",
            "editor.exe\\",
            "lsass.exe.txt",
            "ls\u{e4}ss-helper.exe",
            "author.exe",
            "tokenizer.exe",
        ] {
            assert!(
                protected_reason(&row(4242, 1, name), 999).is_none(),
                "{name:?} is not a critical process"
            );
        }
        // Third-round must-fix (4b): the candidate is
        // collected from the tail (and, for an ADS stem,
        // the head) with examined work capped, so a
        // multi-megabyte hostile name classifies from its
        // bounded ends without decode-scanning the whole
        // basename — long-path, format-padded, trailing-
        // padding and long-stream spellings preserved.
        let huge_dir = "a".repeat(2_000_000);
        for name in [
            format!("C:\\{huge_dir}\\lsass.exe"),
            format!("/{huge_dir}/lsass.exe"),
            format!("lsass.exe::$DATA{}", "x".repeat(2_000_000)),
            format!("{}lsass.exe", "\u{200b}".repeat(100_000)),
        ] {
            assert!(
                protected_reason(&row(4242, 1, &name), 999).is_some(),
                "huge protected name must classify: {}…",
                &name[..name.len().min(40)]
            );
        }
        for name in [
            "a".repeat(2_000_000),
            format!("C:\\{huge_dir}\\editor.exe"),
            format!("{huge_dir}lsass.exe"),
            format!("editor.exe:{}", "x".repeat(2_000_000)),
        ] {
            assert!(
                protected_reason(&row(4242, 1, &name), 999).is_none(),
                "huge benign name must stand: {}…",
                &name[..name.len().min(40)]
            );
        }
        // Fourth-round must-fix (4): trailing padding past
        // the examined cap does not expire the judgement.
        // Pure padding is skipped without counting against
        // the decode budget, so a long path plus a critical
        // basename plus over-cap trailing padding still
        // classifies protected (including a long ADS stream
        // between basename and padding), and the benign
        // huge names under the same padding stand.
        for name in [
            format!("C:\\{long_dir}\\lsass.exe{}", ".".repeat(300_000)),
            format!("C:\\{long_dir}\\lsass.exe{}", ".".repeat(1_000_000)),
            format!("/{long_dir}/lsass.exe{}", " ".repeat(300_000)),
            format!("C:\\{long_dir}\\lsass.exe{}", "\u{200b}".repeat(300_000)),
            format!(
                "C:\\{long_dir}\\lsass.exe::$DATA{}{}",
                "x".repeat(100_000),
                ".".repeat(300_000)
            ),
        ] {
            assert!(
                protected_reason(&row(4242, 1, &name), 999).is_some(),
                "long path plus over-cap padding must classify: {}…",
                &name[..name.len().min(40)]
            );
        }
        for name in [
            format!("C:\\{long_dir}\\editor.exe{}", ".".repeat(300_000)),
            format!("C:\\{long_dir}\\lsass-helper.exe{}", ".".repeat(300_000)),
            format!("editor.exe{}", ".".repeat(300_000)),
            "a".repeat(2_000_000),
            format!("C:\\{huge_dir}\\editor.exe"),
        ] {
            assert!(
                protected_reason(&row(4242, 1, &name), 999).is_none(),
                "benign huge name under padding must stand: {}…",
                &name[..name.len().min(40)]
            );
        }
    }
}
