//! Device inventory depth: snapshot diffing, Windows problem-code
//! catalog, duplicate/conflict detection, driver version/date
//! assessment and safe export.
//!
//! Read-only analysis over [`Device`] lists already enumerated.
//! Remediation steps are plans: anything destructive (uninstall,
//! remove, registry edits) is labelled confirmation-required and
//! nothing here executes it.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::{Category, Device, Status};

// ---------- snapshot diff ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceChange {
    pub id: String,
    pub name: String,
    /// Human field changes, e.g. `driver: i915 -> xe`.
    pub changes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InventoryDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<DeviceChange>,
    pub unchanged: usize,
}

impl InventoryDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} added, {} removed, {} changed, {} unchanged",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.unchanged
        )
    }
}

fn clean(s: &str) -> String {
    crate::sanitize_untrusted(s, 256)
}

/// Field-by-field changes between two copies of one device,
/// including bus/location/sysfs_path and the full property set.
/// Interpolated values are sanitized + capped.
fn device_changes(prev: &Device, d: &Device) -> Vec<String> {
    // Every interpolated value is serial-redacted against both
    // records' ids (a name/location quoting the instance serial
    // must not leak through the diff).
    // Both records' sensitive values (not win-only): a Linux
    // serial/MAC quoted in name/location/property leaks otherwise.
    // Redact before the 256 cap so a straddling serial is seen.
    let redactor = crate::devices_redactor([prev, d].into_iter());
    let clean_r = |s: &str| clean(&redactor.redact(&crate::sanitize_untrusted(s, 2048)));
    let opt_r = |v: &Option<String>| {
        v.as_deref()
            .map(|s| clean_r(s))
            .unwrap_or_else(|| "(none)".into())
    };
    let mut changes = Vec::new();
    if prev.name != d.name {
        changes.push(format!(
            "name: {} -> {}",
            clean_r(&prev.name),
            clean_r(&d.name)
        ));
    }
    if prev.status != d.status {
        changes.push(format!(
            "status: {} -> {}",
            prev.status.label(),
            d.status.label()
        ));
    }
    if prev.driver != d.driver {
        changes.push(format!(
            "driver: {} -> {}",
            opt_r(&prev.driver),
            opt_r(&d.driver)
        ));
    }
    if prev.manufacturer != d.manufacturer {
        changes.push(format!(
            "manufacturer: {} -> {}",
            opt_r(&prev.manufacturer),
            opt_r(&d.manufacturer)
        ));
    }
    if prev.category != d.category {
        changes.push(format!(
            "category: {} -> {}",
            prev.category.label(),
            d.category.label()
        ));
    }
    if prev.bus != d.bus {
        changes.push(format!(
            "bus: {} -> {}",
            clean_r(&prev.bus),
            clean_r(&d.bus)
        ));
    }
    if prev.location != d.location {
        changes.push(format!(
            "location: {} -> {}",
            clean_r(&prev.location),
            clean_r(&d.location)
        ));
    }
    if prev.sysfs_path != d.sysfs_path {
        changes.push(format!(
            "sysfs_path: {} -> {}",
            opt_r(&prev.sysfs_path),
            opt_r(&d.sysfs_path)
        ));
    }
    // Full property comparison as key -> sorted values (duplicate
    // keys keep every value, so a duplicated row is a change).
    fn prop_map(d: &Device) -> BTreeMap<&str, Vec<&str>> {
        let mut m: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (k, v) in d.properties.iter().take(1024) {
            m.entry(k.as_str()).or_default().push(v.as_str());
        }
        if d.properties.len() > 1024 {
            m.entry("\u{0}properties-truncated")
                .or_default()
                .push("yes");
        }
        for vs in m.values_mut() {
            vs.sort();
        }
        m
    }
    let (pm, nm) = (prop_map(prev), prop_map(d));
    let mut keys: Vec<&str> = pm.keys().chain(nm.keys()).copied().collect();
    keys.sort();
    keys.dedup();
    let key_count = keys.len();
    for (ki, key) in keys.into_iter().enumerate() {
        let (a, b) = (pm.get(key), nm.get(key));
        if a != b {
            let show = |vs: Option<&Vec<&str>>| match vs {
                None => "(none)".to_string(),
                Some(_) if crate::is_sensitive_property(key) => "[redacted]".to_string(),
                Some(vs) => {
                    let mut shown: Vec<String> = vs.iter().take(4).map(|v| clean_r(v)).collect();
                    if vs.len() > 4 {
                        shown.push(format!("(+{} more)", vs.len() - 4));
                    }
                    shown.join(", ")
                }
            };
            changes.push(format!(
                "property {}: {} -> {}",
                clean_r(key),
                show(a),
                show(b)
            ));
        }
        if changes.len() >= 64 && ki + 1 < key_count {
            changes.push("[further changes truncated]".into());
            break;
        }
    }
    changes
}

/// Diff two enumerations by stable device id. Duplicate ids are
/// counted, not collapsed: extra copies show up as added/removed
/// entries and a `copies: X -> Y` change, and copies are compared
/// pairwise so a changed second copy is not invisible.
pub fn diff_inventories(before: &[Device], after: &[Device]) -> InventoryDiff {
    // Empty ids carry no identity: each such record is its own
    // added/removed entry, never grouped as copies of one device.
    // A mega-id groups by length+128-bit hash, never cloned whole
    // into a map key (the displayed label is capped separately).
    fn id_key(id: &str) -> String {
        if id.len() <= 2048 {
            return id.to_string();
        }
        let (mut h1, mut h2) = (0xcbf2_9ce4_8422_2325u64, 0x8422_2325_cbf2_9ce4u64);
        for b in id.bytes() {
            h1 = (h1 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
            h2 = (h2 ^ u64::from(b).rotate_left(23)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("\u{0}long-id-{}-{h1:016x}{h2:016x}", id.len())
    }
    let mut old: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for (i, d) in before.iter().enumerate() {
        let key = if d.id.is_empty() {
            format!("\u{0}empty-old-{i}")
        } else {
            id_key(&d.id)
        };
        old.entry(key).or_default().push(d);
    }
    let mut new: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for (i, d) in after.iter().enumerate() {
        let key = if d.id.is_empty() {
            format!("\u{0}empty-new-{i}")
        } else {
            id_key(&d.id)
        };
        new.entry(key).or_default().push(d);
    }
    let batch = crate::devices_redactor(before.iter().chain(after.iter()));
    let label = |d: &Device| {
        format!(
            "{} ({})",
            clean(&batch.redact(&crate::sanitize_untrusted(&d.name, 2048))),
            clean(&batch.redact_id(&d.id))
        )
    };
    let mut diff = InventoryDiff::default();
    for (id, copies) in &new {
        match old.get(id) {
            None => {
                for d in copies {
                    diff.added.push(label(d));
                }
            }
            Some(prev_copies) => {
                let mut changes = Vec::new();
                if prev_copies.len() != copies.len() {
                    changes.push(format!("copies: {} -> {}", prev_copies.len(), copies.len()));
                }
                for (i, (prev, d)) in prev_copies.iter().zip(copies.iter()).enumerate() {
                    if prev.properties.len() > 1024 || d.properties.len() > 1024 {
                        // Past the comparison cap "unchanged" would
                        // be a guess; disclose instead.
                        changes
                            .push("properties past 1024 rows not compared; change unknown".into());
                    }
                    for c in device_changes(prev, d) {
                        if prev_copies.len() > 1 || copies.len() > 1 {
                            changes.push(format!("copy {}: {c}", i + 1));
                        } else {
                            changes.push(c);
                        }
                    }
                }
                if changes.is_empty() {
                    diff.unchanged += copies.len();
                } else {
                    diff.changed.push(DeviceChange {
                        id: clean(&batch.redact_id(&copies[0].id)),
                        name: clean(
                            &batch.redact(&crate::sanitize_untrusted(&copies[0].name, 2048)),
                        ),
                        changes,
                    });
                }
            }
        }
    }
    for (id, copies) in &old {
        if !new.contains_key(id) {
            for d in copies {
                diff.removed.push(label(d));
            }
        }
    }
    diff.added.sort();
    diff.removed.sort();
    diff.changed.sort_by(|a, b| a.id.cmp(&b.id));
    diff
}

// ---------- duplicates / conflicts ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub reason: String,
    pub device_ids: Vec<String>,
}

/// Normalize for duplicate comparison: sanitize, trim, collapse
/// whitespace runs, lowercase.
fn normalize(s: &str) -> String {
    crate::sanitize_untrusted(s, 512)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Normalize a sysfs path: trim + drop trailing slashes (case is
/// significant on sysfs, so it is kept).
fn normalize_path(s: &str) -> String {
    // Lexically resolve `.`/`..`/duplicate separators so alias
    // spellings of one sysfs node group together; an overlong or
    // sanitize-changing path carries no identity (empty).
    if s.chars().take(1025).count() > 1024 || crate::sanitize_untrusted(s, 1025) != s {
        return String::new();
    }
    let t = s.trim();
    let absolute = t.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for comp in t.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                // Relative paths keep leading `..`: `../shared`
                // is not `shared`.
                if parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            c => parts.push(c),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

/// Find likely duplicates: identical ids, identical sysfs paths, or
/// the same name+category on the same bus *at the same
/// location/sysfs path* with different ids (the classic
/// ghost/duplicate-device symptom). Two identical keyboards on
/// different ports (different location/sysfs) are not flagged,
/// and empty name/bus rows carry no identity to compare.
pub fn find_duplicates(devices: &[Device]) -> Vec<DuplicateGroup> {
    let batch = crate::devices_redactor(devices.iter());
    let mut out: Vec<DuplicateGroup> = Vec::new();
    // Exact ids only: case/control/truncation variants are
    // different identities to every action path, so grouping them
    // here would flag distinct devices (and hide which records).
    // Group by length+128-bit hash, never by the raw id: a
    // BTreeMap keyed on mega-ids with a long common prefix made
    // every comparison scan the prefix (quadratic), and retained
    // the raw serial as a map key.
    fn id_key(id: &str) -> String {
        let (mut h1, mut h2) = (0xcbf2_9ce4_8422_2325u64, 0x8422_2325_cbf2_9ce4u64);
        for b in id.bytes() {
            h1 = (h1 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
            h2 = (h2 ^ u64::from(b).rotate_left(23)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("\u{0}id-{}-{h1:016x}{h2:016x}", id.len())
    }
    let mut by_id: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (i, d) in devices.iter().enumerate() {
        if !d.id.is_empty() {
            let e = by_id.entry(id_key(&d.id)).or_insert((i, 0));
            e.1 += 1;
        }
    }
    for (_key, (first, n)) in by_id {
        if n > 1 {
            let id = &devices[first].id;
            out.push(DuplicateGroup {
                reason: format!(
                    "device id {} enumerated {n} times",
                    clean(&batch.redact_id(id))
                ),
                device_ids: vec![clean(&batch.redact_id(id))],
            });
        }
    }
    // Uniqueness is judged on raw ids: two win devices differing
    // only in serial redact to the same display id but are still
    // two claimants.
    let mut by_path: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for d in devices {
        if let Some(p) = d.sysfs_path.as_deref() {
            let p = normalize_path(p);
            if !p.is_empty() {
                by_path.entry(p).or_default().push(d);
            }
        }
    }
    for (path, claimants) in by_path {
        let raw_len = claimants
            .iter()
            .map(|d| id_key(&d.id))
            .collect::<std::collections::HashSet<_>>()
            .len();
        if raw_len > 1 {
            out.push(DuplicateGroup {
                reason: format!(
                    "same sysfs path {} claimed by {} devices",
                    clean(&batch.redact(&path)),
                    raw_len
                ),
                device_ids: claimants
                    .iter()
                    .map(|d| clean(&batch.redact_id(&d.id)))
                    .collect(),
            });
        }
    }
    // (name, category, bus, location, sysfs_path), all normalized.
    let mut by_name: BTreeMap<(String, Category, String, String, String), Vec<&Device>> =
        BTreeMap::new();
    for d in devices {
        let name = normalize(&d.name);
        let bus = normalize(&d.bus);
        let location = normalize(&d.location);
        let path = d
            .sysfs_path
            .as_deref()
            .map(normalize_path)
            .unwrap_or_default();
        // Unknown location+path carries no identity: identical
        // keyboards with no location are not duplicates.
        if name.is_empty() || bus.is_empty() || (location.is_empty() && path.is_empty()) {
            continue;
        }
        by_name
            .entry((name, d.category, bus, location, path))
            .or_default()
            .push(d);
    }
    for ((_name, category, _bus, location, _path), claimants) in by_name {
        // Unique-claimant count by hashed id, not a sort of raw
        // mega-ids with a common prefix.
        let raw_len = claimants
            .iter()
            .map(|d| id_key(&d.id))
            .collect::<std::collections::HashSet<_>>()
            .len();
        let unique: Vec<String> = claimants
            .iter()
            .map(|d| clean(&batch.redact_id(&d.id)))
            .collect();
        if raw_len > 1 {
            // Display from a claimant's original fields through a
            // 2048-char scan window: the normalized grouping keys
            // are truncated at 512 before redaction, so a serial
            // straddling that cap leaked its prefix into the
            // reason (redact-before-cap).
            let first = claimants[0];
            let shown = |v: &str| clean(&batch.redact(&crate::sanitize_untrusted(v, 2048)));
            out.push(DuplicateGroup {
                reason: format!(
                    "{} devices named {:?} in {} on bus {}{}",
                    raw_len,
                    shown(&first.name),
                    category.label(),
                    shown(&first.bus),
                    if location.is_empty() {
                        String::new()
                    } else {
                        format!(" at {}", shown(&first.location))
                    }
                ),
                device_ids: unique,
            });
        }
    }
    out.sort_by(|a, b| a.reason.cmp(&b.reason));
    out
}

// ---------- driver version / date ----------

/// Compare dotted driver versions numerically (`31.0.101.5590`).
/// Non-numeric components compare lexically after numeric ones.
/// Returns `None` when either side has no parseable component.
pub fn compare_driver_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    // Strict dotted-numeric components (optional letter suffix on
    // the last): words, empty components, signs and prefixes are
    // not versions, and nothing is truncated or overflow-zeroed.
    // Input/component lengths are capped.
    fn parts(v: &str) -> Option<Vec<(String, String)>> {
        if v.is_empty() || v.len() > 128 || v.chars().any(|c| c.is_whitespace()) {
            return None;
        }
        let comps: Vec<&str> = v.split('.').collect();
        if comps.len() > 16 {
            return None;
        }
        let mut out = Vec::new();
        for (idx, comp) in comps.iter().enumerate() {
            if comp.is_empty() || comp.len() > 32 {
                return None;
            }
            let digits: String = comp.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            let suffix = &comp[digits.len()..];
            if !suffix.is_empty()
                && (idx + 1 != comps.len()
                    || suffix.len() > 16
                    || !suffix.chars().all(|c| c.is_ascii_alphabetic()))
            {
                return None;
            }
            // Canonical numeric form: strip leading zeros so
            // "01" == "1" and huge components compare by
            // (length, lex) instead of overflowing to 0.
            let canon = digits.trim_start_matches('0');
            let canon = if canon.is_empty() { "0" } else { canon };
            out.push((canon.to_string(), suffix.to_ascii_lowercase()));
        }
        Some(out)
    }
    let (pa, pb) = (parts(a)?, parts(b)?);
    // A letter suffix is a patch level between its component and
    // the next sub-version: 1.0 < 1.0a < 1.0.1 (and 1.0a < 1.0b).
    let rest_nonzero =
        |p: &[(String, String)], i: usize| p.iter().skip(i + 1).any(|(n, _)| n != "0");
    for i in 0..pa.len().max(pb.len()) {
        let x = pa
            .get(i)
            .cloned()
            .unwrap_or_else(|| ("0".into(), String::new()));
        let y = pb
            .get(i)
            .cloned()
            .unwrap_or_else(|| ("0".into(), String::new()));
        match x.0.len().cmp(&y.0.len()).then_with(|| x.0.cmp(&y.0)) {
            std::cmp::Ordering::Equal => {}
            other => return Some(other),
        }
        if x.1 != y.1 {
            if !x.1.is_empty() && !y.1.is_empty() {
                return Some(x.1.cmp(&y.1));
            }
            // One side carries the suffix. Against a plain equal
            // version the suffix is newer; against a further
            // nonzero sub-component it is older.
            let (suffix_is_x, other) = if x.1.is_empty() {
                (false, &pa)
            } else {
                (true, &pb)
            };
            let suffix_newer = !rest_nonzero(other, i);
            return Some(match (suffix_is_x, suffix_newer) {
                (true, true) | (false, false) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Less,
            });
        }
    }
    Some(std::cmp::Ordering::Equal)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    foundation::time::days_from_civil(y, m, d)
}

/// Parse a driver date (`YYYY-MM-DD` or `MM/DD/YYYY`) to epoch days.
pub fn parse_driver_date(text: &str) -> Option<i64> {
    // Canonical forms are exactly 10 bytes; refuse before the
    // split-collect below can materialize a vec per separator in
    // a hostile mega-value.
    if text.len() != 10 {
        return None;
    }
    let t = text;
    // Canonical fields only: YYYY-MM-DD or MM/DD/YYYY, zero-padded,
    // no signs, and a real calendar day (Feb 31 is not a date).
    fn num(s: &str, width: usize) -> Option<i64> {
        if s.len() != width || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
    let (y, m, d) = if t.contains('-') {
        let f: Vec<&str> = t.split('-').collect();
        if f.len() != 3 {
            return None;
        }
        (num(f[0], 4)?, num(f[1], 2)?, num(f[2], 2)?)
    } else if t.contains('/') {
        let f: Vec<&str> = t.split('/').collect();
        if f.len() != 3 {
            return None;
        }
        (num(f[2], 4)?, num(f[0], 2)?, num(f[1], 2)?)
    } else {
        return None;
    };
    if !(1990..=2100).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if d < 1 || d > dim {
        return None;
    }
    Some(days_from_civil(y, m as u32, d as u32))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverAge {
    pub device_id: String,
    pub driver: Option<String>,
    pub age_days: i64,
    pub stale: bool,
}

/// Drivers older than `stale_after_days` relative to `today_epoch_days`.
/// Only devices carrying a parseable Driver date property are judged;
/// absence of a date is reported nowhere rather than guessed.
pub fn stale_drivers(
    devices: &[Device],
    today_epoch_days: i64,
    stale_after_days: i64,
) -> Vec<DriverAge> {
    let batch = crate::devices_redactor(devices.iter());
    let mut out: Vec<DriverAge> = devices
        .iter()
        .filter_map(|d| {
            // Try every candidate key: an unparseable "Driver
            // date" must not hide a parseable "driver_date".
            // Duplicate keys poison, and two parseable candidates
            // that disagree poison too (neither is trusted).
            let mut dates: Vec<i64> = Vec::new();
            for key in ["Driver date", "driver_date"] {
                let values: Vec<&str> = d
                    .properties
                    .iter()
                    .take(1024)
                    .filter(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v.as_str())
                    .collect();
                if values.len() > 1 {
                    return None;
                }
                if let Some(days) = values.first().and_then(|v| parse_driver_date(v)) {
                    dates.push(days);
                }
            }
            dates.sort();
            dates.dedup();
            let days = match dates.as_slice() {
                [only] => *only,
                _ => return None,
            };
            let age = today_epoch_days.saturating_sub(days);
            Some(DriverAge {
                device_id: clean(&batch.redact_id(&d.id)),
                driver: d
                    .driver
                    .as_deref()
                    .map(|v| clean(&batch.redact(&crate::sanitize_untrusted(v, 2048)))),
                age_days: age,
                // A negative threshold is a broken policy, not
                // "everything is stale": nothing is judged stale.
                stale: stale_after_days >= 0 && age > stale_after_days,
            })
        })
        .filter(|a| a.stale)
        .collect();
    out.sort_by(|a, b| {
        b.age_days
            .cmp(&a.age_days)
            .then_with(|| a.device_id.cmp(&b.device_id))
    });
    out
}

// ---------- Windows problem codes (CM_PROB_*) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProblemCode {
    pub code: u32,
    pub title: &'static str,
    /// Plan-only remediation steps, safest first.
    pub steps: &'static [&'static str],
    /// True when a step removes/uninstalls or edits the registry and
    /// therefore needs explicit confirmation before anyone runs it.
    pub confirmation_required: bool,
}

/// Catalog subset of Windows Configuration Manager problem codes
/// with honest, plan-only remediation. Unknown codes return `None`
/// rather than an invented explanation.
pub fn problem_code(code: u32) -> Option<ProblemCode> {
    let (title, steps, confirm): (&str, &[&str], bool) = match code {
        1 => (
            "Device is not configured correctly",
            &[
                "Check for a driver update from the manufacturer",
                "Reinstall the driver",
            ],
            true,
        ),
        3 => (
            "Driver may be corrupted or system low on memory/resources",
            &[
                "Close memory-heavy programs and retry",
                "Reinstall the driver",
            ],
            true,
        ),
        10 => (
            "Device cannot start",
            &[
                "Check the device is seated/powered",
                "Update or reinstall the driver",
                "Check Event Viewer for the start failure detail",
            ],
            true,
        ),
        12 => (
            "Not enough free resources (IRQ/IO/memory conflict)",
            &[
                "Identify the conflicting device in resource lists",
                "Disable an unused conflicting device",
                "Update BIOS/firmware",
            ],
            true,
        ),
        14 => (
            "Device needs a restart to work properly",
            &["Restart the computer"],
            false,
        ),
        18 => (
            "Drivers need to be reinstalled",
            &["Reinstall the driver from the manufacturer package"],
            true,
        ),
        19 => (
            "Registry configuration is incomplete or damaged",
            &[
                "Uninstall the device, then scan for hardware changes",
                "Restore from a system restore point if that fails",
            ],
            true,
        ),
        21 => (
            "Windows is removing the device",
            &["Wait for removal to finish, then restart if it persists"],
            false,
        ),
        22 => ("Device is disabled", &["Enable the device"], false),
        24 => (
            "Device is not present, not working, or lacks drivers",
            &[
                "Reconnect the device",
                "Install the driver",
                "Remove the ghost entry if the device is gone for good",
            ],
            true,
        ),
        28 => (
            "Drivers are not installed",
            &["Install the driver from the manufacturer or Windows Update"],
            true,
        ),
        29 => (
            "Firmware did not provide required resources",
            &[
                "Enable the device in BIOS/UEFI setup",
                "Update BIOS/firmware",
            ],
            true,
        ),
        31 => (
            "Device is not working properly (driver could not load)",
            &["Update or reinstall the driver", "Check dependent services"],
            true,
        ),
        32 => (
            "Driver (service) is disabled",
            &["Set the driver service start type back to its default"],
            true,
        ),
        37 => (
            "Driver could not be initialised",
            &["Reinstall the driver", "Check for a newer driver version"],
            true,
        ),
        38 => (
            "Previous driver instance still in memory",
            &["Restart the computer"],
            false,
        ),
        39 => (
            "Driver could not be loaded (corrupt or missing file)",
            &["Reinstall the driver", "Run system file check"],
            true,
        ),
        40 => (
            "Registry service information is missing or invalid",
            &["Reinstall the driver"],
            true,
        ),
        41 => (
            "Driver loaded but hardware device not found",
            &[
                "Reconnect/reseat the device",
                "Remove the ghost entry and rescan",
            ],
            true,
        ),
        42 => (
            "Duplicate device detected",
            &[
                "Remove the duplicate/ghost entry, then rescan",
                "Restart the computer",
            ],
            true,
        ),
        43 => (
            "Device stopped because it reported problems",
            &[
                "Check Event Viewer for the device error",
                "Update or reinstall the driver",
                "Test the hardware on another port/machine",
            ],
            true,
        ),
        44 => (
            "Application or service shut the device down",
            &["Restart the computer", "Update the driver"],
            true,
        ),
        45 => (
            "Device is not connected",
            &[
                "Reconnect the device",
                "Remove the entry if it is gone for good",
            ],
            true,
        ),
        47 => (
            "Device prepared for safe removal but not removed",
            &["Unplug the device, or restart to bring it back"],
            false,
        ),
        48 => (
            "Driver blocked from starting (known incompatibility)",
            &["Install a newer, compatible driver version"],
            true,
        ),
        49 => (
            "System hive too large; new devices cannot start",
            &["Remove unused/ghost device entries", "Restart the computer"],
            true,
        ),
        52 => (
            "Driver digital signature cannot be verified",
            &[
                "Install a signed driver from the manufacturer",
                "Do not disable signature enforcement permanently",
            ],
            true,
        ),
        _ => return None,
    };
    Some(ProblemCode {
        code,
        title,
        steps,
        confirmation_required: confirm,
    })
}

/// Devices whose properties carry a Windows problem code, with the
/// catalog entry when known.
pub fn problem_code_devices(devices: &[Device]) -> Vec<(String, u32, Option<ProblemCode>)> {
    let batch = crate::devices_redactor(devices.iter());
    let mut out: Vec<(String, u32, Option<ProblemCode>)> = devices
        .iter()
        .filter_map(|d| {
            // One canonical parser: the loose trim+parse here used
            // to accept signed/zero-padded codes the strict
            // reported_problem_code refuses, and reject its
            // "Code 28"/hex spellings.
            let code = crate::problem::reported_problem_code(d)?;
            (code != 0).then(|| (clean(&batch.redact_id(&d.id)), code, problem_code(code)))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    out
}

// ---------- export ----------

/// Export caps: rows and per-field length, with an explicit
/// truncation marker instead of a silently shortened inventory.
pub const EXPORT_MAX_ROWS: usize = 10_000;
pub(crate) const EXPORT_MAX_FIELD: usize = 512;
pub(crate) const TRUNCATION_MARKER: &str = "\u{2026}[truncated]";

/// Strip control/bidi/format chars and cap a field, marking
/// truncation. One sanitizing pass per field (no per-char alloc).
pub(crate) fn export_field(s: &str) -> String {
    let stripped = crate::sanitize_untrusted(s, EXPORT_MAX_FIELD + 1);
    if stripped.chars().count() > EXPORT_MAX_FIELD {
        let mut out: String = stripped.chars().take(EXPORT_MAX_FIELD).collect();
        out.push_str(TRUNCATION_MARKER);
        out
    } else {
        stripped
    }
}

/// Fold a char to the ASCII alphanumeric it visually impersonates
/// (fullwidth, mathematical/circled alphanumerics, Cyrillic/Greek
/// homoglyphs incl. lowercase), lowercased. `None` for separators.
pub(crate) fn fold_alnum(c: char) -> Option<char> {
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    let cp = c as u32;
    let mapped = match cp {
        0xff21..=0xff3a => cp - 0xff21 + 0x61,
        0xff41..=0xff5a => cp - 0xff41 + 0x61,
        0xff10..=0xff19 => cp - 0xff10 + 0x30,
        0x24b6..=0x24cf => cp - 0x24b6 + 0x61,
        0x24d0..=0x24e9 => cp - 0x24d0 + 0x61,
        // Mathematical alphanumeric blocks are sequential A-Z/a-z
        // runs (a few letterlike exceptions fold approximately,
        // which only over-redacts).
        0x1d400..=0x1d433 => cp - 0x1d400 + if cp < 0x1d41a { 0x61 } else { 0x61 - 26 },
        0x1d434..=0x1d467 => cp - 0x1d434 + if cp < 0x1d44e { 0x61 } else { 0x61 - 26 },
        0x1d468..=0x1d49b => cp - 0x1d468 + if cp < 0x1d482 { 0x61 } else { 0x61 - 26 },
        0x1d49c..=0x1d4cf => cp - 0x1d49c + if cp < 0x1d4b6 { 0x61 } else { 0x61 - 26 },
        0x1d4d0..=0x1d503 => cp - 0x1d4d0 + if cp < 0x1d4ea { 0x61 } else { 0x61 - 26 },
        0x1d504..=0x1d537 => cp - 0x1d504 + if cp < 0x1d51e { 0x61 } else { 0x61 - 26 },
        0x1d538..=0x1d56b => cp - 0x1d538 + if cp < 0x1d552 { 0x61 } else { 0x61 - 26 },
        0x1d56c..=0x1d59f => cp - 0x1d56c + if cp < 0x1d586 { 0x61 } else { 0x61 - 26 },
        0x1d5a0..=0x1d5d3 => cp - 0x1d5a0 + if cp < 0x1d5ba { 0x61 } else { 0x61 - 26 },
        0x1d5d4..=0x1d607 => cp - 0x1d5d4 + if cp < 0x1d5ee { 0x61 } else { 0x61 - 26 },
        0x1d608..=0x1d63b => cp - 0x1d608 + if cp < 0x1d622 { 0x61 } else { 0x61 - 26 },
        0x1d63c..=0x1d66f => cp - 0x1d63c + if cp < 0x1d656 { 0x61 } else { 0x61 - 26 },
        0x1d670..=0x1d6a3 => cp - 0x1d670 + if cp < 0x1d68a { 0x61 } else { 0x61 - 26 },
        0x1d6a4..=0x1d6a5 => 0x61,
        0x1d7ce..=0x1d7d7 => cp - 0x1d7ce + 0x30,
        0x1d7d8..=0x1d7e1 => cp - 0x1d7d8 + 0x30,
        0x1d7e2..=0x1d7eb => cp - 0x1d7e2 + 0x30,
        0x1d7ec..=0x1d7f5 => cp - 0x1d7ec + 0x30,
        0x1d7f6..=0x1d7ff => cp - 0x1d7f6 + 0x30,
        _ => {
            return match c {
                '\u{0430}' | '\u{03b1}' | '\u{0410}' | '\u{0391}' => Some('a'),
                '\u{0432}' | '\u{0412}' => Some('b'),
                '\u{0441}' | '\u{0421}' => Some('c'),
                '\u{0435}' | '\u{0415}' | '\u{0395}' => Some('e'),
                '\u{043d}' | '\u{041d}' | '\u{03b7}' | '\u{0397}' => Some('h'),
                '\u{0456}' | '\u{0454}' | '\u{0406}' | '\u{0404}' | '\u{03b9}' | '\u{0399}' => {
                    Some('i')
                }
                '\u{043a}' | '\u{041a}' | '\u{03ba}' | '\u{039a}' => Some('k'),
                '\u{043c}' | '\u{041c}' | '\u{03bc}' => Some('m'),
                '\u{043e}' | '\u{03bf}' | '\u{041e}' | '\u{039f}' => Some('o'),
                '\u{0440}' | '\u{0420}' | '\u{03c1}' | '\u{03a1}' => Some('p'),
                '\u{0455}' | '\u{0405}' => Some('s'),
                '\u{0442}' | '\u{0422}' | '\u{03c4}' | '\u{03a4}' => Some('t'),
                '\u{0443}' | '\u{0423}' | '\u{03c5}' | '\u{03a5}' => Some('y'),
                '\u{0445}' | '\u{0425}' | '\u{03c7}' | '\u{03a7}' => Some('x'),
                '\u{03c9}' | '\u{03a9}' => Some('w'),
                '\u{0433}' => Some('r'),
                '\u{0437}' => Some('3'),
                _ => None,
            }
        }
    };
    char::from_u32(mapped).filter(|c| c.is_ascii_alphanumeric())
}

#[derive(Default)]
struct AcNode {
    next: HashMap<char, usize>,
    fail: usize,
    depth: usize,
    /// Longest pattern ending at this state (via fail links).
    out_len: usize,
}

/// Aho-Corasick over folded alphanumeric needles: one pass per
/// field regardless of needle count (the profiler/export
/// quadratic was needles x fields with an alloc per pair).
#[derive(Default)]
struct Ac {
    nodes: Vec<AcNode>,
}
impl Ac {
    fn build(patterns: &[Vec<char>], reversed: bool) -> Ac {
        let mut ac = Ac {
            nodes: vec![AcNode::default()],
        };
        for pat in patterns {
            let mut node = 0usize;
            let iter: Box<dyn Iterator<Item = &char>> = if reversed {
                Box::new(pat.iter().rev())
            } else {
                Box::new(pat.iter())
            };
            for &c in iter {
                let nxt = match ac.nodes[node].next.get(&c) {
                    Some(&n) => n,
                    None => {
                        let n = ac.nodes.len();
                        let depth = ac.nodes[node].depth + 1;
                        ac.nodes.push(AcNode {
                            depth,
                            ..Default::default()
                        });
                        ac.nodes[node].next.insert(c, n);
                        n
                    }
                };
                node = nxt;
            }
            ac.nodes[node].out_len = ac.nodes[node].out_len.max(pat.len());
        }
        // BFS fail links; propagate longest output.
        let mut queue: VecDeque<usize> = VecDeque::new();
        let root_children: Vec<usize> = ac.nodes[0].next.values().copied().collect();
        for child in root_children {
            ac.nodes[child].fail = 0;
            queue.push_back(child);
        }
        while let Some(node) = queue.pop_front() {
            let fail_out = ac.nodes[ac.nodes[node].fail].out_len;
            if fail_out > ac.nodes[node].out_len {
                ac.nodes[node].out_len = fail_out;
            }
            let children: Vec<(char, usize)> =
                ac.nodes[node].next.iter().map(|(&c, &n)| (c, n)).collect();
            for (c, child) in children {
                let mut f = ac.nodes[node].fail;
                loop {
                    if let Some(&n) = ac.nodes[f].next.get(&c) {
                        ac.nodes[child].fail = n;
                        break;
                    }
                    if f == 0 {
                        ac.nodes[child].fail = 0;
                        break;
                    }
                    f = ac.nodes[f].fail;
                }
                queue.push_back(child);
            }
        }
        ac
    }
    fn step(&self, mut node: usize, c: char) -> usize {
        loop {
            if let Some(&n) = self.nodes[node].next.get(&c) {
                return n;
            }
            if node == 0 {
                return 0;
            }
            node = self.nodes[node].fail;
        }
    }
    /// Longest suffix of the scanned text that is a proper prefix
    /// of some pattern (>=3), via the final state's fail chain.
    /// Three chars is the floor: a 1-2 char boundary fragment is
    /// indistinguishable from ordinary text, while a >=3 char
    /// fragment of a serial left by truncation still leaks.
    fn boundary_partial(&self, mut node: usize) -> usize {
        loop {
            let n = &self.nodes[node];
            if n.depth >= 3 && !n.next.is_empty() {
                return n.depth;
            }
            if node == 0 {
                return 0;
            }
            node = n.fail;
        }
    }
}

/// Value ranges of `password=...` / `token: ...` / `secret = ...`
/// style assignments (also quoted JSON keys/values, `api_key`,
/// `access_token`, `pin`/`psk`/`otp`, and `Authorization: Bearer
/// ...` / bare `Bearer ...`). The key stays visible; only the
/// assigned value is masked, whatever its shape or length -- a
/// short password is still a password.
fn secret_assignment_ranges(field: &str) -> Vec<(usize, usize)> {
    const KEYS: &[&str] = &[
        "authorization",
        "client_secret",
        "access_token",
        "auth_token",
        "api_key",
        "apikey",
        "passphrase",
        "password",
        "passwd",
        "secret",
        "token",
        "bearer",
        "basic",
        "psk",
        "pin",
        "otp",
    ];
    let bytes = field.as_bytes();
    let mut ranges = Vec::new();
    // Lazily built run-end table (alphanumeric/`_`/`-` runs): a
    // key-suffix scan per key start was quadratic on
    // `token_token_token_...` (each start rescanned the run to
    // EOF). One reverse pass makes every suffix/scheme scan O(1).
    let mut run_end: Option<Vec<usize>> = None;
    let run_end_of = |run_end: &mut Option<Vec<usize>>, from: usize| -> usize {
        let table = run_end.get_or_insert_with(|| {
            let mut t = vec![0usize; bytes.len() + 1];
            for k in (0..bytes.len()).rev() {
                t[k] = if bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-') {
                    t[k + 1].max(k + 1)
                } else {
                    k
                };
            }
            t[bytes.len()] = bytes.len();
            t
        });
        table[from.min(bytes.len())]
    };
    // Any non-alphanumeric joiner joins a qualifier run
    // (`;value`, `,value`, `[value]`, `(value)`,
    // `<value>`, unicode `；value` / `｜value` /
    // `／value` / `．value`, quoted `"value"`): the
    // services judgement splits on any separator, so a
    // finite separator class here expires on the next
    // punctuation, bracket, or unicode form. Only the
    // assignment itself (`=`/`:`) is structural. A
    // separator may also be followed by space before
    // the assignment (`password; =<v>`), and a closing
    // bracket/angle may trail the qualifier segment
    // (`password[value]=<v>`).
    let is_separator_char =
        |c: char| !c.is_ascii_alphanumeric() && !matches!(c, '=' | ':' | '\n' | '\r');
    // Separator qualifier run: one or more separators
    // -- any of them, empty segments and spaces
    // included -- then an alphanumeric segment,
    // repeated, with an optional trailing separator
    // run (closing bracket) when an assignment
    // follows. Also the bare separator-then-assignment
    // form (`password; =<v>`). Returns the end of the
    // run (before any space preceding `=`/`:`).
    // Segment ends come from the run-end table, so the
    // scan stays linear.
    let scan_separator_run = |run_end: &mut Option<Vec<usize>>,
                              run_end_of: &dyn Fn(&mut Option<Vec<usize>>, usize) -> usize,
                              from: usize|
     -> Option<usize> {
        let mut m = from;
        let mut segments = 0usize;
        loop {
            let sep_start = m;
            while let Some(c) = field[m..].chars().next() {
                if is_separator_char(c) {
                    m += c.len_utf8();
                } else {
                    break;
                }
            }
            if m == sep_start {
                break;
            }
            // Separator run (spaces included) straight
            // into the assignment: `password; =<v>`,
            // `password[value]=<v>` trailing bracket.
            let mut n = m;
            while matches!(bytes.get(n), Some(b' ' | b'\t')) {
                n += 1;
            }
            if matches!(bytes.get(n), Some(b'=' | b':')) {
                return Some(m);
            }
            if !bytes.get(m).is_some_and(|c| c.is_ascii_alphanumeric()) {
                break;
            }
            m = run_end_of(run_end, m);
            segments += 1;
        }
        (segments > 0).then_some(m)
    };
    let mut i = 0usize;
    while i < bytes.len() {
        if !field.is_char_boundary(i) || (i > 0 && bytes[i - 1].is_ascii_alphanumeric()) {
            i += 1;
            continue;
        }
        let mut matched: Option<usize> = None;
        for key in KEYS {
            let Some(head) = field[i..].get(..key.len()) else {
                continue;
            };
            if !head.eq_ignore_ascii_case(key) {
                continue;
            }
            let mut j = i + key.len();
            // `password2fa/<value>`, `password2fa.<value>`:
            // slash/dot itself assigns when no `=`/`:`
            // follows the qualifier run.
            let mut slash_value = false;
            // Key suffixes: `token_value`, `secret-key`,
            // `passwordHash`. Numbered/plural forms judge as
            // their base key (`password2`, `tokens`,
            // `tokens2`), matching the services judgement.
            // A lowercase continuation is a different word
            // (`secretary`, `tokenize`), not a key.
            match bytes.get(j) {
                Some(b'_' | b'-') | Some(b'A'..=b'Z') => {
                    j = run_end_of(&mut run_end, j);
                }
                Some(b) if b.is_ascii_digit() || *b == b's' => {
                    // Consume the numbered/plural suffix
                    // (`2`, `s`, `s2`, `2s`); what follows
                    // must still end the key -- a separator,
                    // quote, space, `_`/`-` qualifier run, or
                    // camelCase qualifier -- or it is a
                    // different word. A digit+qualifier tail
                    // (`password2fa`, `token2factor`) is the
                    // exception: a 2fa-suffixed credential
                    // key is a credential key.
                    let mut k = j;
                    let mut saw_digit = false;
                    let mut saw_plural = false;
                    while let Some(&c) = bytes.get(k) {
                        if c.is_ascii_digit() {
                            saw_digit = true;
                            k += 1;
                        } else if c == b's'
                            && !saw_plural
                            && !bytes.get(k + 1).is_some_and(|n| n.is_ascii_lowercase())
                        {
                            // Plural `s` only when it ends
                            // the suffix (`passwords=`,
                            // `tokens2`); an `s` starting a
                            // lowercase tail is the
                            // qualifier's first letter
                            // (`password2secret`).
                            saw_plural = true;
                            k += 1;
                        } else {
                            break;
                        }
                    }
                    if !saw_digit && !saw_plural {
                        continue;
                    }
                    match bytes.get(k) {
                        Some(b'_' | b'-') | Some(b'A'..=b'Z') => {
                            j = run_end_of(&mut run_end, k);
                        }
                        Some(b) if b.is_ascii_alphanumeric() => {
                            // Digit+qualifier tail judges as
                            // the base, generatively: the
                            // tail is a qualifier/credential
                            // word (`2fa`, `2factor`, kin
                            // `2mfa`/`2otp`/`2totp`/
                            // `2passkey`/`2securitykey`/
                            // `2code`/`2secret`/`2key`/
                            // `2auth`/`2credential`/
                            // `2webauthn`/`2fido`/
                            // `2authenticator`), a compound
                            // of two such words, or a word
                            // ending in a credential suffix
                            // -- matching the services
                            // judgement, which reaches the
                            // same base by segment split.
                            // The qualifier may end the key
                            // or a qualifier run may follow
                            // it on any separator
                            // (`password2fa_value`,
                            // `password2fa.value`,
                            // `password2fa\value`,
                            // `password2fa..value`). A
                            // longer lowercase word
                            // (`token2fast`, `token2monkey`)
                            // is a different word and
                            // stands.
                            let tail_end = run_end_of(&mut run_end, k);
                            let tail = field[k..tail_end].to_ascii_lowercase();
                            // Credential/qualifier vocabulary
                            // matching the services segment
                            // judgement, so a tail kin
                            // (`2cookie`, `2session`, `2cert`,
                            // `2signature`, `2nonce`, `2csrf`,
                            // `2jwt`, `2sid`, `2passphrase`,
                            // `2opaque`) cannot expire here
                            // while judging there. A longer
                            // different word (`token2fast`)
                            // stands by the boundary rule.
                            const QUALIFIER_WORDS: &[&str] = &[
                                "authorization",
                                "authenticate",
                                "authentication",
                                "wwwauthenticate",
                                "proxyauthenticate",
                                "ntlm",
                                "negotiate",
                                "sshrsa",
                                "sshdss",
                                "sshed25519",
                                "connectsid",
                                "phpsessid",
                                "jsessionid",
                                "pincode",
                                "pass",
                                "pwd",
                                "pw",
                                "psk",
                                "otp",
                                "sig",
                                "xsrf",
                                "passwort",
                                "wachtwoord",
                                "motdepasse",
                                "clave",
                                "senha",
                                "heslo",
                                "parol",
                                "parola",
                                "contrasena",
                                "lozinka",
                                "jelszo",
                                "salasana",
                                "losenord",
                                "passord",
                                "adgangskode",
                                "kodeord",
                                "parole",
                                "sifre",
                                "authenticationinfo",
                                "securityanswer",
                                "secretanswer",
                                "passwordhint",
                                "passwordhash",
                                "authenticator",
                                "securitykey",
                                "mnemonicphrase",
                                "verificationcode",
                                "onetimecode",
                                "recoverycode",
                                "backupcode",
                                "securitycode",
                                "encryptionkey",
                                "credentials",
                                "credential",
                                "certificate",
                                "passphrase",
                                "privatekey",
                                "secretkey",
                                "accesskey",
                                "sessionkey",
                                "signingkey",
                                "masterkey",
                                "seedphrase",
                                "magiclink",
                                "signedurl",
                                "signedlink",
                                "biometric",
                                "signature",
                                "sessionid",
                                "authcode",
                                "webauthn",
                                "password",
                                "passcode",
                                "mnemonic",
                                "verifier",
                                "passkey",
                                "authkey",
                                "sshkey",
                                "apikey",
                                "cookie",
                                "session",
                                "factor",
                                "secret",
                                "bearer",
                                "opaque",
                                "passwd",
                                "phrase",
                                "nonce",
                                "cnonce",
                                "token",
                                "value",
                                "data",
                                "content",
                                "text",
                                "payload",
                                "body",
                                "field",
                                "string",
                                "digest",
                                "oauth",
                                "basic",
                                "cert",
                                "fido",
                                "totp",
                                "code",
                                "auth",
                                "hash",
                                "salt",
                                "file",
                                "path",
                                "store",
                                "link",
                                "url",
                                "info",
                                "answer",
                                "seed",
                                "csrf",
                                "xsrf",
                                "jwt",
                                "sid",
                                "mfa",
                                "otp",
                                "key",
                                "pin",
                                "psk",
                                "pwd",
                                "api",
                                "id",
                                "fa",
                            ];
                            // A rest ends the qualifier when
                            // it is empty/plural, a `_`/`-`
                            // or digit qualifier run, or a
                            // camelCase qualifier.
                            let boundary = |rest: &str| -> bool {
                                rest.is_empty()
                                    || rest == "s"
                                    || rest.starts_with(['_', '-'])
                                    || rest.chars().next().is_some_and(|c| c.is_ascii_digit())
                                    || field[k + tail.len() - rest.len()..]
                                        .chars()
                                        .next()
                                        .is_some_and(|c| c.is_ascii_uppercase())
                            };
                            let head = tail.split(['_', '-']).next().unwrap_or(&tail);
                            let judges = saw_digit
                                && (QUALIFIER_WORDS.iter().any(|q| {
                                    tail.strip_prefix(q).is_some_and(|rest| {
                                        boundary(rest)
                                            || QUALIFIER_WORDS.iter().any(|q2| {
                                                rest.strip_prefix(q2).is_some_and(&boundary)
                                            })
                                    })
                                }) || (!matches!(
                                    head,
                                    "monkey"
                                        | "donkey"
                                        | "turkey"
                                        | "hockey"
                                        | "jockey"
                                        | "lowkey"
                                        | "highkey"
                                        | "turnkey"
                                        | "hotkey"
                                        | "keyboard"
                                        | "keynote"
                                ) && [
                                    "authorization",
                                    "passwort",
                                    "wachtwoord",
                                    "motdepasse",
                                    "authenticator",
                                    "securitykey",
                                    "credential",
                                    "credentials",
                                    "certificate",
                                    "passphrase",
                                    "signature",
                                    "webauthn",
                                    "passkey",
                                    "password",
                                    "mnemonic",
                                    "verifier",
                                    "session",
                                    "cookie",
                                    "secret",
                                    "opaque",
                                    "nonce",
                                    "token",
                                    "seed",
                                    "csrf",
                                    "xsrf",
                                    "auth",
                                    "cert",
                                    "code",
                                    "pass",
                                    "fido",
                                    "jwt",
                                    "sid",
                                    "mfa",
                                    "key",
                                ]
                                .iter()
                                .any(|w| head.len() > w.len() && head.ends_with(w))));
                            if judges {
                                j = tail_end;
                                // Separator qualifier runs
                                // on any separator (`.value`,
                                // `/value`, `\value`,
                                // `..value`, chained) belong
                                // to the key when an
                                // assignment follows them;
                                // otherwise a leading slash
                                // or dot assigns the value
                                // itself (`password2fa/<v>`,
                                // `password2fa.<v>`,
                                // `password2fa.value/<v>`).
                                if let Some(m) = scan_separator_run(&mut run_end, &run_end_of, j) {
                                    let mut n = m;
                                    while matches!(bytes.get(n), Some(b' ' | b'\t')) {
                                        n += 1;
                                    }
                                    if matches!(bytes.get(n), Some(b'=' | b':')) {
                                        j = m;
                                    } else if matches!(bytes.get(j), Some(b'/' | b'.')) {
                                        slash_value = true;
                                    }
                                }
                            } else {
                                continue;
                            }
                        }
                        _ => j = k,
                    }
                }
                Some(_)
                    if field[j..]
                        .chars()
                        .next()
                        .is_some_and(|c| is_separator_char(c)) =>
                {
                    // Plain separator qualifier run
                    // (`password.value=`, `token.value=`,
                    // `password/hash=`): the run belongs
                    // to the key when an assignment
                    // follows it, matching services. A
                    // leading slash assigns the value
                    // itself (`password/<value>`); a
                    // leading dot assigns only a
                    // qualifier/credential segment
                    // (`password.value`, `token.hash`),
                    // so a host-shaped run
                    // (`password.example.com`) stands.
                    // Scheme keys keep whitespace assignment
                    // (`Bearer <token>`, `Basic <cred>`):
                    // a space-only run is not a qualifier
                    // run for them.
                    if matches!(*key, "bearer" | "basic")
                        && matches!(bytes.get(j), Some(b' ' | b'\t'))
                    {
                        // fall through to whitespace handling
                    } else {
                        let Some(m) = scan_separator_run(&mut run_end, &run_end_of, j) else {
                            continue;
                        };
                        let mut n = m;
                        while matches!(bytes.get(n), Some(b' ' | b'\t')) {
                            n += 1;
                        }
                        if matches!(bytes.get(n), Some(b'=' | b':')) {
                            j = m;
                        } else if bytes.get(j) == Some(&b'/') {
                            slash_value = true;
                        } else if bytes.get(j) == Some(&b'.') {
                            // Dot assigns the following segment
                            // generatively (`password.data`,
                            // `token.content`, `password.text`
                            // mask like `password.value`), unless
                            // the run is host-shaped: an unknown
                            // segment followed by a TLD/unit
                            // final label (`password.example.com`
                            // stands). A known credential /
                            // qualifier / value segment masks
                            // whatever follows it.
                            let seg_start = j + 1;
                            let seg_end = run_end_of(&mut run_end, seg_start);
                            let seg = field[seg_start..seg_end].to_ascii_lowercase();
                            let known = matches!(
                                seg.as_str(),
                                "value"
                                    | "data"
                                    | "content"
                                    | "text"
                                    | "payload"
                                    | "body"
                                    | "field"
                                    | "hash"
                                    | "digest"
                                    | "salt"
                                    | "id"
                                    | "phrase"
                                    | "link"
                                    | "url"
                                    | "info"
                                    | "answer"
                                    | "string"
                                    | "key"
                                    | "code"
                                    | "secret"
                                    | "token"
                                    | "auth"
                                    | "credential"
                                    | "cookie"
                                    | "session"
                                    | "cert"
                                    | "signature"
                                    | "nonce"
                                    | "csrf"
                                    | "jwt"
                                    | "sid"
                                    | "passphrase"
                                    | "opaque"
                                    | "seed"
                                    | "mnemonic"
                                    | "verifier"
                                    | "passkey"
                            );
                            let host_shaped = !known && bytes.get(seg_end) == Some(&b'.') && {
                                let tld_start = seg_end + 1;
                                let tld_end = run_end_of(&mut run_end, tld_start);
                                let tld = field[tld_start..tld_end].to_ascii_lowercase();
                                (tld.len() == 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
                                    || matches!(
                                        tld.as_str(),
                                        "com"
                                            | "org"
                                            | "net"
                                            | "edu"
                                            | "gov"
                                            | "mil"
                                            | "int"
                                            | "info"
                                            | "biz"
                                            | "name"
                                            | "pro"
                                            | "museum"
                                            | "travel"
                                            | "cloud"
                                            | "app"
                                            | "dev"
                                            | "page"
                                            | "site"
                                            | "online"
                                            | "store"
                                            | "tech"
                                            | "xyz"
                                            | "top"
                                            | "club"
                                            | "service"
                                            | "socket"
                                            | "timer"
                                            | "mount"
                                            | "target"
                                            | "slice"
                                            | "scope"
                                            | "device"
                                            | "swap"
                                    )
                            };
                            if host_shaped {
                                continue;
                            }
                            slash_value = true;
                        } else {
                            continue;
                        }
                    }
                }
                Some(b) if b.is_ascii_alphanumeric() => continue,
                _ => {}
            }
            let after_key = j;
            while matches!(bytes.get(j), Some(b' ' | b'\t')) {
                j += 1;
            }
            // Closing quote of a JSON key: `"password": ...`.
            if matches!(bytes.get(j), Some(b'"' | b'\'')) {
                j += 1;
                while matches!(bytes.get(j), Some(b' ' | b'\t')) {
                    j += 1;
                }
            }
            if matches!(*key, "bearer" | "basic") {
                // Bare `Bearer <token>` / `Basic <cred>`:
                // whitespace is the separator, but `bearer=<token>`
                // / `bearer: <token>` spellings assign too and
                // previously leaked unmatched (Remy #1721).
                if matches!(bytes.get(j), Some(b'=' | b':')) {
                    j += 1;
                    if bytes.get(j) == Some(&b'=') {
                        j += 1;
                    }
                } else if j == after_key {
                    continue;
                }
            } else if slash_value && matches!(bytes.get(j), Some(b'/' | b'.')) {
                j += 1;
            } else {
                if !matches!(bytes.get(j), Some(b'=' | b':')) {
                    continue;
                }
                j += 1;
                if bytes.get(j) == Some(&b'=') {
                    j += 1;
                }
            }
            while matches!(bytes.get(j), Some(b' ' | b'\t')) {
                j += 1;
            }
            // `Authorization: Bearer <token>` / `Basic <cred>`:
            // mask the credential, not the scheme word. Only
            // Bearer was skipped before, so a Basic credential
            // leaked whole (Remy #1721). Digest-style schemes
            // carry comma-separated params (response=..., nonce)
            // past the first token, so their whole remainder of
            // the line is masked.
            let mut mask_to_eol = false;
            if *key == "authorization" {
                let scheme_start = j;
                j = run_end_of(&mut run_end, j);
                let scheme = &field[scheme_start..j];
                let mut k = j;
                while matches!(bytes.get(k), Some(b' ' | b'\t')) {
                    k += 1;
                }
                // Only a known scheme word is preserved; an
                // unknown first token may itself be the
                // credential, so mask it and any remainder.
                let known_scheme = [
                    "basic",
                    "bearer",
                    "digest",
                    "negotiate",
                    "ntlm",
                    "token",
                    "apikey",
                    "api-key",
                    "hoba",
                    "mutual",
                    "oauth",
                    "aws4-hmac-sha256",
                ]
                .iter()
                .any(|h| scheme.eq_ignore_ascii_case(h));
                if known_scheme && k > j && k < bytes.len() && !matches!(bytes[k], b',' | b';') {
                    mask_to_eol = ["digest", "negotiate", "ntlm"]
                        .iter()
                        .any(|h| scheme.eq_ignore_ascii_case(h));
                    j = k;
                } else if k > j && k < bytes.len() && !matches!(bytes[k], b',' | b';') {
                    mask_to_eol = true;
                    j = scheme_start;
                } else {
                    // Single-token value: it is the credential.
                    j = scheme_start;
                }
            }
            let (start, end) = if mask_to_eol {
                let mut end = j;
                while end < bytes.len() && bytes[end] != b'\n' {
                    end += 1;
                }
                (j, end)
            } else if matches!(bytes.get(j), Some(b'"' | b'\'')) {
                let quote = bytes[j];
                let start = j + 1;
                let mut end = start;
                // An escaped quote does not close the value:
                // `password="a\"bsecret"` previously masked only
                // up to the escape and leaked the remainder.
                while end < bytes.len() && bytes[end] != quote {
                    if bytes[end] == b'\\' {
                        end += 1;
                    }
                    end += 1;
                }
                (start, end.min(bytes.len()))
            } else {
                let start = j;
                let mut end = start;
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(
                        bytes[end],
                        b',' | b';' | b')' | b']' | b'}' | b'<' | b'>' | b'"' | b'\'' | b'`'
                    )
                {
                    // Escaped separator/space stays in the value.
                    if bytes[end] == b'\\' {
                        end += 1;
                    }
                    end += 1;
                }
                let mut end = end.min(bytes.len());
                // A sentence-final period is not part of the value.
                if end > start && bytes[end - 1] == b'.' {
                    end -= 1;
                }
                (start, end)
            };
            if end > start && &field[start..end] != "[redacted]" {
                ranges.push((start, end));
                // Skip the masked value whole: rescanning inside
                // it made `password=password=password=...`
                // quadratic (each inner key rescanned to EOF),
                // and its contents are already masked.
                matched = Some(end);
            } else {
                matched = Some(i + 1);
            }
            break;
        }
        i = matched.unwrap_or(i + 1).max(i + 1);
    }
    ranges
}

/// JWT ranges: three base64url segments, header starting `eyJ`
/// (base64 of `{"`). Masked whole, signature included.
fn jwt_ranges(field: &str) -> Vec<(usize, usize)> {
    let bytes = field.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        let boundary = field.is_char_boundary(i)
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || matches!(bytes[i - 1], b'_' | b'-' | b'.')));
        if boundary && &field[i..i + 3] == "eyJ" {
            let mut pos = i;
            let mut ok = true;
            for seg in 0..3 {
                let start = pos;
                while pos < bytes.len()
                    && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'_' | b'-'))
                {
                    pos += 1;
                }
                if pos - start < 4 {
                    ok = false;
                    break;
                }
                if seg < 2 {
                    if bytes.get(pos) == Some(&b'.') {
                        pos += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                ranges.push((i, pos));
                i = pos;
                continue;
            }
        }
        i += 1;
    }
    ranges
}

/// Mask secret-shaped tokens (MAC/UUID/long-hex/known token
/// prefixes/long mixed tokens/JWTs/secret assignments) wherever
/// they appear, even under a benign property key or in a peer
/// device's name.
pub(crate) fn redact_secret_shapes(field: &str) -> String {
    // Fail closed past the scan bound instead of allocating a
    // range per token in an unbounded field; every caller caps
    // its field far below this, so only hostile records trip it.
    if field.chars().take(8193).count() > 8192 {
        return "[redacted]".into();
    }
    let bytes = field.as_bytes();
    let mut ranges: Vec<(usize, usize)> = secret_assignment_ranges(field);
    ranges.extend(jwt_ranges(field));
    let is_hex = |b: u8| b.is_ascii_hexdigit();
    let mut i = 0usize;
    while i < bytes.len() {
        // MAC: six hex pairs separated by ':' or '-'.
        if is_hex(bytes[i])
            && i + 17 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let sep = bytes.get(i + 2).copied();
            if matches!(sep, Some(b':') | Some(b'-'))
                && (0..6).all(|g| {
                    is_hex(bytes[i + g * 3])
                        && is_hex(bytes[i + g * 3 + 1])
                        && (g == 5 || bytes[i + g * 3 + 2] == sep.unwrap())
                })
                && bytes.get(i + 17).is_none_or(|b| !b.is_ascii_alphanumeric())
            {
                ranges.push((i, i + 17));
                i += 17;
                continue;
            }
        }
        // UUID 8-4-4-4-12.
        if is_hex(bytes[i]) && i + 36 <= bytes.len() {
            let ok = [8usize, 13, 18, 23].iter().all(|&p| bytes[i + p] == b'-')
                && (0..36).all(|p| [8, 13, 18, 23].contains(&p) || is_hex(bytes[i + p]));
            if ok {
                ranges.push((i, i + 36));
                i += 36;
                continue;
            }
        }
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
            {
                i += 1;
            }
            let tok = &field[start..i];
            // Prefix probe without lowercasing (allocating) a
            // potentially huge token whole.
            let known_prefix = [
                "ghp_",
                "gho_",
                "ghu_",
                "ghs_",
                "ghr_",
                "github_pat_",
                "sk-",
                "xoxb-",
                "xoxp-",
                "xoxa-",
                "xoxr-",
                "xoxs-",
                "aiza",
                "akia",
                "asia",
            ]
            .iter()
            .any(|p| {
                tok.get(..p.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(p))
            }) && tok.len() >= 12;
            let long_hex = tok.len() >= 32
                && tok.bytes().all(|b| b.is_ascii_hexdigit())
                && tok.bytes().any(|b| b.is_ascii_digit())
                && tok.bytes().any(|b| b.is_ascii_alphabetic());
            let long_mixed = tok.len() >= 24
                && tok.bytes().any(|b| b.is_ascii_digit())
                && tok.bytes().any(|b| b.is_ascii_uppercase())
                && tok.bytes().any(|b| b.is_ascii_lowercase());
            if known_prefix || long_hex || long_mixed {
                ranges.push((start, i));
            }
            continue;
        }
        i += 1;
    }
    if ranges.is_empty() {
        return field.to_string();
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for r in ranges {
        match merged.last_mut() {
            Some(last) if r.0 <= last.1 => last.1 = last.1.max(r.1),
            _ => merged.push(r),
        }
    }
    let mut out = String::with_capacity(field.len());
    let mut cursor = 0usize;
    for (s, e) in merged {
        if s > cursor {
            out.push_str(&field[cursor..s]);
        }
        out.push_str("[redacted]");
        cursor = e;
    }
    out.push_str(&field[cursor..]);
    out
}

/// Redactor over a set of sensitive values (one device, a group,
/// or a whole export batch). Building it once and scanning each
/// field once replaces per-value/per-device folding, which was
/// both quadratic and blind to peer-device quoting.
pub(crate) struct FieldRedactor {
    ac: Ac,
    rev_ac: Ac,
    exact: Vec<String>,
    exact_overflow: bool,
}
impl FieldRedactor {
    /// A redactor that fails closed on every field: used when the
    /// sensitive-value set itself is past the scan bound, so no
    /// field can be proven clean.
    pub(crate) fn overflow() -> FieldRedactor {
        FieldRedactor {
            ac: Ac::default(),
            rev_ac: Ac::default(),
            exact: Vec::new(),
            exact_overflow: true,
        }
    }
    pub(crate) fn from_values<'a>(values: impl Iterator<Item = &'a str>) -> FieldRedactor {
        // Bounded needle set: an unbounded sensitive-value list
        // (or one mega-value) previously built an Aho-Corasick
        // trie proportional to it on every display/export call.
        // Past the caps the redactor fails closed (whole field
        // redacted) rather than skipping needles it could not
        // afford to store. Caps sit above the largest legitimate
        // batch (10k exported rows / a full profiler parse).
        const MAX_PATTERNS: usize = 65_536;
        const MAX_PATTERN_CHARS: usize = 262_144;
        let mut seen: HashSet<Vec<char>> = HashSet::new();
        let mut pattern_chars = 0usize;
        let mut exact_seen: HashSet<String> = HashSet::new();
        let mut exact_chars = 0usize;
        let mut exact_overflow = false;
        for v in values {
            let v = v.trim();
            if v.is_empty() {
                continue;
            }
            // Bounded needle construction: never collect a
            // mega-value whole just to discover it is over cap.
            let needle: Vec<char> = v
                .chars()
                .filter_map(fold_alnum)
                .take(MAX_PATTERN_CHARS + 1)
                .collect();
            if needle.is_empty() {
                // Un-foldable value: exact matching, capped by
                // count and total chars, checked *before* cloning
                // it into the set (the set itself was unbounded).
                if v.len() > 8192 * 4 {
                    // Definitely over the exact-char cap; refuse
                    // before hashing/cloning the mega-value.
                    exact_overflow = true;
                    break;
                }
                let chars = v.chars().count();
                if !exact_seen.contains(v) {
                    if exact_seen.len() >= 128 || exact_chars.saturating_add(chars) > 8192 {
                        exact_overflow = true;
                        break;
                    }
                    exact_chars += chars;
                    exact_seen.insert(v.to_string());
                }
            } else if !seen.contains(&needle) {
                if seen.len() >= MAX_PATTERNS
                    || pattern_chars.saturating_add(needle.len()) > MAX_PATTERN_CHARS
                {
                    exact_overflow = true;
                    break;
                }
                pattern_chars += needle.len();
                seen.insert(needle);
            }
        }
        if exact_overflow {
            return FieldRedactor::overflow();
        }
        let patterns: Vec<Vec<char>> = seen.into_iter().collect();
        FieldRedactor {
            rev_ac: Ac::build(&patterns, true),
            ac: Ac::build(&patterns, false),
            exact: exact_seen.into_iter().collect(),
            exact_overflow,
        }
    }
    pub(crate) fn redact(&self, field: &str) -> String {
        if field.is_empty() {
            return String::new();
        }
        // Bounded scan: the span/norm/range vectors are per-char,
        // so an unbounded field (a mega-id/name/message reaching
        // redact before its caller's cap) amplified several-fold.
        // Past the bound the field fails closed whole; every
        // legitimate caller caps far below it.
        if field.chars().take(8193).count() > 8192 {
            return "[redacted]".into();
        }
        if self.exact_overflow {
            // Too many un-foldable needles to scan honestly:
            // fail closed rather than skip some.
            return "[redacted]".into();
        }
        let mut out = field.to_string();
        for seg in &self.exact {
            out = redact_exact_value(seg, &out);
        }
        // Folded scan with span map back to original bytes.
        let mut norm: Vec<char> = Vec::new();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for (idx, c) in out.char_indices() {
            if let Some(f) = fold_alnum(c) {
                norm.push(f);
                spans.push((idx, idx + c.len_utf8()));
            }
        }
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut state = 0usize;
        for (pos, &c) in norm.iter().enumerate() {
            state = self.ac.step(state, c);
            // A full needle redacts wherever it appears, even a
            // short (<4 char) one embedded in a longer token
            // (`XA1Y` quoting serial `A1`): standalone-only
            // matching left exactly that leak. A >=8 char prefix
            // fragment of a longer needle (state depth) redacts
            // too, wherever it appears.
            let depth = self.ac.nodes[state].depth;
            let len = self.ac.nodes[state]
                .out_len
                .max(if depth >= 8 { depth } else { 0 });
            if len > 0 && len <= pos + 1 {
                ranges.push((pos + 1 - len, pos + 1));
            }
        }
        // Truncation partials at either boundary (>=3 chars).
        let suffix_partial = self.ac.boundary_partial(state);
        if suffix_partial >= 3 && suffix_partial <= norm.len() {
            ranges.push((norm.len() - suffix_partial, norm.len()));
        }
        // Reverse scan: a >=8 char suffix fragment of a needle,
        // wherever it appears, plus the start-boundary partial.
        let mut rstate = 0usize;
        for (rev_pos, &c) in norm.iter().rev().enumerate() {
            rstate = self.rev_ac.step(rstate, c);
            let depth = self.rev_ac.nodes[rstate].depth;
            let len = self.rev_ac.nodes[rstate]
                .out_len
                .max(if depth >= 8 { depth } else { 0 });
            let start = norm.len() - 1 - rev_pos;
            if len > 0 && start + len <= norm.len() {
                ranges.push((start, start + len));
            }
        }
        let prefix_partial = self.rev_ac.boundary_partial(rstate);
        if prefix_partial >= 3 && prefix_partial <= norm.len() {
            ranges.push((0, prefix_partial));
        }
        if !ranges.is_empty() {
            ranges.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for r in ranges {
                match merged.last_mut() {
                    Some(last) if r.0 <= last.1 => last.1 = last.1.max(r.1),
                    _ => merged.push(r),
                }
            }
            let mut built = String::with_capacity(out.len());
            let mut cursor = 0usize;
            for (a, b) in merged {
                let (s, e) = (spans[a].0, spans[b - 1].1);
                if s > cursor {
                    built.push_str(&out[cursor..s]);
                }
                built.push_str("[redacted]");
                cursor = e;
            }
            built.push_str(&out[cursor..]);
            out = built;
        }
        redact_secret_shapes(&out)
    }
    /// Redact a device id: win instance segment masked whole,
    /// then every needle/shape in the remainder.
    pub(crate) fn redact_id(&self, id: &str) -> String {
        if id.chars().take(8193).count() > 8192 {
            return "[redacted]".into();
        }
        if win_serial_segment(id).is_some() {
            let trimmed = id.trim_end_matches(['\\', '/']);
            let masked = match trimmed.rfind(['\\', '/']) {
                Some(idx) => format!("{}{}[redacted]", &trimmed[..idx], &trimmed[idx..idx + 1]),
                None => "win:[redacted]".into(),
            };
            return self.redact(&masked);
        }
        self.redact(id)
    }
    /// True when a *complete* needle (folded, or an exact
    /// un-foldable value) appears in `field`, ignoring the
    /// boundary-partial masking `redact` also applies. Lets
    /// callers distinguish a key quoting a whole serial from
    /// one merely sharing a prefix with it, in one AC pass
    /// instead of a per-needle substring scan (quadratic).
    pub(crate) fn contains_full_needle(&self, field: &str) -> bool {
        if self.exact_overflow {
            return true;
        }
        if self.exact.iter().any(|seg| field.contains(seg.as_str())) {
            return true;
        }
        let mut state = 0usize;
        for c in field.chars() {
            if let Some(f) = fold_alnum(c) {
                state = self.ac.step(state, f);
                if self.ac.nodes[state].out_len > 0 {
                    return true;
                }
            }
        }
        false
    }
}

fn redact_exact_value(seg: &str, field: &str) -> String {
    let mut out = field.replace(seg, "[redacted]");
    // Boundary partials, longest first. Slice the segment at
    // precomputed char boundaries instead of collecting a fresh
    // prefix/suffix String per length (quadratic in segment
    // length, repeated for every exported field), and never try
    // a partial longer than the field it must fit inside.
    // Longest prefix of `seg` that is a suffix of `out`, and
    // longest suffix of `seg` that is a prefix of `out`, each in
    // one KMP pass: trying every length with strip_suffix/
    // strip_prefix was quadratic when the boundary text shared
    // a long run with the segment (`!!!!...` exact needles).
    fn longest_overlap(pattern: &[char], text: &[char], cap: usize) -> usize {
        // Longest prefix of `pattern` (<= cap) ending at the end
        // of `text`.
        if pattern.is_empty() || text.is_empty() || cap == 0 {
            return 0;
        }
        let pat = &pattern[..pattern.len().min(cap)];
        let mut lps = vec![0usize; pat.len()];
        let mut len = 0usize;
        let mut i = 1usize;
        while i < pat.len() {
            if pat[i] == pat[len] {
                len += 1;
                lps[i] = len;
                i += 1;
            } else if len > 0 {
                len = lps[len - 1];
            } else {
                i += 1;
            }
        }
        let mut matched = 0usize;
        for &c in text {
            while matched > 0 && (matched >= pat.len() || pat[matched] != c) {
                matched = lps[matched - 1];
            }
            if matched < pat.len() && pat[matched] == c {
                matched += 1;
            }
        }
        matched.min(cap)
    }
    let seg_chars: Vec<char> = seg.chars().collect();
    if seg_chars.len() >= 4 {
        let out_chars: Vec<char> = out.chars().collect();
        let max_k = (seg_chars.len() - 1).min(out_chars.len());
        if max_k >= 3 {
            // Prefix-of-seg at the end of out wins ties, as the
            // old longest-first loop checked it first.
            let head_k = longest_overlap(&seg_chars, &out_chars, max_k);
            let rev_seg: Vec<char> = seg_chars.iter().rev().copied().collect();
            let rev_out: Vec<char> = out_chars.iter().rev().copied().collect();
            let tail_k = longest_overlap(&rev_seg, &rev_out, max_k);
            if head_k >= 3 && head_k >= tail_k {
                let keep: String = out_chars[..out_chars.len() - head_k].iter().collect();
                out = format!("{keep}[redacted]");
            } else if tail_k >= 3 {
                let keep: String = out_chars[tail_k..].iter().collect();
                out = format!("[redacted]{keep}");
            }
        }
    }
    out
}

/// The instance-serial segment of a `win:` id (after the last
/// backslash; the whole remainder when there is none).
pub(crate) fn win_serial_segment(id: &str) -> Option<&str> {
    let rest = if id.len() >= 4 && id.is_char_boundary(4) && id[..4].eq_ignore_ascii_case("win:") {
        &id[4..]
    } else {
        return None;
    };
    // Last non-empty segment: a trailing separator must not make
    // the serial invisible to redaction. Both `\\` and `/` split:
    // an id respelled with forward slashes (`win:USB/VID/SERIAL`)
    // carries the same serial in its last segment.
    rest.rsplit(['\\', '/']).find(|seg| !seg.is_empty())
}

/// Redact the win: instance serial from an exported id/name/field:
/// the id's last segment becomes `[redacted]`, and any occurrence
/// of that segment in other fields (a name that fell back to the
/// instance id, a location quoting it) is replaced too. Matching
/// is alphanumeric-normalized, so format chars or separator
/// respellings (`SECRET\u{200b}123`, `SECRET 123`, `AA-BB-..` for
/// `aa:bb:..`) cannot slip the serial past, and a partial serial
/// left at a truncation boundary is redacted too.
pub(crate) fn redact_win_field(device_id: &str, field: &str) -> String {
    if field.chars().take(8193).count() > 8192 {
        return "[redacted]".into();
    }
    let Some(seg) = win_serial_segment(device_id) else {
        return field.to_string();
    };
    if field == device_id {
        let trimmed = field.trim_end_matches(['\\', '/']);
        let masked = match trimmed.rfind(['\\', '/']) {
            Some(i) => format!("{}{}[redacted]", &trimmed[..i], &trimmed[i..i + 1]),
            None => "win:[redacted]".into(),
        };
        // The serial may also appear in an earlier segment
        // (`win:SECRET\\VID\\SECRET`): scan the masked form too.
        return redact_value_occurrences(seg, &masked);
    }
    redact_value_occurrences(seg, field)
}

/// Redact every occurrence of one sensitive value from a field,
/// alphanumeric-normalized, including a >=3-char partial left at
/// either boundary by truncation. Non-ASCII values (no ASCII
/// alphanumeric needle) are matched as exact text, plus a
/// boundary partial, instead of passing through unchanged.
pub(crate) fn redact_value_occurrences(seg: &str, field: &str) -> String {
    FieldRedactor::from_values(std::iter::once(seg)).redact(field)
}
fn csv_cell(s: &str) -> String {
    // Strip control/bidi/format chars first: they spoof identity
    // in a spreadsheet and importers strip them before deciding a
    // cell is a formula, so the formula probe runs on the
    // stripped text (leading whitespace incl. NBSP looked past;
    // `|` starts a formula in some importers too).
    let stripped = export_field(s);
    let guarded = if stripped.trim_start().starts_with(['=', '+', '-', '@', '|']) {
        format!("'{stripped}")
    } else {
        stripped
    };
    if guarded.contains([',', '"', ';'])
        || guarded.starts_with(char::is_whitespace)
        || guarded.ends_with(char::is_whitespace)
    {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

/// True for chars JSON output must escape rather than emit raw:
/// controls, DEL, and the bidi/format set `sanitize_untrusted`
/// strips. Predicate only — no per-char allocation.
fn json_needs_escape(c: char) -> bool {
    (c as u32) < 0x20
        || c == '\u{7f}'
        || (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        )
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if json_needs_escape(c) => {
                // Astral chars need a UTF-16 surrogate pair; a
                // 5+-hex-digit \u escape is invalid JSON.
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

pub fn export_inventory_csv(devices: &[Device]) -> String {
    let batch = crate::devices_redactor(devices.iter());
    let mut out = String::from("id,name,category,status,manufacturer,driver,bus,location\n");
    for d in devices.iter().take(EXPORT_MAX_ROWS) {
        // Redact before truncation: truncating first left a
        // serial prefix followed by the marker, which neither
        // full nor boundary-partial matching could see.
        let f = |v: &str| {
            csv_cell(&export_field(
                &batch.redact(&crate::sanitize_untrusted(v, 2048)),
            ))
        };
        let fid = |v: &str| csv_cell(&export_field(&batch.redact_id(v)));
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            fid(&d.id),
            f(&d.name),
            csv_cell(d.category.label()),
            csv_cell(d.status.label()),
            f(d.manufacturer.as_deref().unwrap_or("")),
            f(d.driver.as_deref().unwrap_or("")),
            f(&d.bus),
            f(&d.location)
        ));
    }
    if devices.len() > EXPORT_MAX_ROWS {
        out.push_str(&format!(
            "# truncated: omitted {} rows\n",
            devices.len() - EXPORT_MAX_ROWS
        ));
    }
    out
}

pub fn export_inventory_json(devices: &[Device]) -> String {
    let batch = crate::devices_redactor(devices.iter());
    let mut out = String::from("[\n");
    let capped: Vec<&Device> = devices.iter().take(EXPORT_MAX_ROWS).collect();
    let truncated = devices.len() > EXPORT_MAX_ROWS;
    for (i, d) in capped.iter().enumerate() {
        let f = |v: &str| {
            json_escape(&export_field(
                &batch.redact(&crate::sanitize_untrusted(v, 2048)),
            ))
        };
        let fid = |v: &str| json_escape(&export_field(&batch.redact_id(v)));
        out.push_str(&format!(
            "  {{\"id\": \"{}\", \"name\": \"{}\", \"category\": \"{}\", \"status\": \"{}\", \"manufacturer\": {}, \"driver\": {}, \"bus\": \"{}\", \"location\": \"{}\"}}{}\n",
            fid(&d.id),
            f(&d.name),
            json_escape(d.category.label()),
            json_escape(d.status.label()),
            d.manufacturer
                .as_ref()
                .map(|m| format!("\"{}\"", f(m)))
                .unwrap_or_else(|| "null".into()),
            d.driver
                .as_ref()
                .map(|m| format!("\"{}\"", f(m)))
                .unwrap_or_else(|| "null".into()),
            f(&d.bus),
            f(&d.location),
            if i + 1 == capped.len() && !truncated {
                ""
            } else {
                ","
            }
        ));
    }
    if truncated {
        out.push_str(&format!(
            "  {{\"truncated\": true, \"omitted\": {}}}\n",
            devices.len() - EXPORT_MAX_ROWS
        ));
    }
    out.push_str("]\n");
    out
}

/// Count devices by status, for an inventory header line.
pub fn status_counts(devices: &[Device]) -> [(Status, usize); 4] {
    let mut counts = [
        (Status::Working, 0),
        (Status::NoDriver, 0),
        (Status::Disabled, 0),
        (Status::Unknown, 0),
    ];
    for d in devices {
        for (status, n) in counts.iter_mut() {
            if *status == d.status {
                *n += 1;
            }
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    fn dev(id: &str, name: &str, driver: Option<&str>, status: Status) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: driver.map(str::to_string),
            bus: "pci".into(),
            location: "PCI bus 0".into(),
            sysfs_path: Some(format!("/sys/{id}")),
            properties: Vec::new(),
        }
    }

    #[test]
    fn diff_added_removed_changed() {
        let before = vec![
            dev("pci:1", "NIC", Some("e1000e"), Status::Working),
            dev("pci:2", "Old Wi-Fi", Some("iwlwifi"), Status::Working),
            dev("pci:3", "GPU", Some("i915"), Status::Working),
        ];
        let mut gpu = dev("pci:3", "GPU", Some("xe"), Status::Working);
        gpu.properties = vec![("Driver version".into(), "2.0".into())];
        let after = vec![
            dev("pci:1", "NIC", Some("e1000e"), Status::Working),
            gpu,
            dev("usb:1", "Webcam", None, Status::NoDriver),
        ];
        let diff = diff_inventories(&before, &after);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| c.contains("i915 -> xe")));
        assert!(diff_inventories(&before, &before).is_empty());
    }

    #[test]
    fn duplicates_by_id_path_and_name() {
        let mut a = dev("pci:1", "NIC", None, Status::Working);
        let b = dev("pci:1", "NIC", None, Status::Working);
        let mut c = dev("pci:2", "NIC", None, Status::Working);
        c.sysfs_path = a.sysfs_path.clone();
        a.sysfs_path = Some("/sys/shared".into());
        c.sysfs_path = Some("/sys/shared".into());
        let groups = find_duplicates(&[a, b, c]);
        assert!(groups.iter().any(|g| g.reason.contains("enumerated")));
        assert!(groups.iter().any(|g| g.reason.contains("sysfs path")));
        assert!(groups.iter().any(|g| g.reason.contains("named")));
        // Same name, different bus: not a duplicate.
        let mut usb = dev("usb:9", "NIC", None, Status::Working);
        usb.bus = "usb".into();
        usb.sysfs_path = Some("/sys/usb9".into());
        let pci = dev("pci:9", "NIC", None, Status::Working);
        assert!(find_duplicates(&[usb, pci]).is_empty());
    }

    #[test]
    fn driver_versions_and_dates() {
        assert_eq!(
            compare_driver_versions("31.0.101.5590", "31.0.101.4502"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.2", "1.2.0"),
            Some(Ordering::Equal)
        );
        assert_eq!(compare_driver_versions("2.0", "10.0"), Some(Ordering::Less));
        assert_eq!(compare_driver_versions("", "1.0"), None);

        let today = parse_driver_date("2026-12-18").unwrap();
        assert_eq!(parse_driver_date("12/18/2026"), Some(today));
        assert_eq!(parse_driver_date("2026-13-01"), None);
        let mut old = dev("pci:1", "NIC", Some("e1000e"), Status::Working);
        old.properties = vec![("Driver date".into(), "2020-01-01".into())];
        let mut fresh = dev("pci:2", "GPU", Some("xe"), Status::Working);
        fresh.properties = vec![("Driver date".into(), "2026-12-01".into())];
        let stale = stale_drivers(&[old, fresh], today, 730);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].device_id, "pci:1");
        assert!(stale[0].age_days > 2000);
    }

    #[test]
    fn problem_codes_catalog() {
        let c43 = problem_code(43).unwrap();
        assert!(c43.title.contains("stopped"));
        assert!(c43.confirmation_required);
        assert!(!problem_code(22).unwrap().confirmation_required);
        assert!(problem_code(999).is_none());
        assert!(problem_code(0).is_none());

        let mut d = dev("pci:1", "NIC", None, Status::Unknown);
        d.properties = vec![("Problem code".into(), "43".into())];
        let found = problem_code_devices(&[d]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, 43);
        assert!(found[0].2.is_some());
    }

    #[test]
    fn proof116_problem_code_devices_canonical_parity() {
        // Same spellings reported_problem_code accepts/refuses; a
        // signed or zero-padded code is a different writer.
        for (raw, want) in [
            ("43", Some(43)),
            ("Code 28", Some(28)),
            ("0x1c", Some(28)),
            ("+43", None),
            ("043", None),
            ("43 ", Some(43)),
            ("0", None),
        ] {
            let mut d = dev("pci:1", "NIC", None, Status::Unknown);
            d.properties = vec![("Problem code".into(), raw.into())];
            let found = problem_code_devices(&[d]);
            assert_eq!(found.first().map(|f| f.1), want, "{raw:?}");
        }
    }

    #[test]
    fn export_escapes_and_guards() {
        let mut d = dev(
            "pci:1",
            "=HYPERLINK(\"x\")",
            Some("drv,\"q\""),
            Status::Working,
        );
        d.manufacturer = None;
        let csv = export_inventory_csv(&[d.clone()]);
        assert!(csv.contains("'=HYPERLINK"), "{csv}");
        let json = export_inventory_json(&[d]);
        assert!(json.contains("\\\"x\\\""), "{json}");
        assert!(json.contains("\"manufacturer\": null"));
        assert_eq!(
            status_counts(&[dev("a", "A", None, Status::Working)])[0].1,
            1
        );
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    use std::cmp::Ordering;
    #[test]
    fn proof55_version_compare_strict() {
        assert_eq!(compare_driver_versions("abc", "1.0"), None);
        assert_eq!(compare_driver_versions("1..2", "1.2"), None);
        assert_eq!(compare_driver_versions("01", "1"), Some(Ordering::Equal));
        assert_eq!(
            compare_driver_versions("99999999999999999999999", "1"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.2.3.4.5.6.7.8.9", "1.2.3.4.5.6.7.8.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_driver_versions("v1.2", "1.2"), None);
    }
    #[test]
    fn proof55_driver_date_calendar_strict() {
        for bad in [
            "2026-02-31",
            "2026-04-31",
            "2023-02-29",
            "+2026-01-01",
            "2026-1-1",
            "01/32/2026",
            "2/30/2026",
        ] {
            assert_eq!(parse_driver_date(bad), None, "{bad}");
        }
        assert!(parse_driver_date("2024-02-29").is_some());
    }
}

#[cfg(test)]
mod proof72_tests {
    use super::*;
    #[test]
    fn proof72_version_shape_and_stale_threshold() {
        assert_eq!(compare_driver_versions("1-2", "1.2"), None);
        assert_eq!(compare_driver_versions("1_2", "1.2"), None);
        assert_eq!(compare_driver_versions(" 1.2", "1.2"), None);
        assert_eq!(compare_driver_versions("1.2 ", "1.2"), None);
        assert_eq!(parse_driver_date(" 2026-01-01"), None);
        let today = parse_driver_date("2026-12-18").unwrap();
        let mut fresh = dev72("pci:2", "2026-12-01");
        assert!(stale_drivers(&[fresh.clone()], today, -1).is_empty());
        fresh.properties = vec![("Driver date".into(), "2027-01-01".into())];
        assert!(stale_drivers(&[fresh], today, -100).is_empty());
    }
    fn dev72(id: &str, date: &str) -> Device {
        let mut d = crate::Device {
            id: id.into(),
            name: "GPU".into(),
            category: Category::Display,
            status: Status::Working,
            manufacturer: None,
            driver: Some("xe".into()),
            location: String::new(),
            bus: "pci".into(),
            sysfs_path: None,
            properties: vec![("Driver date".into(), date.into())],
        };
        d.properties[0].1 = date.into();
        d
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    fn dev(name: &str) -> Device {
        Device {
            id: "pci:1".into(),
            name: name.into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("e1000e".into()),
            bus: "pci".into(),
            location: "PCI 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }
    #[test]
    fn proof143_inventory_export_formula_and_json_spoof_guards() {
        // Control/bidi/format chars are stripped from CSV cells;
        // the formula guard runs on the stripped text.
        for name in [
            " =cmd",
            "\t=cmd",
            "\u{a0}=cmd",
            "\u{200b}=cmd",
            "|cmd",
            "a\rb",
            " pad ",
        ] {
            let csv = export_inventory_csv(&[dev(name)]);
            let row = csv.lines().nth(1).unwrap();
            assert!(
                !row.chars().any(|c| c.is_control() || c == '\u{200b}'),
                "{name:?} -> {row:?}"
            );
            if name.contains("=cmd") || name == "|cmd" {
                assert!(row.contains('\''), "{name:?} -> {row:?}");
            }
            assert!(
                !row.contains(", =cmd") && !row.contains(",\t=cmd"),
                "{row:?}"
            );
        }
        assert!(export_inventory_csv(&[dev("a\rb")]).contains(",ab,"));
        // Export fields strip control/bidi/format chars before
        // escaping, so the JSON name is inert plain text.
        let json = export_inventory_json(&[dev("a\u{202e}b\u{2028}c\u{7f}d")]);
        assert!(json.contains("\"name\": \"abcd\""), "{json}");
        assert!(!json.contains('\u{202e}'));
        // Astral format chars escape as a surrogate pair, never a
        // 5-hex-digit \u sequence.
        assert_eq!(json_escape("\u{1bca0}"), "\\ud82f\\udca0");
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;
    use std::cmp::Ordering;

    fn dev(id: &str, name: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Usb,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: Some(format!("/sys/{id}")),
            properties: vec![],
        }
    }

    #[test]
    fn diff_counts_duplicates_and_compares_all_fields() {
        let a = dev("usb:1", "Keyboard");
        // Duplicate copy appears: counted, not collapsed.
        let diff = diff_inventories(&[a.clone()], &[a.clone(), a.clone()]);
        assert_eq!(diff.unchanged, 0);
        assert_eq!(diff.changed.len(), 1, "{diff:?}");
        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| c == "copies: 1 -> 2"));
        // Duplicate added/removed copies each counted.
        let diff = diff_inventories(&[], &[a.clone(), a.clone()]);
        assert_eq!(diff.added.len(), 2);
        let diff = diff_inventories(&[a.clone(), a.clone()], &[]);
        assert_eq!(diff.removed.len(), 2);
        // bus/location/sysfs/properties changes are seen.
        let mut b = a.clone();
        b.bus = "usb3".into();
        b.location = "Port 2".into();
        b.sysfs_path = Some("/sys/other".into());
        b.properties = vec![("Firmware".into(), "2.0".into())];
        let diff = diff_inventories(&[a.clone()], &[b]);
        let changes = &diff.changed[0].changes;
        for want in [
            "bus: usb -> usb3",
            "location: Port 1 -> Port 2",
            "sysfs_path:",
            "property Firmware: (none) -> 2.0",
        ] {
            assert!(
                changes.iter().any(|c| c.contains(want)),
                "{want} in {changes:?}"
            );
        }
        // Interpolated strings are sanitized.
        let mut evil = a.clone();
        evil.name = "Key\u{202e}board".into();
        let diff = diff_inventories(&[], &[evil]);
        assert!(!diff.added[0].contains('\u{202e}'), "{:?}", diff.added);
    }

    #[test]
    fn duplicates_location_sysfs_normalize_and_empty_skip() {
        // Two identical keyboards on different ports: not flagged.
        let mut k1 = dev("usb:1", "Keyboard");
        let mut k2 = dev("usb:2", "Keyboard");
        k2.location = "Port 2".into();
        assert!(find_duplicates(&[k1.clone(), k2.clone()]).is_empty());
        // Same location+sysfs (normalized): flagged.
        k2.location = " port  1 ".into();
        k2.sysfs_path = Some("/sys/usb:1/".into());
        k1.name = " KEYBOARD ".into();
        k1.bus = "USB".into();
        let groups = find_duplicates(&[k1, k2]);
        assert!(
            groups.iter().any(|g| g.reason.contains("named")),
            "{groups:?}"
        );
        // Empty name/bus carry no identity.
        let mut e1 = dev("usb:3", "");
        let mut e2 = dev("usb:4", "  ");
        e1.sysfs_path = None;
        e2.sysfs_path = None;
        assert!(find_duplicates(&[e1, e2]).is_empty());
        let mut e1 = dev("usb:5", "Keyboard");
        let mut e2 = dev("usb:6", "Keyboard");
        e1.bus = String::new();
        e2.bus = " ".into();
        e1.sysfs_path = None;
        e2.sysfs_path = None;
        assert!(find_duplicates(&[e1, e2]).is_empty());
    }

    #[test]
    fn stale_driver_candidates_and_duplicate_poison() {
        let today = parse_driver_date("2026-12-18").unwrap();
        // Unparseable first key, parseable second: still judged.
        let mut d = dev("pci:1", "NIC");
        d.properties = vec![
            ("Driver date".into(), "not-a-date".into()),
            ("driver_date".into(), "2020-01-01".into()),
        ];
        assert_eq!(stale_drivers(&[d.clone()], today, 730).len(), 1);
        // Duplicate key poisons even when identical.
        d.properties = vec![
            ("Driver date".into(), "2020-01-01".into()),
            ("Driver date".into(), "2020-01-01".into()),
        ];
        assert!(stale_drivers(&[d.clone()], today, 730).is_empty());
        // Two parseable candidates disagreeing poison.
        d.properties = vec![
            ("Driver date".into(), "2020-01-01".into()),
            ("driver_date".into(), "2021-01-01".into()),
        ];
        assert!(stale_drivers(&[d], today, 730).is_empty());
    }

    #[test]
    fn version_suffix_ordering_and_caps() {
        assert_eq!(
            compare_driver_versions("1.0a", "1.0.1"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_driver_versions("1.0.1", "1.0a"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.0a", "1.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.0a", "1.0b"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_driver_versions("1.0a", "1.0.0"),
            Some(Ordering::Greater)
        );
        // Caps: oversized input/component/suffix are not versions.
        assert_eq!(compare_driver_versions(&"1".repeat(200), "1.0"), None);
        assert_eq!(
            compare_driver_versions(&format!("1.{}", "2".repeat(40)), "1.0"),
            None
        );
        assert_eq!(
            compare_driver_versions(&format!("1.0{}", "a".repeat(20)), "1.0"),
            None
        );
    }

    #[test]
    fn export_caps_redaction_and_confirmation() {
        // win: instance serial redacted from id and name.
        let mut w = dev("win:USB\\VID_05AC\\SECRET123", "SECRET123");
        w.location = "Port SECRET123".into();
        let csv = export_inventory_csv(&[w.clone()]);
        assert!(!csv.contains("SECRET123"), "{csv}");
        assert!(csv.contains("win:USB\\VID_05AC\\[redacted]"), "{csv}");
        let json = export_inventory_json(&[w]);
        assert!(!json.contains("SECRET123"), "{json}");
        // Field cap with truncation marker (CSV + JSON).
        let long = dev("usb:1", &"x".repeat(600));
        let csv = export_inventory_csv(&[long.clone()]);
        assert!(csv.contains("[truncated]"), "{csv}");
        assert!(!csv.contains(&"x".repeat(600)));
        let json = export_inventory_json(&[long]);
        assert!(json.contains("[truncated]"), "{json}");
        // Row cap with truncation marker.
        let many: Vec<Device> = (0..EXPORT_MAX_ROWS + 3)
            .map(|i| dev(&format!("usb:{i}"), "Keyboard"))
            .collect();
        let csv = export_inventory_csv(&many);
        assert!(csv.contains("# truncated: omitted 3 rows"), "csv tail");
        assert_eq!(csv.lines().count(), EXPORT_MAX_ROWS + 2);
        let json = export_inventory_json(&many);
        assert!(
            json.contains("\"truncated\": true, \"omitted\": 3"),
            "json tail"
        );
        // Consequential remediation plans require confirmation.
        for code in [28, 29, 44, 48, 52] {
            assert!(
                problem_code(code).unwrap().confirmation_required,
                "code {code}"
            );
        }
    }
}

#[cfg(test)]
mod devmgr4_tests {
    use super::*;
    fn dev(id: &str, name: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Usb,
            status: Status::Working,
            manufacturer: None,
            driver: None,
            bus: "usb".into(),
            location: "Port secret123".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }
    #[test]
    fn redaction_survives_format_chars_case_and_trailing_slash() {
        let d = dev("win:USB\\VID\\SECRET123\\", "SECRET\u{200b}123");
        let csv = export_inventory_csv(&[d.clone()]);
        assert!(!csv.contains("SECRET123"), "{csv}");
        assert!(!csv.to_ascii_lowercase().contains("secret123"), "{csv}");
        let json = export_inventory_json(&[d]);
        assert!(!json.to_ascii_lowercase().contains("secret123"), "{json}");
        assert_eq!(
            redact_win_field("win:A\\B\\A1B", "Port A1B here"),
            "Port [redacted] here"
        );
    }
    #[test]
    fn duplicate_ids_are_exact() {
        let groups = find_duplicates(&[dev("pci:ABC", "x"), dev("pci:abc", "y")]);
        assert!(
            groups.iter().all(|g| !g.reason.contains("enumerated")),
            "{groups:?}"
        );
    }
}

#[cfg(test)]
mod devmgr6_tests {
    use super::*;
    fn dev(id: &str, name: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "pci".into(),
            location: "slot SECRET123".into(),
            sysfs_path: Some("/sys/SECRET123".into()),
            properties: vec![("Serial".into(), "SECRET123".into())],
        }
    }
    #[test]
    fn export_redacts_before_truncation_and_json_has_location() {
        let serial = "S".repeat(100);
        let mut d = dev(
            &format!("win:PCI\\VID_1\\{serial}"),
            &format!("{}{serial}", "x".repeat(450)),
        );
        d.properties.clear();
        d.location = "slot".into();
        d.sysfs_path = None;
        let csv = export_inventory_csv(&[d.clone()]);
        assert!(!csv.contains(&"S".repeat(20)), "{csv}");
        let json = export_inventory_json(&[d]);
        assert!(json.contains("\"location\""), "{json}");
        assert!(!json.contains("SECRET123"), "{json}");
    }
    #[test]
    fn redact_edges() {
        // Serial in an earlier segment too.
        let out = redact_win_field(
            "win:SECRET123\\VID\\SECRET123",
            "win:SECRET123\\VID\\SECRET123",
        );
        assert!(!out.contains("SECRET123"), "{out}");
        // Non-ASCII serial exact + partial.
        assert_eq!(
            redact_win_field("win:PCI\\éééé", "name éééé x"),
            "name [redacted] x"
        );
        // Full plus truncated partial copy.
        let out = redact_win_field("win:PCI\\SECRET123", "SECRET123 and SECRE");
        assert!(!out.contains("SECRE"), "{out}");
    }
    #[test]
    fn duplicate_reasons_redact_serials() {
        let a = dev("usb:1", "SECRET123");
        let mut b = dev("usb:2", "SECRET123");
        b.sysfs_path = a.sysfs_path.clone();
        let groups = find_duplicates(&[a, b]);
        assert!(!groups.is_empty());
        for g in &groups {
            assert!(!g.reason.contains("SECRET123"), "{}", g.reason);
        }
    }
}

#[cfg(test)]
mod depth_audit_tests {
    use super::*;

    fn dev(id: &str, name: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Usb,
            status: Status::Working,
            manufacturer: None,
            driver: None,
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }

    #[test]
    fn redactor_needle_set_is_capped_and_fails_closed() {
        // One mega-value: bounded construction, whole-field refusal
        // instead of a trie proportional to the value.
        let mega = "A".repeat(300_000);
        let r = FieldRedactor::from_values(std::iter::once(mega.as_str()));
        assert_eq!(r.redact("ordinary field"), "[redacted]");
        // Many distinct values past the pattern-char cap likewise.
        let many: Vec<String> = (0..30_000).map(|i| format!("SERIAL{i:08}XYZ")).collect();
        let r = FieldRedactor::from_values(many.iter().map(|v| v.as_str()));
        assert_eq!(r.redact("ordinary field"), "[redacted]");
        // A normal set still redacts only the needle.
        let r = FieldRedactor::from_values(std::iter::once("SECRET123"));
        assert_eq!(r.redact("hub SECRET123 here"), "hub [redacted] here");
    }

    #[test]
    fn redact_unbounded_field_fails_closed() {
        let r = FieldRedactor::from_values(std::iter::once("SECRET123"));
        assert_eq!(r.redact(&"x".repeat(9_000)), "[redacted]");
        assert_eq!(r.redact_id(&"x".repeat(9_000)), "[redacted]");
        assert_eq!(redact_secret_shapes(&"x".repeat(9_000)), "[redacted]");
        // Known-prefix token still masked without a lowercase copy.
        assert_eq!(
            redact_secret_shapes("tok GHP_abcdefghijklmnop end"),
            "tok [redacted] end"
        );
    }

    #[test]
    fn exact_partial_redaction_still_works_for_long_segment() {
        // Long un-foldable segment: boundary partials at either
        // end redact, unrelated short fields pass through.
        let seg = "漢".repeat(4_000);
        let r = FieldRedactor::from_values(std::iter::once(seg.as_str()));
        assert_eq!(r.redact("plain field"), "plain field");
        let tail_partial = format!("name {}", "漢".repeat(10));
        assert_eq!(r.redact(&tail_partial), "name [redacted]");
        let head_partial = format!("{} name", "漢".repeat(10));
        assert_eq!(r.redact(&head_partial), "[redacted] name");
    }

    #[test]
    fn diff_mega_ids_group_without_cloning_or_leaking() {
        let id = format!("usb:{}", "x".repeat(5_000));
        let before = vec![dev(&id, "Hub")];
        let after = vec![dev(&id, "Hub renamed")];
        let diff = diff_inventories(&before, &after);
        assert_eq!(diff.changed.len(), 1, "{diff:?}");
        assert!(diff.changed[0].id.chars().count() <= 256);
        assert_eq!(diff_inventories(&before, &before).unchanged, 1);
    }
}

#[cfg(test)]
mod reapply_tests {
    use super::*;

    #[test]
    fn secret_shapes_jwt_assignments_and_long_mixed_24() {
        // JWT masked whole.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123";
        let out = redact_secret_shapes(&format!("auth {jwt} end"));
        assert!(!out.contains("eyJ"), "{out}");
        assert!(!out.contains("signaturepart"), "{out}");
        // Assignments mask the value whatever its shape/length.
        for (input, leaked) in [
            ("password=hunter2", "hunter2"),
            ("password: hunter2", "hunter2"),
            ("\"password\": \"hunter2\"", "hunter2"),
            ("token = abc123", "abc123"),
            ("secret: xyz-789", "xyz-789"),
            ("api_key=keyvalue1", "keyvalue1"),
            ("access_token=tokvalue1", "tokvalue1"),
            ("pin=1234", "1234"),
            ("Authorization: Bearer bearervalue1", "bearervalue1"),
            ("Bearer bearervalue2", "bearervalue2"),
        ] {
            let out = redact_secret_shapes(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
        // Ordinary prose mentioning the words is not an assignment.
        assert_eq!(
            redact_secret_shapes("token count is secret"),
            "token count is secret"
        );
        // Long mixed token at 24 chars (was 40).
        let tok = "AbC123dEf456GhI789jKl012";
        assert_eq!(tok.len(), 24);
        let out = redact_secret_shapes(&format!("note {tok} end"));
        assert!(!out.contains(tok), "{out}");
    }

    #[test]
    fn auth_schemes_bearer_assignment_and_escaped_quotes() {
        for (input, leaked) in [
            // Basic credential after the scheme word.
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization=Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            // Digest params past the first token.
            (
                "Authorization: Digest username=\"u\", response=\"respsecret\"",
                "respsecret",
            ),
            // Unknown scheme: first token may be the credential.
            ("Authorization: abcsecret trailing", "abcsecret"),
            // bearer= / bearer: assignment spellings.
            ("bearer=tokvalue9", "tokvalue9"),
            ("bearer: tokvalue9", "tokvalue9"),
            ("bearer = tokvalue9", "tokvalue9"),
            // Escaped quote does not end the quoted value.
            ("password=\"a\\\"bsecret\" tail", "bsecret"),
            ("password='a\\'bsecret' tail", "bsecret"),
            // Escaped space stays inside an unquoted value.
            ("password=a\\ bsecret tail", "bsecret"),
        ] {
            let out = redact_secret_shapes(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
        // Scheme word stays visible, trailing prose preserved.
        assert_eq!(
            redact_secret_shapes("Authorization: Basic dXNlcjpwYXNz end"),
            "Authorization: Basic [redacted] end"
        );
        assert_eq!(
            redact_secret_shapes("Authorization: Bearer bearervalue1 end"),
            "Authorization: Bearer [redacted] end"
        );
    }

    #[test]
    fn short_needle_redacts_embedded_anywhere() {
        for needle in ["A1", "X9Z", "7"] {
            let r = FieldRedactor::from_values(std::iter::once(needle));
            let field = format!("pre{needle}post");
            let out = r.redact(&field);
            assert!(!out.contains(needle), "{needle} in {field} -> {out}");
        }
        // Respelled short serial embedded too.
        let r = FieldRedactor::from_values(std::iter::once("A-1"));
        assert!(!r.redact("XA1Y").contains("A1"));
    }

    #[test]
    fn win_id_forward_slash_split_and_fragments() {
        // Forward-slash respelling: serial is the last segment.
        assert_eq!(
            win_serial_segment("win:USB/VID_1/SECRET123"),
            Some("SECRET123")
        );
        let out = redact_win_field("win:USB/VID_1/SECRET123", "win:USB/VID_1/SECRET123");
        assert_eq!(out, "win:USB/VID_1/[redacted]");
        let out = redact_win_field("win:USB/VID_1/SECRET123", "hub SECRET123 here");
        assert!(!out.contains("SECRET123"), "{out}");
        // >=8-char prefix/suffix fragments in the middle redact.
        let r = FieldRedactor::from_values(std::iter::once("SECRET123456"));
        assert!(!r.redact("hub SECRET12 here").contains("SECRET12"));
        assert!(!r.redact("hub ET123456 here").contains("ET123456"));
        // 3-char truncation fragments at either boundary redact.
        assert!(!r.redact("hub SEC").contains("SEC"));
        assert!(!r.redact("456 hub").contains("456"));
        // Split respelling still folds.
        assert!(!r.redact("hub SEC RET-123 456 here").contains("RET"));
    }
}

#[cfg(test)]
mod devmgr0707_tests {
    use super::*;

    fn dev(id: &str, name: String) -> Device {
        Device {
            id: id.into(),
            name,
            category: Category::Network,
            status: Status::Working,
            manufacturer: None,
            driver: None,
            bus: "pci".into(),
            location: "slot 1".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }

    #[test]
    fn devmgr0707_driver_date_mega_separators_refused() {
        assert_eq!(parse_driver_date(&"-".repeat(100_000)), None);
        assert_eq!(parse_driver_date(&"/".repeat(100_000)), None);
        assert!(parse_driver_date("2024-02-29").is_some());
    }

    #[test]
    fn devmgr0707_secret_assignment_nested_and_suffixed_keys_still_mask() {
        // Nested assignment inside a masked value, suffixed keys,
        // and a bearer scheme nested in a suffixed key: the
        // linear-scan rewrite must not unmask any of them.
        for field in [
            "password=password=hunter2secret",
            "token_token_token=abc123secret",
            "token_bearer abc123secret",
            "password=foo;token=bar123secret",
            "authorization: Bearer abc123secret",
        ] {
            let out = redact_secret_shapes(field);
            assert!(!out.contains("hunter2secret"), "{field} -> {out}");
            assert!(!out.contains("abc123secret"), "{field} -> {out}");
            assert!(!out.contains("bar123secret"), "{field} -> {out}");
        }
        // Long suffix run with no separator is not an assignment.
        let field = "token_".repeat(1_000);
        assert_eq!(redact_secret_shapes(&field), field);
    }

    #[test]
    fn devmgr0707_exact_needle_boundary_partials() {
        let r = FieldRedactor::from_values(std::iter::once("!!!!????"));
        assert_eq!(r.redact("xx!!!!"), "xx[redacted]");
        assert_eq!(r.redact("????yy"), "[redacted]yy");
        assert_eq!(r.redact("xx!!yy"), "xx!!yy");
    }

    #[test]
    fn devmgr0707_contains_full_needle_ignores_partials() {
        let r = FieldRedactor::from_values(std::iter::once("SECRET123456"));
        assert!(r.contains_full_needle("hub SECRET-123456 here"));
        assert!(!r.contains_full_needle("hub SECRET12 here"));
        assert!(!r.contains_full_needle("Serial Number"));
    }

    #[test]
    fn remy_2549_numbered_credential_keys_mask() {
        // Numbered / plural forms judge as their base key,
        // matching the services judgement in this bundle.
        for field in [
            "password2=bar123secret",
            "token2=bar123secret",
            "api_key2=bar123secret",
            "note, password2=bar123secret",
            "password2 = bar123secret",
            "passwords=bar123secret",
            "tokens2=bar123secret",
            "pin2=bar123secret",
            // Digit+qualifier tails judge as their base.
            "password2fa=bar123secret",
            "token2fa=bar123secret",
            "pin2fa=bar123secret",
            "password2factor=bar123secret",
            "note, token2fa = bar123secret",
            // Qualifier followed by a qualifier run, and
            // mfa/otp/totp kin -- matching services.
            "password2fa_value=bar123secret",
            "password2fa-code=bar123secret",
            "password2fa2=bar123secret",
            "password2mfa=bar123secret",
            "token2otp=bar123secret",
            "pin2totp=bar123secret",
            // Separator qualifier runs and passkey kin --
            // matching services.
            "password2fa.value=bar123secret",
            "password2fa/value=bar123secret",
            "password2fa/bar123secret",
            "password2passkey=bar123secret",
            "token2passkey=bar123secret",
            // Every separator, empty segments, the
            // dot-value form, and qualifier kin beyond
            // the finite list -- matching services.
            "password2fa\\value=bar123secret",
            "password2fa|value=bar123secret",
            "password2fa+value=bar123secret",
            "password2fa~value=bar123secret",
            "password2fa..value=bar123secret",
            "password2fa./value=bar123secret",
            "password2fa.bar123secret",
            "password2fa.value/bar123secret",
            "password2securitykey=bar123secret",
            "password2code=bar123secret",
            "password2secret=bar123secret",
            "password2key=bar123secret",
            "password2auth=bar123secret",
            "password2credential=bar123secret",
            "password2webauthn=bar123secret",
            "password2fido=bar123secret",
            "token2authenticator=bar123secret",
            // Plain dotted/slash qualifier runs.
            "password.value=bar123secret",
            "token.value=bar123secret",
            "password/hash=bar123secret",
            "password/bar123secret",
            "token.hash=bar123secret",
            // Any-separator qualifier runs, plain and
            // digit-tail -- matching services.
            "password2fa;value=bar123secret",
            "password2fa,value=bar123secret",
            "password2fa&value=bar123secret",
            "password2fa?value=bar123secret",
            "password2fa$value=bar123secret",
            "password2fa%value=bar123secret",
            "password2fa!value=bar123secret",
            "password;value=bar123secret",
            "password,value=bar123secret",
            "password&value=bar123secret",
            "token?value=bar123secret",
            // Credential tails beyond the old finite
            // list -- matching services.
            "password2cookie=bar123secret",
            "password2session=bar123secret",
            "password2cert=bar123secret",
            "password2signature=bar123secret",
            "password2nonce=bar123secret",
            "password2csrf=bar123secret",
            "password2jwt=bar123secret",
            "password2sid=bar123secret",
            "password2passphrase=bar123secret",
            "password2opaque=bar123secret",
            "password2seed=bar123secret",
            "token2mnemonic=bar123secret",
            // Dot-value generative labels mask like
            // `password.value`.
            "password.data",
            "token.data",
            "password.content",
            "token.text",
            "password.payload",
            // Bracket/angle/unicode separators and
            // separator-then-space assignment, plain and
            // digit-tail -- matching services.
            "password[value]=bar123secret",
            "password2fa[value]=bar123secret",
            "password(value)=bar123secret",
            "password{value}=bar123secret",
            "password<value>=bar123secret",
            "password；value=bar123secret",
            "password2fa；value=bar123secret",
            "password｜value=bar123secret",
            "password／value=bar123secret",
            "password．value=bar123secret",
            "password; =bar123secret",
            "password2fa; =bar123secret",
            // Authorization/pass/foreign-password tails
            // services judges by segment/suffix.
            "password2authorization=bar123secret",
            "password2authorizations=bar123secret",
            "password2pass=bar123secret",
            "password2passwort=bar123secret",
            "password2wachtwoord=bar123secret",
            "password2motdepasse=bar123secret",
        ] {
            let out = redact_secret_shapes(field);
            assert!(!out.contains("bar123secret"), "{field} -> {out}");
        }
        // Dot-value forms actually mask the value
        // segment, not merely lack the sentinel.
        for field in ["password.data", "token.data", "password.content"] {
            let out = redact_secret_shapes(field);
            assert!(out.contains("[redacted]"), "{field} -> {out}");
            assert!(!out.contains("data"), "{field} -> {out}");
            assert!(!out.contains("content"), "{field} -> {out}");
        }
        // Benign neighbours whose continuation is a
        // different word stand.
        for field in [
            "secretary=banana",
            "tokenize=banana",
            "passwordless=banana",
            "pinboard=banana",
            "token2fast=banana",
            "password2fast=banana",
            "token2factorial=banana",
            "token2monkey=banana",
            "token2keyboard=banana",
            "token2authorship=banana",
            "password.example.com/guide",
            "password.example.com",
            "token.example.org/guide",
        ] {
            assert_eq!(redact_secret_shapes(field), field);
        }
    }

    #[test]
    fn devmgr0707_duplicate_reason_serial_straddling_normalize_cap() {
        let serial = "S".repeat(300);
        let name = format!("{}{}{}", "x".repeat(240), serial, "y".repeat(400));
        let mut a = dev("pci:1", name.clone());
        a.properties = vec![("Serial".into(), serial)];
        let b = dev("pci:2", name);
        let groups = find_duplicates(&[a, b]);
        assert!(!groups.is_empty());
        for g in &groups {
            assert!(!g.reason.contains("SSSS"), "{}", g.reason);
        }
    }
}
