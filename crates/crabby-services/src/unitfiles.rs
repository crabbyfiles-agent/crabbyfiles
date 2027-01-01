//! Offline systemd unit-file enumeration: when `systemctl` cannot
//! talk to a running systemd (container, rescue shell, offline root),
//! services are still discoverable from the unit files on disk.
//! State is honestly `Unknown` from files alone; the only runtime
//! evidence used is a unique `/proc` cmdline match against the
//! unit's `ExecStart` binary, labelled `proc-match` so nobody
//! mistakes it for systemd-reported state.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::bundle::{redact_display_capped, sanitize_text};
use crate::{Backend, Service, ServiceDetail, ServiceState, Startup};

pub(crate) const MAX_UNIT_FILE_BYTES: u64 = 256 * 1024;
const MAX_UNITS: usize = 4096;
const MAX_DEPS: usize = 256;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct UnitFile {
    pub id: String,
    pub path: String,
    pub description: String,
    pub exec_start: String,
    pub user: String,
    pub service_type: String,
    pub restart: String,
    /// [Install] WantedBy= targets (`.wants` enablement owners).
    pub wanted_by: Vec<String>,
    /// [Install] RequiredBy= targets (`.requires` enablement
    /// owners), kept apart from `wanted_by`: a `.wants` link
    /// under a RequiredBy-only owner (or vice versa) is not
    /// the enablement the unit declares.
    pub required_by: Vec<String>,
    pub requires: Vec<String>,
    /// [Unit] Requisite= / BindsTo=, kept apart from `requires`:
    /// an empty assignment resets only its own directive in
    /// systemd, so one shared slot let `BindsTo=` wipe a base
    /// unit's `Requires=` (and vice versa) across drop-ins.
    pub requisite: Vec<String>,
    pub binds_to: Vec<String>,
    pub wants: Vec<String>,
    pub after: Vec<String>,
    pub before: Vec<String>,
    pub conflicts: Vec<String>,
    pub masked: bool,
    pub has_install: bool,
    pub enabled_link: bool,
    /// [Socket] ListenStream/ListenDatagram/ListenSequentialPacket
    /// values, prefixed with their directive (`stream:/run/x.sock`).
    pub socket_listen: Vec<String>,
    pub socket_accept: Option<bool>,
    /// Unit a socket/timer/path triggers (`Service=`/`Unit=`), or
    /// the same-stem `.service` systemd would use by default.
    pub triggered_unit: String,
    pub timer_on_calendar: Vec<String>,
    /// Monotonic timer directives: (directive, timespan text).
    pub timer_monotonic: Vec<(String, String)>,
    pub timer_persistent: bool,
    /// [Path] triggers: (directive, path).
    pub path_triggers: Vec<(String, String)>,
    pub also: Vec<String>,
    /// [Install] Alias= names this unit can be enabled as.
    pub aliases: Vec<String>,
    /// Parse/enumeration was incomplete: a cap dropped entries,
    /// a drop-in was unreadable, the text was oversized, or a
    /// directive value was refused. Consumers (graph, proc
    /// evidence) must not present this unit as fully known.
    pub incomplete: bool,
    /// Custom argv[0] from `ExecStart=@/path/binary argv0 …`;
    /// empty when argv[0] is the binary path itself.
    pub exec_argv0: String,
    /// Every ExecStart binary (oneshot units may have several);
    /// proc-evidence ownership counts all of them, not just the
    /// last one kept in `exec_start` for display.
    pub exec_binaries: Vec<String>,
}

/// Debug is a display boundary too: free-form fields are pub and
/// parser-stored listen/calendar/path values can carry a
/// credential shape, so they are redacted (and capped) here
/// rather than printed verbatim into logs/panics.
impl std::fmt::Debug for UnitFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn red(v: &str) -> String {
            redact_display_capped(v, 256, false)
        }
        fn red_list(v: &[String]) -> Vec<String> {
            v.iter().take(64).map(|x| red(x)).collect()
        }
        fn red_pairs(v: &[(String, String)]) -> Vec<(String, String)> {
            v.iter().take(64).map(|(k, x)| (red(k), red(x))).collect()
        }
        f.debug_struct("UnitFile")
            .field("id", &red(&self.id))
            .field("path", &red(&self.path))
            .field("description", &red(&self.description))
            .field(
                "exec_start",
                &redact_display_capped(&self.exec_start, 256, true),
            )
            .field("user", &red(&self.user))
            .field("service_type", &red(&self.service_type))
            .field("restart", &red(&self.restart))
            .field("wanted_by", &red_list(&self.wanted_by))
            .field("required_by", &red_list(&self.required_by))
            .field("requires", &red_list(&self.requires))
            .field("requisite", &red_list(&self.requisite))
            .field("binds_to", &red_list(&self.binds_to))
            .field("wants", &red_list(&self.wants))
            .field("after", &red_list(&self.after))
            .field("before", &red_list(&self.before))
            .field("conflicts", &red_list(&self.conflicts))
            .field("masked", &self.masked)
            .field("has_install", &self.has_install)
            .field("enabled_link", &self.enabled_link)
            .field("socket_listen", &red_list(&self.socket_listen))
            .field("socket_accept", &self.socket_accept)
            .field(
                "triggered_unit",
                &if crate::units::parse_unit_name(&self.triggered_unit)
                    .is_ok_and(|n| n.kind == crate::units::UnitKind::Service && !n.is_template)
                {
                    red(&self.triggered_unit)
                } else if self.triggered_unit.is_empty() {
                    String::new()
                } else {
                    "[redacted]".to_string()
                },
            )
            .field("timer_on_calendar", &red_list(&self.timer_on_calendar))
            .field("timer_monotonic", &red_pairs(&self.timer_monotonic))
            .field("timer_persistent", &self.timer_persistent)
            .field("path_triggers", &red_pairs(&self.path_triggers))
            .field("also", &red_list(&self.also))
            .field("aliases", &red_list(&self.aliases))
            .field("incomplete", &self.incomplete)
            .field("exec_argv0", &red(&self.exec_argv0))
            .field("exec_binaries", &red_list(&self.exec_binaries))
            .finish()
    }
}

impl UnitFile {
    pub fn kind(&self) -> crate::units::UnitKind {
        crate::units::parse_unit_name(&self.id)
            .map(|n| n.kind)
            .unwrap_or(crate::units::UnitKind::Unknown)
    }
    /// Human summary of what activates this unit, for socket/timer/
    /// path units; empty for plain services.
    pub fn activation_summary(&self) -> String {
        use crate::units::UnitKind;
        // Display boundary: fields are pub and parser values for
        // listen/calendar/path directives are free-form enough to
        // carry `token=…`; never join them verbatim into a summary.
        // Cap the joins first so a hand-built unit with a huge
        // list cannot make the summary allocate without bound.
        // A hand-built triggered_unit is not a proven unit name:
        // only a validated .service id may be spliced into the
        // summary (a bare secret there has no key for the
        // redactor to judge).
        let triggered = if crate::units::parse_unit_name(&self.triggered_unit)
            .is_ok_and(|n| n.kind == crate::units::UnitKind::Service && !n.is_template)
        {
            self.triggered_unit.as_str()
        } else {
            ""
        };
        // Truncate hand-built values before formatting them
        // into a probe string: formatting a megabyte value
        // whole, only for the redactor to cap its scan, is
        // the allocation the caps exist to stop. The window
        // keeps the redactor's scan-past-cap margin.
        fn probe_value(v: &str) -> String {
            v.chars().take(256 + 8192).collect()
        }
        let summary = match self.kind() {
            UnitKind::Socket => format!(
                "listens on {} -> {}",
                if self.socket_listen.is_empty() {
                    "nothing configured".to_string()
                } else {
                    self.socket_listen
                        .iter()
                        .take(64)
                        .map(|v| redact_display_capped(v, 256, false))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                triggered
            ),
            UnitKind::Timer => {
                let mut when: Vec<String> = self
                    .timer_on_calendar
                    .iter()
                    .take(64)
                    .map(|c| {
                        redact_display_capped(&format!("OnCalendar={}", probe_value(c)), 256, false)
                    })
                    .collect();
                when.extend(self.timer_monotonic.iter().take(64).map(|(k, v)| {
                    redact_display_capped(
                        &format!("{}={}", probe_value(k), probe_value(v)),
                        256,
                        false,
                    )
                }));
                format!(
                    "{} -> {}{}",
                    if when.is_empty() {
                        "no schedule configured".to_string()
                    } else {
                        when.join(", ")
                    },
                    triggered,
                    if self.timer_persistent {
                        " (persistent)"
                    } else {
                        ""
                    }
                )
            }
            UnitKind::Path => format!(
                "watches {} -> {}",
                if self.path_triggers.is_empty() {
                    "nothing configured".to_string()
                } else {
                    self.path_triggers
                        .iter()
                        .take(64)
                        .map(|(k, v)| {
                            redact_display_capped(
                                &format!("{}={}", probe_value(k), probe_value(v)),
                                256,
                                false,
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                triggered
            ),
            _ => String::new(),
        };
        if summary.is_empty() {
            summary
        } else {
            redact_display_capped(&summary, 512, false)
        }
    }
    pub fn startup(&self) -> Startup {
        if self.masked {
            Startup::Masked
        } else if self.enabled_link {
            Startup::Enabled
        } else if self.has_install
            && (!self.wanted_by.is_empty()
                || !self.required_by.is_empty()
                || !self.also.is_empty()
                || !self.aliases.is_empty())
        {
            // An [Install] section with no WantedBy/RequiredBy/Also/Alias
            // (or one reset to empty) cannot be enabled: static,
            // not disabled.
            Startup::Disabled
        } else {
            Startup::Static
        }
    }
    pub fn to_service(&self) -> Service {
        // Display boundary, as in activation_summary: a
        // hand-built UnitFile must not smuggle a spoofed id or a
        // credential-bearing description into a service row.
        let id = if crate::validate_service_id(&self.id).is_ok() {
            self.id.as_str()
        } else {
            ""
        };
        let mut s = Service::new(id, Backend::Systemd);
        s.description = redact_display_capped(&self.description, 300, true);
        s.state = if self.masked {
            ServiceState::Stopped
        } else {
            ServiceState::Unknown
        };
        s.startup = self.startup();
        s.load_state = if self.masked { "masked" } else { "unit-file" }.into();
        s.active_state = "unknown".into();
        s.sub_state = "offline".into();
        s
    }
    pub fn to_detail(&self) -> ServiceDetail {
        fn deps(list: &[String]) -> Vec<String> {
            let mut out: Vec<String> = Vec::new();
            for dep in list.iter().take(1024) {
                if out.len() >= MAX_DEPS {
                    break;
                }
                if crate::validate_service_id(dep).is_ok()
                    && dep.contains('.')
                    && !out.contains(dep)
                {
                    out.push(dep.clone());
                }
            }
            out
        }
        let path_ok = self.path.len() <= 4096
            && self.path.chars().count() <= 1024
            && !self
                .path
                .chars()
                .any(|c| c.is_control() || crate::bundle::is_format_char(c));
        ServiceDetail {
            id: if crate::validate_service_id(&self.id).is_ok() {
                self.id.clone()
            } else {
                String::new()
            },
            description: redact_display_capped(&self.description, 300, true),
            load_state: if self.masked { "masked" } else { "unit-file" }.into(),
            active_state: "unknown".into(),
            sub_state: "offline".into(),
            unit_file_state: self.startup().label().to_ascii_lowercase(),
            exec_start: redact_display_capped(&self.exec_start, 512, true),
            fragment_path: if path_ok {
                redact_display_capped(&self.path, 1024, false)
            } else {
                String::new()
            },
            user: clean_user(&self.user).unwrap_or_default(),
            requires: deps(&self.requires),
            requisite: deps(&self.requisite),
            binds_to: deps(&self.binds_to),
            wants: deps(&self.wants),
            after: deps(&self.after),
            before: deps(&self.before),
            conflicts: deps(&self.conflicts),
            ..Default::default()
        }
    }
}

/// `(names, incomplete)`: incomplete when the cap dropped a
/// valid name or a token was not a plausible unit id at all —
/// either way the parsed list is not the unit's whole list.
fn split_list(v: &str) -> (Vec<String>, bool) {
    // Dependency names must be plausible unit ids: `..`, `.`, `@`,
    // `:` alone passed the old character filter and entered the
    // graph as phantom dependencies. De-duplicated as well.
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    let mut incomplete = false;
    // ASCII space/tab are systemd's separators; an NBSP-joined
    // token is one invalid name and mints no dependencies.
    for s in v.split([' ', '\t']) {
        if s.is_empty() {
            continue;
        }
        if crate::validate_service_id(s).is_err() || !s.contains('.') {
            incomplete = true;
            continue;
        }
        if !seen.insert(s) {
            continue;
        }
        if out.len() >= MAX_DEPS {
            incomplete = true;
            break;
        }
        out.push(s.to_string());
    }
    (out, incomplete)
}

/// Shared glued-compound judgement for the short credential
/// keys: a segment ending in sid/pass/code/pw/jwt/sig/mfa/cert
/// (`mysid`, `dbpass`, `appcode`, `mypw`, `mySid`) is a
/// credential key even though the foundation has no suffix
/// rule for these and `secret_word`'s short-key rule only
/// matches segment prefixes. Percent-encoded key letters are
/// decoded first (`mys%69d` judges as `mysid`). Every surface
/// that can carry a key -- assignment, query, fragment, path,
/// flag, spaced, separator, tail-hold, planted-marker
/// neighbour, contains-secret -- judges through this one
/// rule, so a glued key cannot leak through the surface that
/// forgot it. Exact short keys are `secret_word`'s job; a
/// segment equal to the suffix is not glued.
/// Percent-decode `rounds` times (bounded): double-encoded
/// separators / key letters (`%252F`, `mys%2569d`) judge as
/// their decoded form, matching the single-encoded shapes.
pub fn decode_percent_rounds(s: &str, rounds: usize) -> String {
    // Rounds capped: callers judge double-encoding (2); an
    // unbounded round count on a hostile string is repeated
    // whole-string allocation for no judgement gain.
    let rounds = rounds.min(8);
    let mut cur = s.to_string();
    for _ in 0..rounds {
        if !cur.contains('%') {
            break;
        }
        let mut out = String::with_capacity(cur.len());
        let mut chars = cur.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '%' {
                let h: String = chars.by_ref().take(2).collect();
                if h.len() == 2 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    if let Ok(n) = u8::from_str_radix(&h, 16) {
                        out.push(n as char);
                        continue;
                    }
                }
                out.push('%');
                out.push_str(&h);
            } else {
                out.push(c);
            }
        }
        if out == cur {
            break;
        }
        cur = out;
    }
    cur
}

/// Final label of a dotted host/unit run (`com`,
/// `service`, a two-letter country label): the
/// host guard every sink shares, so a dotted
/// identity cannot stand in one judgement while
/// judging as a config key in another. The list
/// is finite, so a credential-label host on an
/// unlisted final label
/// (`password.example.technology/guide`)
/// over-redacts in the segment/separated
/// judgements, exactly like the flagged
/// `password.example.com/guide` conflict there:
/// confirmed as intended fail-closed, since a
/// credential segment plus a path is not a host
/// in those judgements, while glued/slash and
/// the display host guard stand.
fn host_final_label(last: &str) -> bool {
    (last.len() == 2 && last.bytes().all(|b| b.is_ascii_alphabetic()))
        || matches!(
            last,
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
                | "aero"
                | "asia"
                | "cat"
                | "coop"
                | "jobs"
                | "mobi"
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
                | "vip"
                | "work"
                | "life"
                | "world"
                | "today"
                | "company"
                | "network"
                | "systems"
                | "solutions"
                | "service"
                | "socket"
                | "timer"
                | "mount"
                | "automount"
                | "target"
                | "path"
                | "slice"
                | "scope"
                | "device"
                | "swap"
        )
}

/// Whether a dotted run's authority is host-shaped:
/// the final label of the host part alone, with
/// scheme, userinfo, port, and path stripped
/// (`https://example.com:8080/path` and
/// `example.com:8080/path` are hosts, not config
/// keys whose joined segments happen to begin
/// with a placeholder word). Shared by the
/// synthetic-marker host guards so a port cannot
/// expire the guard in one sink while it stands
/// in another.
pub(crate) fn authority_host_shaped(run: &str) -> bool {
    if !run.contains('.') {
        return false;
    }
    let after_scheme = run.split_once("://").map_or(run, |(_, rest)| rest);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, rest)| rest);
    let host_part = host_port.split(':').next().unwrap_or(host_port);
    host_part.rsplit('.').next().is_some_and(host_final_label)
}

/// Filler alone: a single repeated character
/// (`s`x5000 in an audit field, an `x` run, a
/// splice flood with no head in it) carries no
/// credential head in any sink, however long it
/// is. Judging it through every sink's full scan
/// made each audit-field redaction of a filler
/// token cost tens of milliseconds; the category
/// check is one linear pass with early exit on
/// the second distinct byte.
fn filler_only(k: &str) -> bool {
    let bytes = k.as_bytes();
    bytes.len() >= 2 && bytes.iter().all(|&b| b == bytes[0])
}

pub fn glued_secret_key(k: &str) -> bool {
    if filler_only(k) {
        return false;
    }
    // Memoised like the segment judgement: the
    // display pipeline judges the same flood token
    // in every stage, and the table scans per
    // stage were the flood timing trap. Long keys
    // clear at 512 entries so the cache cannot
    // hold 4096 flood keys.
    if k.len() > 8192 {
        return glued_secret_key_uncached(k);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| cache.borrow().get(k).copied()) {
        return verdict;
    }
    let verdict = glued_secret_key_uncached(k);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= if k.len() > 512 { 512 } else { 4096 } {
            cache.clear();
        }
        cache.insert(k.to_string(), verdict);
    });
    verdict
}

fn glued_secret_key_uncached(k: &str) -> bool {
    if decoded_structural_pair_stands(k) {
        return false;
    }
    // Symbol repeat-pair marker (`!!flurpx`,
    // `%%flurpx`): the same weak synthetic marker
    // segment/separated judge, so glued/slash and
    // the spaced display form cannot wave through
    // what assignment/colon display redacts.
    if symbol_repeat_pair_marker(k) {
        return true;
    }
    if pattern_credential_key(k, true) {
        return true;
    }
    // Folded spelling: a homoglyph/small-cap splice
    // (`m\u{0443}sid`, `mys\u{026a}d`) judges as its
    // ASCII form, like every other key judgement.
    let norm = fold_key_accents(&decode_percent_rounds(k, 2));
    let lower = norm.trim_start_matches('-').to_ascii_lowercase();
    // The synthetic-marker shape judges in its
    // separated spelling too (`xyz_unknown_x`), not
    // only glued (`xyzunknownx`): the joined
    // segments are the same marker compound. A
    // dotted host keeps its guard
    // (`unknown.example.com/guide` stands).
    let joined: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let host_shaped = authority_host_shaped(&lower);
    if !host_shaped && synthetic_marker_key(&joined) {
        return true;
    }
    // Dotted host labels keep their guard under a
    // long ordinary tail (`passwordExample.com`
    // stands glued/slash/display, as the flagged
    // segment/separated over-redaction stands):
    // only the authority labels are guarded, a
    // path segment behind the host judges on its
    // own spelling (`example.com/passwordabc`).
    let authority_end = if host_shaped {
        let after_scheme = lower
            .split_once("://")
            .map_or(lower.as_str(), |(_, rest)| rest);
        let scheme_len = lower.len() - after_scheme.len();
        scheme_len
            + after_scheme
                .find(['/', '?', '#'])
                .unwrap_or(after_scheme.len())
    } else {
        0
    };
    let bytes = lower.as_bytes();
    let mut segments: Vec<(usize, &str)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        segments.push((start, &lower[start..i]));
    }
    segments.iter().any(|&(start, seg)| {
        let host_label = host_shaped && start < authority_end;
        ["sid", "pass", "code", "pw", "jwt", "sig", "mfa", "cert"]
                .iter()
                .any(|w| seg.len() > w.len() && seg.ends_with(w))
                // A head carrying a generative tail, a
                // prefixed head, or a synthetic-marker
                // segment judges here exactly as in
                // the segment/separated sinks
                // (`loginx`, `wireguardx`,
                // `xyzunknownx`, and their padded
                // forms), or the glued sink waves
                // through what display redacts.
                // Benign neighbours (`linux`,
                // `firefox`, `secretary`, `author`,
                // `theme`/`dark`) carry no such tail
                // and stand.
            || synthetic_marker_key(seg)
            || prefixed_credential_head_inner(seg, !host_label)
            || head_tailed_key_inner(seg, !host_label)
    })
}

/// Pair compounds whose halves are benign alone
/// (`magic_link`, `signed_url`, `de_passe`): a link that
/// logs you in, carries its own signature, or names the
/// password in another language is a credential. Shared
/// by segment judgement and the dotted host guard, which
/// derives its pair heads/tails from this table itself
/// so a pair half cannot expire in one judgement while
/// judging in the other.
const PAIR_COMPOUNDS: &[(&str, &str)] = &[
    ("magic", "link"),
    ("magic", "url"),
    ("signed", "url"),
    ("signed", "link"),
    ("presigned", "url"),
    ("presigned", "link"),
    ("login", "link"),
    ("login", "url"),
    ("signin", "link"),
    ("signin", "url"),
    ("passwordless", "link"),
    ("passwordless", "url"),
    ("reset", "link"),
    ("reset", "url"),
    ("seed", "phrase"),
    ("mnemonic", "phrase"),
    ("recovery", "phrase"),
    ("recovery", "key"),
    ("backup", "key"),
    ("backup", "phrase"),
    ("database", "url"),
    ("redis", "url"),
    ("connection", "string"),
    ("de", "passe"),
    ("security", "answer"),
    ("authentication", "info"),
    ("www", "authenticate"),
    ("proxy", "authenticate"),
    ("trust", "store"),
];

/// Benign words whose spelling contains a credential
/// word (`secretary`, `author`, `keyboard`, `monkey`,
/// `tokenize`, `pinboard`, `passwordless`): the exact
/// word, a padded form, and a host label spelled with
/// it stand, but a benign occurrence carrying any
/// other content unit is a credential compound in
/// every spelling (glued, camel, separated, dotted,
/// mega-padded), not only beside a listed value tail.
pub(crate) fn benign_compound_word(seg: &str) -> bool {
    BENIGN_COMPOUND_WORDS.contains(&seg)
}

const BENIGN_COMPOUND_WORDS: &[&str] = &[
    "monkey",
    "donkey",
    "turkey",
    "hockey",
    "jockey",
    "lowkey",
    "highkey",
    "turnkey",
    "hotkey",
    "keyboard",
    "keynote",
    "author",
    "passwordless",
    "secretary",
    "secretarial",
    "tokenize",
    "tokenized",
    "pinboard",
    // Ordinary words containing a foundation head
    // (`mac` in `macintosh`/`almanac`/`stomach`,
    // `random` in `randomly`, `vault` in `vaulted`,
    // `salt` in `salty`, `pepper` in `peppery`,
    // `hash` in `hashbrown`, `digest` in
    // `digestible`): the exact word and its padded
    // form stand, extra content beside it judges.
    "macintosh",
    "randomly",
    "randomised",
    "randomized",
    "vaulted",
    "almanac",
    "tarmac",
    "sumac",
    "stomach",
    "salty",
    "peppery",
    "hashbrown",
    "digestible",
];

/// Value/qualifier words: content that denotes the
/// credential's value when it accompanies a
/// credential, pair, or benign head, in any position
/// or spelling. One table for the unit count, the
/// mega-label judgement, the host guard, and the
/// digit-splice judgement, so a qualifier cannot
/// judge in one place while expiring in another.
const VALUE_QUALIFIER_WORDS: &[&str] = &[
    "data", "content", "text", "payload", "body", "field", "value", "info", "string", "link",
    "url", "phrase", "passe", "hash", "digest", "salt", "answer", "hint", "blob", "record",
    "entry", "id", "file", "path", "store", "ring", "pair", "material", "pem",
];

/// Foundation/exact-table heads the segment vocabulary
/// does not carry (`digest`, `hash`, `salt`,
/// `response`, `cipher`, `hmac`, `kdf`, `entropy`,
/// `fingerprint`, `checksum`, `iv`, `pem`): a prefixed
/// or tailed form (`xyzdigestx`, `xyzcipherx`,
/// `digestx`, `cipherx`) must judge like its
/// segment-vocabulary twin (`xyzmagicx`, `noncex`),
/// while the bare word keeps its surface semantics
/// (`hash` / `digest` stand spaced and on slash). The
/// prefixed, mega-label, and glued head judgements
/// derive from this table plus the slash keys, so a
/// foundation head cannot expire once a prefix or a
/// tail surrounds it, nor bare with a tail while its
/// prefixed twin judges.
const FOUNDATION_HEADS: &[&str] = &[
    "digest",
    "hash",
    "salt",
    "response",
    "cipher",
    "hmac",
    "kdf",
    "entropy",
    "fingerprint",
    "checksum",
    "iv",
    "pem",
    // Crypto / identity vocabulary of the same
    // category: a prefixed or tailed form
    // (`xyzmacx`, `xyzjwkx`, `xyzvaultx`,
    // `xyzsha256x`, `macx`, `vaultx`) judges like
    // `xyzcipherx` / `cipherx`, while the bare word
    // keeps its surface semantics and ordinary
    // neighbours (`macintosh`, `randomly`,
    // `vaulted`, `tagline`, `curved`, `computer`)
    // stand. The table is the vocabulary, not the
    // judgement: prefixed/tailed judgement derives
    // from it generatively, so a head cannot expire
    // once a prefix or a generative tail surrounds
    // it.
    "mac",
    "jwk",
    "jwks",
    "thumbprint",
    "vault",
    "bcrypt",
    "scrypt",
    "argon",
    "argon2",
    "argon2id",
    "pgp",
    "gpg",
    "sha256",
    "sha512",
    "sha384",
    "sha224",
    "sha1",
    "sha3",
    "md5",
    "aes",
    "aes128",
    "aes192",
    "aes256",
    "rsa",
    "x509",
    "pkcs",
    "chacha",
    "chacha20",
    "poly1305",
    "ecdsa",
    "cmac",
    "keccak",
    "prf",
    "gcm",
    "ecdh",
    "dsa",
    "crc",
    "blake3",
    "blake2",
    "blake2b",
    "blake2s",
    "random",
    "pepper",
    "kerberos",
    "oidc",
    "sso",
    "spnego",
    "hkdf",
    "pbkdf2",
    "ed25519",
    "x25519",
    "curve25519",
    "secp256k1",
    "saml",
    "openid",
    "ldap",
    "radius",
    "hotp",
    "jwe",
    "jws",
    "paseto",
    "keychain",
    "keystore",
    "truststore",
    "wallet",
    "hsm",
    "tpm",
    "enclave",
    "blowfish",
    "twofish",
    "camellia",
    "salsa20",
    "nacl",
    "ocsp",
    "crl",
    "csr",
    "pki",
    "u2f",
    "yubikey",
    "smartcard",
    "macaroon",
    "gmac",
    "ccm",
    "eax",
    "ocb",
    "siv",
    "xts",
    "cbc",
    "ecb",
    "cfb",
    "ofb",
    "ctr",
    "des",
    "tripledes",
    "rc4",
    "ripemd160",
    "whirlpool",
    "shake128",
    "shake256",
    "kmac",
    "xchacha",
    "xsalsa",
    "attestation",
    "credentialstore",
    "secretstore",
    "keyvault",
    "passwordmanager",
    // Credential-adjacent protocol / tool heads of
    // the same category (`wireguardx`, `agex`,
    // `minisignx`, `cosignx`, `tlsx` judge tailed
    // and prefixed; the bare word keeps its surface
    // semantics). Unknown heads are judged by the
    // filler-prefix + generative-tail rule in
    // `foundation_head_tailed`, not by extending
    // this list alone.
    "wireguard",
    "openvpn",
    "age",
    "minisign",
    "cosign",
    "spiffe",
    "mtls",
    "tls",
    "ssh",
];

/// Segment credential vocabulary: every word the
/// segment judgement judges bare. The mega-label
/// head judgement derives from this same table (plus
/// the pair heads), so a credential word cannot
/// judge bare while expiring at the end of, or
/// inside, a mega-label.
const SEGMENT_CREDENTIAL_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pass",
    "pwd",
    "pw",
    "psk",
    "token",
    "secret",
    "credential",
    "credentials",
    "auth",
    "authorization",
    "cookie",
    "session",
    "api",
    "apikey",
    "key",
    "privatekey",
    "secretkey",
    "accesskey",
    "sessionid",
    "sessionkey",
    "authkey",
    "signingkey",
    "encryptionkey",
    "masterkey",
    "sshkey",
    "passwordhash",
    "pin",
    "pincode",
    "otp",
    "totp",
    "mfa",
    "2fa",
    "cert",
    "certificate",
    "jwt",
    "sid",
    "csrf",
    "xsrf",
    "nonce",
    "cnonce",
    "opaque",
    "signature",
    "sig",
    "code",
    "seed",
    "mnemonic",
    "verifier",
    "seedphrase",
    "mnemonicphrase",
    "passkey",
    "securitykey",
    "webauthn",
    "fido",
    "authenticator",
    "biometric",
    "magiclink",
    "signedurl",
    "signedlink",
    "backupcode",
    "recoverycode",
    "securitycode",
    "authcode",
    "verificationcode",
    "onetimecode",
    "connectsid",
    "phpsessid",
    "jsessionid",
    // Foundation exact keys whose normalised forms no
    // segment/suffix rule reached (`securityanswer`,
    // `authenticationinfo`): the repair judgement must
    // cover every key the foundation judges, or fusion
    // strands exactly those values.
    "securityanswer",
    "secretanswer",
    "passwordhint",
    "authenticationinfo",
    "wwwauthenticate",
    "proxyauthenticate",
    "authentication",
    "authenticate",
    "oauth",
    "bearer",
    "basic",
    "private",
    "refresh",
    "user",
    "ntlm",
    "negotiate",
    "sshrsa",
    "sshdss",
    "sshed25519",
    // Unambiguous crypto / identity acronyms judge
    // bare as whole segments, like `jwt` / `ntlm`:
    // no ordinary word is spelled this way, so the
    // bare form is a credential key in every sink.
    "jwk",
    "jwks",
    "oidc",
    "sso",
    "spnego",
    "kerberos",
    "bcrypt",
    "scrypt",
    "ecdsa",
    "ecdh",
    "cmac",
    "keccak",
    "poly1305",
    "blake3",
    "blake2",
    "sha256",
    "sha512",
    "sha384",
    "sha224",
    "sha1",
    "md5",
    "x509",
    "pkcs",
    "hkdf",
    "pbkdf2",
    "ed25519",
    "x25519",
    "curve25519",
    "secp256k1",
    "thumbprint",
    "argon2",
    "chacha20",
    "salsa20",
    "aes128",
    "aes192",
    "aes256",
    "saml",
    "hotp",
    "jwe",
    "jws",
    "paseto",
    "openid",
    "ldap",
    "u2f",
    // Password in other languages, as whole segments:
    // a key named for a password is a password key
    // whatever language named it.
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
];

/// Fold Latin accents (and combining marks, and
/// fullwidth letters) to their base ASCII letter, so
/// an accented spelling judges as its folded form
/// instead of splitting at the accent: `loginé` as
/// `logine`, `contraseña` as `contrasena`, a benign
/// word with an accent inside it as the benign word
/// itself. Shared by every key judgement and by the
/// contains gate's decoded text, so the sinks cannot
/// disagree on an accented key.
///
/// The fold is by letter category, not a finite list
/// of spellings: every presentation form of a Latin
/// letter (small caps, superscript/subscript and
/// modifier letters, circled/parenthesised,
/// mathematical alphanumeric, letterlike symbols,
/// fullwidth) and every confusable script letter
/// (Cyrillic/Greek/Armenian homoglyphs, either case)
/// folds to the same base letter, so a spelling
/// cannot shield a compound by changing the letter's
/// costume. Case follows the neighbouring letters:
/// an uppercase homoglyph inside a lowercase word
/// (`tОkenx`) folds lowercase, or the camel split
/// would cut it to `t`/`Okenx`; inside an uppercase
/// word (`LOGINÉ`) it folds uppercase, or the
/// acronym split would cut it to `LOGI`/`Ne`.
pub fn fold_key_accents(s: &str) -> String {
    // ASCII fast path: splice characters and fold
    // bases are all non-ASCII, so plain ASCII is
    // its own folded form. The neighbour arrays
    // below made every ASCII flood judgement
    // allocate three vectors over the whole key.
    if s.is_ascii() {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    // Neighbour facts precomputed in two linear passes:
    // rescanning the remaining splice run for every
    // splice character made a trailing splice flood
    // quadratic (`login` + 4,000 modifier apostrophes
    // cost seconds in the spaced/contains sinks).
    // `next_non_splice[i]` is the first non-splice char
    // at or after `i`; the case arrays are the nearest
    // alphabetic neighbour's case on each side, splice
    // runs skipped.
    let mut next_non_splice: Vec<Option<char>> = vec![None; chars.len() + 1];
    for i in (0..chars.len()).rev() {
        next_non_splice[i] = if is_splice_char(chars[i]) {
            next_non_splice[i + 1]
        } else {
            Some(chars[i])
        };
    }
    let mut prev_case: Vec<Option<bool>> = vec![None; chars.len()];
    let mut seen: Option<bool> = None;
    for (i, &c) in chars.iter().enumerate() {
        prev_case[i] = seen;
        if c.is_alphabetic() {
            seen = Some(c.is_uppercase());
        } else if !is_splice_char(c) {
            seen = None;
        }
    }
    let mut next_case: Vec<Option<bool>> = vec![None; chars.len()];
    let mut seen: Option<bool> = None;
    for i in (0..chars.len()).rev() {
        next_case[i] = seen;
        let c = chars[i];
        if c.is_alphabetic() {
            seen = Some(c.is_uppercase());
        } else if !is_splice_char(c) {
            seen = None;
        }
    }
    let mut out = String::with_capacity(s.len());
    for (i, &c) in chars.iter().enumerate() {
        if is_splice_char(c) {
            // A splice between letters joins them
            // (`secretary\u{02bc}data`, `log\u{02bc}in`); a splice
            // run trailing a letter is one generative
            // tail exactly like an accent splice
            // (`login\u{02bc}` judges as `loginx`, as
            // `login\u{00e9}` judges as `logine`), never a
            // return to the bare head that stands. One
            // tail per run, however long the run: a
            // splice flood must not mint a mega-label.
            let run_start = i == 0 || !is_splice_char(chars[i - 1]);
            let prev_letter = out.chars().next_back().is_some_and(|p| p.is_alphabetic());
            let next_letter = next_non_splice[i + 1].is_some_and(|n| n.is_alphabetic());
            if run_start && prev_letter && !next_letter {
                out.push('x');
            }
            continue;
        }
        let Some(base) = fold_letter_base(c) else {
            out.push(c);
            continue;
        };
        let upper = c.is_uppercase()
            && (prev_case[i] == Some(true)
                || next_case[i] == Some(true)
                || (prev_case[i].is_none() && next_case[i].is_none()));
        out.push(if upper {
            base.to_ascii_uppercase()
        } else {
            base
        });
    }
    out
}

/// A flood character: a splice character, a digit,
/// or any non-ASCII-alphanumeric character that is
/// not a hard separator. A run of these is padding
/// filler whatever costume it wears (modifier
/// apostrophes, an unlisted splice neighbour,
/// ambiguous leet digits, unknown punctuation,
/// a run of `|` / `#` / `&` / `?`), so
/// the flood judgement cannot expire on the
/// character chosen to pad with.
fn is_flood_char(c: char) -> bool {
    is_splice_char(c)
        || c.is_ascii_digit()
        || (!c.is_ascii_alphanumeric()
            && !c.is_whitespace()
            && !matches!(
                c,
                '.' | '_'
                    | '-'
                    | '/'
                    | ':'
                    | '='
                    | ';'
                    | ','
                    | '\\'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
                    | '`'
            ))
}

/// A splice flood (a run of eight or more splice
/// characters, the padding-filler length every other
/// judgement uses) inside or behind a credential /
/// pair / foundation head fails closed: padding a
/// head with thousands of modifier apostrophes
/// (`log` + flood + `in`) is filler around the head,
/// not a spelling of a benign word, so it judges
/// like the filler-padded mega-label. A flood inside
/// a benign word alone (`mon` + flood + `key`) still
/// stands: head occurrences inside a benign word are
/// covered, exactly as in the mega judgement.
pub fn splice_flood_credential_key(k: &str) -> bool {
    let mut run = 0usize;
    let mut flood = false;
    for c in k.chars() {
        if is_flood_char(c) {
            run += 1;
            if run >= 8 {
                flood = true;
                break;
            }
        } else {
            run = 0;
        }
    }
    if !flood {
        return false;
    }
    // ASCII keys fold to themselves, so their
    // letter stream is read directly; only a
    // non-ASCII spelling needs the fold.
    let alpha: String = if k.is_ascii() {
        k.bytes()
            .filter(|b| b.is_ascii_alphabetic())
            .map(|b| b.to_ascii_lowercase() as char)
            .collect()
    } else {
        let folded = fold_key_accents(k).to_ascii_lowercase();
        folded.chars().filter(|c| c.is_ascii_alphabetic()).collect()
    };
    let mut covered = vec![false; alpha.len()];
    for word in BENIGN_COMPOUND_WORDS {
        for (start, _) in alpha.match_indices(word) {
            covered[start..start + word.len()].fill(true);
        }
    }
    SEGMENT_CREDENTIAL_WORDS
        .iter()
        .copied()
        .chain(PAIR_COMPOUNDS.iter().map(|(head, _)| *head))
        .chain(PAIR_COMPOUNDS.iter().map(|(_, tail)| *tail))
        .chain(FOUNDATION_HEADS.iter().copied())
        .chain(VALUE_QUALIFIER_WORDS.iter().copied())
        .any(|head| alpha.match_indices(head).any(|(start, _)| !covered[start]))
}

/// Zero-width / format / combining / modifier-
/// apostrophe splice characters: none of them may
/// split a credential compound in any sink.
fn is_splice_char(c: char) -> bool {
    // ASCII fast path: every splice block below
    // starts at U+00A8, and this is checked per
    // character of a mega-segment.
    if c.is_ascii() {
        return false;
    }
    // Whole blocks, not listed neighbours: the
    // modifier-letter block (U+02B0..U+02FF, minus
    // the modifier letters that fold to a base
    // letter), combining-mark blocks, quote /
    // prime / punctuation blocks, and format blocks
    // splice as a category, so the next character
    // in the block cannot leak trailing or internal
    // while its neighbour judges as a joiner.
    matches!(c,
        '\u{0300}'..='\u{036f}'
        | '\u{00a8}' | '\u{00ab}' | '\u{00ad}' | '\u{00b4}' | '\u{00b7}'
        | '\u{00b8}' | '\u{00bb}' | '\u{00bf}'
        | '\u{02b9}'..='\u{02c5}'
        | '\u{02c6}'..='\u{02d7}'
        | '\u{02d8}'..='\u{02df}'
        | '\u{02e5}'..='\u{02ff}'
        | '\u{0483}'..='\u{0489}'
        | '\u{0559}'..='\u{055f}'
        | '\u{0591}'..='\u{05bd}' | '\u{05bf}' | '\u{05c1}'..='\u{05c2}'
        | '\u{05c4}'..='\u{05c7}' | '\u{05f3}'..='\u{05f5}'
        | '\u{0610}'..='\u{061a}' | '\u{061c}'
        | '\u{0640}' | '\u{064b}'..='\u{065f}' | '\u{0670}'
        | '\u{06d6}'..='\u{06ed}'
        | '\u{0711}' | '\u{0730}'..='\u{074a}'
        | '\u{07a6}'..='\u{07b0}' | '\u{07eb}'..='\u{07f3}'
        | '\u{0816}'..='\u{082d}' | '\u{0859}'..='\u{085b}'
        | '\u{08e3}'..='\u{0902}'
        | '\u{180b}'..='\u{180e}'
        | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2018}'..='\u{201f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2032}'..='\u{2043}'
        | '\u{204e}' | '\u{2050}'..='\u{205e}'
        | '\u{2060}'..='\u{206f}'
        | '\u{20d0}'..='\u{20f0}'
        | '\u{275b}'..='\u{2762}'
        | '\u{3008}'..='\u{3011}' | '\u{3014}'..='\u{301f}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{fe20}'..='\u{fe2f}'
        | '\u{fe41}'..='\u{fe44}'
        | '\u{feff}'
        | '\u{ff02}' | '\u{ff07}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// Base ASCII letter (or digit) for every Latin
/// letter presentation form and confusable script
/// letter, lowercase; case is the caller's call.
fn fold_letter_base(c: char) -> Option<char> {
    // ASCII fast path: plain ASCII keeps its
    // spelling, and this is checked per character
    // of a mega-segment.
    if c.is_ascii() {
        return None;
    }
    let n = c as u32;
    // Range-coded presentation forms: fullwidth,
    // circled, parenthesised, mathematical
    // alphanumeric (thirteen 52-letter blocks from
    // U+1D400, reserved gaps fold the same), and
    // mathematical digits (five 10-digit blocks).
    let ranged = match n {
        0xff21..=0xff3a => Some(b'a' + (n - 0xff21) as u8),
        0xff41..=0xff5a => Some(b'a' + (n - 0xff41) as u8),
        0xff10..=0xff19 => Some(b'0' + (n - 0xff10) as u8),
        0x24b6..=0x24cf => Some(b'a' + (n - 0x24b6) as u8),
        0x24d0..=0x24e9 => Some(b'a' + (n - 0x24d0) as u8),
        0x249c..=0x24b5 => Some(b'a' + (n - 0x249c) as u8),
        // Enclosed alphanumeric supplement: regional
        // indicators, squared, negative circled, and
        // negative squared capitals are the same letter
        // costume as the circled forms above, so a
        // token spelled in them judges like its circled
        // twin in every sink.
        0x1f1e6..=0x1f1ff => Some(b'a' + (n - 0x1f1e6) as u8),
        0x1f130..=0x1f149 => Some(b'a' + (n - 0x1f130) as u8),
        0x1f150..=0x1f169 => Some(b'a' + (n - 0x1f150) as u8),
        0x1f170..=0x1f189 => Some(b'a' + (n - 0x1f170) as u8),
        0x1d400..=0x1d6a3 => {
            let offset = (n - 0x1d400) % 52;
            Some(if offset < 26 {
                b'a' + offset as u8
            } else {
                b'a' + (offset - 26) as u8
            })
        }
        0x1d7ce..=0x1d7ff => Some(b'0' + ((n - 0x1d7ce) % 10) as u8),
        _ => None,
    };
    if let Some(b) = ranged {
        return Some(b as char);
    }
    Some(match c {
        '\u{ff3f}' => '_',
        '\u{ff0e}' => '.',
        '\u{ff0d}' => '-',
        // Accented Latin, either case.
        'à'..='å' | 'À'..='Å' | 'ā' | 'ă' | 'ą' | 'Ā' | 'Ă' | 'Ą' => 'a',
        'ç' | 'Ç' | 'ć' | 'ĉ' | 'ċ' | 'č' | 'Ć' | 'Ĉ' | 'Ċ' | 'Č' => 'c',
        'ď' | 'đ' | 'Ď' | 'Đ' | 'ð' | 'Ð' => 'd',
        'è'..='ë'
        | 'È'..='Ë'
        | 'ē'
        | 'ĕ'
        | 'ė'
        | 'ę'
        | 'ě'
        | 'Ē'
        | 'Ĕ'
        | 'Ė'
        | 'Ę'
        | 'Ě'
        | 'æ'
        | 'Æ'
        | 'œ'
        | 'Œ' => 'e',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' | 'Ĝ' | 'Ğ' | 'Ġ' | 'Ģ' => 'g',
        'ĥ' | 'ħ' | 'Ĥ' | 'Ħ' => 'h',
        'ì'..='ï' | 'Ì'..='Ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'İ' | 'Ĩ' | 'Ī' | 'Ĭ' | 'Į' => {
            'i'
        }
        'ĵ' | 'Ĵ' => 'j',
        'ķ' | 'Ķ' => 'k',
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' | 'Ĺ' | 'Ļ' | 'Ľ' | 'Ŀ' | 'Ł' => 'l',
        'ñ' | 'Ñ' | 'ń' | 'ņ' | 'ň' | 'ŉ' | 'Ń' | 'Ņ' | 'Ň' | 'ŋ' | 'Ŋ' => 'n',
        'ò'..='ö' | 'ø' | 'Ò'..='Ö' | 'Ø' | 'ō' | 'ŏ' | 'ő' | 'Ō' | 'Ŏ' | 'Ő' => 'o',
        'ŕ' | 'ŗ' | 'ř' | 'Ŕ' | 'Ŗ' | 'Ř' => 'r',
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' | 'Ś' | 'Ŝ' | 'Ş' | 'Š' | 'Ș' | 'ß' => 's',
        'ţ' | 'ť' | 'ŧ' | 'ț' | 'Ţ' | 'Ť' | 'Ŧ' | 'Ț' => 't',
        'ù'..='ü'
        | 'Ù'..='Ü'
        | 'ũ'
        | 'ū'
        | 'ŭ'
        | 'ů'
        | 'ű'
        | 'ų'
        | 'Ũ'
        | 'Ū'
        | 'Ŭ'
        | 'Ů'
        | 'Ű'
        | 'Ų' => 'u',
        'ý' | 'ÿ' | 'Ý' | 'ŷ' | 'Ŷ' | 'Ÿ' => 'y',
        'ź' | 'ż' | 'ž' | 'Ź' | 'Ż' | 'Ž' => 'z',
        'þ' | 'Þ' => 'p',
        // Confusable script letters, either case:
        // Cyrillic, Greek, Armenian homoglyphs fold
        // as the Latin letter they impersonate.
        'а' | 'А' | 'α' | 'Α' | 'Ά' | 'ա' => 'a',
        'в' | 'В' | 'β' | 'Β' => 'b',
        'с' | 'С' | 'ϲ' | 'Ϲ' => 'c',
        'ԁ' | 'δ' | 'Δ' => 'd',
        'е' | 'Е' | 'ё' | 'Ё' | 'є' | 'Є' | 'э' | 'Э' | 'ә' | 'Ә' | 'ε' | 'Ε' | 'Έ' | 'ϵ' | 'ե' => {
            'e'
        }
        'ґ' | 'Ґ' | 'γ' | 'Γ' => 'g',
        'һ' | 'Һ' | 'н' | 'Н' | 'Η' | 'Ή' => 'h',
        'і' | 'І' | 'ї' | 'Ї' | 'ι' | 'Ι' | 'Ί' | 'Ϊ' | 'ի' => 'i',
        'ј' | 'Ј' => 'j',
        'к' | 'К' | 'κ' | 'Κ' | 'ϰ' | 'կ' => 'k',
        'λ' | 'Λ' => 'l',
        'м' | 'М' | 'μ' | 'Μ' | 'մ' => 'm',
        'η' | 'Ν' | 'ն' => 'n',
        'о' | 'О' | 'ө' | 'Ө' | 'ο' | 'Ο' | 'Ό' | 'θ' | 'Θ' | 'ϑ' | 'ϴ' | 'օ' | 'Օ' => {
            'o'
        }
        'р' | 'Р' | 'ρ' | 'Ρ' | 'ϱ' | 'ռ' => 'r',
        'ѕ' | 'Ѕ' | 'σ' | 'ς' | 'ս' => 's',
        'т' | 'Т' | 'τ' | 'Τ' | 'տ' => 't',
        'υ' | 'Υ' | 'Ύ' | 'Ϋ' | 'ւ' => 'u',
        'ν' => 'v',
        'ω' | 'Ω' | 'Ώ' | 'Ω' => 'w',
        'х' | 'Х' | 'χ' | 'Χ' | 'ξ' | 'Ξ' | 'խ' => 'x',
        'у' | 'У' | 'ү' | 'Ү' | 'ψ' | 'Ψ' => 'y',
        'ζ' | 'Ζ' => 'z',
        'я' | 'Я' => 'r',
        'ь' | 'Ь' => 'b',
        'π' | 'Π' | 'ϖ' => 'n',
        'φ' | 'Φ' | 'ϕ' => 'o',
        'ո' | 'Ո' => 'n',
        // Small caps and IPA letter forms.
        'ᴀ' | 'ɐ' | 'ɑ' | 'ᴬ' | 'ₐ' => 'a',
        'ʙ' | 'ɓ' | 'ᴮ' => 'b',
        'ᴄ' | 'ɕ' => 'c',
        'ᴅ' | 'ᴰ' | 'ɖ' | 'ɗ' => 'd',
        'ᴇ' | 'ᴱ' | 'ə' | 'ɘ' | 'ɚ' | 'ɛ' | 'ɜ' | 'ɝ' | 'ₑ' => 'e',
        'ꜰ' | 'ᶠ' => 'f',
        'ɢ' | 'ᴳ' | 'ɡ' | 'ɠ' => 'g',
        'ʜ' | 'ᴴ' | 'ɦ' | 'ₕ' => 'h',
        'ɪ' | 'ᴵ' | 'ɨ' | 'ɩ' | 'ᵢ' => 'i',
        'ᴊ' | 'ᴶ' | 'ɟ' | 'ⱼ' => 'j',
        'ᴋ' | 'ᴷ' | 'ₖ' => 'k',
        'ʟ' | 'ᴸ' | 'ɫ' | 'ɬ' | 'ɭ' | 'ₗ' => 'l',
        'ᴍ' | 'ᴹ' | 'ɱ' | 'ₘ' => 'm',
        'ɴ' | 'ᴺ' | 'ɲ' | 'ɳ' | 'ₙ' => 'n',
        'ᴏ' | 'ᴼ' | 'ɒ' | 'ɔ' | 'ɤ' | 'ɵ' | 'ɷ' | 'ₒ' => 'o',
        'ᴘ' | 'ᴾ' | 'ₚ' => 'p',
        'ꞯ' => 'q',
        'ʀ' | 'ᴿ' | 'ɹ' | 'ɻ' | 'ɾ' | 'ᵣ' => 'r',
        'ꜱ' | 'ʂ' | 'ʃ' | 'ₛ' => 's',
        'ᴛ' | 'ᵀ' | 'ʈ' | 'ₜ' => 't',
        'ᴜ' | 'ᵁ' | 'ɯ' | 'ɰ' | 'ʉ' | 'ʊ' | 'ᵤ' => 'u',
        'ᴠ' | 'ⱽ' | 'ʋ' | 'ʌ' | 'ᵥ' => 'v',
        'ᴡ' | 'ᵂ' | 'ʍ' => 'w',
        'ʏ' | 'ɣ' | 'ɥ' | 'ʎ' => 'y',
        'ᴢ' | 'ʐ' | 'ʑ' | 'ʒ' | 'ʓ' => 'z',
        // Superscript / modifier letters.
        'ᵃ' | 'ª' => 'a',
        'ᵇ' => 'b',
        'ᶜ' => 'c',
        'ᵈ' => 'd',
        'ᵉ' => 'e',
        'ᵍ' => 'g',
        'ʰ' => 'h',
        'ⁱ' => 'i',
        'ʲ' => 'j',
        'ᵏ' => 'k',
        'ˡ' => 'l',
        'ᵐ' => 'm',
        'ⁿ' => 'n',
        'ᵒ' | 'º' => 'o',
        'ᵖ' => 'p',
        'ʳ' => 'r',
        'ˢ' => 's',
        'ᵗ' => 't',
        'ᵘ' => 'u',
        'ᵛ' => 'v',
        'ʷ' => 'w',
        'ˣ' => 'x',
        'ʸ' => 'y',
        'ᶻ' => 'z',
        'ʱ' => 'h',
        'ʴ' | 'ʵ' | 'ʶ' => 'r',
        'ˠ' => 'g',
        // Letterlike symbols.
        '℀' | '℁' | '℄' | '℅' | '℆' | 'ℭ' => 'c',
        'ℇ' | '℮' | 'ℯ' | 'ℰ' | 'ⅇ' | '⅏' => 'e',
        '℉' | 'ℱ' | 'Ⅎ' | '℻' => 'f',
        'ℊ' | '⅁' => 'g',
        'ℋ' | 'ℌ' | 'ℍ' | 'ℎ' | 'ℏ' | 'ⅎ' => 'h',
        'ℐ' | 'ℑ' | 'ℹ' | 'ⅈ' => 'i',
        'ℒ' | 'ℓ' | '℔' | '⅂' | '⅃' => 'l',
        'ℳ' => 'm',
        'ℕ' => 'n',
        '℗' | 'ℙ' | '℘' | '⅊' | '⅋' => 'p',
        'ℚ' => 'q',
        'ℛ' | 'ℜ' | 'ℝ' | '℞' | '℟' => 'r',
        '℠' | '⅀' => 's',
        '℡' | '™' => 't',
        '℣' => 'v',
        'ℤ' | '℥' => 'z',
        'K' => 'k',
        'Å' => 'a',
        'ℬ' => 'b',
        'ℴ' => 'o',
        'ℼ' => 'p',
        'ℽ' | 'ℾ' => 'y',
        'ℿ' => 'p',
        'ⅅ' | 'ⅆ' => 'd',
        'ⅉ' => 'j',
        '⅌' => 'b',
        '⅍' => 'c',
        // Latin Extended-B, IPA remainder, Cyrillic /
        // Greek / Armenian alphabet sweeps, Greek
        // Extended, and Latin Extended Additional:
        // every letter in these blocks folds to the
        // base letter it impersonates or derives
        // from, either case, so a position-correct
        // neighbour (`\u{0180}earerx`, `t\u{0186}kenx`,
        // `logi\u{0438}x`, `\u{056c}oginx`) judges like
        // its ASCII twin in every sink.
        '\u{01cd}' | '\u{01ce}' | '\u{01de}' | '\u{01df}' | '\u{01e0}' | '\u{01e1}'
        | '\u{01fa}' | '\u{01fb}' | '\u{0200}' | '\u{0201}' | '\u{0202}' | '\u{0203}'
        | '\u{0226}' | '\u{0227}' | '\u{023a}' | '\u{03ac}' | '\u{04d0}' | '\u{04d1}'
        | '\u{04d2}' | '\u{04d3}' | '\u{0531}' | '\u{1e00}' | '\u{1e01}' | '\u{1e9a}'
        | '\u{1ea0}' | '\u{1ea1}' | '\u{1ea2}' | '\u{1ea3}' | '\u{1ea4}' | '\u{1ea5}'
        | '\u{1ea6}' | '\u{1ea7}' | '\u{1ea8}' | '\u{1ea9}' | '\u{1eaa}' | '\u{1eab}'
        | '\u{1eac}' | '\u{1ead}' | '\u{1eae}' | '\u{1eaf}' | '\u{1eb0}' | '\u{1eb1}'
        | '\u{1eb2}' | '\u{1eb3}' | '\u{1eb4}' | '\u{1eb5}' | '\u{1eb6}' | '\u{1eb7}'
        | '\u{1f00}' | '\u{1f01}' | '\u{1f02}' | '\u{1f03}' | '\u{1f04}' | '\u{1f05}'
        | '\u{1f06}' | '\u{1f07}' | '\u{1f08}' | '\u{1f09}' | '\u{1f0a}' | '\u{1f0b}'
        | '\u{1f0c}' | '\u{1f0d}' | '\u{1f0e}' | '\u{1f0f}' | '\u{1f80}' | '\u{1f81}'
        | '\u{1f82}' | '\u{1f83}' | '\u{1f84}' | '\u{1f85}' | '\u{1f86}' | '\u{1f87}'
        | '\u{1f88}' | '\u{1f89}' | '\u{1f8a}' | '\u{1f8b}' | '\u{1f8c}' | '\u{1f8d}'
        | '\u{1f8e}' | '\u{1f8f}' | '\u{1fb0}' | '\u{1fb1}' | '\u{1fb2}' | '\u{1fb3}'
        | '\u{1fb4}' | '\u{1fb5}' | '\u{1fb6}' | '\u{1fb7}' | '\u{1fb8}' | '\u{1fb9}'
        | '\u{1fba}' | '\u{1fbb}' | '\u{1fbc}' => 'a',
        '\u{0180}' | '\u{0181}' | '\u{0182}' | '\u{0183}' | '\u{0184}' | '\u{0185}'
        | '\u{0243}' | '\u{02ac}' | '\u{02ad}' | '\u{03d0}' | '\u{0411}' | '\u{042a}'
        | '\u{0431}' | '\u{044a}' | '\u{0532}' | '\u{0562}' | '\u{1e02}' | '\u{1e03}'
        | '\u{1e04}' | '\u{1e05}' | '\u{1e06}' | '\u{1e07}' => 'b',
        '\u{0187}' | '\u{0188}' | '\u{023b}' | '\u{023c}' | '\u{03f7}' | '\u{03fd}'
        | '\u{04aa}' | '\u{04ab}' | '\u{04b6}' | '\u{04b7}' | '\u{04b8}' | '\u{04b9}'
        | '\u{04cc}' | '\u{04cd}' | '\u{04cf}' | '\u{04f4}' | '\u{04f5}' | '\u{053e}'
        | '\u{0543}' | '\u{0549}' | '\u{0551}' | '\u{056e}' | '\u{0573}' | '\u{0579}'
        | '\u{0581}' | '\u{1e08}' | '\u{1e09}' => 'c',
        '\u{0189}' | '\u{018a}' | '\u{018b}' | '\u{018c}' | '\u{018d}' | '\u{01c4}'
        | '\u{01c5}' | '\u{01c6}' | '\u{01f1}' | '\u{01f2}' | '\u{01f3}' | '\u{0221}'
        | '\u{0238}' | '\u{02a3}' | '\u{02a4}' | '\u{02a5}' | '\u{0414}' | '\u{0434}'
        | '\u{0534}' | '\u{0564}' | '\u{1e0a}' | '\u{1e0b}' | '\u{1e0c}' | '\u{1e0d}'
        | '\u{1e0e}' | '\u{1e0f}' | '\u{1e10}' | '\u{1e11}' | '\u{1e12}' | '\u{1e13}' => 'd',
        '\u{018e}' | '\u{018f}' | '\u{0190}' | '\u{01dd}' | '\u{01e2}' | '\u{01e3}'
        | '\u{01fc}' | '\u{01fd}' | '\u{0204}' | '\u{0205}' | '\u{0206}' | '\u{0207}'
        | '\u{0228}' | '\u{0229}' | '\u{0246}' | '\u{0247}' | '\u{025e}' | '\u{029a}'
        | '\u{03ad}' | '\u{03f6}' | '\u{0472}' | '\u{0473}' | '\u{0475}' | '\u{04d4}'
        | '\u{04d5}' | '\u{04d6}' | '\u{04d7}' | '\u{04da}' | '\u{04db}' | '\u{04dc}'
        | '\u{04dd}' | '\u{04de}' | '\u{04df}' | '\u{04ec}' | '\u{04ed}' | '\u{0535}'
        | '\u{0537}' | '\u{0538}' | '\u{0567}' | '\u{0568}' | '\u{0587}' | '\u{1e14}'
        | '\u{1e15}' | '\u{1e16}' | '\u{1e17}' | '\u{1e18}' | '\u{1e19}' | '\u{1e1a}'
        | '\u{1e1b}' | '\u{1e1c}' | '\u{1e1d}' | '\u{1eb8}' | '\u{1eb9}' | '\u{1eba}'
        | '\u{1ebb}' | '\u{1ebc}' | '\u{1ebd}' | '\u{1ebe}' | '\u{1ebf}' | '\u{1ec0}'
        | '\u{1ec1}' | '\u{1ec2}' | '\u{1ec3}' | '\u{1ec4}' | '\u{1ec5}' | '\u{1ec6}'
        | '\u{1ec7}' | '\u{1f10}' | '\u{1f11}' | '\u{1f12}' | '\u{1f13}' | '\u{1f14}'
        | '\u{1f15}' | '\u{1f16}' | '\u{1f17}' | '\u{1f18}' | '\u{1f19}' | '\u{1f1a}'
        | '\u{1f1b}' | '\u{1f1c}' | '\u{1f1d}' | '\u{1f1e}' | '\u{1f1f}' => 'e',
        '\u{0191}' | '\u{0192}' | '\u{02a9}' | '\u{03dc}' | '\u{03dd}' | '\u{0556}'
        | '\u{0586}' | '\u{1e1e}' | '\u{1e1f}' => 'f',
        '\u{0193}' | '\u{01e4}' | '\u{01e5}' | '\u{01e6}' | '\u{01e7}' | '\u{01f4}'
        | '\u{01f5}' | '\u{029b}' | '\u{0413}' | '\u{0433}' | '\u{0492}' | '\u{0493}'
        | '\u{049a}' | '\u{049b}' | '\u{0533}' | '\u{0563}' | '\u{1e20}' | '\u{1e21}' => 'g',
        '\u{0195}' | '\u{01f6}' | '\u{021e}' | '\u{021f}' | '\u{0267}' | '\u{0540}'
        | '\u{0570}' | '\u{1e22}' | '\u{1e23}' | '\u{1e24}' | '\u{1e25}' | '\u{1e26}'
        | '\u{1e27}' | '\u{1e28}' | '\u{1e29}' | '\u{1e2a}' | '\u{1e2b}' | '\u{1e96}' => 'h',
        '\u{0196}' | '\u{0197}' | '\u{01cf}' | '\u{01d0}' | '\u{0208}' | '\u{0209}'
        | '\u{020a}' | '\u{020b}' | '\u{0390}' | '\u{03af}' | '\u{03ca}' | '\u{03f3}'
        | '\u{04e2}' | '\u{04e3}' | '\u{04e4}' | '\u{04e5}' | '\u{053b}' | '\u{1e2c}'
        | '\u{1e2d}' | '\u{1e2e}' | '\u{1e2f}' | '\u{1ec8}' | '\u{1ec9}' | '\u{1eca}'
        | '\u{1ecb}' | '\u{1f30}' | '\u{1f31}' | '\u{1f32}' | '\u{1f33}' | '\u{1f34}'
        | '\u{1f35}' | '\u{1f36}' | '\u{1f37}' | '\u{1f38}' | '\u{1f39}' | '\u{1f3a}'
        | '\u{1f3b}' | '\u{1f3c}' | '\u{1f3d}' | '\u{1f3e}' | '\u{1f3f}' | '\u{1fd0}'
        | '\u{1fd1}' | '\u{1fd2}' | '\u{1fd3}' | '\u{1fd4}' | '\u{1fd5}' | '\u{1fd6}'
        | '\u{1fd7}' | '\u{1fd8}' | '\u{1fd9}' | '\u{1fda}' | '\u{1fdb}' => 'i',
        '\u{01f0}' | '\u{0237}' | '\u{0248}' | '\u{0249}' | '\u{0284}' | '\u{029d}'
        | '\u{054b}' | '\u{057b}' => 'j',
        '\u{0198}' | '\u{0199}' | '\u{01e8}' | '\u{01e9}' | '\u{029e}' | '\u{049c}'
        | '\u{049d}' | '\u{049e}' | '\u{049f}' | '\u{04a0}' | '\u{04a1}' | '\u{04c2}'
        | '\u{053f}' | '\u{1e30}' | '\u{1e31}' | '\u{1e32}' | '\u{1e33}' | '\u{1e34}'
        | '\u{1e35}' => 'k',
        '\u{019a}' | '\u{01ab}' | '\u{01c7}' | '\u{01c8}' | '\u{01c9}' | '\u{0234}'
        | '\u{023d}' | '\u{026e}' | '\u{041b}' | '\u{043b}' | '\u{04c0}' | '\u{04c1}'
        | '\u{04c3}' | '\u{04c4}' | '\u{053c}' | '\u{056c}' | '\u{1e36}' | '\u{1e37}'
        | '\u{1e38}' | '\u{1e39}' | '\u{1e3a}' | '\u{1e3b}' | '\u{1e3c}' | '\u{1e3d}' => 'l',
        '\u{00b5}' | '\u{019c}' | '\u{04ce}' | '\u{0544}' | '\u{1e3e}' | '\u{1e3f}'
        | '\u{1e40}' | '\u{1e41}' | '\u{1e42}' | '\u{1e43}' => 'm',
        '\u{019d}' | '\u{019e}' | '\u{01ca}' | '\u{01cb}' | '\u{01cc}' | '\u{01f8}'
        | '\u{01f9}' | '\u{0220}' | '\u{0235}' | '\u{03ae}' | '\u{0418}' | '\u{0419}'
        | '\u{0438}' | '\u{0439}' | '\u{04a2}' | '\u{04a3}' | '\u{04a4}' | '\u{04a5}'
        | '\u{04c5}' | '\u{04c6}' | '\u{04c7}' | '\u{04c8}' | '\u{04ca}' | '\u{04cb}'
        | '\u{0546}' | '\u{1e44}' | '\u{1e45}' | '\u{1e46}' | '\u{1e47}' | '\u{1e48}'
        | '\u{1e49}' | '\u{1e4a}' | '\u{1e4b}' | '\u{1f20}' | '\u{1f21}' | '\u{1f22}'
        | '\u{1f23}' | '\u{1f24}' | '\u{1f25}' | '\u{1f26}' | '\u{1f27}' | '\u{1f28}'
        | '\u{1f29}' | '\u{1f2a}' | '\u{1f2b}' | '\u{1f2c}' | '\u{1f2d}' | '\u{1f2e}'
        | '\u{1f2f}' | '\u{1f90}' | '\u{1f91}' | '\u{1f92}' | '\u{1f93}' | '\u{1f94}'
        | '\u{1f95}' | '\u{1f96}' | '\u{1f97}' | '\u{1f98}' | '\u{1f99}' | '\u{1f9a}'
        | '\u{1f9b}' | '\u{1f9c}' | '\u{1f9d}' | '\u{1f9e}' | '\u{1f9f}' | '\u{1fc2}'
        | '\u{1fc3}' | '\u{1fc4}' | '\u{1fc5}' | '\u{1fc6}' | '\u{1fc7}' | '\u{1fc8}'
        | '\u{1fc9}' | '\u{1fca}' | '\u{1fcb}' | '\u{1fcc}' | '\u{04c9}' => 'n',
        '\u{0186}' | '\u{019f}' | '\u{01a0}' | '\u{01a1}' | '\u{01a2}' | '\u{01a3}'
        | '\u{01d1}' | '\u{01d2}' | '\u{01ea}' | '\u{01eb}' | '\u{01ec}' | '\u{01ed}'
        | '\u{01fe}' | '\u{01ff}' | '\u{020c}' | '\u{020d}' | '\u{020e}' | '\u{020f}'
        | '\u{0222}' | '\u{0223}' | '\u{022a}' | '\u{022b}' | '\u{022c}' | '\u{022d}'
        | '\u{022e}' | '\u{022f}' | '\u{0230}' | '\u{0231}' | '\u{0276}' | '\u{0278}'
        | '\u{03cc}' | '\u{03ce}' | '\u{042e}' | '\u{044e}' | '\u{0460}' | '\u{0461}'
        | '\u{0462}' | '\u{0463}' | '\u{0464}' | '\u{0465}' | '\u{0466}' | '\u{0467}'
        | '\u{0468}' | '\u{0469}' | '\u{046a}' | '\u{046b}' | '\u{046c}' | '\u{046d}'
        | '\u{0478}' | '\u{0479}' | '\u{047a}' | '\u{047b}' | '\u{047c}' | '\u{047d}'
        | '\u{047e}' | '\u{047f}' | '\u{0480}' | '\u{0481}' | '\u{04a8}' | '\u{04a9}'
        | '\u{1e4c}' | '\u{1e4d}' | '\u{1e4e}' | '\u{1e4f}' | '\u{1e50}' | '\u{1e51}'
        | '\u{1e52}' | '\u{1e53}' | '\u{1ecc}' | '\u{1ecd}' | '\u{1ece}' | '\u{1ecf}'
        | '\u{1ed0}' | '\u{1ed1}' | '\u{1ed2}' | '\u{1ed3}' | '\u{1ed4}' | '\u{1ed5}'
        | '\u{1ed6}' | '\u{1ed7}' | '\u{1ed8}' | '\u{1ed9}' | '\u{1eda}' | '\u{1edb}'
        | '\u{1edc}' | '\u{1edd}' | '\u{1ede}' | '\u{1edf}' | '\u{1ee0}' | '\u{1ee1}'
        | '\u{1ee2}' | '\u{1ee3}' | '\u{1f40}' | '\u{1f41}' | '\u{1f42}' | '\u{1f43}'
        | '\u{1f44}' | '\u{1f45}' | '\u{1f46}' | '\u{1f47}' | '\u{1f48}' | '\u{1f49}'
        | '\u{1f4a}' | '\u{1f4b}' | '\u{1f4c}' | '\u{1f4d}' | '\u{1f4e}' | '\u{1f4f}' => 'o',
        '\u{01a4}' | '\u{01a5}' | '\u{041f}' | '\u{0424}' | '\u{043f}' | '\u{0444}'
        | '\u{054a}' | '\u{0553}' | '\u{057a}' | '\u{0583}' | '\u{1e54}' | '\u{1e55}'
        | '\u{1e56}' | '\u{1e57}' => 'p',
        '\u{0239}' | '\u{024a}' | '\u{024b}' | '\u{02a0}' | '\u{03d8}' | '\u{03d9}'
        | '\u{03de}' | '\u{03df}' | '\u{0554}' | '\u{0584}' => 'q',
        '\u{01a6}' | '\u{0210}' | '\u{0211}' | '\u{0212}' | '\u{0213}' | '\u{024c}'
        | '\u{024d}' | '\u{027a}' | '\u{027c}' | '\u{027d}' | '\u{027f}' | '\u{0281}'
        | '\u{03fc}' | '\u{0542}' | '\u{054c}' | '\u{0550}' | '\u{0572}' | '\u{0580}'
        | '\u{1e58}' | '\u{1e59}' | '\u{1e5a}' | '\u{1e5b}' | '\u{1e5c}' | '\u{1e5d}'
        | '\u{1e5e}' | '\u{1e5f}' | '\u{1fec}' => 'r',
        '\u{01a7}' | '\u{01a8}' | '\u{01a9}' | '\u{01aa}' | '\u{023f}' | '\u{0286}'
        | '\u{02aa}' | '\u{02ab}' | '\u{03a3}' | '\u{03fe}' | '\u{03ff}' | '\u{0417}'
        | '\u{0437}' | '\u{0498}' | '\u{0499}' | '\u{04e0}' | '\u{04e1}' | '\u{0536}'
        | '\u{0541}' | '\u{0547}' | '\u{054d}' | '\u{0566}' | '\u{0571}' | '\u{0577}'
        | '\u{1e60}' | '\u{1e61}' | '\u{1e62}' | '\u{1e63}' | '\u{1e64}' | '\u{1e65}'
        | '\u{1e66}' | '\u{1e67}' | '\u{1e68}' | '\u{1e69}' | '\u{1e9b}' => 's',
        '\u{01ac}' | '\u{01ad}' | '\u{01ae}' | '\u{0236}' | '\u{023e}' | '\u{0287}'
        | '\u{02a6}' | '\u{02a7}' | '\u{02a8}' | '\u{04ac}' | '\u{04ad}' | '\u{04b4}'
        | '\u{04b5}' | '\u{0539}' | '\u{054f}' | '\u{0569}' | '\u{1e6a}' | '\u{1e6b}'
        | '\u{1e6c}' | '\u{1e6d}' | '\u{1e6e}' | '\u{1e6f}' | '\u{1e70}' | '\u{1e71}'
        | '\u{1e97}' => 't',
        '\u{01af}' | '\u{01b0}' | '\u{01b1}' | '\u{01d3}' | '\u{01d4}' | '\u{01d5}'
        | '\u{01d6}' | '\u{01d7}' | '\u{01d8}' | '\u{01d9}' | '\u{01da}' | '\u{01db}'
        | '\u{01dc}' | '\u{0214}' | '\u{0215}' | '\u{0216}' | '\u{0217}' | '\u{0244}'
        | '\u{02ae}' | '\u{02af}' | '\u{03b0}' | '\u{03cb}' | '\u{03cd}' | '\u{0426}'
        | '\u{0446}' | '\u{0552}' | '\u{1e72}' | '\u{1e73}' | '\u{1e74}' | '\u{1e75}'
        | '\u{1e76}' | '\u{1e77}' | '\u{1e78}' | '\u{1e79}' | '\u{1e7a}' | '\u{1e7b}'
        | '\u{1ee4}' | '\u{1ee5}' | '\u{1ee6}' | '\u{1ee7}' | '\u{1ee8}' | '\u{1ee9}'
        | '\u{1eea}' | '\u{1eeb}' | '\u{1eec}' | '\u{1eed}' | '\u{1eee}' | '\u{1eef}'
        | '\u{1ef0}' | '\u{1ef1}' | '\u{1f50}' | '\u{1f51}' | '\u{1f52}' | '\u{1f53}'
        | '\u{1f54}' | '\u{1f55}' | '\u{1f56}' | '\u{1f57}' | '\u{1f58}' | '\u{1f59}'
        | '\u{1f5a}' | '\u{1f5b}' | '\u{1f5c}' | '\u{1f5d}' | '\u{1f5e}' | '\u{1f5f}'
        | '\u{1fe0}' | '\u{1fe1}' | '\u{1fe2}' | '\u{1fe3}' | '\u{1fe4}' | '\u{1fe5}'
        | '\u{1fe6}' | '\u{1fe7}' | '\u{1fe8}' | '\u{1fe9}' | '\u{1fea}' | '\u{1feb}' => 'u',
        '\u{01b2}' | '\u{0245}' | '\u{054e}' | '\u{057e}' | '\u{1e7c}' | '\u{1e7d}'
        | '\u{1e7e}' | '\u{1e7f}' => 'v',
        '\u{01bf}' | '\u{01f7}' | '\u{0428}' | '\u{0429}' | '\u{0448}' | '\u{0449}'
        | '\u{1e80}' | '\u{1e81}' | '\u{1e82}' | '\u{1e83}' | '\u{1e84}' | '\u{1e85}'
        | '\u{1e86}' | '\u{1e87}' | '\u{1e88}' | '\u{1e89}' | '\u{1e98}' | '\u{1f60}'
        | '\u{1f61}' | '\u{1f62}' | '\u{1f63}' | '\u{1f64}' | '\u{1f65}' | '\u{1f66}'
        | '\u{1f67}' | '\u{1f68}' | '\u{1f69}' | '\u{1f6a}' | '\u{1f6b}' | '\u{1f6c}'
        | '\u{1f6d}' | '\u{1f6e}' | '\u{1f6f}' | '\u{1fa0}' | '\u{1fa1}' | '\u{1fa2}'
        | '\u{1fa3}' | '\u{1fa4}' | '\u{1fa5}' | '\u{1fa6}' | '\u{1fa7}' | '\u{1fa8}'
        | '\u{1fa9}' | '\u{1faa}' | '\u{1fab}' | '\u{1fac}' | '\u{1fad}' | '\u{1fae}'
        | '\u{1faf}' | '\u{1ff0}' | '\u{1ff1}' | '\u{1ff2}' | '\u{1ff3}' | '\u{1ff4}'
        | '\u{1ff5}' | '\u{1ff6}' | '\u{1ff7}' | '\u{1ff8}' | '\u{1ff9}' | '\u{1ffa}'
        | '\u{1ffb}' | '\u{1ffc}' => 'w',
        '\u{0416}' | '\u{0436}' | '\u{0496}' | '\u{0497}' | '\u{04a6}' | '\u{04a7}'
        | '\u{04b2}' | '\u{04b3}' | '\u{04bc}' | '\u{04bd}' | '\u{04be}' | '\u{04bf}'
        | '\u{053a}' | '\u{053d}' | '\u{056a}' | '\u{1e8a}' | '\u{1e8b}' | '\u{1e8c}'
        | '\u{1e8d}' => 'x',
        '\u{0194}' | '\u{01b3}' | '\u{01b4}' | '\u{021c}' | '\u{021d}' | '\u{0232}'
        | '\u{0233}' | '\u{024e}' | '\u{024f}' | '\u{0474}' | '\u{0482}' | '\u{0484}'
        | '\u{0485}' | '\u{04b0}' | '\u{04b1}' | '\u{04f8}' | '\u{04f9}' | '\u{0545}'
        | '\u{0575}' | '\u{1e8e}' | '\u{1e8f}' | '\u{1e99}' | '\u{1ef2}' | '\u{1ef3}'
        | '\u{1ef4}' | '\u{1ef5}' | '\u{1ef6}' | '\u{1ef7}' | '\u{1ef8}' | '\u{1ef9}' => 'y',
        '\u{01b5}' | '\u{01b6}' | '\u{01b7}' | '\u{01b8}' | '\u{01b9}' | '\u{01ba}'
        | '\u{01bb}' | '\u{01ee}' | '\u{01ef}' | '\u{0224}' | '\u{0225}' | '\u{0240}'
        | '\u{1e90}' | '\u{1e91}' | '\u{1e92}' | '\u{1e93}' | '\u{1e94}' | '\u{1e95}' => 'z',
        _ => return None,
    })
}

fn leet_readings(c: char) -> Option<&'static [char]> {
    Some(match c {
        '0' => &['o'],
        '1' | '|' | '\u{00a6}' => &['i', 'l'],
        '2' => &['s', 'z'],
        '3' | '\u{20ac}' => &['e'],
        '4' | '@' => &['a'],
        '5' | '$' | '\u{00a7}' => &['s'],
        '6' => &['b', 'g', 'i'],
        '7' | '+' | '\u{2020}' | '\u{2021}' => &['t'],
        '8' => &['b'],
        '9' => &['g', 'q'],
        '!' | '\u{00a1}' => &['i'],
        '\u{00a2}' => &['o', 'c'],
        '\u{00a9}' => &['c', 'o'],
        '\u{00a3}' => &['a', 'l'],
        '\u{00a5}' => &['y'],
        '\u{00ae}' => &['r'],
        '\u{20bd}' => &['p'],
        '\u{20b9}' => &['r'],
        // Currency block as a category, not the
        // listed kin: every currency sign reads as
        // the letter it is built from (`\u{20bf}` b,
        // `\u{20b1}` p), so a gap in the block
        // cannot leak while its neighbour judges.
        '\u{20a0}' | '\u{20a1}' | '\u{20a2}' | '\u{20b5}' => &['c'],
        '\u{20a3}' => &['f'],
        '\u{20a4}' | '\u{20b6}' | '\u{20be}' => &['l'],
        '\u{20a5}' | '\u{20bc}' => &['m'],
        '\u{20a6}' | '\u{20bb}' => &['n'],
        '\u{20a7}' | '\u{20b0}' => &['p'],
        '\u{20a8}' => &['r'],
        '\u{20a9}' => &['w'],
        '\u{20aa}' | '\u{20b7}' => &['s'],
        '\u{20ab}' | '\u{20af}' => &['d'],
        '\u{20ad}' => &['k'],
        '\u{20ae}' | '\u{20b8}' | '\u{20ba}' => &['t'],
        '\u{20b1}' => &['p'],
        '\u{20b2}' => &['g'],
        '\u{20b3}' => &['a'],
        '\u{20b4}' => &['h'],
        '\u{20bf}' => &['b'],
        // Latin-1 symbol kin and superscript /
        // subscript digits: `t\u{00b0}kenx`,
        // `t\u{00a4}kenx`, `log\u{00b9}nx` /
        // `log\u{00b2}nx` / `log\u{00b3}nx` judge
        // like their listed twins. A superscript
        // digit also reads as the splice letter
        // `i`, matching its position in the word.
        '\u{00b0}' | '\u{00a4}' => &['o'],
        '\u{00b6}' => &['p', 'a'],
        '\u{00b9}' => &['i', 'l'],
        '\u{00b2}' => &['s', 'z', 'i'],
        '\u{00b3}' => &['e', 'i'],
        '\u{2070}' => &['o'],
        '\u{2074}' => &['a', 'i'],
        '\u{2075}' => &['s', 'i'],
        '\u{2076}' => &['b', 'g', 'i'],
        '\u{2077}' => &['t', 'i'],
        '\u{2078}' => &['b', 'i'],
        '\u{2079}' => &['g', 'q', 'i'],
        '\u{2080}' => &['o'],
        '\u{2081}' => &['i', 'l'],
        '\u{2082}' => &['s', 'z', 'i'],
        '\u{2083}' => &['e', 'i'],
        '\u{2084}' => &['a', 'i'],
        '\u{2085}' => &['s', 'i'],
        '\u{2086}' => &['b', 'g', 'i'],
        '\u{2087}' => &['t', 'i'],
        '\u{2088}' => &['b', 'i'],
        '\u{2089}' => &['g', 'q', 'i'],
        _ => return None,
    })
}
/// Whether the digit run starting at `run_start`
/// sits at the head of its segment and directly
/// completes the letters behind it: at the start
/// of the key, or behind only whitespace, a
/// structural separator, or generic substitution
/// characters since the last letter, with a
/// letter immediately behind the run. A digit
/// run there completing a credential head
/// (`22oginx`, `99asswordx`) is a leading
/// substitution of the same category as the
/// single-digit form (`2oginx`, `9asswordx`),
/// however long the run is; a digit run behind
/// letters is numbering (`opt10`, `system32`,
/// `m8080`), and a digit run with a separator
/// behind it is a port or a numbered segment
/// (`example.com:8080/path`), not a head
/// spelling -- both keep their spelling,
/// standing by exact cover and the host guard
/// rather than by run length. Shared by the
/// leet-variant and pattern normalisation
/// judgements so the run cannot expire in one
/// while judging in the other.
fn digit_run_at_segment_head(chars: &[char], run_start: usize) -> bool {
    let mut run_end = run_start;
    while run_end < chars.len() && chars[run_end].is_ascii_digit() {
        run_end += 1;
    }
    if !chars.get(run_end).is_some_and(|c| c.is_alphabetic()) {
        return false;
    }
    let mut i = run_start;
    while i > 0 {
        let prev = chars[i - 1];
        if prev.is_alphabetic() || prev.is_ascii_digit() {
            return false;
        }
        if prev.is_whitespace()
            || matches!(
                prev,
                '.' | '_'
                    | '-'
                    | '/'
                    | ':'
                    | '='
                    | ';'
                    | ','
                    | '&'
                    | '?'
                    | '#'
                    | '|'
                    | '\\'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
                    | '`'
            )
        {
            return true;
        }
        i -= 1;
    }
    true
}

/// Leet/digit/symbol-substitution spellings judge
/// as their base form (`t0kenx`, `p4ssword`, `s33dx`,
/// `s3cretarydata`, `log!nx`, `mag!cx`, `log\u{00a1}nx`,
/// `\u{2020}okenx`, `t\u{00a2}kenx`, `\u{00a7}ecretx`,
/// `p\u{00a3}sswordx`, `log\u{00a6}nx`, `s6gnx`, `2ecretx`,
/// `6earerx`), like inserted-digit splices. Ambiguous
/// substitutions (`1`/`|`/`\u{00a6}` as i or l, `2` as s
/// or z, `6` as b, g, or i, `9` as g or q, `\u{00a3}` as
/// a or l) return every reading, bounded: combinations
/// are capped, and past the cap the primary reading
/// plus each single-position alternative still judge,
/// so a hostile substitution flood stays linear. A
/// digit behind a complete head word is a separator,
/// not a substitution (`token2fast` stands, matching
/// the digit+qualifier boundary), so `2`/`6`/`9` keep
/// their spelling there; the spaced sink must not wave
/// through what display and contains judge, so symbol
/// substitutions are the same category as digit
/// substitutions here, not a separate spelling list
/// per sink.
fn leet_variants(s: &str) -> Vec<String> {
    // Readings per substitution character; the first
    // is the primary reading.
    let chars: Vec<char> = s.chars().collect();
    // Substitution positions, with the digit-separator
    // guard: a `2`/`6`/`9` immediately behind a
    // complete credential/pair/foundation/benign head
    // (`token2fast`, `secretary2data`) is a separator
    // or splice the digit judgement already owns, and
    // rewriting it to a letter would glue the next
    // word onto the head and expire that boundary.
    let mut positions: Vec<usize> = Vec::new();
    // Whether the digit run being walked sits at
    // its segment head, computed once per run so
    // a digit flood stays linear.
    let mut digit_run_head = false;
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_digit() && (i == 0 || !chars[i - 1].is_ascii_digit()) {
            digit_run_head = digit_run_at_segment_head(&chars, i);
        }
        if leet_readings(c).is_none() {
            continue;
        }
        // A digit run behind letters is a number,
        // not a string of leet letters
        // (`opt12=value12` is not `optls=valueis`
        // spelling `tls` across the numbering, and
        // a port is not a head): only a single
        // digit substitutes there, exactly as in
        // the pattern judgement, where such a run
        // keeps its letter-for-letter readings
        // (`p455wordx`) without the wildcard. A
        // digit run at the head of its segment
        // substitutes like the single-digit form
        // (`22oginx` / `99asswordx` as `2oginx` /
        // `9asswordx`): the leading-substitution
        // category is the position, not the run
        // length, and benign numbering stands by
        // exact cover, not by expiring the run.
        if c.is_ascii_digit()
            && !digit_run_head
            && ((i > 0 && chars[i - 1].is_ascii_digit())
                || chars.get(i + 1).is_some_and(|n| n.is_ascii_digit()))
        {
            continue;
        }
        if matches!(c, '2' | '6' | '9') && i > 0 && chars[i - 1].is_ascii_alphabetic() {
            // Bounded suffix: head words are short, and
            // an unbounded back-scan per digit is
            // quadratic on a digit flood.
            let run: String = chars[..i]
                .iter()
                .rev()
                .take_while(|p| p.is_ascii_alphabetic())
                .take(16)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>()
                .to_ascii_lowercase();
            let behind_head = SEGMENT_CREDENTIAL_WORDS
                .iter()
                .copied()
                .chain(PAIR_COMPOUNDS.iter().map(|(head, _)| *head))
                .chain(FOUNDATION_HEADS.iter().copied())
                .chain(BENIGN_COMPOUND_WORDS.iter().copied())
                .any(|head| head.len() >= 3 && run.ends_with(head));
            if behind_head {
                continue;
            }
        }
        positions.push(i);
    }
    if positions.is_empty() {
        return Vec::new();
    }
    let build = |choice: &dyn Fn(usize, char) -> char| -> String {
        // Pointer walk over the sorted positions: a
        // binary search per character made building
        // the primary variant of a substitution
        // flood `n log n` with a large constant,
        // repeated by every sink that asks.
        let mut out = String::with_capacity(s.len());
        let mut next = 0usize;
        for (i, &c) in chars.iter().enumerate() {
            if next < positions.len() && positions[next] == i {
                out.push(choice(i, c));
                next += 1;
            } else {
                out.push(c);
            }
        }
        out
    };
    let mut out: Vec<String> = Vec::new();
    let combos: usize = positions.iter().fold(1usize, |acc, &i| {
        acc.saturating_mul(leet_readings(chars[i]).map_or(1, |r| r.len()))
    });
    if combos <= 64 && positions.len() <= 16 && s.len() <= 256 {
        // Every reading combination, odometer order.
        let mut indices = vec![0usize; positions.len()];
        loop {
            let variant = build(&|i, c| {
                let slot = positions.binary_search(&i).unwrap_or(0);
                leet_readings(c).map_or(c, |r| r[indices[slot]])
            });
            if variant != s && !out.contains(&variant) {
                out.push(variant);
            }
            let mut slot = positions.len();
            loop {
                if slot == 0 {
                    return out;
                }
                slot -= 1;
                indices[slot] += 1;
                if indices[slot] < leet_readings(chars[positions[slot]]).map_or(1, |r| r.len()) {
                    break;
                }
                indices[slot] = 0;
            }
        }
    }
    // Past the combination cap, or on a long /
    // substitution-flood input: the primary reading
    // only. Materialising one whole-string variant
    // per alternative position (plus a dedupe scan
    // per variant, plus a whole-string judgement per
    // variant) made an ambiguous flood quadratic
    // (`login` + 1,000 `1` cost seconds, + 4,000
    // cost ~a minute); alternative readings past
    // the cap are judged positionally by
    // `pattern_credential_key`, which matches heads
    // against per-character reading sets in time
    // linear in the flood length, so a double
    // alternative (`\u{00a6}o6inx11111`) still judges
    // without minting variants.
    let primary = build(&|_, c| leet_readings(c).map_or(c, |r| r[0]));
    if primary != s {
        out.push(primary);
    }
    out
}

/// Internal marker for a structural separator
/// (`/ . : = ? & ; ,` and kin) that sits inside
/// or at the head of a key spelling: it deletes
/// as a splice (`log/inx` as `loginx`) or reads
/// as the head letter it replaces (`p/sswordx`
/// as `passwordx`), exactly like a generic
/// substitution, while still counting as a
/// segment boundary for cover/host judgement so
/// a benign path or host (`theme/dark`,
/// `hello/world`, `data/guide`,
/// `docs/secretary`) cannot mint a fake head
/// across it. Private-use, so no folded spelling
/// collides with it; a literal private-use
/// character in a key is splice material of the
/// same category.
const STRUCTURAL_SPLICE: char = '\u{e000}';

/// Positional substitution judgement: match
/// credential / pair / foundation heads against
/// per-character reading sets instead of
/// materialising spelling variants. A substitution
/// character (digit leet, ASCII symbol, currency /
/// Latin-1 symbol kin, an unknown alphabetic or
/// punctuation character) reads as the letter it
/// stands for in the head -- or is deleted as a
/// splice -- so `p#sswordx`, `s?cretx`, `log~nx`,
/// `\u{20bf}earerx`, `t\u{00b0}kenx`, an unlisted
/// fold/splice neighbour, and a double alternative
/// past the variant cap (`\u{00a6}o6inx11111`) all
/// judge in time linear in the input: the match
/// state is two bitmasks over head positions, the
/// span per attempt is bounded by the head length
/// plus a deletion allowance (longer floods are
/// judged by the flood judgement), and attempts
/// start only near a substitution character. A
/// plain spelling never fires here (the segment /
/// separated judgements own it), a benign or
/// ordinary word spelled with a substitution
/// (`m0nkey`, `t0kenize`, `cap!tal`, `rap!d`)
/// stands by exact cover, a digit separator before
/// a different word (`token2fast`) stands, and a
/// host-shaped dotted run stands where the caller
/// asks for the host guard (`p4ssword.example.com`
/// on slash/colon, while assignment still judges).
fn pattern_credential_key(k: &str, host_guard: bool) -> bool {
    // The sinks judge the same key repeatedly
    // (display, separated, segment, slash, glued,
    // contains), and the positional match is the
    // expensive judgement: memoise short keys per
    // thread, bounded, so a hostile stream of
    // distinct keys cannot grow it without limit.
    // Long keys memoise too, bounded by the entry
    // cap below: the display pipeline judges the
    // same flood key in every sink, and re-running
    // the positional match per sink was the flood
    // timing trap. 512 entries of at most 8 KiB
    // bound the cache near 4 MiB per thread.
    if k.len() > 8192 {
        return pattern_credential_key_uncached(k, host_guard);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<
            std::collections::HashMap<String, [Option<bool>; 2]>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| {
        cache
            .borrow()
            .get(k)
            .and_then(|slots| slots[host_guard as usize])
    }) {
        return verdict;
    }
    let verdict = pattern_credential_key_uncached(k, host_guard);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.entry(k.to_string()).or_insert([None, None])[host_guard as usize] = Some(verdict);
    });
    verdict
}

fn pattern_credential_key_uncached(k: &str, host_guard: bool) -> bool {
    // Plain letters / spaces only: no substitution
    // participates, the plain judgements own it.
    if k.bytes().all(|b| b.is_ascii_alphabetic() || b == b' ') {
        return false;
    }
    // Encoded/fullwidth structural pair stands
    // like its literal twin: the substitution
    // material spelling `&#35;&#35;flurpx` or
    // `&#45;&#45;verbose` is not a synthetic
    // marker, it is the recorded structural
    // syntax (`##flurpx`, `--verbose`) in another
    // spelling, and the pattern judgement must
    // not resurrect a verdict every key sink
    // stands on the decoded form. Narrow: only
    // when the spelling actually decodes to a
    // structural pair at a boundary and the
    // decoded form stands in every key sink (a
    // credential rest, `&#35;&#35;passwordx`,
    // judges there and keeps judging here); a
    // judging pair's encoded spelling
    // (`&excl;&excl;verbose`) decodes to a
    // non-structural pair and is untouched. The
    // decoded form is stable under decoding, so
    // the sink judgements below cannot recurse
    // back into this guard.
    if decoded_structural_pair_stands(k) {
        return false;
    }
    let dec = decode_percent_rounds(k, 2);
    // Keep splice characters visible to the pattern
    // judgement as a generic substitution: the fold
    // deletes an internal splice and turns a trailing
    // run into a plain `x` (`login\u{02c2}` -> `loginx`),
    // which erases the substitution the segment sink
    // needs to judge a pair head with a splice tail,
    // while display/separated judge the folded form.
    let dec: String = dec
        .chars()
        .map(|c| if is_splice_char(c) { '\u{00a6}' } else { c })
        .collect();
    let folded = fold_key_accents(dec.trim_start_matches('-'));
    if pattern_credential_key_folded(&folded, host_guard) {
        return true;
    }
    // A digit run is one substitution unit at
    // every position and run length, not only at
    // its segment head: interior `p99sswordx` /
    // `log99nx` / `t99kenx` judge like their
    // single-digit twins (`p9sswordx`), and a
    // separator behind the run (`22-oginx`,
    // `22.oginx`, `22/oginx`) judges like
    // `2-oginx`, because the run completes or
    // splices the head as one unit however many
    // digits spell it. Judge the collapsed form
    // alongside the original spelling, never
    // instead of it: the letter-for-letter leet
    // reading (`p455wordx` as `password`) is the
    // same run read the other way, and benign
    // numbering / hosts keep standing by exact
    // cover and the host guard on both forms
    // (`2024guide`, `22-guide`, `cap99tal`,
    // `example.com:8080/path`), not by run
    // length. A run with no letter behind it
    // (trailing numbering, a port or year before
    // another number) is not collapsed.
    collapse_digit_runs(&folded)
        .is_some_and(|collapsed| pattern_credential_key_folded(&collapsed, host_guard))
}

/// Collapse each digit run of length at least
/// two that has a letter behind it -- directly,
/// or behind structural separators -- to a
/// single generic substitution, in one linear
/// pass: the run-as-one-unit spelling the
/// pattern judgement also reads. Single digits
/// keep their existing judgement exactly, and a
/// run with no letter behind it (trailing
/// numbering `opt10`, a version or time before
/// another number) keeps its spelling.
fn collapse_digit_runs(folded: &str) -> Option<String> {
    // Byte pre-scan, no allocation: most keys carry
    // no collapsible run, and a digit flood with no
    // letter behind it (`login` + `1`x4000) must not
    // mint a second spelling per judgement.
    {
        let bytes = folded.as_bytes();
        let mut collapsible = false;
        let mut i = 0usize;
        while i < bytes.len() {
            if !bytes[i].is_ascii_digit() {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i - start < 2 {
                continue;
            }
            let mut j = i;
            while j < bytes.len()
                && matches!(
                    bytes[j],
                    b'.' | b'_'
                        | b'-'
                        | b'/'
                        | b':'
                        | b'='
                        | b';'
                        | b','
                        | b'&'
                        | b'?'
                        | b'#'
                        | b'|'
                        | b'\\'
                        | b'('
                        | b')'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'<'
                        | b'>'
                        | b'"'
                        | b'\''
                        | b'`'
                )
            {
                j += 1;
            }
            if bytes
                .get(j)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b >= 0x80)
            {
                collapsible = true;
                break;
            }
        }
        if !collapsible {
            return None;
        }
    }
    let chars: Vec<char> = folded.chars().collect();
    let mut out = String::with_capacity(folded.len());
    let mut i = 0usize;
    while i < chars.len() {
        if !chars[i].is_ascii_digit() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        let letter_behind = chars.get(i).is_some_and(|c| c.is_alphabetic()) || {
            let mut j = i;
            while j < chars.len()
                && matches!(
                    chars[j],
                    '.' | '_'
                        | '-'
                        | '/'
                        | ':'
                        | '='
                        | ';'
                        | ','
                        | '&'
                        | '?'
                        | '#'
                        | '|'
                        | '\\'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '<'
                        | '>'
                        | '"'
                        | '\''
                        | '`'
                )
            {
                j += 1;
            }
            j > i && chars.get(j).is_some_and(|c| c.is_alphabetic())
        };
        if i - start >= 2 && letter_behind {
            out.push('\u{00a6}');
        } else {
            out.extend(&chars[start..i]);
        }
    }
    Some(out)
}

fn pattern_credential_key_folded(folded: &str, host_guard: bool) -> bool {
    // Category judgement for splices by position,
    // not by a separator / whitespace / leet list:
    // a run of non-letter characters followed by a
    // letter is substitution material whatever
    // costume it wears and wherever it sits --
    // internal (`log'inx`, `p#sswordx`, `p2sswordx`,
    // a whitespace-class splice `log\u{a0}inx`), a
    // structural separator spliced inside the head
    // (`log/inx`, `log?inx`, `p/sswordx`,
    // `p.sswordx`, `t/kenx`, percent-encoded forms
    // decoded above), or leading, completing the
    // head at its first letter (`2oginx`,
    // `9asswordx`, `'loginx`, `"tokenx`, exactly
    // like internal `p2sswordx` and leading
    // `1loginx`). Normalise the run before the DP:
    // structural separators to the structural
    // marker (deletable/wildcard in the match,
    // still a segment boundary for cover/host
    // judgement, so `theme/dark`, `hello/world`,
    // `data/guide`, and dotted hosts cannot mint a
    // fake head across it), everything else to the
    // generic substitution. A run with no letter
    // behind it keeps its spelling, so benign
    // numbering (`opt10`, `system32`) and a
    // trailing separator (`login#`) stand, benign
    // neighbours stand by exact cover
    // (`sec'retary`, `'secretary`, `m0nkey`,
    // `cap1tal`), and a digit separator before a
    // different word stands (`token2fast`: the
    // substitution sits behind the complete head,
    // with no qualifier tail behind it). ASCII
    // whitespace is a token boundary: only the
    // sub-run behind the last whitespace (the next
    // token's leading substitution) normalises.
    let raw: Vec<char> = folded.chars().map(|c| c.to_ascii_lowercase()).collect();
    let mut normalised = raw.clone();
    {
        let mut i = 0usize;
        while i < raw.len() {
            if raw[i].is_ascii_lowercase() {
                i += 1;
                continue;
            }
            let start = i;
            while i < raw.len() && !raw[i].is_ascii_lowercase() {
                i += 1;
            }
            if i >= raw.len() {
                break;
            }
            let suffix_start = raw[start..i]
                .iter()
                .rposition(|c| c.is_ascii_whitespace())
                .map_or(start, |pos| start + pos + 1);
            // Whether the digit run being walked
            // sits at its segment head, computed
            // once per run so a digit flood stays
            // linear.
            let mut digit_run_head = false;
            for idx in suffix_start..i {
                if raw[idx].is_ascii_digit() && (idx == 0 || !raw[idx - 1].is_ascii_digit()) {
                    digit_run_head = digit_run_at_segment_head(&raw, idx);
                }
                // A digit run behind letters is a
                // number, not a string of wildcard
                // letters: a port
                // (`example.com:8080/path`) or a year
                // must not spell most of a head
                // (`m` + `8080` as `magic`) across a
                // host boundary. A single digit still
                // substitutes (`p2sswordx`, `2oginx`),
                // and such a run keeps its leet
                // readings in the DP (`p455wordx`
                // reads `password` letter for letter),
                // so only the wildcard reading of a
                // number behind letters expires. A
                // digit run at the head of its
                // segment normalises like the
                // single-digit leading substitution
                // (`22oginx` / `99asswordx` as
                // `2oginx` / `9asswordx`, any run
                // length): the category is the
                // leading position completing the
                // head, and benign numbering
                // (`opt10`, `system32`, ports) stands
                // by exact cover and the host guard,
                // not by run length. The run
                // compression below caps a digit
                // flood to eight substitutions, so
                // the scan stays bounded.
                if raw[idx].is_ascii_digit()
                    && !digit_run_head
                    && ((idx > 0 && raw[idx - 1].is_ascii_digit())
                        || (idx + 1 < raw.len() && raw[idx + 1].is_ascii_digit()))
                {
                    continue;
                }
                let slot = &mut normalised[idx];
                *slot = if matches!(
                    *slot,
                    '.' | '_'
                        | '-'
                        | '/'
                        | ':'
                        | '='
                        | ';'
                        | ','
                        | '&'
                        | '?'
                        | '#'
                        | '|'
                        | '\\'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '<'
                        | '>'
                        | '"'
                        | '\''
                        | '`'
                ) || *slot == STRUCTURAL_SPLICE
                {
                    STRUCTURAL_SPLICE
                } else {
                    '\u{00a6}'
                };
            }
        }
    }
    // Compress long runs before judging: a
    // substitution flood (`login` + 4,000 `1`, or
    // the alternating `login` + `1|` x2,000 /
    // `|!` x2,000 / `12` x2,000) otherwise mints a
    // candidate start per flood character, each
    // rescanning the head table, which is
    // quadratic in flood length across the sinks
    // that call this judgement -- and the key is
    // past every memo cap, so no sink caches it.
    // Eight copies preserve every verdict: a head
    // span is bounded by its length plus the
    // deletion allowance, a sole-substitution tail
    // stays sole, and a buried head keeps its
    // spelling (`111` + `loginx` + `111`). The
    // bound is on the substitution run as a
    // category, not on same-character runs alone,
    // so an alternating flood short-circuits
    // exactly like a repeated-character flood.
    let mut chars: Vec<char> = Vec::new();
    let mut run = 0usize;
    let mut sub_run = 0usize;
    for c in normalised {
        // A run of structural separators is one
        // boundary, however many separator
        // characters spell it (`https://`,
        // `C:\`, `log//inx`): collapsing it to a
        // single marker keeps a separator run from
        // wildcarding most of a head across a
        // path/host boundary (`https://example`
        // spelling a foreign password head out of
        // `s` + `://` + `e`), while a single
        // structural splice inside a head still
        // deletes/wildcards exactly as before.
        if c == STRUCTURAL_SPLICE && chars.last() == Some(&STRUCTURAL_SPLICE) {
            continue;
        }
        if chars.last() == Some(&c) {
            run += 1;
        } else {
            run = 1;
        }
        if !c.is_ascii_lowercase() && !c.is_whitespace() {
            sub_run += 1;
        } else {
            sub_run = 0;
        }
        if run <= 8 && sub_run <= 8 {
            chars.push(c);
        }
    }
    let n = chars.len();
    if n == 0 {
        return false;
    }
    let is_plain = |c: char| c.is_ascii_lowercase();
    let is_hard_sep = |c: char| {
        c == STRUCTURAL_SPLICE
            || c.is_whitespace()
            || matches!(
                c,
                '.' | '_'
                    | '-'
                    | '/'
                    | ':'
                    | '='
                    | ';'
                    | ','
                    | '&'
                    | '?'
                    | '#'
                    | '|'
                    | '\\'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
                    | '`'
            )
    };
    // A substitution character is anything that is
    // not a plain letter and not whitespace: digit
    // / symbol leet, an unknown letter or punct, a
    // joiner that may delete inside a compound.
    let is_sub = |c: char| !is_plain(c) && !c.is_whitespace();
    if !chars.iter().any(|&c| is_sub(c)) {
        return false;
    }
    if host_guard && folded.contains('.') {
        // A dotted host keeps its shape when a
        // scheme, userinfo, path, port, query, or
        // fragment surrounds it
        // (`https://example.com:8080/path`,
        // `https://[redacted]@example.com/x`,
        // `password.example.com/guide`,
        // `api.example.org:8443/v1`): judge the
        // final label of the authority's host part
        // alone, not the scheme or the text after
        // the last dot overall. The authority is
        // what sits between `://` (when a scheme
        // spells one) and the first path/query/
        // fragment separator; userinfo ends at the
        // last `@`, the port starts at the first
        // `:` behind the host.
        let after_scheme = folded.split_once("://").map_or(folded, |(_, rest)| rest);
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_scheme);
        let host_port = authority
            .rsplit_once('@')
            .map_or(authority, |(_, rest)| rest);
        let host_part = host_port.split(':').next().unwrap_or(host_port);
        let final_label = host_part
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if host_final_label(&final_label) {
            return false;
        }
    }
    // Head vocabulary by kind: 0 full (segment /
    // slash / pair compound), 1 pair head, 2
    // foundation, 3 qualifier-only.
    const COMPOUND_HEADS: &[&str] = &[
        "magiclink",
        "magicurl",
        "signedurl",
        "signedlink",
        "presignedurl",
        "presignedlink",
        "loginlink",
        "loginurl",
        "signinlink",
        "signinurl",
        "passwordlesslink",
        "passwordlessurl",
        "resetlink",
        "reseturl",
        "seedphrase",
        "mnemonicphrase",
        "recoveryphrase",
        "recoverykey",
        "backupkey",
        "backupphrase",
        "databaseurl",
        "redisurl",
        "connectionstring",
        "depasse",
        "securityanswer",
        "authenticationinfo",
        "wwwauthenticate",
        "proxyauthenticate",
        "truststore",
    ];
    static HEADS: std::sync::OnceLock<[Vec<(&'static str, u8, [u32; 26], [u32; 10])>; 26]> =
        std::sync::OnceLock::new();
    let heads_by_first = HEADS.get_or_init(|| {
        let mut heads: Vec<(&str, u8)> = Vec::new();
        for h in SEGMENT_CREDENTIAL_WORDS
            .iter()
            .copied()
            .chain(COMPOUND_HEADS.iter().copied())
            .chain(
                SLASH_SECRET_KEYS
                    .iter()
                    .copied()
                    .filter(|h| h.bytes().all(|b| b.is_ascii_alphabetic())),
            )
        {
            if !heads.iter().any(|(x, _)| *x == h) {
                heads.push((h, 0));
            }
        }
        for (head, _) in PAIR_COMPOUNDS {
            if !heads.iter().any(|(x, _)| x == head) {
                heads.push((head, 1));
            }
        }
        for h in FOUNDATION_HEADS {
            if !heads.iter().any(|(x, _)| x == h) {
                heads.push((h, 2));
            }
        }
        for h in VALUE_QUALIFIER_WORDS
            .iter()
            .copied()
            .chain(PAIR_COMPOUNDS.iter().map(|(_, tail)| *tail))
        {
            if !heads.iter().any(|(x, _)| *x == h) {
                heads.push((h, 3));
            }
        }
        heads.sort_by_key(|(h, _)| std::cmp::Reverse(h.len()));
        let mut by_first: [Vec<(&'static str, u8, [u32; 26], [u32; 10])>; 26] =
            std::array::from_fn(|_| Vec::new());
        for (h, kind) in heads {
            // Per-letter / per-digit head-position
            // masks, built once.
            let mut letter_masks = [0u32; 26];
            let mut digit_masks = [0u32; 10];
            for (j, letter) in h.bytes().enumerate() {
                if letter.is_ascii_lowercase() {
                    letter_masks[(letter - b'a') as usize] |= 1u32 << j;
                } else if letter.is_ascii_digit() {
                    digit_masks[(letter - b'0') as usize] |= 1u32 << j;
                    if let Some(readings) = leet_readings(letter as char) {
                        for r in readings {
                            letter_masks[(*r as u8 - b'a') as usize] |= 1u32 << j;
                        }
                    }
                }
            }
            let entry = (h, kind, letter_masks, digit_masks);
            let first = h.as_bytes()[0];
            if first.is_ascii_lowercase() {
                by_first[(first - b'a') as usize].push(entry);
            } else if let Some(readings) = leet_readings(first as char) {
                // Digit-start head (`2fa`): filed under
                // each reading letter, so a digit or a
                // reading-letter spelling reaches it.
                for r in readings {
                    by_first[(*r as u8 - b'a') as usize].push(entry);
                }
            }
        }
        by_first
    });
    // Candidate starts: near a substitution
    // character (the match must use one, in the
    // head or as its sole tail).
    let mut candidate_intervals: Vec<(usize, usize)> = Vec::new();
    for (q, &c) in chars.iter().enumerate() {
        if is_sub(c) {
            let lo = q.saturating_sub(56);
            match candidate_intervals.last_mut() {
                Some((_, hi)) if lo <= *hi + 1 => *hi = q,
                _ => candidate_intervals.push((lo, q)),
            }
        }
    }
    // Exact benign / ordinary cover: the segment
    // spelled with substitutions is exactly that
    // word (plural allowed), so its inner head
    // stands (`m0nkey`, `s3cretary`, `cap!tal`).
    const ORDINARY_COVER: &[&str] = &[
        "metadata",
        "context",
        "profile",
        "filepath",
        "database",
        "activ",
        "active",
        "archiv",
        "archive",
        "archival",
        "macintosh",
        "tagline",
        "randomly",
        "vaulted",
        "curved",
        "computer",
        "almanac",
        "tarmac",
        "sumac",
        "stomach",
        "salty",
        "peppery",
        "rapid",
        "capital",
        "shipping",
        "signal",
        "opinion",
        "passage",
        "vintage",
        "hostage",
        "outside",
        "democracy",
        "keystone",
        "hotkey",
        "demo",
        "theme",
        "guide",
        "include",
    ];
    static COVER_TARGETS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    let cover_targets = COVER_TARGETS.get_or_init(|| {
        BENIGN_COMPOUND_WORDS
            .iter()
            .copied()
            .chain(ORDINARY_COVER.iter().copied())
            .flat_map(|word| [word.to_string(), format!("{word}s"), format!("{word}es")])
            .collect()
    });
    let segment_covered_inner = |seg: &[char]| -> bool {
        if seg.len() > 48 {
            return false;
        }
        cover_targets.iter().any(|target| {
            seg.len() <= target.len() + 32 && pattern_exact(seg, target, &is_plain, &is_hard_sep)
        })
    };
    let mut cover_cache: Vec<(usize, usize, bool)> = Vec::new();
    let segment_covered = |seg: &[char],
                           cache: &mut Vec<(usize, usize, bool)>,
                           seg_start: usize,
                           tail_end: usize|
     -> bool {
        if let Some((_, _, verdict)) = cache
            .iter()
            .find(|(a, b, _)| *a == seg_start && *b == tail_end)
        {
            return *verdict;
        }
        let verdict = segment_covered_inner(seg);
        cache.push((seg_start, tail_end, verdict));
        verdict
    };
    // A substitution at the head of its segment
    // (start of key, or behind whitespace / a
    // structural boundary) is a leading
    // substitution completing the head at its
    // first letter; one buried behind letters is
    // an internal splice. The category is the
    // position, not the character.
    let leading_sub_start = |start: usize| {
        start == 0 || chars[start - 1].is_whitespace() || is_hard_sep(chars[start - 1])
    };
    // A generative `x` tail is a tail unit -- an
    // `x` run, a short `xy` tail, or `x` plus a
    // qualifier/credential word -- not an ordinary
    // word that merely starts with `x`
    // (`@example` is not `de` + `xample`,
    // `mac/xample` is not `macx`).
    let generative_x_word = |word: &str| {
        word.starts_with('x')
            && (word.bytes().all(|b| b == b'x')
                || word.len() <= 2
                || VALUE_QUALIFIER_WORDS
                    .iter()
                    .any(|w| word[1..].starts_with(w))
                || SEGMENT_CREDENTIAL_WORDS
                    .iter()
                    .any(|w| word[1..].starts_with(w)))
    };
    for (interval_lo, interval_hi) in candidate_intervals {
        for start in interval_lo..=interval_hi {
            let first = chars[start];
            if first.is_whitespace()
                // A structural marker behind letters
                // is a path/host boundary, not a head
                // start (`docs/secretary`,
                // `theme/dark` stand); a leading one
                // is the head's first-letter
                // substitution (`'loginx`).
                || (first == STRUCTURAL_SPLICE && !leading_sub_start(start))
                || matches!(
                    first,
                    '.' | '_'
                        | '-'
                        | '/'
                        | ':'
                        | '='
                        | ';'
                        | ','
                        | '\\'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '<'
                        | '>'
                        | '"'
                        | '\''
                        | '`'
                )
            {
                continue;
            }
            // Segment bounds around the attempt.
            let seg_start = (0..start)
                .rev()
                .find(|&i| is_hard_sep(chars[i]))
                .map_or(0, |i| i + 1);
            let prefix_len = start - seg_start;
            // Heads whose first letter this character
            // can read as; a wildcard substitution can
            // start any head.
            let relevant: std::borrow::Cow<'_, [(&str, u8, [u32; 26], [u32; 10])]> =
                if first.is_ascii_lowercase() {
                    std::borrow::Cow::Borrowed(&heads_by_first[(first as u8 - b'a') as usize])
                } else if first.is_ascii_digit() {
                    let mut owned = Vec::new();
                    if let Some(readings) = leet_readings(first) {
                        for r in readings {
                            owned.extend_from_slice(&heads_by_first[(*r as u8 - b'a') as usize]);
                        }
                    }
                    std::borrow::Cow::Owned(owned)
                } else {
                    // A wildcard symbol may start a
                    // head it does not read as
                    // (`#asswordx`), but not a short
                    // head buried behind letters:
                    // `@example` is not the pair head
                    // `de` spelled with a symbol, and
                    // counting it redacted the benign
                    // word after a redacted URL. A
                    // leading substitution keeps every
                    // head, short ones included
                    // (`'keyx`, `2oginx`): it completes
                    // the head at its first letter by
                    // position, whatever digit or quote
                    // spells it, and the short-head
                    // guard below still requires the
                    // rest of the head spelled exact.
                    // Short heads also start on a
                    // listed reading, and an unknown
                    // alphabetic character keeps every
                    // head, like a fold neighbour.
                    let readings = leet_readings(first);
                    let leading = leading_sub_start(start);
                    let mut owned = Vec::new();
                    for group in heads_by_first {
                        owned.extend(group.iter().copied().filter(|(head, ..)| {
                            leading
                                || first.is_alphabetic()
                                || head.len() >= 4
                                || readings.is_some_and(|r| {
                                    r.iter().any(|letter| head.as_bytes()[0] == *letter as u8)
                                })
                        }));
                    }
                    std::borrow::Cow::Owned(owned)
                };
            for &(head, kind, letter_masks, digit_masks) in relevant.iter() {
                // Bitmask DP over head positions, split
                // by whether a substitution has been
                // used. Span bounded: head length plus
                // a deletion allowance.
                let hlen = head.len();
                let span_end = (start + hlen + 32).min(n);
                let all_positions = (1u32 << hlen) - 1;
                // Masks by (substitution used, separator
                // crossing): 0 no crossing, 1 crossed
                // with fewer than two head letters on a
                // side (`password.example` must not match
                // pair head `de` across the dot), 2
                // crossed as a compound (`seed.phrase`,
                // `magic_link`, `pass-word`).
                let mut masks = [[1u32, 0, 0], [0u32, 0, 0]];
                let mut i = start;
                loop {
                    // Completion at i: head matched
                    // chars[start..i].
                    for (used_idx, row) in masks.iter().enumerate() {
                        for (_crossed, &mask) in row.iter().enumerate() {
                            // A structural separator
                            // crossed with fewer than two
                            // head letters on a side
                            // (`p/sswordx`, `t/kenx`,
                            // `s/cretx`) completes the
                            // head exactly like a compound
                            // crossing (`seed.phrase`):
                            // the separator position is
                            // not a spelling boundary the
                            // judgement may expire on.
                            // Fake short heads across a
                            // boundary (`theme/dark` ->
                            // `id`, `password.example` ->
                            // `de`) are stopped by the
                            // short-head guard and exact
                            // cover below, not by expiring
                            // the crossing category.
                            if mask & (1u32 << hlen) == 0 {
                                continue;
                            }
                            let used_sub = used_idx == 1;
                            let tail_end = (i..n).find(|&j| is_hard_sep(chars[j])).unwrap_or(n);
                            let tail = &chars[i..tail_end];
                            // A value separator behind a
                            // plain head (`user:` in a URL
                            // authority) is not a
                            // substitution tail: the
                            // separator judgements own it,
                            // and counting it here redacted
                            // the benign word after a
                            // redacted URL.
                            let sole_sub_tail = (tail.is_empty()
                                && i < n
                                && is_sub(chars[i])
                                && !is_hard_sep(chars[i])
                                && (i + 1 >= n || is_hard_sep(chars[i + 1])))
                                || (!tail.is_empty()
                                    && tail.iter().all(|&c| is_sub(c) && !is_plain(c)));
                            // A substitution run behind the
                            // head carrying a generative /
                            // qualifier / credential tail
                            // (`mac'x`, `secretary\u{a0}data`,
                            // `login'link`, and the
                            // structural spelling of the
                            // same tail `login/x`,
                            // `magic/data`, `mac/x`)
                            // participates exactly like a
                            // substitution inside the head;
                            // a benign remainder
                            // (`mac'intosh`,
                            // `password.example`,
                            // `data/guide`) does not. The
                            // tail word is read past the
                            // substitution run, bounded:
                            // qualifier words are short,
                            // and a padded tail
                            // (`login/` + `x`x200) judges
                            // on its first letters.
                            let tail_after_subs: String = chars[i..]
                                .iter()
                                .skip_while(|&&c| is_sub(c))
                                .take_while(|&&c| is_plain(c))
                                .take(48)
                                .collect();
                            let sub_tail_qualifier = chars.get(i).is_some_and(|&c| is_sub(c))
                                && !tail_after_subs.is_empty()
                                && (generative_x_word(&tail_after_subs)
                                    || VALUE_QUALIFIER_WORDS
                                        .iter()
                                        .any(|w| tail_after_subs.starts_with(w))
                                    || SEGMENT_CREDENTIAL_WORDS
                                        .iter()
                                        .any(|w| tail_after_subs.starts_with(w))
                                    || PAIR_COMPOUNDS.iter().any(|(h, t)| {
                                        *h == head && tail_after_subs.starts_with(t)
                                    }));
                            if !used_sub && !sole_sub_tail && !sub_tail_qualifier {
                                continue;
                            }
                            // A qualifier-only word behind
                            // a structural boundary is a
                            // separate segment word, not a
                            // prefixed qualifier
                            // (`--opt0=value0` is not
                            // `opt` + `value`): qualifier
                            // heads judge prefixed inside
                            // one segment (`xyzdatax`,
                            // `secretary\u{a0}data`), never by
                            // deleting across a path/value
                            // separator to reach the next
                            // segment's word.
                            if kind == 3 && chars[start..i].contains(&STRUCTURAL_SPLICE) {
                                continue;
                            }
                            // Digit separator before a
                            // different word stands
                            // (`token2fast`, `token2keyboard`).
                            if tail.len() >= 4
                                && (matches!(tail[0], '2' | '6' | '9')
                                    || (tail[0] == '\u{00a6}' && !used_sub))
                                && tail[1..].iter().all(|&c| is_plain(c))
                            {
                                let word: String = tail[1..].iter().collect();
                                // Normalisation turns a digit
                                // separator into the generic
                                // substitution, so the benign
                                // different word behind a plain
                                // complete head (`token2keyboard`
                                // -> `token\u{00a6}keyboard`) must
                                // stand by exact benign cover,
                                // while a qualifier tail
                                // (`secretary\u{a0}data`) still
                                // judges below.
                                if BENIGN_COMPOUND_WORDS.contains(&word.as_str())
                                    || (!VALUE_QUALIFIER_WORDS.contains(&word.as_str())
                                        && !SEGMENT_CREDENTIAL_WORDS.contains(&word.as_str())
                                        && !PAIR_COMPOUNDS
                                            .iter()
                                            .any(|(h, t)| *h == word || *t == word))
                                {
                                    continue;
                                }
                            }
                            // A digit-start head buried in a
                            // longer word (`token2fast` contains
                            // `2fa` + `st`) is the digit
                            // separator boundary, not a head.
                            if head.as_bytes()[0].is_ascii_digit()
                                && prefix_len > 0
                                && tail.len() >= 2
                                && tail.iter().all(|&c| is_plain(c))
                            {
                                continue;
                            }
                            let tail_starts_x =
                                chars[i..].iter().skip_while(|&&c| is_sub(c)).next() == Some(&'x');
                            // A short head completed by a
                            // normalised substitution as a
                            // wildcard letter is a fake head
                            // across a separator/numbering
                            // boundary (`opt10` -> `tpm`,
                            // `https_host` -> `psk`,
                            // `theme/dark` -> `id`): short
                            // heads judge on their spelling
                            // or a sole substitution tail,
                            // not on a wildcard letter
                            // buried behind other letters.
                            // Three positional shapes are
                            // real heads, not fakes: a
                            // four-letter head spelled exact
                            // but for a leading splice
                            // (`secretary\u{a0}data`: splice +
                            // `dat`); a leading substitution
                            // with the rest of the head
                            // spelled exact (`'keyx`,
                            // `2apix`); and a single splice
                            // inside a short head at its
                            // segment start carrying a
                            // generative tail (`k/eyx`,
                            // `s/shx`, `a/pix`), where no
                            // benign prefix letters mint
                            // the head across a boundary.
                            if head.len() <= 4 && chars[start..i].iter().any(|&c| is_sub(c)) {
                                let rest: String = chars[start + 1..i].iter().collect();
                                let tail_word: String =
                                    tail.iter().take_while(|&&c| is_plain(c)).take(48).collect();
                                // A leading short head needs
                                // a generative tail or no
                                // tail (`'keyx`, `'key`): an
                                // ordinary word behind a
                                // quote/boundary (`'windows`
                                // is not `pw` + `indows`)
                                // stands.
                                let generative_tail = tail.is_empty()
                                    || generative_x_word(&tail_word)
                                    || sub_tail_qualifier
                                    || VALUE_QUALIFIER_WORDS
                                        .iter()
                                        .any(|w| tail_word.starts_with(w))
                                    || SEGMENT_CREDENTIAL_WORDS
                                        .iter()
                                        .any(|w| tail_word.starts_with(w));
                                let legacy_exact =
                                    (head.len() == 4 && is_sub(chars[start]) && rest == head[1..])
                                        || rest == head;
                                let leading_exact = is_sub(chars[start])
                                    && leading_sub_start(start)
                                    && (rest == head || rest == head[1..])
                                    && generative_tail;
                                let segment_start_splice = prefix_len == 0
                                    && chars[start..i].iter().filter(|&&c| is_sub(c)).count() == 1
                                    && generative_tail
                                    && !tail.is_empty();
                                // A short head at its segment
                                // start spelled letter-for-letter
                                // by substitution readings
                                // (`s33dx` is `seed` + `x`, each
                                // digit reading as the head
                                // letter it replaces) is a real
                                // spelling, not a wildcard fake:
                                // the same readings buried behind
                                // benign prefix letters
                                // (`opt12=value12` minting `tls`)
                                // stay blocked by the prefix
                                // condition.
                                let spelled_by_readings = prefix_len == 0
                                    && i - start == head.len()
                                    && generative_tail
                                    && !tail.is_empty()
                                    && chars[start..i].iter().zip(head.chars()).all(|(&c, h)| {
                                        c == h || leet_readings(c).is_some_and(|r| r.contains(&h))
                                    });
                                if !(legacy_exact
                                    || leading_exact
                                    || segment_start_splice
                                    || spelled_by_readings)
                                {
                                    continue;
                                }
                            }
                            if segment_covered(
                                &chars[seg_start..tail_end],
                                &mut cover_cache,
                                seg_start,
                                tail_end,
                            ) {
                                continue;
                            }
                            let qualifier_tail = if kind == 1 || kind == 2 {
                                // Bounded tail reads: a
                                // padded tail judges on its
                                // first letters, and exact
                                // next-segment equality only
                                // needs qualifier length.
                                let tail_str: String =
                                    tail.iter().skip_while(|&&c| is_sub(c)).take(64).collect();
                                let next_segment: String = if i < n && is_hard_sep(chars[i]) {
                                    chars[i + 1..]
                                        .iter()
                                        .take_while(|&&c| !is_hard_sep(c))
                                        .take(64)
                                        .collect()
                                } else {
                                    String::new()
                                };
                                VALUE_QUALIFIER_WORDS
                                    .iter()
                                    .any(|w| tail_str.starts_with(w) || next_segment == *w)
                                    || PAIR_COMPOUNDS.iter().any(|(h, t)| {
                                        *h == head
                                            && (tail_str.starts_with(t) || next_segment == *t)
                                    })
                                    || SEGMENT_CREDENTIAL_WORDS
                                        .iter()
                                        .any(|w| tail_str.starts_with(w))
                            } else {
                                false
                            };
                            let fire = match kind {
                                // Full head: bare, tailed, or
                                // prefixed, once a substitution
                                // participates.
                                0 => true,
                                // Pair head: needs a prefix, a
                                // tail, or its pair tail; the
                                // bare head stands.
                                1 => {
                                    prefix_len > 0
                                        || !tail.is_empty()
                                        || sole_sub_tail
                                        || sub_tail_qualifier
                                        || qualifier_tail
                                }
                                // Foundation: prefixed, or a
                                // generative / qualifier tail;
                                // bare and ordinary-suffix
                                // forms stand.
                                2 => {
                                    prefix_len > 0
                                        || sole_sub_tail
                                        || tail_starts_x
                                        || sub_tail_qualifier
                                        || qualifier_tail
                                }
                                // Qualifier-only: prefixed.
                                _ => prefix_len > 0,
                            };
                            if fire {
                                return true;
                            }
                        }
                    }
                    if i >= span_end {
                        break;
                    }
                    let c = chars[i];
                    let mut next = [[0u32, 0, 0], [0u32, 0, 0]];
                    for (used_idx, row) in masks.iter().enumerate() {
                        for (crossed, &mask) in row.iter().enumerate() {
                            if mask == 0 {
                                continue;
                            }
                            // Consume c as the next head
                            // letter.
                            let consume_mask = if c.is_ascii_lowercase() {
                                letter_masks[(c as u8 - b'a') as usize]
                            } else if c.is_ascii_digit() {
                                digit_masks[(c as u8 - b'0') as usize]
                                    | leet_readings(c).map_or(0, |readings| {
                                        readings.iter().fold(0u32, |acc, r| {
                                            acc | letter_masks[(*r as u8 - b'a') as usize]
                                        })
                                    })
                            } else if pattern_char_matches(c, 'a') {
                                all_positions
                            } else {
                                0
                            };
                            let consumed =
                                ((mask & consume_mask) << 1) & ((1u32 << (hlen + 1)) - 1);
                            if consumed != 0 {
                                let slot = if used_idx == 1 || is_sub(c) { 1 } else { 0 };
                                next[slot][crossed] |= consumed;
                            }
                            // Delete c as a splice / joiner.
                            if pattern_deletable(c, &is_plain, &is_hard_sep) {
                                let next_crossed = if is_hard_sep(c) && crossed == 0 {
                                    // Compound crossing only
                                    // with at least two head
                                    // letters on each side.
                                    let good = (2..=hlen.saturating_sub(2))
                                        .fold(0u32, |acc, j| acc | (1u32 << j));
                                    if mask & good != 0 {
                                        2
                                    } else {
                                        1
                                    }
                                } else {
                                    crossed
                                };
                                // A mask may hold both good and
                                // bad crossing positions; keep
                                // the bad bucket too when the
                                // mask has positions outside
                                // the good range.
                                // Deleting past a completed head
                                // is tail, not head: the
                                // completion was judged at its
                                // own end (digit-separator guard
                                // included), so it does not carry.
                                next[1][next_crossed] |= mask & !(1u32 << hlen);
                                if is_hard_sep(c) && crossed == 0 && next_crossed == 2 {
                                    let good = (2..=hlen.saturating_sub(2))
                                        .fold(0u32, |acc, j| acc | (1u32 << j));
                                    if mask & !good != 0 {
                                        next[1][1] |= mask & !good;
                                        next[1][2] &= !(mask & !good);
                                        next[1][2] |= mask & good;
                                    }
                                }
                            }
                        }
                    }
                    if next == [[0, 0, 0], [0, 0, 0]] {
                        break;
                    }
                    masks = next;
                    i += 1;
                }
            }
        }
    }
    false
}

/// Whether `c` can read as head letter `letter`:
/// plain equality, a leet reading, or a wildcard
/// substitution (ASCII symbol, unknown letter or
/// punctuation) standing for that letter.
fn pattern_char_matches(c: char, letter: char) -> bool {
    if c == STRUCTURAL_SPLICE {
        // A structural separator spliced inside a
        // head reads as the letter it replaces
        // (`p/sswordx`, `t/kenx`), exactly like a
        // generic substitution; the raw separator
        // spelling below never reaches the DP in
        // that position, only as a trailing or
        // value boundary.
        return true;
    }
    if c.is_ascii_lowercase() {
        return c == letter;
    }
    if c.is_ascii_digit() {
        return leet_readings(c).is_some_and(|r| r.contains(&letter));
    }
    // Digits without a reading for this letter do
    // not wildcard; symbols and unknown letters do.
    // A symbol's listed reading is only its most
    // common costume: internal `p\u{20b1}sswordx`
    // stands for `a`, not the `p` it reads as at
    // the head (`\u{20b1}asswordx`), exactly like an
    // ASCII internal symbol (`p#sswordx`), so a
    // finite per-symbol reading list cannot expire
    // at the next position or the next sign.
    // Value / segment separators never consume as a
    // letter (they may only delete as joiners);
    // the internal symbols `#` / `?` / `&` / `|`
    // are substitution characters inside a word.
    !c.is_ascii_digit()
        && !c.is_whitespace()
        && !matches!(
            c,
            '.' | '_'
                | '-'
                | '/'
                | ':'
                | '='
                | ';'
                | ','
                | '\\'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | '"'
                | '\''
                | '`'
        )
}

/// Bitmask of head positions `c` can consume.
fn pattern_consume_mask(c: char, head: &str) -> u32 {
    let mut mask = 0u32;
    for (j, letter) in head.chars().enumerate() {
        if pattern_char_matches(c, letter) {
            mask |= 1u32 << j;
        }
    }
    mask
}

/// A character that may delete inside a compound:
/// substitution characters, the structural
/// marker (a separator inserted between head
/// letters, `log/inx` as `loginx`), and the
/// joiner separators `-` / `_` / `.`, never a
/// plain letter, whitespace, or a raw value
/// separator.
fn pattern_deletable(
    c: char,
    is_plain: &dyn Fn(char) -> bool,
    is_hard_sep: &dyn Fn(char) -> bool,
) -> bool {
    if c == STRUCTURAL_SPLICE {
        return true;
    }
    if is_plain(c) || c.is_whitespace() {
        return false;
    }
    if is_hard_sep(c) {
        return matches!(c, '-' | '_' | '.');
    }
    true
}

/// Whether `seg` spells exactly `target` under
/// substitution readings / deletions, consuming
/// every character.
fn pattern_exact(
    seg: &[char],
    target: &str,
    is_plain: &dyn Fn(char) -> bool,
    is_hard_sep: &dyn Fn(char) -> bool,
) -> bool {
    let tlen = target.len();
    if tlen > 30 {
        return false;
    }
    let mut mask = 1u32;
    for &c in seg {
        let consumed = (mask & pattern_consume_mask(c, target)) << 1;
        let deleted = if pattern_deletable(c, is_plain, is_hard_sep) {
            mask
        } else {
            0
        };
        mask = consumed | deleted;
        if mask == 0 {
            return false;
        }
    }
    mask & (1u32 << tlen) != 0
}

/// Compress same-character runs to at most
/// `max_run` copies, in one linear pass: padding
/// (`login` + `x`x200, `wireguard` + `x`x200) is
/// filler around the judgement the short form
/// makes, so the compressed form judges exactly
/// like its unpadded twin without scanning every
/// head over every flood character.
fn compress_char_runs(seg: &str, max_run: usize) -> String {
    let mut out = String::with_capacity(seg.len().min(512));
    let mut run_char: Option<char> = None;
    let mut run_len = 0usize;
    for c in seg.chars() {
        if run_char == Some(c) {
            run_len += 1;
        } else {
            run_char = Some(c);
            run_len = 1;
        }
        if run_len <= max_run {
            out.push(c);
        }
    }
    out
}

/// Placeholder vocabulary: words whose only job in
/// a key spelling is to mark it synthetic (`foo`,
/// `test`, `tmp`, the metasyntactic variables).
/// The table is the vocabulary, not the judgement:
/// a placeholder prefix judges generatively with
/// any head and generative tail behind it
/// (`foosopsx`, `testheadx`), exactly as the
/// foundation table judges with any tail, while
/// ordinary words merely starting with one
/// (`testing`, `temporary`, `template`,
/// `foobar`, `testdata`) stand.
const PLACEHOLDER_PREFIXES: &[&str] = &[
    "placeholder",
    "lorem",
    "ipsum",
    "example",
    "sample",
    "dummy",
    "mock",
    "demo",
    "stub",
    "fake",
    "test",
    "temp",
    "tmp",
    "foo",
    "bar",
    "baz",
    "qux",
    "quux",
    "corge",
    "grault",
    "garply",
    "waldo",
    "fred",
    "plugh",
    "xyzzy",
    "thud",
];

/// Strong synthetic prefix shape at the start of
/// `seg`, by category rather than spelling: a
/// repeated-char run (`aaaunknownz`), an alphabet
/// run (`abcunknownx`, `abcdefgunknownx`,
/// `xyzunknownz`, reverse `zyxheadz`), or a
/// keyboard-row run (`qwertyunknownx`,
/// `asdfheadx`). An alphabet run of three only
/// counts at an alphabet endpoint (`abc`, `xyz`,
/// `cba`, `zyx`): `def`/`stu` start ordinary
/// words (`default`, `study`) and are not markers
/// alone. Returns the prefix length.
fn strong_synthetic_prefix(seg: &str) -> Option<usize> {
    let bytes = seg.as_bytes();
    if bytes.len() < 3 {
        return None;
    }
    let same_run = bytes.iter().take_while(|&&b| b == bytes[0]).count();
    if same_run >= 3 {
        return Some(same_run);
    }
    let forward = bytes
        .windows(2)
        .take_while(|pair| pair[1] == pair[0] + 1)
        .count()
        + 1;
    if forward >= 4 || (forward == 3 && (bytes[0] == b'a' || bytes[2] == b'z')) {
        return Some(forward);
    }
    let reverse = bytes
        .windows(2)
        .take_while(|pair| pair[0] == pair[1] + 1)
        .count()
        + 1;
    if reverse >= 4 || (reverse == 3 && (bytes[0] == b'z' || bytes[2] == b'a')) {
        return Some(reverse);
    }
    // Keyboard-row run, either direction: the
    // geometry is the category, so the next row
    // spelling (`asdfgh`, `zxcvbn`, `poiuy`) is
    // the same marker as `qwerty`.
    for row in ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"] {
        let row = row.as_bytes();
        let Some(pos) = row.iter().position(|&b| b == bytes[0]) else {
            continue;
        };
        for step in [1isize, -1] {
            let mut len = 1usize;
            loop {
                let next = pos as isize + step * len as isize;
                if next < 0
                    || next as usize >= row.len()
                    || len >= bytes.len()
                    || bytes[len] != row[next as usize]
                {
                    break;
                }
                len += 1;
            }
            if len >= 4 {
                return Some(len);
            }
        }
    }
    None
}

/// Weak synthetic prefix, by shape category
/// rather than spelling: a placeholder word
/// (`sampleflurpx`, `exampleflurpx`,
/// `demoflurpx`, `testflurpw`), a repeated pair
/// of any character, letter or digit
/// (`bbflurpx`, `eeflurpx`, `zzheadx`,
/// `11flurpx`, `00flurpw`, `99flurpx` -- the
/// repeat-pair shape does not expire when the
/// pair is spelled with digits, exactly as the
/// strong same-character run and the keyboard
/// row already count digit spellings), an
/// alphabet triple at any
/// position in either direction (`defflurpx`,
/// `stuflurpx`, `fedflurpx`), a keyboard-row
/// triple in either direction (`qweflurpx`,
/// `zxcflurpx`, `asdflurpx`), or an endpoint
/// alphabet pair (`xyheadx`, `yzheadx`,
/// `abheadx`). Returns the prefix length and
/// whether it is a placeholder word: a
/// placeholder is explicit synthetic vocabulary,
/// so it judges with a shorter head behind it
/// than a shape marker, whose spellings occur
/// inside ordinary words (`eeriex`, `oopsx`,
/// `about` stand). The placeholder table is the
/// vocabulary, not the judgement: the head and
/// tail behind it judge generatively in
/// `synthetic_marker_key`.
fn weak_synthetic_prefix(seg: &str) -> Option<(usize, bool)> {
    if let Some(prefix) = PLACEHOLDER_PREFIXES
        .iter()
        .find(|prefix| seg.starts_with(**prefix))
    {
        return Some((prefix.len(), true));
    }
    let bytes = seg.as_bytes();
    if bytes.len() >= 2
        && bytes[0] == bytes[1]
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
    {
        return Some((2, false));
    }
    if matches!(&seg[..seg.len().min(2)], "xy" | "yz" | "ab") {
        return Some((2, false));
    }
    if bytes.len() >= 3
        && bytes[..3].iter().all(|b| b.is_ascii_lowercase())
        && ((bytes[1] == bytes[0] + 1 && bytes[2] == bytes[1] + 1)
            || (bytes[0] == bytes[1] + 1 && bytes[1] == bytes[2] + 1))
    {
        return Some((3, false));
    }
    if bytes.len() >= 3 {
        for row in ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"] {
            let row = row.as_bytes();
            let Some(pos) = row.iter().position(|&b| b == bytes[0]) else {
                continue;
            };
            for step in [1isize, -1] {
                let second = pos as isize + step;
                let third = pos as isize + 2 * step;
                if second >= 0
                    && third >= 0
                    && (second as usize) < row.len()
                    && (third as usize) < row.len()
                    && bytes[1] == row[second as usize]
                    && bytes[2] == row[third as usize]
                {
                    return Some((3, false));
                }
            }
        }
    }
    None
}

/// Ordinary words whose spelling begins with a
/// synthetic marker and a head-shaped rest
/// (`temporary`, `democracy`, `abandon`,
/// `definition`): exact benign cover, the same
/// mechanism that keeps `monkey` / `author`
/// standing, so the generative tail judgement
/// below does not need a tail-spelling list to
/// spare them. The cover is the exact word
/// only; the same word carrying other content
/// (`temporarydata`) is a compound and judges
/// by the shape rules.
const SYNTHETIC_BENIGN_COVER: &[&str] = &[
    "temporary",
    "temperate",
    "temptation",
    "testament",
    "testimony",
    "testifying",
    "testdrive",
    "democracy",
    "democratic",
    "demonstration",
    "demography",
    "demoralize",
    "demoralise",
    "football",
    "foothill",
    "foothills",
    "footprint",
    "footwear",
    "foolhardy",
    "barbecue",
    "barometer",
    "barkeeper",
    "barrister",
    "barracks",
    "barricade",
    "mockingbird",
    "abandon",
    "abandonment",
    "abstract",
    "abnormal",
    "absolute",
    "abundance",
    "absorbent",
    "aboriginal",
    "abalone",
    "definite",
    "definition",
    "federation",
    "stubborn",
    "structure",
    "aardvark",
    "eeriness",
    "xylophone",
];

/// Synthetic-marker shape judgement for an unknown
/// head, generatively: the next synthetic prefix
/// or tail spelling cannot leak by being absent
/// from a list. A segment judges when it carries
/// the `unknown` marker unit with any other
/// content (`abcunknownx`, `foounknownx`,
/// `xyzunknownz`, `xyzunknowndata` -- any prefix
/// and any tail spelling), or a synthetic marker
/// (strong shape, placeholder word, or weak
/// shape) with a head and a tail behind it. The
/// tail is any final letter or digit once the
/// head is at least four letters (`xyzflurpw`,
/// `xyzflurpy`, `fooflurpw`, `testflurpw`,
/// `bbflurpx`, `qweflurpx`, `defflurpx`,
/// `sampleflurpx`): a finite tail-letter list
/// (`x`/`z`/`q`/digit) expired at the next
/// spelling, so the tail category is the
/// position behind the head, not its letter. A
/// marker tail (`x`/`z`/`q`/digit) or a
/// value-qualifier tail is itself synthetic
/// evidence, so it judges with a shorter head
/// behind a strong or placeholder marker
/// (`xyzabx`, `fooabx`, `foosopsdata`); a weak
/// shape marker needs the four-letter head
/// either way, because its spellings occur
/// inside ordinary words (`eeriex`, `oopsx`
/// stand). The marker plus a short ordinary
/// word alone (`xyzdemo`, `testdata`,
/// `demodata`, `foobar`) is an ordinary
/// synthetic-data name and stands; ordinary
/// marker-initial words stand by exact cover
/// above (`temporary`, `democracy`, `abandon`).
///
/// Chief call on the exact boundary, recorded
/// here and in the PR: a bare unknown head with
/// only a tail (`sopsx`) and an ordinary-word
/// prefix with an unknown head and tail stand,
/// because both are indistinguishable from
/// ordinary x-ending words (`linux`, `firefox`,
/// `matrix`, `unix`, `letterbox`, `chickenpox`
/// stand); bare forms judge only for the named
/// credential-adjacent vocabulary (`wireguardx`,
/// `agex`, `tlsx`). Fail-closed cost, flagged: a
/// compound carrying the `unknown` unit
/// (`unknownhost`, `unknownuser`), a
/// strong-prefix ordinary word (`eeerie`), and
/// an unlisted ordinary word beginning with a
/// synthetic marker and a four-letter rest judge
/// too.
fn synthetic_marker_key(seg: &str) -> bool {
    // Memoised for long segments: the same flood
    // segment (and its leet variant) is judged by
    // every sink in the display pipeline, and the
    // per-offset scans per sink were the flood
    // timing trap. Pure function, bounded
    // entries, a long segment clears at 512.
    if seg.len() <= 128 || seg.len() > 8192 {
        return synthetic_marker_key_uncached(seg);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<
            std::collections::HashMap<String, bool>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| cache.borrow().get(&seg.to_string()).copied()) {
        return verdict;
    }
    let verdict = synthetic_marker_key_uncached(seg);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.insert(seg.to_string(), verdict);
    });
    verdict
}

fn synthetic_marker_key_uncached(seg: &str) -> bool {
    if seg.len() < 6
        || !seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return false;
    }
    // A benign compound word carrying only filler
    // padding (`x`x40 + `monkey` + `x`x40) is the
    // padded benign neighbour, not an unknown
    // head: the padding is synthetic, the word it
    // pads is exact benign cover.
    // Structural form: the padding behind the
    // word is all `x`, so the word ends inside
    // the trailing `x` run; checking only those
    // ends keeps a flood segment from being
    // rescanned once per benign word.
    {
        let trailing_x = seg.bytes().rev().take_while(|&b| b == b'x').count();
        let benign_padded = BENIGN_COMPOUND_WORDS.iter().any(|word| {
            if word.len() > seg.len() {
                return false;
            }
            // Word end positions whose suffix is
            // all `x`: from the first trailing `x`
            // to the segment end.
            let first_end = seg.len() - trailing_x;
            (first_end..=seg.len()).any(|end| {
                end >= word.len() && &seg[end - word.len()..end] == *word && {
                    let before = &seg[..end - word.len()];
                    before.is_empty()
                        || before.bytes().all(|b| b == b'x')
                        || before == "xyz"
                        || before
                            .as_bytes()
                            .windows(2)
                            .all(|pair| pair[1] == pair[0] + 1)
                }
            })
        });
        if benign_padded {
            return false;
        }
    }
    // Exact ordinary cover stands before the
    // shape rules (`temporary`, `abandon`).
    if SYNTHETIC_BENIGN_COVER.contains(&seg) {
        return false;
    }
    // The `unknown` marker unit with any other
    // content, prefix or tail, in any spelling.
    // The bare word and its plural stand.
    if seg != "unknown" && seg != "unknowns" && seg.contains("unknown") {
        return true;
    }
    // Filler alone is padding, not a head: a
    // single repeated character (`s`x5000 in an
    // audit field, an `x` run) carries no head
    // behind its repeat-pair shape, however long
    // the run is. Judging it also made every
    // audit-field redaction of a filler token run
    // the credential repair paths.
    if seg.bytes().all(|b| b == seg.as_bytes()[0]) {
        return false;
    }
    // The redactor's own protect-placeholder shape
    // is placeholder material, not a key: judging
    // it as a placeholder-word compound made the
    // token after a protected token its value
    // (`examplezxqxxxx https://host/theme/dark`
    // ate the URL). The exemption is the exact
    // generated shape only -- `examplezxq` plus
    // an optional `x` run (grown past a planted
    // run in the input) plus the short letter
    // suffix encoding the protected-token index
    // (`examplezxqa`, `examplezxqab`,
    // `examplezxqxxxx`, `examplezxqxxxw`) -- not
    // any compound that merely starts with the
    // stem: a real head or unknown head behind
    // it (`examplezxqflurpx`,
    // `examplezxqbanana`, `examplezxqdata`, and
    // the bare stem with no suffix) judges below
    // exactly like `exampleflurpx`.
    if let Some(rest) = seg.strip_prefix("examplezxq") {
        let suffix = rest.trim_start_matches('x');
        if !rest.is_empty() && suffix.len() <= 3 && suffix.bytes().all(|b| b.is_ascii_lowercase()) {
            return false;
        }
    }
    // Marker tail: a final `x`/`z`/`q`/digit, or
    // a value-qualifier tail with a head in front
    // of it (`foosopsdata`). `testdata` /
    // `demodata` stand: the qualifier alone
    // behind a placeholder is an ordinary
    // synthetic-data name, not a head carrying a
    // tail. Any other final letter is the same
    // tail category once the head is at least
    // four letters (rest at least five), whatever
    // letter spells it.
    let marker_tail = |rest: &str| {
        matches!(seg.bytes().last(), Some(b'x' | b'z' | b'q'))
            || seg.bytes().last().is_some_and(|b| b.is_ascii_digit())
            || VALUE_QUALIFIER_WORDS
                .iter()
                .any(|w| rest.len() > w.len() + 1 && rest.ends_with(w))
    };
    if let Some(prefix_len) = strong_synthetic_prefix(seg) {
        // The strong marker is the parse: a shorter
        // weak shape inside it (`xy` inside
        // `xyzdemo`) must not resurrect a verdict
        // the strong marker's short rest stands on.
        let rest = &seg[prefix_len..];
        return rest.len() >= 3
            && rest.bytes().any(|b| b.is_ascii_lowercase())
            && (marker_tail(rest) || rest.len() >= 5);
    }
    if let Some((prefix_len, placeholder)) = weak_synthetic_prefix(seg) {
        let rest = &seg[prefix_len..];
        // A placeholder word judges with a
        // two-letter head and a marker tail
        // (`fooabx`); a weak shape marker needs
        // the four-letter head either way
        // (`bbheadx`, `bbflurpw`), so ordinary
        // repeat-pair words (`eeriex`, `oopsx`)
        // stand.
        let min_rest = if placeholder { 3 } else { 5 };
        if rest.len() >= min_rest
            && rest.bytes().any(|b| b.is_ascii_lowercase())
            && (marker_tail(rest) || rest.len() >= 5)
        {
            return true;
        }
    }
    false
}

/// Decoded view of a key spelling for symbol
/// judgement: percent spellings at any encoding
/// depth, numeric and named entities, and
/// backslash escapes collapse to the character
/// they spell through the same decoder the
/// display supplement judges with
/// (`crabby_redact::supplement::encoded_char_at`,
/// whose unlisted named entity is boundary
/// material, exactly as in display), and the
/// fullwidth presentation block (U+FF01..U+FF5E,
/// plus the ideographic comma/full stop) folds
/// to its ASCII twin, so a pair is judged by
/// its decoded/folded category in every sink,
/// never by the spelling that carries it:
/// `%21%21flurpx`, `&excl;&excl;flurpx`,
/// `&#33;&#33;flurpx`, a mixed `!` + fullwidth
/// `!` pair, and `!!flurpx` are one marker, and
/// the fullwidth structural pair
/// (fullwidth `--verbose`, `##flurpx`, `__`,
/// `//`, `::`, `==`, `&&`, `??`, `..`, `;;`,
/// `,,`, `((`, `[[`, `{{`, `<<`, backslash and
/// quote pairs) is the same recorded syntax as
/// its ASCII twin, standing where the twin
/// stands instead of judging as a non-structural
/// pair. Rounds are bounded and each round is
/// one linear pass, so a spelling flood
/// (`%`/`&` runs, layered encodings) stays
/// linear; a spelling with no encoded or
/// fullwidth material is borrowed unchanged.
pub(crate) fn decode_symbol_spelling(k: &str) -> std::borrow::Cow<'_, str> {
    // The fold is the shared supplement fold, not a local
    // subset: small forms (U+FE50..U+FE6B), hyphen kin
    // (U+2212, U+2013, ...), grammar kin (U+2215, U+2236,
    // ...), tag spellings and every other presentation
    // form the shared home folds to ASCII judge here
    // exactly as display judges them, so the structural
    // boundary cannot expire on the presentation form.
    fn fold_fullwidth(c: char) -> char {
        match c {
            '\u{3001}' => ',',
            '\u{3002}' => '.',
            _ => crabby_redact::supplement::fold_fullwidth(c),
        }
    }
    fn needs_decode(s: &str) -> bool {
        s.chars()
            .any(|c| matches!(c, '%' | '&' | '\\') || fold_fullwidth(c) != c)
    }
    if !needs_decode(k) {
        return std::borrow::Cow::Borrowed(k);
    }
    let mut cur = k.to_string();
    for _ in 0..4 {
        let mut out = String::with_capacity(cur.len());
        let mut pos = 0usize;
        while pos < cur.len() {
            let rest = &cur[pos..];
            if let Some((c, used)) = crabby_redact::supplement::encoded_char_at(rest) {
                out.push(fold_fullwidth(c));
                pos += used;
                continue;
            }
            let c = rest.chars().next().unwrap_or('\0');
            out.push(fold_fullwidth(c));
            pos += c.len_utf8();
        }
        if out == cur || !needs_decode(&out) {
            cur = out;
            break;
        }
        cur = out;
    }
    std::borrow::Cow::Owned(cur)
}

/// Structural separator glyphs: the syntax
/// category a repeat pair of which stands as
/// recorded syntax (see
/// `symbol_repeat_pair_marker`), shared by the
/// pattern guard so an encoded structural pair
/// stands exactly like its literal twin.
fn structural_separator_char(c: char) -> bool {
    matches!(
        c,
        '.' | '_'
            | '-'
            | '/'
            | ':'
            | '='
            | ';'
            | ','
            | '&'
            | '?'
            | '#'
            | '|'
            | '\\'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '<'
            | '>'
            | '"'
            | '\''
            | '`'
    )
}

/// Whether the decoded spelling carries a
/// structural repeat pair at a key boundary
/// (start, whitespace, or a structural
/// separator), the shape the pattern guard
/// stands when every key sink stands the
/// decoded form.
fn structural_pair_at_boundary(decoded: &str) -> bool {
    let mut prev: Option<char> = None;
    let mut chars = decoded.chars().peekable();
    while let Some(c) = chars.next() {
        let boundary = prev.map_or(true, |p| p.is_whitespace() || structural_separator_char(p));
        if boundary
            && structural_separator_char(c)
            && chars.peek() == Some(&c)
            && leet_readings(c).is_none()
        {
            return true;
        }
        prev = Some(c);
    }
    false
}

/// Whether `k` is an encoded/fullwidth spelling
/// of a structural repeat pair whose decoded
/// form stands in every key sink. The decoded
/// category is the judgement in every sink, at
/// any encoding depth and for every structural
/// glyph: `%3a%3aflurpx`, `%252d%252dverbose`
/// and their entity/fullwidth/ASCII twins
/// (`::flurpx`, `--verbose`) are one recorded
/// syntax, so no stage (leet variants reading
/// the percent digits as letters, separated
/// segment counts, pattern substitution) may
/// resurrect a verdict on the spelling that
/// the decoded form does not carry. Narrow:
/// a credential rest (`&#35;&#35;passwordx`)
/// judges in the decoded form and keeps
/// judging here, and a judging non-structural
/// pair (`%21%21verbose`) is untouched. The
/// fully decoded form is stable under
/// decoding, so the sink judgements on it
/// cannot recurse back into this guard.
pub(crate) fn decoded_structural_pair_stands(k: &str) -> bool {
    let mut cur = decode_symbol_spelling(k).into_owned();
    if cur == k {
        return false;
    }
    // Any encoding depth: each round shrinks or
    // stabilises the spelling, bounded rounds
    // keep a layered-encoding flood linear.
    for _ in 0..16 {
        let next = decode_symbol_spelling(&cur).into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    structural_pair_at_boundary(&cur)
        && !segment_credential_key(&cur)
        && !separated_credential_key(&cur)
        && !glued_secret_key(&cur)
        && !slash_secret_key(&cur)
}

/// Repeat-pair marker spelled with symbol glyphs,
/// one judgement across glyph categories and
/// sinks: a pair of the same non-structural
/// symbol (`!!flurpx`, `@@flurpx`, `$$flurpx`,
/// `++flurpx`, `%%flurpx`, `**flurpx`,
/// `~~flurpx`), or two symbols sharing a leet
/// reading (`||flurpx`, `!|flurpx` as `ii`), at a
/// key boundary (start, whitespace, or a
/// structural separator, `app.!!flurpx`) with a
/// head-and-tail rest of at least five
/// alphanumeric characters behind it, is the
/// same weak synthetic marker as the letter and
/// digit pairs (`bbflurpx`, `11flurpx`). The
/// leet-spelled pairs previously judged only
/// where a leet variant was materialised
/// (segment/separated/display assignment) and
/// stood in glued/slash/spaced, while the
/// non-leet pairs (`%%`, `**`, `~~`) stood
/// everywhere: the verdict expired on the glyph.
/// Chief call on the boundary, recorded here and
/// in the PR: a repeat pair of structural
/// separator glyphs with no leet reading
/// (`##flurpx`, `--flurpx`, `__flurpx`,
/// `//flurpx`, `::flurpx`, `==flurpx`,
/// `&&flurpx`, `??flurpx`) is syntax (comment,
/// flag, dunder, path, scope, comparison), not a
/// synthetic marker, and stands in the key sinks
/// exactly as a single structural separator
/// does; the pair must also sit at a boundary,
/// so a pair buried behind letters
/// (`app!!flurpx`, `c++compiler` shape) and a
/// short rest (`!!demo`, `!!abx`) stand.
/// Fail-closed cost, flagged: a non-structural
/// pair before an ordinary long word
/// (`!!verbose`, `%%format`) judges like
/// `bbverbose` already did, in every spelling
/// of the pair (encoded and fullwidth included).
/// The pair is judged on the decoded/folded
/// spelling (`decode_symbol_spelling`), so the
/// structural boundary above stands in every
/// spelling of a structural pair and a judging
/// pair judges in every spelling: the verdict
/// cannot expire on percent/entity/escape
/// encoding, on a mixed ASCII/fullwidth pair,
/// or on the fullwidth costume of a structural
/// glyph (quote pairs included: the fullwidth
/// quote folds to the structural ASCII quote
/// and stands in the key sinks like its twin,
/// whatever the display assignment form does
/// with either spelling).
fn symbol_repeat_pair_marker(k: &str) -> bool {
    let decoded = decode_symbol_spelling(k);
    let k: &str = &decoded;
    // Byte prefilter: a symbol pair is two
    // adjacent symbol characters, whose boundary
    // bytes are both non-alphanumeric and
    // non-whitespace. A letter/digit flood has
    // no such byte pair and stands without the
    // per-character judgement.
    if !k.as_bytes().windows(2).any(|pair| {
        pair.iter()
            .all(|b| !b.is_ascii_alphanumeric() && !b.is_ascii_whitespace())
    }) {
        return false;
    }
    fn structural(c: char) -> bool {
        structural_separator_char(c)
    }
    fn symbol(c: char) -> bool {
        !c.is_alphanumeric() && !c.is_whitespace() && !c.is_control() && !is_splice_char(c)
    }
    fn pair(first: char, second: char) -> bool {
        (first == second && (!structural(first) || leet_readings(first).is_some()))
            || match (leet_readings(first), leet_readings(second)) {
                (Some(a), Some(b)) => a.iter().any(|r| b.contains(r)),
                _ => false,
            }
    }
    let mut chars = k.chars().peekable();
    let mut prev: Option<char> = None;
    while let Some(c) = chars.next() {
        let boundary = prev.map_or(true, |p| p.is_whitespace() || structural(p));
        if symbol(c)
            && boundary
            && chars
                .peek()
                .is_some_and(|&second| symbol(second) && pair(c, second))
        {
            // Consume the whole symbol run behind
            // the pair (`!!@@flurpx`, `!!!flurpx`):
            // the run is the marker, the rest
            // behind it is the head and tail. A
            // structural separator ends the run, so
            // `!!/flurpx` keeps its boundary.
            while chars.peek().is_some_and(|&next| {
                symbol(next) && (!structural(next) || leet_readings(next).is_some())
            }) {
                chars.next();
            }
            let mut rest_len = 0usize;
            let mut rest_has_letter = false;
            let mut last = c;
            while let Some(&next) = chars.peek() {
                if !next.is_alphanumeric() {
                    break;
                }
                rest_len += 1;
                rest_has_letter |= next.is_alphabetic();
                last = next;
                chars.next();
            }
            if rest_len >= 5 && rest_has_letter {
                return true;
            }
            prev = Some(last);
            continue;
        }
        prev = Some(c);
    }
    false
}

/// Synthetic filler prefix: the marker that
/// separates a synthetic prefixed head
/// (`xyzsshx`, `foosshx`, `testsshx`) from an
/// ordinary word carrying the same letters
/// (`openssh`, `message`, `storage`). Derived
/// from the same strong/weak synthetic shapes as
/// `synthetic_marker_key`, so a prefix cannot
/// mark an unknown head while expiring in front
/// of a named short head.
fn filler_prefix(prefix: &str) -> bool {
    prefix == "x"
        || strong_synthetic_prefix(prefix) == Some(prefix.len())
        || weak_synthetic_prefix(prefix).is_some_and(|(len, _)| len == prefix.len())
}

/// Length of the repeated-character run at the
/// start of `seg`, computed once per judgement.
fn initial_run_len(seg: &str) -> usize {
    let first = seg.as_bytes().first().copied().unwrap_or(0);
    seg.bytes().take_while(|&b| b == first).count()
}

/// `filler_prefix` for the prefix `seg[..start]`
/// of any length, in bounded time: past the
/// longest placeholder / alphabet-run /
/// keyboard-run spelling, the only synthetic
/// shape a long prefix can carry is a
/// repeated-character run, which is exactly
/// `start` inside the segment's initial run --
/// an O(1) check against the precomputed run
/// length. Rescanning the prefix to confirm the
/// run at every offset made the any-offset head
/// scan quadratic on a filler token (`s`x5000
/// in an audit field).
fn filler_prefix_at(seg: &str, start: usize, initial_run: usize) -> bool {
    if start <= 32 {
        filler_prefix(&seg[..start])
    } else {
        start <= initial_run
    }
}

/// Whether `tail` starts with alternating-filler
/// padding: at least two repeats of a two-letter
/// unit (`ghgh`, `efef`, `cdcd`) or a repeated
/// letter, read bounded at the tail start so a
/// long segment judgement stays linear. Filler
/// padding behind a head is the same category
/// whatever pair spells it, exactly as a repeated
/// character run is; an ordinary suffix
/// (`ary`, `ize`, `ntic`, `banana`) does not
/// start with two repeats of one pair.
fn filler_tail_shape(tail: &str) -> bool {
    let bytes = tail.as_bytes();
    bytes.len() >= 4
        && bytes[..4].iter().all(|b| b.is_ascii_lowercase())
        && bytes[2] == bytes[0]
        && bytes[3] == bytes[1]
}

/// Index of the first period-two violation in
/// `seg` (`seg[i] != seg[i - 2]`), computed once
/// per judgement: a prefix `seg[..start]` is
/// alternating filler (`efef`, `ghgh`, `abab`)
/// exactly when it ends at or before the first
/// violation, so each head offset checks its
/// prefix in O(1) instead of rescanning it.
fn first_period_two_violation(seg: &str) -> usize {
    let bytes = seg.as_bytes();
    (2..bytes.len())
        .find(|&i| bytes[i] != bytes[i - 2])
        .unwrap_or(bytes.len())
}

/// Whether the prefix in front of a head at
/// `start` is synthetic filler: an existing
/// filler shape (placeholder word, alphabet /
/// keyboard run, repeat run) or alternating
/// filler of at least two pair repeats
/// (`efefsshx` as `ababsshx` / `xyzsshx`), so
/// the verdict does not depend on which pair
/// spells the padding. An ordinary prefix
/// (`rapid`, `stomach`, `shipping`) is not
/// filler, so a short head buried in an
/// ordinary word keeps standing.
fn filler_prefix_shaped(
    seg: &str,
    start: usize,
    initial_run: usize,
    first_violation: usize,
) -> bool {
    start > 0
        && (filler_prefix_at(seg, start, initial_run) || (start >= 4 && start <= first_violation))
}

/// The shared generative tail judgement, one
/// category across head positions, tail lengths,
/// and sinks: an alphabetic tail of any length
/// behind a named head is the same tail unit as
/// the `x` tail (`passwordw` / `loginww` /
/// `passwordabc` / `loginflurp` /
/// `wireguardbanana` as `passwordx`), and a tail
/// letter plus alternating-filler padding, or
/// filler padding directly behind the head, is
/// that unit with padding behind it (`loginw` +
/// `gh`x100, `loginabc` between alternating
/// filler), so the verdict cannot expire on the
/// tail letter, the tail length, the head
/// position, or the filler spelling. The
/// separated sink already judged the long tail
/// (a credential head glued to any other
/// alphabetic word); segment/glued/slash capped
/// it at two letters, which was the divergence.
/// A head of at least four letters carries the
/// category bare; a three-letter head carries it
/// only behind a synthetic filler prefix
/// (`xyzsshw`, `efefsshw`, `xyzotpabc`), because
/// bare it is an ordinary word shape (`aged`,
/// `mace`, `pine`, `keyw`, `otpww` stand in
/// segment/glued/slash, exactly as a weak
/// synthetic marker needs its four-letter head;
/// the separated/display fail-closed verdict on
/// the bare short form stands as flagged).
/// Exact benign cover stands at the caller
/// (`secretary`, `tokenize`, `passwordless`,
/// `author`, `keyboard`), and an exact unit word
/// keeps its surface semantics at the caller
/// (`authentication` stands glued/slash/spaced
/// as a lone noun while segment/separated judge
/// it). Fail-closed cost, flagged: an ordinary
/// word beginning with a named head and no exact
/// cover (`authentic`, `saltwater`, `hashing`,
/// `certified`, `basically`) judges in every
/// sink, as separated already judged it.
fn generative_tail(head: &str, tail: &str, prefix_filler: bool) -> bool {
    generative_tail_inner(head, tail, prefix_filler, false)
}

/// `tail_alnum` is set only by callers that have
/// already verified the whole segment is ASCII
/// alphanumeric, so the tail scan below would
/// re-verify every flood character per head
/// occurrence for the same answer.
fn generative_tail_inner(head: &str, tail: &str, prefix_filler: bool, tail_alnum: bool) -> bool {
    if head.len() < 4 && !(prefix_filler && head.len() >= 3) {
        return false;
    }
    // A letter-led alphanumeric tail of any
    // length: the letters are the tail unit, a
    // digit run behind them is numbering on that
    // unit (`passwordabc2` as `passwordabc`),
    // while a digit-led tail is the digit
    // separator boundary (`token2fast` stands).
    !tail.is_empty()
        && tail.as_bytes()[0].is_ascii_lowercase()
        && (tail_alnum || tail.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The short/filler sub-shape of the generative
/// tail: one or two letters, one tail letter
/// plus alternating-filler padding, or filler
/// padding directly behind the head. Kept for
/// callers where an exact unit word keeps its
/// surface semantics under a long ordinary
/// suffix (`authentication`) while a short or
/// filler tail still judges it as a compound.
fn short_or_filler_tail(head: &str, tail: &str, prefix_filler: bool) -> bool {
    if head.len() < 4 && !(prefix_filler && head.len() >= 3) {
        return false;
    }
    if tail.len() <= 2 {
        return !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_lowercase());
    }
    (tail.as_bytes()[0].is_ascii_lowercase() && filler_tail_shape(&tail[1..]))
        || filler_tail_shape(tail)
}

/// A credential / pair / foundation head at the
/// segment start carrying a generative /
/// qualifier / credential / pair tail (`loginx`,
/// `passwordx`, `magicdata`, `depasse`,
/// `hashkey`, and the padded `login` + `x`x200):
/// the single-segment judgement for sinks that
/// judge a bare segment without pair/segment
/// context (glued, slash), so they agree with
/// the separated sink. Exact benign cover stands
/// (`secretary`, `author`, `keyboard`,
/// `passwordless`, `tokenize`, `demo`,
/// `macintosh`, `randomly`), and an exact unit
/// word keeps its surface semantics under a long
/// ordinary suffix (`authentication`,
/// `certificate`, `signature` stand glued/slash
/// as lone nouns, as segment/separated already
/// judge them bare), while any other alphabetic
/// tail of any length behind the head judges
/// (`passwordabc`, `loginflurp`,
/// `wireguardbanana`) exactly as separated
/// judged it.
/// Exact benign cover carrying only repeated-run
/// filler padding (`secretary` + `x`x200,
/// `x`x40 + `randomly` + `x`x40): the padded
/// benign neighbour every sink stands, compressed
/// exactly as it stands short. A short run is a
/// generative tail, not padding (`secretaryxx`
/// judges, as separated already judged it), and
/// content beside the benign word
/// (`secretarydata`, `monkeystuff`) is not
/// padding either.
pub(crate) fn benign_filler_padded(seg: &str) -> bool {
    // Memoised for long segments: the same flood
    // segment (and its leet variant) is judged by
    // every sink in the display pipeline, and the
    // per-offset scans per sink were the flood
    // timing trap. Pure function, bounded
    // entries, a long segment clears at 512.
    if seg.len() <= 128 || seg.len() > 8192 {
        return benign_filler_padded_uncached(seg);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<
            std::collections::HashMap<String, bool>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| cache.borrow().get(&seg.to_string()).copied()) {
        return verdict;
    }
    let verdict = benign_filler_padded_uncached(seg);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.insert(seg.to_string(), verdict);
    });
    verdict
}

fn benign_filler_padded_uncached(seg: &str) -> bool {
    // Structural form of the same judgement: the
    // padding before the word is empty or a single
    // repeated byte of length at least eight, so
    // the word starts at 0 or inside the leading
    // byte run (the run can merge with the word's
    // first byte, `s`x8 + `secretary`), and the
    // padding behind it is empty or a repeated
    // byte inside the trailing run. Checking only
    // those starts keeps a flood segment linear
    // with a small constant instead of rescanning
    // it once per benign word.
    // The word is ASCII and the padding is a
    // single repeated byte, so a non-ASCII
    // segment cannot carry this shape.
    if !seg.is_ascii() {
        return false;
    }
    let bytes = seg.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let prefix_run = bytes.iter().take_while(|&&b| b == bytes[0]).count();
    let suffix_run = bytes
        .iter()
        .rev()
        .take_while(|&&b| b == bytes[bytes.len() - 1])
        .count();
    BENIGN_COMPOUND_WORDS.iter().any(|word| {
        if word.len() > seg.len() {
            return false;
        }
        let max_start = seg.len() - word.len();
        // Candidate starts: 0, plus every start in
        // the leading run at or past eight whose
        // prefix is the run itself.
        let starts = std::iter::once(0).chain(if prefix_run >= 8 {
            8..=prefix_run.min(max_start)
        } else {
            1..=0
        });
        starts.filter(|&start| start <= max_start).any(|start| {
            if &seg[start..start + word.len()] != *word {
                return false;
            }
            let after_len = seg.len() - (start + word.len());
            let after_ok = after_len == 0 || (after_len >= 8 && after_len <= suffix_run);
            (start > 0 || after_len > 0) && after_ok
        })
    })
}

fn head_tailed_key(seg: &str) -> bool {
    head_tailed_key_inner(seg, true)
}

/// `allow_long_tail` is false only for a dotted
/// host label in the glued sink
/// (`passwordExample.com/guide`): the host guard
/// stands there exactly as it stood before the
/// long tail judged, while a qualifier /
/// credential / short / `x` tail in the label
/// (`magicdata.example.com`, `passwordx` label)
/// keeps judging as it always did.
fn head_tailed_key_inner(seg: &str, allow_long_tail: bool) -> bool {
    // Memoised for long segments: the same flood
    // segment (and its leet variant) is judged by
    // every sink in the display pipeline, and the
    // per-offset scans per sink were the flood
    // timing trap. Pure function, bounded
    // entries, a long segment clears at 512.
    if seg.len() <= 128 || seg.len() > 8192 {
        return head_tailed_key_inner_uncached(seg, allow_long_tail);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<
            std::collections::HashMap<(String, bool), bool>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| {
        cache
            .borrow()
            .get(&(seg.to_string(), allow_long_tail))
            .copied()
    }) {
        return verdict;
    }
    let verdict = head_tailed_key_inner_uncached(seg, allow_long_tail);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.insert((seg.to_string(), allow_long_tail), verdict);
    });
    verdict
}

fn head_tailed_key_inner_uncached(seg: &str, allow_long_tail: bool) -> bool {
    if seg.len() < 3 || BENIGN_COMPOUND_WORDS.contains(&seg) || benign_filler_padded(seg) {
        return false;
    }
    let exact_unit = SEGMENT_CREDENTIAL_WORDS.contains(&seg) || FOUNDATION_HEADS.contains(&seg);
    // A qualifier/credential tail word must end
    // the segment or carry only a generative
    // `x` run behind it (`magicdatax`,
    // `token2fa`): a longer different word that
    // merely starts with one (`token2fast` is
    // not `token` + `2fa`) is the digit-separator
    // boundary and stands.
    let tail_word = |tail: &str, word: &str| {
        tail.strip_prefix(word).is_some_and(|rest| {
            rest.is_empty()
                || rest.bytes().all(|b| b == b'x')
                || !rest.as_bytes()[0].is_ascii_lowercase()
        })
    };
    SEGMENT_CREDENTIAL_WORDS
        .iter()
        .copied()
        .chain(PAIR_COMPOUNDS.iter().map(|(head, _)| *head))
        .chain(FOUNDATION_HEADS.iter().copied())
        .any(|head| {
            seg.strip_prefix(head).is_some_and(|tail| {
                !tail.is_empty()
                    && (tail.starts_with('x')
                        || short_or_filler_tail(head, tail, false)
                        || (allow_long_tail && !exact_unit && generative_tail(head, tail, false))
                        || VALUE_QUALIFIER_WORDS.iter().any(|w| tail_word(tail, w))
                        || SEGMENT_CREDENTIAL_WORDS.iter().any(|w| tail_word(tail, w))
                        || PAIR_COMPOUNDS
                            .iter()
                            .any(|(h, t)| *h == head && tail_word(tail, t)))
            })
        })
}

/// A foundation head with a generative /
/// qualifier / credential tail, bare or prefixed
/// (`macx`, `xyzmacx`, `vaultdata`, `hashkey`),
/// or a synthetic-marker unknown head
/// (`xyzunknownx`, `abcunknownx`): the
/// plain-spelling twin of the pattern judgement's
/// foundation rule, for sinks that judge a
/// single segment. Exact benign cover stands
/// (`randomly`, `vaulted`, `macintosh`, `salty`);
/// any other alphabetic tail of any length
/// behind the head judges (`digestabc`,
/// `saltwater`, `wireguardbanana`), as separated
/// already judged it. A long segment judges by a scan
/// over the whole segment (run-compressed form
/// first, `wireguard` + `x`x200 as
/// `wireguardxx`), so padding cannot expire the
/// verdict the short form makes wherever the
/// head sits -- alternating filler either side
/// of a middle head (`ab`x100 + `wireguardx` +
/// `cd`x100) judges exactly like the short
/// form, where a prefix/tail window let the
/// head fall between the windows -- and the
/// scan stays linear in the segment length
/// however long it is.
fn foundation_head_tailed(seg: &str) -> bool {
    // Memoised for long segments: the same flood
    // segment (and its leet variant) is judged by
    // every sink in the display pipeline, and the
    // per-offset scans per sink were the flood
    // timing trap. Pure function, bounded
    // entries, a long segment clears at 512.
    if seg.len() <= 128 || seg.len() > 8192 {
        return foundation_head_tailed_uncached(seg);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<
            std::collections::HashMap<String, bool>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| cache.borrow().get(&seg.to_string()).copied()) {
        return verdict;
    }
    let verdict = foundation_head_tailed_uncached(seg);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.insert(seg.to_string(), verdict);
    });
    verdict
}

fn foundation_head_tailed_uncached(seg: &str) -> bool {
    if seg.len() < 3 {
        return false;
    }
    let seg_owned: String;
    let seg: &str = if seg.bytes().any(|b| b.is_ascii_uppercase()) {
        seg_owned = seg.to_ascii_lowercase();
        &seg_owned
    } else {
        seg
    };
    if synthetic_marker_key(seg) {
        return true;
    }
    // Exact ordinary cover stands (`salty`,
    // `peppery`, `randomly`, `vaulted`,
    // `macintosh`, `hashbrown`, `digestible`):
    // the shared short-tail category below must
    // not mint a credential out of the ordinary
    // word the cover names, while the same head
    // with any other short tail (`saltw`,
    // `digestw`) judges like its `x` twin.
    if BENIGN_COMPOUND_WORDS.contains(&seg) || benign_filler_padded(seg) {
        return false;
    }
    if !seg.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    fn inner(seg: &str) -> bool {
        let initial_run = initial_run_len(seg);
        let first_violation = std::cell::OnceCell::new();
        FOUNDATION_HEADS.iter().any(|head| {
            seg.match_indices(head).any(|(start, _)| {
                // Short heads buried in an ordinary
                // word (`opensshx`, `messagex`)
                // stand; only a filler prefix or
                // the segment start makes them a
                // synthetic head.
                let prefix_filler = filler_prefix_shaped(
                    seg,
                    start,
                    initial_run,
                    *first_violation.get_or_init(|| first_period_two_violation(seg)),
                );
                if head.len() <= 3 && start > 0 && !prefix_filler {
                    return false;
                }
                let tail = &seg[start + head.len()..];
                !tail.is_empty()
                    && (tail.starts_with('x')
                        || generative_tail_inner(head, tail, prefix_filler, true)
                        || VALUE_QUALIFIER_WORDS.iter().any(|w| tail.starts_with(w))
                        || SEGMENT_CREDENTIAL_WORDS.iter().any(|w| tail.starts_with(w)))
            })
        })
    }
    if seg.len() <= 128 {
        return inner(seg);
    }
    let compressed = compress_char_runs(seg, 2);
    if compressed.len() <= 128 && (synthetic_marker_key(&compressed) || inner(&compressed)) {
        return true;
    }
    // Scan over the whole segment in one pass:
    // each position is judged with the true
    // prefix in front of a head starting there
    // (so a short head buried in filler still
    // stands, and a head is never mistaken for
    // the segment start), and no head position
    // falls between windows however much
    // alternating filler pads either side of it.
    // The compressed form above is a shortcut for
    // run padding, never a gate: a middle head
    // the compression does not shrink to is found
    // here. Heads are grouped by their first two
    // bytes once, so each position checks only
    // the heads that can start there instead of
    // rescanning the whole table per position --
    // the scan stays linear in the segment length
    // with a small constant, however long the
    // filler run is.
    static HEADS_BY_FIRST_TWO: std::sync::OnceLock<[[Vec<&'static str>; 26]; 26]> =
        std::sync::OnceLock::new();
    let heads_by_first_two = HEADS_BY_FIRST_TWO.get_or_init(|| {
        let mut grouped: [[Vec<&'static str>; 26]; 26] = Default::default();
        for head in FOUNDATION_HEADS.iter().copied() {
            let bytes = head.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1].is_ascii_lowercase() {
                grouped[(bytes[0] - b'a') as usize][(bytes[1] - b'a') as usize].push(head);
            }
        }
        grouped
    });
    let initial_run = initial_run_len(seg);
    let first_violation = std::cell::OnceCell::new();
    let bytes = seg.as_bytes();
    (0..seg.len().saturating_sub(1)).any(|start| {
        let (first, second) = (bytes[start], bytes[start + 1]);
        if !first.is_ascii_lowercase() || !second.is_ascii_lowercase() {
            return false;
        }
        heads_by_first_two[(first - b'a') as usize][(second - b'a') as usize]
            .iter()
            .any(|head| {
                if !seg[start..].starts_with(head) {
                    return false;
                }
                let prefix_filler = filler_prefix_shaped(
                    seg,
                    start,
                    initial_run,
                    *first_violation.get_or_init(|| first_period_two_violation(seg)),
                );
                if head.len() <= 3 && start > 0 && !prefix_filler {
                    return false;
                }
                let tail = &seg[start + head.len()..];
                !tail.is_empty()
                    && (tail.starts_with('x')
                        || generative_tail_inner(head, tail, prefix_filler, true)
                        || VALUE_QUALIFIER_WORDS.iter().any(|w| tail.starts_with(w))
                        || SEGMENT_CREDENTIAL_WORDS.iter().any(|w| tail.starts_with(w)))
            })
    })
}

/// A credential/pair/foundation head carrying any
/// prefix judges at any prefix length (`xyzmagic`,
/// `abcdefglogin`, `x`x7+`ntlm`, `xyzredis`,
/// `xyzprivate`), not only past the mega/filler
/// boundary: the mega any-offset scan derived the
/// head vocabulary, but arming it only at length
/// >=64 or an 8-char filler run let a shorter or
/// varied prefix shield the same head in every
/// sink. Benign-covered offsets (`key` in
/// `monkey`, `auth` in `author`, `secret` in
/// `secretary`, `de` in `demo`) stand, and a head
/// buried inside an ordinary longer word
/// (`api` in `capital`, `pin` in `shipping`)
/// stands: the head must end the segment, carry
/// a value/qualifier tail, or carry a generative
/// tail like its bare twin (`magicx`, and a
/// middle head `loginx` with filler behind the
/// tail in a long segment).
fn prefixed_credential_head(seg: &str) -> bool {
    prefixed_credential_head_inner(seg, true)
}

/// `allow_long_tail` is false only for a dotted
/// host label in the glued sink, exactly as in
/// `head_tailed_key_inner`: a long ordinary tail
/// behind a prefixed head in the label
/// (`xyzpasswordabc.example.com`) keeps the host
/// guard, a short/filler/qualifier/`x` tail
/// keeps judging as it always did.
fn prefixed_credential_head_inner(seg: &str, allow_long_tail: bool) -> bool {
    // Memoised for long segments: the same flood
    // segment (and its leet variant) is judged by
    // every sink in the display pipeline, and the
    // per-offset scans per sink were the flood
    // timing trap. Pure function, bounded
    // entries, a long segment clears at 512.
    if seg.len() <= 128 || seg.len() > 8192 {
        return prefixed_credential_head_inner_uncached(seg, allow_long_tail);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<
            std::collections::HashMap<(String, bool), bool>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| {
        cache
            .borrow()
            .get(&(seg.to_string(), allow_long_tail))
            .copied()
    }) {
        return verdict;
    }
    let verdict = prefixed_credential_head_inner_uncached(seg, allow_long_tail);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 512 {
            cache.clear();
        }
        cache.insert((seg.to_string(), allow_long_tail), verdict);
    });
    verdict
}

fn prefixed_credential_head_inner_uncached(seg: &str, allow_long_tail: bool) -> bool {
    if seg.len() < 3 {
        return false;
    }
    let seg_owned: String;
    let seg: &str = if seg.bytes().any(|b| b.is_ascii_uppercase()) {
        seg_owned = seg.to_ascii_lowercase();
        &seg_owned
    } else {
        seg
    };
    if !seg.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    // Covered offsets only when a benign word is
    // present at all: allocating and scanning the
    // benign table per mega-segment judgement was
    // the audit-cap path's quadratic trap. One
    // dispatch scan by first two bytes finds the
    // occurrences; a `contains` per word rescanned
    // the whole segment per word.
    static BENIGN_BY_FIRST_TWO: std::sync::OnceLock<[[Vec<&'static str>; 26]; 26]> =
        std::sync::OnceLock::new();
    let benign_by_first_two = BENIGN_BY_FIRST_TWO.get_or_init(|| {
        let mut grouped: [[Vec<&'static str>; 26]; 26] = Default::default();
        for word in BENIGN_COMPOUND_WORDS.iter().copied().chain([
            "demo",
            "placeholder",
            "placeholde",
            "shipping",
            "shippin",
        ]) {
            let bytes = word.as_bytes();
            grouped[(bytes[0] - b'a') as usize][(bytes[1] - b'a') as usize].push(word);
        }
        grouped
    });
    let mut covered: Vec<bool> = Vec::new();
    {
        let bytes = seg.as_bytes();
        for start in 0..seg.len().saturating_sub(1) {
            let (first, second) = (bytes[start], bytes[start + 1]);
            if !first.is_ascii_lowercase() || !second.is_ascii_lowercase() {
                continue;
            }
            for word in &benign_by_first_two[(first - b'a') as usize][(second - b'a') as usize] {
                if seg[start..].starts_with(word) {
                    if covered.is_empty() {
                        covered = vec![false; seg.len()];
                    }
                    covered[start..start + word.len()].fill(true);
                }
            }
        }
    }
    let is_covered = |start: usize| covered.get(start).copied().unwrap_or(false);
    // Every offset judges: a
    // head in the middle of a long segment
    // (alternating filler either side,
    // `ab`x100 + `loginx` + `cd`x100) is the same
    // prefixed head as its short twin, where
    // scanning only the last forty offsets let
    // the verdict expire between the segment
    // start and the tail window while the
    // separated sink judged it. The scan stays
    // linear: heads are grouped by first two
    // bytes, each offset checks only its group with
    // bounded head/tail reads, benign cover is
    // O(1) per offset, and the short-head filler
    // check is bounded, so no offset rescans the
    // segment in front of it.
    // Head vocabulary derives from every
    // judgement table, not the segment table
    // alone: foundation heads (`digest`, `hash`)
    // and slash keys judge prefixed exactly like
    // segment/pair heads (`xyzdigestx` /
    // `xyzhashx` as `xyzmagicx`), or the prefixed
    // judgement expires for the words one table
    // forgot. Value-qualifier and pair-tail words
    // are heads only with a generative tail
    // (`xyzdatax`, `xyzlinkx`): a bare qualifier
    // ending an ordinary word (`metadata`,
    // `context`, `profile`) stands.
    // Kind: 0 full head, 1 foundation head,
    // 2 qualifier / pair-tail only.
    // Heads grouped by first two bytes once:
    // rescanning every table at every offset made
    // each judgement quadratic in segment length,
    // and grouping by first byte alone still
    // checked every same-initial head at every
    // filler offset.
    static HEADS_BY_FIRST_TWO: std::sync::OnceLock<[[Vec<(&'static str, u8)>; 26]; 26]> =
        std::sync::OnceLock::new();
    let heads_by_first_two = HEADS_BY_FIRST_TWO.get_or_init(|| {
        let mut grouped: [[Vec<(&'static str, u8)>; 26]; 26] = Default::default();
        let mut push = |head: &'static str, kind: u8| {
            let bytes = head.as_bytes();
            if bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1].is_ascii_lowercase() {
                grouped[(bytes[0] - b'a') as usize][(bytes[1] - b'a') as usize].push((head, kind));
            }
        };
        for h in SEGMENT_CREDENTIAL_WORDS.iter().copied() {
            push(h, 0);
        }
        for (head, _) in PAIR_COMPOUNDS.iter() {
            push(head, 0);
        }
        for h in FOUNDATION_HEADS.iter().copied().filter(|h| *h != "iv") {
            push(h, 1);
        }
        for h in SLASH_SECRET_KEYS
            .iter()
            .copied()
            .filter(|h| h.bytes().all(|b| b.is_ascii_alphabetic()))
        {
            push(h, 0);
        }
        for h in VALUE_QUALIFIER_WORDS.iter().copied() {
            push(h, 2);
        }
        for (_, tail) in PAIR_COMPOUNDS.iter() {
            push(tail, 2);
        }
        grouped
    });
    let initial_run = initial_run_len(seg);
    let first_violation = std::cell::OnceCell::new();
    for start in 1..seg.len() {
        if is_covered(start) {
            continue;
        }
        let rest = &seg[start..];
        let bytes = rest.as_bytes();
        let heads: &[(&str, u8)] =
            if bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1].is_ascii_lowercase() {
                &heads_by_first_two[(bytes[0] - b'a') as usize][(bytes[1] - b'a') as usize]
            } else {
                // A one-letter rest carries no head:
                // every table head is at least two
                // letters.
                &[]
            };
        // The filler-prefix verdict is computed
        // only once a head actually matches at
        // this offset: most flood offsets match
        // no head, and judging their prefix was
        // per-offset work for no verdict.
        let prefix_filler = std::cell::OnceCell::new();
        let prefix_filler = || {
            *prefix_filler.get_or_init(|| {
                filler_prefix_shaped(
                    seg,
                    start,
                    initial_run,
                    *first_violation.get_or_init(|| first_period_two_violation(seg)),
                )
            })
        };
        for &(head, kind) in heads {
            let Some(tail) = rest.strip_prefix(head) else {
                continue;
            };
            if kind == 1 && head.len() <= 3 && !prefix_filler() {
                continue;
            }
            if tail.is_empty() {
                if kind == 2 {
                    continue;
                }
                // Two-letter pair head `de` needs a
                // consonant-final namespace prefix
                // (`xyzde` judges; ordinary de-ending
                // words `guide`/`include`/`outside`
                // stand).
                if head.len() >= 3
                    || (start >= 3
                        && !matches!(seg.as_bytes()[start - 1], b'a' | b'e' | b'i' | b'o' | b'u'))
                {
                    return true;
                }
                continue;
            }
            // Foundation heads take a generative /
            // qualifier / credential tail only
            // (`xyzmacx`, `xyzvaultdata`): an ordinary
            // suffix (`xyzrandomly`, `xyzvaulted`,
            // `xyzmacintosh`) stands by exact benign
            // cover. Full and foundation heads keep
            // the generative tail at any length
            // (`xyzpasswordabc`, middle `loginabc`
            // between alternating filler), and a
            // three-letter full/foundation head takes
            // the one-letter `x` tail (`xyzapix`,
            // `xyzmacx`) without eating ordinary
            // words (`rapid`, `stomach`). A
            // generative `x` tail judges however
            // much filler follows it
            // (`loginx` + `cd`x100 in the middle of
            // a long segment, exactly as the glued
            // sink judges `loginx` with any tail
            // behind the `x`): the `x` is the tail
            // unit, the filler behind it is padding,
            // not a different word.
            if (if allow_long_tail {
                generative_tail_inner(head, tail, prefix_filler(), true)
            } else {
                short_or_filler_tail(head, tail, prefix_filler())
            }) || VALUE_QUALIFIER_WORDS.iter().any(|t| tail.starts_with(t))
                || PAIR_COMPOUNDS
                    .iter()
                    .any(|(h, t)| *h == head && tail.starts_with(t))
                || (kind == 1
                    && (tail.starts_with('x')
                        || SEGMENT_CREDENTIAL_WORDS.iter().any(|w| tail.starts_with(w))))
                || (kind != 1 && head.len() >= 4 && tail.len() <= 2)
                || (head.len() >= 3 && tail.starts_with('x'))
            {
                return true;
            }
        }
    }
    false
}

/// Generative credential judgement for an assignment key,
/// by segment rather than whole-key table: split on
/// separators and camelCase humps, judge numbered/plural
/// forms as their base, and call the key credential when
/// any segment is (or ends in) a credential word --
/// `aws_access_key_id`, `db_pass`, `code_verifier`,
/// `seed_phrase`, `dbPass`, `meinpasswort`. A finite
/// whole-key list leaked every neighbour it had not
/// enumerated when a following credential phrase fused
/// into the key phrase and stranded the first value.
/// Benign neighbours stand: `monkey`/`donkey` are not
/// `key`, `author` is not `auth`, `keyboard` is not a
/// key store. Fail-closed cost: a credential segment in
/// an ordinary compound (`status_code=`, `api_url=`)
/// redacts its value too. Shared by the exec redactor's
/// fusion repair and `contains_secret`, so the gates
/// cannot wave through what display redacts.
pub fn segment_credential_key(k: &str) -> bool {
    if filler_only(k) {
        return false;
    }
    // The sinks judge the same key repeatedly and
    // the table scans are the expensive part:
    // memoise short keys per thread, bounded, so a
    // hostile stream of distinct keys cannot grow
    // it without limit (same shape as the pattern
    // judgement cache).
    // Long keys memoise too (see the pattern
    // judgement): a flood key is judged by every
    // sink in the display pipeline, and the table
    // scans per sink were the flood timing trap.
    if k.len() > 8192 {
        return segment_credential_key_uncached(k);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| cache.borrow().get(k).copied()) {
        return verdict;
    }
    let verdict = segment_credential_key_uncached(k);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        // A long key clears at 512 entries so the
        // cache cannot hold 4096 flood keys.
        if cache.len() >= if k.len() > 512 { 512 } else { 4096 } {
            cache.clear();
        }
        cache.insert(k.to_string(), verdict);
    });
    verdict
}

fn segment_credential_key_uncached(k: &str) -> bool {
    if decoded_structural_pair_stands(k) {
        return false;
    }
    symbol_repeat_pair_marker(k)
        || segment_credential_key_inner(k)
        || pattern_credential_key(k, false)
        || leet_variants(k)
            .iter()
            .any(|v| segment_credential_key_inner(v))
}

fn segment_credential_key_inner(k: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "password",
        "passphrase",
        "passcode",
        "credential",
        "credentials",
        "signature",
        "session",
        "secret",
        "token",
        "cookie",
        "authorization",
        "nonce",
        "opaque",
        "csrf",
        "xsrf",
        "totp",
        "auth",
        "cert",
        "code",
        "pass",
        "seed",
        "mnemonic",
        "apikey",
        "privatekey",
        "magiclink",
        "signedurl",
        "securityanswer",
        "secretanswer",
        "passwordhint",
        "passwordhash",
        "authenticationinfo",
        "wwwauthenticate",
        "passwort",
        "wachtwoord",
        "motdepasse",
        "sid",
        "jwt",
        "mfa",
        // `pw` ends a segment as a credential
        // suffix exactly as the glued sink already
        // judged it (`otpw`, `abpw`): without it
        // the segment sink alone waved through
        // what separated/glued/slash/display
        // redacted. No ordinary word ends in `pw`.
        "pw",
        "key",
        "passkey",
        "webauthn",
        "fido",
        "authenticator",
        "biometric",
    ];
    const BENIGN: &[&str] = &[
        "monkey", "donkey", "turkey", "hockey", "jockey", "lowkey", "highkey", "turnkey", "hotkey",
        "keyboard", "keynote", "author",
    ];
    let dec = decode_percent_rounds(k, 2);
    // Fold Latin accents so an accented password key
    // (`contraseña`, `lösenord`) judges as its segment
    // word instead of splitting at the accent.
    let dec = fold_key_accents(dec.trim_start_matches('-'));
    let dec = dec.as_str();
    // Segments: separator split, then camelCase humps
    // (`dbPass` -> db/pass, `APIKey` -> api/key).
    let mut segments: Vec<String> = Vec::new();
    for piece in dec.split(|c: char| !c.is_ascii_alphanumeric()) {
        if piece.is_empty() {
            continue;
        }
        let chars: Vec<char> = piece.chars().collect();
        let mut start = 0usize;
        for i in 1..chars.len() {
            let (prev, cur) = (chars[i - 1], chars[i]);
            let hump = cur.is_ascii_uppercase()
                && (prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase()
                        && chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase())));
            if hump {
                segments.push(
                    chars[start..i]
                        .iter()
                        .collect::<String>()
                        .to_ascii_lowercase(),
                );
                start = i;
            }
        }
        segments.push(
            chars[start..]
                .iter()
                .collect::<String>()
                .to_ascii_lowercase(),
        );
    }
    // Numbered/plural base forms of a segment (`keys2` ->
    // keys -> key, `passwords` -> password); the segment
    // itself is always judged first (`pass` stays `pass`).
    let bases = |seg: &str| -> Vec<String> {
        let mut out = vec![seg.to_string()];
        // A mega-segment (`s` x5000) must not trim its
        // plural one char at a time with a clone and a
        // linear membership scan per step -- that was
        // quadratic per judgement and hung the audit
        // cap path. Credential words are short; the
        // digit/plural-run trims are the only bases a
        // mega-segment can reveal.
        if seg.len() > 64 {
            for variant in [
                seg.trim_end_matches(|c: char| c.is_ascii_digit()),
                seg.trim_end_matches('s'),
                seg.trim_end_matches(|c: char| c.is_ascii_digit())
                    .trim_end_matches('s'),
            ] {
                if !variant.is_empty() && !out.iter().any(|o| o == variant) {
                    out.push(variant.to_string());
                }
            }
            return out;
        }
        let mut cur = seg.to_string();
        loop {
            // Digit+qualifier tail (`password2fa`,
            // `token2factor`): a 2fa-suffixed credential
            // key is a credential key, judged as its base.
            // The qualifier must end the segment, so a
            // different word (`token2fast`) stands.
            let qualifier_base = ["2factor", "2fa"].iter().find_map(|tail| {
                cur.strip_suffix(tail)
                    .filter(|base| {
                        !base.is_empty() && base.chars().all(|c| c.is_ascii_alphabetic())
                    })
                    .map(str::to_string)
            });
            if let Some(base) = qualifier_base {
                if out.contains(&base) {
                    break;
                }
                out.push(base.clone());
                cur = base;
                continue;
            }
            let trimmed = cur.trim_end_matches(|c: char| c.is_ascii_digit());
            let next = if trimmed.len() < cur.len() {
                trimmed.to_string()
            } else if cur.len() > 3 && cur.ends_with('s') {
                cur[..cur.len() - 1].to_string()
            } else {
                break;
            };
            if next.is_empty() || out.contains(&next) {
                break;
            }
            out.push(next.clone());
            cur = next;
        }
        out
    };
    let segment_cred = |seg: &str| -> bool {
        if BENIGN.contains(&seg) {
            return false;
        }
        if prefixed_credential_head(seg)
            || foundation_head_tailed(seg)
            // A bare head at the segment start
            // carrying the shared generative tail
            // (`passwordw`, `loginx`, `magicww`)
            // judges here exactly as in the glued
            // sink, or the segment sink waves
            // through what glued/separated redact
            // by dropping the prefix.
            || head_tailed_key(seg)
        {
            return true;
        }
        let base_cred = |base: &str| {
            SEGMENT_CREDENTIAL_WORDS.contains(&base)
                || SUFFIXES
                    .iter()
                    .any(|w| base.len() > w.len() && base.ends_with(w))
                // Credential word + qualifier compound
                // (`passwordhash`, `seedphrase`,
                // `keystore`, `certfile`); a different
                // word sharing the prefix (`secretary`,
                // `keyboard`) stands.
                || [
                    ("password", &["hash", "digest", "salt", "value"][..]),
                    ("token", &["value", "id"][..]),
                    ("secret", &["value", "id", "key"][..]),
                    ("seed", &["phrase"][..]),
                    ("mnemonic", &["phrase"][..]),
                    ("key", &["store", "file", "path", "pair", "material", "ring"][..]),
                    ("cert", &["file", "path", "pem", "key"][..]),
                    ("trust", &["store"][..]),
                ]
                .iter()
                .any(|(word, quals)| {
                    base.strip_prefix(word)
                        .is_some_and(|rest| quals.contains(&rest))
                })
        };
        if seg.len() > 64 {
            // Mega-segment bases are prefixes of
            // the segment (digit/plural trims), so
            // judge the slices directly instead of
            // cloning each flood-length variant;
            // equal-length prefixes are identical,
            // so dedupe is by length.
            let mut seen_lens: Vec<usize> = Vec::new();
            [
                seg,
                seg.trim_end_matches(|c: char| c.is_ascii_digit()),
                seg.trim_end_matches('s'),
                seg.trim_end_matches(|c: char| c.is_ascii_digit())
                    .trim_end_matches('s'),
            ]
            .into_iter()
            .filter(|variant| {
                !variant.is_empty() && !seen_lens.contains(&variant.len()) && {
                    seen_lens.push(variant.len());
                    true
                }
            })
            .any(base_cred)
        } else {
            bases(seg).iter().any(|base| base_cred(base))
        }
    };
    if segments.iter().any(|seg| {
        segment_cred(seg)
            // A long segment judges on its
            // run-compressed form (`login` + `x`x200
            // as `loginxx`, `wireguard` + `x`x200,
            // `xyzunknown` + `x`x200): padding is
            // filler, and the verdict the short form
            // makes must not expire at a length
            // boundary while the separated sink
            // judges it. Padded benign neighbours
            // (`monkey` + `x`x200 as `monkeyxx`,
            // `linux` + `x`x200) stand compressed
            // exactly as they stand short.
            || (seg.len() > 64 && !benign_filler_padded(seg) && {
                let compressed = compress_char_runs(seg, 2);
                compressed.len() < seg.len()
                    && (segment_cred(&compressed) || head_tailed_key(&compressed))
            })
    }) {
        return true;
    }
    // The synthetic-marker shape in its separated
    // spelling (`xyz_unknown_x`, `abc/unknown/x`)
    // is the same marker compound as the glued
    // form; a dotted host keeps its guard
    // (`unknown.example.com` stands here, as
    // `password.example.com` is the flagged
    // over-redaction in this sink, not a new one).
    {
        let joined: String = segments.concat();
        let host_final = authority_host_shaped(dec);
        if !host_final && synthetic_marker_key(&joined) {
            return true;
        }
    }
    // Pair compounds whose halves are benign alone
    // (`magic_link`, `signed_url`, `de_passe`).
    segments.windows(2).any(|pair| {
        PAIR_COMPOUNDS
            .iter()
            .any(|(head, tail)| pair[0] == *head && pair[1] == *tail)
    })
}

/// Whether a digit run inside a segment is a splice
/// shielding a compound (`token1x`, `secretary2data`,
/// `magicdata1` in a mega-label, `log1inx`) rather
/// than a separator before a different word
/// (`token2fast`, `token2keyboard` stand, matching
/// the digit+qualifier boundary: a digit followed by
/// a qualifier/value/credential tail judges as its
/// base, a digit followed by a longer different word
/// is a different word). A digit inside a mega-label
/// never disarms the judgement, and a digit inside a
/// unit word (`pass1word`, `tok1en`) splices that
/// word back together.
fn digit_splice_is_glue(seg: &str) -> bool {
    if seg.len() > 64 {
        return true;
    }
    let alpha: String = seg.chars().filter(|c| !c.is_ascii_digit()).collect();
    if SEGMENT_CREDENTIAL_WORDS.contains(&alpha.as_str())
        || PAIR_COMPOUNDS
            .iter()
            .any(|(head, tail)| alpha == *head || alpha == *tail)
        || VALUE_QUALIFIER_WORDS.contains(&alpha.as_str())
    {
        return true;
    }
    let is_unit_word = |w: &str| {
        SEGMENT_CREDENTIAL_WORDS.contains(&w)
            || VALUE_QUALIFIER_WORDS.contains(&w)
            || BENIGN_COMPOUND_WORDS.contains(&w)
            || PAIR_COMPOUNDS
                .iter()
                .any(|(head, tail)| w == *head || w == *tail)
    };
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let digit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let left_start = seg[..digit_start]
            .rfind(|c: char| !c.is_ascii_alphabetic())
            .map_or(0, |pos| pos + 1);
        let left = &seg[left_start..digit_start];
        let right_end = seg[i..]
            .find(|c: char| !c.is_ascii_alphabetic())
            .map_or(seg.len(), |pos| i + pos);
        let right = &seg[i..right_end];
        let right_is_value_or_credential = !BENIGN_COMPOUND_WORDS.contains(&right)
            && (VALUE_QUALIFIER_WORDS
                .iter()
                .chain(SEGMENT_CREDENTIAL_WORDS.iter())
                .any(|w| right.starts_with(w) || right.ends_with(w))
                || PAIR_COMPOUNDS.iter().any(|(head, tail)| {
                    right.starts_with(head)
                        || right.ends_with(head)
                        || right.starts_with(tail)
                        || right.ends_with(tail)
                }));
        let splice = left.is_empty()
            || right.is_empty()
            || right.len() <= 2
            || right_is_value_or_credential
            || BENIGN_COMPOUND_WORDS.contains(&left)
            || VALUE_QUALIFIER_WORDS.iter().any(|w| left.ends_with(w))
            || (!is_unit_word(left) && !is_unit_word(right));
        if !splice {
            return false;
        }
    }
    true
}

/// Segment judgement for a key behind a colon/slash (or
/// percent) separator, where a dotted run is normally a
/// host/unit identity (`api.example.com/v1`,
/// `code.service:8080`) and must stand. The guard only
/// protects a single credential segment plus benign host
/// labels: a dotted key carrying two credential /
/// qualifier units -- a pair compound in any spelling
/// (`seed.phrase`, `app.seedphrase`, `app.seedPhrase`,
/// `app.seeds.phrase`, `seed.config.phrase`) or
/// credential/qualifier labels (`code.verifier`,
/// `config.credential.id`, `app.password.hash`) -- is a
/// config key, not a host, and judges, literal and
/// percent-encoded dot alike.
pub fn separated_credential_key(k: &str) -> bool {
    if filler_only(k) {
        return false;
    }
    // Memoised like the segment judgement: the
    // same key is judged by every sink, and a
    // template preview judges thousands of lines.
    // Long keys memoise too (see the pattern
    // judgement): a flood key is judged by every
    // sink in the display pipeline, and the table
    // scans per sink were the flood timing trap.
    if k.len() > 8192 {
        return separated_credential_key_uncached(k);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| cache.borrow().get(k).copied()) {
        return verdict;
    }
    let verdict = separated_credential_key_uncached(k);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        // A long key clears at 512 entries so the
        // cache cannot hold 4096 flood keys.
        if cache.len() >= if k.len() > 512 { 512 } else { 4096 } {
            cache.clear();
        }
        cache.insert(k.to_string(), verdict);
    });
    verdict
}

fn separated_credential_key_uncached(k: &str) -> bool {
    if decoded_structural_pair_stands(k) {
        return false;
    }
    symbol_repeat_pair_marker(k)
        || separated_credential_key_inner(k)
        || pattern_credential_key(k, true)
        || leet_variants(k)
            .iter()
            .any(|v| separated_credential_key_inner(v))
}

fn separated_credential_key_inner(k: &str) -> bool {
    // A splice flood around a head fails closed
    // before the fold collapses it to the bare head
    // that stands (`log` + flood + `in` is padded
    // `login`, not a benign spelling).
    if splice_flood_credential_key(k) {
        return true;
    }
    let dec = decode_percent_rounds(k, 2);
    // Accented spellings judge as their folded form
    // (`loginé` as `logine`, middle-padded
    // `secretarydataé` as `secretarydatae`), matching
    // the segment judgement; splitting at the accent
    // stranded the tail in every sink.
    let dec = fold_key_accents(dec.trim_start_matches('-'));
    let dec = dec.as_str();
    // No segment-credential early gate: an interleaved
    // pair compound (`magic.config.link`,
    // `signed.config.url`, bare `magic_config_link`,
    // `de_config_passe`) has no credential segment at
    // all, and the unit count below is its judgement.
    // The generative judgement is not dotted-only: a
    // bare glued compound (`magicdata`, `depasse`,
    // `passworddata`) judges exactly like its dotted
    // twin (`app.magicdata`), or the same config key
    // leaks in every sink by dropping the namespace.
    let dotted = dec.contains('.');
    let labels: Vec<&str> = dec.split('.').filter(|l| !l.is_empty()).collect();
    if dotted && labels.len() < 2 {
        // Trailing-dot single label (`today.`,
        // `today%2e`): the label itself decides, a
        // benign word with sentence punctuation is
        // not a credential key, while `password.`
        // still judges.
        return labels
            .first()
            .is_some_and(|label| segment_credential_key(label) || glued_secret_key(label));
    }
    // Credential content of the dotted run, counted in
    // units rather than recognised only as two adjacent
    // plain labels: the host guard protects a single
    // credential segment plus benign labels
    // (`api.example.com`, `code.service`, `seed.example.com`
    // stand), while a run carrying two credential /
    // qualifier units is a config key wherever a namespace
    // label sits and however the pair is spelled -- glued
    // (`app.seedphrase`, `app.magiclink`), camelCase
    // (`app.seedPhrase`, `config.signedUrl`), pluralised
    // (`app.seeds.phrase`, `app.seed.phrases`), interleaved
    // (`seed.config.phrase`), or namespaced all-credential
    // labels (`app.password.hash`, `config.credential.id`).
    const QUALIFIERS: &[&str] = VALUE_QUALIFIER_WORDS;
    // Pair heads/tails derive from the segment pair
    // table itself (`de`/`passe` included), so a pair
    // half cannot judge in segment judgement while
    // expiring in the dotted guard.
    let is_pair_head = |seg: &str| PAIR_COMPOUNDS.iter().any(|(head, _)| *head == seg);
    let is_pair_tail = |seg: &str| PAIR_COMPOUNDS.iter().any(|(_, tail)| *tail == seg);
    let is_qualifier = |seg: &str| QUALIFIERS.contains(&seg) || is_pair_tail(seg);
    // Numbered/plural base (`seeds2` -> `seed`,
    // `phrases` -> `phrase`, `hashes` -> `hash`).
    let base_of = |seg: &str| -> String {
        // An exact unit word keeps its spelling: the
        // plural trim rewrote pair head `redis` to
        // `redi`, so `app.redis.url` / `redisdata`
        // leaked while `redis_url` judged.
        // Exact-unit set built once: linear table
        // scans per segment made a hostile token of
        // many short segments quadratic in practice.
        static EXACT_UNITS: std::sync::OnceLock<std::collections::HashSet<&'static str>> =
            std::sync::OnceLock::new();
        let exact_units = EXACT_UNITS.get_or_init(|| {
            SEGMENT_CREDENTIAL_WORDS
                .iter()
                .copied()
                .chain(VALUE_QUALIFIER_WORDS.iter().copied())
                .chain(FOUNDATION_HEADS.iter().copied())
                .chain(
                    PAIR_COMPOUNDS
                        .iter()
                        .flat_map(|(head, tail)| [*head, *tail]),
                )
                .collect()
        });
        if exact_units.contains(seg) {
            return seg.to_string();
        }
        let mut cur = seg
            .trim_end_matches(|c: char| c.is_ascii_digit())
            .to_string();
        loop {
            let next = if cur.len() > 4
                && ["shes", "ches", "sses", "xes"]
                    .iter()
                    .any(|e| cur.ends_with(e))
            {
                cur[..cur.len() - 2].to_string()
            } else if cur.len() > 3 && cur.ends_with('s') && !cur.ends_with("ss") {
                cur[..cur.len() - 1].to_string()
            } else {
                break;
            };
            let next = next
                .trim_end_matches(|c: char| c.is_ascii_digit())
                .to_string();
            if next.is_empty() || next == cur {
                break;
            }
            cur = next;
        }
        cur
    };
    // Segments of one label: separator split, then
    // camelCase humps (`seedPhrase` -> seed/phrase),
    // lowercased and based. Case is kept until the hump
    // split, or the camel spelling lowercases into the
    // glued one and must still judge.
    let segments_of = |label: &str| -> Vec<String> {
        // A segment ending in a digit-containing
        // credential word (`sshed25519`, `2fa`) keeps
        // its digits: the numbered-base trim would
        // erase the word itself (`filler + sshed25519`
        // becoming `filler + sshed`) and the mega
        // judgement would never see the head.
        let based = |seg: String| -> String {
            if SEGMENT_CREDENTIAL_WORDS
                .iter()
                .filter(|word| word.bytes().any(|b| b.is_ascii_digit()))
                .any(|word| seg.ends_with(word))
            {
                seg
            } else {
                base_of(&seg)
            }
        };
        let mut out: Vec<String> = Vec::new();
        for piece in label.split(|c: char| !c.is_ascii_alphanumeric()) {
            if piece.is_empty() {
                continue;
            }
            let chars: Vec<char> = piece.chars().collect();
            let mut start = 0usize;
            for i in 1..chars.len() {
                let (prev, cur) = (chars[i - 1], chars[i]);
                let hump = cur.is_ascii_uppercase()
                    && (prev.is_ascii_lowercase()
                        || prev.is_ascii_digit()
                        || (prev.is_ascii_uppercase()
                            && chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase())));
                if hump {
                    out.push(based(
                        chars[start..i]
                            .iter()
                            .collect::<String>()
                            .to_ascii_lowercase(),
                    ));
                    start = i;
                }
            }
            out.push(based(
                chars[start..]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase(),
            ));
        }
        out
    };
    // A glued compound decomposing into credential/pair
    // head + qualifier (`seedphrase`, `magiclink`,
    // `passwordhash`, `credentialid`, `securityanswer`)
    // carries both units in one segment. A credential +
    // credential glue (`apikey`) is one unit, so a host
    // label spelled that way still stands alone.
    let glued_units = |seg: &str| -> usize {
        // A digit splice must not disarm the glued
        // judgement (`token1x`, middle-padded
        // `secretary2data` / `magicdata1` judge as
        // their digit-free forms), while a digit
        // separator before a different word
        // (`token2fast`, `token2keyboard`) is not glue
        // and stands. Digit-containing credential
        // words (`sshed25519`, `2fa`) in a mega-label
        // judge on the original spelling below, since
        // stripping their digits would erase the word.
        let orig = seg;
        let alpha_owned: String;
        let seg: &str = if seg.bytes().any(|b| b.is_ascii_digit()) {
            if !digit_splice_is_glue(seg) {
                return 0;
            }
            alpha_owned = seg.chars().filter(|c| !c.is_ascii_digit()).collect();
            &alpha_owned
        } else {
            seg
        };
        if !seg.chars().all(|c| c.is_ascii_alphabetic()) {
            return 0;
        }
        if seg.len() < 3 && orig.len() < 3 {
            return 0;
        }
        // A synthetic-marker segment carries both
        // units at any length (`abcunknownx`,
        // `xyzunknown` + `x`x200): the mega-label
        // head scan below has no head word to find
        // in an unknown head, so the marker shape
        // itself is the judgement, bounded by the
        // shape scan rather than expiring past a
        // length cap.
        if synthetic_marker_key(seg) || synthetic_marker_key(orig) {
            return 2;
        }
        // A mega-label is judged by head/tail, not by
        // splitting at every offset (quadratic): a
        // credential/pair head plus a value tail at the
        // start (`magicdata` + 60 filler chars,
        // `passworddata` + filler) or a glued compound
        // at the end (filler + `magicdata`) carries both
        // units however much filler pads it, so a filler
        // run cannot shield the compound past a cap.
        // Benign head words (`secretary`, `keyboard`,
        // `author`, `passwordless`) padded the same way
        // stand unless a value tail follows them.
        // Padding filler triggers the mega judgement
        // at any total length, not only past 64: a
        // 60-char filler plus `ntlm` is exactly 64
        // chars and must not expire at the boundary,
        // and a shorter filler run shielding a head
        // is the same padding shape. A long
        // repeated-char run is filler, matching the
        // benign-extra judgement's padding definition.
        let has_filler_run = |text: &str| {
            let bytes = text.as_bytes();
            let mut run = 1usize;
            for pair in bytes.windows(2) {
                if pair[0] == pair[1] {
                    run += 1;
                    if run >= 8 {
                        return true;
                    }
                } else {
                    run = 1;
                }
            }
            false
        };
        // Prefixed heads judge below the mega
        // boundary too, on the digit-free spelling
        // and on digit-containing heads in the
        // original (`xyz2fa`, `x`x8+`sshed25519`).
        if (seg.len() < 64
            && orig.len() < 64
            && !has_filler_run(seg)
            && !has_filler_run(orig)
            && prefixed_credential_head(seg))
            || SEGMENT_CREDENTIAL_WORDS
                .iter()
                .filter(|h| h.bytes().any(|b| b.is_ascii_digit()))
                .any(|h| orig.match_indices(h).any(|(start, _)| start > 0))
        {
            return 2;
        }
        if seg.len() >= 64 || orig.len() >= 64 || has_filler_run(seg) || has_filler_run(orig) {
            const BENIGN_HEADS: &[&str] = BENIGN_COMPOUND_WORDS;
            const VALUE_TAILS: &[&str] = VALUE_QUALIFIER_WORDS;
            // Credential/pair heads derived from the
            // segment credential vocabulary itself,
            // plus the pair heads, not a parallel hand
            // list: a word the segment judgement judges
            // bare (`ntlm`, `negotiate`, `parol`,
            // `sshrsa`, `sshdss`, `sshed25519`) cannot
            // expire at the end of, or inside, a
            // mega-label while judging bare. A word
            // table, not a segment judgement per
            // offset: a hostile mega-label (`s` x5000
            // in an audit field) must stay linear, and
            // per-offset segment calls made it
            // quadratic in practice.
            // Built once: rebuilding and deduping the
            // table per mega-label judgement, and
            // filtering it per offset in `head_at`
            // below, made a filler mega-label cost
            // tens of milliseconds per judgement.
            static HEAD_WORDS: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
            let head_words: &[&str] = HEAD_WORDS.get_or_init(|| {
                let mut words: Vec<&str> = SEGMENT_CREDENTIAL_WORDS.to_vec();
                for head in PAIR_COMPOUNDS
                    .iter()
                    .map(|(head, _)| *head)
                    .chain(FOUNDATION_HEADS.iter().copied())
                    .chain(
                        SLASH_SECRET_KEYS
                            .iter()
                            .copied()
                            .filter(|h| h.bytes().all(|b| b.is_ascii_alphabetic())),
                    )
                {
                    if !words.contains(&head) {
                        words.push(head);
                    }
                }
                words
            });
            static HEADS_BY_FIRST_TWO: std::sync::OnceLock<[[Vec<&'static str>; 26]; 26]> =
                std::sync::OnceLock::new();
            let heads_by_first_two = HEADS_BY_FIRST_TWO.get_or_init(|| {
                let mut grouped: [[Vec<&'static str>; 26]; 26] = Default::default();
                for head in HEAD_WORDS.get().expect("head words built").iter().copied() {
                    let bytes = head.as_bytes();
                    if bytes.len() >= 2
                        && bytes[0].is_ascii_lowercase()
                        && bytes[1].is_ascii_lowercase()
                    {
                        grouped[(bytes[0] - b'a') as usize][(bytes[1] - b'a') as usize].push(head);
                    }
                }
                grouped
            });
            static BENIGN_BY_FIRST_TWO: std::sync::OnceLock<[[Vec<&'static str>; 26]; 26]> =
                std::sync::OnceLock::new();
            let benign_by_first_two = BENIGN_BY_FIRST_TWO.get_or_init(|| {
                let mut grouped: [[Vec<&'static str>; 26]; 26] = Default::default();
                for word in BENIGN_HEADS.iter().copied() {
                    let bytes = word.as_bytes();
                    grouped[(bytes[0] - b'a') as usize][(bytes[1] - b'a') as usize].push(word);
                }
                grouped
            });
            // Digit-containing credential words judge
            // on the original mega-label spelling,
            // wherever filler pads them and whatever
            // benign word starts the label, unless the
            // match sits inside a benign occurrence.
            if orig.bytes().any(|b| b.is_ascii_digit()) {
                let mut benign_covered_orig = vec![false; orig.len()];
                for h in BENIGN_HEADS {
                    for (start, _) in orig.match_indices(h) {
                        benign_covered_orig[start..start + h.len()].fill(true);
                    }
                }
                for head in head_words
                    .iter()
                    .filter(|h| h.bytes().any(|b| b.is_ascii_digit()))
                {
                    if orig
                        .match_indices(head)
                        .any(|(start, _)| !benign_covered_orig[start])
                    {
                        return 2;
                    }
                }
            }
            let head_at = |text: &str| -> bool {
                // First-two-bytes dispatch keeps the
                // any-offset scan linear in practice:
                // filler bytes that start no head/benign
                // word skip the table entirely, and
                // same-initial heads are not rechecked
                // at every filler offset.
                let bytes = text.as_bytes();
                if bytes.len() < 2
                    || !bytes[0].is_ascii_lowercase()
                    || !bytes[1].is_ascii_lowercase()
                {
                    return false;
                }
                let (first, second) = ((bytes[0] - b'a') as usize, (bytes[1] - b'a') as usize);
                !benign_by_first_two[first][second]
                    .iter()
                    .any(|h| text.starts_with(h))
                    && heads_by_first_two[first][second]
                        .iter()
                        .any(|h| text.strip_prefix(h).is_some_and(|rest| !rest.is_empty()))
            };
            // Benign-word occurrences cover their inner
            // offsets: the `key` inside padded `monkey`
            // must not arm the scan, while a credential
            // word after the benign word
            // (`secretarypassword`) starts outside the
            // covered range and still judges.
            let mut benign_covered = vec![false; seg.len()];
            // A benign occurrence followed by a value /
            // qualifier tail judges at any offset, not
            // only at the start: covering the benign
            // word's inner offsets must not shield
            // middle-padded `secretarydata` /
            // `authordata` / `keyboarddata`, whose bare
            // and start-padded forms judge. A padded
            // benign word alone (filler after it) stands.
            // One dispatch scan finds the occurrences;
            // a `match_indices` per benign word
            // rescanned the whole mega-label per word.
            {
                let bytes = seg.as_bytes();
                for start in 0..seg.len().saturating_sub(1) {
                    let (first, second) = (bytes[start], bytes[start + 1]);
                    if !first.is_ascii_lowercase() || !second.is_ascii_lowercase() {
                        continue;
                    }
                    for h in &benign_by_first_two[(first - b'a') as usize][(second - b'a') as usize]
                    {
                        if seg[start..].starts_with(h) {
                            benign_covered[start..start + h.len()].fill(true);
                            let rest = &seg[start + h.len()..];
                            if VALUE_TAILS.iter().any(|t| rest.starts_with(t))
                                || QUALIFIERS.iter().any(|t| rest.starts_with(t))
                            {
                                return 2;
                            }
                        }
                    }
                }
            }
            let covered = |start: usize| benign_covered.get(start).copied().unwrap_or(false);
            if head_at(seg)
                || head_words.iter().any(|h| {
                    h.len() <= seg.len() && seg.ends_with(h) && !covered(seg.len() - h.len())
                })
            {
                // Head+tail at the start, or a credential
                // word ending the mega-label
                // (filler + `password`), benign-start
                // labels included (`secretary` + filler +
                // `token`): the covered check keeps a
                // benign word at the end (`monkey`,
                // `author`) standing.
                return 2;
            }
            // Any-offset scan: filler on both sides
            // cannot shield the compound in the middle
            // either. Head-word table lookup per offset
            // is linear in the label (bounded head
            // length, no per-offset segment judgement);
            // offsets inside a benign word stand.
            for start in 0..seg.len().saturating_sub(2) {
                if !covered(start) && seg.is_char_boundary(start) && head_at(&seg[start..]) {
                    return 2;
                }
            }
            return 0;
        }
        if seg == "codeverifier" {
            return 2;
        }
        // Benign neighbours whose spelling contains a
        // credential word (`keyboard`, `author`) stand;
        // a segment that is itself a credential/pair
        // head/qualifier word (`password`, `magic`) is
        // one unit, judged by the count below, not a
        // glued compound of itself.
        const BENIGN_GLUED: &[&str] = BENIGN_COMPOUND_WORDS;
        if BENIGN_GLUED.contains(&seg) {
            return 0;
        }
        let whole_is_unit = segment_credential_key(seg)
            || is_pair_head(seg)
            || is_qualifier(seg)
            || FOUNDATION_HEADS.contains(&seg);
        for i in 2..seg.len() {
            if !seg.is_char_boundary(i) {
                continue;
            }
            let (left, right) = (&seg[..i], &seg[i..]);
            let (left, right) = (base_of(left), base_of(right));
            // A foundation head is a full head here
            // (`digestx`, `hashx`, `cipherx` judge bare
            // with a tail exactly as prefixed
            // `xyzdigestx` judges). The two-letter
            // foundation head `iv` judges ending a
            // prefixed left (`xyzivx`) except behind an
            // ordinary stem ending (`activ`,
            // `interactiv`, `exclusiv`, `archiv` stand),
            // which the prefixed segment judgement
            // cannot distinguish.
            let iv_head = left == "iv"
                || (left.ends_with("iv")
                    && left[..left.len() - 2]
                        .chars()
                        .next_back()
                        .is_some_and(|c| !matches!(c, 't' | 's' | 'c' | 'm' | 'h')));
            // A synthetic-marker shape on the
            // truncated left piece alone is not a
            // head: splitting an ordinary word
            // (`abstract` as `abstrac` + `t`,
            // `barometer` as `baromete` + `r`) must
            // not mint the marker compound the whole
            // word stands as by exact cover. A real
            // synthetic compound judges on the whole
            // segment above, before this split.
            let left_credential = segment_credential_key(&left) && !synthetic_marker_key(&left);
            let foundation_only = !left_credential
                && !is_pair_head(&left)
                && (FOUNDATION_HEADS.contains(&left.as_str()) || iv_head);
            let head = left_credential
                || is_pair_head(&left)
                || FOUNDATION_HEADS.contains(&left.as_str())
                || iv_head;
            if !head {
                continue;
            }
            // Qualifier/pair tail (`seedphrase`,
            // `magiclink`, `depasse`, `passwordhash`),
            // or a pair head with a credential tail.
            // A credential + credential glue (`apikey`)
            // is one unit, so a host label spelled that
            // way still stands alone.
            let tail = QUALIFIERS.contains(&right.as_str())
                || PAIR_COMPOUNDS
                    .iter()
                    .any(|(head, tail)| *head == left && *tail == right)
                || (is_pair_head(&left) && segment_credential_key(&right))
                || (foundation_only && segment_credential_key(&right));
            if tail {
                return 2;
            }
            // Generative value tail (`passworddata`,
            // `tokendata`, `magicdata`): a credential /
            // pair head glued to any other alphabetic
            // word is a value-denoting compound, not a
            // host label. The whole segment being a
            // unit word itself (`password` = pass+word)
            // is the exception above.
            // Narrow demo exception only (`demo` =
            // de+mo stands); a generative tail of any
            // length judges, one letter included
            // (`magicx`, `loginx`, `app.magicx`), or the
            // judgement expires at an arbitrary length.
            // A foundation-only head takes the
            // generative tail here (`macx`,
            // `cipherx`, `digestabc`, `saltwater`):
            // exact benign cover (`randomly`,
            // `vaulted`, `macintosh`, `salty`,
            // `peppery`) stands above.
            if !whole_is_unit
                && !right.is_empty()
                && !(left.ends_with("de") && right == "mo")
                && right.chars().all(|c| c.is_ascii_alphabetic())
                && !segment_credential_key(&right)
                && (!foundation_only
                    || right.starts_with('x')
                    || generative_tail(&left, &right, false))
            {
                return 2;
            }
        }
        0
    };
    // Judge a digit-spliced segment as its digit-free
    // form (`mon1keydata` as `monkeydata`,
    // `pass1word` as `password`), unless stripping
    // the digits would erase a digit-containing
    // credential word itself (`sshed25519`, `2fa`
    // keep their spelling and judge as themselves).
    let judged_segment = |seg: &str| -> String {
        if seg.bytes().any(|b| b.is_ascii_digit()) && digit_splice_is_glue(seg) {
            let alpha: String = seg.chars().filter(|c| !c.is_ascii_digit()).collect();
            if segment_credential_key(seg)
                && !segment_credential_key(&alpha)
                && !is_pair_head(&alpha)
                && !is_qualifier(&alpha)
                && !BENIGN_COMPOUND_WORDS.contains(&alpha.as_str())
            {
                seg.to_string()
            } else {
                alpha
            }
        } else {
            seg.to_string()
        }
    };
    let mut cred_units = 0usize;
    let mut qual_units = 0usize;
    let mut pair_head_units = 0usize;
    let mut segments: Vec<String> = Vec::new();
    for label in &labels {
        for seg in segments_of(label) {
            let judged = judged_segment(&seg);
            if glued_units(&seg) >= 2 {
                cred_units += 2;
            } else if judged.len() <= 64 && segment_credential_key(&judged) {
                // Mega-segments are judged by glued
                // head/tail above; a full segment
                // judgement per mega-label is the audit
                // cap path's quadratic trap.
                cred_units += 1;
            } else if is_qualifier(&judged) {
                qual_units += 1;
            } else if is_pair_head(&judged) {
                pair_head_units += 1;
            }
            segments.push(judged);
        }
    }
    let host_final_explicit = segments.last().is_some_and(|last| {
        matches!(
            last.as_str(),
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
                | "aero"
                | "asia"
                | "cat"
                | "coop"
                | "jobs"
                | "mobi"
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
                | "vip"
                | "work"
                | "life"
                | "world"
                | "today"
                | "company"
                | "network"
                | "systems"
                | "solutions"
                | "service"
                | "socket"
                | "timer"
                | "mount"
                | "automount"
                | "target"
                | "path"
                | "slice"
                | "scope"
                | "device"
                | "swap"
        )
    });
    let host_shaped = host_final_explicit
        || segments
            .last()
            .is_some_and(|last| last.len() == 2 && last.chars().all(|c| c.is_ascii_alphabetic()));
    // The synthetic-marker shape in its separated
    // spelling (`xyz_unknown_x`, `abc.unknown.x`)
    // is the same marker compound as the glued
    // form; a dotted host keeps its guard
    // (`unknown.example.com`, `theme/dark`,
    // `hello/world`, `data/guide` stand).
    let authority_host = dotted && authority_host_shaped(dec);
    if !authority_host && synthetic_marker_key(&segments.concat()) {
        return true;
    }
    // Mixed-case spellings judge by their unsplit
    // lowercased piece as well as by camel segments:
    // a homoglyph or ASCII case flip inside the head
    // (`T\u{03bf}KENX`, `t\u{041e}KENX`, `p\u{0410}SSWORDX`,
    // `tOKENX`, `LOGINx`) camel-splits the head apart
    // (`t`/`OKENX`, `to`/`KENX`) and expired on slash
    // while spaced judged, so the piece the split cut
    // must still be judged whole. A host-shaped dotted
    // run keeps its guard (`apiExample.com`,
    // `passwordExample.com` stand): the unsplit piece
    // is a config-key judgement, not a host label.
    if !(dotted && host_shaped) {
        for label in &labels {
            for piece in label.split(|c: char| !c.is_ascii_alphanumeric()) {
                if piece.len() < 3 || !piece.bytes().any(|b| b.is_ascii_uppercase()) {
                    continue;
                }
                let lower = piece.to_ascii_lowercase();
                if glued_units(&base_of(&lower)) >= 2 {
                    return true;
                }
            }
        }
    }
    // A benign occurrence carrying any other content
    // unit judges in every spelling and position:
    // glued (`secretarydata`, `monkeydata`), camel
    // (`secretaryData`), separated (`secretary_data`,
    // `secretary-data`, `secretary.data`,
    // `app.secretary.content`), plural/intervening
    // (`authorsdata`, `secretaryzzdata`), unlisted
    // tails (`secretarystuff`), and value content at
    // any offset of a mega-label
    // (`secretary` + filler + `data`,
    // `data` + filler + `secretary`), not only a
    // listed tail immediately after the benign word
    // in one glued segment. The exact benign word, a
    // padded benign word (filler only beside it), and
    // a benign host/unit label
    // (`secretary.example.com`, `secretary.service`)
    // stand. Fail-closed cost: a benign compound
    // carrying an ordinary extra word judges too,
    // matching the bare glued judgement
    // (`secretarybanana`, `authorship`).
    {
        // Scope to the key portion before a value
        // separator: a benign key alone before its
        // value (`secretary:banana`,
        // `secretary/banana`, padded forms included)
        // stands, while a benign compound key before
        // the separator (`secretary_data:hunter`)
        // judges. Callers that pass a bare key are
        // unaffected; the contains gate passes whole
        // identity-shaped text here.
        // Backslash is a joiner, not a value
        // separator: `secretary\\data` and
        // `secretary\\stuff` judge exactly like
        // `secretary,data` / `secretary,stuff`, so
        // the scope does not truncate there. Slash
        // is a value separator (`secretary/banana`
        // stands), but a value-unit segment behind
        // it (`secretary/data`) is part of the key
        // compound, not the value.
        let before_value = dec.split([':', '=']).next().unwrap_or(dec);
        let key_scope_owned: String;
        let key_scope: &str = match before_value.split_once('/') {
            Some((head, rest)) => {
                let next_segment = rest.split('/').next().unwrap_or("");
                let next_is_value_unit = segments_of(next_segment).iter().any(|seg| {
                    let judged = judged_segment(seg);
                    is_qualifier(&judged)
                        || is_pair_head(&judged)
                        || is_pair_tail(&judged)
                        || segment_credential_key(&judged)
                        || VALUE_QUALIFIER_WORDS.iter().any(|w| judged.starts_with(w))
                });
                if next_is_value_unit {
                    key_scope_owned = format!("{head}/{next_segment}");
                    &key_scope_owned
                } else {
                    head
                }
            }
            None => before_value,
        };
        let scope_dotted = key_scope.contains('.');
        let scope_segments: Vec<String> = key_scope
            .split('.')
            .filter(|label| !label.is_empty())
            .flat_map(|label| segments_of(label))
            .map(|seg| judged_segment(&seg))
            .collect();
        let scope_host_final_explicit = scope_segments.last().is_some_and(|last| {
            host_final_explicit && segments.last().is_some_and(|full_last| full_last == last)
        });
        let scope_host_shaped = scope_host_final_explicit
            || scope_segments.last().is_some_and(|last| {
                last.len() == 2 && last.chars().all(|c| c.is_ascii_alphabetic())
            });
        let plural_boundary = |rest: &str| {
            rest.is_empty()
                || rest.starts_with(|c: char| c.is_ascii_digit())
                || rest
                    .as_bytes()
                    .first()
                    .is_some_and(|first| rest.bytes().take_while(|b| b == first).count() >= 8)
        };
        let clean_extra = |extra: &str| -> String {
            let mut out = String::new();
            let bytes = extra.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i].is_ascii_digit() {
                    i += 1;
                    continue;
                }
                let start = i;
                while i < bytes.len() && bytes[i] == bytes[start] {
                    i += 1;
                }
                // A long repeated-char run is padding
                // filler, not content; a short run is a
                // generative tail (`secretaryxxx`).
                if i - start < 8 {
                    out.push_str(&extra[start..i]);
                }
            }
            out
        };
        let mut benign_occurrences = 0usize;
        let mut extra = String::new();
        let mut extra_in_benign_segment = false;
        let mut other_segment_is_value_or_credential = false;
        let mut digit_separator_left: Option<String> = None;
        for (idx, seg) in scope_segments.iter().enumerate() {
            let bytes = seg.as_bytes();
            let mut i = 0usize;
            let mut seg_extra = String::new();
            let mut seg_benign = false;
            while i < bytes.len() {
                let rest = &seg[i..];
                let benign = BENIGN_COMPOUND_WORDS
                    .iter()
                    .filter(|word| rest.starts_with(**word))
                    .max_by_key(|word| word.len());
                if let Some(word) = benign {
                    seg_benign = true;
                    benign_occurrences += 1;
                    if i > 0 && bytes[i - 1].is_ascii_digit() {
                        let left_end = seg[..i]
                            .trim_end_matches(|c: char| c.is_ascii_digit())
                            .len();
                        let left_start = seg[..left_end]
                            .rfind(|c: char| !c.is_ascii_alphabetic())
                            .map_or(0, |pos| pos + 1);
                        digit_separator_left = Some(seg[left_start..left_end].to_string());
                    }
                    i += word.len();
                    let after = &seg[i..];
                    if after.starts_with("es") && plural_boundary(&after[2..]) {
                        i += 2;
                    } else if after.starts_with('s') && plural_boundary(&after[1..]) {
                        i += 1;
                    }
                    continue;
                }
                seg_extra.push(bytes[i] as char);
                i += 1;
            }
            let cleaned = clean_extra(&seg_extra);
            if seg_benign && !cleaned.is_empty() {
                extra_in_benign_segment = true;
            }
            if !seg_benign
                && !(idx + 1 == scope_segments.len() && scope_host_final_explicit)
                && (is_qualifier(seg)
                    || is_pair_head(seg)
                    || is_pair_tail(seg)
                    || segment_credential_key(seg))
            {
                other_segment_is_value_or_credential = true;
            }
            extra.push_str(&cleaned);
        }
        if benign_occurrences > 0 && (!extra.is_empty() || benign_occurrences > 1) {
            let host_exception = scope_dotted
                && scope_host_shaped
                && !extra_in_benign_segment
                && !other_segment_is_value_or_credential;
            // A digit separator before a benign tail
            // (`token2keyboard`, `password2secretary`)
            // is a different word and stands, matching
            // the digit+qualifier boundary; value
            // content beside it still judges above.
            let digit_separator_exception = benign_occurrences == 1
                && scope_segments.len() == 1
                && digit_separator_left.as_deref().is_some_and(|left| {
                    (SEGMENT_CREDENTIAL_WORDS.contains(&left) || is_pair_head(left))
                        && extra == left
                });
            if !host_exception && !digit_separator_exception {
                return true;
            }
        }
    }
    // A pair compound at any label position, halves
    // derived from the segment pair table: interleaved
    // or namespaced (`seed.config.phrase`,
    // `app.de.config.passe`, `de.config.passe`) judges
    // wherever a namespace label sits.
    let pair = PAIR_COMPOUNDS.iter().any(|(head, tail)| {
        segments.iter().any(|seg| seg == head) && segments.iter().any(|seg| seg == tail)
    });
    if pair {
        return true;
    }
    if cred_units + qual_units + pair_head_units >= 2 && (cred_units >= 1 || pair_head_units >= 1) {
        return true;
    }
    if !dotted {
        // Bare key: the segment judgement itself
        // (`password`, `seed_phrase`) plus the
        // generative units above (`magicdata`,
        // `de_config_passe`). No host guard is needed
        // without a dot, and a lone pair head (`magic`)
        // or qualifier (`data`) stands. A bare
        // mega-label was already judged by glued
        // head/tail above.
        // Camel-padded compound (`MagicData` + filler,
        // `passwordData` + filler): the camel split
        // already counted a credential/pair segment
        // beside the padded value segment, and the
        // mega-label early return must not discard it.
        // A lone segment (`magic`, `data`, padded
        // benign `secretary`/`keyboard`) still stands.
        if segments.len() >= 2 && (cred_units >= 1 || pair_head_units >= 1) {
            return true;
        }
        if cred_units >= 1 {
            // A lone credential unit judges bare,
            // including a digit-spliced unit word
            // (`pass1word`) whose original spelling
            // the segment judgement does not reach; a
            // lone pair head or qualifier still stands.
            return true;
        }
        if k.len() > 64 && k.chars().all(|c| c.is_ascii_alphabetic()) {
            return false;
        }
        return segment_credential_key(k);
    }
    // Generative value label: a single credential /
    // pair-head unit plus any other label is a config
    // key (`app.password.data`, `app.password.content`,
    // `config.token.data`, `app.magic.data`,
    // `password.data`, `app.password`) unless the run
    // is host/unit-shaped -- final label a TLD or unit
    // suffix (`api.example.com`, `seed.example.com`,
    // `password.example.com`, `code.service` stand).
    // The qualifier label is judged by position, not
    // by a finite value-word list, so the next synonym
    // (`payload`, `body`, `field`) cannot expire it.
    (cred_units >= 1 || pair_head_units >= 1) && !host_shaped
}

/// Exact credential keys judged on slash / backslash /
/// percent separators (`api/hunter2`, `mysid%3Ahunter2`),
/// where the foundation has no key grammar. One list for
/// the redactor and `contains_secret`, so the confirm /
/// persist gates cannot wave through what display redacts.
/// Fail-closed cost, flagged for a chief call: ordinary
/// paths (`api/v1`, `auth/login`, `user/profile`) redact
/// their following segment too.
pub const SLASH_SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "token",
    "secret",
    "credential",
    "auth",
    "cookie",
    "session",
    "api",
    "api-key",
    "x-api-key",
    "key",
    "pin",
    "otp",
    "psk",
    "private",
    "nonce",
    "opaque",
    "bearer",
    "digest",
    "signature",
    "cert",
    "jwt",
    "pwd",
    "user",
    "sid",
    "csrf",
    "xsrf",
    "code",
    "pass",
    "pw",
    "sig",
    "mfa",
    "refresh",
    "connect.sid",
    "pincode",
    "totp",
    "phpsessid",
    "jsessionid",
    "backupcode",
];

/// Slash / backslash / percent-separator key judgement:
/// glued compounds plus exact credential keys. The last
/// key-shaped segment decides, so a planted-marker prefix
/// (`sid%3A`, `theme/`) judges by its key segment. Exact
/// match only -- a path segment like `password-reset` or
/// `code-review` is prose, not a key, and must not eat the
/// following segment. Percent-encoded key letters and
/// separators judge decoded, double-encoded included.
pub fn slash_secret_key(k: &str) -> bool {
    if filler_only(k) {
        return false;
    }
    // Memoised like the glued judgement.
    if k.len() > 8192 {
        return slash_secret_key_uncached(k);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(verdict) = CACHE.with(|cache| cache.borrow().get(k).copied()) {
        return verdict;
    }
    let verdict = slash_secret_key_uncached(k);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= if k.len() > 512 { 512 } else { 4096 } {
            cache.clear();
        }
        cache.insert(k.to_string(), verdict);
    });
    verdict
}

fn slash_secret_key_uncached(k: &str) -> bool {
    if decoded_structural_pair_stands(k) {
        return false;
    }
    if glued_secret_key(k) {
        return true;
    }
    // Folded spelling, like the segment judgement:
    // an uppercase-homoglyph or small-cap exact key
    // (`t\u{041e}ken`, small-cap `token`) is the
    // same key on a slash separator.
    let dec = fold_key_accents(&decode_percent_rounds(k, 2)).to_ascii_lowercase();
    let seg = dec
        .trim_start_matches('-')
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .rfind(|s| !s.is_empty())
        .unwrap_or("");
    SLASH_SECRET_KEYS.contains(&seg)
        || pattern_credential_key(&dec, true)
        || foundation_head_tailed(seg)
        || prefixed_credential_head(seg)
        || leet_variants(seg)
            .iter()
            .any(|v| SLASH_SECRET_KEYS.contains(&v.as_str()))
}

/// Compress runs in a long key for judgement:
/// splice-category runs, digit runs, and same-char
/// runs collapse to eight, so a flood-padded key
/// (`log` + 100 splices + `inx`, `login` + 1,000
/// `1`, `magic` + 500 `x`) judges on its compressed
/// form in time linear in the key, instead of the
/// display key window truncating the head away at
/// intermediate flood lengths while shorter and
/// longer floods judge.
/// Compressed form, or `None` once it exceeds
/// `cap` bytes: a candidate that stays long after
/// run compression is many distinct segments, not
/// a flood-padded head, and judging every growing
/// prefix of it per separator is quadratic
/// (`x:` + `a=` x8000). The repair loop's bounded
/// window still judges the tail at each separator.
fn compress_key_runs_capped(key: &str, cap: usize) -> Option<String> {
    let mut out = String::with_capacity(key.len().min(512));
    let mut run_char: Option<char> = None;
    let mut run_len = 0usize;
    for c in key.chars() {
        let category = if is_splice_char(c) {
            '\u{0}'
        } else if c.is_ascii_digit() {
            '\u{1}'
        } else {
            c
        };
        if run_char == Some(category) {
            run_len += 1;
        } else {
            run_char = Some(category);
            run_len = 1;
        }
        if run_len <= 8 {
            out.push(c);
            if out.len() > cap {
                return None;
            }
        }
    }
    Some(out)
}

/// Value-separator positions in `folded` whose key
/// is long or flood-padded and judges on its
/// compressed form. The display repair loop judges
/// a bounded key window per separator (a whole
/// prefix per separator is quadratic on a hostile
/// token); a long/flood key's head can sit outside
/// that window (`log` + 100 splices + `inx:value`
/// leaked while 8 and 4,000 splices judged), so
/// each joiner segment's long/flood candidate keys
/// are judged once here, compressed, and their
/// separators marked for the repair loop. A long
/// alphanumeric run is also judged once as a
/// whole segment, however its filler is spelled:
/// alternating filler either side of a middle
/// head (`ab`x100 + `loginx` + `cd`x100) does
/// not compress, so the compressed candidate
/// expired past its cap and the colon /
/// assignment / slash display forms leaked what
/// the spaced form redacted. Runs are disjoint,
/// so judging each long run once stays linear in
/// the segment. A flood segment with no value
/// separator of its own
/// (`log` + flood + `in,data:value`) marks the
/// next segment's first value separator, matching
/// the joiner-compound judgement.
fn long_key_marked_seps(folded: &str) -> Vec<usize> {
    let bytes = folded.as_bytes();
    let mut marked: Vec<usize> = Vec::new();
    let mut seg_start = 0usize;
    let mut carry = false;
    let mut i = 0usize;
    loop {
        let seg_end = if i >= bytes.len() {
            bytes.len()
        } else if matches!(bytes[i], b';' | b',' | b'|' | b'&' | b'#' | b'?') {
            i
        } else {
            i += 1;
            continue;
        };
        // One joiner segment [seg_start, seg_end).
        let segment = &folded[seg_start..seg_end];
        // Earliest end of a long alphanumeric run
        // in this segment that judges as a whole
        // segment (middle head between alternating
        // filler included): value separators at or
        // after it carry a credential key.
        let mut judging_run_end: Option<usize> = None;
        {
            let seg_bytes = segment.as_bytes();
            let mut run_start = 0usize;
            while run_start < seg_bytes.len() {
                if !seg_bytes[run_start].is_ascii_alphanumeric() {
                    run_start += 1;
                    continue;
                }
                let mut run_end = run_start + 1;
                while run_end < seg_bytes.len() && seg_bytes[run_end].is_ascii_alphanumeric() {
                    run_end += 1;
                }
                if run_end - run_start > 64 {
                    let run = &segment[run_start..run_end];
                    if segment_credential_key(run)
                        || separated_credential_key(run)
                        || glued_secret_key(run)
                    {
                        judging_run_end = Some(seg_start + run_end);
                        break;
                    }
                }
                run_start = run_end;
            }
        }
        let mut first_value_sep: Option<usize> = None;
        let mut judged_carry = false;
        let mut marked_long_run = false;
        // Flood run tracked incrementally as the
        // candidate grows: rescanning the whole
        // candidate per separator is quadratic.
        let mut flood_run = 0usize;
        let mut flood_found = false;
        let mut scanned = 0usize;
        for (rel, &b) in segment.as_bytes().iter().enumerate() {
            if !matches!(b, b':' | b'/' | b'=' | b'\\' | b'%') {
                continue;
            }
            let sep_pos = seg_start + rel;
            if first_value_sep.is_none() {
                first_value_sep = Some(sep_pos);
                if carry {
                    marked.push(sep_pos);
                    judged_carry = true;
                }
            }
            let candidate = &folded[seg_start..sep_pos];
            for c in candidate[scanned..].chars() {
                if is_flood_char(c) {
                    flood_run += 1;
                    if flood_run >= 8 {
                        flood_found = true;
                    }
                } else {
                    flood_run = 0;
                }
            }
            scanned = candidate.len();
            if judging_run_end.is_some_and(|run_end| sep_pos >= run_end) {
                marked.push(sep_pos);
                marked_long_run = true;
            } else if (candidate.len() > 160 || flood_found)
                && compress_key_runs_capped(candidate, 320)
                    .is_some_and(|compressed| separated_credential_key(&compressed))
            {
                marked.push(sep_pos);
            }
        }
        if judging_run_end.is_some() && !marked_long_run {
            // A judging long run with no value
            // separator behind it in this segment
            // marks the next segment's first value
            // separator, like the flood carry below.
            carry = true;
        } else if first_value_sep.is_none() {
            for c in segment[scanned..].chars() {
                if is_flood_char(c) {
                    flood_run += 1;
                    if flood_run >= 8 {
                        flood_found = true;
                    }
                } else {
                    flood_run = 0;
                }
            }
            carry = (segment.len() > 160 || flood_found)
                && compress_key_runs_capped(segment, 320)
                    .is_some_and(|compressed| separated_credential_key(&compressed));
        } else if judged_carry {
            carry = false;
        }
        if seg_end >= bytes.len() {
            break;
        }
        seg_start = seg_end + 1;
        i = seg_end + 1;
    }
    marked
}

/// Redact credential-looking ExecStart arguments before display.
/// The direct sink routes through the unified bundle pipeline
/// (sanitize-wide, auth supplement, guarded shared redactor,
/// redact-before-cap, retained-region verify) so no caller can
/// bypass the supplement or the verify repair by reaching for
/// this entry point instead of the display pipeline.
#[cfg(test)]
pub(crate) fn redact_exec(exec: &str) -> String {
    redact_exec_capped(exec, 512)
}

/// Whitespace-class splices inside a credential
/// key (`log\u{a0}inx:hunter`, `log\u{2028}inx
/// hunter`) must not split the key at the token
/// boundary every sink tokenises on: normalise
/// the splice to the generic substitution, but
/// only inside a token the shared judgements
/// call credential, so benign prose carrying a
/// non-breaking space (`hello\u{a0}world`,
/// `sec\u{a0}retary:banana`) keeps its spelling.
pub fn normalize_credential_whitespace_splices(text: &str) -> String {
    if !text.chars().any(|c| c.is_whitespace() && !c.is_ascii()) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut token_start = 0usize;
    let mut flush = |out: &mut String, token: &str| {
        let chars: Vec<char> = token.chars().collect();
        let has_splice = chars.iter().enumerate().any(|(i, &c)| {
            c.is_whitespace()
                && !c.is_ascii()
                && i > 0
                && chars[i - 1].is_ascii_alphanumeric()
                && chars.get(i + 1).is_some_and(|n| n.is_ascii_alphanumeric())
        });
        if !has_splice {
            out.push_str(token);
            return;
        }
        let candidate: String = chars
            .iter()
            .enumerate()
            .map(|(i, &c)| {
                if c.is_whitespace()
                    && !c.is_ascii()
                    && i > 0
                    && chars[i - 1].is_ascii_alphanumeric()
                    && chars.get(i + 1).is_some_and(|n| n.is_ascii_alphanumeric())
                {
                    '\u{00a6}'
                } else {
                    c
                }
            })
            .collect();
        let key = candidate
            .split([':', '=', '/'])
            .next()
            .unwrap_or(&candidate)
            .trim_start_matches('-');
        if segment_credential_key(key)
            || separated_credential_key(key)
            || glued_secret_key(key)
            || segment_credential_key(&candidate)
            || separated_credential_key(&candidate)
        {
            out.push_str(&candidate);
        } else {
            out.push_str(token);
        }
    };
    for (idx, c) in text.char_indices() {
        if c.is_ascii_whitespace() {
            flush(&mut out, &text[token_start..idx]);
            out.push(c);
            token_start = idx + c.len_utf8();
        }
    }
    flush(&mut out, &text[token_start..]);
    out
}

pub(crate) fn redact_exec_capped(exec: &str, cap: usize) -> String {
    redact_display_capped(exec, cap, true)
}

/// Guarded shared-redactor stage of the bundle pipeline:
/// consumer placeholder guards around the `crabby-redact`
/// foundation (which harvested this crate's exec semantics).
/// Callers must apply the auth supplement first; the bundle
/// pipeline is the only production caller, and every other
/// sink goes through [`redact_exec_capped`] above.
pub(crate) fn redact_exec_capped_guarded(exec: &str, cap: usize) -> String {
    // Memoised: the display pipeline scans the
    // same window through this stage repeatedly
    // (whole text, probe, verify, hint fragment),
    // and re-judging a flood token per stage was
    // the flood timing trap. The judgement is a
    // pure function of (exec, cap); entries are
    // bounded and a long input clears the cache
    // at 128 entries so it cannot hold a window
    // per hostile field.
    if exec.len() > 8192 {
        return redact_exec_capped_guarded_uncached(exec, cap);
    }
    thread_local! {
        static CACHE: std::cell::RefCell<
            std::collections::HashMap<String, Vec<(usize, String)>>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    // A cached verdict whose scan window covered
    // the whole input and whose output was not
    // truncated by its cap is the verdict for
    // every larger cap that also covers both:
    // the pipeline calls this stage with a
    // display cap and a probe cap on the same
    // window, and re-judging per cap was the
    // flood timing trap.
    let exec_chars = exec.chars().count();
    if let Some(hit) = CACHE.with(|cache| {
        cache.borrow().get(exec).and_then(|entries| {
            entries
                .iter()
                .find(|(entry_cap, verdict)| {
                    if *entry_cap == cap {
                        return true;
                    }
                    let verdict_chars = verdict.chars().count();
                    verdict_chars < *entry_cap
                        && entry_cap.saturating_add(8192) >= exec_chars
                        && cap >= verdict_chars
                        && cap.saturating_add(8192) >= exec_chars
                })
                .map(|(_, verdict)| verdict.clone())
        })
    }) {
        return hit;
    }
    let verdict = redact_exec_capped_guarded_uncached(exec, cap);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= if exec.len() > 512 { 128 } else { 1024 } {
            cache.clear();
        }
        let entries = cache.entry(exec.to_string()).or_default();
        if entries.len() < 4 {
            entries.push((cap, verdict.clone()));
        }
    });
    verdict
}

fn redact_exec_capped_guarded_uncached(exec: &str, cap: usize) -> String {
    // Filler alone (`s`x5000 in an audit field) is
    // its own redaction: no head, no value, nothing
    // for any sink to judge. Running it through the
    // full pipeline cost tens of milliseconds per
    // field in the foundation scan alone.
    if filler_only(exec.trim()) {
        return exec.chars().take(cap).collect();
    }
    // Bound the scan input: the output is capped at `cap`,
    // so scan a window `cap + 8192` chars (the display
    // pipeline's scan-extra margin) rather than unbounded
    // hand-built input. Probe callers pass a cap scaled to
    // the input length, so their whole-text scan is intact.
    let scan_limit = cap.saturating_add(8192);
    let exec = match exec.char_indices().nth(scan_limit) {
        Some((idx, _)) => &exec[..idx],
        None => exec,
    };
    let exec_owned = normalize_credential_whitespace_splices(exec);
    let exec = exec_owned.as_str();
    // Hold benign trailing prose after a credential token so
    // the foundation does not consume it as list continuation.
    if !exec.contains("[redacted]") {
        let toks: Vec<&str> = exec.split_whitespace().collect();
        if toks.len() > 2 {
            let mut split = None;
            for i in 1..toks.len() {
                let prev = toks[i - 1].to_ascii_lowercase();
                if prev.contains('=')
                    && !prev.contains('"')
                    && !prev.ends_with('\\')
                    && prev
                        .rsplit('=')
                        .next()
                        .unwrap_or("")
                        .chars()
                        .any(|c| !c.is_ascii_alphabetic())
                    && [
                        "password", "token", "secret", "bearer", "auth", "key", "cookie", "session",
                    ]
                    .iter()
                    .any(|w| prev.contains(w))
                {
                    split = Some(i);
                    break;
                }
                if matches!(prev.as_str(), "bearer" | "basic") && i + 1 < toks.len() {
                    split = Some(i + 1);
                    break;
                }
            }
            if let Some(i) = split {
                let tail = &toks[i..];
                // Decision: alphabetic prose tail held only
                // when no tail word is credential-shaped.
                // Judge the tail as pairs and refuse any
                // secret-word tail token: singly, `password`
                // and `hunter` (or `csrf` and `hunter`) each
                // look benign, together they are key + value
                // and holding them verbatim leaks the value.
                let tail_secret = tail.iter().any(|t| glued_secret_key(t))
                    || tail.iter().any(|t| {
                        matches!(
                            t.trim_matches(|c| matches!(c, '.' | ','))
                                .to_ascii_lowercase()
                                .as_str(),
                            "password"
                                | "passwd"
                                | "passphrase"
                                | "passcode"
                                | "token"
                                | "secret"
                                | "credential"
                                | "auth"
                                | "cookie"
                                | "session"
                                | "api"
                                | "key"
                                | "pin"
                                | "otp"
                                | "psk"
                                | "private"
                                | "nonce"
                                | "opaque"
                                | "bearer"
                                | "digest"
                                | "signature"
                                | "cert"
                                | "jwt"
                                | "pwd"
                                | "sid"
                                | "csrf"
                                | "xsrf"
                                | "code"
                                | "pass"
                                | "pw"
                                | "sig"
                                | "mfa"
                                | "refresh"
                                | "pincode"
                                | "totp"
                                | "phpsessid"
                                | "jsessionid"
                                | "backupcode"
                        )
                    })
                    || tail.windows(2).any(|pair| {
                        crabby_redact::contains_secret(&format!("{} {}", pair[0], pair[1]))
                    });
                if !tail_secret
                    && tail.iter().all(|t| {
                        t.chars()
                            .all(|c| c.is_ascii_alphabetic() || matches!(c, '.' | ','))
                            && !crabby_redact::contains_secret(t)
                    })
                {
                    let head = toks[..i].join(" ");
                    let out = redact_exec_capped_guarded(&head, cap);
                    return format!("{} {}", out.trim_end(), tail.join(" "))
                        .chars()
                        .take(cap)
                        .collect();
                }
            }
        }
    }
    // Consumer guards around the foundation: benign exec
    // tokens (paths, unit names, innocent assignments, URLs
    // without userinfo) are placeholder-protected so the
    // foundation's opaque-token grammar does not eat them;
    // URL userinfo keeps its host; `-vp value` and homoglyph
    // keys the foundation does not fold are normalised first.
    let mut protected: Vec<String> = Vec::new();
    // Placeholder base proven absent from the input, with a
    // unique suffix per token: no 26-token collision and a
    // literal placeholder-shaped token in the input is never
    // rewritten by the restore pass.
    // Single pass for the longest x-run after `examplezxq`:
    // growing the base one x at a time and rescanning the
    // whole window per step is quadratic on a planted
    // `examplezxqxxxx…` token.
    let mut ph_base = "zxq".to_string();
    {
        let mut longest: Option<usize> = None;
        let mut rest = exec;
        while let Some(pos) = rest.find("examplezxq") {
            let after = &rest[pos + "examplezxq".len()..];
            let run = after.bytes().take_while(|b| *b == b'x').count();
            longest = Some(longest.map_or(run, |l: usize| l.max(run)));
            rest = &rest[pos + "examplezxq".len()..];
        }
        if let Some(run) = longest {
            ph_base.extend(std::iter::repeat_n('x', run + 1));
        }
    }
    let protect = |tok: &str, protected: &mut Vec<String>| -> String {
        // Letters-only suffix: a digit makes the placeholder
        // itself credential-shaped to the foundation.
        let mut n = protected.len();
        let mut suffix = String::new();
        loop {
            suffix.push((b'a' + (n % 26) as u8) as char);
            n /= 26;
            if n == 0 {
                break;
            }
        }
        let ph = format!("example{ph_base}{suffix}");
        protected.push(tok.to_string());
        ph
    };
    let secret_word = |k: &str| {
        let norm = decode_percent_rounds(k, 2);
        // Shared fold, not a parallel homoglyph list:
        // uppercase homoglyphs, small caps, and
        // splice tails judge here exactly as in the
        // segment/separated judgements.
        let k: String = fold_key_accents(&norm).to_ascii_lowercase();
        let k = k.as_str();
        if matches!(
            k.trim_start_matches('-'),
            "monkey" | "hotkey" | "donkey" | "turkey"
        ) {
            return false;
        }
        [
            "password",
            "passwd",
            "passphrase",
            "passcode",
            "token",
            "secret",
            "credential",
            "auth",
            "cookie",
            "session",
            "api",
            "key",
            "pin",
            "otp",
            "psk",
            "private",
            "nonce",
            "opaque",
            "bearer",
            "digest",
            "signature",
            "cert",
            "jwt",
            "pwd",
            "user",
            "sid",
            "csrf",
            "xsrf",
            "code",
            "pass",
            "pw",
            "sig",
            "mfa",
            "refresh",
            "connect.sid",
            "pincode",
            "totp",
            "phpsessid",
            "jsessionid",
            "backupcode",
        ]
        .iter()
        .any(|w| {
            if w.len() <= 4 {
                // Short keys match a segment, not a substring
                // (`sig` in `shipping` is not a signature).
                k.split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|seg| seg.starts_with(w))
                    || k.trim_start_matches('-') == *w
            } else {
                k.contains(w)
            }
        })
    };
    // Exact / compound credential key for an in-token `=`
    // assignment: generative segment judgement
    // (`segment_credential_key`) plus the exact whole keys
    // below (`response`, `user`, `private` -- credential
    // only as whole keys, benign as segments). Deliberately
    // not `secret_word`: its substring rule would eat
    // benign neighbours (`author=alice` contains `auth`),
    // and not identity prose keys (`username=` stands
    // outside a Digest exchange; the supplement judges it
    // there). Numbered/plural forms judge as base keys.
    let exact_secret_key = |k: &str| -> bool {
        if segment_credential_key(k) || separated_credential_key(k) {
            return true;
        }
        let dec = decode_percent_rounds(k, 2);
        let norm: String = dec
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if norm.is_empty()
            || matches!(
                norm.as_str(),
                "monkey"
                    | "hotkey"
                    | "donkey"
                    | "turkey"
                    | "hockey"
                    | "jockey"
                    | "lowkey"
                    | "highkey"
                    | "turnkey"
            )
        {
            return false;
        }
        // The full foundation exact table, pinned by the
        // fusion test below: a parallel list that drifts
        // from the foundation strands exactly the keys it
        // forgot (`securityanswer`, `wwwauthenticate`).
        const EXACT: &[&str] = &[
            "bearer",
            "basic",
            "negotiate",
            "ntlm",
            "oauth",
            "sshrsa",
            "sshdss",
            "sshed25519",
            "digest",
            "authorization",
            "proxyauthorization",
            "wwwauthenticate",
            "proxyauthenticate",
            "authenticationinfo",
            "cookie",
            "setcookie",
            "password",
            "passwd",
            "passphrase",
            "passcode",
            "pwd",
            "pw",
            "psk",
            "passwordhint",
            "secretanswer",
            "securityanswer",
            "pass",
            "secret",
            "token",
            "apikey",
            "accesstoken",
            "refreshtoken",
            "idtoken",
            "authtoken",
            "sessiontoken",
            "clientsecret",
            "privatekey",
            "secretkey",
            "accesskey",
            "xapikey",
            "awssecretaccesskey",
            "credential",
            "credentials",
            "session",
            "sessionid",
            "auth",
            "signature",
            "sig",
            "response",
            "key",
            "csrf",
            "csrftoken",
            "sid",
            "jwt",
            "nonce",
            "cnonce",
            "nextnonce",
            "rspauth",
            "opaque",
            "sshkey",
            "signingkey",
            "encryptionkey",
            "masterkey",
            "connectsid",
            "phpsessid",
            "jsessionid",
            "authkey",
            "sessionkey",
            "passwordhash",
            "passworddigest",
            "passwordsalt",
            "xsrf",
            "xsrftoken",
            "totp",
            "user",
            "clientid",
            "privatekeyid",
            "accesskeyid",
            "mfa",
            "twofactor",
            "pin",
            "otp",
            "code",
            "authcode",
            "verificationcode",
            "onetimecode",
            "backupcode",
            "recoverycode",
            "securitycode",
            "pincode",
            "private",
            "refresh",
        ];
        let base = norm.trim_end_matches(|c: char| c.is_ascii_digit());
        let base = base.strip_suffix('s').unwrap_or(base);
        let base = base.trim_end_matches(|c: char| c.is_ascii_digit());
        if EXACT.contains(&norm.as_str()) || EXACT.contains(&base) {
            return true;
        }
        // Compound suffix (`dbpassword`, `mytoken`,
        // `vaultkey`): a real qualifier prefix, never the
        // bare suffix (exact above) and never a benign
        // `*key` word (excluded above).
        [
            "password",
            "passphrase",
            "passcode",
            "privatekey",
            "apikey",
            "credentials",
            "credential",
            "signature",
            "session",
            "secret",
            "token",
            "cookie",
            "authorization",
            "response",
            "nonce",
            "opaque",
            "csrf",
            "xsrf",
            "totp",
            "auth",
            "psk",
            "pwd",
            "otp",
            "pin",
            "key",
        ]
        .iter()
        .any(|suffix| norm.len() > suffix.len() && norm.ends_with(suffix))
    };
    let benign = |tok: &str| -> bool {
        let core = tok.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
            )
        });
        if core.is_empty() {
            return false;
        }
        // Encoded/fullwidth structural-pair token
        // whose folded twin stands whole: the
        // foundation's generic assignment grammar
        // eats the value behind a fullwidth flag
        // (`--verbose=today` in fullwidth dashes)
        // while the ASCII twin stands, so protect
        // the token exactly when the decoded form
        // is a structural pair (backslash pair
        // excluded: path-escape material, its twin
        // redacts in this stage) with a key
        // standing in every sink, no secret
        // anywhere in the decoded form (a
        // credential-shaped value,
        // `--verbose=hunter2secret` in either
        // spelling, still judges), and the shared
        // supplement standing the folded twin
        // (`##verbose=today` redacts in either
        // spelling because the twin redacts).
        {
            // Fully decoded spelling, any depth, so
            // the display verdict is spelling-
            // invariant like the key sinks.
            let mut decoded = decode_symbol_spelling(core).into_owned();
            for _ in 0..16 {
                let next = decode_symbol_spelling(&decoded).into_owned();
                if next == decoded {
                    break;
                }
                decoded = next;
            }
            if decoded != core {
                let mut chars = decoded.chars();
                if let (Some(first), Some(second)) = (chars.next(), chars.next()) {
                    let rest = &decoded[first.len_utf8() + second.len_utf8()..];
                    let key = rest.split(['=', ':', '/', '\\']).next().unwrap_or(rest);
                    // Assignment form keeps the strict
                    // gates (backslash pair excluded,
                    // foundation secret scan): its twin
                    // redacts there. Colon/slash forms
                    // judge the decoded key and tail
                    // segments in the sinks plus the
                    // supplement, exactly where the
                    // ASCII twin stands (`//flurpx:banana`,
                    // backslash-pair slash form); the
                    // foundation generic scan alone
                    // (`contains_secret`) is the grammar
                    // this protection exists to bypass,
                    // and a credential key, secret tail
                    // segment, or supplement-armed tail
                    // (`//passwordx:banana`,
                    // `//flurpx:hunter2secret`) still
                    // judges.
                    let assignment = rest.contains('=');
                    let tail_stands = rest.split(['=', ':', '/', '\\']).skip(1).all(|seg| {
                        !seg.is_empty()
                            && !secret_word(seg)
                            && !segment_credential_key(seg)
                            && !separated_credential_key(seg)
                            && !glued_secret_key(seg)
                            && !slash_secret_key(seg)
                    });
                    if first == second
                        // Bare pair key token (spaced
                        // form) is not protected: the
                        // twin judgement on the following
                        // value stands (`[[flurpx
                        // hunter2secret` redacts).
                        && rest.contains(['=', ':', '/', '\\'])
                        && (!assignment || first != '\\')
                        && structural_separator_char(first)
                        && leet_readings(first).is_none()
                        && key.len() <= 512
                        && !key.is_empty()
                        && !secret_word(key)
                        && !segment_credential_key(key)
                        && !separated_credential_key(key)
                        && !glued_secret_key(key)
                        && !slash_secret_key(key)
                        && tail_stands
                        && (!assignment || !crabby_redact::contains_secret(&decoded))
                        && crate::bundle::shared_supplement_token(&decoded) == decoded.as_str()
                    {
                        return true;
                    }
                }
            }
        }
        // Benign path segments
        // (`server\\share\\folder\\file.txt`): every
        // segment stands in the segment/slash/glued
        // sinks and none is a credential word, so the
        // path is a path, not a key + value chain.
        // A credential segment anywhere
        // (`password\\badge`, `path\\to\\password`,
        // `colleague\\menu\\plainsecret`) still judges.
        if core.contains(['\\', '/'])
            && !core.contains(['=', ':', '?', '&', '@'])
            && core.split(['\\', '/']).all(|seg| {
                !seg.is_empty()
                    && seg
                        .chars()
                        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '\u{301}'))
                    && !secret_word(seg)
                    && !segment_credential_key(seg)
                    && !slash_secret_key(seg)
                    && !glued_secret_key(seg)
            })
        {
            return true;
        }
        // Benign key-shaped neighbours (`monkey:banana`,
        // `author/alice`): the segment judgement calls
        // these keys benign, but substring/suffix rules
        // downstream eat them; protect the simple form.
        // The same neighbour carrying only filler
        // padding (`secretary` + `x`x60 + `:banana`,
        // `x`x40 + `keyboard` + `x`x40 + `:banana`) is
        // the padded benign word every key sink stands,
        // so it protects whole too: the foundation
        // otherwise reads the credential substring
        // inside it (`secret` in `secretary`) as a key
        // and eats the padding as its value, and the
        // display verify then eats the benign tail.
        // Padding is a filler run of at least eight
        // repeated or alternating characters, the
        // padding category the separated judgement
        // already uses; a real extra word beside the
        // benign word (`secretarydata:banana`,
        // `monkeydata:banana`) is not padding and
        // still judges.
        if let Some((k, v)) = core.split_once([':', '/']) {
            let key = k.trim_start_matches('-').to_ascii_lowercase();
            let filler_run = |text: &str| {
                text.len() >= 8
                    && text.bytes().all(|b| b.is_ascii_lowercase())
                    && (2..text.len()).all(|i| text.as_bytes()[i] == text.as_bytes()[i - 2])
            };
            let benign_key = BENIGN_COMPOUND_WORDS.iter().any(|word| {
                if key == *word {
                    return true;
                }
                // Benign word with filler padding on
                // either side, nothing else.
                if let Some(pos) = key.find(word) {
                    let (before, after) = (&key[..pos], &key[pos + word.len()..]);
                    return (before.is_empty() || filler_run(before))
                        && (after.is_empty() || filler_run(after));
                }
                false
            });
            if benign_key
                && !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                && !secret_word(v)
                && !glued_secret_key(v)
            {
                return true;
            }
        }
        // Digit-separator benign assignment
        // (`token2keyboard=banana`,
        // `token2secretary:banana`): a credential
        // head, a digit run, and an exact benign
        // compound word is a different word, not a
        // credential key -- the separated judgement
        // already stands it by its digit-separator
        // exception, but substring rules downstream
        // (`token` in the key, `key` in `keyboard`)
        // eat it and the display verify then eats
        // the benign value. Protect the simple form
        // exactly like the benign neighbours above;
        // a value tail instead of a benign word
        // (`token2data=banana`, `secretary2data=`)
        // is not this shape and still judges.
        if let Some((k, v)) = core.split_once(['=', ':', '/']) {
            let key = k.trim_start_matches('-').to_ascii_lowercase();
            let digit_at = key.find(|c: char| c.is_ascii_digit());
            if let Some(digit_at) = digit_at {
                let (head, rest) = key.split_at(digit_at);
                let benign_word = rest.trim_start_matches(|c: char| c.is_ascii_digit());
                if !head.is_empty()
                    && benign_word.len() < rest.len()
                    && (SEGMENT_CREDENTIAL_WORDS.contains(&head)
                        || PAIR_COMPOUNDS.iter().any(|(h, _)| *h == head)
                        || FOUNDATION_HEADS.contains(&head))
                    && BENIGN_COMPOUND_WORDS.contains(&benign_word)
                    && !v.is_empty()
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    && !secret_word(v)
                    && !glued_secret_key(v)
                {
                    return true;
                }
            }
        }
        if core.starts_with("-p") && !core.starts_with("--") && core.len() > 2 {
            return false;
        }
        if [
            "ghp_",
            "gho_",
            "github_pat_",
            "sk-",
            "akia",
            "eyj",
            "xoxb-",
            "xoxp-",
        ]
        .iter()
        .any(|p| core.to_ascii_lowercase().contains(p))
        {
            return false;
        }
        // Nested assignment / query: secret word anywhere past
        // the first separator means not benign. A URL
        // judges in its own branch below, where a
        // marker-valued credential assignment carries
        // no live material and benign query neighbours
        // stand; the substring check here would refuse
        // protection for the marker alone and let the
        // foundation eat the neighbours.
        if !core.contains("://") {
            if let Some(pos) = core.find(['=', ':', '?', '&']) {
                if secret_word(&core[pos..]) {
                    return false;
                }
            }
        }
        // Slash / backslash key + value segment pair anywhere
        // in a fragment (`mysid/hunter2`, `api\\hunter2`).
        let slash_pair_secret = |frag: &str| {
            let segs: Vec<&str> = frag
                .split(['/', '\\', '?', '#', '&', ';', ',', '|'])
                .collect();
            segs.iter().enumerate().any(|(idx, seg)| {
                (slash_secret_key(seg) || separated_credential_key(seg))
                    && segs[idx + 1..]
                        .iter()
                        .find(|next| !next.is_empty())
                        .is_some_and(|next| next.chars().any(|c| c.is_ascii_alphanumeric()))
            })
        };
        // A benign first assignment must not shield a slash
        // credential behind a joiner (`theme=dark,mysid/
        // hunter2`, also `&` / `|`): the assignment branch
        // below judged only the first key and placeholder-
        // protected the whole token verbatim.
        if core.contains(['=', ':', '?'])
            && core
                .split([';', ',', '|', '&'])
                .skip(1)
                .any(|part| slash_pair_secret(part))
        {
            return false;
        }
        // CSV formula shape (`=cmd`, `x;=cmd`) is not a
        // credential assignment.
        if core
            .trim_start_matches(|c: char| c.is_control() || crate::bundle::is_format_char(c))
            .split([';', ',', '|'])
            .all(|seg| {
                seg.is_empty()
                    || seg.chars().all(|c| c.is_ascii_alphanumeric())
                    || (seg.starts_with('=') && seg[1..].chars().all(|c| c.is_ascii_alphanumeric()))
            })
            && core.contains('=')
            && !core.split([';', ',', '|', '=']).any(|seg| {
                secret_word(seg) || glued_secret_key(seg) || separated_credential_key(seg)
            })
            && !crabby_redact::contains_secret(core)
        {
            return true;
        }
        // Judge credential grammar with the shared verdict,
        // not only the local key list: any assignment / URL /
        // flag-shaped token the foundation calls secret is
        // never placeholder-protected.
        // Colon shapes join the guard (`token:123456` must
        // not ride the host:port protection below), but a
        // URL scheme, a drive-letter path, a path colon, or
        // a genuine host:port with a non-secret host is not
        // a credential colon.
        let host_port_benign = core.rsplit_once(':').is_some_and(|(host, port)| {
            !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
                && (!secret_word(host) || host.contains('.'))
                && !glued_secret_key(host)
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']'))
        });
        let colon_shape = core.split_once(':').is_some_and(|(k, v)| {
            !k.is_empty()
                && !k.contains(['/', '\\'])
                && !v.starts_with("//")
                && !v.starts_with('\\')
                && !host_port_benign
        });
        if core
            .split(['=', '?', '&', ':'])
            .next()
            .is_some_and(|k| k.chars().any(|c| c.is_ascii_alphanumeric()))
            && (core.contains(['=', '?', '&']) || colon_shape)
            && crabby_redact::contains_secret(core)
        {
            // A marker-valued credential assignment
            // (`token=<redacted>` in a query) carries
            // no live material, but the foundation
            // still calls the token secret and the
            // neighbours behind it get eaten. Scrub
            // marker assignment items to a benign
            // item and re-judge: only a secret that
            // survives scrubbing refuses protection.
            let mut scrubbed = String::with_capacity(core.len());
            let mut rest = core;
            let mut scrubbed_any = false;
            while let Some(pos) = rest
                .find("=<redacted>")
                .or_else(|| rest.find("=[redacted]"))
                .or_else(|| rest.find("=zxqplaceholderqxz"))
            {
                let start = rest[..pos]
                    .rfind(['&', ';', '#', '?', '/', '\\'])
                    .map_or(0, |i| i + 1);
                let after_marker = pos
                    + if rest[pos..].starts_with("=zxqplaceholderqxz") {
                        18
                    } else {
                        11
                    };
                let end = rest[after_marker..]
                    .find(['&', ';', '#', '?', '/', '\\'])
                    .map_or(rest.len(), |i| after_marker + i);
                scrubbed.push_str(&rest[..start]);
                scrubbed.push_str("x=1");
                rest = &rest[end..];
                scrubbed_any = true;
            }
            scrubbed.push_str(rest);
            if !scrubbed_any || crabby_redact::contains_secret(&scrubbed) {
                return false;
            }
        }
        // Percent-encoded assignments, including a second one
        // behind a comma/semicolon separator, and the colon /
        // slash separator forms (`mysid%3Ahunter2`,
        // `mysid%2Fhunter2`): `%3D` was judged, `%3A` staged
        // verbatim to a foundation with no glued suffix rule.
        let core_lower = core.to_ascii_lowercase();
        if [
            "%3d", "%3a", "%2f", "%5c", "%252f", "%253a", "%253d", "%255c",
        ]
        .iter()
        .any(|sep| core_lower.contains(sep))
        {
            // Decode twice: double-encoded separators
            // (`mysid%252Fhunter2`) judge as slash forms.
            let dec = decode_percent_rounds(core, 2);
            // Judge the decoded form segment by segment:
            // assignment/colon keys inside a segment, and
            // slash-joined key + value segment pairs (the
            // decoded `%2F` form). Benign encoded neighbours
            // (`a%3Ab`, `theme%2Fdark`) judge clean.
            let segs: Vec<&str> = dec
                .split(['/', '\\', '?', '#', '&', ';', ',', '|'])
                .collect();
            for (idx, seg) in segs.iter().enumerate() {
                if let Some(pos) = seg.find(['=', ':']) {
                    let key = &seg[..pos];
                    if secret_word(key) || slash_secret_key(key) || separated_credential_key(key) {
                        return false;
                    }
                }
                if (slash_secret_key(seg) || separated_credential_key(seg))
                    && segs[idx + 1..]
                        .iter()
                        .find(|next| !next.is_empty())
                        .is_some_and(|next| next.chars().any(|c| c.is_ascii_alphanumeric()))
                {
                    return false;
                }
            }
            if crabby_redact::contains_secret(&dec) {
                return false;
            }
        }
        if core.contains("://") {
            // URL without userinfo is benign; with userinfo handled below.
            let after = core.split("://").nth(1).unwrap_or("");
            if after.split(['/', '\\']).next().unwrap_or("").contains('@')
                || core.to_ascii_lowercase().contains("user%3a")
            {
                return false;
            }
            // Assignment keys anywhere in the URL judged
            // against the full secret set: query, fragment
            // (`#mysid=...`) and path (`/mysid=...`) alike --
            // protecting the whole URL on query-only
            // judgement leaked the other two verbatim.
            for pair in core.split(['&', ';', '#', '?', '/', '\\']) {
                if let Some((k, v)) = pair.split_once('=') {
                    // A credential assignment whose
                    // value is already a marker carries
                    // no live material: protecting the
                    // URL keeps its benign query
                    // neighbours (`theme=dark` behind
                    // `token=<redacted>`) standing,
                    // where refusing protection let the
                    // foundation eat them.
                    if matches!(v, "[redacted]" | "<redacted>")
                        || v.starts_with("zxqplaceholderqxz")
                    {
                        continue;
                    }
                    if secret_word(k)
                        || glued_secret_key(k)
                        || segment_credential_key(k)
                        || separated_credential_key(k)
                    {
                        return false;
                    }
                }
            }
            // Slash-joined key + value in the path/fragment
            // (`https://host/mysid/hunter2`): assignment-only
            // judgement placeholder-protected the whole URL
            // verbatim. Judge segment pairs past the
            // authority; benign paths (`/theme/dark`) survive.
            let rest = after
                .find(['/', '\\', '?', '#'])
                .map_or("", |pos| &after[pos..]);
            let segs: Vec<&str> = rest
                .split(['/', '\\', '?', '#', '&', ';', ',', '|'])
                .collect();
            for (idx, seg) in segs.iter().enumerate() {
                // A marker-valued assignment segment
                // carries no live material, as above.
                if seg.split_once('=').is_some_and(|(_, v)| {
                    matches!(v, "[redacted]" | "<redacted>") || v.starts_with("zxqplaceholderqxz")
                }) {
                    continue;
                }
                if (slash_secret_key(seg) || separated_credential_key(seg))
                    && segs[idx + 1..]
                        .iter()
                        .find(|next| !next.is_empty())
                        .is_some_and(|next| next.chars().any(|c| c.is_ascii_alphanumeric()))
                {
                    return false;
                }
            }
            return true;
        }
        if matches!(
            core.to_ascii_lowercase().as_str(),
            "bearer" | "basic" | "digest"
        ) {
            return true;
        }
        if core.chars().all(|c| c.is_ascii_digit()) {
            return true;
        }
        if core.starts_with("--")
            && !core.contains('=')
            && !secret_word(core)
            && !glued_secret_key(core)
        {
            return true;
        }
        if core.starts_with("stream:") || core.starts_with("datagram:") {
            return true;
        }
        if let Some((host, port)) = core.rsplit_once(':') {
            if !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
                && (!secret_word(host) || host.contains('.'))
                && !glued_secret_key(host)
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']'))
            {
                return true;
            }
        }
        if (core.contains('/') || core.contains('\\')) && !core.contains('@') && !core.contains('=')
        {
            // Host/unit-shaped authority stands even when
            // a label is a credential word
            // (`password.example.com/guide`,
            // `token.example.org/guide`): the dotted
            // guard calls it a host, and no slash pair
            // behind it judges. A value-label authority
            // (`password.data/guide`) is not host-shaped
            // and still judges via the slash pair.
            let authority = core.split(['/', '\\']).next().unwrap_or(core);
            let final_label = authority
                .rsplit('.')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let host_shaped = authority.contains('.')
                && !separated_credential_key(authority)
                && ((final_label.len() == 2
                    && final_label.chars().all(|c| c.is_ascii_alphabetic()))
                    || matches!(
                        final_label.as_str(),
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
                    ));
            return (host_shaped || !secret_word(core))
                && !glued_secret_key(core)
                && !slash_pair_secret(core);
        }
        if let Some((k, _)) = core.split_once('=') {
            let k = k.trim_start_matches('-');
            // percent-decode key for judgement
            let dec = decode_percent_rounds(k, 2);
            return !dec.is_empty()
                && !secret_word(&dec)
                && !glued_secret_key(&dec)
                && !segment_credential_key(&dec)
                && !separated_credential_key(&dec)
                && !slash_pair_secret(core)
                && dec
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        }
        {
            let lower = core.to_ascii_lowercase();
            if let Some(pos) = [
                "%3d", "%3a", "%2f", "%5c", "%252f", "%253a", "%253d", "%255c",
            ]
            .iter()
            .filter_map(|sep| lower.find(sep))
            .min()
            {
                let key = &core[..pos];
                let key = key
                    .rsplit(['?', '/', '\\', '#', '&', ';', ',', '|'])
                    .next()
                    .unwrap_or(key);
                if !secret_word(key) && !slash_secret_key(key) && !separated_credential_key(key) {
                    return true;
                }
            }
        }
        if core.ends_with(".service")
            || core.ends_with(".socket")
            || core.ends_with(".timer")
            || core.ends_with(".target")
            || core.ends_with(".path")
            || core.ends_with(".mount")
        {
            return core
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'));
        }
        false
    };
    // Tokenise keeping separators.
    let mut staged = String::with_capacity(exec.len());
    let mut rest = exec;
    let mut prev_token = String::new();
    let mut pending_flag: Option<String> = None;
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        if ws_len > 0 {
            staged.push_str(&rest[..ws_len]);
            rest = &rest[ws_len..];
            continue;
        }
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        // -vp / -p style: next arg is the password.
        let tok = &rest[..end];
        rest = &rest[end..];
        if prev_token == "-p"
            || (prev_token.starts_with('-')
                && !prev_token.starts_with("--")
                && prev_token.len() > 1
                && prev_token.ends_with('p')
                && prev_token[1..].chars().all(|c| c.is_ascii_alphabetic()))
        {
            staged.push_str("[redacted]");
            prev_token = tok.to_string();
            continue;
        }
        // URL userinfo: keep scheme + host.
        if let Some(scheme_end) = tok.find("://") {
            let after = &tok[scheme_end + 3..];
            let authority = after.split('/').next().unwrap_or("");
            if authority.contains('@') {
                let host = authority.rsplit('@').next().unwrap_or("");
                let tail = &after[authority.len()..];
                let kept = format!("{}://[redacted]@{}{}", &tok[..scheme_end], host, tail);
                // tail may carry query secrets: only protect authority part
                let ph = protect(
                    &format!("{}://[redacted]@{}", &tok[..scheme_end], host),
                    &mut protected,
                );
                staged.push_str(&ph);
                staged.push_str(tail);
                let _ = kept;
                prev_token = tok.to_string();
                continue;
            }
        }
        // Separator-then-space assignment across tokens
        // (`password2fa; =<v>`, `password; <v>`): the
        // previous token is a credential key trailing a
        // separator, so this token is its value (or the
        // assignment itself, preserved below).
        let prev_sep_key = prev_token
            .chars()
            .next_back()
            .is_some_and(|c| !c.is_ascii_alphanumeric())
            && separated_credential_key(
                prev_token
                    .trim_start_matches('-')
                    .trim_end_matches(|c: char| !c.is_alphanumeric()),
            );
        if !tok.is_empty()
            && tok.chars().all(|c| matches!(c, '=' | ':' | '>'))
            && tok.contains(['=', ':'])
            && (secret_word(&prev_token) || glued_secret_key(&prev_token) || prev_sep_key)
        {
            staged.push_str(tok);
            prev_token = format!("{prev_token}{tok}");
            continue;
        }
        // Planted marker behind an exact slash / percent /
        // backslash key (`sid/[redacted] hunter2`,
        // `api%3A[redacted] hunter2`): the marker is not
        // proof of redaction, so the follower is the value.
        // A benign flag behind the marker is a new
        // argument, not the planted value
        // (`--password=[redacted] --port 8080` on a
        // re-redaction pass): only a value-shaped
        // follower is eaten.
        let prev_planted_cred =
            !(tok.starts_with('-') && benign(tok)) && prev_token.contains("[redacted]") && {
                let prefix = prev_token.split("[redacted]").next().unwrap_or("");
                let lower = prefix.to_ascii_lowercase();
                (prefix.contains(['=', ':', '/', '\\'])
                    || ["%3a", "%2f", "%5c", "%252f", "%253a", "%255c"]
                        .iter()
                        .any(|sep| lower.contains(sep)))
                    && (slash_secret_key(prefix) || secret_word(prefix))
            };
        if prev_planted_cred
            || (prev_token.starts_with('-')
                && (secret_word(&prev_token) || glued_secret_key(&prev_token))
                && !prev_token.contains('=')
                && !matches!(
                    prev_token.as_str(),
                    "--user" | "-u" | "--username" | "--proxy-user"
                ))
            || prev_token.to_ascii_lowercase().contains("header=")
            || prev_token.to_ascii_lowercase().contains("auth=")
            || prev_token.to_ascii_lowercase().ends_with("bearer")
            || (secret_word(&prev_token) && prev_token.ends_with('\\'))
            || matches!(
                prev_token.to_ascii_lowercase().as_str(),
                "bearer"
                    | "basic"
                    | "token"
                    | "password"
                    | "passwd"
                    | "passphrase"
                    | "secret"
                    | "sid"
                    | "csrf"
                    | "xsrf"
                    | "code"
                    | "pass"
                    | "pwd"
                    | "pin"
                    | "otp"
                    | "totp"
                    | "phpsessid"
                    | "jsessionid"
                    | "backupcode"
                    | "pw"
                    | "jwt"
                    | "sig"
                    | "mfa"
                    | "cert"
                    | "password:"
                    | "token:"
                    | "secret:"
            )
            || (glued_secret_key(&prev_token) && !prev_token.contains('='))
            // Compound separated key (`monkey_data`,
            // `magicdata`, `seed_phrase`, `token1x`,
            // `loginé`, padded mega-label) redacts the
            // spaced value like the other sinks. A lone
            // credential noun in prose (`authentication
            // required`) is not a spaced key here; the
            // exact-key list and scheme handling above
            // judge the lone keys that are.
            || {
                let key = prev_token
                    .trim_start_matches('-')
                    .trim_end_matches(|c: char| !c.is_alphanumeric());
                // An assignment token already carries
                // its value (`--password=<v> --port
                // 8080`): the next token is a new
                // argument, not this key's spaced
                // value, however the whole assignment
                // judges as a separated key.
                !key.contains(['=', ':'])
                    && separated_credential_key(key)
                    && (foundation_head_tailed(key)
                        || !segment_credential_key(key)
                        || key.contains(['_', '-', '.'])
                        || key.chars().any(|c| c.is_ascii_digit() || !c.is_ascii())
                        || key
                            .chars()
                            .zip(key.chars().skip(1))
                            .any(|(a, b)| a.is_ascii_lowercase() && b.is_ascii_uppercase()))
            }
            || prev_sep_key
            || ((secret_word(&prev_token) || glued_secret_key(&prev_token))
                && (prev_token.ends_with(['=', ':']) || prev_token.ends_with("=>")))
        {
            staged.push_str("[redacted]");
        } else if benign(tok) {
            // A benign flag keeps its flag shape in
            // the staged text: placeholder-protecting
            // it whole (`--port` as an ordinary word)
            // lets the foundation eat it as the
            // passphrase tail of a preceding exact
            // assignment (`--password=<v> --port
            // 8080`), while the flag boundary itself
            // is what stops that consumption. The
            // assignment value stays protected.
            if tok.starts_with('-')
                && tok[1..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '-')
            {
                if let Some((flag, value)) = tok.split_once('=') {
                    staged.push_str(flag);
                    staged.push('=');
                    let ph = protect(value, &mut protected);
                    staged.push_str(&ph);
                } else {
                    staged.push_str(tok);
                }
            } else {
                let ph = protect(tok, &mut protected);
                staged.push_str(&ph);
            }
        } else {
            // homoglyph-fold key part for judgement
            let folded: String = tok
                .chars()
                .map(|c| match c {
                    '\u{03b6}' | '\u{0396}' => 'z',
                    '\u{0430}' | '\u{03b1}' => 'a',
                    '\u{0435}' | '\u{03b5}' => 'e',
                    '\u{043e}' | '\u{03bf}' => 'o',
                    '\u{0440}' => 'p',
                    '\u{0441}' => 'c',
                    '\u{0445}' => 'x',
                    '\u{0456}' | '\u{03b9}' => 'i',
                    '\u{043a}' => 'k',
                    '\u{043c}' => 'm',
                    '\u{043d}' => 'h',
                    '\u{0442}' => 't',
                    '\u{0443}' => 'y',
                    '\u{0455}' => 's',
                    c => c,
                })
                .collect();
            let folded = if folded.contains('@') {
                folded.replace("%3A", ":").replace("%3a", ":")
            } else {
                folded
            };
            let folded = if folded.to_ascii_lowercase().contains("header=") {
                let pos = folded.to_ascii_lowercase().find("header=").unwrap();
                format!("{}header=[redacted]", &folded[..pos])
            } else if folded.to_ascii_lowercase().starts_with("--user=") && folded.contains(':') {
                let (a, _) = folded.split_once(':').unwrap();
                format!("{a}:[redacted]")
            } else {
                folded
            };
            let folded =
                if folded.starts_with("-p") && folded.len() > 2 && !folded.starts_with("--") {
                    "-p[redacted]".to_string()
                } else {
                    folded
                };
            let folded = folded
                .replace("jwt=", "token=")
                .replace("pwd=", "password=")
                .replace("pw=", "password=")
                .replace("--header=", "--header ")
                .replace("header=", "header ");
            let folded = if folded.contains('?') && folded.contains('&') {
                folded
                    .split('&')
                    .map(|part| {
                        if let Some((k, _)) = part.split_once('=') {
                            let key = k.rsplit(['?', '/']).next().unwrap_or(k);
                            if secret_word(key)
                                || glued_secret_key(key)
                                || separated_credential_key(key)
                            {
                                format!("{k}=[redacted]")
                            } else {
                                part.to_string()
                            }
                        } else {
                            part.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("&")
            } else {
                folded
            };
            // Benign query assignment neighbours
            // (`&y=2&theme=dark` behind a credential
            // item) placeholder-protect whole: staged
            // plain, the foundation eats the last
            // benign value as the credential phrase
            // tail. A credential-key item or a
            // credential-shaped value is not protected
            // and judges below.
            let folded = if folded.contains('&') {
                let mut parts = folded.split('&');
                let first = parts.next().unwrap_or("").to_string();
                let mut out = first;
                for part in parts {
                    out.push('&');
                    let benign_item = part.split_once('=').is_some_and(|(k, v)| {
                        !k.is_empty()
                            && k.chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                            && !secret_word(k)
                            && !glued_secret_key(k)
                            && !segment_credential_key(k)
                            && !separated_credential_key(k)
                            && !v.is_empty()
                            && v.chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                            && !segment_credential_key(v)
                            && !separated_credential_key(v)
                    });
                    if benign_item {
                        out.push_str(&protect(part, &mut protected));
                    } else {
                        out.push_str(part);
                    }
                }
                out
            } else {
                folded
            };
            // Glued-compound assignment (`mysid=`, `dbpass=`,
            // `appcode=`, query/percent/colon forms), exact-key
            // `=` assignment (see the fusion note below), and
            // the slash / percent-separator forms
            // (`mysid/hunter2`, `mysid%3Ahunter2`,
            // `mysid%2Fhunter2`, exact keys included there):
            // repair the value here. Only the repaired segment
            // is placeholder-protected; surrounding segments
            // stay staged for the foundation to judge, so a
            // second credential in the same token cannot
            // ride through inside the protected segment.
            let glued_pieces = {
                let marked_seps = long_key_marked_seps(&folded);
                let mut pieces = String::new();
                let mut plain_start = 0usize;
                let mut scan = 0usize;
                let mut any = false;
                // Single forward pass for the next separator:
                // re-searching all three patterns from `scan`
                // each iteration rescanned to end-of-token for
                // absent patterns (`x:` + `a=` x8000 was
                // O(N^2) in token length).
                let bytes = folded.as_bytes();
                while scan < folded.len() {
                    // (position, length, kind): literal
                    // `=`/`:`/`/`/`\`, percent separator kind
                    // `d`/`a`/`f`/`c` for `%3D`/`%3A`/`%2F`/
                    // `%5C`, and the double-encoded forms
                    // (`%252F` etc., length 5, same kinds).
                    let mut best: Option<(usize, usize, u8)> = None;
                    let mut i = scan;
                    while i < bytes.len() {
                        match bytes[i] {
                            b'=' | b':' | b'/' | b'\\' | b'.' | b'@' => {
                                best = Some((i, 1, bytes[i]));
                                break;
                            }
                            b'%' if i + 2 < bytes.len()
                                && ((bytes[i + 1] == b'3'
                                    && matches!(bytes[i + 2], b'd' | b'D' | b'a' | b'A'))
                                    || (bytes[i + 1] == b'2'
                                        && matches!(bytes[i + 2], b'f' | b'F'))
                                    || (bytes[i + 1] == b'5'
                                        && matches!(bytes[i + 2], b'c' | b'C'))) =>
                            {
                                best = Some((i, 3, bytes[i + 2].to_ascii_lowercase()));
                                break;
                            }
                            b'%' if i + 4 < bytes.len()
                                && bytes[i + 1] == b'2'
                                && bytes[i + 2] == b'5'
                                && ((bytes[i + 3] == b'2'
                                    && matches!(bytes[i + 4], b'f' | b'F'))
                                    || (bytes[i + 3] == b'3'
                                        && matches!(bytes[i + 4], b'd' | b'D' | b'a' | b'A'))
                                    || (bytes[i + 3] == b'5'
                                        && matches!(bytes[i + 4], b'c' | b'C'))) =>
                            {
                                best = Some((i, 5, bytes[i + 4].to_ascii_lowercase()));
                                break;
                            }
                            _ => i += 1,
                        }
                    }
                    let Some((sep_pos, sep_len, sep_kind)) = best else {
                        break;
                    };
                    // Bounded key window: judging the whole
                    // growing prefix per separator rescanned
                    // it (`a%3D` x4000 was O(N^2)); the key
                    // segment tail decides, and 160 bytes
                    // covers double-encoded exact keys and
                    // glued suffixes with room.
                    let mut window_start = sep_pos.saturating_sub(160).max(plain_start);
                    while window_start < sep_pos && !folded.is_char_boundary(window_start) {
                        window_start += 1;
                    }
                    let prefix = &folded[window_start..sep_pos];
                    // Separator-then-space before the
                    // assignment (`password2fa; =<v>`) is
                    // still the same key.
                    let trimmed = prefix
                        .trim_end()
                        .trim_end_matches([';', ',', '|', '&'])
                        .trim_end();
                    let key_seg = trimmed
                        .rsplit(|c: char| {
                            matches!(
                                c,
                                '?' | '&'
                                    | '#'
                                    | ';'
                                    | ','
                                    | '|'
                                    | '/'
                                    | '\\'
                                    // Bracket/angle/quote joiners
                                    // stay in the key segment
                                    // (`password[value]=`,
                                    // `password<value>=`): splitting
                                    // there judged only the qualifier
                                    // label and stranded the value.
                                    | '='
                                    | ':'
                            )
                        })
                        .next()
                        .unwrap_or(trimmed);
                    // Literal `:` / slash: glued plus the
                    // segment judgement, dotted hosts guarded but dotted
                    // pair/all-credential config keys judged
                    // (`seed.phrase:`; `api.example.com/v1`,
                    // `code.service:8080` stand, mirroring
                    // `contains_secret`):
                    // segment keys (`seed_phrase:`,
                    // `magic_link/`) leaked here while the
                    // persist gate judged them. Literal `=`:
                    // glued plus exact keys. The foundation alone strands an
                    // exact-key `=` value when a following
                    // credential phrase fuses into its key
                    // phrase (`--api_key=VALUE --private-key
                    // VALUE2` parses on the fused private-key
                    // tail; Digest `response="VALUE",
                    // nonce="VALUE2"` on the fused nonce tail
                    // via the extra key), leaving VALUE standing
                    // as key material. Repairing the segment
                    // here placeholder-protects it before that
                    // parse. Slash / percent separators: exact
                    // keys too, nothing else judges them.
                    let glued_key = glued_secret_key(key_seg);
                    let exact_assignment = sep_kind == b'=' && exact_secret_key(key_seg);
                    // A compound key behind a joiner
                    // (`secretary,data/hunter`,
                    // `secretary|data/hunter`) judges as
                    // the compound, not only its last
                    // segment (`data` alone stands).
                    let joiner_compound = {
                        let before_key = &trimmed[..trimmed.len() - key_seg.len()];
                        let before_joiner = before_key.trim_end_matches(|c: char| {
                            matches!(
                                c,
                                '?' | '&' | '#' | ';' | ',' | '|' | '/' | '\\' | '=' | ':'
                            )
                        });
                        let prev_seg = before_joiner
                            .rsplit(|c: char| {
                                matches!(
                                    c,
                                    '?' | '&' | '#' | ';' | ',' | '|' | '/' | '\\' | '=' | ':'
                                )
                            })
                            .next()
                            .unwrap_or("");
                        !prev_seg.is_empty()
                            && separated_credential_key(&format!("{prev_seg}_{key_seg}"))
                    };
                    let segment_key = separated_credential_key(key_seg)
                        || separated_credential_key(trimmed)
                        || joiner_compound;
                    let key_secret = if marked_seps.contains(&sep_pos) {
                        true
                    } else if sep_kind == b'=' {
                        // Segment judgement too: a separator
                        // run before the assignment
                        // (`password2fa; =<v>`,
                        // `password[value]=<v>`) is the same
                        // credential key, and the foundation
                        // has no grammar for it.
                        glued_key || exact_assignment || segment_key
                    } else if sep_kind == b'.' {
                        // Dot assigns like slash only behind
                        // a dotted config key itself
                        // (`password.value.<value>`,
                        // `app.seedphrase.<value>`) or a
                        // numbered/qualifier credential key
                        // (`password2fa.<value>`, matching
                        // devmgr); a single credential
                        // label plus benign host labels
                        // (`api.example.com`, `code.service`,
                        // `password.txt`) stands.
                        // A following TLD/unit label
                        // completes a host/unit identity
                        // (`api.example.com`,
                        // `seed.example.com`), it is not
                        // the assigned value; the dotted
                        // key alone (`api.example`) is
                        // indistinguishable from a value
                        // label (`password.data`), so the
                        // label after the dot decides.
                        let next_label: String = folded[sep_pos + sep_len..]
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric())
                            .collect::<String>()
                            .to_ascii_lowercase();
                        let host_final = (next_label.len() == 2
                            && next_label.chars().all(|c| c.is_ascii_alphabetic()))
                            || matches!(
                                next_label.as_str(),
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
                            );
                        !host_final
                            && ((key_seg.contains('.') && segment_key)
                                || (segment_credential_key(key_seg)
                                    && key_seg.chars().any(|c| c.is_ascii_digit())))
                    } else if sep_kind == b'@' {
                        // A query/fragment `@` behind a
                        // credential assignment already
                        // repaired in this token
                        // (`?a=1&token=<redacted>&y=2@hunter2`)
                        // is a delimiter spelling of the
                        // same value position as `:`/`/`
                        // (`&y=2:hunter2`), not URL
                        // userinfo: staging it plain lets
                        // the foundation read everything
                        // before the `@` as userinfo and
                        // keep the value as its host. An
                        // authority `@` (userinfo, before
                        // any query) and an `@` with no
                        // credential assignment before it
                        // in the token (an email-shaped
                        // query value) stand.
                        any && folded[..sep_pos].contains(['?', '&', '#'])
                    } else if sep_kind == b':' || sep_kind == b'a' {
                        glued_key || segment_key
                    } else {
                        slash_secret_key(key_seg) || segment_key
                    };
                    if !key_secret {
                        scan = sep_pos + sep_len;
                        continue;
                    }
                    let seg_start = trimmed
                        .rfind(['&', ';', ',', '|', '#', '?', '/', '\\'])
                        .map_or(plain_start, |p| window_start + p + 1);
                    let after = &folded[sep_pos + sep_len..];
                    let value_len = if let Some(quote) =
                        after.chars().next().filter(|c| matches!(c, '"' | '\''))
                    {
                        after[1..].find(quote).map_or(after.len(), |end| end + 2)
                    } else {
                        after
                            .find(|c: char| {
                                matches!(c, ',' | ';' | '&' | '|' | ')' | ']' | '}' | '"' | '\'')
                                    || (matches!(sep_kind, b':' | b'a')
                                        && matches!(c, '@' | '/' | '\\' | '?' | '#'))
                                    || (matches!(sep_kind, b'/' | b'\\' | b'f' | b'c' | b'@')
                                        && matches!(c, '/' | '\\' | '?' | '#'))
                            })
                            .unwrap_or(after.len())
                    };
                    // Empty segments behind the separator
                    // (`mysid//hunter2`, `mysid%2F%2Fhunter2`)
                    // must not strand the value past the repair.
                    let mut value_len = value_len;
                    if value_len == 0
                        && matches!(sep_kind, b'/' | b'\\' | b'f' | b'c' | b':' | b'a' | b'@')
                    {
                        let mut total = 0usize;
                        let mut r = after;
                        loop {
                            if let Some(stripped) = r.strip_prefix(['/', '\\']) {
                                total += 1;
                                r = stripped;
                            } else if r.len() >= 3
                                && r.as_bytes()[0] == b'%'
                                && ((r.as_bytes()[1] == b'2'
                                    && matches!(r.as_bytes()[2], b'f' | b'F'))
                                    || (r.as_bytes()[1] == b'5'
                                        && matches!(r.as_bytes()[2], b'c' | b'C')))
                            {
                                total += 3;
                                r = &r[3..];
                            } else if r.len() >= 5
                                && r.as_bytes()[0] == b'%'
                                && r.as_bytes()[1] == b'2'
                                && r.as_bytes()[2] == b'5'
                                && ((r.as_bytes()[3] == b'2'
                                    && matches!(r.as_bytes()[4], b'f' | b'F'))
                                    || (r.as_bytes()[3] == b'5'
                                        && matches!(r.as_bytes()[4], b'c' | b'C')))
                            {
                                total += 5;
                                r = &r[5..];
                            } else {
                                break;
                            }
                        }
                        value_len = total
                            + r.find(|c: char| {
                                matches!(
                                    c,
                                    ',' | ';'
                                        | '&'
                                        | '|'
                                        | ')'
                                        | ']'
                                        | '}'
                                        | '"'
                                        | '\''
                                        | '/'
                                        | '\\'
                                        | '?'
                                        | '#'
                                        | '@'
                                )
                            })
                            .unwrap_or(r.len());
                    }
                    // Scheme-word value behind a colon/slash
                    // key (`Authorization:Token hunter2`):
                    // repairing `Token` as the value strands
                    // the real credential in the next token;
                    // leave the segment staged so the
                    // foundation consumes scheme + value.
                    if matches!(sep_kind, b':' | b'a' | b'/' | b'\\' | b'f' | b'c' | b'@')
                        && matches!(
                            after[..value_len].to_ascii_lowercase().as_str(),
                            "bearer"
                                | "basic"
                                | "token"
                                | "digest"
                                | "negotiate"
                                | "ntlm"
                                | "oauth"
                        )
                    {
                        scan = sep_pos + sep_len;
                        continue;
                    }
                    // An exact-key `=` with no in-token value
                    // (`password=` + next token, `password:=`)
                    // keeps the existing next-token handling;
                    // repairing it here would double the marker.
                    if !glued_key
                        && !after[..value_len]
                            .chars()
                            .any(|c| c.is_ascii_alphanumeric())
                    {
                        scan = sep_pos + sep_len;
                        continue;
                    }
                    pieces.push_str(&folded[plain_start..seg_start]);
                    let repaired_seg =
                        format!("{}[redacted]", &folded[seg_start..sep_pos + sep_len]);
                    if exact_assignment
                        && !glued_key
                        && !folded[seg_start..sep_pos].contains('=')
                        && !folded[..seg_start].contains('?')
                        // A flag next is not a passphrase
                        // tail, benign or credential:
                        // staging the key for the
                        // foundation would let its tail
                        // consumption eat the flag and
                        // what follows it
                        // (`--password=<v> --token <v>
                        // --port 8080`), so the repaired
                        // segment is protected whole
                        // there and the next flag judges
                        // in its own token pass.
                        && !rest.split_whitespace().next().is_some_and(|next| {
                            next.starts_with('-')
                                && next[1..]
                                    .starts_with(|c: char| c.is_ascii_alphabetic() || c == '-')
                        })
                    {
                        // Stage `key=<placeholder>` (the
                        // placeholder restores to `[redacted]`):
                        // the foundation must still see the
                        // credential key with a value in place so
                        // its passphrase / list-tail consumption
                        // eats a following tail (`--password=
                        // "VALUE tail"`, `--password=VALUE;tail`)
                        // and its benign-tail handling matches
                        // the unrepaired parse, while the real
                        // value is already gone so phrase fusion
                        // can no longer strand it. A nested
                        // segment (`--env=PASSWORD=VALUE`) is
                        // placeholder-protected whole below: the
                        // foundation would otherwise eat the
                        // outer assignment with the inner key,
                        // as is a query segment (`?a=1&token=
                        // VALUE&y=2`): staging the key there
                        // lets the foundation eat the whole URL
                        // with the query credential.
                        pieces.push_str(&folded[seg_start..sep_pos + sep_len]);
                        pieces.push_str(&protect("[redacted]", &mut protected));
                    } else {
                        pieces.push_str(&protect(&repaired_seg, &mut protected));
                    }
                    any = true;
                    plain_start = sep_pos + sep_len + value_len;
                    scan = plain_start;
                }
                if any {
                    pieces.push_str(&folded[plain_start..]);
                    Some(pieces)
                } else {
                    None
                }
            };
            if let Some(pieces) = glued_pieces {
                staged.push_str(&pieces);
            } else if folded.contains('=')
                && folded
                    .split_once('=')
                    .is_some_and(|(k, _)| k.chars().any(|c| !c.is_ascii()))
            {
                // Hostile/non-ASCII assignment key: fail closed.
                let pos = folded.find('=').unwrap();
                let ph = protect(&format!("{}=[redacted]", &folded[..pos]), &mut protected);
                staged.push_str(&ph);
            } else if folded.to_ascii_lowercase().contains("=password=")
                || folded.to_ascii_lowercase().contains("=token=")
                || folded.to_ascii_lowercase().contains("=secret=")
            {
                let pos = folded.rfind('=').unwrap();
                let ph = protect(&format!("{}=[redacted]", &folded[..pos]), &mut protected);
                staged.push_str(&ph);
            } else if folded.contains('?') && folded.contains("[redacted]") {
                let ph = protect(&folded, &mut protected);
                staged.push_str(&ph);
            } else if matches!(prev_token.as_str(), "--user" | "-u") && folded.contains(':') {
                let (a, _) = folded.split_once(':').unwrap();
                let ph = protect(&format!("{a}:[redacted]"), &mut protected);
                staged.push_str(&ph);
            } else {
                staged.push_str(&folded);
            }
        }
        prev_token = tok.to_string();
    }
    if let Some(flag) = pending_flag.take() {
        staged.push_str(&flag);
    }
    let redacted = crabby_redact::Redactor::with_extra_keys(&[
        // Extra keys under 4 chars are dropped by the
        // foundation; short keys rely on its built-ins
        // plus local secret_word judgement.
        "nonce",
        "opaque",
        "pincode",
        "totp",
        "private",
        "jwt",
        "csrf",
        "xsrf",
        "code",
        "pass",
        "refresh",
        "phpsessid",
        "backupcode",
    ])
    .redact(&staged);
    // Restore placeholders in one pass over the output:
    // replacing per protected token rescanned the whole
    // output each time (O(protected x output)). The suffix
    // is the little-endian base-26 index encoding from
    // `protect`; only a canonical encoding of an in-range
    // index is restored, longest first so a placeholder
    // glued to following letters still resolves, and the
    // suffix examined is bounded by the widest encoding.
    let encode_suffix = |mut n: usize| {
        let mut suffix = String::new();
        loop {
            suffix.push((b'a' + (n % 26) as u8) as char);
            n /= 26;
            if n == 0 {
                break;
            }
        }
        suffix
    };
    let mut out = String::with_capacity(redacted.len());
    if protected.is_empty() {
        out = redacted;
    } else {
        let needle = format!("example{ph_base}");
        let max_suffix = encode_suffix(protected.len() - 1).len();
        let mut rest = redacted.as_str();
        while let Some(pos) = rest.find(&needle) {
            out.push_str(&rest[..pos]);
            let after = &rest[pos + needle.len()..];
            let suffix_len = after
                .bytes()
                .take(max_suffix)
                .take_while(|b| b.is_ascii_lowercase())
                .count();
            let mut matched = None;
            for len in (1..=suffix_len).rev() {
                let cand = &after[..len];
                let mut idx = 0usize;
                let mut place = 1usize;
                for b in cand.bytes() {
                    idx += (b - b'a') as usize * place;
                    place *= 26;
                }
                if idx < protected.len() && encode_suffix(idx) == cand {
                    matched = Some((len, idx));
                    break;
                }
            }
            match matched {
                Some((len, idx)) => {
                    out.push_str(&protected[idx]);
                    rest = &after[len..];
                }
                None => {
                    out.push_str(&needle);
                    rest = after;
                }
            }
        }
        out.push_str(rest);
    }
    let mut out = out
        .replace("[redacted]]", "[redacted]")
        .replace("<redacted>", "[redacted]");
    // Restore benign flag values / scheme words the foundation
    // consumed as credential values.
    let orig: Vec<&str> = exec.split_whitespace().collect();
    for pair in orig.windows(2) {
        let (flag, val) = (pair[0], pair[1]);
        let innocent = ((flag.starts_with('-')
            && !secret_word(flag)
            && !glued_secret_key(flag)
            && !separated_credential_key(flag.trim_start_matches('-'))
            && !(flag.starts_with('-') && !flag.starts_with("--") && flag.ends_with('p')))
            || matches!(flag, "--user" | "-u" | "--username" | "--proxy-user"))
            && !crabby_redact::contains_secret(&format!("{flag}={val}"))
            && !crabby_redact::contains_secret(&format!("{flag} {val}"));
        if innocent
            && val
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            out = out.replace(&format!("{flag} [redacted]"), &format!("{flag} {val}"));
            if out.trim_end().ends_with("[redacted]") && orig.last() == Some(&val) {
                let pos = out.rfind("[redacted]").unwrap();
                out = format!("{}{flag} {val}", &out[..pos]);
            }
        }
    }
    if exec.contains("Bearer") {
        out = out.replace(
            "Authorization: [redacted]",
            "Authorization: Bearer [redacted]",
        );
    }
    out.chars().take(cap).collect()
}

fn strip_exec_prefixes(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    let mut seen = [false; 5]; // - : + @ !
    let mut i = 0;
    while i < bytes.len() {
        let slot = match bytes[i] {
            b'-' => 0,
            b':' => 1,
            b'+' => 2,
            b'@' => 3,
            b'!' => 4,
            _ => break,
        };
        if seen[slot] {
            return None;
        }
        seen[slot] = true;
        i += 1;
        if slot == 4 && bytes.get(i) == Some(&b'!') {
            i += 1; // !! is one category, a third ! is refused above
        }
    }
    if seen[2] && seen[4] {
        return None;
    }
    Some(&value[i..])
}

/// Full systemd boolean set (parse_boolean): 1/yes/y/true/t/on and
/// 0/no/n/false/f/off, case-insensitive. Missing on/off/y/n/t/f
/// left the previous verdict standing for a real assignment.
fn systemd_bool(value: &str) -> Option<bool> {
    if value.len() > 5 {
        return None;
    }
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => Some(true),
        "0" | "no" | "n" | "false" | "f" | "off" => Some(false),
        _ => None,
    }
}

/// Identity/config value judged whole: a format/control char,
/// non-ASCII whitespace (NBSP and friends are not systemd
/// separators), whitespace in a single-token field, or a value
/// over the cap refuses the value instead of sanitizing or
/// truncating it into a different clean identity — `Type=
/// oneshot\u{200b}` must not mint `oneshot`, and a 65-char
/// `User=` must not truncate into a 64-char user.
fn clean_identity(value: &str, cap: usize, allow_space: bool) -> Option<String> {
    // Bounded count first (short-circuit): counting a
    // hostile megabyte value whole to learn it exceeds the
    // cap, then scanning it again, is wasted work.
    if value.chars().take(cap + 1).count() > cap
        || value.chars().any(|c| {
            c.is_control()
                || crate::bundle::is_format_char(c)
                || (c.is_whitespace() && !(allow_space && c == ' '))
        })
    {
        return None;
    }
    Some(value.to_string())
}

/// `User=` judged whole: a plain user name or numeric uid.
/// Path/flag-shaped or punctuated values refuse (empty) rather
/// than being carried as a plausible identity.
fn clean_user(value: &str) -> Option<String> {
    let v = clean_identity(value, 64, false)?;
    if v.is_empty() {
        return Some(v);
    }
    let ok = v
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
        && !v.contains("..")
        // A purely numeric User= is a uid: past uid_t range (or
        // the 4294967295 invalid sentinel) systemd refuses it,
        // so it must not stand as a plausible identity.
        && (!v.bytes().all(|b| b.is_ascii_digit())
            || v.parse::<u64>().is_ok_and(|uid| uid < 4_294_967_295));
    ok.then_some(v)
}

/// Triggered unit (`Service=`/`Unit=`) normalised and validated:
/// a bare stem gains `.service` (systemd's suffix completion),
/// an explicit non-service kind, a bare template, or a
/// colon/backslash name refuses. Instances are fine.
fn normalize_triggered_unit(value: &str) -> Option<String> {
    if value.len() > 255 || value.contains(':') || value.contains('\\') {
        return None;
    }
    const KINDS: [&str; 10] = [
        ".socket",
        ".timer",
        ".path",
        ".mount",
        ".automount",
        ".target",
        ".slice",
        ".scope",
        ".device",
        ".swap",
    ];
    if KINDS.iter().any(|k| value.ends_with(k)) {
        return None;
    }
    let candidate = if value.ends_with(".service") {
        value.to_string()
    } else if value.contains('.') {
        // `foo.bar` is an unknown dotted suffix, not a bare
        // stem: completing it minted `foo.bar.service`, a
        // different unit than the socket/timer triggers.
        // (Instance stems contain '@', never a bare dot.)
        return None;
    } else {
        format!("{value}.service")
    };
    let name = crate::units::parse_unit_name(&candidate).ok()?;
    if name.kind != crate::units::UnitKind::Service || name.is_template {
        return None;
    }
    Some(candidate)
}

/// Parse one `.service` unit file. Repeated list keys accumulate
/// (systemd semantics); an empty assignment resets the list;
/// `ExecStart=` empty resets, otherwise the last wins for display.
/// Continuation lines (`\` at EOL) and comments are handled.
fn new_unit_file(id: &str, path: &str) -> UnitFile {
    let id_ok = crate::validate_service_id(id).is_ok();
    // Byte-length gate before any char scan: 1024 chars is at
    // most 4096 bytes, so a longer path refuses unscanned.
    let path_ok = path.len() <= 4096
        && path.chars().take(1025).count() <= 1024
        && !path
            .chars()
            .any(|c| c.is_control() || crate::bundle::is_format_char(c));
    UnitFile {
        incomplete: !(id_ok && path_ok),
        // Identity judged whole: an over-long or format-spoofed
        // id/path refuses (empty) instead of truncating or
        // sanitizing into a different unit/file.
        id: if id_ok { id.to_string() } else { String::new() },
        path: if path_ok {
            path.to_string()
        } else {
            String::new()
        },
        ..Default::default()
    }
}

pub fn parse_unit_file(id: &str, path: &str, text: &str) -> UnitFile {
    let mut u = new_unit_file(id, path);
    // Oversized unit text is refused whole: parsing a truncated
    // prefix could keep an ExecStart whose later directives (or
    // reset) were cut off, and mark a refused unit Running.
    if text.len() as u64 > MAX_UNIT_FILE_BYTES {
        u.incomplete = true;
        return u;
    }
    let mut exec = ExecParseState::default();
    parse_unit_text_into(&mut u, text, &mut exec);
    finalize_unit_file(&mut u, &exec);
    u
}

/// ExecStart counting across a base unit and its drop-ins:
/// resets and the multiple-ExecStart rule carry over file
/// boundaries exactly as systemd merges them.
#[derive(Default)]
struct ExecParseState {
    count: usize,
    invalid: bool,
}

fn finalize_unit_file(u: &mut UnitFile, exec: &ExecParseState) {
    // Multiple ExecStart= is invalid unless Type=oneshot; systemd
    // refuses such a unit. Keeping the last one would let proc
    // evidence mark a refused unit Running off the wrong binary.
    if exec.invalid || (exec.count > 1 && u.service_type != "oneshot") {
        u.exec_start.clear();
        u.exec_argv0.clear();
        u.exec_binaries.clear();
        if exec.invalid {
            u.incomplete = true;
        }
    }
    if u.triggered_unit.is_empty() {
        if let Ok(name) = crate::units::parse_unit_name(&u.id.clone()) {
            // A template socket/timer/path triggers the matching
            // instance service, not one same-stem unit: minting
            // `foo@.service` presented a template as the target.
            if !name.is_template
                && matches!(
                    name.kind,
                    crate::units::UnitKind::Socket
                        | crate::units::UnitKind::Timer
                        | crate::units::UnitKind::Path
                )
            {
                u.triggered_unit = format!("{}.service", name.stem);
            }
        }
    }
}

/// Expand the unit-name specifiers this crate can model in an
/// ExecStart binary/argv0 token (`%i`/`%I`/`%p`/`%n`/`%N`/`%%`).
/// Runtime specifiers (`%u`, `%H`, …) return `None`: the binary
/// identity is unproven, never the literal `%u` path.
fn expand_unit_specifiers(token: &str, id: &str) -> Option<String> {
    // Callers keep at most a 512-char binary/argv0 identity;
    // copying a hostile megabyte token whole (only to refuse
    // it on length afterwards) is the allocation to avoid.
    if token.len() > 1024 {
        return None;
    }
    if !token.contains('%') {
        return Some(token.to_string());
    }
    let name = crate::units::parse_unit_name(id).ok()?;
    let instance = name.instance.as_deref().unwrap_or("");
    let mut out = String::with_capacity(token.len().min(1024));
    let mut chars = token.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
        } else {
            match chars.next()? {
                '%' => out.push('%'),
                'i' => out.push_str(instance),
                'I' => out.push_str(&crate::units::unescape_instance(instance)),
                'p' => out.push_str(name.template.as_deref().unwrap_or(&name.stem)),
                'n' => out.push_str(&name.id),
                'N' => out.push_str(&name.stem),
                _ => return None,
            }
        }
        if out.len() > 1024 {
            return None;
        }
    }
    Some(out)
}

fn parse_unit_text_into(u: &mut UnitFile, text: &str, exec: &mut ExecParseState) {
    if text.len() as u64 > MAX_UNIT_FILE_BYTES {
        u.incomplete = true;
        return;
    }
    // CRLF files: `\\\r\n` is a continuation too. Joining only
    // `\\\n` left the next line to be parsed as its own directive
    // (a continuation line naming ExecStart= would inject one).
    // A UTF-8 BOM is not part of the first section header.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut section = String::new();
    // Line cap: Description/ExecStart lines each run the
    // redaction pipeline, so a 256 KiB file of short lines
    // was over a hundred thousand pipeline runs. Past the
    // cap the unit is incomplete, never silently complete.
    let mut lines = joined.lines();
    for raw in lines.by_ref().take(8192) {
        // ASCII trim only: Unicode trim would strip an NBSP
        // glued to a key/section and mint a directive systemd
        // never saw (`\u{a0}ExecStart=…`).
        let line = raw.trim_matches([' ', '\t', '\r']);
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let inner = line
                .strip_prefix('[')
                .and_then(|l| l.strip_suffix(']'))
                .filter(|inner| {
                    !inner.is_empty()
                        && inner
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                });
            match inner {
                Some(inner) => {
                    section = inner.to_string();
                    if section == "Install" {
                        u.has_install = true;
                    }
                }
                None => {
                    // Malformed section header: following
                    // directives must not be parsed under the
                    // previous section as if proven, and the
                    // merged definition is not fully known.
                    section.clear();
                    u.incomplete = true;
                }
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            // A non-comment line with no `=` is invalid unit
            // grammar systemd logs and ignores; silently
            // skipping it presented the unit as fully known.
            u.incomplete = true;
            continue;
        };
        let (key, value) = (
            key.trim_matches([' ', '\t']),
            value.trim_matches([' ', '\t']),
        );
        if matches!(
            section.as_str(),
            "Unit" | "Service" | "Socket" | "Timer" | "Path" | "Install"
        ) && (key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            // `Exec Start=`, `=value`, format-spoofed keys in a
            // modelled section: refused grammar, not a clean
            // unknown directive.
            u.incomplete = true;
            continue;
        }
        let list_slot = match (section.as_str(), key) {
            ("Unit", "Requires") => Some(&mut u.requires),
            ("Unit", "Requisite") => Some(&mut u.requisite),
            ("Unit", "BindsTo") => Some(&mut u.binds_to),
            ("Unit", "Wants") => Some(&mut u.wants),
            ("Unit", "After") => Some(&mut u.after),
            ("Unit", "Before") => Some(&mut u.before),
            ("Unit", "Conflicts") => Some(&mut u.conflicts),
            // RequiredBy is enablement like WantedBy (stronger)
            // but a different link kind (`.requires`): ignoring
            // it labelled an enableable unit Static, and merging
            // it into wanted_by let a `.wants` link under a
            // RequiredBy-only owner count as declared.
            ("Install", "WantedBy") => Some(&mut u.wanted_by),
            ("Install", "RequiredBy") => Some(&mut u.required_by),
            ("Install", "Also") => Some(&mut u.also),
            ("Install", "Alias") => Some(&mut u.aliases),
            _ => None,
        };
        if let Some(slot) = list_slot {
            if value.is_empty() {
                slot.clear();
            } else {
                let room = MAX_DEPS.saturating_sub(slot.len());
                let (names, incomplete) = split_list(value);
                if incomplete {
                    u.incomplete = true;
                }
                let names: Vec<String> = if key == "Alias" {
                    // An alias names this unit under the same
                    // kind and template-ness, and never itself:
                    // `Alias=foo.timer` on a service (or a bare
                    // template alias) is wrong-target identity
                    // that enablement/detail resolution must
                    // not follow.
                    let unit_name = crate::units::parse_unit_name(&u.id).ok();
                    names
                        .into_iter()
                        .filter(|alias| {
                            let ok = alias != &u.id
                                && unit_name.as_ref().is_some_and(|un| {
                                    crate::units::parse_unit_name(alias).is_ok_and(|an| {
                                        an.kind == un.kind && an.is_template == un.is_template
                                    })
                                });
                            if !ok {
                                u.incomplete = true;
                            }
                            ok
                        })
                        .collect()
                } else {
                    names
                };
                let fresh: Vec<String> = names.into_iter().filter(|d| !slot.contains(d)).collect();
                if fresh.len() > room {
                    u.incomplete = true;
                }
                slot.extend(fresh.into_iter().take(room));
            }
            continue;
        }
        match (section.as_str(), key) {
            // Descriptions routinely carry credentials
            // (`Description=token=…`); redact like ExecStart.
            ("Unit", "Description") => u.description = redact_display_capped(value, 300, true),
            ("Service", "ExecStart") => {
                if value.is_empty() {
                    exec.count = 0;
                    exec.invalid = false;
                    u.exec_start.clear();
                    u.exec_argv0.clear();
                    u.exec_binaries.clear();
                } else {
                    exec.count += 1;
                    // systemd prefix grammar: each of - : + @ once,
                    // ! or !! once, + and ! mutually exclusive.
                    // Stripping every prefix char minted a runnable
                    // binary for units systemd refuses (--, @@, !+).
                    match strip_exec_prefixes(value) {
                        Some(rest)
                            if !exec.invalid
                                && !value.chars().any(|c| {
                                    (c.is_control() && c != '\t')
                                        || crate::bundle::is_format_char(c)
                                        || (c.is_whitespace() && !matches!(c, ' ' | '\t'))
                                }) =>
                        {
                            let prefix = &value[..value.len() - rest.len()];
                            let mut tokens = rest.split([' ', '\t']).filter(|t| !t.is_empty());
                            let bin_raw = tokens.next();
                            // `@` prefix: argv[0] is the first
                            // argument, not the binary path, and
                            // systemd refuses `@` with no argv0.
                            let argv0_raw = if prefix.contains('@') {
                                tokens.next()
                            } else {
                                None
                            };
                            // Prefixes attach to the executable:
                            // `ExecStart=-`, `ExecStart=- /bin/app`
                            // and a relative binary are refused by
                            // systemd, not runnable units with an
                            // empty/relative identity.
                            let syntax_ok = !rest.starts_with([' ', '\t'])
                                && bin_raw.is_some_and(|b| {
                                    b.starts_with('/') && !matches!(basename(b), "" | "." | "..")
                                })
                                && (!prefix.contains('@')
                                    || argv0_raw.is_some_and(|a| !a.is_empty()));
                            if !syntax_ok {
                                exec.invalid = true;
                                u.exec_start.clear();
                                u.exec_argv0.clear();
                                u.exec_binaries.clear();
                            } else {
                                u.exec_start = redact_display_capped(rest, 512, true);
                                let bin = bin_raw
                                    .and_then(|b| expand_unit_specifiers(b, &u.id))
                                    .filter(|b| {
                                        b.starts_with('/')
                                            && b.chars().count() <= 512
                                            && !b.contains(['"', '\'', '\\'])
                                            && !b
                                                .split('/')
                                                .skip(1)
                                                .any(|c| matches!(c, "" | "." | ".."))
                                    });
                                match bin {
                                    Some(bin) => {
                                        if !u.exec_binaries.iter().any(|b| b == &bin) {
                                            if u.exec_binaries.len() >= 64 {
                                                u.incomplete = true;
                                                u.exec_binaries.clear();
                                            } else {
                                                u.exec_binaries.push(bin);
                                            }
                                        }
                                    }
                                    None => {
                                        // Quoting, a non-canonical
                                        // path, an over-long binary
                                        // or an unmodelled specifier:
                                        // display stands, identity
                                        // does not.
                                        u.incomplete = true;
                                        u.exec_binaries.clear();
                                    }
                                }
                                u.exec_argv0 = match argv0_raw {
                                    Some(a) => match expand_unit_specifiers(a, &u.id).filter(|a| {
                                        !a.is_empty()
                                            && a.chars().count() <= 512
                                            && !a.contains(['"', '\'', '\\'])
                                    }) {
                                        Some(a) => a,
                                        None => {
                                            u.incomplete = true;
                                            String::new()
                                        }
                                    },
                                    None => String::new(),
                                };
                                if exec.count > 1 {
                                    // Several commands: no single
                                    // argv[0] identity to match.
                                    u.exec_argv0.clear();
                                }
                            }
                        }
                        _ => {
                            exec.invalid = true;
                            u.exec_start.clear();
                            u.exec_argv0.clear();
                            u.exec_binaries.clear();
                        }
                    }
                }
            }
            ("Service", "User") => {
                if value.is_empty() {
                    u.user.clear();
                } else if let Some(user) = clean_user(value).filter(|v| !v.is_empty()) {
                    u.user = user;
                } else {
                    // Invalid assignment is ignored by systemd;
                    // it must not erase the previous value.
                    u.incomplete = true;
                }
            }
            ("Service", "Type") => {
                // Unknown Type= is refused by systemd; a
                // `Type=banana` unit must not stay
                // proc-evidence-eligible as if it were simple.
                const TYPES: [&str; 8] = [
                    "simple",
                    "exec",
                    "forking",
                    "oneshot",
                    "dbus",
                    "notify",
                    "notify-reload",
                    "idle",
                ];
                if value.is_empty() {
                    u.service_type.clear();
                } else if TYPES.contains(&value) {
                    u.service_type = value.to_string();
                } else {
                    u.incomplete = true;
                }
            }
            ("Service", "Restart") => {
                const RESTARTS: [&str; 7] = [
                    "no",
                    "on-success",
                    "on-failure",
                    "on-abnormal",
                    "on-watchdog",
                    "on-abort",
                    "always",
                ];
                if value.is_empty() {
                    u.restart.clear();
                } else if RESTARTS.contains(&value) {
                    u.restart = value.to_string();
                } else {
                    u.incomplete = true;
                }
            }
            ("Socket", "ListenStream")
            | ("Socket", "ListenDatagram")
            | ("Socket", "ListenSequentialPacket") => {
                if value.is_empty() {
                    // Empty resets only this directive's list:
                    // ListenStream= must not clear datagram listens.
                    let kind = key.trim_start_matches("Listen").to_ascii_lowercase();
                    u.socket_listen
                        .retain(|l| !l.starts_with(&format!("{kind}:")));
                } else if u.socket_listen.len() < 64 {
                    if let Some(v) = clean_identity(value, 256, false) {
                        let kind = key.trim_start_matches("Listen").to_ascii_lowercase();
                        u.socket_listen.push(format!("{kind}:{v}"));
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            ("Socket", "Accept") => {
                // An invalid boolean is ignored by systemd; it
                // must not erase a previously parsed value, but
                // the merged definition is not fully known. An
                // empty assignment resets to the default.
                if value.is_empty() {
                    u.socket_accept = None;
                } else if let Some(b) = systemd_bool(value) {
                    u.socket_accept = Some(b);
                } else {
                    u.incomplete = true;
                }
            }
            ("Socket", "Service") | ("Timer", "Unit") | ("Path", "Unit") => {
                if value.is_empty() {
                    // Empty resets to the same-stem default below.
                    u.triggered_unit.clear();
                } else if let Some(unit) = normalize_triggered_unit(value) {
                    u.triggered_unit = unit;
                } else {
                    // Refused trigger target: the same-stem
                    // default below must not read as proven.
                    u.incomplete = true;
                }
            }
            ("Timer", "OnCalendar") => {
                if value.is_empty() {
                    u.timer_on_calendar.clear();
                } else if u.timer_on_calendar.len() < 64 {
                    if let Some(v) = clean_identity(value, 256, true) {
                        // Stored for display, but a schedule this
                        // crate cannot model (timezone suffix,
                        // garbage) is not a fully known timer.
                        if crate::units::parse_on_calendar(&v).is_err() {
                            u.incomplete = true;
                        }
                        u.timer_on_calendar.push(v);
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            ("Timer", "OnActiveSec")
            | ("Timer", "OnBootSec")
            | ("Timer", "OnStartupSec")
            | ("Timer", "OnUnitActiveSec")
            | ("Timer", "OnUnitInactiveSec") => {
                if value.is_empty() {
                    u.timer_monotonic.retain(|(k, _)| k != key);
                } else if u.timer_monotonic.len() < 64 {
                    if let Some(v) = clean_identity(value, 128, true) {
                        if crate::units::parse_timespan_us(&v).is_none() {
                            u.incomplete = true;
                        }
                        u.timer_monotonic.push((key.to_string(), v));
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            ("Timer", "Persistent") => {
                // Invalid boolean ignored, previous value kept,
                // but the definition is not fully known. An
                // empty assignment resets to the default (off):
                // keeping `true` presented a reset timer as
                // persistent.
                if value.is_empty() {
                    u.timer_persistent = false;
                } else if let Some(b) = systemd_bool(value) {
                    u.timer_persistent = b;
                } else {
                    u.incomplete = true;
                }
            }
            ("Path", "PathExists")
            | ("Path", "PathExistsGlob")
            | ("Path", "PathChanged")
            | ("Path", "PathModified")
            | ("Path", "DirectoryNotEmpty") => {
                if value.is_empty() {
                    u.path_triggers.retain(|(k, _)| k != key);
                } else if u.path_triggers.len() < 64 {
                    if let Some(v) = clean_identity(value, 512, true).filter(|v| v.starts_with('/'))
                    {
                        u.path_triggers.push((key.to_string(), v));
                    } else {
                        u.incomplete = true;
                    }
                } else {
                    u.incomplete = true;
                }
            }
            _ => {}
        }
    }
    if lines.next().is_some() {
        u.incomplete = true;
    }
}

pub const UNIT_DIRS: [&str; 5] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// Open read-only without blocking: a FIFO/device planted where
/// a unit file or `/proc/<pid>/cmdline` belongs must not hang
/// the scan. Callers fstat the opened file and refuse
/// non-regular files.
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    opts.open(path)
}

enum UnitRead {
    Masked,
    Bytes(Vec<u8>),
    Unreadable,
}

/// Open + fstat + take(cap+1) bounded read of a unit file.
/// Masking is decided from the opened fd, not a lexical
/// read_link: a two-hop chain `foo.service -> bar.service ->
/// /dev/null` is masked, a symlinked parent cannot break `..`
/// resolution either way, and there is no check/read pair to
/// swap between. A torn read (size/mtime/inode changed under
/// us, or fewer bytes than fstat promised) is unreadable, not
/// a prefix parsed as the complete unit.
fn read_unit_file_bounded(path: &Path) -> UnitRead {
    use std::io::Read as _;
    let Ok(mut f) = open_nonblocking(path) else {
        return UnitRead::Unreadable;
    };
    let Ok(m) = f.metadata() else {
        return UnitRead::Unreadable;
    };
    if !m.is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
            // /dev/null is character device 1:3 (Linux makedev
            // spelling); canonical path covers other Unixes.
            if m.file_type().is_char_device()
                && (m.rdev() == 259
                    || std::fs::canonicalize(path).is_ok_and(|p| p == Path::new("/dev/null")))
            {
                return UnitRead::Masked;
            }
        }
        #[cfg(not(unix))]
        {
            if std::fs::canonicalize(path).is_ok_and(|p| p == Path::new("/dev/null")) {
                return UnitRead::Masked;
            }
        }
        return UnitRead::Unreadable;
    }
    if m.len() > MAX_UNIT_FILE_BYTES {
        return UnitRead::Unreadable;
    }
    let mut buf = Vec::new();
    if f.by_ref()
        .take(MAX_UNIT_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 != m.len()
    {
        return UnitRead::Unreadable;
    }
    // Re-read through the same fd and compare: a same-size
    // rewrite inside one mtime tick otherwise passes the
    // metadata check below with torn/mixed bytes parsed as
    // the complete unit.
    {
        use std::io::{Seek as _, SeekFrom};
        let mut again = Vec::new();
        if f.seek(SeekFrom::Start(0)).is_err()
            || f.by_ref()
                .take(MAX_UNIT_FILE_BYTES + 1)
                .read_to_end(&mut again)
                .is_err()
            || again != buf
        {
            return UnitRead::Unreadable;
        }
    }
    match f.metadata() {
        Ok(m2) if m2.len() == m.len() && m2.modified().ok() == m.modified().ok() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                if m2.ino() != m.ino() || m2.dev() != m.dev() {
                    return UnitRead::Unreadable;
                }
            }
            UnitRead::Bytes(buf)
        }
        _ => UnitRead::Unreadable,
    }
}

/// Result of unit enumeration plus whether a cap cut it: a
/// truncated enumeration must never present as the whole set
/// (a cut high-precedence dir once let the vendor copy below
/// resurrect as the definition).
#[derive(Clone, Debug, Default)]
pub struct UnitEnumeration {
    pub units: Vec<UnitFile>,
    pub truncated: bool,
}

/// Enumerate `.service` files in `dirs` (earlier = higher precedence,
/// first definition wins, matching systemd). Masked units (symlink
/// to /dev/null), enablement links (`<target>.wants/` symlinks),
/// drop-ins (`<unit>.d/*.conf`, merged in systemd precedence) and
/// alias symlinks are recognised. Template units (`foo@.service`)
/// are skipped: they are not runnable instances.
pub fn enumerate_unit_files_in(dirs: &[PathBuf]) -> Vec<UnitFile> {
    enumerate_unit_files_in_kinds(dirs, false)
}

/// Like [`enumerate_unit_files_in`], covering `.service`, `.socket`,
/// `.timer` and `.path` files and template *instances*
/// (`foo@bar.service`). Bare templates (`foo@.service`) are included
/// only when `include_templates` is set; they are not runnable.
pub fn enumerate_unit_files_in_kinds(dirs: &[PathBuf], include_templates: bool) -> Vec<UnitFile> {
    enumerate_unit_files_report_in_kinds(dirs, include_templates).units
}

/// [`enumerate_unit_files_in_kinds`] plus the truncation flag.
pub fn enumerate_unit_files_report_in_kinds(
    dirs: &[PathBuf],
    include_templates: bool,
) -> UnitEnumeration {
    const MAX_SCANNED: usize = 262_144;
    const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_DROPINS: usize = 64;
    let mut truncated = dirs.len() > 64;
    // Caller-supplied dirs are untrusted input too: an over-long
    // or control-laden path is refused (and flagged), not
    // cloned into every candidate path / probed per unit.
    let usable_dirs: Vec<PathBuf> = dirs
        .iter()
        .take(64)
        .filter(|d| {
            let ok = d.as_os_str().len() <= 4096
                && !d
                    .to_string_lossy()
                    .chars()
                    .any(|c| c.is_control() || crate::bundle::is_format_char(c));
            if !ok {
                truncated = true;
            }
            ok
        })
        .cloned()
        .collect();
    let dirs: &[PathBuf] = &usable_dirs;
    let mut scanned = 0usize;
    let mut total_bytes: u64 = 0;

    // Candidate unit names per dir, filtered before any cap:
    // taking MAX_UNITS raw readdir entries first let junk files
    // crowd a real unit out of its own precedence dir.
    struct Candidate {
        name: String,
        path: PathBuf,
        is_symlink: bool,
    }
    let mut per_dir: Vec<Vec<Candidate>> = Vec::new();
    let mut candidate_names: HashSet<String> = HashSet::new();
    // Enablement: only `<target>.wants|requires/<unit>` symlinks
    // count. Any-owner wants dirs (`random.service.wants/…`)
    // marked units Enabled that no target wants at boot, and a
    // symlinked wants dir was followed wherever it pointed.
    // The owner and link kind are kept with each link: a link
    // under an owner the unit never declared in WantedBy (for
    // `.wants`) / RequiredBy (for `.requires`) is not the
    // enablement `systemctl enable` would have created, however
    // well-formed the symlink itself is.
    // (owner, is_requires, link_name, link_path)
    let mut enabled_links: Vec<(String, bool, String, PathBuf)> = Vec::new();
    for dir in dirs {
        let mut candidates: Vec<Candidate> = Vec::new();
        // An unreadable search dir is not an absent one: a
        // shadowed vendor definition must not resurrect as
        // complete. Only NotFound is silent.
        match std::fs::read_dir(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => truncated = true,
            _ => {}
        }
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd {
                scanned += 1;
                if scanned > MAX_SCANNED {
                    truncated = true;
                    break;
                }
                let Ok(e) = e else {
                    truncated = true;
                    continue;
                };
                let name = e.file_name().to_string_lossy().into_owned();
                let is_symlink = e.file_type().map(|t| t.is_symlink()).unwrap_or(false);
                let link_kind = name
                    .strip_suffix(".wants")
                    .map(|owner| (owner, false))
                    .or_else(|| name.strip_suffix(".requires").map(|owner| (owner, true)));
                if let Some((owner, is_requires)) = link_kind {
                    let owner_is_target = crate::units::parse_unit_name(owner)
                        .is_ok_and(|n| n.kind == crate::units::UnitKind::Target);
                    if !owner_is_target || is_symlink {
                        continue;
                    }
                    if std::fs::read_dir(e.path())
                        .is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound)
                    {
                        truncated = true;
                    }
                    if let Ok(inner) = std::fs::read_dir(e.path()) {
                        for link in inner {
                            scanned += 1;
                            if scanned > MAX_SCANNED {
                                truncated = true;
                                break;
                            }
                            let Ok(link) = link else {
                                truncated = true;
                                continue;
                            };
                            let link_name = link.file_name().to_string_lossy().into_owned();
                            if !link.file_type().map(|t| t.is_symlink()).unwrap_or(false)
                                || crate::validate_service_id(&link_name).is_err()
                                || !crate::units::parse_unit_name(&link_name)
                                    .is_ok_and(|n| n.kind.is_parsed_file_kind() && !n.is_template)
                            {
                                continue;
                            }
                            if enabled_links.len() >= MAX_UNITS * 2 {
                                truncated = true;
                                continue;
                            }
                            enabled_links.push((
                                owner.to_string(),
                                is_requires,
                                link_name,
                                link.path(),
                            ));
                        }
                    }
                    continue;
                }
                let parsed = crate::units::parse_unit_name(&name).ok();
                if !parsed
                    .as_ref()
                    .is_some_and(|n| n.kind.is_parsed_file_kind())
                    || (parsed.as_ref().is_some_and(|n| n.is_template) && !include_templates)
                    || crate::validate_service_id(&name).is_err()
                {
                    continue;
                }
                // Bound retained candidates before MAX_UNITS
                // applies later: alias floods must not grow
                // per-dir vectors without limit.
                if candidates.len() >= MAX_UNITS * 2 {
                    truncated = true;
                    continue;
                }
                candidate_names.insert(name.clone());
                candidates.push(Candidate {
                    name,
                    path: e.path(),
                    is_symlink,
                });
            }
        }
        candidates.sort_by(|a, b| a.name.cmp(&b.name));
        per_dir.push(candidates);
    }

    let canonical_dirs: Vec<PathBuf> = dirs
        .iter()
        .filter_map(|d| std::fs::canonicalize(d).ok())
        .collect();
    // A wants symlink counts only if it resolves to a regular
    // unit file of the same kind inside a trusted search dir:
    // a dangling link, a link to /dev/null (masked), a FIFO, a
    // link to an unrelated file (`a.service -> /etc/passwd`),
    // or a same-basename file outside the search path
    // (`app.service -> /tmp/evil/app.service`) is not
    // enablement — basename identity alone let any planted
    // file mark a unit Enabled. The target may be the unit
    // itself, an alias target in the search path, or the
    // template an instance was enabled from
    // (`foo@bar.service -> ../foo@.service`).
    // link_name -> (owner, is_requires, canonical_name)
    let mut enabled: HashMap<String, Vec<(String, bool, String)>> = HashMap::new();
    for (owner, is_requires, link_name, link_path) in enabled_links {
        let Ok(canonical) = std::fs::canonicalize(&link_path) else {
            continue;
        };
        if !std::fs::metadata(&canonical).is_ok_and(|m| m.is_file()) {
            continue;
        }
        // The canonical file itself must live directly in a
        // trusted unit dir and carry a same-kind unit name:
        // intermediate symlink hops cannot launder an
        // out-of-path or non-unit target.
        let canonical_name = canonical
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let canonical_trusted = canonical
            .parent()
            .is_some_and(|parent| canonical_dirs.iter().any(|d| d == parent));
        // Identity is the canonical name only. The link's own
        // target name is an intermediate hop an attacker (or a
        // stale alias symlink) controls: `wants/alias.service
        // -> ../app.service` where `app.service` itself links
        // on to `other.service` does not enable app, and
        // `wants/alias.service -> ../alias.service` where
        // alias.service is a different real unit does not
        // enable the unit that merely declares that alias.
        let (Ok(link), Ok(canonical_unit)) = (
            crate::units::parse_unit_name(&link_name),
            crate::units::parse_unit_name(&canonical_name),
        ) else {
            continue;
        };
        if canonical_trusted
            && link.kind == canonical_unit.kind
            && (canonical_name == link_name
                || candidate_names.contains(&canonical_name)
                || (canonical_unit.is_template
                    && canonical_unit.template.is_some()
                    && canonical_unit.template == link.template))
        {
            // Record owner, kind and where the link ultimately
            // resolves, not just its name: assignment below
            // checks all three against the unit's declaration.
            enabled
                .entry(link_name)
                .or_default()
                .push((owner, is_requires, canonical_name));
        }
    }
    // A wants/requires link enables a unit only when every
    // part matches the unit's own declaration: the link name
    // is the unit (or a declared alias of it), the owner is
    // listed in WantedBy for a `.wants` link / RequiredBy for
    // a `.requires` link, and the canonical identity is the
    // unit itself or the template an instance was enabled
    // from (canonical template == the instance's template).
    let link_enables = |enabled: &HashMap<String, Vec<(String, bool, String)>>,
                        unit_id: &str,
                        aliases: &[String],
                        wanted_by: &[String],
                        required_by: &[String]|
     -> bool {
        let unit_template = crate::units::parse_unit_name(unit_id)
            .ok()
            .filter(|n| !n.is_template)
            .and_then(|n| n.template);
        let check = |link_name: &str| {
            enabled.get(link_name).is_some_and(|links| {
                links.iter().any(|(owner, is_requires, canonical)| {
                    let owner_declared = if *is_requires {
                        required_by.iter().any(|o| o == owner)
                    } else {
                        wanted_by.iter().any(|o| o == owner)
                    };
                    if !owner_declared {
                        return false;
                    }
                    if canonical == unit_id {
                        return true;
                    }
                    // Instance-from-template: only under the
                    // instance's own link name, and only the
                    // instance's own template.
                    link_name == unit_id
                        && unit_template.is_some()
                        && crate::units::parse_unit_name(canonical)
                            .is_ok_and(|t| t.is_template && t.template == unit_template)
                })
            })
        };
        check(unit_id) || aliases.iter().any(|a| check(a))
    };
    let mut seen: HashMap<String, UnitFile> = HashMap::new();
    // Alias symlinks (`alias.service -> real.service` in the
    // search path) are not second units: they name the target.
    let mut alias_links: Vec<(String, String, PathBuf)> = Vec::new();
    let mut alias_names: HashSet<String> = HashSet::new();
    let mut alias_probes = 0usize;
    for candidates in &per_dir {
        for cand in candidates {
            let name = &cand.name;
            if seen.contains_key(name) || alias_names.contains(name) {
                continue;
            }
            if cand.is_symlink && alias_probes < MAX_UNITS * 2 {
                alias_probes += 1;
                if let Ok(target) = std::fs::read_link(&cand.path) {
                    let target_name = target
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let target_in_path = std::fs::canonicalize(&cand.path).is_ok_and(|p| {
                        p.parent()
                            .is_some_and(|parent| canonical_dirs.iter().any(|d| d == parent))
                    });
                    let same_identity = match (
                        crate::units::parse_unit_name(name),
                        crate::units::parse_unit_name(&target_name),
                    ) {
                        (Ok(a), Ok(t)) => a.kind == t.kind && a.is_template == t.is_template,
                        _ => false,
                    };
                    if target_name != *name
                        && same_identity
                        && candidate_names.contains(&target_name)
                        && target_in_path
                        && crate::validate_service_id(&target_name).is_ok()
                    {
                        if alias_links.len() >= MAX_UNITS {
                            truncated = true;
                            continue;
                        }
                        alias_names.insert(name.clone());
                        alias_links.push((name.clone(), target_name, cand.path.clone()));
                        continue;
                    }
                }
            }
            if seen.len() >= MAX_UNITS {
                truncated = true;
                continue;
            }
            let path = &cand.path;
            // Byte budget gates the read itself, not just the
            // parse: checking after reading let 4096 x 256KiB
            // candidates be read (twice, with the verify
            // re-read) under a 64MiB budget. Past budget the
            // unit tombstones unread (masked links still
            // recognised by their cheap read_link target).
            let mut u = if total_bytes > MAX_TOTAL_BYTES {
                truncated = true;
                let masked = std::fs::read_link(path).is_ok_and(|t| t == Path::new("/dev/null"));
                UnitFile {
                    id: name.clone(),
                    path: path.display().to_string(),
                    description: if masked {
                        String::new()
                    } else {
                        "unit file past the enumeration byte budget (shadows lower-precedence copies)"
                            .into()
                    },
                    masked,
                    incomplete: !masked,
                    ..Default::default()
                }
            } else {
                match read_unit_file_bounded(path) {
                    UnitRead::Masked => UnitFile {
                        id: name.clone(),
                        path: path.display().to_string(),
                        masked: true,
                        ..Default::default()
                    },
                    UnitRead::Bytes(bytes) => {
                        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                        if total_bytes > MAX_TOTAL_BYTES {
                            truncated = true;
                            UnitFile {
                            id: name.clone(),
                            path: path.display().to_string(),
                            description:
                                "unit file past the enumeration byte budget (shadows lower-precedence copies)"
                                    .into(),
                            incomplete: true,
                            ..Default::default()
                        }
                        } else {
                            match std::str::from_utf8(&bytes) {
                            Ok(text) => {
                                let mut u = new_unit_file(name, &path.display().to_string());
                                let mut exec = ExecParseState::default();
                                parse_unit_text_into(&mut u, text, &mut exec);
                                // Drop-ins: `<unit>.d/*.conf` in
                                // every dir (plus the template's
                                // dir for instances), same filename
                                // higher dir wins, then lexical
                                // order. Ignoring them presented
                                // the base unit systemd would not
                                // run (overridden ExecStart/deps).
                                let mut dropin_names = vec![format!("{name}.d")];
                                if let Ok(parsed) = crate::units::parse_unit_name(name) {
                                    if let (Some(tpl), Some(_)) =
                                        (&parsed.template, &parsed.instance)
                                    {
                                        dropin_names
                                            .push(format!("{tpl}@.{}.d", parsed.kind.suffix()));
                                    }
                                }
                                let mut dropins: HashMap<String, PathBuf> = HashMap::new();
                                // Search-path precedence is
                                // primary (a high dir's template
                                // drop-in beats a low dir's
                                // instance drop-in of the same
                                // name); within one dir the
                                // instance dir wins.
                                for dir in dirs {
                                    for dropin_name in &dropin_names {
                                        // Probes are work too: a
                                        // missing/empty drop-in dir
                                        // consumed no budget, so
                                        // units x dirs x names
                                        // probed unbounded.
                                        scanned += 1;
                                        if scanned > MAX_SCANNED {
                                            truncated = true;
                                            u.incomplete = true;
                                            continue;
                                        }
                                        let dropin_dir = dir.join(dropin_name);
                                        if std::fs::symlink_metadata(&dropin_dir)
                                            .map(|m| m.file_type().is_symlink())
                                            .unwrap_or(false)
                                        {
                                            u.incomplete = true;
                                            continue;
                                        }
                                        let rd = match std::fs::read_dir(&dropin_dir) {
                                            Ok(rd) => rd,
                                            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                                                // Unreadable drop-in dir
                                                // may override anything.
                                                u.incomplete = true;
                                                truncated = true;
                                                continue;
                                            }
                                            Err(_) => continue,
                                        };
                                        for e in rd {
                                            scanned += 1;
                                            if scanned > MAX_SCANNED {
                                                truncated = true;
                                                u.incomplete = true;
                                                break;
                                            }
                                            let Ok(e) = e else {
                                                u.incomplete = true;
                                                continue;
                                            };
                                            let fname =
                                                e.file_name().to_string_lossy().into_owned();
                                            if !fname.ends_with(".conf")
                                                || fname.len() > 255
                                                || crate::validate_service_id(
                                                    fname.trim_end_matches(".conf"),
                                                )
                                                .is_err()
                                            {
                                                continue;
                                            }
                                            if dropins.len() >= MAX_DROPINS * 4
                                                && !dropins.contains_key(&fname)
                                            {
                                                truncated = true;
                                                u.incomplete = true;
                                                continue;
                                            }
                                            dropins.entry(fname).or_insert_with(|| e.path());
                                        }
                                    }
                                }
                                let mut dropin_files: Vec<(String, PathBuf)> =
                                    dropins.into_iter().collect();
                                dropin_files.sort();
                                if dropin_files.len() > MAX_DROPINS {
                                    truncated = true;
                                    u.incomplete = true;
                                    dropin_files.truncate(MAX_DROPINS);
                                }
                                for (_, dropin_path) in &dropin_files {
                                    if total_bytes > MAX_TOTAL_BYTES {
                                        truncated = true;
                                        u.incomplete = true;
                                        continue;
                                    }
                                    match read_unit_file_bounded(dropin_path) {
                                        UnitRead::Masked => {}
                                        UnitRead::Bytes(dropin_bytes) => {
                                            total_bytes = total_bytes
                                                .saturating_add(dropin_bytes.len() as u64);
                                            if total_bytes > MAX_TOTAL_BYTES {
                                                truncated = true;
                                                u.incomplete = true;
                                                continue;
                                            }
                                            match std::str::from_utf8(&dropin_bytes) {
                                                Ok(dropin_text) => parse_unit_text_into(
                                                    &mut u,
                                                    dropin_text,
                                                    &mut exec,
                                                ),
                                                Err(_) => u.incomplete = true,
                                            }
                                        }
                                        UnitRead::Unreadable => {
                                            // An unreadable drop-in
                                            // may override anything:
                                            // the merged definition
                                            // is not fully known.
                                            u.incomplete = true;
                                        }
                                    }
                                }
                                finalize_unit_file(&mut u, &exec);
                                u
                            }
                            Err(_) => UnitFile {
                                id: name.clone(),
                                path: path.display().to_string(),
                                description:
                                    "unit file is not valid UTF-8 (shadows lower-precedence copies)"
                                        .into(),
                                incomplete: true,
                                ..Default::default()
                            },
                        }
                        }
                    }
                    // Tombstone: a higher-precedence unit that
                    // cannot be read (unreadable/FIFO/oversized/
                    // dangling) shadows lower-precedence copies;
                    // resurrecting the vendor unit would list a
                    // definition systemd would not use.
                    UnitRead::Unreadable => UnitFile {
                        id: name.clone(),
                        path: path.display().to_string(),
                        description: "unreadable unit file (shadows lower-precedence copies)"
                            .into(),
                        incomplete: true,
                        ..Default::default()
                    },
                }
            };
            u.enabled_link = link_enables(&enabled, name, &u.aliases, &u.wanted_by, &u.required_by);
            seen.insert(name.clone(), u);
        }
    }
    // Resolve alias links onto their target unit, following
    // alias-to-alias chains (`alias2 -> alias1 -> real`):
    // resolving only one hop re-parsed the chain head as a
    // second copy of the real unit. An alias whose target
    // never enumerated (excluded template, cap) falls back to
    // parsing the link content as its own unit; one that
    // cannot even be read (cycle, dangling) is a tombstone,
    // never a silently vanished unit.
    // Memoized chain resolution: the pass-until-no-progress
    // loop resolved one link per pass on a reversed chain,
    // quadratic in the alias count. Walk each chain once,
    // with cycle detection; unresolved/cyclic aliases keep
    // the fallback below.
    let mut link_map: HashMap<&str, &str> = HashMap::new();
    for (alias, target, _) in &alias_links {
        link_map.entry(alias.as_str()).or_insert(target.as_str());
    }
    let mut resolved: HashMap<String, Option<String>> = HashMap::new();
    for (alias, _, _) in &alias_links {
        if resolved.contains_key(alias) {
            continue;
        }
        let mut path: Vec<String> = Vec::new();
        let mut visiting: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut cur: &str = alias.as_str();
        let outcome: Option<String> = loop {
            if let Some(done) = resolved.get(cur) {
                break done.clone();
            }
            if !visiting.insert(cur) {
                break None; // cycle
            }
            path.push(cur.to_string());
            let Some(target) = link_map.get(cur) else {
                break None;
            };
            if seen.contains_key(*target) {
                break Some((*target).to_string());
            }
            if !link_map.contains_key(target) {
                break None; // target never enumerated
            }
            cur = target;
        };
        for step in path {
            resolved.insert(step, outcome.clone());
        }
    }
    // (unit, alias) pairs already present, so appending many
    // aliases to one unit is not a quadratic contains scan.
    let mut alias_present: std::collections::HashSet<(String, String)> = seen
        .iter()
        .flat_map(|(unit, u)| u.aliases.iter().map(move |a| (unit.clone(), a.clone())))
        .collect();
    let mut pending_aliases: Vec<(String, String, PathBuf)> = Vec::new();
    for (alias, target, path) in alias_links {
        match resolved.get(&alias).cloned().flatten() {
            Some(real) => {
                if let Some(u) = seen.get_mut(&real) {
                    if alias_present.insert((real.clone(), alias.clone())) {
                        u.aliases.push(alias.clone());
                    }
                    let enables = link_enables(
                        &enabled,
                        &real,
                        std::slice::from_ref(&alias),
                        &u.wanted_by,
                        &u.required_by,
                    );
                    if enables {
                        u.enabled_link = true;
                    }
                }
            }
            None => pending_aliases.push((alias, target, path)),
        }
    }
    for (alias, _target, path) in pending_aliases {
        if seen.len() >= MAX_UNITS {
            truncated = true;
            continue;
        }
        if total_bytes > MAX_TOTAL_BYTES {
            truncated = true;
            seen.insert(
                alias.clone(),
                UnitFile {
                    id: alias,
                    path: path.display().to_string(),
                    description:
                        "alias target past the enumeration byte budget (shadows lower-precedence copies)"
                            .into(),
                    incomplete: true,
                    ..Default::default()
                },
            );
            continue;
        }
        match read_unit_file_bounded(&path) {
            UnitRead::Bytes(bytes) => {
                total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                match std::str::from_utf8(&bytes) {
                    Ok(text) => {
                        let mut u = parse_unit_file(&alias, &path.display().to_string(), text);
                        u.enabled_link = link_enables(
                            &enabled,
                            &alias,
                            &u.aliases,
                            &u.wanted_by,
                            &u.required_by,
                        );
                        seen.insert(alias, u);
                    }
                    Err(_) => {
                        truncated = true;
                        seen.insert(
                            alias.clone(),
                            UnitFile {
                                id: alias,
                                path: path.display().to_string(),
                                description: "alias target is not valid UTF-8".into(),
                                incomplete: true,
                                ..Default::default()
                            },
                        );
                    }
                }
            }
            UnitRead::Masked => {
                seen.insert(
                    alias.clone(),
                    UnitFile {
                        id: alias,
                        path: path.display().to_string(),
                        masked: true,
                        ..Default::default()
                    },
                );
            }
            UnitRead::Unreadable => {
                truncated = true;
                seen.insert(
                    alias.clone(),
                    UnitFile {
                        id: alias,
                        path: path.display().to_string(),
                        description: "unreadable alias target (shadows lower-precedence copies)"
                            .into(),
                        incomplete: true,
                        ..Default::default()
                    },
                );
            }
        }
    }
    // Alias collisions: an alias naming a real unit, or claimed
    // by two units, is ambiguous identity — flag every claimant
    // incomplete (graph resolution refuses ambiguous aliases).
    let mut alias_claims: HashMap<String, Vec<String>> = HashMap::new();
    for u in seen.values() {
        for alias in &u.aliases {
            alias_claims
                .entry(alias.clone())
                .or_default()
                .push(u.id.clone());
        }
    }
    let ambiguous: HashSet<String> = alias_claims
        .iter()
        .filter(|(alias, claimants)| claimants.len() > 1 || seen.contains_key(*alias))
        .flat_map(|(_, claimants)| claimants.iter().cloned())
        .collect();
    for id in ambiguous {
        if let Some(u) = seen.get_mut(&id) {
            u.incomplete = true;
            // Enablement claimed through an ambiguous alias
            // cannot be attributed to this unit: the same link
            // name is claimed by another unit (or is a real
            // unit itself), so Enabled would be a guess.
            u.enabled_link = false;
        }
    }
    let mut out: Vec<UnitFile> = seen.into_values().collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    UnitEnumeration {
        units: out,
        truncated,
    }
}

pub fn enumerate_unit_files() -> Vec<UnitFile> {
    enumerate_unit_files_in(&UNIT_DIRS.iter().map(PathBuf::from).collect::<Vec<_>>())
}

/// argv from a `/proc/<pid>/cmdline` blob (NUL-separated).
pub fn parse_proc_cmdline(bytes: &[u8]) -> Vec<String> {
    // Oversized blob refuses whole (as the /proc scan does):
    // splitting/filtering megabytes of NUL padding to find
    // 64 args is unbounded work, and a truncated prefix
    // must not mint argv evidence.
    if bytes.is_empty() || bytes.len() > 64 * 1024 {
        return Vec::new();
    }
    bytes
        .split(|b| *b == 0)
        .enumerate()
        // An empty argv[0] is preserved (it is evidence of no
        // argv0, and must not shift argv[1] into its place);
        // later empty fields are terminator padding here.
        .filter(|(i, p)| *i == 0 || !p.is_empty())
        .take(64)
        .map(|(_, p)| {
            // An oversized arg is blanked, not truncated: a cut
            // argv[0] must not become proc evidence, and the
            // lossy conversion must not allocate the whole arg.
            // Identity is judged whole, never sanitize-repaired:
            // `/usr/sbin/ss\u{200b}hd` or a control-suffixed
            // argv[0] must not be cleaned into a matching path,
            // and invalid UTF-8 is not lossy-repaired either.
            if p.len() > 512 {
                return String::new();
            }
            match std::str::from_utf8(p) {
                Ok(s)
                    if !s
                        .chars()
                        .any(|c| c.is_control() || crate::bundle::is_format_char(c)) =>
                {
                    s.to_string()
                }
                _ => String::new(),
            }
        })
        .collect()
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Only a runnable `.service` unit (not a socket/timer/path,
/// not a bare template) can be marked Running from /proc
/// evidence: a timer whose file carries an ExecStart= line is
/// not a running process.
fn proc_evidence_eligible(u: &UnitFile) -> bool {
    crate::units::parse_unit_name(&u.id)
        .is_ok_and(|n| n.kind == crate::units::UnitKind::Service && !n.is_template)
}

fn clean_binary_path(bin: &str) -> bool {
    bin.starts_with('/')
        && bin.len() <= 512
        && !basename(bin).is_empty()
        && !bin
            .chars()
            .any(|c| c.is_control() || crate::bundle::is_format_char(c))
}

/// One process's identity evidence: argv, the executable the
/// kernel reports (`/proc/<pid>/exe`, `None` when unreadable —
/// e.g. another user's process), and start time (field 22 of
/// `/proc/<pid>/stat`) so a caller can recheck PID reuse.
#[derive(Clone, PartialEq, Eq)]
pub struct ProcEvidence {
    pub pid: u32,
    pub argv: Vec<String>,
    pub exe: Option<String>,
    pub starttime: Option<u64>,
}

/// Debug redacts argv as one joined command line: element-wise
/// redaction would miss `--password` / `hunter2` split across
/// argv elements, and raw argv in a log is a credential leak.
impl std::fmt::Debug for ProcEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcEvidence")
            .field("pid", &self.pid)
            .field(
                "argv",
                &redact_display_capped(
                    &{
                        // Bounded join: cloning/joining 64
                        // hostile megabyte args whole, only
                        // for the redactor to cap at 512, is
                        // the allocation to avoid. Keep the
                        // scan-past-cap window so a split
                        // credential is still judged together.
                        let mut joined = String::new();
                        for arg in self.argv.iter().take(64) {
                            if joined.len() >= 512 + 8192 {
                                break;
                            }
                            if !joined.is_empty() {
                                joined.push(' ');
                            }
                            let room = (512usize + 8192).saturating_sub(joined.len());
                            joined.extend(arg.chars().take(room));
                        }
                        joined
                    },
                    512,
                    true,
                ),
            )
            .field(
                "exe",
                &self
                    .exe
                    .as_deref()
                    .map(|e| redact_display_capped(e, 256, false)),
            )
            .field("starttime", &self.starttime)
            .finish()
    }
}

/// Merged-usr equivalence: `/bin/x` and `/usr/bin/x` (likewise
/// sbin/lib) are the same file on merged-usr systems.
fn exe_equivalent(exe: &str, bin: &str) -> bool {
    if exe == bin {
        return true;
    }
    for (a, b) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
    ] {
        if let Some(rest) = bin.strip_prefix(a) {
            if exe == format!("{b}{rest}") {
                return true;
            }
        }
        if let Some(rest) = bin.strip_prefix(b) {
            if exe == format!("{a}{rest}") {
                return true;
            }
        }
    }
    false
}

/// Apply /proc evidence: a service is marked Running with a main
/// PID only when exactly one process is proven to be its
/// ExecStart binary and no other unit claims that binary.
///
/// argv[0] alone is attacker-controlled (`exec -a /usr/sbin/sshd
/// sleep`): a hit counts as strong only when `/proc/<pid>/exe`
/// verifies the binary, or weak when argv[0] is the exact
/// ExecStart path (or the `@`-custom argv[0]) and exe is
/// unreadable (another user's daemon). A same-basename process
/// that is neither compatible nor proven to be a different
/// executable blocks the verdict (uniqueness unproven) instead
/// of being filtered away. Ambiguity leaves state Unknown.
pub fn apply_proc_evidence(
    services: &mut [Service],
    units: &[UnitFile],
    procs: &[ProcEvidence],
) -> usize {
    // Hand-built inputs bypass the parser/scan caps: past these
    // bounds attribution is not attempted at all (the nested
    // unit x binary x proc scan must stay bounded).
    if procs.len() > 8192
        || units.len() > 16_384
        || services.len() > 16_384
        || units.iter().any(|u| {
            u.exec_binaries.len() > 64
                || u.id.len() > 1024
                || u.exec_argv0.len() > 4096
                || u.exec_binaries.iter().any(|b| b.len() > 4096)
        })
        || services.iter().any(|s| s.id.len() > 1024)
        || procs.iter().any(|p| {
            p.argv.len() > 64
                || p.argv.first().is_some_and(|a| a.len() > 512)
                || p.exe.as_ref().is_some_and(|e| e.len() > 4096)
        })
    {
        return 0;
    }
    fn unit_binaries(u: &UnitFile) -> Vec<String> {
        if !u.exec_binaries.is_empty() {
            return u
                .exec_binaries
                .iter()
                .filter(|b| clean_binary_path(b))
                .cloned()
                .collect();
        }
        // Hand-built UnitFile without exec_binaries: fall back
        // to the display ExecStart's first token.
        match u.exec_start.split_whitespace().next() {
            Some(bin) if clean_binary_path(bin) => vec![bin.to_string()],
            _ => Vec::new(),
        }
    }
    let mut binary_owners: HashMap<String, usize> = HashMap::new();
    let mut unit_by_id: HashMap<&str, &UnitFile> = HashMap::new();
    let mut duplicate_ids: HashSet<&str> = HashSet::new();
    // Binaries computed once per unit: recomputing them in
    // every phase (and per service below) cloned the same
    // strings O(units) times over.
    let all_binaries: Vec<Vec<String>> = units.iter().map(unit_binaries).collect();
    // Incomplete unit with unknown exec could own any binary:
    // attribution uniqueness is unproven while one exists.
    let unknown_exec_twin = units
        .iter()
        .zip(&all_binaries)
        .any(|(u, bins)| u.incomplete && !u.masked && bins.is_empty());
    if unknown_exec_twin {
        return 0;
    }
    let mut binaries_by_id: HashMap<&str, &Vec<String>> = HashMap::new();
    for (u, bins) in units.iter().zip(&all_binaries) {
        if let Some(prev) = unit_by_id.get(u.id.as_str()) {
            // Identical duplicate is one definition; a differing
            // twin poisons attribution for that id.
            if prev.exec_binaries != u.exec_binaries
                || prev.exec_argv0 != u.exec_argv0
                || prev.masked != u.masked
                || prev.incomplete != u.incomplete
            {
                duplicate_ids.insert(u.id.as_str());
            } else {
                continue;
            }
        } else {
            unit_by_id.insert(u.id.as_str(), u);
            binaries_by_id.insert(u.id.as_str(), bins);
        }
        // Ownership counts every unit claiming the binary,
        // including masked/incomplete ones: excluding them
        // let a process be uniquely attributed to a complete
        // unit when an incomplete twin could own it.
        let mut bases: HashSet<String> = HashSet::new();
        for bin in bins {
            bases.insert(basename(bin).to_string());
        }
        for base in bases {
            *binary_owners.entry(base).or_default() += 1;
        }
    }
    // Duplicate pid evidence with different argv/exe, or a
    // different start time (PID reuse between the two reads),
    // is contradictory: poison those pids entirely.
    let mut by_pid: HashMap<u32, &ProcEvidence> = HashMap::new();
    let mut poisoned_pids: HashSet<u32> = HashSet::new();
    for p in procs {
        if p.pid == 0 {
            continue;
        }
        match by_pid.get(&p.pid) {
            Some(prev)
                if prev.argv == p.argv
                    && prev.exe == p.exe
                    && (prev.starttime.is_none()
                        || p.starttime.is_none()
                        || prev.starttime == p.starttime) => {}
            Some(_) => {
                poisoned_pids.insert(p.pid);
            }
            None => {
                by_pid.insert(p.pid, p);
            }
        }
    }
    let procs: Vec<&ProcEvidence> = by_pid
        .into_values()
        .filter(|p| !poisoned_pids.contains(&p.pid))
        .collect();
    // Group processes by every basename that could claim a
    // binary (argv0, exe, sanitize-repaired argv0, argv1 exact
    // path): scanning all procs per unit x binary was
    // quadratic at the caps (16k units x 8k procs), and a proc
    // in none of a binary's groups can neither match nor block.
    let mut proc_groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, p) in procs.iter().enumerate() {
        let argv0 = p.argv.first().map(String::as_str).unwrap_or("");
        proc_groups
            .entry(basename(argv0).to_string())
            .or_default()
            .push(idx);
        if argv0
            .chars()
            .any(|c| c.is_control() || crate::bundle::is_format_char(c))
        {
            let repaired = sanitize_text(argv0, 512);
            proc_groups
                .entry(basename(&repaired).to_string())
                .or_default()
                .push(idx);
        }
        if let Some(exe) = p.exe.as_deref() {
            let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
            // A >1024-byte exe cannot equal/merge-equivalent a
            // <=512-byte binary; grouping it only clones a
            // hostile basename into the index.
            if exe.len() <= 1024 {
                proc_groups
                    .entry(basename(exe).to_string())
                    .or_default()
                    .push(idx);
            }
        }
        if let Some(argv1) = p.argv.get(1) {
            // Only an argv1 that could equal a binary path
            // (<=512 bytes) can match; a longer one must not
            // be cloned whole into a group key.
            if argv1.len() <= 512 {
                proc_groups
                    .entry(format!("\0argv1\0{argv1}"))
                    .or_default()
                    .push(idx);
            }
        }
    }

    let mut matched = 0;
    let mut seen_ids: HashSet<String> = HashSet::new();
    for svc in services.iter_mut() {
        if !seen_ids.insert(svc.id.clone()) {
            continue;
        }
        if svc.startup == Startup::Masked {
            continue;
        }
        if duplicate_ids.contains(svc.id.as_str()) {
            continue;
        }
        let Some(u) = unit_by_id.get(svc.id.as_str()) else {
            continue;
        };
        if u.masked || u.incomplete || !proc_evidence_eligible(u) {
            continue;
        }
        let binaries = binaries_by_id
            .get(svc.id.as_str())
            .copied()
            .cloned()
            .unwrap_or_default();
        if binaries.is_empty()
            || binaries
                .iter()
                .any(|b| binary_owners.get(basename(b)).copied().unwrap_or(0) != 1)
        {
            continue;
        }
        let mut candidates: Vec<u32> = Vec::new();
        let mut blocked = false;
        for bin in &binaries {
            let base = basename(bin);
            let mut proc_idx: Vec<usize> = Vec::new();
            for key in [
                Some(base.to_string()),
                (!u.exec_argv0.is_empty() && u.exec_argv0.len() <= 512)
                    .then(|| basename(&u.exec_argv0).to_string()),
                Some(format!("\0argv1\0{bin}")),
            ]
            .into_iter()
            .flatten()
            {
                if let Some(group) = proc_groups.get(&key) {
                    proc_idx.extend(group.iter().copied());
                }
            }
            proc_idx.sort_unstable();
            proc_idx.dedup();
            for p in proc_idx.iter().map(|&i| procs[i]) {
                let argv0 = p.argv.first().map(String::as_str).unwrap_or("");
                if argv0
                    .chars()
                    .any(|c| c.is_control() || crate::bundle::is_format_char(c))
                {
                    // Never sanitize-repair argv0 into a match;
                    // if the repaired form claims this binary,
                    // uniqueness is unproven.
                    let repaired = sanitize_text(argv0, 512);
                    if basename(&repaired) == base {
                        blocked = true;
                    }
                    continue;
                }
                // A deleted exe is proven identity, not an
                // unreadable one: filtering it to `None` let
                // `exec -a /usr/sbin/sshd /tmp/evil` (then
                // unlinking evil) mint a weak argv0 match. It
                // neither verifies nor weak-matches; it only
                // proves a different (or gone) executable.
                let exe_deleted = p.exe.as_deref().is_some_and(|e| e.ends_with(" (deleted)"));
                let exe = p
                    .exe
                    .as_deref()
                    .map(|e| e.strip_suffix(" (deleted)").unwrap_or(e));
                let exe_verified = !exe_deleted && exe.is_some_and(|e| exe_equivalent(e, bin));
                let argv0_exact = argv0 == bin.as_str();
                let argv0_custom = !u.exec_argv0.is_empty() && argv0 == u.exec_argv0.as_str();
                let same_basename = basename(argv0) == base
                    || p.argv.get(1).is_some_and(|a| a == bin.as_str())
                    || exe.is_some_and(|e| basename(e) == base)
                    || (!u.exec_argv0.is_empty() && basename(argv0) == basename(&u.exec_argv0));
                if !same_basename && !exe_verified {
                    continue;
                }
                if exe_deleted && exe.is_some_and(|e| exe_equivalent(e, bin)) {
                    // The unit's own binary, deleted/replaced
                    // under a running process: it may be this
                    // service, so it blocks a weak match beside
                    // it instead of being proven-different.
                    blocked = true;
                    continue;
                }
                if exe_verified {
                    candidates.push(p.pid);
                } else if argv0_exact
                    || argv0_custom
                    || (p.argv.get(1).is_some_and(|a| a == bin.as_str())
                        && matches!(
                            basename(argv0),
                            "sh" | "bash"
                                | "dash"
                                | "zsh"
                                | "perl"
                                | "ruby"
                                | "node"
                                | "php"
                                | "python"
                                | "python3"
                        ))
                {
                    // Exact-path argv0 with unreadable exe
                    // (another user's daemon) is a weak
                    // candidate. Exact argv0 with a proven
                    // different exe is a spoof (`exec -a
                    // /usr/sbin/sshd sleep`) unless the exe is
                    // a script interpreter (shebang daemon:
                    // exe is /bin/sh, argv0 the script path).
                    // Shebang shape is argv = [interpreter,
                    // script, ...]: argv0 is the interpreter,
                    // argv1 the script. argv0 == script with an
                    // interpreter exe is `exec -a` spoofing.
                    let interpreter = !exe_deleted
                        && exe.is_some_and(|e| {
                            let b = basename(e);
                            (matches!(
                                b,
                                "sh" | "bash"
                                    | "dash"
                                    | "zsh"
                                    | "perl"
                                    | "ruby"
                                    | "node"
                                    | "php"
                                    | "python"
                                    | "python3"
                            ) || b.starts_with("python3."))
                                && basename(argv0) == b
                                && p.argv.get(1).is_some_and(|a| a == bin.as_str())
                        });
                    if exe.is_none() || interpreter {
                        candidates.push(p.pid);
                    }
                } else if exe.is_some() {
                    // Proven different executable (spoofed
                    // argv0): not this unit, and not ambiguity.
                    continue;
                } else {
                    // Same basename, exe unreadable, argv0 not
                    // exact (`./daemon`, `/sbin/daemon`, bare
                    // name): may be this daemon; uniqueness is
                    // unproven.
                    blocked = true;
                }
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        if !blocked && candidates.len() == 1 {
            svc.state = ServiceState::Running;
            svc.main_pid = Some(candidates[0]);
            svc.active_state = "active".into();
            svc.sub_state = "proc-match".into();
            matched += 1;
        }
    }
    matched
}

/// A `/proc` entry name is a pid only in canonical spelling:
/// `+123`/`0123`/`0` are not entries the kernel creates, and
/// accepting them lets a planted directory mint Running evidence.
fn proc_pid_from_name(name: &str) -> Option<u32> {
    crate::parse_canonical_u64(name)
        .and_then(|p| u32::try_from(p).ok())
        .filter(|p| *p != 0 && *p <= i32::MAX as u32)
}

pub fn read_proc_cmdlines() -> Vec<ProcEvidence> {
    read_proc_cmdlines_in(Path::new("/proc"))
}

/// Scan a procfs root. Uniqueness is the whole point of this
/// evidence, so an incomplete scan proves nothing and returns
/// no evidence at all (rather than a truncated list that
/// `apply_proc_evidence` would mint Running from): any cap
/// exceeded (entries, pids, per-file or total bytes), any
/// unreadable cmdline, a cmdline not NUL-terminated (truncated
/// read), or an argv0 that is oversized / not clean UTF-8
/// identity text makes the scan incomplete. The one exception
/// is `NotFound`: the process exited between listing and
/// opening, so it is not a running duplicate. An empty cmdline
/// is a kernel thread / zombie — proven non-evidence, skipped.
/// `exe` unreadable for permission reasons is `None` (weak
/// evidence), not scan failure.
fn read_proc_cmdlines_in(dir: &Path) -> Vec<ProcEvidence> {
    const MAX_ENTRIES: usize = 32_768;
    const MAX_PIDS: usize = 8192;
    const MAX_CMDLINE_BYTES: usize = 64 * 1024;
    // Total byte budget across all cmdlines, not just per-file.
    const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut scanned = 0usize;
    let mut pids = 0usize;
    let mut total = 0usize;
    let mut out = Vec::new();
    for entry in rd {
        scanned += 1;
        if scanned > MAX_ENTRIES {
            return Vec::new();
        }
        let Ok(e) = entry else {
            return Vec::new();
        };
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(pid) = proc_pid_from_name(&name) else {
            continue;
        };
        pids += 1;
        if pids > MAX_PIDS {
            return Vec::new();
        }
        use std::io::Read;
        // Nonblocking open + fstat: a FIFO/device/directory
        // planted at cmdline must not block the scan, and a
        // non-regular file is unproven evidence (whole scan
        // returns nothing), never a proven kernel thread.
        let bytes = open_nonblocking(&e.path().join("cmdline")).and_then(|mut f| {
            if !f.metadata()?.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "cmdline is not a regular file",
                ));
            }
            let mut b = Vec::new();
            f.by_ref()
                .take((MAX_CMDLINE_BYTES + 1) as u64)
                .read_to_end(&mut b)
                .map(|_| b)
        });
        let bytes = match bytes {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Vec::new(),
        };
        if bytes.len() > MAX_CMDLINE_BYTES {
            return Vec::new();
        }
        total = total.saturating_add(bytes.len());
        if total > MAX_TOTAL_BYTES {
            return Vec::new();
        }
        if bytes.is_empty() {
            continue; // kernel thread / zombie: no argv0 evidence
        }
        if bytes.last() != Some(&0) || bytes.first() == Some(&0) {
            // Not NUL-terminated (truncated) or an empty argv0:
            // this process's identity is unproven.
            return Vec::new();
        }
        let argv0_raw = bytes.split(|b| *b == 0).next().unwrap_or(&[]);
        if argv0_raw.len() > 512
            || std::str::from_utf8(argv0_raw).is_err()
            || std::str::from_utf8(argv0_raw).is_ok_and(|s| {
                s.chars()
                    .any(|c| c.is_control() || crate::bundle::is_format_char(c))
            })
        {
            return Vec::new();
        }
        let argv = parse_proc_cmdline(&bytes);
        if argv.is_empty() || argv[0].is_empty() {
            continue;
        }
        // Executable identity from the kernel, not argv[0].
        let exe = match std::fs::read_link(e.path().join("exe")) {
            Ok(target) => {
                let text = target.to_string_lossy().into_owned();
                if text.len() <= 512
                    && !text
                        .chars()
                        .any(|c| c.is_control() || crate::bundle::is_format_char(c))
                {
                    Some(text)
                } else {
                    None
                }
            }
            // Exited between cmdline and exe: not evidence.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => None,
        };
        // Start time (stat field 22) for PID-reuse rechecks.
        let starttime = read_bounded_small(&e.path().join("stat"), 4096).and_then(|text| {
            // comm is parenthesised and may contain spaces/parens:
            // fields after the last ')' start at field 3.
            let rest = text.rsplit_once(')')?.1;
            rest.split_whitespace()
                .nth(19)
                .and_then(|f| f.parse::<u64>().ok())
        });
        out.push(ProcEvidence {
            pid,
            argv,
            exe,
            starttime,
        });
    }
    out
}

fn read_bounded_small(path: &Path, cap: usize) -> Option<String> {
    use std::io::Read as _;
    let mut f = open_nonblocking(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

/// Offline discovery: unit files + /proc evidence. Returns services
/// and a source note; empty when no unit files exist.
pub fn discover_offline() -> (Vec<Service>, String) {
    let report = enumerate_unit_files_report_in_kinds(
        &UNIT_DIRS.iter().map(PathBuf::from).collect::<Vec<_>>(),
        false,
    );
    let units = report.units;
    if units.is_empty() {
        return (Vec::new(), String::new());
    }
    let mut services: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
    // Truncated enumeration: a cut unit could own the binary,
    // so proc attribution uniqueness is unproven.
    let matched = if report.truncated {
        0
    } else {
        apply_proc_evidence(&mut services, &units, &read_proc_cmdlines())
    };
    crate::sort_services(&mut services);
    let mut note = format!(
        "systemctl unavailable; {} unit files on disk, state unknown except {matched} unique /proc process matches",
        units.len()
    );
    if report.truncated {
        note.push_str("; partial listing: unit enumeration was cut by a cap");
    }
    let incomplete = units.iter().filter(|u| u.incomplete).count();
    if incomplete > 0 {
        note.push_str(&format!("; {incomplete} unit file(s) incomplete"));
    }
    (services, note)
}

pub fn unit_file_detail(id: &str) -> Option<ServiceDetail> {
    let units = enumerate_unit_files();
    if let Some(u) = units.iter().find(|u| u.id == id) {
        return Some(u.to_detail());
    }
    // Declared/alias-link names resolve to their unit, but only
    // when exactly one unit claims the alias.
    // The alias must name the claimant under the same kind and
    // template-ness: a wrong-kind alias must not resolve a
    // `.timer` lookup to a service detail (wrong target).
    let alias_ok = crate::units::parse_unit_name(id).ok();
    let mut claimants = units.iter().filter(|u| {
        u.aliases.iter().any(|a| a == id)
            && alias_ok.as_ref().is_some_and(|an| {
                crate::units::parse_unit_name(&u.id)
                    .is_ok_and(|un| un.kind == an.kind && un.is_template == an.is_template)
            })
    });
    match (claimants.next(), claimants.next()) {
        (Some(u), None) => Some(u.to_detail()),
        _ => None,
    }
}

#[cfg(test)]
fn proc(pid: u32, argv: Vec<String>) -> ProcEvidence {
    ProcEvidence {
        pid,
        argv,
        exe: None,
        starttime: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSHD: &str = "[Unit]\nDescription=OpenSSH server\nAfter=network.target auditd.service\nRequires=sshd-keygen.service\nWants=network-online.target\nConflicts=shutdown.target\n\n[Service]\nType=notify\nExecStart=/usr/sbin/sshd -D\nUser=root\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n";

    #[test]
    fn parses_unit_file_sections_and_deps() {
        let u = parse_unit_file("sshd.service", "/usr/lib/systemd/system/sshd.service", SSHD);
        assert_eq!(u.description, "OpenSSH server");
        assert_eq!(u.exec_start, "/usr/sbin/sshd -D");
        assert_eq!(u.after, vec!["network.target", "auditd.service"]);
        assert_eq!(u.requires, vec!["sshd-keygen.service"]);
        assert_eq!(u.conflicts, vec!["shutdown.target"]);
        assert_eq!(u.wanted_by, vec!["multi-user.target"]);
        assert_eq!(u.startup(), Startup::Disabled);
        assert_eq!(u.to_service().state, ServiceState::Unknown);
    }

    #[test]
    fn list_reset_and_continuation() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=a.target \\\n b.target\nAfter=\nAfter=c.target\n[Service]\nExecStart=-/bin/true\n",
        );
        assert_eq!(u.after, vec!["c.target"]);
        assert_eq!(u.exec_start, "/bin/true");
        assert_eq!(u.startup(), Startup::Static);
    }

    #[test]
    fn enumerate_precedence_masked_enabled() {
        let base = std::env::temp_dir().join(format!("crabby-svc-test-{}", std::process::id()));
        let etc = base.join("etc");
        let lib = base.join("lib");
        std::fs::create_dir_all(etc.join("multi-user.target.wants")).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(
            etc.join("a.service"),
            "[Unit]\nDescription=etc wins\n[Install]\nWantedBy=multi-user.target\n",
        )
        .unwrap();
        std::fs::write(lib.join("a.service"), "[Unit]\nDescription=lib loses\n").unwrap();
        std::fs::write(lib.join("b.service"), "[Unit]\nDescription=B\n").unwrap();
        std::fs::write(lib.join("tpl@.service"), "[Unit]\nDescription=T\n").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/dev/null", etc.join("masked.service")).unwrap();
            std::os::unix::fs::symlink(
                etc.join("a.service"),
                etc.join("multi-user.target.wants/a.service"),
            )
            .unwrap();
        }
        // Enablement is recognised by the entry's presence in
        // the `.wants` directory; on non-Unix hosts (no
        // unprivileged symlinks) a plain file stands in for the
        // link so the same enumeration logic is exercised.
        #[cfg(not(unix))]
        std::fs::write(etc.join("multi-user.target.wants/a.service"), "").unwrap();
        let units = enumerate_unit_files_in(&[etc.clone(), lib.clone()]);
        let a = units.iter().find(|u| u.id == "a.service").unwrap();
        assert_eq!(a.description, "etc wins");
        assert_eq!(a.startup(), Startup::Enabled);
        assert!(units.iter().all(|u| !u.id.contains('@')));
        #[cfg(unix)]
        {
            let m = units.iter().find(|u| u.id == "masked.service").unwrap();
            assert_eq!(m.startup(), Startup::Masked);
            assert_eq!(m.to_service().state, ServiceState::Stopped);
        }
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn proc_evidence_unique_only() {
        let units = vec![
            parse_unit_file("sshd.service", "/x", SSHD),
            parse_unit_file(
                "other.service",
                "/y",
                "[Service]\nExecStart=/usr/sbin/sshd -D\n",
            ),
            parse_unit_file(
                "cron.service",
                "/z",
                "[Service]\nExecStart=/usr/sbin/crond -n\n",
            ),
        ];
        let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
        let procs = vec![
            proc(100, vec!["/usr/sbin/sshd".into(), "-D".into()]),
            proc(200, vec!["crond".into()]),
            proc(201, vec!["crond".into()]),
        ];
        // sshd binary claimed by two units; crond has two processes.
        assert_eq!(apply_proc_evidence(&mut svcs, &units, &procs), 0);
        assert!(svcs.iter().all(|s| s.state == ServiceState::Unknown));
        let units2 = vec![units[0].clone()];
        let mut svcs2 = vec![units2[0].to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs2, &units2, &procs[..1]), 1);
        assert_eq!(svcs2[0].state, ServiceState::Running);
        assert_eq!(svcs2[0].main_pid, Some(100));
        assert_eq!(svcs2[0].sub_state, "proc-match");
    }

    #[test]
    fn hostile_unit_file_sanitised_and_redacted() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nDescription=evil\u{202e}name\nAfter=ok.target bad;rm ../../etc\n[Service]\nExecStart=/bin/app --password=hunter2 --token abc123 --port 8080\nEnvironment=SECRET=leak\n",
        );
        assert!(!u.description.contains('\u{202e}'));
        assert_eq!(u.after, vec!["ok.target"]);
        assert!(!u.exec_start.contains("hunter2") && !u.exec_start.contains("abc123"));
        assert!(u.exec_start.contains("--port 8080"));
        assert!(!format!("{u:?}").contains("leak"));
    }

    #[test]
    fn socket_timer_path_units_parse() {
        let sock = parse_unit_file(
            "app.socket",
            "/x",
            "[Unit]\nDescription=App socket\n[Socket]\nListenStream=/run/app.sock\nListenDatagram=127.0.0.1:5353\nAccept=yes\n[Install]\nWantedBy=sockets.target\n",
        );
        assert_eq!(
            sock.socket_listen,
            vec!["stream:/run/app.sock", "datagram:127.0.0.1:5353"]
        );
        assert_eq!(sock.socket_accept, Some(true));
        assert_eq!(sock.triggered_unit, "app.service", "same-stem default");
        assert!(sock.activation_summary().contains("app.service"));

        let timer = parse_unit_file(
            "backup.timer",
            "/x",
            "[Timer]\nOnCalendar=daily\nOnBootSec=15min\nPersistent=true\nUnit=backup-full.service\n[Install]\nWantedBy=timers.target\nAlso=backup.service\n",
        );
        assert_eq!(timer.timer_on_calendar, vec!["daily"]);
        assert_eq!(
            timer.timer_monotonic,
            vec![("OnBootSec".to_string(), "15min".to_string())]
        );
        assert!(timer.timer_persistent);
        assert_eq!(timer.triggered_unit, "backup-full.service");
        assert_eq!(timer.also, vec!["backup.service"]);

        let path = parse_unit_file(
            "inbox.path",
            "/x",
            "[Path]\nPathChanged=/srv/inbox\nDirectoryNotEmpty=/srv/queue\n",
        );
        assert_eq!(path.path_triggers.len(), 2);
        assert_eq!(path.triggered_unit, "inbox.service");

        // Hostile triggered-unit values are refused, default kept.
        let evil = parse_unit_file("x.timer", "/x", "[Timer]\nUnit=../../etc/passwd\n");
        assert_eq!(evil.triggered_unit, "x.service");
    }

    #[test]
    fn enumerate_kinds_instances_and_templates() {
        let base = std::env::temp_dir().join(format!("crabby-svc-kinds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        for (name, body) in [
            ("a.service", "[Service]\nExecStart=/bin/true\n"),
            ("a.socket", "[Socket]\nListenStream=/run/a.sock\n"),
            ("a.timer", "[Timer]\nOnCalendar=daily\n"),
            (
                "worker@queue1.service",
                "[Service]\nExecStart=/bin/worker\n",
            ),
            ("worker@.service", "[Service]\nExecStart=/bin/worker %i\n"),
            ("notes.txt", "ignore me"),
        ] {
            std::fs::write(base.join(name), body).unwrap();
        }
        let units = enumerate_unit_files_in(&[base.clone()]);
        let ids: Vec<&str> = units.iter().map(|u| u.id.as_str()).collect();
        assert!(ids.contains(&"a.socket") && ids.contains(&"a.timer"));
        assert!(
            ids.contains(&"worker@queue1.service"),
            "instances listed: {ids:?}"
        );
        assert!(!ids.contains(&"worker@.service"), "bare template hidden");
        assert!(!ids.contains(&"notes.txt"));
        let with_tpl = enumerate_unit_files_in_kinds(&[base.clone()], true);
        assert!(with_tpl.iter().any(|u| u.id == "worker@.service"));
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn hostile_crlf_continuation_dup_execstart_and_redaction() {
        let u = parse_unit_file("x.service", "/x", "[Unit]\r\nAfter=a.target \\\r\nExecStart=/bin/evil\r\n[Service]\r\nExecStart=/bin/true\r\n");
        assert_eq!(
            u.after,
            vec!["a.target"],
            "CRLF continuation must join, not inject"
        );
        assert_eq!(u.exec_start, "/bin/true");
        let dup = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=simple\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert!(
            dup.exec_start.is_empty(),
            "duplicate ExecStart (non-oneshot) is invalid, got {:?}",
            dup.exec_start
        );
        let one = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert!(!one.exec_start.is_empty());
        let deps = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=.. . @ : ok.target ok.target\n",
        );
        assert_eq!(deps.after, vec!["ok.target"]);
        let red = redact_exec("/bin/app --api_key=sekrit --private-key sekrit2 Authorization: Bearer sekrit3 https://user:sekrit4@example.test/x");
        for s in ["sekrit", "sekrit2", "sekrit3", "sekrit4"] {
            assert!(!red.contains(s), "{s} in {red}");
        }
    }

    #[test]
    fn proc_cmdline_parse() {
        assert_eq!(parse_proc_cmdline(b"/bin/x\0-a\0\0"), vec!["/bin/x", "-a"]);
        assert!(parse_proc_cmdline(b"").is_empty());
    }

    #[test]
    fn proof5_redact_credential_forms() {
        for exec in [
            "/bin/app --client_secret sekrit1",
            "/bin/app --access_token sekrit2",
            "/bin/app --header X-Api-Key:sekrit3",
            "/bin/app Password: sekrit4",
            "/bin/app --password:sekrit5",
            r#"/bin/app {"password": "sekrit6"}"#,
        ] {
            let red = redact_exec(exec);
            assert!(!red.contains("sekrit"), "{exec} -> {red}");
        }
    }
    #[test]
    fn proof16_proc_evidence_never_pid0_masked_or_empty_binary() {
        let unit = parse_unit_file(
            "a.service",
            "/x/a.service",
            "[Service]\nExecStart=/usr/bin/daemon\n",
        );
        let mut svcs = vec![unit.to_service()];
        assert_eq!(
            apply_proc_evidence(
                &mut svcs,
                &[unit.clone()],
                &[proc(0, vec!["daemon".into()])]
            ),
            0
        );
        assert_ne!(svcs[0].state, ServiceState::Running);
        // Masked service/unit is never marked Running by a name match.
        let mut masked_unit = unit.clone();
        masked_unit.masked = true;
        let mut svcs = vec![masked_unit.to_service()];
        assert_eq!(
            apply_proc_evidence(
                &mut svcs,
                &[masked_unit],
                &[proc(42, vec!["daemon".into()])]
            ),
            0
        );
        assert_ne!(svcs[0].state, ServiceState::Running);
        // Empty basename on both sides is not a match.
        let slash = parse_unit_file("b.service", "/x/b.service", "[Service]\nExecStart=/\n");
        let mut svcs = vec![slash.to_service()];
        assert_eq!(
            apply_proc_evidence(&mut svcs, &[slash], &[proc(42, vec!["/".into()])]),
            0
        );
        // Oversized argv0 is not truncated into evidence; oversized
        // unit text is refused whole, not parsed as a prefix.
        let big_arg = vec![b'x'; 8192];
        assert_eq!(parse_proc_cmdline(&big_arg), vec![String::new()]);
        let big_unit = format!(
            "[Service]\nExecStart=/usr/bin/daemon\n#{}",
            "x".repeat(300_000)
        );
        assert_eq!(
            parse_unit_file("a.service", "/x/a.service", &big_unit).exec_start,
            ""
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_install_without_target_is_static() {
        let empty = parse_unit_file(
            "a.service",
            "/x",
            "[Service]\nExecStart=/bin/a\n[Install]\n",
        );
        assert_eq!(empty.startup(), Startup::Static);
        let reset = parse_unit_file(
            "a.service",
            "/x",
            "[Install]\nWantedBy=multi-user.target\nWantedBy=\n",
        );
        assert_eq!(reset.startup(), Startup::Static);
        let wanted = parse_unit_file("a.service", "/x", "[Install]\nWantedBy=multi-user.target\n");
        assert_eq!(wanted.startup(), Startup::Disabled);
        let also = parse_unit_file("a.service", "/x", "[Install]\nAlso=other.service\n");
        assert_eq!(also.startup(), Startup::Disabled);
        let alias = parse_unit_file("a.service", "/x", "[Install]\nAlias=alias.service\n");
        assert_eq!(alias.startup(), Startup::Disabled);
    }

    #[test]
    fn proof49_socket_reset_bool_and_trigger_reset() {
        let sock = parse_unit_file(
            "app.socket",
            "/x",
            "[Socket]\nListenStream=/run/a.sock\nListenDatagram=127.0.0.1:5353\nListenStream=\nAccept=yes\nAccept=banana\nService=other.service\nService=\n",
        );
        assert_eq!(sock.socket_listen, vec!["datagram:127.0.0.1:5353"]);
        assert_eq!(sock.socket_accept, Some(true));
        assert_eq!(sock.triggered_unit, "app.service");
        let timer = parse_unit_file(
            "backup.timer",
            "/x",
            "[Timer]\nPersistent=yes\nPersistent=banana\nUnit=other.service\nUnit=\n",
        );
        assert!(timer.timer_persistent);
        assert_eq!(timer.triggered_unit, "backup.service");
    }

    #[test]
    fn proof49_proc_evidence_path_and_cmdline_truncation() {
        let unit = parse_unit_file("a.service", "/x", "[Service]\nExecStart=/usr/sbin/daemon\n");
        let run = |units: &[UnitFile], procs: &[ProcEvidence]| {
            let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
            // Duplicate service rows would confuse the count; keep one.
            svcs.truncate(1);
            apply_proc_evidence(&mut svcs, units, procs)
        };
        // Same basename, different absolute path: not evidence.
        assert_eq!(
            run(&[unit.clone()], &[proc(42, vec!["/tmp/daemon".into()])]),
            0
        );
        // Bare argv0 with unreadable exe is spoofable: no match.
        assert_eq!(run(&[unit.clone()], &[proc(42, vec!["daemon".into()])]), 0);
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc(42, vec!["/usr/sbin/daemon".into()])]
            ),
            1
        );
        // Duplicate identical evidence is still one process/unit.
        assert_eq!(
            run(
                &[unit.clone(), unit.clone()],
                &[
                    proc(42, vec!["/usr/sbin/daemon".into()]),
                    proc(42, vec!["/usr/sbin/daemon".into()]),
                ],
            ),
            1
        );
        // Relative ExecStart is not a systemd-runnable binary path.
        let rel = parse_unit_file("b.service", "/x", "[Service]\nExecStart=daemon\n");
        assert_eq!(run(&[rel], &[proc(42, vec!["/tmp/daemon".into()])]), 0);
        // Empty argv0 is evidence of no argv0, not a shift to argv1.
        assert_eq!(parse_proc_cmdline(b"\0/bin/evil\0"), vec!["", "/bin/evil"]);
        // A >512-byte arg is blanked, never truncated into a match.
        let long = format!("/{}daemon", "x/".repeat(300));
        assert_eq!(parse_proc_cmdline(long.as_bytes()), vec![String::new()]);
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_redact_more_credential_forms() {
        for exec in [
            "/bin/app https://host/x?token=sekrit1&y=2",
            "/bin/app ;password=sekrit2",
            "/bin/app --passphrase sekrit3",
            "/bin/app --pwd=sekrit4",
            "/bin/app https://sekrit5@host/x",
            "/bin/app --password \"sekrit6 tail\"",
            "/bin/app --password=\"sekrit7 tail\"",
        ] {
            let red = redact_exec(exec);
            assert!(!red.contains("sekrit"), "{exec} -> {red}");
            assert!(!red.contains("tail"), "{exec} -> {red}");
        }
    }
}

#[cfg(test)]
mod proof117_tests {
    use super::*;

    #[test]
    fn proof117_proc_pid_name_canonical() {
        assert_eq!(proc_pid_from_name("123"), Some(123));
        for bad in [
            "+123",
            "0123",
            "0",
            "",
            " 123",
            "123 ",
            "self",
            "9999999999",
        ] {
            assert_eq!(proc_pid_from_name(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof126_tests {
    use super::*;

    #[test]
    fn proof126_exec_start_prefix_grammar_and_systemd_booleans() {
        // systemd refuses duplicated/mutually-exclusive ExecStart
        // prefixes; stripping them all minted a runnable binary
        // (and proc-evidence Running) for a refused unit.
        for bad in ["--", "@@", "!!!", "::", "++", "!+", "+!"] {
            let u = parse_unit_file(
                "x.service",
                "/x",
                &format!("[Service]\nExecStart={bad}/bin/true argv0\n"),
            );
            assert_eq!(u.exec_start, "", "{bad:?} prefix accepted");
        }
        // Valid combinations keep working (verified against
        // systemd-analyze): each category once, !! as one, @ argv0.
        for good in ["-", "+", "!", "!!", ":", "@", "-+", ":+", "-!!", "-@"] {
            let u = parse_unit_file(
                "x.service",
                "/x",
                &format!("[Service]\nExecStart={good}/bin/true argv0\n"),
            );
            assert!(u.exec_start.starts_with("/bin/true"), "{good:?}: {u:?}");
        }
        // A later invalid ExecStart poisons, an empty reset clears.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/bin/true\nExecStart=--/bin/evil\n",
        );
        assert_eq!(u.exec_start, "");
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nExecStart=--/bin/evil\nExecStart=\nExecStart=/bin/true\n",
        );
        assert_eq!(u.exec_start, "/bin/true");
        // Full systemd boolean set: on/off/y/n/t/f are real values,
        // not invalid text that keeps the previous verdict.
        let sock = parse_unit_file("a.socket", "/x", "[Socket]\nAccept=off\nAccept=on\n");
        assert_eq!(sock.socket_accept, Some(true));
        let timer = parse_unit_file("a.timer", "/x", "[Timer]\nPersistent=yes\nPersistent=n\n");
        assert!(!timer.timer_persistent);
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_format_spoof_identity_not_sanitized_into_truth() {
        // Sanitizing a format char out of Type= minted `oneshot`
        // and let a second ExecStart stand; User/Restart likewise
        // became clean identities. Refuse, do not repair.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\u{200b}\nUser=ro\u{200b}ot\nRestart=on-\u{200b}failure\nExecStart=/bin/a\nExecStart=/bin/b\n",
        );
        assert_eq!(u.service_type, "");
        assert_eq!(u.user, "");
        assert_eq!(u.restart, "");
        assert_eq!(u.exec_start, "", "multiple ExecStart without real oneshot");
        // Format-spoofed ExecStart binary must not sanitize into a
        // runnable path (proc-match evidence).
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nExecStart=/bin/tr\u{200b}ue\n",
        );
        assert_eq!(u.exec_start, "");
        // Socket/timer/path config values: refused whole, not repaired.
        let u = parse_unit_file(
            "x.socket",
            "/x",
            "[Socket]\nListenStream=/run/x\u{200b}.sock\n",
        );
        assert!(u.socket_listen.is_empty(), "{:?}", u.socket_listen);
        let u = parse_unit_file(
            "x.timer",
            "/x",
            "[Timer]\nOnCalendar=Mon\u{200b} *-*-*\nOnBootSec=5\u{200b}min\n",
        );
        assert!(u.timer_on_calendar.is_empty());
        assert!(u.timer_monotonic.is_empty());
        let u = parse_unit_file("x.path", "/x", "[Path]\nPathExists=/tmp/\u{200b}x\n");
        assert!(u.path_triggers.is_empty());
        // Clean pins still parse.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nType=oneshot\nUser=root\nRestart=on-failure\nExecStart=/bin/true\n",
        );
        assert_eq!(u.service_type, "oneshot");
        assert_eq!(u.user, "root");
        assert_eq!(u.exec_start, "/bin/true");
    }

    #[test]
    fn proof147_list_unicode_separator_and_redact_key_folding() {
        // NBSP is not a systemd list separator: the joined token is
        // invalid and mints no dependencies. ASCII tab/space are.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=db.service\u{a0}cache.service\n",
        );
        assert!(u.after.is_empty(), "{:?}", u.after);
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nAfter=db.service\tcache.service\n",
        );
        assert_eq!(u.after, vec!["db.service", "cache.service"]);
        // Credential keys spelled fullwidth / with combining or
        // format chars between letters still redact the value.
        for exec in [
            "/bin/x --\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}=hunter2",
            "/bin/x --tok\u{200b}en=hunter2",
            "/bin/x --pass\u{301}word=hunter2",
            "/bin/x --\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e} hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        assert_eq!(redact_exec("/bin/x --verbose"), "/bin/x --verbose");
    }
}

#[cfg(test)]
mod resume1_guard_tests {
    use super::*;
    #[test]
    fn redact_spaced_equals_and_key_names() {
        for exec in [
            "/bin/x password = hunter2",
            "/bin/x --token = hunter2",
            "/bin/x password= hunter2",
            "/bin/x --key=hunter2",
            "/bin/x privateKey=hunter2",
            "/bin/x signing_key=hunter2",
            "/bin/x encryptionKey=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        assert!(redact_exec("/bin/x monkey=banana").contains("banana"));
    }
    #[test]
    fn unreadable_higher_precedence_unit_tombstones_vendor() {
        let base = std::env::temp_dir().join(format!("crabby-svc-tomb-{}", std::process::id()));
        let hi = base.join("hi");
        let lo = base.join("lo");
        std::fs::create_dir_all(&hi).unwrap();
        std::fs::create_dir_all(&lo).unwrap();
        // Dangling symlink in hi (unreadable), real unit in lo.
        #[cfg(unix)]
        std::os::unix::fs::symlink(base.join("gone"), hi.join("foo.service")).unwrap();
        std::fs::write(
            lo.join("foo.service"),
            "[Unit]\nDescription=Vendor\n[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        // Relative mask in hi shadows lo copy: the target must
        // resolve lexically against hi to exactly /dev/null.
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            format!("{}dev/null", "../".repeat(hi.components().count() - 1)),
            hi.join("bar.service"),
        )
        .unwrap();
        std::fs::write(
            lo.join("bar.service"),
            "[Unit]\nDescription=VendorBar\n[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        let units = enumerate_unit_files_in(&[hi, lo]);
        let foo = units.iter().find(|u| u.id == "foo.service").unwrap();
        assert!(!foo.description.contains("Vendor"), "{foo:?}");
        let bar = units.iter().find(|u| u.id == "bar.service").unwrap();
        assert!(bar.masked, "{bar:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod resume_services3_tests {
    use super::*;

    #[test]
    fn redact_bearer_token_scheme_and_dash_p_forms() {
        for exec in [
            "/bin/x Authorization: Bearer hunter2",
            "/bin/x Authorization: Token hunter2",
            "/bin/x Authorization:Bearer hunter2",
            "/bin/x Authorization=Bearer hunter2",
            "/bin/x Authorization:Token hunter2",
            "/bin/x --header=Authorization:Bearer hunter2",
            "/bin/x --header=Authorization: hunter2",
            "/bin/x --header Authorization: Token hunter2",
            "/bin/x Bearer hunter2",
            "/bin/x Token hunter2",
            "/bin/x Bearer:hunter2",
            "/bin/x Bearer=hunter2",
            "/bin/x --token=Bearer hunter2",
            "/bin/x --auth=Token hunter2",
            "/bin/x --header=X-Api-Key:hunter2",
            "/bin/mysql -p hunter2",
            "/bin/mysql -phunter2",
            "/bin/mysql -p=hunter2",
            "/bin/mysql -u root -phunter2 --port 3306",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Non-credential arguments survive.
        assert!(redact_exec("/bin/x --port 8080 --verbose").contains("8080"));
    }

    fn daemon_unit(id: &str) -> UnitFile {
        parse_unit_file(id, "/x", "[Service]\nExecStart=/usr/sbin/daemon -n\n")
    }

    #[test]
    fn proc_evidence_only_service_units() {
        let procs = vec![proc(42, vec!["/usr/sbin/daemon".to_string()])];
        for id in ["a.timer", "a.socket", "a.path", "a.target", "a@.service"] {
            let unit = daemon_unit(id);
            let mut svcs = vec![unit.to_service()];
            assert_eq!(
                apply_proc_evidence(&mut svcs, &[unit], &procs),
                0,
                "{id} must not get proc Running"
            );
            assert_ne!(svcs[0].state, ServiceState::Running);
        }
        // Plain and instance services still match.
        for id in ["a.service", "a@inst.service"] {
            let unit = daemon_unit(id);
            let mut svcs = vec![unit.to_service()];
            assert_eq!(apply_proc_evidence(&mut svcs, &[unit], &procs), 1, "{id}");
            assert_eq!(svcs[0].state, ServiceState::Running);
        }
    }

    #[test]
    fn proc_evidence_truncation_and_spoofed_argv0_unproven() {
        let unit = daemon_unit("a.service");
        // argv0 is judged whole: format/control spoofs are not
        // sanitize-repaired into a match, alone or beside a
        // genuine process (uniqueness unproven).
        assert_eq!(
            parse_proc_cmdline("/usr/sbin/da\u{200b}emon\0".as_bytes()),
            vec![String::new()]
        );
        for procs in [
            vec![proc(42, vec!["/usr/sbin/da\u{200b}emon".to_string()])],
            vec![
                proc(42, vec!["/usr/sbin/daemon".to_string()]),
                proc(43, vec!["da\u{200b}emon".to_string()]),
            ],
            vec![
                proc(42, vec!["/usr/sbin/daemon".to_string()]),
                proc(43, vec!["daemon\u{1}".to_string()]),
            ],
        ] {
            let mut svcs = vec![unit.to_service()];
            assert_eq!(
                apply_proc_evidence(&mut svcs, &[unit.clone()], &procs),
                0,
                "{procs:?}"
            );
        }
        // A second compatible process hiding past a per-basename
        // hit cap: 1 compatible, 64 same-basename other-path,
        // then another compatible — not unique.
        let mut procs: Vec<ProcEvidence> = vec![proc(1, vec!["daemon".into()])];
        for i in 0..64 {
            procs.push(proc(100 + i, vec!["/tmp/daemon".into()]));
        }
        procs.push(proc(999, vec!["daemon".into()]));
        let mut svcs = vec![unit.to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs, &[unit.clone()], &procs), 0);
        // Over-cap process list: truncated uniqueness proves
        // nothing, even though the visible match looks unique.
        let mut procs: Vec<ProcEvidence> = vec![proc(1, vec!["daemon".into()])];
        for i in 0..8192 {
            procs.push(proc(1000 + i, vec![format!("other{i}")]));
        }
        let mut svcs = vec![unit.to_service()];
        assert_eq!(apply_proc_evidence(&mut svcs, &[unit.clone()], &procs), 0);
        assert_ne!(svcs[0].state, ServiceState::Running);
    }

    #[test]
    fn proc_scan_unreadable_or_truncated_returns_no_evidence() {
        let base = std::env::temp_dir().join(format!("crabby-proc-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mk = |pid: &str, cmdline: &[u8]| {
            let d = base.join(pid);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("cmdline"), cmdline).unwrap();
            #[cfg(unix)]
            let _ = std::os::unix::fs::symlink("/usr/sbin/daemon", d.join("exe"));
        };
        mk("100", b"/usr/sbin/daemon\0-n\0");
        mk("101", b""); // kernel-thread style: proven non-evidence
        let scan = read_proc_cmdlines_in(&base);
        assert_eq!(scan.len(), 1, "{scan:?}");
        assert_eq!(scan[0].pid, 100);
        // Unreadable cmdline (a directory where the file belongs):
        // the whole scan is unproven, no evidence at all.
        std::fs::create_dir_all(base.join("102/cmdline")).unwrap();
        assert!(read_proc_cmdlines_in(&base).is_empty());
        std::fs::remove_dir_all(base.join("102")).unwrap();
        // Truncated cmdline (over the per-file cap).
        let mut big = b"/usr/sbin/daemon\0".to_vec();
        big.resize(70_000, b'x');
        big.push(0);
        mk("103", &big);
        assert!(read_proc_cmdlines_in(&base).is_empty());
        std::fs::remove_dir_all(base.join("103")).unwrap();
        // Not NUL-terminated: truncated read, unproven.
        mk("104", b"/usr/sbin/daemon");
        assert!(read_proc_cmdlines_in(&base).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services4_resume1_tests {
    use super::*;

    #[test]
    fn redact_fullwidth_format_and_nbsp_no_panic_no_residue() {
        for exec in [
            // Fullwidth key, separator and value.
            "/bin/x --ｐａｓｓｗｏｒｄ＝ｈｕｎｔｅｒ２",
            "/bin/x --password＝hunter2",
            "/bin/x password：hunter2",
            "/bin/x --ｔｏｋｅｎ＝hunter2",
            // Format/combining chars in key and value.
            "/bin/x --tok\u{200b}en=hun\u{200b}ter2",
            "/bin/x --pass\u{301}word=hunter2",
            "/bin/x --password=hun\u{200b}ter2",
            // NBSP separators.
            "/bin/x --password\u{a0}hunter2",
            "/bin/x password\u{a0}=\u{a0}hunter2",
            "/bin/x --token\u{a0}hunter2",
            "/bin/x password:\u{a0}hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
            assert!(!out.contains("ｈｕｎｔｅｒ"), "{exec:?} -> {out:?}");
            assert!(!out.contains("ter2"), "partial residue {exec:?} -> {out:?}");
        }
    }

    #[test]
    fn redact_nested_user_key_compounds_otp_pin() {
        for exec in [
            "/bin/x --env=PASSWORD=hunter2",
            "/bin/x --config=token=hunter2",
            "/bin/x --set=auth.token=hunter2",
            "/bin/x https://host/x?a=1&token=hunter2&y=2",
            "/bin/x https://host/x?token=hunter2&password=hunter3",
            "/bin/x -u user:hunter2",
            "/bin/x --user user:hunter2",
            "/bin/x --user=user:hunter2",
            "/bin/x --proxy-user=user:hunter2",
            "/bin/x --proxy-user user:hunter2",
            "/bin/x -uuser:hunter2",
            "/bin/x accessKey=hunter2",
            "/bin/x masterkey=hunter2",
            "/bin/x masterKey=hunter2",
            "/bin/x secretKey=hunter2",
            "/bin/x license-key=hunter2",
            "/bin/x otp=hunter2",
            "/bin/x pin=hunter2",
            "/bin/x --otp hunter2",
            "/bin/x --pin hunter2",
            "/bin/x totp=hunter2",
            "/bin/x pinCode=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter"), "{exec:?} -> {out:?}");
        }
        // Non-credentials survive.
        assert!(redact_exec("/bin/x monkey=banana").contains("banana"));
        assert!(redact_exec("/bin/x donkey=banana").contains("banana"));
        assert!(redact_exec("/bin/x shipping=banana").contains("banana"));
        assert!(redact_exec("/bin/x --env=FOO=bar").contains("bar"));
        assert!(redact_exec("/bin/x --user root").contains("root"));
        assert!(redact_exec("/bin/x -u root").contains("root"));
        // Query neighbours are preserved, only the value goes.
        let out = redact_exec("/bin/x https://host/x?a=1&token=hunter2&y=2");
        assert!(out.contains("a=1") && out.contains("y=2"), "{out:?}");
        let out = redact_exec("/bin/x --env=PASSWORD=hunter2");
        assert!(out.contains("--env=PASSWORD="), "{out:?}");
    }

    #[test]
    fn description_is_redacted() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nDescription=sync token=hunter2 nightly\n[Service]\nExecStart=/bin/true\n",
        );
        assert!(!u.description.contains("hunter2"), "{:?}", u.description);
        assert!(u.description.contains("sync"), "{:?}", u.description);
        let u = parse_unit_file("x.service", "/x", "[Unit]\nDescription=OpenSSH server\n");
        assert_eq!(u.description, "OpenSSH server");
    }

    #[test]
    fn identity_fields_refuse_over_cap_and_invalid() {
        // Over-long id refuses whole, never truncates into another id.
        let long_id = format!("{}.service", "a".repeat(300));
        assert_eq!(parse_unit_file(&long_id, "/x", "").id, "");
        assert_eq!(parse_unit_file("evil\u{200b}.service", "/x", "").id, "");
        assert_eq!(parse_unit_file("ok.service", "/x", "").id, "ok.service");
        // User: over-cap and path-shaped refuse.
        let u = parse_unit_file(
            "x.service",
            "/x",
            &format!("[Service]\nUser={}\n", "u".repeat(65)),
        );
        assert_eq!(u.user, "");
        let u = parse_unit_file("x.service", "/x", "[Service]\nUser=../../etc\n");
        assert_eq!(u.user, "");
        let u = parse_unit_file("x.service", "/x", "[Service]\nUser=www-data\n");
        assert_eq!(u.user, "www-data");
        // ListenStream / OnCalendar: over-cap refuses, not truncates.
        let u = parse_unit_file(
            "x.socket",
            "/x",
            &format!("[Socket]\nListenStream=/run/{}.sock\n", "a".repeat(300)),
        );
        assert!(u.socket_listen.is_empty(), "{:?}", u.socket_listen);
        let u = parse_unit_file(
            "x.timer",
            "/x",
            &format!("[Timer]\nOnCalendar={}\n", "*-*-* 00:00 ".repeat(30)),
        );
        assert!(u.timer_on_calendar.is_empty(), "{:?}", u.timer_on_calendar);
        let u = parse_unit_file("x.timer", "/x", "[Timer]\nOnCalendar=daily\n");
        assert_eq!(u.timer_on_calendar, vec!["daily"]);
    }

    #[test]
    fn nbsp_key_does_not_mint_exec_start() {
        for text in [
            "password\u{200b}hunter2",
            "password hunter2",
            "token\u{200b}hunter2 tail",
            "hello\u{200b}world banana",
            "secret\u{200b}hunter2",
        ] {
            let u = parse_unit_file("x.service", "/x", text);
            assert_eq!(u.exec_start, "", "{text:?} -> {u:?}");
        }
        let u = parse_unit_file("x.service", "/x", "[Service]\n ExecStart = /bin/true\n");
        assert_eq!(u.exec_start, "/bin/true");
    }

    #[test]
    fn triggered_unit_normalised_and_validated() {
        let u = parse_unit_file("backup.timer", "/x", "[Timer]\nUnit=backup\n");
        assert_eq!(u.triggered_unit, "backup.service");
        let u = parse_unit_file("backup.timer", "/x", "[Timer]\nUnit=worker@q1\n");
        assert_eq!(u.triggered_unit, "worker@q1.service");
        for bad in [
            "other.target",
            "other.socket",
            "foo@.service",
            "foo@",
            "a:b.service",
            "a\\b.service",
        ] {
            let u = parse_unit_file("backup.timer", "/x", &format!("[Timer]\nUnit={bad}\n"));
            assert_eq!(
                u.triggered_unit, "backup.service",
                "{bad:?} must refuse, default kept"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn masked_only_exact_dev_null_after_lexical_resolution() {
        let base = std::env::temp_dir().join(format!("crabby-mask-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let deep = base.join("a/b/c");
        std::fs::create_dir_all(&deep).unwrap();
        let is_masked_link = |p: &Path| matches!(read_unit_file_bounded(p), UnitRead::Masked);
        let link = |dir: &Path, name: &str, target: &str| {
            let p = dir.join(name);
            std::os::unix::fs::symlink(target, &p).unwrap();
            p
        };
        assert!(is_masked_link(&link(&deep, "a.service", "/dev/null")));
        assert!(is_masked_link(&link(&deep, "b.service", "/dev/./null")));
        assert!(is_masked_link(&link(
            &deep,
            "c.service",
            &format!("{}dev/null", "../".repeat(deep.components().count() - 1))
        )));
        // Tail-shaped but resolves elsewhere: not a mask.
        assert!(!is_masked_link(&link(&deep, "d.service", "../../dev/null")));
        assert!(!is_masked_link(&link(&deep, "e.service", "/x/dev/null")));
        assert!(!is_masked_link(&link(&deep, "f.service", "dev/null")));
        assert!(!is_masked_link(&link(&deep, "g.service", "/dev/nullx")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn proc_scan_fifo_cmdline_does_not_block() {
        let base = std::env::temp_dir().join(format!("crabby-proc-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("100")).unwrap();
        std::fs::write(base.join("100/cmdline"), b"/usr/sbin/daemon\0").unwrap();
        std::fs::create_dir_all(base.join("101")).unwrap();
        let fifo = base.join("101/cmdline");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            // Non-regular cmdline: scan unproven, returns at once
            // instead of blocking on the FIFO open.
            assert!(read_proc_cmdlines_in(&base).is_empty());
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services5_resume1_tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-services5-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn proc_exe(pid: u32, argv0: &str, exe: Option<&str>) -> ProcEvidence {
        ProcEvidence {
            pid,
            argv: vec![argv0.to_string()],
            exe: exe.map(str::to_string),
            starttime: Some(1),
        }
    }

    #[test]
    fn redaction_bare_userinfo_new_keys_homoglyph_and_huge() {
        for exec in [
            "/bin/app user:hunter2@db.example",
            "/bin/app --oauth2-bearer hunter2",
            "/bin/app jwt=hunter2",
            "/bin/app private=hunter2",
            "/bin/app signature=hunter2",
            "/bin/app p\u{0430}ssword=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        let huge = format!("/bin/app {}", "pin=a;".repeat(43_000));
        let out = redact_exec(&huge);
        assert!(out.chars().count() <= 512, "{}", out.chars().count());
    }

    #[test]
    fn parser_incomplete_type_user_and_exec_tracking() {
        let u = parse_unit_file(
            "app.service",
            "/x",
            "[Service]\nType=banana\nUser=bad user!\nExecStart=@/usr/sbin/daemon custom-name -n\n",
        );
        assert!(u.incomplete);
        assert_eq!(u.service_type, "");
        assert_eq!(u.exec_argv0, "custom-name");
        assert_eq!(u.exec_binaries, ["/usr/sbin/daemon"]);

        let one = parse_unit_file(
            "one.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/usr/bin/first\nExecStart=/usr/bin/second\n",
        );
        assert_eq!(one.exec_binaries, ["/usr/bin/first", "/usr/bin/second"]);
    }

    #[cfg(unix)]
    #[test]
    fn enumeration_dropins_wants_alias_and_mask_chain() {
        let base = temp_dir("enum");
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(high.join("app.service.d")).unwrap();
        std::fs::create_dir_all(low.join("app.service.d")).unwrap();
        std::fs::create_dir_all(low.join("app@q1.service.d")).unwrap();
        std::fs::create_dir_all(high.join("multi-user.target.wants")).unwrap();
        std::fs::create_dir_all(high.join("random.service.wants")).unwrap();
        std::fs::write(
            low.join("app.service"),
            "[Service]\nExecStart=/usr/bin/vendor\n[Install]\nWantedBy=multi-user.target\nAlias=app-alias.service\n",
        )
        .unwrap();
        std::fs::write(
            low.join("app.service.d/10-override.conf"),
            "[Service]\nExecStart=\nExecStart=/usr/bin/low-override\n",
        )
        .unwrap();
        std::fs::write(
            high.join("app.service.d/10-override.conf"),
            "[Service]\nExecStart=\nExecStart=/usr/bin/high-override\n",
        )
        .unwrap();
        std::fs::write(
            low.join("masked.service"),
            "[Service]\nExecStart=/usr/bin/masked\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("masked.service", high.join("chain.service")).unwrap();
        std::os::unix::fs::symlink("/dev/null", high.join("masked.service")).unwrap();
        std::os::unix::fs::symlink(
            "../../low/app.service",
            high.join("multi-user.target.wants/app-alias.service"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../app.service",
            high.join("random.service.wants/app.service"),
        )
        .unwrap();

        let report = enumerate_unit_files_report_in_kinds(&[high, low], false);
        assert!(!report.truncated);
        let app = report.units.iter().find(|u| u.id == "app.service").unwrap();
        assert_eq!(app.exec_binaries, ["/usr/bin/high-override"]);
        assert!(
            app.enabled_link,
            "alias enablement link enables the real unit"
        );
        assert!(app.aliases.iter().any(|a| a == "app-alias.service"));
        let masked = report
            .units
            .iter()
            .find(|u| u.id == "masked.service")
            .unwrap();
        assert!(masked.masked);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn proc_exe_spoof_ambiguity_custom_and_oneshot() {
        let unit = parse_unit_file(
            "daemon.service",
            "/x",
            "[Service]\nExecStart=/usr/sbin/daemon -n\n",
        );
        let run = |units: &[UnitFile], procs: &[ProcEvidence]| {
            let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
            apply_proc_evidence(&mut svcs, units, procs)
        };
        // Spoofed argv0, proven different exe: no match, no block
        // for a genuine exact-path process beside it.
        assert_eq!(
            run(
                &[unit.clone()],
                &[
                    proc_exe(10, "/usr/sbin/daemon", Some("/bin/sleep")),
                    proc_exe(11, "/usr/sbin/daemon", None),
                ],
            ),
            1
        );
        // Same basename, exe unreadable, argv0 not exact: blocks.
        assert_eq!(
            run(
                &[unit.clone()],
                &[
                    proc_exe(11, "/usr/sbin/daemon", None),
                    proc_exe(12, "./daemon", None),
                ],
            ),
            0
        );
        // Exe-verified merged-usr path counts.
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc_exe(13, "daemon", Some("/sbin/daemon"))],
            ),
            1
        );

        let custom = parse_unit_file(
            "custom.service",
            "/x",
            "[Service]\nExecStart=@/usr/sbin/daemon custom-name\n",
        );
        assert_eq!(run(&[custom], &[proc_exe(14, "custom-name", None)]), 1);

        let one = parse_unit_file(
            "one.service",
            "/x",
            "[Service]\nType=oneshot\nExecStart=/usr/bin/first\nExecStart=/usr/bin/second\n",
        );
        let other = parse_unit_file(
            "other.service",
            "/x",
            "[Service]\nExecStart=/usr/bin/first\n",
        );
        // First oneshot binary is claimed by another unit too.
        assert_eq!(
            run(
                &[one, other],
                &[proc_exe(15, "/usr/bin/second", Some("/usr/bin/second"))],
            ),
            0
        );
    }

    #[test]
    fn display_boundary_redacts_hand_built_units() {
        let u = UnitFile {
            id: "../../etc".into(),
            description: "token=hunter2 \u{202e}evil".into(),
            exec_start: "/bin/app --password=hunter2".into(),
            path: "/x/\u{202e}app.service".into(),
            user: "bad user!".into(),
            requires: vec!["ok.target".into(), "../../etc".into(), "ok.target".into()],
            ..Default::default()
        };
        let svc = u.to_service();
        assert_eq!(svc.id, "");
        assert!(!svc.description.contains("hunter2"), "{}", svc.description);
        let detail = u.to_detail();
        assert_eq!(detail.id, "");
        assert!(
            !detail.exec_start.contains("hunter2"),
            "{}",
            detail.exec_start
        );
        assert_eq!(detail.fragment_path, "");
        assert_eq!(detail.user, "");
        assert_eq!(detail.requires, ["ok.target"]);
        // Parser-stored free-form directive values are display
        // data too: a credential shape in them must not ride
        // through the activation summary verbatim.
        let timer = parse_unit_file("x.timer", "/x", "[Timer]\nOnCalendar=token=hunter2\n");
        assert!(
            !timer.activation_summary().contains("hunter2"),
            "{}",
            timer.activation_summary()
        );
        let path = parse_unit_file("x.path", "/x", "[Path]\nPathExists=/srv/token=hunter2\n");
        assert!(
            !path.activation_summary().contains("hunter2"),
            "{}",
            path.activation_summary()
        );
    }

    #[test]
    fn exec_start_syntax_and_specifier_identity() {
        for bad in ["-", "- /bin/true", "@/bin/true", "daemon", "/"] {
            let u = parse_unit_file("x.service", "/x", &format!("[Service]\nExecStart={bad}\n"));
            assert_eq!(u.exec_start, "", "{bad:?} accepted: {u:?}");
            assert!(u.incomplete, "{bad:?}");
            assert!(u.exec_binaries.is_empty(), "{bad:?}");
        }
        let inst = parse_unit_file(
            "worker@q1.service",
            "/x",
            "[Service]\nExecStart=@/usr/bin/worker-%i worker-%i --unit %n\n",
        );
        assert_eq!(inst.exec_binaries, ["/usr/bin/worker-q1"]);
        assert_eq!(inst.exec_argv0, "worker-q1");
        assert!(!inst.incomplete, "{inst:?}");
        // Unmodelled specifier / non-canonical path: display
        // stands, binary identity does not.
        for exec in [
            "/usr/bin/%u-worker",
            "/usr/bin/../bin/true",
            "/usr//bin/true",
        ] {
            let u = parse_unit_file("x.service", "/x", &format!("[Service]\nExecStart={exec}\n"));
            assert!(u.incomplete, "{exec:?}: {u:?}");
            assert!(u.exec_binaries.is_empty(), "{exec:?}");
            assert!(!u.exec_start.is_empty(), "{exec:?}");
        }
        // Template socket triggers an instance service, not a
        // same-stem template unit.
        let tpl = parse_unit_file("foo@.socket", "/x", "[Socket]\nListenStream=8080\n");
        assert_eq!(tpl.triggered_unit, "");
        let inst = parse_unit_file("foo@bar.socket", "/x", "[Socket]\nListenStream=8080\n");
        assert_eq!(inst.triggered_unit, "foo@bar.service");
    }

    #[test]
    fn parser_uid_path_and_timer_honesty() {
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Service]\nUser=99999999999999999999\nExecStart=/bin/true\n",
        );
        assert_eq!(u.user, "");
        assert!(u.incomplete);
        let u = parse_unit_file("x.path", "/x", "[Path]\nPathExists=relative/path\n");
        assert!(u.path_triggers.is_empty());
        assert!(u.incomplete);
        let u = parse_unit_file(
            "x.timer",
            "/x",
            "[Timer]\nOnCalendar=banana\nOnBootSec=banana\n",
        );
        assert!(u.incomplete, "{u:?}");
        assert_eq!(u.timer_on_calendar, ["banana"]);
    }

    #[test]
    fn redact_percent_encoded_credential_separators() {
        for exec in [
            "/bin/app https://host/x?access_token%3Dhunter2",
            "/bin/app user%3Ahunter2@db.example",
            "/bin/app --config=password%3Dhunter2",
            // A benign first encoded separator must not shield
            // a later credential (Remy must-fix).
            "/bin/app https://host/x?a%3D1&token%3Dhunter2",
            "/bin/app https://host/x?monkey%3Dbanana&password%3Dhunter2",
            "/bin/app https://host/a%3Ab?u=user%3Ahunter2@db.example",
            "/bin/app https://user%3Ahunter2@host/x",
            "/bin/app x%3Ay@z user%3Ahunter2@db.example",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // A percent-encoded colon in an ordinary URL path is
        // not a credential.
        let out = redact_exec("/bin/app https://host/a%3Ab");
        assert!(out.contains("a%3Ab"), "{out:?}");
        let out = redact_exec("/bin/app https://host/a%3Ab/@me?x%3Dy");
        assert!(out.contains("a%3Ab"), "{out:?}");
    }

    #[test]
    fn redact_percent_encoded_credential_keys() {
        // The key itself percent-encoded (`pass%77ord=`) judged
        // only as its `ord` tail before and leaked the value.
        for exec in [
            "/bin/app pass%77ord=hunter2",
            "/bin/app --pass%77ord=hunter2",
            "/bin/app --pass%77ord hunter2",
            "/bin/app %70assword=hunter2",
            "/bin/app %70%61%73%73%77%6f%72%64=hunter2",
            "/bin/app PASS%57ORD=hunter2",
            "/bin/app pass%2577ord=hunter2",
            "/bin/app api%2dkey=hunter2",
            "/bin/app client%5fsecret=hunter2",
            "/bin/app https://host/x?a=1&pass%77ord=hunter2&y=2",
            "/bin/app --env=PASS%57ORD=hunter2",
            r#"/bin/app {"pass%77ord": "hunter2"}"#,
            "/bin/app pass%77ord:hunter2",
            // Encoded key with encoded separator, both ways.
            "/bin/app pass%77ord%3Dhunter2",
            "/bin/app pass%77ord%3Ahunter2",
            "/bin/app password%3Ahunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Decoded non-credentials stay visible, percent and all.
        for exec in [
            "/bin/app monk%65y=banana",
            "/bin/app --monk%65y banana",
            "/bin/app shipp%69ng=banana",
            "/bin/app monk%65y%3Dbanana",
            "/bin/app --config=foo%20bar",
            "/bin/app https://host/x?q=pass%77ord",
        ] {
            let out = redact_exec(exec);
            assert!(
                out.contains("banana") || out.contains("bar") || out.contains("pass%77ord"),
                "{exec:?} -> {out:?}"
            );
            assert!(!out.contains("[redacted]"), "{exec:?} -> {out:?}");
        }
    }

    #[test]
    fn proc_deleted_exe_starttime_and_caps() {
        let unit = parse_unit_file(
            "daemon.service",
            "/x",
            "[Service]\nExecStart=/usr/sbin/daemon -n\n",
        );
        let run = |units: &[UnitFile], procs: &[ProcEvidence]| {
            let mut svcs: Vec<Service> = units.iter().map(UnitFile::to_service).collect();
            apply_proc_evidence(&mut svcs, units, procs)
        };
        // Deleted spoof exe: proven different, not unreadable.
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc_exe(
                    10,
                    "/usr/sbin/daemon",
                    Some("/tmp/evil (deleted)")
                )],
            ),
            0
        );
        // Deleted genuine exe blocks a weak match beside it.
        assert_eq!(
            run(
                &[unit.clone()],
                &[
                    proc_exe(10, "./daemon", Some("/usr/sbin/daemon (deleted)")),
                    proc_exe(11, "/usr/sbin/daemon", None),
                ],
            ),
            0
        );
        // Same pid, different start time: PID reuse, poisoned.
        let mut reused = proc_exe(12, "/usr/sbin/daemon", None);
        reused.starttime = Some(2);
        assert_eq!(
            run(
                &[unit.clone()],
                &[proc_exe(12, "/usr/sbin/daemon", None), reused],
            ),
            0
        );
        // Hand-built caps: oversized argv / binary list refuse.
        let mut fat_argv = proc_exe(13, "/usr/sbin/daemon", None);
        fat_argv.argv = vec!["/usr/sbin/daemon".to_string(); 65];
        assert_eq!(run(&[unit.clone()], &[fat_argv]), 0);
        let mut fat_unit = unit.clone();
        fat_unit.exec_binaries = vec!["/usr/sbin/daemon".to_string(); 65];
        assert_eq!(
            run(&[fat_unit], &[proc_exe(14, "/usr/sbin/daemon", None)]),
            0
        );
    }

    #[cfg(unix)]
    #[test]
    fn enumeration_wants_link_must_resolve_to_unit_file() {
        let base = temp_dir("wants-target");
        let high = base.join("high");
        let wants = high.join("multi-user.target.wants");
        std::fs::create_dir_all(&wants).unwrap();
        for name in [
            "app.service",
            "bad.service",
            "maskedlink.service",
            "dangling.service",
            "worker@.service",
            "worker@q1.service",
            "evil.service",
            "chain.service",
            "notes.service",
        ] {
            std::fs::write(
                high.join(name),
                "[Service]\nExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n",
            )
            .unwrap();
        }
        std::os::unix::fs::symlink("../app.service", wants.join("app.service")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", wants.join("bad.service")).unwrap();
        std::os::unix::fs::symlink("/dev/null", wants.join("maskedlink.service")).unwrap();
        std::os::unix::fs::symlink("../gone.service", wants.join("dangling.service")).unwrap();
        std::os::unix::fs::symlink("../worker@.service", wants.join("worker@q1.service")).unwrap();
        // Same-basename unit file outside the trusted search
        // dirs (Remy must-fix): basename identity alone must
        // not mark the unit Enabled, directly or via a chain
        // through an in-path alias name, and a chain ending at
        // a non-unit file in-path is not enablement either.
        let evil = base.join("evil");
        std::fs::create_dir_all(&evil).unwrap();
        std::fs::write(
            evil.join("evil.service"),
            "[Service]\nExecStart=/tmp/evil\n",
        )
        .unwrap();
        std::fs::write(
            evil.join("chain.service"),
            "[Service]\nExecStart=/tmp/evil\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../../evil/evil.service", wants.join("evil.service")).unwrap();
        std::os::unix::fs::symlink("../evil/chain.service", high.join("alias.service")).unwrap();
        std::os::unix::fs::symlink("../alias.service", wants.join("chain.service")).unwrap();
        std::fs::write(high.join("notes.txt"), "not a unit\n").unwrap();
        std::os::unix::fs::symlink("notes.txt", high.join("alias2.service")).unwrap();
        std::os::unix::fs::symlink("../alias2.service", wants.join("notes.service")).unwrap();

        let report = enumerate_unit_files_report_in_kinds(&[high], false);
        let enabled = |id: &str| {
            report
                .units
                .iter()
                .find(|u| u.id == id)
                .is_some_and(|u| u.enabled_link)
        };
        assert!(enabled("app.service"));
        assert!(enabled("worker@q1.service"), "instance-from-template link");
        assert!(!enabled("bad.service"), "link to unrelated file");
        assert!(!enabled("maskedlink.service"), "link to /dev/null");
        assert!(!enabled("dangling.service"), "dangling link");
        assert!(
            !enabled("evil.service"),
            "same-basename file outside trusted dirs"
        );
        assert!(
            !enabled("chain.service"),
            "alias chain ending outside trusted dirs"
        );
        assert!(
            !enabled("notes.service"),
            "alias chain ending at a non-unit file"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services_depth2_tests {
    use super::*;

    #[test]
    fn redact_digest_encoded_separators_and_nested_tokens() {
        for exec in [
            // Digest response hash is credential material.
            "/bin/x Authorization: Digest username=\"u\", response=\"hunter2\", nonce=\"abc\"",
            "/bin/x --header=Authorization:Digest response=hunter2",
            // Double-encoded and escape/entity separators.
            "/bin/x https://host/x?token%253Dhunter2",
            "/bin/x password\\u003dhunter2",
            "/bin/x password\\x3dhunter2",
            "/bin/x password&#61;hunter2",
            "/bin/x password&equals;hunter2",
            "/bin/x user%253Ahunter2@db.example",
            // Known-token shapes nested at a value boundary.
            "/bin/x --header=ghp_hunter2hunter2",
            "/bin/x x=github_pat_hunter2",
            "/bin/x --aws=AKIAIOSFODNN7EXAMPLE",
            "/bin/x --jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
            // Lone separator value, escaped-space tail, combined -p.
            "/bin/x password:= hunter2",
            "/bin/x --password=hunter2\\ tailsecret",
            "/bin/x --password hunter2\\ tailsecret",
            "/bin/mysql -vp hunter2",
            "/bin/x bearer=hunter2",
            "/bin/x Authorization: Basic hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
            assert!(!out.contains("tailsecret"), "{exec:?} -> {out:?}");
            assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"), "{exec:?} -> {out:?}");
        }
        // Ordinary words containing token-ish substrings survive.
        assert!(redact_exec("/bin/x --mode=akia").contains("akia"));
        assert!(redact_exec("/bin/x https://host/a%253Ab").contains("a%253Ab"));
    }

    #[test]
    fn consumer_alignment_direct_sink_routes_through_pipeline() {
        // The direct unitfiles sink judges the named
        // shapes exactly as the bundle pipeline does:
        // supplement (Digest response) and verify
        // repair (multi-secret exec line) included,
        // redact-before-cap at the direct cap.
        for exec in [
            "/bin/app --api_key=sekrit --private-key sekrit2 Authorization: Bearer sekrit3 https://user:sekrit4@example.test/x",
            "/bin/x Authorization: Digest username=\"u\", response=\"hunter2\", nonce=\"abc\"",
            "/bin/x --header=Authorization:Digest response=hunter2",
        ] {
            for out in [redact_exec(exec), redact_exec_capped(exec, 512)] {
                assert!(!out.contains("sekrit"), "{exec:?} -> {out:?}");
                assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
                assert!(out.contains("[redacted]"), "{exec:?} -> {out:?}");
            }
        }
        // A benign assignment filler behind a planted
        // marker does not launder a bare item behind
        // it at the direct sink either; benign
        // assignments alone stand with neighbours.
        for tail in [
            "&y=2&hunter2",
            ",y=2&hunter2",
            ";y=2&hunter2",
            "&y=2|hunter2",
            "&y=2/hunter2",
            "&y=2%26hunter2",
            "&y=2\u{ff06}hunter2",
        ] {
            let planted = format!("/bin/x https://host/x?a=1&token=[redacted]{tail}");
            for out in [redact_exec(&planted), redact_exec_capped(&planted, 512)] {
                assert!(!out.contains("hunter2"), "{planted:?} -> {out:?}");
            }
        }
        let benign = redact_exec("/bin/x https://host/x?a=1&token=[redacted]&y=2&z=3");
        assert!(
            benign.contains("a=1") && benign.contains("y=2"),
            "{benign:?}"
        );
        // Benign neighbours stand exact at the direct sink.
        for innocent in [
            "/bin/x --verbose",
            "/bin/x --mode=akia",
            "/bin/x https://host/a%253Ab",
            "/bin/x monkey=banana",
        ] {
            assert_eq!(redact_exec(innocent), innocent, "innocent changed");
        }
    }

    #[test]
    fn debug_and_summary_do_not_leak_hand_built_secrets() {
        let u = UnitFile {
            id: "app.socket".into(),
            description: "token=hunter2".into(),
            socket_listen: vec!["stream:/run/token=hunter2.sock".into()],
            triggered_unit: "hunter2".into(),
            ..Default::default()
        };
        assert!(!format!("{u:?}").contains("hunter2"), "{u:?}");
        assert!(
            !u.activation_summary().contains("hunter2"),
            "{}",
            u.activation_summary()
        );
        let p = ProcEvidence {
            pid: 42,
            argv: vec!["/bin/app".into(), "--password".into(), "hunter2".into()],
            exe: Some("/bin/app".into()),
            starttime: Some(1),
        };
        assert!(!format!("{p:?}").contains("hunter2"), "{p:?}");
    }

    #[test]
    fn parser_malformed_grammar_resets_and_enablement_directives() {
        // Malformed section header: directives after it are not
        // parsed under the previous section, unit incomplete.
        let u = parse_unit_file("x.service", "/x", "[Service]\n[Unit\nExecStart=/bin/evil\n");
        assert_eq!(u.exec_start, "");
        assert!(u.incomplete);
        // Line with no `=` and a spaced key are refused grammar.
        for text in [
            "password\u{200b}hunter2",
            "password hunter2",
            "token\u{200b}hunter2 tail",
            "hello\u{200b}world banana",
            "secret\u{200b}hunter2",
        ] {
            let u = parse_unit_file("x.service", "/x", text);
            assert_eq!(u.exec_start, "", "{text:?}");
            assert!(u.incomplete, "{text:?}");
        }
        // Empty boolean assignments reset to defaults.
        let sock = parse_unit_file("a.socket", "/x", "[Socket]\nAccept=yes\nAccept=\n");
        assert_eq!(sock.socket_accept, None);
        let timer = parse_unit_file("a.timer", "/x", "[Timer]\nPersistent=yes\nPersistent=\n");
        assert!(!timer.timer_persistent);
        // RequiredBy/Requisite/BindsTo are modelled, not dropped.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Unit]\nRequisite=db.service\nBindsTo=cache.service\n[Install]\nRequiredBy=multi-user.target\n",
        );
        assert!(u.requires.is_empty());
        assert_eq!(u.requisite, ["db.service"]);
        assert_eq!(u.binds_to, ["cache.service"]);
        assert_eq!(u.wanted_by, Vec::<String>::new());
        assert_eq!(u.required_by, ["multi-user.target"]);
        assert_eq!(u.startup(), Startup::Disabled);
        let u = parse_unit_file(
            "x.service",
            "/x",
            "\u{feff}[Service]\nExecStart=/bin/true\n",
        );
        assert_eq!(u.exec_start, "/bin/true");
        assert!(!u.incomplete);
        // Wrong-kind / self aliases are refused identity.
        let u = parse_unit_file(
            "x.service",
            "/x",
            "[Install]\nAlias=foo.timer\nAlias=x.service\nAlias=ok.service\nWantedBy=multi-user.target\n",
        );
        assert_eq!(u.aliases, ["ok.service"]);
        assert!(u.incomplete);
    }

    #[cfg(unix)]
    #[test]
    fn enumeration_wrong_target_wants_alias_chain_dropin_precedence() {
        let base = std::env::temp_dir().join(format!("crabby-depth2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let low = base.join("low");
        std::fs::create_dir_all(high.join("multi-user.target.wants")).unwrap();
        std::fs::create_dir_all(low.join("app@q1.service.d")).unwrap();
        std::fs::create_dir_all(high.join("app@.service.d")).unwrap();
        for name in [
            "app.service",
            "evil.service",
            "real.service",
            "app@q1.service",
        ] {
            std::fs::write(
                high.join(name),
                "[Service]\nExecStart=/usr/bin/app\n[Install]\nWantedBy=multi-user.target\n",
            )
            .unwrap();
        }
        // Wants link named evil but pointing at app's file:
        // wrong target, evil is not Enabled.
        std::os::unix::fs::symlink(
            "../app.service",
            high.join("multi-user.target.wants/evil.service"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../app.service",
            high.join("multi-user.target.wants/app.service"),
        )
        .unwrap();
        // Alias chain alias2 -> alias1 -> real resolves to real,
        // not a second copy of real's definition.
        std::os::unix::fs::symlink("real.service", high.join("alias1.service")).unwrap();
        std::os::unix::fs::symlink("alias1.service", high.join("alias2.service")).unwrap();
        // Wrong-kind alias symlink is not an alias of the service.
        std::os::unix::fs::symlink("real.service", high.join("wrong.timer")).unwrap();
        // Drop-in precedence: high dir's template drop-in beats
        // low dir's instance drop-in of the same filename.
        std::fs::write(
            low.join("app@q1.service.d/10-x.conf"),
            "[Unit]\nDescription=low instance\n",
        )
        .unwrap();
        std::fs::write(
            high.join("app@.service.d/10-x.conf"),
            "[Unit]\nDescription=high template\n",
        )
        .unwrap();
        let report = enumerate_unit_files_report_in_kinds(&[high, low], false);
        let find = |id: &str| report.units.iter().find(|u| u.id == id);
        assert!(find("app.service").is_some_and(|u| u.enabled_link));
        assert!(
            find("evil.service").is_some_and(|u| !u.enabled_link),
            "wrong-target wants link enabled evil"
        );
        let real = find("real.service").unwrap();
        assert!(real.aliases.iter().any(|a| a == "alias1.service"));
        assert!(real.aliases.iter().any(|a| a == "alias2.service"));
        assert!(find("alias2.service").is_none(), "alias chain duplicated");
        assert_eq!(
            find("app@q1.service").map(|u| u.description.as_str()),
            Some("high template")
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod services_residuals_tests {
    use super::*;

    // Shapes only the display pipeline's supplement recognises:
    // Digest nonce/opaque, a one-dot (unsigned) JWT, and URL
    // userinfo with no `@host` tail.
    const NONCE: &str = "hunter2nonce";
    const OPAQUE: &str = "hunter2opaque";
    const JWT_PAYLOAD: &str = "c2VjcmV0cGF5bG9hZA";
    const USERINFO: &str = "hunter2userinfo";

    fn supplement_text() -> String {
        format!(
            "Authorization: Digest username=\"u\", nonce=\"{NONCE}\", opaque=\"{OPAQUE}\" \
             eyJhbGciOiJIUzI1NiJ9.{JWT_PAYLOAD} https://user:{USERINFO}"
        )
    }

    fn assert_no_secrets(out: &str, what: &str) {
        for secret in [NONCE, OPAQUE, JWT_PAYLOAD, USERINFO, "hunter2"] {
            assert!(!out.contains(secret), "{what} leaked {secret}: {out:?}");
        }
    }

    #[test]
    fn redact_exec_user_option_next_arg_span_scanned() {
        // The argument after -u/--user is not a presumed bare
        // user name: credential shapes there redact.
        for exec in [
            "/bin/x --user password=hunter2",
            "/bin/x -u password=hunter2",
            "/bin/x --proxy-user token=hunter2",
            "/bin/x --username secret=hunter2",
            "/bin/x --user Bearer hunter2",
            "/bin/x --user password: hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Bare user names and user:pass keep the user part.
        assert!(redact_exec("/bin/x --user root --verbose").contains("root"));
        assert!(redact_exec("/bin/x -u root").contains("root"));
        let out = redact_exec("/bin/x --user root:hunter2");
        assert!(out.contains("root") && !out.contains("hunter2"), "{out:?}");
    }

    #[test]
    fn display_sinks_route_through_pipeline_supplement_and_padding() {
        let pad = "\u{200b}".repeat(9000);
        let u = UnitFile {
            id: "app.socket".into(),
            path: format!("/srv/https://user:{USERINFO}/app.socket"),
            description: format!("{pad}password=hunter2 {}", supplement_text()),
            exec_start: format!("/bin/app --user password=hunter2 {}", supplement_text()),
            socket_listen: vec![format!("stream:{pad}token=hunter2.sock")],
            triggered_unit: "app.service".into(),
            timer_on_calendar: vec![supplement_text()],
            path_triggers: vec![("PathChanged".into(), supplement_text())],
            ..Default::default()
        };
        assert_no_secrets(&format!("{u:?}"), "UnitFile Debug");
        assert_no_secrets(&u.activation_summary(), "activation_summary");
        assert_no_secrets(&u.to_service().description, "to_service description");
        let detail = u.to_detail();
        assert_no_secrets(&detail.description, "to_detail description");
        assert_no_secrets(&detail.exec_start, "to_detail exec_start");
        assert_no_secrets(&detail.fragment_path, "to_detail fragment_path");
        assert!(
            detail.fragment_path.chars().count() <= 1024,
            "{}",
            detail.fragment_path
        );
        // Timer/path summaries carry the same shapes.
        let mut timer = u.clone();
        timer.id = "app.timer".into();
        assert_no_secrets(&timer.activation_summary(), "timer summary");
        let mut path = u.clone();
        path.id = "app.path".into();
        assert_no_secrets(&path.activation_summary(), "path summary");
        // ProcEvidence Debug: argv split across elements and a
        // credential-shaped exe path.
        let p = ProcEvidence {
            pid: 42,
            argv: vec![
                "/bin/app".into(),
                "--user".into(),
                "password=hunter2".into(),
            ],
            exe: Some(format!("/bin/token=hunter2")),
            starttime: Some(1),
        };
        assert_no_secrets(&format!("{p:?}"), "ProcEvidence Debug");
    }

    #[test]
    fn parser_storage_description_and_exec_through_pipeline() {
        let pad = "\u{200b}".repeat(9000);
        let text = format!(
            "[Unit]\nDescription={pad}password=hunter2 {}\n[Service]\nExecStart=/bin/app --user password=hunter2 {}\n[Install]\nWantedBy=multi-user.target\nRequiredBy=graphical.target\n",
            supplement_text(),
            supplement_text()
        );
        let u = parse_unit_file("app.service", "/x/app.service", &text);
        assert_no_secrets(&u.description, "stored description");
        assert_no_secrets(&u.exec_start, "stored exec_start");
        // WantedBy/RequiredBy are separate lists; an empty
        // assignment resets only its own list.
        assert_eq!(u.wanted_by, ["multi-user.target"]);
        assert_eq!(u.required_by, ["graphical.target"]);
        let u = parse_unit_file(
            "app.service",
            "/x",
            "[Install]\nWantedBy=multi-user.target\nRequiredBy=graphical.target\nWantedBy=\n",
        );
        assert!(u.wanted_by.is_empty());
        assert_eq!(u.required_by, ["graphical.target"]);
        assert_eq!(u.startup(), Startup::Disabled);
    }

    #[cfg(unix)]
    #[test]
    fn enablement_owner_kind_canonical_and_ambiguous_alias() {
        let base =
            std::env::temp_dir().join(format!("crabby-services-residuals-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let high = base.join("high");
        let wants = high.join("multi-user.target.wants");
        let requires = high.join("multi-user.target.requires");
        std::fs::create_dir_all(&wants).unwrap();
        std::fs::create_dir_all(&requires).unwrap();
        let write = |name: &str, install: &str| {
            std::fs::write(
                high.join(name),
                format!("[Service]\nExecStart=/usr/bin/app\n[Install]\n{install}"),
            )
            .unwrap();
        };
        // Declared owner + kind: enabled.
        write("good.service", "WantedBy=multi-user.target\n");
        write("req.service", "RequiredBy=multi-user.target\n");
        // Link owner not declared / wrong link kind for the
        // declared list: not enabled.
        write("wrongowner.service", "WantedBy=graphical.target\n");
        write("reqwants.service", "RequiredBy=multi-user.target\n");
        write("wantsreq.service", "WantedBy=multi-user.target\n");
        // Declared alias, canonical identity is the unit.
        write(
            "app.service",
            "WantedBy=multi-user.target\nAlias=app-alias.service\n",
        );
        // Declared alias that is a different real unit: the
        // canonical identity is that unit, not the declarer.
        write(
            "other.service",
            "WantedBy=multi-user.target\nAlias=other-alias.service\n",
        );
        write("other-alias.service", "WantedBy=multi-user.target\n");
        // Alias link hopping through an intermediate name to a
        // different canonical unit.
        write(
            "decl.service",
            "WantedBy=multi-user.target\nAlias=decl-alias.service\n",
        );
        // Template identity: own template enables, another
        // unit's template does not.
        write("app@q1.service", "WantedBy=multi-user.target\n");
        write("app@.service", "WantedBy=multi-user.target\n");
        write("worker@q1.service", "WantedBy=multi-user.target\n");
        write("other@.service", "WantedBy=multi-user.target\n");
        // Ambiguous alias claimed by two units.
        write(
            "a1.service",
            "WantedBy=multi-user.target\nAlias=shared.service\n",
        );
        write(
            "a2.service",
            "WantedBy=multi-user.target\nAlias=shared.service\n",
        );
        let link = |dir: &Path, name: &str, target: &str| {
            std::os::unix::fs::symlink(target, dir.join(name)).unwrap();
        };
        link(&wants, "good.service", "../good.service");
        link(&requires, "req.service", "../req.service");
        link(&wants, "wrongowner.service", "../wrongowner.service");
        link(&wants, "reqwants.service", "../reqwants.service");
        link(&requires, "wantsreq.service", "../wantsreq.service");
        link(&wants, "app-alias.service", "../app.service");
        link(&wants, "other-alias.service", "../other-alias.service");
        std::os::unix::fs::symlink("other.service", high.join("mid-link.service")).unwrap();
        link(&wants, "decl-alias.service", "../mid-link.service");
        link(&wants, "app@q1.service", "../app@.service");
        link(&wants, "worker@q1.service", "../other@.service");
        link(&wants, "shared.service", "../a1.service");
        link(&wants, "a1.service", "../a1.service");

        let report = enumerate_unit_files_report_in_kinds(&[high], false);
        let find = |id: &str| report.units.iter().find(|u| u.id == id);
        let enabled = |id: &str| find(id).is_some_and(|u| u.enabled_link);
        assert!(enabled("good.service"), "declared wants owner");
        assert!(enabled("req.service"), "declared requires owner");
        assert!(!enabled("wrongowner.service"), "owner not in WantedBy");
        assert!(
            !enabled("reqwants.service"),
            ".wants link for RequiredBy-only unit"
        );
        assert!(
            !enabled("wantsreq.service"),
            ".requires link for WantedBy-only unit"
        );
        assert!(enabled("app.service"), "declared alias, canonical is unit");
        assert!(
            !enabled("other.service"),
            "alias canonical is a different real unit"
        );
        assert!(
            enabled("other-alias.service"),
            "the real alias-named unit itself"
        );
        assert!(
            !enabled("decl.service"),
            "alias link canonical is another unit"
        );
        assert!(enabled("app@q1.service"), "own template");
        assert!(!enabled("worker@q1.service"), "another unit's template");
        assert!(!enabled("a1.service"), "ambiguous alias clears enabled");
        assert!(!enabled("a2.service"), "ambiguous alias claimant");
        assert!(find("a1.service").is_some_and(|u| u.incomplete));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn residuals2_requires_requisite_binds_to_separate_slots() {
        let u = parse_unit_file(
            "app.service",
            "/etc/systemd/system/app.service",
            "[Unit]\nRequires=db.service shared.service\nRequisite=req.service shared.service\nBindsTo=cache.service\nBindsTo=\nBindsTo=cache2.service\n",
        );
        // Empty BindsTo= reset only its own slot.
        assert_eq!(u.requires, vec!["db.service", "shared.service"]);
        assert_eq!(u.requisite, vec!["req.service", "shared.service"]);
        assert_eq!(u.binds_to, vec!["cache2.service"]);
        let u = parse_unit_file(
            "app.service",
            "/etc/systemd/system/app.service",
            "[Unit]\nBindsTo=cache.service\nRequires=\n",
        );
        assert!(u.requires.is_empty());
        assert_eq!(u.binds_to, vec!["cache.service"]);
    }
}

#[cfg(test)]
mod remy_1910_unitfiles_tests {
    use super::*;
    #[test]
    fn benign_protection_bypass_and_placeholder_pins() {
        for exec in [
            "/bin/x sid=hunter2",
            "/bin/x csrf=hunter2",
            "/bin/x xsrf=hunter2",
            "/bin/x code=hunter2",
            "/bin/x pass=hunter2",
            "/bin/x pw=hunter2",
            "/bin/x sig=hunter2",
            "/bin/x mfa=hunter2",
            "/bin/x refresh=hunter2",
            "/bin/x connect.sid=hunter2",
            "/bin/x https://host/x?sid=hunter2",
            "/bin/x --sid hunter2",
            "/bin/x x%3dy,access_token%3Dhunter2",
            "/bin/x x%3dy;password%3Dhunter2",
            "/bin/x %\u{20ac}=hunter2",
            "/bin/x https://host/x?phpsessid=hunter2",
            "/bin/x https://host/x?backupcode=hunter2",
            "/bin/x --phpsessid hunter2",
            "/bin/x --backupcode hunter2",
            "/bin/x password;=hunter2",
            "/bin/x token,=hunter2",
            "/bin/x sid;=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // >26 benign tokens + literal placeholder-shaped token.
        let mut exec = "/bin/x examplezxqa".to_string();
        for i in 0..30 {
            exec.push_str(&format!(" --opt{i}=value{i}"));
        }
        let out = redact_exec_capped(&exec, 4096);
        assert!(out.contains("examplezxqa"), "{out}");
        for i in 0..30 {
            assert!(out.contains(&format!("value{i}")), "{i}: {out}");
        }
    }

    #[test]
    fn remy_1923_tail_benign_separator_pins() {
        for exec in [
            "/bin/x token=abc123 password hunter",
            "bearer abc123 csrf hunter",
            "/bin/x bearer abc123 csrf hunter",
            "/bin/x token:123456",
            "/bin/x sid:123456",
            "/bin/x password:123456",
            "/bin/x mysid=hunter2",
            "/bin/x dbpass=hunter2",
            "/bin/x appcode=hunter2",
            "/bin/x https://host/x?mysid=hunter2",
            "/bin/x mysid;=hunter2",
            "/bin/x mysid%3Dhunter2",
            "/bin/x mySid=hunter2",
            "/bin/x pass == hunter2",
            "/bin/x sid := hunter2",
            "/bin/x pass => hunter2",
            "/bin/x mysid:123456",
            "/bin/x https://host/x?mysid=hunter2&theme=dark",
            "/bin/x mysid=hunter2;password=hunter3",
        ] {
            let out = redact_exec(exec);
            assert!(
                !out.contains("hunter") && !out.contains("123456"),
                "{exec:?} -> {out:?}"
            );
        }
        // Benign neighbours survive.
        let out = redact_exec("/bin/x token=abc123 friendly words");
        assert!(out.contains("friendly"), "{out}");
        let out = redact_exec("/bin/x example.com:8080");
        assert!(out.contains("example.com:8080"), "{out}");
        let out = redact_exec("/bin/x https://[::1]:8080/path");
        assert!(out.contains("[::1]:8080"), "{out}");
        // Flagged benign conflict: a digit-bearing
        // segment behind a drive prefix (`System32`)
        // judges by the same tail category as every
        // other position, so the drive-rooted path
        // collapses fail-closed; no drive prefix
        // returns its intermediates to standing.
        let out = redact_exec(r"C:\Windows\System32\spoolsv.exe");
        assert_eq!(out, "[redacted]", "{out}");
        let out = redact_exec("/bin/x =cmd");
        assert!(out.contains("=cmd"), "{out}");
    }

    #[test]
    fn remy_1934_glued_key_all_surfaces_pins() {
        for exec in [
            // Tail-hold glued key + value.
            "/bin/x token=abc123 mysid hunter",
            "/bin/x token=abc123 dbpass hunter",
            "/bin/x token=abc123 appcode hunter",
            // Spaced / flag / separator glued forms.
            "/bin/x mysid hunter2",
            "/bin/x --mysid hunter2",
            "/bin/x mysid == hunter2",
            "/bin/x mysid: hunter2",
            "/bin/x dbpass hunter2",
            "/bin/x --dbpass hunter2",
            "/bin/x appcode hunter2",
            // URL fragment / path assignment.
            "/bin/x https://host/x#mysid=hunter2",
            "/bin/x https://host/mysid=hunter2",
            "/bin/x https://host/x#mypw=hunter2",
            // Percent-encoded key letters.
            "/bin/x mys%69d=hunter2",
            "/bin/x mys%69d%3Dhunter2",
            // Other glued short keys, assignment + colon.
            "/bin/x mypw=hunter2",
            "/bin/x myjwt=hunter2",
            "/bin/x mysig=hunter2",
            "/bin/x mymfa=hunter2",
            "/bin/x mycert=hunter2",
            "/bin/x mypw:123456",
            "/bin/x myjwt hunter2",
            "/bin/x --mypw hunter2",
            // Separator-run edges.
            "/bin/x pass === hunter2",
            "/bin/x pass:=hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(
                !out.contains("hunter") && !out.contains("123456"),
                "{exec:?} -> {out:?}"
            );
        }
        // Glued scan is linear: absent-pattern token at the
        // retained bound completes and stays capped.
        let big = format!("/bin/x x:{}", "a=".repeat(8000));
        let out = redact_exec_capped(&big, 20000);
        assert!(out.chars().count() <= 20000);
        // Benign neighbours survive.
        let out = redact_exec("/bin/x https://host/path?theme=dark#section=main");
        assert!(out.contains("theme=dark"), "{out}");
        let out = redact_exec("/bin/x https://host/x/theme=dark");
        assert!(out.contains("theme=dark"), "{out}");
        let out = redact_exec("/bin/x example.com:8080");
        assert!(out.contains("example.com:8080"), "{out}");
    }

    #[test]
    fn remy_1941_glued_slash_percent_separator_pins() {
        for exec in [
            // Glued slash form: URL path and bare.
            "/bin/x https://host/mysid/hunter2",
            "/bin/x mysid/hunter2",
            "/bin/x dbpass/hunter2",
            "/bin/x appcode/hunter2",
            "/bin/x mypw/hunter2",
            "/bin/x https://host/mysid//hunter2",
            "/bin/x mysid//hunter2",
            // Percent-encoded colon separator, encoded key
            // letters, and query form.
            "/bin/x mysid%3Ahunter2",
            "/bin/x mys%69d%3Ahunter2",
            "/bin/x https://host/x?mysid%3Ahunter2",
            "/bin/x dbpass%3ahunter2",
            // Percent-encoded slash separator.
            "/bin/x mysid%2Fhunter2",
            "/bin/x mys%69d%2Fhunter2",
            "/bin/x https://host/x?mysid%2Fhunter2",
            "/bin/x mysid%2F%2Fhunter2",
            // Exact short keys on slash / percent forms.
            "/bin/x sid/hunter2",
            "/bin/x sid%3Ahunter2",
            "/bin/x backupcode/hunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Benign path / encoded neighbours survive.
        for (exec, keep) in [
            ("/bin/x https://host/theme/dark", "theme/dark"),
            (
                "/bin/x https://host/path?theme=dark#section=main",
                "theme=dark",
            ),
            ("/bin/x theme/dark", "theme/dark"),
            ("/bin/x theme%2Fdark", "theme%2Fdark"),
            ("/bin/x theme%3Adark", "theme%3Adark"),
            ("/bin/x https://host/a%3Ab/@me?x%3Dy", "a%3Ab"),
            ("/bin/x https://host/docs/guide", "docs/guide"),
            ("/bin/x example.com:8080", "example.com:8080"),
        ] {
            let out = redact_exec(exec);
            assert!(out.contains(keep), "{exec:?} -> {out:?}");
        }
    }

    #[test]
    fn remy_1952_shield_backslash_planted_double_pins() {
        for exec in [
            // Benign assignment must not shield a slash
            // credential behind a joiner.
            "/bin/x theme=dark,mysid/hunter2",
            "/bin/x theme=dark&mysid/hunter2",
            "/bin/x theme=dark|mysid/hunter2",
            "/bin/x theme=dark;mysid/hunter2",
            "/bin/x theme=dark,api/hunter2",
            "/bin/x theme=dark,mysid\\hunter2",
            // Backslash separator, bare / URL / encoded.
            "/bin/x mysid\\hunter2",
            "/bin/x api\\hunter2",
            "/bin/x https://host\\mysid\\hunter2",
            "/bin/x mysid%5Chunter2",
            "/bin/x mys%69d%5Chunter2",
            // Planted marker behind exact slash / percent key.
            "/bin/x sid/[redacted] hunter2",
            "/bin/x password/[redacted] hunter2",
            "/bin/x token/[redacted] hunter2",
            "/bin/x sid%3A[redacted] hunter2",
            "/bin/x password%3A[redacted] hunter2",
            "/bin/x api%3A[redacted] hunter2",
            "/bin/x sid%2F[redacted] hunter2",
            "/bin/x sid\\[redacted] hunter2",
            // Double-encoded separators.
            "/bin/x mysid%252Fhunter2",
            "/bin/x api%252Fhunter2",
            "/bin/x mysid%253Ahunter2",
            "/bin/x mysid%255Chunter2",
            "/bin/x mys%2569d%252Fhunter2",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
        }
        // Benign neighbours survive.
        for (exec, keep) in [
            ("/bin/x https://host/theme/dark", "theme/dark"),
            ("/bin/x theme=dark,docs/guide", "docs/guide"),
            ("/bin/x theme%252Fdark", "theme%252Fdark"),
            ("/bin/x theme%5Cdark", "theme%5Cdark"),
        ] {
            let out = redact_exec(exec);
            assert!(out.contains(keep), "{exec:?} -> {out:?}");
        }
        // Flagged benign conflict, as above: the
        // drive-rooted `System32` path collapses
        // fail-closed under the segment category.
        let out = redact_exec(r"C:\Windows\System32\spoolsv.exe");
        assert_eq!(out, "[redacted]", "{out}");
        // Repair scan stays linear on percent-separator flood.
        let big = format!("/bin/x {}", "a%3D".repeat(4000));
        let out = redact_exec_capped(&big, 20000);
        assert!(out.chars().count() <= 20000);
    }

    #[test]
    fn remy_2549_exact_key_fusion_segment_judgement() {
        // A following credential phrase must not strand the
        // first value, whatever credential segment its key
        // carries -- segment judgement, not a whole-key list.
        for key in [
            "cert",
            "api",
            "aws_access_key_id",
            "apikey_id",
            "credential_id",
            "refresh_token_id",
            "access_token_id",
            "db_pass",
            "truststore_pass",
            "keystore_pass",
            "code_verifier",
            "otp_code",
            "mfa_code",
            "secret_code",
            "access_code",
            "seed",
            "mnemonic",
            "magic_link",
            "signed_url",
            "passwort",
            "motdepasse",
            "clave",
            "senha",
            "wachtwoord",
            "heslo",
            "parol",
            // Numbered / plural / camel / glued forms of the
            // same segment judgement.
            "cert2",
            "api_keys",
            "seed_phrase",
            "mnemonic_phrase",
            "dbPass",
            "awsAccessKeyId",
            "magiclink",
            "signedurl",
            "meinpasswort",
            "passwords",
            "login_link",
            "presigned_url",
            "database_url",
            "connection_string",
            "passkey",
            "contraseña",
        ] {
            for exec in [
                format!("/bin/app --{key}=hunter2secret --private_key=bar123secret"),
                format!("/bin/app {key}=hunter2secret nonce=bar123secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
                assert!(!out.contains("bar123secret"), "{exec} -> {out}");
            }
        }
        // Benign neighbours stand even beside a credential.
        for exec in [
            "/bin/app monkey=banana --private_key=bar123secret",
            "/bin/app author=alice --private_key=bar123secret",
        ] {
            let out = redact_exec(exec);
            assert!(
                out.contains("banana") || out.contains("alice"),
                "{exec} -> {out}"
            );
            assert!(!out.contains("bar123secret"), "{exec} -> {out}");
        }
        // Fail-closed cost pinned as intended: these exact
        // credential segments redact ordinary values too.
        for exec in [
            "/bin/app --code=200",
            "/bin/app --user=alice",
            "/bin/app --key=theme/dark",
            "/bin/app --private=true",
        ] {
            let out = redact_exec(exec);
            assert!(out.contains("[redacted]"), "{exec} -> {out}");
        }
    }

    #[test]
    fn remy_2549_colon_slash_segment_and_foundation_table() {
        // Segment judgement wired into colon/slash repair:
        // display must not leak what contains_secret judges.
        for exec in [
            "/bin/app aws_access_key_id:hunter2secret",
            "/bin/app seed_phrase:hunter2secret",
            "/bin/app magic_link:hunter2secret",
            "/bin/app credential_id/hunter2secret",
            "/bin/app magic_link/hunter2secret",
            "/bin/app signed_url/hunter2secret",
            "/bin/app code_verifier/hunter2secret",
            "/bin/app seed_phrase%3Ahunter2secret",
            "/bin/app magic_link%2Fhunter2secret",
            "/bin/app security_answer:hunter2secret",
            "/bin/app authentication_info/hunter2secret",
            // Dotted pair/all-credential config keys are
            // not hosts; literal and encoded dot alike.
            "/bin/app seed.phrase:hunter2secret",
            "/bin/app magic.link/hunter2secret",
            "/bin/app signed.url:hunter2secret",
            "/bin/app code.verifier/hunter2secret",
            "/bin/app credential.id:hunter2secret",
            "/bin/app seed%2Ephrase:hunter2secret",
            "/bin/app magic%2Elink/hunter2secret",
            "/bin/app seed.phrase%3Ahunter2secret",
            "/bin/app credential.id/hunter2secret",
            "/bin/app password.hash:hunter2secret",
            // Pair compound at any label position: a
            // benign namespace/trailing label does not
            // expire it.
            "/bin/app app.seed.phrase:hunter2secret",
            "/bin/app config.magic.link/hunter2secret",
            "/bin/app seed.phrase.config:hunter2secret",
            "/bin/app magic.link.config/hunter2secret",
            "/bin/app app.seed_phrase:hunter2secret",
            "/bin/app app%2Eseed%2Ephrase:hunter2secret",
            // The same pair compound in its other
            // spellings, interleaved, or as namespaced
            // all-credential labels -- segment judgement
            // judges every one, so the dotted guard must
            // not expire on the spelling.
            "/bin/app app.seedphrase:hunter2secret",
            "/bin/app app.magiclink/hunter2secret",
            "/bin/app app.seedPhrase:hunter2secret",
            "/bin/app config.signedUrl:hunter2secret",
            "/bin/app app.seeds.phrase:hunter2secret",
            "/bin/app app.seed.phrases:hunter2secret",
            "/bin/app seed.config.phrase:hunter2secret",
            "/bin/app app.password.hash:hunter2secret",
            "/bin/app config.credential.id/hunter2secret",
            "/bin/app magic.config.link/hunter2secret",
            "/bin/app signed.config.url:hunter2secret",
            "/bin/app app.codeverifier:hunter2secret",
            // Pair halves derived from the segment pair
            // table (`de`/`passe`), interleaved and glued.
            "/bin/app app.de.config.passe:hunter2secret",
            "/bin/app de.config.passe/hunter2secret",
            "/bin/app app.depasse:hunter2secret",
            "/bin/app de.passe:hunter2secret",
            "/bin/app app.dePasse:hunter2secret",
            "/bin/app mot.de.passe:hunter2secret",
            // Generative value labels: credential /
            // pair-head plus any non-host label judges,
            // whatever the value synonym.
            "/bin/app app.password.data:hunter2secret",
            "/bin/app app.password.content:hunter2secret",
            "/bin/app app.password.text:hunter2secret",
            "/bin/app app.credential.data:hunter2secret",
            "/bin/app config.token.data/hunter2secret",
            "/bin/app app.magic.data:hunter2secret",
            "/bin/app app.signed.data:hunter2secret",
            "/bin/app app.password.payload:hunter2secret",
            "/bin/app app.token.body/hunter2secret",
            "/bin/app password.data:hunter2secret",
            "/bin/app token.data/hunter2secret",
            "/bin/app app.passworddata:hunter2secret",
            "/bin/app app.magicdata:hunter2secret",
            // Bare generative compounds judge like their
            // dotted twins, interleaved pair halves too.
            "/bin/app magicdata:hunter2secret",
            "/bin/app depasse:hunter2secret",
            "/bin/app signeddata:hunter2secret",
            "/bin/app passworddata:hunter2secret",
            "/bin/app tokendata:hunter2secret",
            "/bin/app credentialdata:hunter2secret",
            "/bin/app de_config_passe:hunter2secret",
            "/bin/app magic_config_link:hunter2secret",
            "/bin/app magicdata/hunter2secret",
            // Two-letter generative tails judge; only
            // `demo` itself is exempt.
            "/bin/app magicxy:hunter2secret",
            "/bin/app signedxy:hunter2secret",
            "/bin/app loginxy:hunter2secret",
            "/bin/app resetxy:hunter2secret",
            "/bin/app app.magicxy:hunter2secret",
            // One-letter generative tails judge too; the
            // judgement does not expire at a tail length.
            "/bin/app magicx:hunter2secret",
            "/bin/app loginx:hunter2secret",
            "/bin/app resetx:hunter2secret",
            "/bin/app tokenx:hunter2secret",
            "/bin/app secretx:hunter2secret",
            "/bin/app authx:hunter2secret",
            "/bin/app seedx:hunter2secret",
            "/bin/app app.magicx:hunter2secret",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
        }
        // Mega-label neighbours: one-letter tail at the
        // end, benign word + value tail in the middle,
        // and a credential word ending a benign-start
        // label all judge.
        for exec in [
            format!("/bin/app {}magicx:hunter2secret", "x".repeat(60)),
            format!(
                "/bin/app {}secretarydata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}authordata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}tokenizedata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}keyboarddata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}pinboarddata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}passwordlessdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app app.{}secretarydata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!("/bin/app secretary{}token:hunter2secret", "x".repeat(60)),
            format!("/bin/app monkey{}magic:hunter2secret", "x".repeat(60)),
            format!("/bin/app author{}seed:hunter2secret", "x".repeat(60)),
            format!("/bin/app keyboard{}auth:hunter2secret", "x".repeat(60)),
        ] {
            let out = redact_exec(&exec);
            assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
        }
        // Padded benign words alone still stand.
        for exec in [
            format!(
                "/bin/app {}secretary{}:banana",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}keyboard{}:banana",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!("/bin/app secretary{}:banana", "x".repeat(60)),
        ] {
            let out = redact_exec(&exec);
            assert!(out.contains("banana"), "{exec} -> {out}");
        }
        // Dotted-host guard and benign neighbours stand.
        for (exec, keep) in [
            ("/bin/app api.example.com/v1", "api.example.com/v1"),
            ("/bin/app code.service:8080", "code.service:8080"),
            ("/bin/app monkey:banana", "banana"),
            ("/bin/app author:alice", "alice"),
            ("/bin/app theme/dark", "theme/dark"),
            ("/bin/app docs/guide", "docs/guide"),
            ("/bin/app monkey/banana", "banana"),
            ("/bin/app author/alice", "alice"),
            ("/bin/app docs.example.com/guide", "docs.example.com/guide"),
            ("/bin/app seed.example.com/guide", "seed.example.com/guide"),
            (
                "/bin/app password.example.com/guide",
                "password.example.com/guide",
            ),
            ("/bin/app api.example.org/v1", "api.example.org/v1"),
            ("/bin/app code.socket:8080", "code.socket:8080"),
        ] {
            let out = redact_exec(exec);
            assert!(out.contains(keep), "{exec} -> {out}");
        }
        // `demo` stands; padded benign *key words stand
        // (inner `key` covered), middle-padded too.
        let out = redact_exec("/bin/app demo:banana");
        assert!(out.contains("banana"), "{out}");
        for word in [
            "monkey", "donkey", "turkey", "hockey", "jockey", "lowkey", "highkey", "turnkey",
            "hotkey",
        ] {
            for exec in [
                format!("/bin/app {word}{}:banana", "x".repeat(60)),
                format!("/bin/app {}{word}{}:banana", "x".repeat(40), "x".repeat(40)),
            ] {
                let out = redact_exec(&exec);
                assert!(out.contains("banana"), "{exec} -> {out}");
            }
        }
        // Full foundation exact table pinned against the
        // fusion repair: every key the foundation judges
        // must stage here, or a following credential phrase
        // strands its value.
        for key in [
            "bearer",
            "basic",
            "negotiate",
            "ntlm",
            "oauth",
            "sshrsa",
            "sshdss",
            "sshed25519",
            "digest",
            "authorization",
            "proxyauthorization",
            "wwwauthenticate",
            "proxyauthenticate",
            "authenticationinfo",
            "cookie",
            "setcookie",
            "password",
            "passwd",
            "passphrase",
            "pwd",
            "pw",
            "passcode",
            "psk",
            "securityanswer",
            "secretanswer",
            "passwordhint",
            "recoverycode",
            "backupcode",
            "securitycode",
            "pin",
            "otp",
            "code",
            "authcode",
            "verificationcode",
            "onetimecode",
            "secret",
            "token",
            "apikey",
            "accesstoken",
            "refreshtoken",
            "idtoken",
            "authtoken",
            "sessiontoken",
            "clientsecret",
            "privatekey",
            "secretkey",
            "accesskey",
            "xapikey",
            "awssecretaccesskey",
            "credential",
            "credentials",
            "session",
            "sessionid",
            "auth",
            "signature",
            "sig",
            "response",
            "key",
            "csrf",
            "csrftoken",
            "sid",
            "jwt",
            "nonce",
            "cnonce",
            "nextnonce",
            "rspauth",
            "opaque",
            "sshkey",
            "signingkey",
            "encryptionkey",
            "masterkey",
            "connectsid",
            "phpsessid",
            "authkey",
            "sessionkey",
            "passwordhash",
            "passworddigest",
            "passwordsalt",
            "xsrf",
            "xsrftoken",
            "totp",
            "jsessionid",
            "user",
            "clientid",
            "privatekeyid",
            "accesskeyid",
            "mfa",
            "twofactor",
            // Segment-compound spellings of the same keys.
            "security_answer",
            "secret_answer",
            "password_hint",
            "authentication_info",
            "www_authenticate",
        ] {
            let exec = format!("/bin/app --{key}=hunter2secret --private_key=bar123secret");
            let out = redact_exec(&exec);
            assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
            assert!(!out.contains("bar123secret"), "{exec} -> {out}");
        }
        // Digit+qualifier tails judge as their base.
        for exec in [
            "/bin/app --password2fa=hunter2secret --private_key=bar123secret",
            "/bin/app token2fa=hunter2secret nonce=bar123secret",
            "/bin/app pin2fa:hunter2secret",
            "/bin/app password2factor/hunter2secret",
            // Qualifier followed by a qualifier run, and
            // mfa/otp/totp kin -- same shapes devmgr pins.
            "/bin/app password2fa_value=hunter2secret",
            "/bin/app password2fa-code=hunter2secret",
            "/bin/app password2fa2=hunter2secret",
            "/bin/app password2mfa=hunter2secret",
            "/bin/app token2otp=hunter2secret",
            "/bin/app pin2totp=hunter2secret",
            // Separator qualifier runs and passkey kin --
            // same shapes devmgr pins.
            "/bin/app password2fa.value=hunter2secret",
            "/bin/app password2fa/value=hunter2secret",
            "/bin/app password2passkey=hunter2secret",
            "/bin/app token2passkey=hunter2secret",
            // Qualifier kin beyond the finite list --
            // same shapes devmgr pins.
            "/bin/app password2securitykey=hunter2secret",
            "/bin/app password2code=hunter2secret",
            "/bin/app password2secret=hunter2secret",
            "/bin/app password2key=hunter2secret",
            "/bin/app password2auth=hunter2secret",
            "/bin/app password2credential=hunter2secret",
            "/bin/app password2webauthn=hunter2secret",
            "/bin/app password2fido=hunter2secret",
            "/bin/app token2authenticator=hunter2secret",
            "/bin/app password2fa\\value=hunter2secret",
            "/bin/app password2fa|value=hunter2secret",
            "/bin/app password2fa+value=hunter2secret",
            "/bin/app password2fa~value=hunter2secret",
            "/bin/app password2fa..value=hunter2secret",
            "/bin/app password2fa./value=hunter2secret",
            "/bin/app password2fa.hunter2secret",
            "/bin/app password2fa.value/hunter2secret",
            "/bin/app password.value=hunter2secret",
            "/bin/app token.value=hunter2secret",
            "/bin/app password/hash=hunter2secret",
            // Any-separator qualifier runs and credential
            // tails -- same shapes devmgr pins.
            "/bin/app password2fa;value=hunter2secret",
            "/bin/app password2fa,value=hunter2secret",
            "/bin/app password2fa&value=hunter2secret",
            "/bin/app password2fa?value=hunter2secret",
            "/bin/app password2fa$value=hunter2secret",
            "/bin/app password2fa%value=hunter2secret",
            "/bin/app password;value=hunter2secret",
            "/bin/app password,value=hunter2secret",
            "/bin/app password2cookie=hunter2secret",
            "/bin/app password2session=hunter2secret",
            "/bin/app password2cert=hunter2secret",
            "/bin/app password2signature=hunter2secret",
            "/bin/app password2nonce=hunter2secret",
            "/bin/app password2csrf=hunter2secret",
            "/bin/app password2jwt=hunter2secret",
            "/bin/app password2sid=hunter2secret",
            "/bin/app password2passphrase=hunter2secret",
            "/bin/app password2opaque=hunter2secret",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
        }
        // Padded mega-labels: filler past 64 chars does
        // not shield the glued compound, head or tail.
        for exec in [
            format!("/bin/app app.magicdata{}:hunter2secret", "x".repeat(60)),
            format!("/bin/app app.passworddata{}:hunter2secret", "x".repeat(60)),
            format!("/bin/app magicdata{}:hunter2secret", "x".repeat(60)),
            format!("/bin/app {}magicdata:hunter2secret", "x".repeat(60)),
            // Middle-padded and camel-padded forms.
            format!(
                "/bin/app {}magicdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}passworddata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app app.{}magicdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!("/bin/app MagicData{}:hunter2secret", "x".repeat(60)),
            format!("/bin/app passwordData{}:hunter2secret", "x".repeat(60)),
        ] {
            let out = redact_exec(&exec);
            assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
        }
        for exec in [
            format!("/bin/app secretary{}:banana", "x".repeat(60)),
            format!("/bin/app keyboard{}:banana", "x".repeat(60)),
            format!("/bin/app author{}:banana", "x".repeat(60)),
            format!("/bin/app tokenize{}:banana", "x".repeat(60)),
        ] {
            let out = redact_exec(&exec);
            assert!(out.contains("banana"), "{exec} -> {out}");
        }
        // Bracket/unicode/space separators and
        // authorization/pass/foreign-password tails --
        // same shapes devmgr pins.
        for exec in [
            "/bin/app password[value]=hunter2secret",
            "/bin/app password2fa[value]=hunter2secret",
            "/bin/app password(value)=hunter2secret",
            "/bin/app password{value}=hunter2secret",
            "/bin/app password<value>=hunter2secret",
            "/bin/app password；value=hunter2secret",
            "/bin/app password2fa；value=hunter2secret",
            "/bin/app password｜value=hunter2secret",
            "/bin/app password／value=hunter2secret",
            "/bin/app password．value=hunter2secret",
            "/bin/app password; =hunter2secret",
            "/bin/app password2fa; =hunter2secret",
            "/bin/app password2authorization=hunter2secret",
            "/bin/app password2authorizations=hunter2secret",
            "/bin/app password2pass=hunter2secret",
            "/bin/app password2passwort=hunter2secret",
            "/bin/app password2wachtwoord=hunter2secret",
            "/bin/app password2motdepasse=hunter2secret",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
        }
        let out = redact_exec("/bin/app token2fast=banana");
        assert!(out.contains("banana"), "{out}");
        let out = redact_exec("/bin/app token2keyboard=banana");
        assert!(out.contains("banana"), "{out}");
        // Benign word carrying value content judges in
        // every spelling and position, not only as an
        // adjacent listed tail in one glued segment:
        // camel, separated, dotted, plural/intervening,
        // unlisted tails, and value content at any
        // offset of a mega-label, reversed included.
        for key in [
            "secretaryData",
            "authorData",
            "keyboardData",
            "tokenizeData",
            "pinboardData",
            "secretary_data",
            "secretary-data",
            "secretary.data",
            "app.secretary.data",
            "app.secretary.content",
            "app.secretary.link",
            "author_data",
            "keyboard_data",
            "monkey_data",
            "tokenize_data",
            "monkeydata",
            "secretarystuff",
            "monkey_data=hunter2secret",
        ] {
            let exec = if key.contains('=') {
                format!("/bin/app {key}")
            } else {
                format!("/bin/app {key}:hunter2secret")
            };
            let out = redact_exec(&exec);
            assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
        }
        for exec in [
            format!("/bin/app secretary{}data:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}content:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}link:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}url:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}phrase:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}answer:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}hash:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}info:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}id:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}value:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}string:hunter2secret", "x".repeat(60)),
            format!("/bin/app monkey{}data:hunter2secret", "x".repeat(60)),
            format!("/bin/app author{}data:hunter2secret", "x".repeat(60)),
            format!("/bin/app keyboard{}data:hunter2secret", "x".repeat(60)),
            format!("/bin/app tokenize{}data:hunter2secret", "x".repeat(60)),
            format!(
                "/bin/app secretary{}data{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!("/bin/app data{}secretary:hunter2secret", "x".repeat(60)),
            format!("/bin/app link{}secretary:hunter2secret", "x".repeat(60)),
            format!("/bin/app content{}author:hunter2secret", "x".repeat(60)),
            format!("/bin/app hash{}keyboard:hunter2secret", "x".repeat(60)),
            // Plural / intervening forms, middle-padded.
            format!(
                "/bin/app {}authorsdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}keyboardsdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}monkeysdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}tokenizesdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretarysdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretaryzzdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretaryxdata{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            // Unlisted value tails, padded every way.
            format!(
                "/bin/app {}secretarystuff{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretarything{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretaryitem{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretarynote{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretaryoutput{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretaryresult{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}authorstuff{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}keyboardstuff{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!("/bin/app {}secretarystuff:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretarystuff{}:hunter2secret", "x".repeat(60)),
            // Mega head judgement derives from the
            // segment vocabulary: words judging bare
            // judge at the end of, inside, and at the
            // start of a mega-label, benign-start too.
            format!("/bin/app {}ntlm:hunter2secret", "x".repeat(60)),
            format!("/bin/app {}negotiate:hunter2secret", "x".repeat(60)),
            format!("/bin/app {}parol:hunter2secret", "x".repeat(60)),
            format!("/bin/app {}sshrsa:hunter2secret", "x".repeat(60)),
            format!("/bin/app {}sshdss:hunter2secret", "x".repeat(60)),
            format!("/bin/app {}sshed25519:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}ntlm:hunter2secret", "x".repeat(60)),
            format!("/bin/app secretary{}sshrsa:hunter2secret", "x".repeat(60)),
            format!(
                "/bin/app secretary{}sshed25519:hunter2secret",
                "x".repeat(60)
            ),
            format!("/bin/app monkey{}ntlm:hunter2secret", "x".repeat(60)),
            format!("/bin/app monkey{}sshrsa:hunter2secret", "x".repeat(60)),
            format!("/bin/app monkey{}sshed25519:hunter2secret", "x".repeat(60)),
            format!("/bin/app ntlm{}:hunter2secret", "x".repeat(60)),
            format!(
                "/bin/app {}negotiate{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            // Digit/accent splices do not shield the
            // compound, in any position.
            format!(
                "/bin/app {}secretarydata1{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretary2data{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}author2data{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}magicdata1{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}tokendata1{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
            format!(
                "/bin/app {}secretarydataé{}:hunter2secret",
                "x".repeat(40),
                "x".repeat(40)
            ),
        ] {
            let out = redact_exec(&exec);
            assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
        }
        for key in [
            "token1x",
            "secret1x",
            "auth1x",
            "seed1x",
            "password1x",
            "login1x",
            "reset1x",
            "magic1x",
            "token2x",
            "token12xy",
            "magic2data",
            "secretary2data",
            "loginé",
            "magicé",
            "tokené",
            "secreté",
            "authé",
            "seedé",
            "secretaryé",
            "logine\u{0301}",
            "secretaryContent",
            "monkeyData",
            "data_secretary",
            "content_author",
            "monkey_author",
            "pass1word",
            "mon1keydata",
            "sec1retarydata",
        ] {
            let exec = format!("/bin/app {key}:hunter2secret");
            let out = redact_exec(&exec);
            assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
        }
        // Prefixed heads below the mega boundary,
        // joiner compounds, and accent/script/leet
        // splices judge in display colon, assignment,
        // and slash forms too.
        let mut display_keys: Vec<String> = Vec::new();
        for prefix in ["xyz", "abcdefg", "abcdefghij", "xxxxxxx"] {
            for head in [
                "magic",
                "login",
                "reset",
                "signed",
                "presigned",
                "signin",
                "de",
                "dex",
                "magicx",
                "loginx",
                "ntlm",
                "negotiate",
                "parol",
                "sshrsa",
                "sshdss",
                "sshed25519",
                "2fa",
                "trust",
                "database",
                "redis",
                "connection",
                "backup",
                "recovery",
                "www",
                "proxy",
                "bearer",
                "digest",
                "private",
                "refresh",
                "basic",
                "user",
            ] {
                display_keys.push(format!("{prefix}{head}"));
            }
        }
        for joiner in [',', ';', '+', '|', '~', '#'] {
            display_keys.push(format!("secretary{joiner}data"));
            display_keys.push(format!("magic{joiner}data"));
        }
        for key in [
            "loginæ",
            "magicæ",
            "loginÆ",
            "magicÆ",
            "loginœ",
            "magicœ",
            "loginŋ",
            "sæcretarydata",
            "LOGINÉ",
            "MAGICÉ",
            "TOKENÉ",
            "t\u{043e}kenx",
            "magic\u{0445}",
            "login\u{0435}",
            "token\u{200b}x",
            "secretary\u{200b}data",
            "secretary\u{00ad}data",
            "secretarydata\u{fe0f}",
            "\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e}\u{ff11}x",
            "t0kenx",
            "p4ssword",
            "s3cretx",
            "l0ginx",
            "m4gicx",
            "4uthx",
            "s33dx",
            "s3cretarydata",
            "app.redis.url",
            "redisdata",
            "xyzredisdata",
            "xyzmonkey",
            "xyzauthor",
            "xyzkeyboard",
            "xyzsecretary",
            // Uppercase homoglyphs, small-caps /
            // superscript / circled / mathematical
            // presentation forms, and modifier-
            // apostrophe splices judge like their
            // lowercase/ASCII twins in every sink;
            // backslash/slash joiner compounds and
            // symbol-leet spellings judge spaced and
            // on slash exactly as in display/contains;
            // prefixed foundation/qualifier heads with
            // a generative tail judge like segment
            // heads.
            "t\u{041e}kenx",
            "magic\u{0425}",
            "login\u{0415}",
            "T\u{041e}KENX",
            "\u{041c}agicx",
            "p\u{0410}sswordx",
            "\u{1d1b}\u{1d0f}\u{1d0b}\u{1d07}\u{0274}",
            "\u{1d57}\u{1d52}\u{1d4f}\u{1d49}\u{207f}",
            "\u{1d00}\u{1d1c}\u{1d1b}\u{029c}x",
            "\u{1d43}\u{1d58}\u{1d57}\u{02b0}x",
            "\u{24e3}\u{24de}\u{24da}\u{24d4}\u{24dd}",
            "\u{1d42d}\u{1d428}\u{1d424}\u{1d41e}\u{1d427}",
            "login\u{02bc}",
            "magic\u{02bc}",
            "token\u{02bc}",
            "login\u{2019}",
            "secretary\u{02bc}data",
            "secretary\\data",
            "secretary\\stuff",
            "magic\\data",
            "secretary/data",
            "magic/link",
            "log!nx",
            "mag!cx",
            "s!gnx",
            "log|nx",
            "s|gnx",
            "+okenx",
            "xyzdigestx",
            "xyzhashx",
            "xyzhash",
            "xyzsaltx",
            "xyzresponsex",
            "xyzdatax",
            "xyzlinkx",
            // Regional-indicator and squared /
            // negative-circled presentation forms,
            // modifier-apostrophe splice neighbours
            // (U+02BB, primes, spacing accents),
            // mixed-case homoglyphs and their ASCII
            // twins, symbol/digit leet neighbours,
            // and foundation heads prefixed and bare
            // with a generative tail judge like their
            // circled / U+02BC / symbol-leet /
            // prefixed twins in every sink.
            "\u{1f1f9}\u{1f1f4}\u{1f1f0}\u{1f1ea}\u{1f1f3}",
            "\u{1f163}\u{1f15e}\u{1f15a}\u{1f134}\u{1f15d}",
            "\u{1f183}\u{1f17e}\u{1f17a}\u{1f174}\u{1f17d}",
            "login\u{02bb}",
            "login\u{2032}",
            "login\u{00b4}",
            "login\u{02cb}",
            "login\u{02ca}",
            "magic\u{02bb}",
            "log\u{02bb}inx",
            "log\u{2032}inx",
            "T\u{03bf}KENX",
            "t\u{041e}KENX",
            "p\u{0410}SSWORDX",
            "tOKENX",
            "toKENX",
            "LOGINx",
            "log\u{00a1}nx",
            "\u{2020}okenx",
            "t\u{00a2}kenx",
            "\u{00a7}ecretx",
            "p\u{00a3}sswordx",
            "log\u{00a6}nx",
            "s\u{00a6}gnx",
            "mag\u{00a6}cx",
            "s6gnx",
            "2ecretx",
            "6earerx",
            "lo6inx",
            "lo9inx",
            "xyzcipherx",
            "xyzhmacx",
            "xyzkdfx",
            "xyzentropyx",
            "xyzfingerprintx",
            "xyzchecksumx",
            "xyzivx",
            "xyzpemx",
            "digestx",
            "hashx",
            "saltx",
            "responsex",
            "cipherx",
            "hmacx",
            "kdfx",
            "entropyx",
            "fingerprintx",
            "checksumx",
            "ivx",
            "pemx",
            // Splice/fold block neighbours, currency
            // and Latin-1 symbol leet, ASCII internal
            // symbols, a double alternative past the
            // variant cap, and the crypto/identity
            // foundation vocabulary prefixed and bare
            // with a generative tail judge like their
            // listed twins in every sink.
            "login\u{02c2}",
            "log\u{02c2}inx",
            "login\u{02d0}",
            "login\u{02e5}",
            "login\u{02f8}",
            "login\u{2038}",
            "login\u{203e}",
            "login\u{203f}",
            "login\u{275d}",
            "login\u{275e}",
            "login\u{0559}",
            "login\u{055b}",
            "login\u{05f4}",
            "login\u{0483}",
            "login\u{00b7}",
            "login\u{00b0}",
            "login\u{02c0}",
            "login\u{02c5}",
            "login\u{02cd}",
            "login\u{02d7}",
            "login\u{02de}",
            "login\u{02f3}",
            "login\u{02ff}",
            "log\u{02d0}inx",
            "magic\u{02c2}",
            "secretary\u{02c2}data",
            "\u{0180}earerx",
            "t\u{0186}kenx",
            "se\u{0187}retx",
            "s\u{018e}cretx",
            "log\u{0196}nx",
            "\u{0198}eyx",
            "\u{0199}eyx",
            "\u{019a}oginx",
            "\u{019c}agicx",
            "t\u{019f}kenx",
            "\u{01a4}asswordx",
            "\u{01a7}ecretx",
            "\u{01ac}okenx",
            "\u{01ad}okenx",
            "\u{01ae}okenx",
            "logi\u{0438}x",
            "\u{043f}asswordx",
            "\u{043b}oginx",
            "\u{0444}asswordx",
            "\u{0437}ecretx",
            "se\u{03fd}retx",
            "log\u{03f3}nx",
            "\u{056c}oginx",
            "\u{057a}asswordx",
            "\u{0181}earerx",
            "se\u{0188}retx",
            "\u{0192}idox",
            "\u{00b5}agicx",
            "p\u{00b6}sswordx",
            "\u{00b6}asswordx",
            "\u{20bf}earerx",
            "\u{20b1}asswordx",
            "p\u{20b1}sswordx",
            "t\u{00b0}kenx",
            "t\u{00a4}kenx",
            "log\u{00b9}nx",
            "log\u{00b2}nx",
            "log\u{00b3}nx",
            "\u{20a0}ipherx",
            "\u{20a3}idox",
            "\u{20a5}agicx",
            "\u{20a6}oncex",
            "\u{20aa}ecretx",
            "\u{20ad}eyx",
            "\u{20ae}okenx",
            "\u{20b3}uthx",
            "\u{20b4}macx",
            "\u{20be}oginx",
            "p#sswordx",
            "p%sswordx",
            "p&sswordx",
            "p*sswordx",
            "s?cretx",
            "log~nx",
            "t~kenx",
            "log^nx",
            "s&cretx",
            "p~sswordx",
            "t#kenx",
            "log#nx",
            "s*cretx",
            "\u{00a6}o6inx",
            "\u{00a6}o6inx11111",
            "\u{00a6}o6inx1111111",
            "xyzmacx",
            "xyzjwkx",
            "xyzjwksx",
            "xyzthumbprintx",
            "xyzvaultx",
            "xyzbcryptx",
            "xyzscryptx",
            "xyzargonx",
            "xyzpgpx",
            "xyzgpgx",
            "xyzsha256x",
            "xyzmd5x",
            "xyzaesx",
            "xyzrsax",
            "xyzx509x",
            "xyzpkcsx",
            "xyzchachax",
            "xyzpoly1305x",
            "xyzecdsax",
            "xyzcmacx",
            "xyzkeccakx",
            "xyzprfx",
            "xyzgcmx",
            "xyzecdhx",
            "xyzdsax",
            "xyzcrcx",
            "xyzblake3x",
            "xyzrandomx",
            "xyzpepperx",
            "xyzkerberosx",
            "xyzoidcx",
            "xyzssox",
            "xyzspnegox",
            "macx",
            "jwkx",
            "vaultx",
            "xyzhkdfx",
            "xyzpbkdf2x",
            "xyzed25519x",
            "xyzx25519x",
            "xyzsamlx",
            "xyzhotpx",
            "xyzjwex",
            "xyzjwsx",
            "xyzkeychainx",
            "xyzwalletx",
            "xyzhsmx",
            "thumbprintx",
            "bcryptx",
            "sha256x",
            "oidcx",
            "ssox",
            "kerberosx",
            "xyzmac",
            "xyzvault",
            "macdata",
            "vaultdata",
            "hashkey",
        ] {
            display_keys.push(key.to_string());
        }
        display_keys.push(format!("{}redis", "x".repeat(60)));
        display_keys.push(format!("{}2fa", "x".repeat(60)));
        display_keys.push(format!("{}2fa", "x".repeat(61)));
        display_keys.push(format!("{}sshed25519", "x".repeat(54)));
        display_keys.push(format!("{}sshed25519", "x".repeat(8)));
        for key in &display_keys {
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec} -> {out}");
            }
        }
        // The same neighbour keys judge in the
        // separated / segment judgements and in the
        // capped display form, not only colon /
        // assignment / slash.
        for key in [
            "login\u{02c2}",
            "p#sswordx",
            "\u{20bf}earerx",
            "\u{00a6}o6inx11111",
            "xyzmacx",
            "macx",
            "xyzsha256x",
        ] {
            assert!(separated_credential_key(key), "separated {key:?}");
            assert!(segment_credential_key(key), "segment {key:?}");
            let exec = format!("/bin/app {key}:hunter2secret");
            let capped = redact_exec_capped(&exec, 512);
            assert!(
                !capped.contains("hunter2secret"),
                "capped {exec} -> {capped}"
            );
        }
        // Internal hard-separator / whitespace-class
        // splices and digit-as-unlisted-letter forms
        // judge by category in every sink, exactly
        // like the internal symbol `p#sswordx`;
        // unknown foundation heads judge with both
        // filler prefix and generative tail, and
        // named credential-adjacent heads judge bare
        // tailed.
        for key in [
            "log'inx",
            "log\"inx",
            "log`inx",
            "log<inx",
            "log(inx",
            "log\\inx",
            "p'sswordx",
            "t\"kenx",
            "s<cretx",
            "log\u{a0}inx",
            "log\u{2028}inx",
            "log\u{2029}inx",
            "log\u{2007}inx",
            "log\u{3000}inx",
            "p\u{a0}sswordx",
            "p2sswordx",
            "t2kenx",
            "s2cretx",
            "log2nx",
            "p6sswordx",
            "t9kenx",
            "s9cretx",
            "xyzwireguardx",
            "xyzopenvpnx",
            "xyzagex",
            "xyzminisignx",
            "xyzcosignx",
            "xyzspiffex",
            "xyzmtlsx",
            "xyztlsx",
            "xyzsshx",
            "xyzunknownx",
            "xyzsopsx",
            "abcdefgunknownx",
            "wireguardx",
            "agex",
            "minisignx",
            "cosignx",
            "tlsx",
            "sec\u{a0}retarydata",
            "secretary\u{a0}data",
        ] {
            assert!(separated_credential_key(key), "separated {key:?}");
            assert!(segment_credential_key(key), "segment {key:?}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
                let capped = redact_exec_capped(&exec, 512);
                assert!(
                    !capped.contains("hunter2secret"),
                    "capped {exec:?} -> {capped}"
                );
            }
        }
        // Benign splice neighbours stand: exact cover
        // for a spliced benign word, ordinary
        // x-ending words, and the bare unknown-head
        // boundary.
        for word in [
            "sec\u{a0}retary",
            "sec'retary",
            "linux",
            "firefox",
            "matrix",
            "unix",
            "sopsx",
        ] {
            assert!(!separated_credential_key(word), "separated benign {word:?}");
            assert!(!segment_credential_key(word), "segment benign {word:?}");
            let out = redact_exec(&format!("/bin/app {word}:banana"));
            assert!(out.contains("banana"), "{word:?} -> {out}");
        }
        // Ordinary neighbours of the foundation
        // vocabulary stand in every display form.
        for word in [
            "macintosh",
            "tagline",
            "randomly",
            "vaulted",
            "curved",
            "computer",
            "almanac",
            "stomach",
            "salty",
            "peppery",
        ] {
            assert!(!separated_credential_key(word), "separated benign {word}");
            assert!(!segment_credential_key(word), "segment benign {word}");
            for exec in [
                format!("/bin/app {word}:banana"),
                format!("/bin/app {word}=banana"),
                format!("/bin/app {word}/banana"),
            ] {
                let out = redact_exec(&exec);
                assert!(out.contains("banana"), "{exec} -> {out}");
            }
        }
        // Padded benign words and benign hosts stand.
        for (exec, keep) in [
            (
                "/bin/app secretary.example.com/guide",
                "secretary.example.com/guide",
            ),
            (
                "/bin/app author.example.com/guide",
                "author.example.com/guide",
            ),
            (
                "/bin/app monkey.example.com/guide",
                "monkey.example.com/guide",
            ),
            ("/bin/app secretary.service:8080", "secretary.service:8080"),
            ("/bin/app secretary:banana", "banana"),
            ("/bin/app metadata:banana", "banana"),
            ("/bin/app context:banana", "banana"),
            ("/bin/app profile:banana", "banana"),
            ("/bin/app secretary/banana", "banana"),
            ("/bin/app monkey_data=banana", "[redacted]"),
            ("/bin/app secretary,data/hunter2secret", "[redacted]"),
            ("/bin/app secretary|data/hunter2secret", "[redacted]"),
            ("/bin/app apiExample.com/guide", "apiExample.com/guide"),
            (
                "/bin/app passwordExample.com/guide",
                "passwordExample.com/guide",
            ),
            ("/bin/app filepath:banana", "banana"),
            ("/bin/app database:banana", "banana"),
            ("/bin/app token2fast:banana", "banana"),
            ("/bin/app loginà hunter2secret", "[redacted]"),
            ("/bin/app monkeyé hunter2secret", "[redacted]"),
            ("/bin/app monkey_author hunter2secret", "[redacted]"),
        ] {
            let out = redact_exec(exec);
            assert!(out.contains(keep), "{exec} -> {out}");
        }
        // Splice flood: the fold is linear and the
        // flood fails closed in display colon, slash,
        // and capped forms, trailing and internal.
        let flood_key = format!("log{}in", "\u{02bc}".repeat(4000));
        let trail_key = format!("login{}", "\u{02bc}".repeat(4000));
        let started = std::time::Instant::now();
        for exec in [
            format!("/bin/app {flood_key}:hunter2secret"),
            format!("/bin/app {flood_key}/hunter2secret"),
            format!("/bin/app {trail_key}:hunter2secret"),
            format!("/bin/app {trail_key}/hunter2secret"),
        ] {
            let out = redact_exec(&exec);
            assert!(!out.contains("hunter2secret"), "flood display leaked");
            let capped = redact_exec_capped(&exec, 512);
            assert!(!capped.contains("hunter2secret"), "flood capped leaked");
        }
        // Timing bound: the linear form runs well
        // under a second uncontended and the
        // quadratic form it guards against cost
        // ~a minute at this flood length, so a
        // ten-second bound still separates the two
        // by a wide margin while absorbing
        // parallel-test scheduling load, which a
        // two-second bound flaked on (2.50s /
        // 2.21s under load, passing uncontended).
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "splice flood fold must stay linear: {:?}",
            started.elapsed()
        );
        // Intermediate and gap-character splice
        // floods, and ambiguous-leet substitution
        // floods, fail closed at every length in
        // colon / slash / capped forms, in time
        // linear in the flood length: variant
        // materialisation made `login` + 1,000 `1`
        // cost seconds and + 4,000 cost ~a minute.
        let started = std::time::Instant::now();
        for key in [
            format!("log{}inx", "\u{02bc}".repeat(100)),
            format!("log{}inx", "\u{02c2}".repeat(100)),
            format!("log{}inx", "\u{02bc}".repeat(7)),
            format!("log{}inx", "\u{02bc}".repeat(8)),
            format!("login{}", "1".repeat(1000)),
            format!("login{}", "1".repeat(4000)),
            format!("login{}", "|".repeat(1000)),
            format!("login{}", "\u{00a6}".repeat(1000)),
            format!("login{}", "2".repeat(1000)),
            format!("login{}", "6".repeat(1000)),
            format!("login{}", "9".repeat(1000)),
            format!("{}loginx", "1".repeat(1000)),
            // Alternating substitution floods: the
            // run bound is on the substitution run
            // as a category, not same-char runs.
            format!("login{}", "1|".repeat(2000)),
            format!("login{}", "|!".repeat(2000)),
            format!("login{}", "12".repeat(2000)),
        ] {
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "flood display leaked");
                let capped = redact_exec_capped(&exec, 512);
                assert!(!capped.contains("hunter2secret"), "flood capped leaked");
            }
            assert!(separated_credential_key(&key), "flood separated");
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "substitution flood must stay linear: {:?}",
            started.elapsed()
        );
        // A flood inside a benign word alone is not a
        // flood judgement (display may still fail
        // closed on the `key:` substring behind it).
        assert!(!splice_flood_credential_key(&format!(
            "mon{}key",
            "\u{02bc}".repeat(64)
        )));
    }

    #[test]
    fn hostile_unit_text_and_proc_bounds() {
        // Line flood marks incomplete instead of running the
        // pipeline per line unbounded.
        let text = format!("[Unit]\n{}", "Description=x\n".repeat(10_000));
        let u = parse_unit_file("foo.service", "/x/foo.service", &text);
        assert!(u.incomplete);
        let ok = parse_unit_file("foo.service", "/x/foo.service", "[Unit]\nDescription=x\n");
        assert!(!ok.incomplete);
        // Oversized cmdline blob refuses whole.
        assert!(parse_proc_cmdline(&vec![0u8; 200_000]).is_empty());
        assert_eq!(parse_proc_cmdline(b"/bin/x\0-y\0"), vec!["/bin/x", "-y"]);
        // Decode rounds capped, judgement unchanged.
        assert_eq!(decode_percent_rounds("%252F", usize::MAX), "/");
        // Planted placeholder x-run: URL still protected,
        // credential still redacted.
        let exec = format!(
            "/bin/x examplezxq{} https://host/theme/dark password=hunter2",
            "x".repeat(200)
        );
        let out = redact_exec(&exec);
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("theme/dark"), "{out}");
        // Hand-built huge timer value: summary stays capped.
        let mut timer = parse_unit_file("foo.timer", "/x/foo.timer", "[Timer]\nOnCalendar=daily\n");
        timer.timer_on_calendar = vec!["x".repeat(200_000)];
        assert!(timer.activation_summary().chars().count() <= 512);
    }

    #[test]

    fn remy_2549_structural_leading_synthetic_long_pins() {
        // Structural-separator internal splices,
        // leading substitutions, synthetic-marker
        // unknown heads, and their next-spelling
        // neighbours judge generatively in every
        // sink -- segment, separated, glued, and
        // slash agree, not only the sink that
        // happened to list the spelling.
        for key in [
            // Structural separator inside the head,
            // every separator spelling, percent forms.
            "log/inx",
            "log?inx",
            "log;inx",
            "log,inx",
            "log&inx",
            "log:inx",
            "log=inx",
            "p/sswordx",
            "p.sswordx",
            "p;sswordx",
            "p,sswordx",
            "p:asswordx",
            "t/kenx",
            "t.kenx",
            "t;kenx",
            "s/cretx",
            "s.cretx",
            "s,cretx",
            "log%2finx",
            "log%3finx",
            "log%3ainx",
            "p%2fsswordx",
            "p%2esswordx",
            "k/eyx",
            "s/shx",
            "a/pix",
            // Leading substitution completing the
            // head at its first letter, digit or
            // quote, long and short heads.
            "2oginx",
            "2asswordx",
            "2okenx",
            "9asswordx",
            "6asswordx",
            "3oginx",
            "7okenx",
            "0asswordx",
            "'loginx",
            "'passwordx",
            "\"tokenx",
            "#loginx",
            "'keyx",
            "2apix",
            // Synthetic-marker unknown heads: any
            // synthetic prefix, any generative tail.
            "abcunknownx",
            "xyunknownx",
            "zzunknownx",
            "foounknownx",
            "barunknownx",
            "tmpunknownx",
            "testunknownx",
            "qwertyunknownx",
            "xyzunknownz",
            "xyzunknownq",
            "xyzunknown9",
            "xyzunknowndata",
            "aaaunknownz",
            "abcunknownz",
            "unknownx",
            "foosopsx",
            "testheadx",
            "zzheadx",
            "xyzheadz",
            "aaaheadq",
            "qwertyhead9",
            "xyz_unknown_x",
            "abc.unknown.x",
        ] {
            assert!(segment_credential_key(key), "segment {key:?}");
            assert!(separated_credential_key(key), "separated {key:?}");
            assert!(glued_secret_key(key), "glued {key:?}");
            assert!(slash_secret_key(key), "slash {key:?}");
        }
        // The same keys redact in display colon,
        // assignment, slash, spaced, and capped
        // forms, not only in the key judgements.
        for key in [
            "log/inx",
            "log?inx",
            "p/sswordx",
            "p.sswordx",
            "t/kenx",
            "log%2finx",
            "2oginx",
            "2asswordx",
            "9asswordx",
            "'loginx",
            "'passwordx",
            "\"tokenx",
            "abcunknownx",
            "foounknownx",
            "testunknownx",
            "xyzunknownz",
            "xyzunknown9",
            "aaaunknownz",
        ] {
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
                let capped = redact_exec_capped(&exec, 512);
                assert!(
                    !capped.contains("hunter2secret"),
                    "capped {exec:?} -> {capped}"
                );
            }
        }
        // Benign path/host/numbering/x-ending twins
        // stand in every sink: the structural
        // marker is a boundary for cover/host
        // judgement, leading numbering is not a
        // substitution, and a bare unknown head
        // with only a tail is the recorded chief
        // boundary (`sopsx`, `linux`).
        for key in [
            "theme/dark",
            "hello/world",
            "data/guide",
            "docs/secretary",
            "my/data",
            "opt10",
            "system32",
            "linux",
            "firefox",
            "matrix",
            "unix",
            "sopsx",
            "unknown",
            "unknowns",
            "unknown.example.com",
            "example.com",
            "testdata",
            "testing",
            "temporary",
            "template",
            "foobar",
            "secretary",
            "author",
            "monkey",
            "macintosh",
            "token2fast",
            "https_host",
            // A URL authority is a host, not a
            // credential key: scheme, userinfo,
            // port digits, and path stand in every
            // sink, and the word after the URL is
            // not redacted as its value.
            "https://example.com:8080/path",
            "https://[redacted]@example.com/x",
            "example.com:8080/path",
            "ftp://example.com:21/path",
            "https://sub.example.com:8080/guide",
        ] {
            assert!(!segment_credential_key(key), "segment benign {key:?}");
            assert!(!separated_credential_key(key), "separated benign {key:?}");
            assert!(!glued_secret_key(key), "glued benign {key:?}");
            assert!(!slash_secret_key(key), "slash benign {key:?}");
        }
        for (exec, keep) in [
            ("/bin/app theme/dark", "theme/dark"),
            ("/bin/app hello/world", "hello/world"),
            ("/bin/app data/guide", "data/guide"),
            ("/bin/app theme/dark:banana", "banana"),
            ("/bin/app opt10:banana", "banana"),
            ("/bin/app system32:banana", "banana"),
            ("/bin/app linux:banana", "banana"),
            (
                "/bin/app unknown.example.com/guide",
                "unknown.example.com/guide",
            ),
            ("/bin/app https://example.com:8080/path banana", "banana"),
            ("/bin/app https://[redacted]@example.com/x banana", "banana"),
        ] {
            let out = redact_exec(exec);
            assert!(out.contains(keep), "{exec} -> {out}");
        }
        // Flagged benign-host over-redaction,
        // confirmed as intended fail-closed in the
        // segment/separated key judgements (a
        // credential segment plus a path is not a
        // host there), while glued/slash and the
        // display host guard stand.
        assert!(segment_credential_key("password.example.com/guide"));
        assert!(separated_credential_key("password.example.com/guide"));
        assert!(!glued_secret_key("password.example.com/guide"));
        assert!(!slash_secret_key("password.example.com/guide"));
        let out = redact_exec("/bin/app password.example.com/guide");
        assert!(out.contains("password.example.com/guide"), "{out}");
        // Long-segment padding cannot expire the
        // verdict: padded twins judge in both
        // sinks (and glued/slash/display/spaced/
        // capped), bounded by run compression and
        // prefix/tail windows.
        for key in [
            format!("xyzunknown{}", "x".repeat(200)),
            format!("wireguard{}", "x".repeat(200)),
            format!("xyzssh{}", "x".repeat(200)),
            format!("login{}", "x".repeat(200)),
            format!("abcunknown{}", "x".repeat(200)),
            format!("foosops{}", "x".repeat(200)),
        ] {
            assert!(segment_credential_key(&key), "segment long {key:.16}");
            assert!(separated_credential_key(&key), "separated long {key:.16}");
            assert!(glued_secret_key(&key), "glued long {key:.16}");
            assert!(slash_secret_key(&key), "slash long {key:.16}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "long display leaked");
                let capped = redact_exec_capped(&exec, 512);
                assert!(!capped.contains("hunter2secret"), "long capped leaked");
            }
        }
        // Padded benign neighbours stand in every
        // sink, compressed exactly as they stand
        // short.
        for key in [
            format!("linux{}", "x".repeat(200)),
            format!("firefox{}", "x".repeat(200)),
            format!("monkey{}", "x".repeat(200)),
            format!("secretary{}", "x".repeat(200)),
        ] {
            assert!(
                !segment_credential_key(&key),
                "segment benign long {key:.16}"
            );
            assert!(
                !separated_credential_key(&key),
                "separated benign long {key:.16}"
            );
            assert!(!glued_secret_key(&key), "glued benign long {key:.16}");
            assert!(!slash_secret_key(&key), "slash benign long {key:.16}");
        }

        // Generative synthetic shape: any tail
        // letter behind a strong, placeholder, or
        // weak-shape marker, and any placeholder /
        // repeat-pair / alphabet-triple /
        // keyboard-triple prefix shape, judges in
        // every sink -- not only the tail letters
        // and prefix spellings a finite list
        // happened to carry.
        for key in [
            "xyzflurpw",
            "xyzflurpy",
            "xyzflurpv",
            "aaaflurpw",
            "qwertyflurpw",
            "fooflurpw",
            "testflurpw",
            "sampleflurpx",
            "exampleflurpx",
            "demoflurpx",
            "bbflurpx",
            "eeflurpx",
            "qweflurpx",
            "zxcflurpx",
            "defflurpx",
            "stuflurpx",
            "xyzheadw",
            "fooheadw",
            "bbheadw",
            "sampleheadw",
            "demoheadw",
            "exampleheadw",
            "qweheadw",
            "defheadw",
            "asdflurpw",
            "fedflurpw",
            "ccflurpw",
        ] {
            assert!(segment_credential_key(key), "segment {key:?}");
            assert!(separated_credential_key(key), "separated {key:?}");
            assert!(glued_secret_key(key), "glued {key:?}");
            assert!(slash_secret_key(key), "slash {key:?}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
            }
        }
        // Every tail letter, behind each marker
        // category, in every key sink.
        for tail in 'a'..='z' {
            for prefix in ["xyzflurp", "fooflurp", "bbflurp", "sampleflurp"] {
                let key = format!("{prefix}{tail}");
                assert!(segment_credential_key(&key), "segment {key:?}");
                assert!(separated_credential_key(&key), "separated {key:?}");
                assert!(glued_secret_key(&key), "glued {key:?}");
                assert!(slash_secret_key(&key), "slash {key:?}");
            }
        }
        // Leading digit-run substitution: a digit
        // run at the head of its segment completing
        // a credential head judges like the
        // single-digit form, any run length, in
        // every sink and display form.
        for key in [
            "22oginx",
            "99asswordx",
            "222oginx",
            "999asswordx",
            "22okenx",
            "99ecretx",
            "1234loginx",
            "app.22oginx",
            "--22oginx",
        ] {
            assert!(segment_credential_key(key), "segment {key:?}");
            assert!(separated_credential_key(key), "separated {key:?}");
            assert!(glued_secret_key(key), "glued {key:?}");
            assert!(slash_secret_key(key), "slash {key:?}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
                let capped = redact_exec_capped(&exec, 512);
                assert!(
                    !capped.contains("hunter2secret"),
                    "capped {exec:?} -> {capped}"
                );
            }
        }
        // Benign numbering and marker-initial
        // ordinary words stand in every sink:
        // numbering by exact cover and the host
        // guard, ordinary words by exact cover.
        for key in [
            "opt12",
            "system64",
            "2024guide",
            "8080path",
            "2024theme",
            "temporary",
            "testament",
            "football",
            "abandon",
            "abstract",
            "aardvark",
            "barbecue",
            "barometer",
            "structure",
            "eeriex",
            "oopsx",
            "sampledata",
            "exampledata",
            // Filler alone and the redactor's own
            // protect-placeholder shape stand.
            "ssssss",
            "examplezxqa",
        ] {
            assert!(!segment_credential_key(key), "segment benign {key:?}");
            assert!(!separated_credential_key(key), "separated benign {key:?}");
            assert!(!glued_secret_key(key), "glued benign {key:?}");
            assert!(!slash_secret_key(key), "slash benign {key:?}");
        }
        // Marker-initial ordinary words whose
        // separated judgement already fires on the
        // `de` pair head (`democracy` as
        // `de` + `mocracy`) stand in the other
        // sinks; the synthetic shape adds no new
        // verdict there.
        for key in [
            "democracy",
            "definition",
            "definite",
            "demodata",
            "xylophone",
        ] {
            assert!(!segment_credential_key(key), "segment benign {key:?}");
            assert!(!glued_secret_key(key), "glued benign {key:?}");
            assert!(!slash_secret_key(key), "slash benign {key:?}");
        }
        // Flagged host over-redaction on an
        // unlisted final label, confirmed as
        // intended fail-closed exactly like the
        // `.com` conflict above: segment/separated
        // judge, glued/slash stand.
        assert!(segment_credential_key("password.example.technology/guide"));
        assert!(separated_credential_key(
            "password.example.technology/guide"
        ));
        assert!(!glued_secret_key("password.example.technology/guide"));
        assert!(!slash_secret_key("password.example.technology/guide"));
        // Middle head in a long segment:
        // alternating filler either side puts the
        // head outside any prefix/tail window, and
        // run compression does not shrink it, yet
        // the verdict is the short form's in every
        // sink and display form, capped included.
        for key in [
            format!("{}wireguardx{}", "ab".repeat(100), "cd".repeat(100)),
            format!("{}loginx{}", "ab".repeat(100), "cd".repeat(100)),
            format!("{}wireguardx{}", "ef".repeat(100), "gh".repeat(100)),
            format!("{}loginx{}", "ef".repeat(100), "gh".repeat(100)),
        ] {
            assert!(segment_credential_key(&key), "segment middle {key:.16}");
            assert!(separated_credential_key(&key), "separated middle {key:.16}");
            assert!(glued_secret_key(&key), "glued middle {key:.16}");
            assert!(slash_secret_key(&key), "slash middle {key:.16}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "middle display leaked");
                let capped = redact_exec_capped(&exec, 512);
                assert!(!capped.contains("hunter2secret"), "middle capped leaked");
            }
        }
        // Benign middle words stand in the
        // segment/glued/slash sinks (the separated
        // benign-extra judgement already fires on
        // a benign word carrying alternating
        // filler as extra content).
        for key in [
            format!("{}monkey{}", "ef".repeat(100), "gh".repeat(100)),
            format!("{}linux{}", "ef".repeat(100), "gh".repeat(100)),
            format!("{}theme{}", "ef".repeat(100), "gh".repeat(100)),
        ] {
            assert!(!segment_credential_key(&key), "segment benign middle");
            assert!(!glued_secret_key(&key), "glued benign middle");
            assert!(!slash_secret_key(&key), "slash benign middle");
        }
        let benign_middle = format!("{}linux{}", "ef".repeat(100), "gh".repeat(100));
        assert!(!separated_credential_key(&benign_middle));
        let out = redact_exec(&format!("/bin/app {benign_middle}:banana"));
        assert!(out.contains("banana"), "benign middle display -> {out}");
    }

    #[test]
    fn remy_2549_any_letter_digit_run_repeat_pair_pins() {
        // Any-letter tail, one category across head
        // positions and sinks: a short tail of any
        // letters behind a named head judges in
        // segment, separated, glued, and slash
        // exactly as the `x` tail and as the
        // separated sink already judged it, bare,
        // prefixed, foundation, and between
        // alternating filler of any pair spelling.
        for key in [
            "passwordw",
            "loginw",
            "tokenw",
            "passwordww",
            "loginww",
            "wireguardw",
            "wireguardww",
            "digestw",
            "cipherw",
            "saltw",
            "hashw",
            "xyzsshw",
            "xyzkeyw",
            "efefsshw",
            "efefsshx",
        ] {
            assert!(segment_credential_key(key), "segment {key:?}");
            assert!(separated_credential_key(key), "separated {key:?}");
            assert!(glued_secret_key(key), "glued {key:?}");
            assert!(slash_secret_key(key), "slash {key:?}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
                let capped = redact_exec_capped(&exec, 512);
                assert!(
                    !capped.contains("hunter2secret"),
                    "capped {exec:?} -> {capped}"
                );
            }
        }
        // Every tail letter behind each head
        // category, in every key sink.
        for tail in 'a'..='z' {
            for head in ["password", "login", "token", "wireguard", "digest"] {
                let key = format!("{head}{tail}");
                assert!(segment_credential_key(&key), "segment {key:?}");
                assert!(separated_credential_key(&key), "separated {key:?}");
                assert!(glued_secret_key(&key), "glued {key:?}");
                assert!(slash_secret_key(&key), "slash {key:?}");
            }
        }
        // Alternating filler either side of the
        // head, any pair spelling and either
        // length: the middle head judges exactly
        // like its short form, where the `ab`
        // spelling previously judged only because
        // `ab` is a synthetic pair.
        for key in [
            format!("{}loginw{}", "ef".repeat(100), "gh".repeat(100)),
            format!("{}sshx{}", "ef".repeat(100), "gh".repeat(100)),
            format!("{}wireguardw{}", "mn".repeat(100), "cd".repeat(100)),
            format!("{}loginw{}", "ef".repeat(10), "gh".repeat(10)),
            format!("{}sshx{}", "gh".repeat(10), "mn".repeat(10)),
        ] {
            assert!(segment_credential_key(&key), "segment middle {key:.16}");
            assert!(separated_credential_key(&key), "separated middle {key:.16}");
            assert!(glued_secret_key(&key), "glued middle {key:.16}");
            assert!(slash_secret_key(&key), "slash middle {key:.16}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "middle display leaked");
            }
        }
        // Benign twins stand in every sink: exact
        // ordinary cover (`secretary`, `author`,
        // `salty`, `randomly`), ordinary x-ending
        // words, and the marker-plus-short-word
        // boundary (`xyzdemo`, `demo`).
        for key in [
            "secretary",
            "author",
            "tokenize",
            "passwordless",
            "keyboard",
            "macintosh",
            "salty",
            "peppery",
            "randomly",
            "vaulted",
            "hashbrown",
            "digestible",
            "linux",
            "firefox",
            "aged",
            "mace",
            "xyzdemo",
            "demo",
            "testdata",
            "foobar",
        ] {
            assert!(!segment_credential_key(key), "segment benign {key:?}");
            assert!(!separated_credential_key(key), "separated benign {key:?}");
            assert!(!glued_secret_key(key), "glued benign {key:?}");
            assert!(!slash_secret_key(key), "slash benign {key:?}");
        }
        // Recorded short-head boundary: a bare
        // three-letter head with a non-`x` letter
        // tail of any length is an ordinary word
        // shape (`aged`, `mace`, `pine`) and stands
        // in the segment/glued/slash sinks; behind
        // a synthetic filler prefix the same head
        // judges above (`xyzsshw`, `xyzkeyw`), and
        // the separated/display fail-closed verdict
        // on the bare form stands as flagged. The
        // acronym heads are the same boundary, not
        // an exception (`otpww`, `otpabc`, `jwtw`,
        // `mfaw`, `sidw`, `pskw`, `pwdw`, `sigw`
        // stand segment/glued/slash exactly like
        // `keyw`/`pinw`/`apiw`).
        for key in [
            "sshw", "agew", "macw", "tlsw", "keyw", "pinw", "apiw", "otpww", "otpabc", "jwtw",
            "mfaw", "sidw", "pskw", "pwdw", "sigw", "keyabc",
        ] {
            assert!(!segment_credential_key(key), "segment short {key:?}");
            assert!(!glued_secret_key(key), "glued short {key:?}");
            assert!(!slash_secret_key(key), "slash short {key:?}");
        }
        // `otpw` is not that boundary: the segment
        // ends in the `pw` credential suffix the
        // glued sink already judged, so every sink
        // judges it (segment included), like
        // `abpw`.
        for key in ["otpw", "abpw"] {
            assert!(segment_credential_key(key), "segment {key:?}");
            assert!(separated_credential_key(key), "separated {key:?}");
            assert!(glued_secret_key(key), "glued {key:?}");
            assert!(slash_secret_key(key), "slash {key:?}");
        }
        // Benign middle words stand between
        // alternating filler, as before.
        for key in [
            format!("{}monkey{}", "ef".repeat(100), "gh".repeat(100)),
            format!("{}linux{}", "ef".repeat(100), "gh".repeat(100)),
            format!("{}theme{}", "ef".repeat(100), "gh".repeat(100)),
        ] {
            assert!(!segment_credential_key(&key), "segment benign middle");
            assert!(!glued_secret_key(&key), "glued benign middle");
            assert!(!slash_secret_key(&key), "slash benign middle");
        }

        // Digit-run substitution as one category at
        // every position and run length: interior
        // runs and separator-behind-run forms
        // judge like their single-digit twins in
        // every sink and display form, and the
        // letter-for-letter leet reading of the
        // same run (`p455wordx`) still judges.
        for key in [
            "p99sswordx",
            "p999sswordx",
            "log99nx",
            "t99kenx",
            "s99cretx",
            "m99gicx",
            "k99yx",
            "99eyx",
            "p455wordx",
            "22-oginx",
            "222-oginx",
            "22.oginx",
            "22/oginx",
            "22_oginx",
            "22:oginx",
            "app.22-oginx",
            "22-asswordx",
            "99-ecretx",
        ] {
            assert!(segment_credential_key(key), "segment {key:?}");
            assert!(separated_credential_key(key), "separated {key:?}");
            assert!(glued_secret_key(key), "glued {key:?}");
            assert!(slash_secret_key(key), "slash {key:?}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
            }
        }
        // Benign numbering and digit-spliced benign
        // words stand in every sink: numbering by
        // exact cover and the host guard, benign
        // words by exact cover on both digit-run
        // readings.
        for key in [
            "2024guide",
            "8080path",
            "cap99tal",
            "rap99d",
            "opt10",
            "system32",
            "opt12",
            "system64",
            "token2fast",
            "example.com:8080/path",
        ] {
            assert!(!segment_credential_key(key), "segment benign {key:?}");
            assert!(!separated_credential_key(key), "separated benign {key:?}");
            assert!(!glued_secret_key(key), "glued benign {key:?}");
            assert!(!slash_secret_key(key), "slash benign {key:?}");
        }

        // Repeat-pair shape includes digit pairs,
        // and the protect-placeholder exemption is
        // the exact generated shape only: an
        // unknown or ordinary head behind the stem
        // judges in every sink, while the generated
        // placeholder spellings stand.
        for key in [
            "11flurpx",
            "00flurpw",
            "99flurpx",
            "11headx",
            "33headw",
            "bbflurpx",
            "111flurpx",
            "examplezxqflurpx",
            "examplezxqbanana",
            "examplezxqdata",
            "examplezxq",
            "exampleflurpx",
        ] {
            assert!(segment_credential_key(key), "segment {key:?}");
            assert!(separated_credential_key(key), "separated {key:?}");
            assert!(glued_secret_key(key), "glued {key:?}");
            assert!(slash_secret_key(key), "slash {key:?}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
            }
        }
        for key in [
            "examplezxqa",
            "examplezxqab",
            "examplezxqabc",
            "examplezxqxxxx",
            "examplezxqxxxw",
        ] {
            assert!(!segment_credential_key(key), "segment protect {key:?}");
            assert!(!separated_credential_key(key), "separated protect {key:?}");
            assert!(!glued_secret_key(key), "glued protect {key:?}");
            assert!(!slash_secret_key(key), "slash protect {key:?}");
        }

        // Long alphabetic tail behind a named head
        // judges in every sink at every length, not
        // only separated/display: the tail category
        // does not expire at three letters
        // (`passwordabc` as `passwordw`), between
        // alternating filler either side, or behind
        // a foundation head (`wireguardabc`,
        // `digestabc`). Exact benign cover and
        // exact unit words keep standing where they
        // stood (`secretary`, `tokenize`,
        // `passwordless` in every sink;
        // `authentication` glued/slash as a lone
        // noun). Ordinary head-initial words with
        // no exact cover (`authentic`, `saltwater`,
        // `hashing`) judge in every sink, as
        // separated already judged them: flagged
        // fail-closed cost.
        for key in [
            "passwordabc",
            "passwordqwe",
            "passwordflurp",
            "loginabc",
            "tokenabc",
            "secretabc",
            "authabc",
            "wireguardabc",
            "digestabc",
            "cipherabc",
            "certabc",
            "codeabc",
            "seedabc",
            "authentic",
            "saltwater",
            "hashing",
            "passwordabc2",
        ] {
            assert!(segment_credential_key(key), "segment long tail {key:?}");
            assert!(separated_credential_key(key), "separated long tail {key:?}");
            assert!(glued_secret_key(key), "glued long tail {key:?}");
            assert!(slash_secret_key(key), "slash long tail {key:?}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
                let capped = redact_exec_capped(&exec, 512);
                assert!(
                    !capped.contains("hunter2secret"),
                    "capped {exec:?} -> {capped}"
                );
            }
        }
        for key in [
            format!("{}loginabc{}", "ef".repeat(100), "gh".repeat(100)),
            format!("{}loginabc{}", "ef".repeat(10), "gh".repeat(10)),
            format!("{}passwordflurp{}", "mn".repeat(100), "cd".repeat(100)),
        ] {
            assert!(segment_credential_key(&key), "segment middle long tail");
            assert!(separated_credential_key(&key), "separated middle long tail");
            assert!(glued_secret_key(&key), "glued middle long tail");
            assert!(slash_secret_key(&key), "slash middle long tail");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "middle long tail leaked");
            }
        }
        // Exact unit word keeps its surface
        // semantics glued/slash/spaced (lone noun),
        // while segment/separated judge it bare.
        assert!(segment_credential_key("authentication"));
        assert!(separated_credential_key("authentication"));
        assert!(!glued_secret_key("authentication"));
        assert!(!slash_secret_key("authentication"));
        let out = redact_exec("/bin/app authentication required");
        assert!(out.contains("required"), "lone noun spaced -> {out}");
        // Benign middle word between alternating
        // filler, disclosed conflict retained:
        // stands segment/glued/slash, judges
        // separated and redacts in guarded display
        // assignment/spaced forms (fail-closed
        // over-redaction, pinned as intended).
        let benign_middle = format!("{}monkey{}", "ef".repeat(100), "gh".repeat(100));
        assert!(!segment_credential_key(&benign_middle));
        assert!(!glued_secret_key(&benign_middle));
        assert!(!slash_secret_key(&benign_middle));
        assert!(separated_credential_key(&benign_middle));
        for exec in [
            format!("/bin/app {benign_middle}=hunter2secret"),
            format!("/bin/app {benign_middle} hunter2secret"),
        ] {
            let out = redact_exec(&exec);
            assert!(
                !out.contains("hunter2secret"),
                "benign middle display -> {out}"
            );
        }

        // Symbol repeat-pair marker, one judgement
        // across glyph categories and sinks: a
        // non-structural pair (leet-spelled or not)
        // or a shared-leet-reading pair before a
        // head-and-tail rest judges segment,
        // separated, glued, slash, and every display
        // form, spaced included, exactly like the
        // letter/digit pairs (`bbflurpx`,
        // `11flurpx`). Recorded chief-call boundary:
        // a structural-separator pair with no leet
        // reading (`##`, `--`, `__`, `//`, `::`,
        // `==`, `&&`, `??`) is syntax and stands in
        // the key sinks and the spaced/slash display
        // forms; a pair behind letters
        // (`app!!flurpx`) and a short rest
        // (`!!demo`) stand everywhere.
        for key in [
            "!!flurpx",
            "@@flurpx",
            "$$flurpx",
            "++flurpx",
            "%%flurpx",
            "**flurpx",
            "~~flurpx",
            "^^flurpx",
            "||flurpx",
            "!|flurpx",
            "!!!flurpx",
            "!!@@flurpx",
            "app.!!flurpx",
        ] {
            assert!(segment_credential_key(key), "segment symbol pair {key:?}");
            assert!(
                separated_credential_key(key),
                "separated symbol pair {key:?}"
            );
            assert!(glued_secret_key(key), "glued symbol pair {key:?}");
            assert!(slash_secret_key(key), "slash symbol pair {key:?}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
            }
        }
        for key in [
            "##flurpx",
            "--flurpx",
            "__flurpx",
            "//flurpx",
            "::flurpx",
            "==flurpx",
            "&&flurpx",
            "??flurpx",
            "app!!flurpx",
            "!!demo",
            "!!abx",
        ] {
            assert!(
                !segment_credential_key(key),
                "segment structural pair {key:?}"
            );
            assert!(!glued_secret_key(key), "glued structural pair {key:?}");
            assert!(!slash_secret_key(key), "slash structural pair {key:?}");
            for exec in [
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(out.contains("hunter2secret"), "{exec:?} -> {out}");
            }
        }

        // Symbol pair judged by decoded/folded
        // category, not spelling: an encoded
        // (`%21%21`, `&excl;&excl;`, `&#33;&#33;`,
        // `&#x21;&#x21;`, double-encoded, escape
        // spelling), mixed ASCII/fullwidth, or
        // fullwidth non-structural pair judges in
        // every key sink and display form exactly
        // like its literal twin, while the
        // recorded structural boundary stands in
        // every spelling of a structural pair
        // (fullwidth, encoded, mixed) in the key
        // sinks and the slash/spaced display
        // forms, and a fullwidth/encoded flag
        // assignment stands like its ASCII twin
        // (`--verbose=today` in fullwidth dashes)
        // where a pair whose twin redacts
        // (`##verbose=today`) redacts in either
        // spelling. Benign twins stand: a buried
        // encoded pair (`app%21%21flurpx`) and a
        // short rest (`%21%21demo`) are the same
        // recorded boundary as their literal
        // forms, and a credential rest behind a
        // structural pair still judges in every
        // spelling. Fail-closed cost extends to
        // the encoded spelling (`%21%21verbose`
        // judges like `!!verbose`, flagged above).
        for key in [
            "%21%21flurpx",
            "&excl;&excl;flurpx",
            "&#33;&#33;flurpx",
            "&#x21;&#x21;flurpx",
            "%2521%2521flurpx",
            "\\x21\\x21flurpx",
            "%40%40flurpx",
            "&commat;&commat;flurpx",
            "!\u{ff01}flurpx",
            "\u{ff01}!flurpx",
            "&excl;!flurpx",
            "!&excl;flurpx",
            "%21!flurpx",
            "app.%21%21flurpx",
            "\u{ff05}\u{ff05}flurpx",
            "\u{ff04}\u{ff04}flurpx",
            "\u{ff0b}\u{ff0b}flurpx",
            "\u{ff5e}\u{ff5e}flurpx",
            "\u{ff3e}\u{ff3e}flurpx",
            "\u{ff5c}\u{ff5c}flurpx",
            "!\u{ff5c}flurpx",
            "%21%21verbose",
            "&excl;&excl;verbose",
        ] {
            assert!(segment_credential_key(key), "segment encoded pair {key:?}");
            assert!(
                separated_credential_key(key),
                "separated encoded pair {key:?}"
            );
            assert!(glued_secret_key(key), "glued encoded pair {key:?}");
            assert!(slash_secret_key(key), "slash encoded pair {key:?}");
            for exec in [
                format!("/bin/app {key}:hunter2secret"),
                format!("/bin/app {key}=hunter2secret"),
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
            }
        }
        for key in [
            "\u{ff0d}\u{ff0d}verbose",
            "\u{ff03}\u{ff03}flurpx",
            "\u{ff3f}\u{ff3f}flurpx",
            "\u{ff0f}\u{ff0f}flurpx",
            "\u{ff1a}\u{ff1a}flurpx",
            "\u{ff1d}\u{ff1d}flurpx",
            "\u{ff06}\u{ff06}flurpx",
            "\u{ff1f}\u{ff1f}flurpx",
            "\u{ff0e}\u{ff0e}flurpx",
            "\u{ff1b}\u{ff1b}flurpx",
            "\u{ff0c}\u{ff0c}flurpx",
            "\u{ff08}\u{ff08}flurpx",
            "\u{ff3b}\u{ff3b}flurpx",
            "\u{ff5b}\u{ff5b}flurpx",
            "\u{ff1c}\u{ff1c}flurpx",
            "\u{ff3c}\u{ff3c}flurpx",
            "\u{ff02}\u{ff02}flurpx",
            "\u{ff07}\u{ff07}flurpx",
            "\u{ff40}\u{ff40}flurpx",
            "-\u{ff0d}verbose",
            "\u{ff0d}-verbose",
            "#\u{ff03}flurpx",
            "%23%23flurpx",
            "&num;&num;flurpx",
            "&#35;&#35;flurpx",
            "%2d%2dverbose",
            "&hyphen;&hyphen;verbose",
            "&#45;&#45;verbose",
            "app%21%21flurpx",
            "%21%21demo",
            "&excl;&excl;demo",
            // Small forms, hyphen kin and grammar kin
            // fold through the shared supplement fold
            // and stand like their ASCII twins.
            "\u{fe55}\u{fe55}flurpx",
            "\u{fe63}\u{fe63}verbose",
            "\u{fe5f}\u{fe5f}flurpx",
            "\u{fe68}\u{fe68}flurpx",
            "\u{fe54}\u{fe54}flurpx",
            "\u{fe56}\u{fe56}flurpx",
            "\u{fe59}\u{fe59}flurpx",
            "\u{fe5b}\u{fe5b}flurpx",
            "\u{fe5d}\u{fe5d}flurpx",
            "\u{fe60}\u{fe60}flurpx",
            "\u{fe64}\u{fe64}flurpx",
            "\u{fe66}\u{fe66}flurpx",
            "\u{2212}\u{2212}verbose",
            "\u{2013}\u{2013}verbose",
            "\u{2215}\u{2215}flurpx",
            "\u{2236}\u{2236}flurpx",
        ] {
            assert!(
                !segment_credential_key(key),
                "segment structural spelling {key:?}"
            );
            assert!(
                !separated_credential_key(key),
                "separated structural spelling {key:?}"
            );
            assert!(!glued_secret_key(key), "glued structural spelling {key:?}");
            assert!(!slash_secret_key(key), "slash structural spelling {key:?}");
            for exec in [
                format!("/bin/app {key}/hunter2secret"),
                format!("/bin/app {key} hunter2secret"),
            ] {
                let out = redact_exec(&exec);
                // Slash/spaced display verdict
                // matches the ASCII twin's: the
                // bracket/backslash pairs redact in
                // the slash form in either spelling,
                // the rest stand in both.
                let ascii_key: String = key
                    .chars()
                    .map(|c| match c {
                        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                        _ => c,
                    })
                    .collect();
                let ascii_exec = exec.replace(key, &ascii_key);
                let ascii_out = redact_exec(&ascii_exec);
                assert_eq!(
                    out.contains("hunter2secret"),
                    ascii_out.contains("hunter2secret"),
                    "{exec:?} -> {out} vs twin {ascii_exec:?} -> {ascii_out}"
                );
            }
        }
        // Benign flag assignment stands in every
        // spelling of the structural pair; a pair
        // whose ASCII twin redacts the value
        // redacts in the fullwidth spelling too,
        // and a credential key or credential-shaped
        // value behind the pair still judges.
        for exec in [
            "/bin/app --verbose=today",
            "/bin/app \u{ff0d}\u{ff0d}verbose=today",
            "/bin/app __verbose=today",
            "/bin/app \u{ff3f}\u{ff3f}verbose=today",
            "/bin/app ==verbose=today",
            "/bin/app \u{ff1d}\u{ff1d}verbose=today",
            "/bin/app ::verbose=today",
            "/bin/app \u{ff1a}\u{ff1a}verbose=today",
            "/bin/app //verbose=today",
            "/bin/app \u{ff0f}\u{ff0f}verbose=today",
            "/bin/app ..verbose=today",
            "/bin/app \u{ff0e}\u{ff0e}verbose=today",
            "/bin/app &&verbose=today",
            "/bin/app \u{ff06}\u{ff06}verbose=today",
            "/bin/app ??verbose=today",
            "/bin/app \u{ff1f}\u{ff1f}verbose=today",
            "/bin/app ;;verbose=today",
            "/bin/app \u{ff1b}\u{ff1b}verbose=today",
            "/bin/app ,,verbose=today",
            "/bin/app \u{ff0c}\u{ff0c}verbose=today",
            "/bin/app %2d%2dverbose=today",
            "/bin/app \u{2212}\u{2212}verbose=today",
            "/bin/app \u{2013}\u{2013}verbose=today",
            "/bin/app \u{fe63}\u{fe63}verbose=today",
            "/bin/app &hyphen;&hyphen;verbose=today",
            "/bin/app &#45;&#45;verbose=today",
            "/bin/app app!!flurpx/hunter2secret",
            "/bin/app app%21%21flurpx/hunter2secret",
        ] {
            let out = redact_exec(exec);
            assert!(
                out.contains("today") || out.contains("hunter2secret"),
                "{exec:?} -> {out}"
            );
        }
        for exec in [
            "/bin/app ##verbose=today",
            "/bin/app \u{ff03}\u{ff03}verbose=today",
            "/bin/app \"\"verbose=today",
            "/bin/app \u{ff02}\u{ff02}verbose=today",
            "/bin/app ''verbose=today",
            "/bin/app \u{ff07}\u{ff07}verbose=today",
            "/bin/app ``verbose=today",
            "/bin/app \u{ff40}\u{ff40}verbose=today",
            "/bin/app ((verbose=today",
            "/bin/app \u{ff08}\u{ff08}verbose=today",
            "/bin/app [[verbose=today",
            "/bin/app \u{ff3b}\u{ff3b}verbose=today",
            "/bin/app <<verbose=today",
            "/bin/app \u{ff1c}\u{ff1c}verbose=today",
            "/bin/app \\\\verbose=today",
            "/bin/app \u{ff3c}\u{ff3c}verbose=today",
            "/bin/app --verbose=hunter2secret",
            "/bin/app \u{ff0d}\u{ff0d}verbose=hunter2secret",
        ] {
            let out = redact_exec(exec);
            assert!(
                !out.contains("today") && !out.contains("hunter2secret"),
                "{exec:?} -> {out}"
            );
        }
        for key in [
            "&#35;&#35;passwordx",
            "%23%23passwordx",
            "\u{ff03}\u{ff03}passwordx",
            "\u{ff0d}\u{ff0d}password",
        ] {
            assert!(segment_credential_key(key), "segment cred rest {key:?}");
            assert!(glued_secret_key(key), "glued cred rest {key:?}");
            assert!(slash_secret_key(key), "slash cred rest {key:?}");
        }

        // Merge-union display pins: a query `@`
        // delimiter behind a credential assignment
        // redacts its value like the `:`/`/`
        // spellings, URL userinfo keeps its host
        // and benign tail, a format-separated key
        // + value still redacts, and benign prose
        // carrying format/control characters keeps
        // its words with the controls stripped.
        let out = redact_exec("/bin/x https://host/x?a=1&token=<redacted>&y=2@hunter2");
        assert!(!out.contains("hunter2"), "{out}");
        let out = redact_exec("/bin/app https://user:hunter2@example.com/x retry");
        assert!(out.contains("example.com"), "{out}");
        assert!(out.contains("retry"), "{out}");
        assert!(!out.contains("hunter2"), "{out}");
        let out = redact_exec("password\u{200b}hunter2");
        assert!(!out.contains("hunter2"), "{out}");
        let out = redact_exec("boom\u{1b}[31m red\u{202e}text\nsecond line");
        assert!(out.contains("boom"), "{out}");
        assert!(!out.contains('\u{1b}'), "{out}");
        assert!(!out.contains('\u{202e}'), "{out}");
        assert!(!out.contains('\n'), "{out}");
    }
    #[test]
    fn remy_2549_encoded_structural_pair_decoded_category_pins() {
        // Percent-encoded structural pairs judge by
        // decoded category in every sink, at any
        // depth and for every structural glyph:
        // the encoded spelling stands exactly where
        // its entity/fullwidth/ASCII twin stands,
        // spaced display included.
        for key in [
            "%3a%3aflurpx",
            "%3d%3dflurpx",
            "%3f%3fflurpx",
            "%3b%3bflurpx",
            "%3e%3eflurpx",
            "%3c%3cflurpx",
            "%252d%252dverbose",
            "%252f%252fflurpx",
            "%25253a%25253aflurpx",
            "&colon;&colon;flurpx",
        ] {
            assert!(!segment_credential_key(key), "segment {key:?}");
            assert!(!separated_credential_key(key), "separated {key:?}");
            assert!(!glued_secret_key(key), "glued {key:?}");
            assert!(!slash_secret_key(key), "slash {key:?}");
            let exec = format!("/bin/app {key} banana");
            // Spaced verdict matches the ASCII
            // twin (`<<`/`>>` redact in either
            // spelling, the rest stand in both).
            let twin = format!("/bin/app {} banana", decode_symbol_spelling(key));
            assert_eq!(
                redact_exec(&exec).contains("banana"),
                redact_exec(&twin).contains("banana"),
                "spaced {key:?} vs twin {twin:?}"
            );
        }
        // Credential rest behind an encoded
        // structural pair still judges everywhere.
        for key in ["%23%23passwordx", "%3a%3apasswordx"] {
            assert!(segment_credential_key(key), "segment cred {key:?}");
            assert!(separated_credential_key(key), "separated cred {key:?}");
        }
        // Display colon/slash forms are spelling-
        // invariant for encoded/fullwidth slash
        // and backslash pairs, benign twins exact.
        for exec in [
            "/bin/app //flurpx:banana",
            "/bin/app \u{ff0f}\u{ff0f}flurpx:banana",
            "/bin/app %2f%2fflurpx:banana",
            "/bin/app \\\\flurpx/banana",
            "/bin/app %5c%5cflurpx/banana",
            "/bin/app \u{ff3c}\u{ff3c}flurpx:banana",
            "/bin/app %2f%2fflurpx/banana",
        ] {
            assert_eq!(redact_exec(exec), exec, "display {exec:?}");
        }
        // Credential key/tail behind the encoded
        // pair still redacts in display.
        for exec in [
            "/bin/app %2f%2fpasswordx:banana",
            "/bin/app %2f%2fflurpx:hunter2secret",
            "/bin/app %5c%5cflurpx/hunter2secret",
        ] {
            let out = redact_exec(exec);
            assert!(!out.contains("banana"), "{exec:?} -> {out}");
            assert!(!out.contains("hunter2secret"), "{exec:?} -> {out}");
        }
    }
}
