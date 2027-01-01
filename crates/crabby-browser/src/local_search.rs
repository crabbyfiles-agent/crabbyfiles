//! Local meta-search rework (Roshan 2026-12-25): the browser itself
//! queries user-chosen engines from the user's machine at human rate,
//! then dedupes / filters / re-ranks results locally. No Crabby
//! server, no query database, no API bill, no telemetry. Engines see
//! the user's IP and query exactly as if visited directly; Crabby
//! adds a clean view surface and user rules on top of the results.
//! Result-page parsing is generic (anchor extraction), so engine
//! redesigns degrade gracefully instead of breaking a scraper.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchEngine {
    pub name: &'static str,
    /// URL template containing `{q}`.
    pub template: &'static str,
    pub enabled: bool,
}

pub const DEFAULT_ENGINES: &[SearchEngine] = &[
    SearchEngine {
        name: "Mojeek",
        template: "https://www.mojeek.com/search?q={q}",
        enabled: true,
    },
    SearchEngine {
        name: "Brave",
        template: "https://search.brave.com/search?q={q}",
        enabled: true,
    },
    SearchEngine {
        name: "DuckDuckGo",
        template: "https://html.duckduckgo.com/html/?q={q}",
        enabled: true,
    },
    SearchEngine {
        name: "Marginalia",
        template: "https://search.marginalia.nu/search?query={q}",
        enabled: false,
    },
];

pub fn percent_encode_query(q: &str) -> String {
    let mut out = String::with_capacity(q.len());
    for b in q.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
    out
}

pub fn query_url(engine: &SearchEngine, query: &str) -> String {
    engine
        .template
        .replace("{q}", &percent_encode_query(query.trim()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub source_engine: String,
    /// 0-based rank within its source engine.
    pub rank: usize,
}

/// Strip tracking parameters and normalize for dedupe.
pub fn normalize_url(raw: &str) -> String {
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let (base, query) = match no_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (no_frag, None),
    };
    let mut kept: Vec<&str> = Vec::new();
    if let Some(q) = query {
        for pair in q.split('&') {
            let key = pair.split('=').next().unwrap_or("");
            if key.starts_with("utm_")
                || matches!(
                    key,
                    "fbclid" | "gclid" | "msclkid" | "mc_cid" | "mc_eid" | "ref" | "ref_src"
                )
            {
                continue;
            }
            if !pair.is_empty() {
                kept.push(pair);
            }
        }
    }
    let base = base.strip_suffix('/').unwrap_or(base);
    // Lowercase scheme+host, keep path case. Built in one
    // buffer: the format!/to_ascii_lowercase version
    // allocated three Strings per result URL.
    let mut out = String::with_capacity(base.len() + query.map_or(0, |q| q.len() + 1));
    match base.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, ""),
            };
            // Userinfo is not part of the host: keeping it
            // lets a result row lead with a trusted-looking
            // name (`https://bank.example@evil.example/`)
            // while the click goes elsewhere, and rides any
            // embedded credentials into history. Strip it so
            // display, dedupe key and click target all name
            // the real host (host_of already judges past it).
            let host = authority.rsplit('@').next().unwrap_or(authority);
            out.extend(scheme.chars().map(|c| c.to_ascii_lowercase()));
            out.push_str("://");
            out.extend(host.chars().map(|c| c.to_ascii_lowercase()));
            out.push_str(path);
        }
        None => out.push_str(base),
    }
    if !kept.is_empty() {
        out.push('?');
        for (i, pair) in kept.iter().enumerate() {
            if i > 0 {
                out.push('&');
            }
            out.push_str(pair);
        }
    }
    out
}

/// One canonical spelling for a host or a user rule, so the
/// two sides of a blocked/boosted comparison cannot disagree
/// about the same host: brackets, case, leading/trailing
/// dots, percent/ideographic host spellings (the URL
/// parser's own decoding), inet_aton IPv4 forms, and IP
/// literals canonicalized with IPv4-mapped IPv6 folded to
/// the IPv4 address it connects to (`::ffff:127.0.0.1` and
/// `::ffff:7f00:1` are `127.0.0.1`). A spelling that does
/// not decode keeps its lowercased form, which can then
/// only match an identical rule.
fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    // Bracketed/bare IPv6 keeps its colons and never goes
    // through host-spelling decoding (a `%` there is a zone
    // id, as in the URL parser).
    let decoded;
    let host = if host.contains(':') {
        host
    } else {
        decoded = crate::url::decode_host_spelling(host).unwrap_or_else(|| host.to_string());
        &decoded
    };
    let host = host.to_lowercase();
    let host = host.trim_matches('.');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            },
        };
    }
    if let Some(v4) = crate::url::parse_aton_ipv4(host) {
        return v4.to_string();
    }
    host.to_string()
}

pub fn host_of(url: &str) -> String {
    // Judge the spelling the URL parser sees: it strips
    // ASCII tab/LF/CR anywhere before parsing, so the
    // fallback below must too, or `blocked.exam<TAB>ple`
    // with a refused port keeps the control character in
    // the judged host and slips a blocked rule.
    let url = crate::url::preprocess_url_input(url);
    let url = url.as_str();
    // chief1111: parsed host -- userinfo/port spellings must
    // not evade blocked/boosted host rules.
    if let Some(parsed) = crate::url::parse_absolute(url) {
        return normalize_host(&parsed.host);
    }
    // Fallback for URLs the parser refuses (an out-of-range
    // port is the realistic one): the host is still judged,
    // normalized the same way, so `blocked.example.:99999`
    // cannot slip a blocked rule. Backslash ends the
    // authority like `/` does for special schemes, and a
    // bracketed IPv6 literal is taken whole -- splitting it
    // on `:` would yield an empty host that matches nothing.
    let rest = url.split("://").nth(1).unwrap_or(url);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    normalize_host(host)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserRules {
    /// Hosts (or suffixes) never shown.
    pub blocked_hosts: Vec<String>,
    /// Hosts boosted above others at equal score.
    pub boosted_hosts: Vec<String>,
}

impl UserRules {
    // Test-only conveniences: each re-normalizes both
    // lists per call. Hot callers must normalize once via
    // `normalized()` and judge against that (merge does).
    fn blocked(&self, host: &str) -> bool {
        self.normalized().blocked_normalized(&normalize_host(host))
    }
    fn boosted(&self, host: &str) -> bool {
        self.normalized().boosted_normalized(&normalize_host(host))
    }
    /// Normalize each rule list once. Rule lists are
    /// user-controlled with no cap here, and normalizing
    /// per comparison made merging quadratic in
    /// rules x results with a host decode (several
    /// allocations) per pair.
    fn normalized(&self) -> NormalizedRules {
        fn once(rules: &[String]) -> Vec<String> {
            // Sort + dedupe: duplicate spellings of one rule
            // are judged once, without a quadratic scan.
            let mut out: Vec<String> = rules
                .iter()
                .map(|rule| normalize_host(rule))
                .filter(|rule| !rule.is_empty())
                .collect();
            out.sort_unstable();
            out.dedup();
            out
        }
        NormalizedRules {
            blocked: once(&self.blocked_hosts),
            boosted: once(&self.boosted_hosts),
        }
    }
}

/// Rule lists normalized once per merge; hosts judged
/// against them are normalized once per result
/// ([`host_of`] already returns the canonical spelling).
struct NormalizedRules {
    blocked: Vec<String>,
    boosted: Vec<String>,
}

impl NormalizedRules {
    fn blocked_normalized(&self, host: &str) -> bool {
        rules_match_host(&self.blocked, host)
    }
    fn boosted_normalized(&self, host: &str) -> bool {
        rules_match_host(&self.boosted, host)
    }
}

/// Exact host or a subdomain of it, against a sorted,
/// deduped, normalized rule list. Both sides are
/// normalized first (see [`normalize_host`]): a rule typed
/// `BLOCKED.example.` must match the `blocked.example` the
/// parser produces, and vice versa. An empty rule matches
/// nothing -- the old byte-identical predicate let it match
/// any host ending in `.`, which blocked by accident of
/// spelling rather than by rule; empties are dropped when
/// the list is normalized, so they never reach here.
///
/// A rule matches exactly when it is the host itself or
/// the suffix after one of its dots, so membership is a
/// binary search per host suffix: O(labels x log rules)
/// instead of scanning every rule per result, which kept
/// merging quadratic in rules x results (uncapped on both
/// sides) even after normalization moved out of the loop.
fn rules_match_host(rules: &[String], host: &str) -> bool {
    let mut suffix = host;
    loop {
        if rules
            .binary_search_by(|rule| rule.as_str().cmp(suffix))
            .is_ok()
        {
            return true;
        }
        match suffix.find('.') {
            Some(dot) => suffix = &suffix[dot + 1..],
            None => return false,
        }
    }
}

/// A result URL fit to display and click: within the
/// shared URL byte cap, no control or bidi/format
/// characters (the visual-spoof class titles are cleaned
/// of -- a row sub-line must not be reorderable by its
/// source page), and a non-empty host (an empty-host row
/// names nothing and cannot navigate). Judged on the
/// normalized spelling, which is what is displayed.
fn result_url_ok(normalized: &str) -> bool {
    normalized.len() <= crate::library::MAX_URL_BYTES
        && !normalized.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{ad}'
                        | '\u{61c}'
                        | '\u{180e}'
                        | '\u{200b}'
                        | '\u{200e}'
                        | '\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
        })
        && authority_host_present(normalized)
}

/// The authority of a normalized http(s) URL names a host:
/// non-empty once userinfo and port are stripped (a
/// bracketed literal counts whole). Checked directly on
/// the authority segment -- `host_of` on `https:///path`
/// can report the first path segment, which is exactly
/// the empty-host row this refuses.
fn authority_host_present(normalized: &str) -> bool {
    let Some((_, rest)) = normalized.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    !host.is_empty()
}

/// Merge results from multiple engines: dedupe by normalized URL
/// (keeping best rank, noting all sources), drop blocked hosts,
/// score by reciprocal rank across engines, boost user hosts.
/// Deterministic: ties broken by URL.
pub fn merge_results(
    per_engine: &[Vec<SearchResult>],
    rules: &UserRules,
    limit: usize,
) -> Vec<SearchResult> {
    use std::collections::BTreeMap;
    // Rules normalized once for the whole merge; each
    // result host is normalized once by host_of.
    let rules = rules.normalized();
    let mut by_url: BTreeMap<String, (SearchResult, f64, Vec<String>, String)> = BTreeMap::new();
    for results in per_engine {
        for r in results {
            let norm = normalize_url(&r.url);
            if !norm.starts_with("http://") && !norm.starts_with("https://") {
                continue;
            }
            if !result_url_ok(&norm) {
                continue;
            }
            let host = host_of(&norm);
            if rules.blocked_normalized(&host) {
                continue;
            }
            let score = 1.0 / (60.0 + r.rank as f64);
            match by_url.get_mut(&norm) {
                Some((existing, total, sources, _)) => {
                    *total += score;
                    if !sources.contains(&r.source_engine) {
                        sources.push(r.source_engine.clone());
                    }
                    if r.rank < existing.rank {
                        existing.rank = r.rank;
                        if existing.title.is_empty() {
                            existing.title = crate::library::clean_display_text(
                                &r.title,
                                MAX_RESULT_TITLE_CHARS,
                            );
                        }
                    }
                    if existing.snippet.is_empty() {
                        existing.snippet =
                            crate::library::clean_display_text(&r.snippet, MAX_RESULT_TITLE_CHARS);
                    }
                }
                None => {
                    let mut kept = r.clone();
                    kept.title =
                        crate::library::clean_display_text(&kept.title, MAX_RESULT_TITLE_CHARS);
                    kept.snippet =
                        crate::library::clean_display_text(&kept.snippet, MAX_RESULT_TITLE_CHARS);
                    kept.url = norm.clone();
                    by_url.insert(norm, (kept, score, vec![r.source_engine.clone()], host));
                }
            }
        }
    }
    let mut merged: Vec<(SearchResult, f64)> = by_url
        .into_values()
        .map(|(mut r, score, sources, host)| {
            if sources.len() > 1 {
                r.source_engine = sources.join("+");
            }
            // Host computed once at insert (same normalized
            // URL, so the same host) instead of re-derived
            // and re-lowercased per merged result.
            let boost = if rules.boosted_normalized(&host) {
                0.01
            } else {
                0.0
            };
            (r, score + boost)
        })
        .collect();
    merged.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.url.cmp(&b.0.url))
    });
    merged.truncate(limit);
    merged.into_iter().map(|(r, _)| r).collect()
}

fn decode_entities(s: &str) -> String {
    // Sequential passes, in the original order (so
    // `&amp;lt;` still decodes to `<`), but a pass whose
    // needle is absent is skipped instead of allocating a
    // fresh copy of the string. `contains` is the same scan
    // `replace` would do, minus the allocation.
    let mut out = s.to_string();
    for (needle, replacement) in [
        ("&amp;", "&"),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&nbsp;", " "),
    ] {
        if out.contains(needle) {
            out = out.replace(needle, replacement);
        }
    }
    out
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    // Whitespace collapse in place of collect+join (same
    // split_whitespace tokenization, one output buffer).
    let decoded = decode_entities(&out);
    let mut collapsed = String::with_capacity(decoded.len());
    for token in decoded.split_whitespace() {
        if !collapsed.is_empty() {
            collapsed.push(' ');
        }
        collapsed.push_str(token);
    }
    collapsed
}

/// Generic result extraction: anchors with absolute http(s) hrefs and
/// non-empty text, skipping engine-internal/navigation links.
/// First ASCII case-insensitive occurrence of `needle` in
/// `haystack[from..]`, as an absolute byte index. Needles
/// are ASCII and UTF-8 continuation bytes are never ASCII,
/// so matches always land on char boundaries -- the same
/// positions searching a lowercased copy would report,
/// without copying (and lowercasing) the whole page first.
fn find_ascii_ci(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let (hay, needle) = (haystack.as_bytes(), needle.as_bytes());
    if needle.is_empty() || from > hay.len() || hay.len() - from < needle.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|rel| from + rel)
}

/// Anchors examined per result page. The 50-result cap
/// alone did not bound work: nested/unclosed anchors whose
/// stripped title stays under 3 chars (a huge tag soup
/// collapsing to nothing) never reach the cap, and each
/// one re-strips the shared tail -- quadratic in page size.
const MAX_EXAMINED_ANCHORS: usize = 1_000;
/// Title source bytes stripped per anchor; real result
/// titles are far shorter, and the stored title is
/// display text, not page content.
const MAX_TITLE_SOURCE_BYTES: usize = 16 * 1024;

/// Cap on a stored result title, in chars. Titles are row
/// display text; a hostile engine page must not park a
/// multi-KiB title in the outcome (or the accessibility
/// label) just because the stripped source was capped at
/// 16 KiB.
pub const MAX_RESULT_TITLE_CHARS: usize = 200;

pub fn extract_results(html: &str, engine_name: &str, engine_host: &str) -> Vec<SearchResult> {
    // host_of returns the normalized spelling; judge the
    // engine's own host in the same spelling.
    let engine_host = normalize_host(engine_host);
    let mut out = Vec::new();
    let mut examined = 0usize;
    let mut pos = 0usize;
    // Absolute index of the next `</a>` at or after the last
    // search point. `pos` only moves forward, so a cached
    // close at or after `pos` is still the first one; this
    // keeps nested/unclosed anchors (hostile result pages)
    // from rescanning the same tail per anchor.
    let mut close_cache: Option<usize> = None;
    while examined < MAX_EXAMINED_ANCHORS {
        let Some(start) = find_ascii_ci(html, "<a ", pos) else {
            break;
        };
        examined += 1;
        let Some(tag_end) = html[start..].find('>').map(|rel| start + rel) else {
            break;
        };
        let tag = &html[start..tag_end];
        pos = tag_end + 1;
        let Some(href_rel) = find_ascii_ci(tag, "href=\"", 0) else {
            continue;
        };
        let href_start = href_rel + 6;
        let Some(href_end_rel) = tag[href_start..].find('"') else {
            continue;
        };
        let href = decode_entities(&tag[href_start..href_start + href_end_rel]);
        if !href.starts_with("http://") && !href.starts_with("https://") {
            continue;
        }
        // Bound the href before it is stored: an over-long,
        // control/bidi-bearing or empty-host URL is dropped
        // here, not carried into the outcome (merge judges
        // the same normalized spelling again, so a result
        // built by any other path is held to it too).
        if !result_url_ok(&normalize_url(&href)) {
            continue;
        }
        if host_of(&href) == engine_host {
            continue;
        }
        let close = match close_cache {
            Some(cached) if cached >= pos => Some(cached),
            _ => {
                close_cache = find_ascii_ci(html, "</a>", pos);
                close_cache
            }
        };
        let Some(close) = close else {
            break;
        };
        // Cap the stripped source on a char boundary.
        let mut title_end = close.min(pos + MAX_TITLE_SOURCE_BYTES);
        while title_end > pos && !html.is_char_boundary(title_end) {
            title_end -= 1;
        }
        // Engine pages are untrusted display text: drop
        // control and bidi/format spoofing characters and
        // cap the stored title, so a result row cannot be
        // visually reordered or padded by its source page.
        let title = crate::library::clean_display_text(
            &strip_tags(&html[pos..title_end]),
            MAX_RESULT_TITLE_CHARS,
        );
        if title.chars().count() < 3 {
            continue;
        }
        let rank = out.len();
        out.push(SearchResult {
            title,
            url: href,
            snippet: String::new(),
            source_engine: engine_name.to_string(),
            rank,
        });
        if out.len() >= 50 {
            break;
        }
    }
    out
}

/// Cap on blocked/boosted host rules kept per list. Rules are
/// user-typed; the cap keeps a planted profile from turning
/// every merge into a rule flood (merge is already bounded,
/// this bounds storage and display too).
pub const MAX_RULE_HOSTS: usize = 512;
/// Cap on a local-search query, in chars. Engines get the
/// query verbatim in a URL, so an unbounded query is an
/// unbounded request line.
pub const MAX_QUERY_CHARS: usize = 512;
/// Merged results shown for one local search.
pub const MAX_LOCAL_RESULTS: usize = 50;

/// Validate one user-typed blocked/boosted host rule and
/// return its canonical spelling (the same normalization
/// result hosts are judged by, so a rule can never be
/// evaded by spelling). Schemes, paths, ports, userinfo and
/// wildcards are refused rather than silently reinterpreted:
/// a rule is a host, and subdomains match automatically.
pub fn validate_host_rule(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("host rule is empty".into());
    }
    if raw.len() > 253 {
        return Err("host rule is too long".into());
    }
    if raw.starts_with('.') || raw.contains("..") {
        return Err(format!(
            "not a valid host name: {}",
            crate::library::clean_display_text(raw, 64)
        ));
    }
    if raw.contains("://") || raw.contains(['/', '\\', '?', '#', '@', '*', ' ', '\t', '\n', '\r']) {
        return Err("host rule must be a bare host name, without scheme, path or wildcard".into());
    }
    // A port is not part of a host rule. A colon is only
    // ever part of an IP literal (bracketed or bare;
    // normalize_host folds mapped forms): every other
    // colon spelling -- one colon, two colons, a colon
    // run inside a DNS name -- can never match a result
    // host, so accepting it would store an inert rule the
    // user believes is blocking something.
    let unbracketed = raw
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(raw);
    if unbracketed.contains(':') && unbracketed.parse::<std::net::IpAddr>().is_err() {
        return Err("host rule must not include a port".into());
    }
    let host = normalize_host(raw);
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(format!(
            "not a valid host name: {}",
            crate::library::clean_display_text(raw, 64)
        ));
    }
    if host.parse::<std::net::IpAddr>().is_ok() || host == "localhost" {
        return Ok(host);
    }
    if !host.contains('.') {
        return Err(format!(
            "host rule needs a dot (subdomains match automatically): {}",
            crate::library::clean_display_text(raw, 64)
        ));
    }
    // DNS label shape: a rule that is not a possible host
    // name can never match a result host, so storing it
    // would again be an inert rule. Each label is 1-63
    // chars of letters/digits/hyphens, starting and ending
    // alphanumeric (punycode `xn--...` fits), and the last
    // label is not all digits (that is a malformed IPv4
    // spelling, not a name).
    let labels: Vec<&str> = host.split('.').collect();
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && label
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && label
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric())
    };
    if !labels.iter().all(|l| label_ok(l))
        || labels
            .last()
            .is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(format!(
            "not a valid host name: {}",
            crate::library::clean_display_text(raw, 64)
        ));
    }
    Ok(host)
}

/// Persisted local-search choices: which of the built-in
/// engines are enabled, plus the user's blocked/boosted host
/// rules. Engine templates stay built-in constants (a
/// user-typed template would be a query-exfiltration vector
/// in a planted profile); only the enable choice persists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSearchSettings {
    /// Names of enabled engines, in `DEFAULT_ENGINES` order.
    pub enabled_engines: Vec<String>,
    pub rules: UserRules,
}

impl Default for LocalSearchSettings {
    fn default() -> Self {
        LocalSearchSettings {
            enabled_engines: DEFAULT_ENGINES
                .iter()
                .filter(|e| e.enabled)
                .map(|e| e.name.to_string())
                .collect(),
            rules: UserRules::default(),
        }
    }
}

impl LocalSearchSettings {
    pub fn is_enabled(&self, engine_name: &str) -> bool {
        self.enabled_engines.iter().any(|n| n == engine_name)
    }

    /// All built-in engines with this profile's enable flags.
    pub fn engines(&self) -> Vec<SearchEngine> {
        DEFAULT_ENGINES
            .iter()
            .map(|e| SearchEngine {
                enabled: self.is_enabled(e.name),
                ..*e
            })
            .collect()
    }

    pub fn set_engine(&mut self, engine_name: &str, enabled: bool) -> Result<(), String> {
        if !DEFAULT_ENGINES.iter().any(|e| e.name == engine_name) {
            return Err(format!(
                "unknown local-search engine: {}",
                crate::library::clean_display_text(engine_name, 64)
            ));
        }
        if enabled {
            if !self.is_enabled(engine_name) {
                self.enabled_engines.push(engine_name.to_string());
                // Keep DEFAULT_ENGINES order so plans and the
                // settings page are stable across toggles.
                let order = |name: &str| {
                    DEFAULT_ENGINES
                        .iter()
                        .position(|e| e.name == name)
                        .unwrap_or(usize::MAX)
                };
                self.enabled_engines.sort_by_key(|n| order(n));
            }
        } else {
            self.enabled_engines.retain(|n| n != engine_name);
        }
        Ok(())
    }

    /// Add (`Some(true)` block, `Some(false)` boost) or clear
    /// (`None`) one host rule. A host is never both blocked
    /// and boosted: adding one kind removes the other.
    pub fn set_rule(&mut self, host: &str, kind: Option<bool>) -> Result<String, String> {
        let host = validate_host_rule(host)?;
        // Cap check BEFORE removing anything: a refused
        // move must change no state. (Removing the host
        // from the other list first meant a cap-full move
        // silently deleted the existing rule while the
        // caller was told the operation was refused.) A
        // host already in the destination list needs no
        // new slot.
        let (dest, name) = match kind {
            Some(true) => (&self.rules.blocked_hosts, "blocked"),
            Some(false) => (&self.rules.boosted_hosts, "boosted"),
            None => (&self.rules.blocked_hosts, ""),
        };
        if kind.is_some() && !dest.contains(&host) && dest.len() >= MAX_RULE_HOSTS {
            return Err(format!("{name}-host list is full ({MAX_RULE_HOSTS})"));
        }
        self.rules.blocked_hosts.retain(|h| h != &host);
        self.rules.boosted_hosts.retain(|h| h != &host);
        match kind {
            Some(true) => self.rules.blocked_hosts.push(host.clone()),
            Some(false) => self.rules.boosted_hosts.push(host.clone()),
            None => {}
        }
        Ok(host)
    }

    fn validated_query(query: &str) -> Result<String, String> {
        let query = query.trim();
        if query.is_empty() {
            return Err("search query is empty".into());
        }
        if query.chars().count() > MAX_QUERY_CHARS {
            return Err(format!(
                "search query is longer than {MAX_QUERY_CHARS} characters"
            ));
        }
        Ok(query.to_string())
    }

    /// The exact engine requests a search would make, in
    /// order: (engine name, URL). Planning never fetches;
    /// the GUI fetches these only on an explicit user search.
    pub fn plan(&self, query: &str) -> Result<Vec<(String, String)>, String> {
        let query = Self::validated_query(query)?;
        let plan: Vec<(String, String)> = self
            .engines()
            .iter()
            .filter(|e| e.enabled)
            .map(|e| (e.name.to_string(), query_url(e, &query)))
            .collect();
        if plan.is_empty() {
            return Err("no local-search engine is enabled".into());
        }
        Ok(plan)
    }

    /// One `key=value` per line; stored escaped in the
    /// profile like the privacy config string.
    pub fn to_config_string(&self) -> String {
        let mut out = String::new();
        if self.enabled_engines.is_empty() {
            out.push_str("engine=none\n");
        }
        for name in &self.enabled_engines {
            out.push_str(&format!("engine={name}\n"));
        }
        for host in &self.rules.blocked_hosts {
            out.push_str(&format!("blocked={host}\n"));
        }
        for host in &self.rules.boosted_hosts {
            out.push_str(&format!("boosted={host}\n"));
        }
        out
    }

    /// Tolerant parse: unknown engines, invalid hosts and
    /// over-cap rules are dropped, never fatal. An absent
    /// `engine=` set means the defaults (older profiles);
    /// `engine=none` is how "all disabled" round-trips.
    pub fn from_config_string(text: &str) -> LocalSearchSettings {
        let mut settings = LocalSearchSettings {
            enabled_engines: Vec::new(),
            rules: UserRules::default(),
        };
        let mut saw_engine = false;
        // Rule lines are budgeted (each set_rule scans the
        // lists, so an unbounded rule flood is quadratic),
        // but engine lines are read wherever they sit: a
        // buried `engine=none` past a rule flood is an
        // all-disabled privacy choice and must not revert
        // to fetching defaults. Scanning itself is linear
        // in the config text already in memory.
        let mut rule_lines = 0usize;
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "engine" => {
                    saw_engine = true;
                    if value.trim() == "none" {
                        // All-disabled is a privacy choice:
                        // it clears any engine lines before
                        // it, so the choice holds regardless
                        // of line order (fail-closed).
                        settings.enabled_engines.clear();
                    } else {
                        let _ = settings.set_engine(value.trim(), true);
                    }
                }
                "blocked" | "boosted" => {
                    rule_lines += 1;
                    if rule_lines > 4 * MAX_RULE_HOSTS + 16 {
                        continue;
                    }
                    let _ = settings.set_rule(value, Some(key.trim() == "blocked"));
                }
                _ => {}
            }
        }
        if !saw_engine {
            settings.enabled_engines = LocalSearchSettings::default().enabled_engines;
        }
        settings
    }
}

/// Results per GUI page and rule lines per frame: the
/// page windows both lists instead of drawing up to
/// MAX_LOCAL_RESULTS rows / 2*MAX_RULE_HOSTS rule lines
/// every frame with the rest unreachable.
pub const LOCAL_SEARCH_PAGE_SIZE: usize = 8;
pub const LOCAL_SEARCH_RULE_LINES: usize = 8;

/// (start, end, pages) window for `page` of `total` items,
/// page clamped into range. Every item is reachable by
/// paging; an empty list is one empty page.
pub fn local_search_window(total: usize, page: usize, per_page: usize) -> (usize, usize, usize) {
    let per_page = per_page.max(1);
    let pages = total.div_ceil(per_page).max(1);
    let page = page.min(pages - 1);
    let start = page * per_page;
    (start, total.min(start + per_page), pages)
}

/// Outcome of one local search: merged results plus the
/// per-engine failures, named honestly instead of silently
/// shrinking the result set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalSearchOutcome {
    pub results: Vec<SearchResult>,
    /// (engine name, failure reason) for engines that did
    /// not answer.
    pub engine_errors: Vec<(String, String)>,
}

/// Run one local search through an injected fetcher (the GUI
/// passes the engine fetch; tests pass fixtures, so no test
/// ever touches a live engine). Engines are queried
/// sequentially at human rate, only on this explicit call.
pub fn run_local_search(
    settings: &LocalSearchSettings,
    query: &str,
    mut fetch: impl FnMut(&str) -> Result<String, String>,
) -> Result<LocalSearchOutcome, String> {
    let plan = settings.plan(query)?;
    let mut per_engine: Vec<Vec<SearchResult>> = Vec::new();
    let mut engine_errors: Vec<(String, String)> = Vec::new();
    for (name, url) in &plan {
        match fetch(url) {
            Ok(html) => {
                let engine_host = host_of(url);
                per_engine.push(extract_results(&html, name, &engine_host));
            }
            // Failure reasons come from the fetch layer and
            // can embed server/URL text: bound and clean
            // before they reach a row or an audit detail.
            Err(reason) => engine_errors.push((
                name.clone(),
                crate::library::clean_display_text(&reason, 200),
            )),
        }
    }
    Ok(LocalSearchOutcome {
        results: merge_results(&per_engine, &settings.rules, MAX_LOCAL_RESULTS),
        engine_errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1111_host_of_strips_userinfo_and_port() {
        assert_eq!(host_of("https://x@blocked.example/"), "blocked.example");
        assert_eq!(host_of("https://blocked.example:443/"), "blocked.example");
        assert_eq!(host_of("https://[::1]:8080/"), "::1");
    }

    #[test]
    fn chief2211_blocked_rules_normalize_host_and_rule() {
        // Fallback path (out-of-range port refuses the URL):
        // trailing dot, percent spelling and a backslash
        // authority terminator must not evade the rule.
        assert_eq!(
            host_of("https://blocked.example.:99999/"),
            "blocked.example"
        );
        assert_eq!(
            host_of("https://%62locked.example.:99999/"),
            "blocked.example"
        );
        assert_eq!(
            host_of("https://blocked.example.:99999\\@good.example/"),
            "blocked.example"
        );
        // IPv4-mapped IPv6 folds to the IPv4 it connects to,
        // parsed and fallback spellings alike.
        assert_eq!(host_of("https://[::ffff:127.0.0.1]/"), "127.0.0.1");
        assert_eq!(host_of("https://[::ffff:7f00:1]:99999/"), "127.0.0.1");

        let rules = UserRules {
            blocked_hosts: vec!["BLOCKED.example.".into(), "127.0.0.1".into()],
            boosted_hosts: vec!["GOOD.example".into()],
        };
        assert!(rules.blocked("blocked.example"));
        assert!(rules.blocked("sub.BLOCKED.example."));
        assert!(rules.blocked(&host_of("https://blocked.example.:99999/")));
        assert!(rules.blocked(&host_of("https://[::ffff:127.0.0.1]/")));
        // The mapped spelling as a rule blocks the plain one.
        let mapped_rule = UserRules {
            blocked_hosts: vec!["[::ffff:127.0.0.1]".into()],
            boosted_hosts: vec![],
        };
        assert!(mapped_rule.blocked("127.0.0.1"));
        // Neighbours that are different hosts stay unblocked.
        assert!(!rules.blocked("notblocked.example"));
        assert!(!rules.blocked("blocked.example.evil.example"));
        assert!(!rules.blocked("127.0.0.2"));
        assert!(rules.boosted("www.good.example."));

        // Tab/LF/CR inside the host: the URL parser strips
        // them anywhere, so the parser-refused fallback must
        // judge the same host, not keep the control char.
        for control in ['\t', '\n', '\r'] {
            let url = format!("https://blocked.exam{control}ple:99999/x");
            assert_eq!(host_of(&url), "blocked.example", "{url:?}");
            assert!(rules.blocked(&host_of(&url)), "{url:?}");
        }

        // End to end: evasive spellings are dropped by merge.
        let results = vec![
            r("https://blocked.example.:99999/x", 0, "Mojeek"),
            r("https://[::ffff:127.0.0.1]/x", 1, "Mojeek"),
            r("https://blocked.exam\tple:99999/x", 2, "Mojeek"),
            r("https://good.example/a", 3, "Mojeek"),
        ];
        let merged = merge_results(&[results], &rules, 10);
        assert_eq!(merged.len(), 1, "{merged:?}");
        assert_eq!(merged[0].url, "https://good.example/a");
    }

    #[test]
    fn chief2211_rule_flood_merge_is_bounded() {
        // Rules x results must not re-normalize per
        // comparison, and membership must not linear-scan
        // every rule per result either: 8,000 non-matching
        // rules against 8,000 results is 64M comparisons
        // under a scan (seconds), but a binary search per
        // host suffix once the lists are sorted.
        let rules = UserRules {
            blocked_hosts: (0..8000).map(|i| format!("BLOCKED{i}.example.")).collect(),
            boosted_hosts: (0..8000).map(|i| format!("BOOSTED{i}.example.")).collect(),
        };
        let results: Vec<SearchResult> = (0..8000)
            .map(|i| r(&format!("https://host{i}.example/x"), i, "Mojeek"))
            .collect();
        let started = std::time::Instant::now();
        let merged = merge_results(&[results], &rules, 8000);
        assert_eq!(merged.len(), 8000);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "rules x results flood took {:?}",
            started.elapsed()
        );
    }

    fn r(url: &str, rank: usize, engine: &str) -> SearchResult {
        SearchResult {
            title: format!("t{rank}"),
            url: url.to_string(),
            snippet: String::new(),
            source_engine: engine.to_string(),
            rank,
        }
    }

    #[test]
    fn query_url_encodes() {
        let e = &DEFAULT_ENGINES[0];
        assert_eq!(
            query_url(e, "rust browser & co"),
            "https://www.mojeek.com/search?q=rust+browser+%26+co"
        );
    }

    #[test]
    fn normalize_strips_tracking() {
        assert_eq!(
            normalize_url("HTTPS://Example.COM/Path/?utm_source=x&id=3#frag"),
            "https://example.com/Path?id=3"
        );
    }

    #[test]
    fn merge_dedupes_blocks_boosts() {
        let a = vec![
            r("https://spam.example/x", 0, "Mojeek"),
            r("https://good.example/a?utm_medium=m", 1, "Mojeek"),
            r("https://other.example/b", 2, "Mojeek"),
        ];
        let b = vec![
            r("https://good.example/a", 0, "Brave"),
            r("https://other.example/b", 1, "Brave"),
        ];
        let rules = UserRules {
            blocked_hosts: vec!["spam.example".into()],
            boosted_hosts: vec![],
        };
        let merged = merge_results(&[a, b], &rules, 10);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].url, "https://good.example/a");
        assert_eq!(merged[0].source_engine, "Mojeek+Brave");
        assert!(merged.iter().all(|x| !x.url.contains("spam")));
    }

    #[test]
    fn extract_generic_results() {
        let html = r#"<a href="https://www.mojeek.com/about">About</a>
        <a href="https://example.com/page">Example <b>Page</b> Title</a>
        <a href="/relative">Relative</a>
        <a href="https://rust-lang.org/">Rust Language</a>"#;
        let got = extract_results(html, "Mojeek", "www.mojeek.com");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].title, "Example Page Title");
        assert_eq!(got[1].rank, 1);
    }

    #[test]
    fn hostile_html_never_panics() {
        for s in ["", "<a", "<a href=\"", "<a href=\"https://x", "<<<<>>>>"] {
            let _ = extract_results(s, "X", "x.example");
        }
    }

    #[test]
    fn chief1441_hostile_extract_and_normalize_edges() {
        // Uppercase tags/hrefs, nested unclosed anchors, and
        // entity double-decode order all keep old semantics.
        let html = "<A HREF=\"https://EXAMPLE.com/a\">Big Title</A>\
                    <a href=\"https://b.example/\">outer <a href=\"https://c.example/\">inner text</a> tail";
        let got = extract_results(html, "X", "x.example");
        assert_eq!(got.len(), 3, "{got:?}");
        assert_eq!(got[0].url, "https://EXAMPLE.com/a");
        assert_eq!(strip_tags("a &amp;lt; b"), "a < b");
        assert_eq!(strip_tags("  a \n\t b  "), "a b");
        assert_eq!(decode_entities("plain"), "plain");
        // Blocked/boosted subdomain predicate, incl. empty rule.
        let rules = UserRules {
            blocked_hosts: vec!["example.com".into(), String::new()],
            boosted_hosts: vec!["good.example".into()],
        };
        assert!(rules.blocked("example.com"));
        assert!(rules.blocked("sub.example.com"));
        assert!(!rules.blocked("notexample.com"));
        // chief2211: an empty rule matches nothing; it used
        // to match any host ending in `.` by accident.
        assert!(!rules.blocked("trailing."));
        assert!(rules.boosted("www.good.example"));
        // Userinfo is stripped, never kept (see
        // normalize_url): the row, dedupe key and click
        // target name the real host only.
        assert_eq!(
            normalize_url("HTTP://User@EXAMPLE.com:8080/Path/?b=2&utm_x=1&a=1"),
            "http://example.com:8080/Path?b=2&a=1"
        );
        assert_eq!(percent_encode_query("a+b\u{1f600}"), "a%2Bb%F0%9F%98%80");
    }

    #[test]
    fn chief0641b_extract_results_hostile_anchor_soup_bounded() {
        // Thousands of nested anchors sharing one close,
        // each title collapsing under 3 chars: extraction
        // must terminate via the examined-anchor budget and
        // still find a later real result only within budget.
        let mut html = String::new();
        for i in 0..5_000 {
            html.push_str(&format!(
                "<a href=\"https://x{i}.example/\"><span {}>",
                "y".repeat(200)
            ));
        }
        html.push_str("x</a>");
        let out = extract_results(&html, "E", "engine.example");
        assert!(out.len() <= 50);
        // Normal page still extracts in order.
        let page = "<a href=\"https://a.example/\">Alpha result</a> \
                    <a href=\"https://b.example/\">Beta result</a>";
        let out = extract_results(page, "E", "engine.example");
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].title, "Alpha result");
        assert_eq!(out[1].rank, 1);
    }
    #[test]
    fn settings_defaults_plan_and_config_round_trip() {
        let mut s = LocalSearchSettings::default();
        assert!(s.is_enabled("Mojeek"));
        assert!(!s.is_enabled("Marginalia"));
        let plan = s.plan("rust browser").unwrap();
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0].0, "Mojeek");
        assert!(plan[0].1.contains("q=rust+browser"));
        s.set_engine("Marginalia", true).unwrap();
        s.set_engine("Brave", false).unwrap();
        assert!(s.set_engine("Nope", true).is_err());
        s.set_rule("Spam.Example.", Some(true)).unwrap();
        s.set_rule("good.example", Some(false)).unwrap();
        let back = LocalSearchSettings::from_config_string(&s.to_config_string());
        assert_eq!(back, s);
        // All-disabled round-trips instead of reverting to defaults.
        for e in DEFAULT_ENGINES {
            s.set_engine(e.name, false).unwrap();
        }
        let back = LocalSearchSettings::from_config_string(&s.to_config_string());
        assert!(back.enabled_engines.is_empty());
        assert!(back.plan("x").is_err());
        // Absent engine lines (older profile) mean defaults.
        let back = LocalSearchSettings::from_config_string("blocked=a.example\n");
        assert_eq!(back.enabled_engines.len(), 3);
        assert_eq!(back.rules.blocked_hosts, vec!["a.example".to_string()]);
    }

    #[test]
    fn host_rule_validation_refuses_non_hosts() {
        assert_eq!(validate_host_rule("EXAMPLE.com.").unwrap(), "example.com");
        assert_eq!(
            validate_host_rule("[::ffff:127.0.0.1]").unwrap(),
            "127.0.0.1"
        );
        for bad in [
            "",
            "https://example.com",
            "example.com/path",
            "example.com:8080",
            "*.example.com",
            "user@example.com",
            "nodot",
            "exa mple.com",
            "..example.com",
        ] {
            assert!(validate_host_rule(bad).is_err(), "{bad:?}");
        }
        // Block then boost moves the host, never both.
        let mut s = LocalSearchSettings::default();
        s.set_rule("a.example", Some(true)).unwrap();
        s.set_rule("a.example", Some(false)).unwrap();
        assert!(s.rules.blocked_hosts.is_empty());
        assert_eq!(s.rules.boosted_hosts.len(), 1);
        s.set_rule("a.example", None).unwrap();
        assert!(s.rules.boosted_hosts.is_empty());
        // Query validation.
        assert!(s.plan("   ").is_err());
        assert!(s.plan(&"x".repeat(MAX_QUERY_CHARS + 1)).is_err());
    }

    #[test]
    fn run_local_search_merges_fixtures_and_names_failures() {
        let mut s = LocalSearchSettings::default();
        s.set_rule("spam.example", Some(true)).unwrap();
        let outcome = run_local_search(&s, "rust", |url| {
            if url.contains("mojeek") {
                Ok(r#"<a href="https://good.example/a">Good Result</a>
                      <a href="https://spam.example/x">Spam Result</a>"#
                    .to_string())
            } else if url.contains("brave") {
                Ok(r#"<a href="https://good.example/a">Good Result</a>
                      <a href="https://other.example/b">Other Result</a>"#
                    .to_string())
            } else {
                Err("connection refused".to_string())
            }
        })
        .unwrap();
        assert_eq!(outcome.results.len(), 2, "{outcome:?}");
        assert_eq!(outcome.results[0].url, "https://good.example/a");
        assert_eq!(outcome.results[0].source_engine, "Mojeek+Brave");
        assert_eq!(outcome.engine_errors.len(), 1);
        assert_eq!(outcome.engine_errors[0].0, "DuckDuckGo");
    }
    #[test]
    fn fix3048_colon_rules_only_ip_literals() {
        // Probe cases: multi-colon spellings used to be
        // accepted as inert rules.
        for bad in [
            "example.com:8080:9090",
            "a::b.example",
            "example.com::8080",
            "example.com:8080",
            "[example.com]:8080",
            "1:2:3",
        ] {
            assert!(validate_host_rule(bad).is_err(), "{bad:?}");
        }
        // Benign twins: real IP literals keep their colons,
        // mapped forms fold, DNS names stay exact.
        assert_eq!(validate_host_rule("[::1]").unwrap(), "::1");
        assert_eq!(validate_host_rule("::1").unwrap(), "::1");
        assert_eq!(validate_host_rule("[2001:db8::1]").unwrap(), "2001:db8::1");
        assert_eq!(
            validate_host_rule("[::ffff:127.0.0.1]").unwrap(),
            "127.0.0.1"
        );
        assert_eq!(validate_host_rule("example.com").unwrap(), "example.com");
        // Label-invalid names are inert rules too.
        for bad in [
            "-bad.example",
            "bad-.example",
            "_dmarc.example",
            "999.999.999.999",
            "example.123",
        ] {
            assert!(validate_host_rule(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            validate_host_rule("a-b.xn--nxasmq6b.example").unwrap(),
            "a-b.xn--nxasmq6b.example"
        );
        assert_eq!(validate_host_rule("localhost").unwrap(), "localhost");
    }

    #[test]
    fn fix3048_titles_cleaned_and_capped() {
        let html = "<a href=\"https://a.example/\">Real \u{202e}evil\u{1b}[31m Title</a>\
                    <a href=\"https://b.example/\">Plain Benign Title</a>";
        let got = extract_results(html, "E", "engine.example");
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(!got[0].title.contains('\u{202e}'), "{:?}", got[0].title);
        assert!(!got[0].title.contains('\u{1b}'), "{:?}", got[0].title);
        assert_eq!(got[1].title, "Plain Benign Title");
        // Stored titles are capped, extraction and merge alike.
        let long = "x".repeat(5_000);
        let html = format!("<a href=\"https://a.example/\">{long}</a>");
        let got = extract_results(&html, "E", "engine.example");
        assert_eq!(got[0].title.chars().count(), MAX_RESULT_TITLE_CHARS);
        let mut hostile = r("https://a.example/", 0, "E");
        hostile.title = format!("hi \u{202e}{}", "y".repeat(5_000));
        let merged = merge_results(&[vec![hostile]], &UserRules::default(), 10);
        assert!(!merged[0].title.contains('\u{202e}'));
        assert!(merged[0].title.chars().count() <= MAX_RESULT_TITLE_CHARS);
    }

    #[test]
    fn fix3048_userinfo_stripped_everywhere() {
        assert_eq!(
            normalize_url("https://bank.example@evil.example/"),
            "https://evil.example"
        );
        assert_eq!(
            normalize_url("https://user:pass@evil.example:8443/x?y=1"),
            "https://evil.example:8443/x?y=1"
        );
        // Benign twin: no userinfo, byte-exact as before;
        // an @ in the path is not userinfo.
        assert_eq!(
            normalize_url("https://evil.example/@bank.example"),
            "https://evil.example/@bank.example"
        );
        // Dedupe: userinfo and bare spellings are one result.
        let merged = merge_results(
            &[vec![
                r("https://bank.example@evil.example/x", 0, "Mojeek"),
                r("https://evil.example/x", 0, "Brave"),
            ]],
            &UserRules::default(),
            10,
        );
        assert_eq!(merged.len(), 1, "{merged:?}");
        assert_eq!(merged[0].url, "https://evil.example/x");
    }

    #[test]
    fn fix3048_result_urls_capped_cleaned_and_hosted() {
        // Bidi/control in the URL (title spoof class),
        // over-long href, and empty host are all dropped,
        // at extraction and at merge alike.
        let html =
            "<a href=\"https://evil.example/\u{202e}moc.elpmaxe\u{1b}[31m\">Spoof Row Title</a>\
                    <a href=\"https://bank.example@/path\">Empty Host Title</a>\
                    <a href=\"https://good.example/page\">Good Result Title</a>";
        let got = extract_results(html, "E", "engine.example");
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].url, "https://good.example/page");
        let long = format!("https://evil.example/{}", "a".repeat(100_000));
        let html = format!("<a href=\"{long}\">Long Href Title</a>");
        assert!(extract_results(&html, "E", "engine.example").is_empty());
        for hostile in [
            "https://evil.example/\u{202e}moc.elpmaxe\u{1b}[31m".to_string(),
            "https://bank.example@/path".to_string(),
            "https:///path".to_string(),
            long.clone(),
        ] {
            let merged = merge_results(&[vec![r(&hostile, 0, "E")]], &UserRules::default(), 10);
            assert!(merged.is_empty(), "{hostile:.60} -> {merged:?}");
        }
        // Benign twins: a long-but-legal URL at exactly the
        // cap survives byte-exact; one byte past it drops.
        let base = "https://good.example/";
        let at_cap = format!(
            "{base}{}",
            "a".repeat(crate::library::MAX_URL_BYTES - base.len())
        );
        assert_eq!(at_cap.len(), crate::library::MAX_URL_BYTES);
        let merged = merge_results(&[vec![r(&at_cap, 0, "E")]], &UserRules::default(), 10);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].url, at_cap);
        let past_cap = format!("{at_cap}a");
        assert!(
            merge_results(&[vec![r(&past_cap, 0, "E")]], &UserRules::default(), 10,).is_empty()
        );
    }

    #[test]
    fn fix3048_engine_none_clears_prior_engine_lines() {
        let s = LocalSearchSettings::from_config_string("engine=Brave\nengine=none\n");
        assert!(s.enabled_engines.is_empty(), "{s:?}");
        // Later explicit engine lines still win after none.
        let s = LocalSearchSettings::from_config_string("engine=none\nengine=Brave\n");
        assert_eq!(s.enabled_engines, vec!["Brave".to_string()]);
    }

    #[test]
    fn fix3048_cap_full_move_changes_nothing() {
        for (fill_blocked, kind) in [(true, Some(false)), (false, Some(true))] {
            // Destination list full, victim in the other list:
            // the refused move must keep the victim listed.
            let mut s = LocalSearchSettings::default();
            for i in 0..MAX_RULE_HOSTS {
                let host = format!("h{i}.example");
                if fill_blocked {
                    s.rules.blocked_hosts.push(host);
                } else {
                    s.rules.boosted_hosts.push(host);
                }
            }
            // kind is the move INTO the full list.
            let (full, other) = if fill_blocked {
                (Some(true), Some(false))
            } else {
                (Some(false), Some(true))
            };
            let _ = kind;
            s.set_rule("victim.example", other).unwrap();
            let before = s.clone();
            assert!(s.set_rule("victim.example", full).is_err());
            assert_eq!(s, before, "refused move mutated state");
            // Benign twins at the cap: re-adding a host
            // already in the full list, and clearing, work.
            assert!(s.set_rule("h0.example", full).is_ok());
            assert!(s.set_rule("victim.example", None).is_ok());
        }
    }

    #[test]
    fn fix3048_buried_engine_choice_survives_rule_flood() {
        let mut text = String::new();
        for i in 0..2100 {
            text.push_str(&format!("blocked=h{i}.example\n"));
        }
        text.push_str("engine=none\n");
        let back = LocalSearchSettings::from_config_string(&text);
        assert!(
            back.enabled_engines.is_empty(),
            "buried engine=none reverted to defaults: {:?}",
            back.enabled_engines
        );
        assert_eq!(back.rules.blocked_hosts.len(), MAX_RULE_HOSTS);
        // A buried single-engine choice is read too.
        let mut text = String::new();
        for i in 0..2100 {
            text.push_str(&format!("boosted=h{i}.example\n"));
        }
        text.push_str("engine=Brave\n");
        let back = LocalSearchSettings::from_config_string(&text);
        assert_eq!(back.enabled_engines, vec!["Brave".to_string()]);
        // Benign twin: no engine lines still means defaults.
        let back = LocalSearchSettings::from_config_string("blocked=a.example\n");
        assert_eq!(back.enabled_engines.len(), 3);
    }

    #[test]
    fn fix3048_error_echoes_bounded() {
        let mut s = LocalSearchSettings::default();
        let err = s.set_engine(&"x".repeat(100_000), true).unwrap_err();
        assert!(err.len() < 200, "{} bytes", err.len());
        let outcome = run_local_search(&s, "rust", |_| Err("e".repeat(100_000))).unwrap();
        assert_eq!(outcome.engine_errors.len(), 3);
        assert!(outcome
            .engine_errors
            .iter()
            .all(|(_, reason)| reason.chars().count() <= 200));
    }

    #[test]
    fn fix3048_result_window_reaches_every_result() {
        assert_eq!(local_search_window(50, 0, 8), (0, 8, 7));
        assert_eq!(local_search_window(50, 6, 8), (48, 50, 7));
        assert_eq!(local_search_window(50, 99, 8), (48, 50, 7));
        assert_eq!(local_search_window(0, 3, 8), (0, 0, 1));
        assert_eq!(local_search_window(8, 0, 8), (0, 8, 1));
        // Every index in exactly one page.
        let mut seen = Vec::new();
        for page in 0..7 {
            let (start, end, _) = local_search_window(50, page, 8);
            seen.extend(start..end);
        }
        assert_eq!(seen, (0..50).collect::<Vec<_>>());
    }
}
