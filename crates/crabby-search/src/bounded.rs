//! Bounded, redacted echoes of hostile strings.
//!
//! Most input surfaces in this crate already cap and
//! sanitise what they *store* or *display as content*
//! (query parsing, provider items, saved searches, smart
//! folders). The remaining leak shape is the *echo*: an
//! error message, audit detail, log line, CLI refusal or
//! explanation label that quotes an attacker-supplied
//! string back. Quoted whole, that string can be
//! megabytes long, carry control/bidi characters that
//! forge log lines or spoof direction, or be
//! credential-shaped (`--token=...`, a pasted
//! `Authorization: Bearer ...`, a URL with userinfo)
//! and ride into logs and agent responses that were
//! never meant to hold secrets.
//!
//! [`echo_bounded`] is the single funnel for those
//! echoes: it scans only a bounded prefix, strips
//! control/format characters, masks credential-shaped
//! values with [`redact_secret_shaped`], and truncates
//! on a char boundary with an explicit `…` marker.
//! Content the user is meant to see (a result title, a
//! saved query they explicitly list) does not go through
//! here; this is for quoting untrusted text *about*
//! itself, where recognisability matters and fidelity
//! does not. Redaction is a heuristic, not a proof: a
//! secret with no recognisable key name or shape still
//! shows, so callers keep secret-bearing fields out of
//! echoes entirely where they can.

/// Default cap for a quoted hostile string in an error,
/// audit detail, or CLI refusal.
pub const MAX_ECHO_CHARS: usize = 128;
/// Hard cap inside [`redact_secret_shaped`]: redaction
/// itself must never allocate without limit on a hostile
/// megabyte input.
pub const MAX_REDACT_CHARS: usize = 4_096;

const MASK: &str = "•••";

/// Bound `s` to `max_chars` characters, appending `…`
/// when anything was cut so truncation is visible, never
/// silent. Scans at most `max_chars + 1` chars.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars.saturating_add(1)).collect();
    if out.chars().count() <= max_chars {
        return out;
    }
    out = out.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Format/bidi/zero-width/tag characters that must not
/// survive into an echo: they forge log lines, spoof
/// direction, or smuggle hidden text past readers.
fn is_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{061c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}'
                | '\u{fff0}'..='\u{fff8}'
        )
}

/// Quote `s` safely at `max_chars`: bounded scan, control
/// characters folded to spaces, format/bidi characters
/// stripped, credential-shaped values masked, then
/// truncated with a visible marker. Whitespace runs
/// collapse (redaction tokenises), which is fine for an
/// echo and keeps one hostile string on one log line.
pub fn echo_bounded(s: &str, max_chars: usize) -> String {
    // Scan only enough prefix to fill the echo even after
    // stripping/redaction shrinks it; a megabyte of bidi
    // marks must not be walked whole to quote 128 chars.
    let scan_cap = max_chars.saturating_mul(4).saturating_add(256);
    let cleaned: String = s
        .chars()
        .take(scan_cap)
        .filter_map(|c| {
            if c.is_control() {
                Some(' ')
            } else if is_format_char(c) {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    truncate_chars(&redact_secret_shaped(&cleaned), max_chars)
}

/// Key names whose values are credentials wherever they
/// appear as `--key=value`, `--key value`, `key=value`,
/// `KEY=value` or a `Key: value` header. Matched
/// case-insensitively against the key's `-`/`_`/`.`-
/// separated segments, so `api-token`, `client_secret`,
/// `DB_PASSWORD` and `x-api-key` all hit, while
/// `author`, `tokenizer` and `compass` do not.
const SECRET_KEY_MARKERS: &[&str] = &[
    "token",
    "password",
    "passwd",
    "secret",
    "api-key",
    "apikey",
    "api_key",
    "access-key",
    "access_key",
    "private-key",
    "private_key",
    "credential",
    "auth",
    "authorization",
    "bearer",
    "session",
    "cookie",
    "pwd",
    "pass",
    "passphrase",
    "signature",
    "otp",
    "totp",
    "pin",
    "response",
];

fn key_is_secret(key: &str) -> bool {
    let key = key.trim_start_matches('-').to_ascii_lowercase();
    let segments: Vec<&str> = key
        .split(['-', '_', '.'])
        .map(|segment| segment.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|segment| !segment.is_empty())
        .collect();
    if SECRET_KEY_MARKERS.iter().any(|marker| {
        let marker_segments: Vec<&str> = marker.split(['-', '_']).collect();
        segments
            .windows(marker_segments.len())
            .any(|window| window == marker_segments.as_slice())
    }) {
        return true;
    }
    // Glued names with no separator: `PGPASSWORD`,
    // `clientsecret`, `accesstoken`. Suffix-only so
    // `tokenizer`/`secretary` stay visible; `pass` is
    // excluded so `compass`/`bypass` do not match.
    segments.iter().any(|segment| {
        ["password", "passwd", "passphrase", "token", "secret"]
            .iter()
            .any(|suffix| segment.len() > suffix.len() && segment.ends_with(suffix))
    })
}

/// Bare credential values with well-known shapes, passed
/// with no key name to match on: JWTs and the prefixed
/// token formats of common providers.
fn looks_like_bare_credential(token: &str) -> bool {
    let token = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')'));
    if token.starts_with("eyJ") && token.matches('.').count() == 2 {
        return token.split('.').all(|part| {
            part.len() >= 4
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    }
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "xoxr-",
        "sk-proj-",
        "sk-ant-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "hf_",
        "npm_",
        "pypi-",
        "AIza",
    ];
    if PREFIXES.iter().any(|prefix| token.starts_with(prefix)) && token.len() > 12 {
        return true;
    }
    // AWS access key id: AKIA/ASIA + 16 upper/digits.
    token.len() == 20
        && (token.starts_with("AKIA") || token.starts_with("ASIA"))
        && token
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Quote opened by a masked value but not yet closed:
/// `--password "hunter 2"` splits into two tokens, and
/// masking only the first would leak the rest.
fn unclosed_quote(value: &str) -> Option<char> {
    let mut chars = value.chars();
    match chars.next() {
        Some(q @ ('"' | '\'')) if value.len() < 2 || !value.ends_with(q) => Some(q),
        _ => None,
    }
}

/// Auth scheme words that precede the actual credential
/// (`Authorization: Bearer <token>`). The scheme itself
/// is not secret; the token after it is.
fn is_auth_scheme(value: &str) -> bool {
    let value = value.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
    [
        "bearer",
        "basic",
        "token",
        "apikey",
        "api-key",
        "digest",
        "negotiate",
    ]
    .contains(&value.to_ascii_lowercase().as_str())
}

/// `user:pass` (curl `--user`/`-u` value) -> `user:•••`.
fn redact_user_pass(value: &str) -> String {
    match value.split_once(':') {
        Some((user, _pass)) => format!("{user}:{MASK}"),
        None => value.to_string(),
    }
}

/// Semicolon connection strings (`Server=x;Password=y;`)
/// and cookie pairs: mask secret-named `k=v` segments.
/// With `mask_all`, every value is masked (Cookie).
fn redact_semicolon_pairs(token: &str, mask_all: bool) -> String {
    token
        .split(';')
        .map(|pair| match pair.split_once('=') {
            Some((key, _value)) if mask_all || key_is_secret(key) => {
                format!("{key}={MASK}")
            }
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// A bare secret-key word (`password`, `otp`, ...) only
/// masks the following token when that token actually
/// looks like a credential value, so ordinary prose
/// ("password expires soon", "secret plans") survives.
fn looks_like_credential_value(token: &str) -> bool {
    let token = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '.' | ':'));
    token.len() >= 6
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/'))
        && (token.bytes().any(|b| b.is_ascii_digit()) || token.len() >= 10)
}

/// Mask credential-shaped values in `text`. Handles
/// `--key=value`, `--key value`, `KEY=value`,
/// `Key: value` headers (`x-api-key: …`, `Cookie: …`),
/// `Authorization: Bearer …` / bare `Bearer …`, URL
/// userinfo (`scheme://user:pass@host`) and
/// credential-named URL query/fragment parameters,
/// semicolon connection strings, curl `--user`/`-u`,
/// bare provider tokens/JWTs, and a secret-key word
/// followed by a credential-looking value. The key is
/// kept so the shape stays recognisable; only the value
/// becomes `•••`. Input is capped at
/// [`MAX_REDACT_CHARS`] first, so redaction itself is
/// bounded work on hostile input.
pub fn redact_secret_shaped(text: &str) -> String {
    let bounded = truncate_chars(text, MAX_REDACT_CHARS);
    let mut out: Vec<String> = Vec::new();
    let mut mask_next = false;
    let mut mask_next_user_pass = false;
    let mut cookie_mode = false;
    let mut quote_mask: Option<char> = None;
    // A bare secret-key word seen as the previous token:
    // mask this token only if it looks like a value.
    let mut secret_word_pending = false;
    for token in bounded.split_whitespace() {
        if let Some(q) = quote_mask {
            if token.ends_with(q) {
                quote_mask = None;
            }
            continue;
        }
        if cookie_mode {
            if token.contains('=') && !token.contains("://") && !token.starts_with('-') {
                out.push(redact_semicolon_pairs(token, true));
                continue;
            }
            cookie_mode = false;
        }
        if mask_next_user_pass {
            out.push(redact_user_pass(token));
            mask_next_user_pass = false;
            quote_mask = unclosed_quote(token);
            secret_word_pending = false;
            continue;
        }
        if mask_next {
            if is_auth_scheme(token) {
                continue;
            }
            out.push(MASK.to_string());
            mask_next = false;
            quote_mask = unclosed_quote(token);
            secret_word_pending = false;
            continue;
        }
        if secret_word_pending {
            secret_word_pending = false;
            if looks_like_credential_value(token) || looks_like_bare_credential(token) {
                out.push(MASK.to_string());
                quote_mask = unclosed_quote(token);
                continue;
            }
        }
        let lower = token
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':')
            .to_ascii_lowercase();
        if lower == "bearer" || lower == "authorization:" || lower == "authorization" {
            out.push(token.to_string());
            mask_next = true;
            continue;
        }
        if token == "--user" || token == "-u" {
            out.push(token.to_string());
            mask_next_user_pass = true;
            continue;
        }
        if let Some(value) = token.strip_prefix("--user=") {
            out.push(format!("--user={}", redact_user_pass(value)));
            quote_mask = unclosed_quote(value);
            continue;
        }
        if let Some(value) = token
            .strip_prefix("-u=")
            .or_else(|| token.strip_prefix("-u").filter(|v| v.contains(':')))
        {
            out.push(format!("-u{}", redact_user_pass(value)));
            continue;
        }
        if token.contains(';') && token.contains('=') && !token.contains("://") {
            out.push(redact_semicolon_pairs(token, false));
            continue;
        }
        if let Some((key, value)) = token.split_once('=') {
            if !key.contains('/') && key_is_secret(key) {
                if is_auth_scheme(value) {
                    out.push(format!("{key}={value}"));
                    mask_next = true;
                } else {
                    out.push(format!("{key}={MASK}"));
                    quote_mask = unclosed_quote(value);
                }
                continue;
            }
        }
        if let Some((key, value)) = token.split_once(':') {
            let name = key.rsplit('=').next().unwrap_or(key);
            if !key.contains('/') && key_is_secret(name) {
                if is_auth_scheme(value) {
                    out.push(format!("{key}:{value}"));
                    mask_next = true;
                } else if value.is_empty() {
                    out.push(format!("{key}:"));
                    if name
                        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                        .eq_ignore_ascii_case("cookie")
                    {
                        cookie_mode = true;
                    } else {
                        mask_next = true;
                    }
                } else {
                    out.push(format!("{key}:{MASK}"));
                    cookie_mode = value.ends_with(';')
                        && name
                            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                            .eq_ignore_ascii_case("cookie");
                }
                continue;
            }
        }
        if token.starts_with('-') && key_is_secret(token) {
            out.push(token.to_string());
            mask_next = true;
            continue;
        }
        if looks_like_bare_credential(token) {
            out.push(MASK.to_string());
            continue;
        }
        // Bare secret-key word: arm the value check for
        // the next token without masking this one.
        let word = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        if !word.is_empty() && key_is_secret(word) && word.len() == token.len() {
            secret_word_pending = true;
        }
        out.push(redact_url_userinfo(token));
    }
    out.join(" ")
}

/// `scheme://user:pass@host/path` → `scheme://user:•••@host/path`,
/// plus credential-named query/fragment parameters. The
/// authority ends at the first `/`, `?` or `#`, and the
/// userinfo within it ends at the *last* `@`: a password
/// may itself contain `@`, so splitting on the first
/// would leak its tail as part of the "host".
fn redact_url_userinfo(token: &str) -> String {
    let Some((scheme, rest)) = token.split_once("://") else {
        // Scheme-less `user:pass@host/db` (DSNs). The colon
        // must precede the last `@` and no `/` may precede
        // the colon, so scp-style `git@host:org/repo` and
        // plain paths stay untouched.
        if let Some(at) = token.rfind('@') {
            let (userinfo, host) = token.split_at(at);
            if let Some((user, _pass)) = userinfo.split_once(':') {
                if !user.is_empty()
                    && !user.contains('/')
                    && host.len() > 1
                    && !host[1..].starts_with('/')
                {
                    return format!("{user}:{MASK}{host}");
                }
            }
        }
        return token.to_string();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let authority = match authority.rfind('@') {
        Some(at) => {
            let (userinfo, host) = authority.split_at(at);
            match userinfo.split_once(':') {
                Some((user, _pass)) => format!("{user}:{MASK}{host}"),
                None => authority.to_string(),
            }
        }
        None => authority.to_string(),
    };
    format!("{scheme}://{authority}{}", redact_url_query(tail))
}

/// Mask credential-named parameters in a URL tail: query
/// (`/path?token=abc&page=2`) and fragment
/// (`/cb#access_token=abc`) alike; `;` is honoured as a
/// legacy query separator too.
fn redact_url_query(tail: &str) -> String {
    fn mask_params(params: &str) -> String {
        let mut out = String::new();
        for (i, pair) in params.split(['&', ';']).enumerate() {
            if i > 0 {
                out.push('&');
            }
            match pair.split_once('=') {
                Some((key, _value)) if key_is_secret(key) => {
                    out.push_str(&format!("{key}={MASK}"));
                }
                _ => out.push_str(pair),
            }
        }
        out
    }
    let (before_query, rest) = match tail.find('?') {
        Some(i) => tail.split_at(i + 1),
        None => ("", tail),
    };
    let (query, fragment) = match rest.find('#') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let fragment = match fragment.strip_prefix('#') {
        Some(params) if params.contains('=') => format!("#{}", mask_params(params)),
        _ => fragment.to_string(),
    };
    if before_query.is_empty() {
        format!("{query}{fragment}")
    } else {
        format!("{before_query}{}{fragment}", mask_params(query))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_marks_the_cut_on_a_char_boundary() {
        assert_eq!(truncate_chars("héllo", 5), "héllo");
        assert_eq!(truncate_chars("héllo wörld", 5), "héllo…");
        assert_eq!(truncate_chars("", 0), "");
        assert_eq!(truncate_chars("x", 0), "…");
        assert_eq!(truncate_chars("abcd", 4), "abcd");
        assert_eq!(truncate_chars("héllo", usize::MAX), "héllo");
    }

    #[test]
    fn echo_strips_control_bidi_and_bounds_scan() {
        let hostile = format!("report\u{202e}\u{200b}\n\u{1b}[31m{}", "x".repeat(100_000));
        let echo = echo_bounded(&hostile, 32);
        assert!(echo.chars().count() <= 33, "{echo}");
        assert!(!echo.contains('\u{202e}') && !echo.contains('\u{200b}'));
        assert!(!echo.contains('\n') && !echo.contains('\u{1b}'));
        // A wall of stripped chars cannot hide the cap or
        // make the echo walk the whole input.
        let wall = "\u{202e}".repeat(1_000_000);
        assert_eq!(echo_bounded(&wall, 32), "");
        assert_eq!(echo_bounded("", 32), "");
        assert_eq!(echo_bounded("plain name", 32), "plain name");
    }

    #[test]
    fn redacts_assignment_header_and_flag_shapes() {
        for (input, want) in [
            ("app --token=abc123 --verbose", "app --token=••• --verbose"),
            ("app --api-key abc123 run", "app --api-key ••• run"),
            ("env DB_PASSWORD=hunter2 app", "env DB_PASSWORD=••• app"),
            ("env PGPASSWORD=hunter2 psql", "env PGPASSWORD=••• psql"),
            (
                "curl -H Authorization: Bearer xyz123 https://x.test",
                "curl -H Authorization: ••• https://x.test",
            ),
            (
                "curl -H x-api-key: abc123 https://x.test",
                "curl -H x-api-key: ••• https://x.test",
            ),
            (
                "curl -H X-Api-Key:abc123 https://x.test",
                "curl -H X-Api-Key:••• https://x.test",
            ),
            (
                "app Server=db;User Id=x;Password=hunter2;Encrypt=true",
                "app Server=db;User Id=x;Password=•••;Encrypt=true",
            ),
            (
                "curl -H Cookie: session=abc123 theme=dark https://x.test",
                "curl -H Cookie: session=••• theme=••• https://x.test",
            ),
            ("app --password \"hunter 2\" run", "app --password ••• run"),
            ("otp 483920 for sign-in", "otp ••• for sign-in"),
            ("password hunter2x", "password •••"),
        ] {
            assert_eq!(redact_secret_shaped(input), want, "{input}");
        }
    }

    #[test]
    fn redacts_url_and_bare_credential_shapes() {
        for (input, want) in [
            (
                "git clone https://user:p@ss@host/repo.git",
                "git clone https://user:•••@host/repo.git",
            ),
            (
                "app https://host/x?token=abc123&page=2#access_token=def456",
                "app https://host/x?token=•••&page=2#access_token=•••",
            ),
            (
                "curl -u ada:hunter2 https://x.test",
                "curl -u ada:••• https://x.test",
            ),
            (
                "app ada:hunter2@db.internal/app",
                "app ada:•••@db.internal/app",
            ),
            ("app ghp_1234567890abcdef run", "app ••• run"),
            (
                "app eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart run",
                "app ••• run",
            ),
            ("app AKIAIOSFODNN7EXAMPLE run", "app ••• run"),
        ] {
            assert_eq!(redact_secret_shaped(input), want, "{input}");
        }
    }

    #[test]
    fn non_credentials_survive_untouched() {
        for input in [
            "app --author=ada --output=/tmp/x",
            "app --tokenizer=bert --keyboard=us --api-version=2",
            "app --compass=north ext=pdf size:large",
            "password expires soon",
            "secret plans for the weekend",
            "git clone git@github.com:org/repo.git",
            "git clone https://user@host/repo.git",
            "app https://host/p:q@x?page=2",
            "",
        ] {
            assert_eq!(redact_secret_shaped(input), input, "{input}");
        }
    }

    #[test]
    fn redaction_output_is_bounded_and_secret_tail_cannot_leak() {
        let huge = format!("app {} --password=hunter2", "x".repeat(100_000));
        let out = redact_secret_shaped(&huge);
        assert!(out.chars().count() <= MAX_REDACT_CHARS + 1);
        assert!(!out.contains("hunter2"));
        // Secret first, flood after: still masked, still capped.
        let echo = echo_bounded(&format!("--token=abc123 {}", "y".repeat(100_000)), 64);
        assert!(echo.starts_with("--token=•••"), "{echo}");
        assert!(echo.chars().count() <= 65);
        assert!(!echo.contains("abc123"));
    }

    #[test]
    fn hostile_surfaces_echo_bounded_and_redacted() {
        // Smart-folder import errors quote the bad value:
        // bounded, bidi-stripped, credential-masked even at
        // the 64 KiB import cap.
        let header = "crabby-smart-folder\t1\nname\tX\ndescription\t\n";
        let bad_mode = format!(
            "{header}match\t--token=abc123{}\nsort\tmodified-desc\nlimit\t10\ncriterion\thidden\ttrue\n",
            "x".repeat(10_000)
        );
        let err = crate::smart_folder::smart_folder_from_text(&bad_mode).unwrap_err();
        assert!(err.chars().count() <= 120, "{err}");
        assert!(!err.contains("abc123"), "{err}");
        let bad_line = format!(
            "{header}match\tall\nsort\tmodified-desc\nlimit\t10\npassword=hunter2\u{202e}{}\n",
            "y".repeat(10_000)
        );
        let err = crate::smart_folder::smart_folder_from_text(&bad_line).unwrap_err();
        assert!(
            !err.contains("hunter2") && !err.contains('\u{202e}'),
            "{err}"
        );
        // Extension comma flood refuses by count, not by
        // collecting thousands of strings first.
        let flood = format!(
            "{header}match\tall\nsort\tmodified-desc\nlimit\t10\ncriterion\textension-in\t{}\n",
            "pdf,".repeat(5_000)
        );
        assert!(crate::smart_folder::smart_folder_from_text(&flood)
            .unwrap_err()
            .contains("extensions"));
        // Export of a hand-built invalid folder is bounded
        // and stays invalid on re-import.
        let folder = crate::smart_folder::SmartFolder {
            name: "n".repeat(100_000),
            description: String::new(),
            match_mode: crate::smart_folder::MatchMode::All,
            criteria: vec![crate::smart_folder::Criterion::NameContains(
                "v".repeat(100_000),
            )],
            sort: crate::smart_folder::SmartSort::ModifiedDesc,
            limit: 10,
        };
        let text = crate::smart_folder::smart_folder_to_text(&folder);
        assert!(text.len() < 2_048, "{}", text.len());
        assert!(crate::smart_folder::smart_folder_from_text(&text).is_err());
        // Criterion labels (validation errors / match
        // explanations) mask credential-shaped values.
        let label = crate::smart_folder::Criterion::NameContains("--token=abc123".into()).label();
        assert!(!label.contains("abc123"), "{label}");
        // Explain summary and query diagnostics quote terms
        // back without the credential value.
        let summary = crate::explain::explain_query("report token=abc123").summary();
        assert!(!summary.contains("abc123"), "{summary}");
        let diags = crate::query_recovery::diagnose_query("size:token=abc123");
        assert!(
            diags.iter().all(|d| !d.message.contains("abc123")),
            "{diags:?}"
        );
    }
}
