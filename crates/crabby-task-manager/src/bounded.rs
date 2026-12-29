//! Leap-4 bounded-input discipline for Task Manager.
//!
//! Every byte this crate reads from disk or `/proc` is
//! untrusted: a process controls its own argv/comm, a startup
//! folder or prefs/history file can be planted or corrupted,
//! and a path checked with `metadata()` can be swapped for a
//! FIFO before `File::open` (which would then block forever).
//! The helpers here are the single funnel for those reads:
//!
//! - [`read_capped`] opens with `O_NONBLOCK` on Unix so a
//!   swapped-in FIFO/device cannot hang the sampler or the
//!   prefs load, then `fstat`s the *opened* handle (not the
//!   path) and refuses non-regular files, then reads at most
//!   `cap + 1` bytes so growth after the check is caught.
//!   Symlinks are followed deliberately: prefs/history/startup
//!   entries are the user's own files and a symlinked config
//!   (dotfiles) or autostart entry is legitimate; the atomic
//!   writers replace a destination symlink itself rather than
//!   writing through it. What is *not* trusted is the file
//!   type, size, or contents.
//! - [`truncate_chars`] bounds hostile strings (comm, argv,
//!   usernames, startup fields, agent inputs, audit details)
//!   on a char boundary with an explicit `…` marker, so a
//!   truncated value never looks complete.
//! - [`redact_cmdline`] masks credential-shaped argv values
//!   before a command line is displayed, exported, searched
//!   or handed to an agent. It is a heuristic, not a proof:
//!   a secret passed positionally with no recognisable key
//!   name still shows. The grant/audit gating in `agent.rs`
//!   remains the primary control; redaction is defence in
//!   depth for the common `--token=…` shapes.

use std::path::Path;

/// Largest `/proc` system file read whole (`/proc/stat` with
/// thousands of cores is the biggest; real files are KiBs).
pub const MAX_PROC_SYSTEM_BYTES: u64 = 1024 * 1024;
/// Largest per-process `/proc/<pid>/{stat,status,io}` read.
pub const MAX_PROC_ENTRY_BYTES: u64 = 64 * 1024;
/// Largest `/proc/<pid>/cmdline` read. argv can legally be
/// megabytes; the display cap below is far smaller, and
/// reading more only to truncate it wastes the sampler's
/// 1-second budget on a hostile process.
pub const MAX_CMDLINE_BYTES: u64 = 64 * 1024;
/// Largest `/etc/passwd` read (usernames only are kept).
pub const MAX_PASSWD_BYTES: u64 = 4 * 1024 * 1024;
/// Processes kept from one `/proc` scan. Far above any real
/// desktop; a fork-bombed or hostile `/proc` cannot make the
/// snapshot (and every per-row allocation after it) unbounded.
pub const MAX_PROCESSES: usize = 16_384;
/// Directory items examined in one `/proc` scan, so a `/proc`
/// full of non-pid entries cannot stall the sampler either.
pub const MAX_PROC_DIR_ITEMS: usize = 65_536;
/// Open-fd entries counted per process. The count saturates
/// at this cap (documented in the README) rather than
/// iterating a million-entry fd directory every second.
pub const MAX_FD_COUNT: u32 = 65_536;
/// Aggregate bytes read across one whole `/proc` process
/// scan. Per-file caps alone still allow
/// `MAX_PROCESSES × (stat+status+io+cmdline)` ≈ gigabytes of
/// churn per sample; once the budget is spent, remaining
/// processes are listed from `stat` alone (cmdline/io/fd
/// degrade to unavailable) instead of being dropped.
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Display/storage caps for hostile strings.
pub const MAX_NAME_CHARS: usize = 256;
pub const MAX_USER_CHARS: usize = 256;
pub const MAX_CMDLINE_CHARS: usize = 4_096;
pub const MAX_ARG_CHARS: usize = 1_024;
pub const MAX_ARGS: usize = 256;

/// Read at most `cap` bytes of the regular file at `path`,
/// race-safely (see module docs). Oversize is an error,
/// never a silent truncation the caller might parse as whole.
pub fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: opening a FIFO read-only otherwise
        // blocks until a writer appears. std exposes no
        // constant and there is no libc dependency (pure-Rust
        // policy), so spell the per-OS values out, matching
        // the archive crate's convention.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        opts.custom_flags(0o4000);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        opts.custom_flags(0x0004);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    // fstat the handle we actually opened: a path swap
    // between any earlier check and this open cannot smuggle
    // in a FIFO/device/socket.
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > cap {
        return Err(format!(
            "{} is {} bytes, over the {cap}-byte limit",
            path.display(),
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    // saturating: cap == u64::MAX must not overflow-panic
    // (debug) or wrap to take(0) and misreport growth.
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > cap {
        return Err(format!("{} grew past the {cap}-byte limit", path.display()));
    }
    Ok(bytes)
}

/// [`read_capped`] as UTF-8 text. Invalid UTF-8 is an error
/// (callers that want lossy text read bytes themselves).
pub fn read_capped_text(path: &Path, cap: u64) -> Result<String, String> {
    let bytes = read_capped(path, cap)?;
    String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8 text", path.display()))
}

/// Bound `s` to `max_chars` characters, appending `…` when
/// anything was cut so truncation is visible, never silent.
pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    // Bounded scan: only max_chars + 1 chars are ever examined,
    // so truncating a hostile megabyte string to a display cap
    // is O(cap), not O(input) (callers run this per row/field).
    let mut out: String = s.chars().take(max_chars.saturating_add(1)).collect();
    if out.chars().count() <= max_chars {
        return out;
    }
    out = out.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// The first `max_chars` characters of `s` as a slice, with
/// no allocation and no scan past the cap. Search/filter
/// paths use this instead of materialising a truncated copy
/// of every hostile field only to lowercase and discard it.
pub fn prefix_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((at, _)) => &s[..at],
        None => s,
    }
}

/// Key names whose values are credentials wherever they
/// appear as `--key=value`, `--key value`, `key=value`,
/// `KEY=value` or a `Key: value` header. Matched
/// case-insensitively against the key's `-`/`_`-separated
/// segments (see [`key_is_secret`]), so `api-token`,
/// `client_secret`, `DB_PASSWORD` and `x-api-key` all hit.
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
    // `MYSQL_PWD`, `--pwd=`, `PGPASSFILE` is a path, not a
    // value, and does not match (segment is `pgpassfile`).
    "pwd",
    "pass",
    "passphrase",
    "signature",
    "otp",
    "totp",
    "pin",
    // Digest-auth `response=` hash in an Authorization header.
    "response",
];

/// Unicode format category (Cf) plus its invisible kin
/// (variation selectors, tag characters, combining grapheme
/// joiner): characters that change how a name renders
/// without being part of the name a human reads. Matched by
/// category ranges, not by listing the spellings seen so
/// far, so a kin character nobody has tried yet is still
/// seen through.
pub(crate) fn is_format_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF0..=0xFFF8
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

/// What a format character *means* in a name: tag characters
/// (U+E0020..=U+E007E) encode the ASCII character 0xE0000
/// below them, so `pass\u{e0077}ord` is `password` with the
/// `w` in tag form, not `passord`; every other format
/// character is dropped.
pub(crate) fn decode_format_char(c: char) -> Option<char> {
    match c as u32 {
        0xE0020..=0xE007E => char::from_u32(c as u32 - 0xE0000),
        _ if is_format_char(c) => None,
        _ => Some(c),
    }
}

/// Compatibility fold for one character: fullwidth forms
/// (\u{ff50} is `p`), circled/parenthesised letters, common
/// ligatures and letterlike symbols fold to the ASCII name
/// a human reads. Arithmetic over the compatibility blocks,
/// not a per-spelling list.
fn fold_compat(c: char, out: &mut String) {
    match c as u32 {
        0xFF01..=0xFF5E => out.push(char::from_u32(c as u32 - 0xFEE0).unwrap_or(c)),
        0x3000 | 0x00A0 => out.push('-'),
        0x24B6..=0x24CF => out.push((b'a' + (c as u32 - 0x24B6) as u8) as char),
        0x24D0..=0x24E9 => out.push((b'a' + (c as u32 - 0x24D0) as u8) as char),
        0x249C..=0x24B5 => out.push((b'a' + (c as u32 - 0x249C) as u8) as char),
        0xFB00 => out.push_str("ff"),
        0xFB01 => out.push_str("fi"),
        0xFB02 => out.push_str("fl"),
        0xFB03 => out.push_str("ffi"),
        0xFB04 => out.push_str("ffl"),
        0xFB05 | 0xFB06 => out.push_str("st"),
        0x017F => out.push('s'),
        0x212A => out.push('k'),
        0x212B => out.push('a'),
        0x00B5 => out.push_str("mu"),
        _ => out.extend(c.to_lowercase()),
    }
}

/// One decoding layer over a key name: percent-encoding
/// (gathered as bytes, so percent-encoded UTF-8 folds too),
/// backslash escapes (`\x77`, `\u0077`, `\u{77}`,
/// `\U00000077`), HTML entities (`&#119;`, `&#x77;`,
/// `&equals;`), `+` for a space in a query key, format
/// characters (tag characters decode to their ASCII), and
/// the compatibility fold. Anything that does not decode
/// cleanly is kept verbatim, so a malformed escape is just
/// an odd name, never a panic or a silent drop.
fn normalize_once(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    let mut out = String::with_capacity(key.len());
    let mut i = 0;
    let hex_val = |cs: &[char]| -> Option<u32> {
        if cs.is_empty() || !cs.iter().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        cs.iter().try_fold(0u32, |acc, c| {
            acc.checked_mul(16)?.checked_add(c.to_digit(16)?)
        })
    };
    while i < chars.len() {
        let c = chars[i];
        match c {
            '%' => {
                // Gather a run of %XX bytes and decode as
                // UTF-8 where it is valid (a percent-encoded
                // fullwidth letter folds in the same pass);
                // a lone invalid byte stands as its Latin-1
                // char, which simply will not match a marker.
                let mut bytes = Vec::new();
                let mut j = i;
                while j + 2 < chars.len() + 1 && j + 2 <= chars.len() - 1 && chars[j] == '%' {
                    match hex_val(&chars[j + 1..j + 3]) {
                        Some(b) if b <= 0xFF => {
                            bytes.push(b as u8);
                            j += 3;
                        }
                        _ => break,
                    }
                }
                if bytes.is_empty() {
                    out.push('%');
                    i += 1;
                } else {
                    match std::str::from_utf8(&bytes) {
                        Ok(text) => {
                            for decoded in text.chars() {
                                match decode_format_char(decoded) {
                                    Some(d) => fold_compat(d, &mut out),
                                    None => {}
                                }
                            }
                        }
                        Err(_) => {
                            for b in bytes {
                                fold_compat(b as char, &mut out);
                            }
                        }
                    }
                    i = j;
                }
            }
            '\\' if i + 1 < chars.len() => {
                let kind = chars[i + 1];
                let decoded: Option<(char, usize)> = match kind {
                    'x' if i + 4 <= chars.len() => hex_val(&chars[i + 2..i + 4])
                        .and_then(char::from_u32)
                        .map(|d| (d, 4)),
                    'u' | 'U' => {
                        if i + 2 < chars.len() && chars[i + 2] == '{' {
                            let close = chars[i + 3..]
                                .iter()
                                .position(|&ch| ch == '}')
                                .map(|pos| i + 3 + pos);
                            close.and_then(|close| {
                                hex_val(&chars[i + 3..close])
                                    .and_then(char::from_u32)
                                    .map(|d| (d, close - i + 1))
                            })
                        } else {
                            let width = if kind == 'u' { 4 } else { 8 };
                            if i + 2 + width <= chars.len() {
                                hex_val(&chars[i + 2..i + 2 + width])
                                    .and_then(char::from_u32)
                                    .map(|d| (d, 2 + width))
                            } else {
                                None
                            }
                        }
                    }
                    // An escaped punctuation is the punctuation
                    // (`\=`, `\-`, `\\`); a second layer of
                    // escaping is peeled by the next pass.
                    other if !other.is_ascii_alphanumeric() => Some((other, 2)),
                    _ => None,
                };
                match decoded {
                    Some((d, width)) => {
                        match decode_format_char(d) {
                            Some(d) => fold_compat(d, &mut out),
                            None => {}
                        }
                        i += width;
                    }
                    None => {
                        out.push('\\');
                        i += 1;
                    }
                }
            }
            '&' => {
                // HTML entity, numeric or the named few that
                // spell separators/punctuation in a key.
                let semi = chars[i + 1..]
                    .iter()
                    .take(12)
                    .position(|&ch| ch == ';')
                    .map(|pos| i + 1 + pos);
                let decoded = semi.and_then(|semi| {
                    let body: String = chars[i + 1..semi].iter().collect();
                    let value = if let Some(hex) =
                        body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16).ok()
                    } else if let Some(dec) = body.strip_prefix('#') {
                        dec.parse::<u32>().ok()
                    } else {
                        match body.as_str() {
                            "amp" => Some('&' as u32),
                            "lt" => Some('<' as u32),
                            "gt" => Some('>' as u32),
                            "quot" => Some('"' as u32),
                            "apos" => Some('\'' as u32),
                            "equals" => Some('=' as u32),
                            "colon" => Some(':' as u32),
                            "sol" => Some('/' as u32),
                            "percnt" => Some('%' as u32),
                            _ => None,
                        }
                    };
                    value.and_then(char::from_u32).map(|d| (d, semi - i + 1))
                });
                match decoded {
                    Some((d, width)) => {
                        match decode_format_char(d) {
                            Some(d) => fold_compat(d, &mut out),
                            None => {}
                        }
                        i += width;
                    }
                    None => {
                        out.push('&');
                        i += 1;
                    }
                }
            }
            '+' => {
                out.push('-');
                i += 1;
            }
            c => {
                match decode_format_char(c) {
                    Some(d) => fold_compat(d, &mut out),
                    None => {}
                }
                i += 1;
            }
        }
    }
    out
}

/// Normalise a credential *key name* for matching, whatever
/// encoding layers it arrived through: decoding is repeated
/// until the name is stable (bounded passes), so
/// double-percent (`pass%2577ord`), double-escaped and
/// entity-of-percent spellings are the same key as the
/// plain one, generatively rather than by enumerating each
/// layer count. Bounded by the token, which the caller
/// already capped; each pass that changes anything either
/// shrinks the name or folds it toward ASCII.
pub(crate) fn normalize_key(key: &str) -> String {
    let mut current = key.to_string();
    for _ in 0..8 {
        let next = normalize_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn key_is_secret(key: &str) -> bool {
    let key = normalize_key(key.trim_start_matches('-'));
    // `author`/`authority` contain "auth" and `tokenizer`
    // contains "token", but neither is a credential; require
    // the marker to appear as whole separated segments.
    // Multi-segment markers (`api-key`) must appear as a
    // contiguous run, so `x-api-key`, `X_API_KEY` and
    // `ssh-private-key` hit even though no single segment
    // equals the marker. Separators include the punctuation
    // other grammars glue keys with (`amp;token` from an
    // HTML-escaped query, `a+b` query keys after
    // normalisation, dotted config keys).
    // Punctuation glued to the key by quoting/JSON/URL syntax
    // (`{"password"`, `?token`, `;Password`) is not part of
    // the name: trim it per segment so those shapes match.
    // Plurals are the same key (`credentials`, `tokens`,
    // `passwords`, `cookies`): a trailing `s` is morphology,
    // not a different name.
    let segments: Vec<String> = key
        .split(['-', '_', '.', ';', '&', ':', '/'])
        .map(|segment| {
            segment
                .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                .to_string()
        })
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            if segment.len() > 3 && segment.ends_with('s') && !segment.ends_with("ss") {
                segment[..segment.len() - 1].to_string()
            } else {
                segment
            }
        })
        .collect();
    if SECRET_KEY_MARKERS.iter().any(|marker| {
        let marker_segments: Vec<&str> = marker.split(['-', '_']).collect();
        segments
            .windows(marker_segments.len())
            .any(|window| {
                window
                    .iter()
                    .map(String::as_str)
                    .eq(marker_segments.iter().copied())
            })
            // The marker spelled as one glued word
            // (`apikey`, `privatekey`).
            || segments.iter().any(|segment| {
                segment.len() == marker.len() - 1
                    && segment
                        .chars()
                        .eq(marker.chars().filter(|c| *c != '-' && *c != '_'))
            })
    }) {
        return true;
    }
    // A qualified `key` is a credential whatever the
    // qualifier is (`signing-key`, `recovery-key`,
    // `deploy-key`, `host-key`, `license-key`, any
    // `<word>-key` / `key-<word>`): the morphology is the
    // signal, not a list of qualifiers somebody remembered.
    // The benign neighbours are the explicit exceptions: a
    // bare `--key` (a lookup key, a keyboard layout),
    // `--sort-key` (ordering, not a credential) and
    // `key-board` spelled with a separator.
    let benign_key_name = segments.len() == 1 && segments[0] == "key"
        || segments == ["sort", "key"]
        || segments == ["key", "sort"]
        || segments == ["key", "board"];
    if !benign_key_name && segments.len() >= 2 && segments.iter().any(|segment| segment == "key") {
        return true;
    }
    // Glued names with no separator, by morphology rather
    // than by listing each compound:
    // - a marker as a suffix (`PGPASSWORD`, `clientsecret`,
    //   `accesstoken`, `mysession`, `userpin`); suffix
    //   `pass` is excluded so `compass`/`bypass` stand;
    // - a long marker as a prefix with any alphabetic tail
    //   (`sessionid`, `tokenvalue`, `passwordhashes`,
    //   `authheader`, `secretanswer`): the tail names what
    //   form the credential takes, and enumerating tails is
    //   how the next compound leaks. Derivational lookalikes
    //   that are different words stand by explicit exception
    //   (`author`/`authority`, `tokenizer`, `secretary`);
    // - a short ambiguous marker (`pass`, `pin`, `otp`,
    //   `pwd`) as a prefix only with a value-naming tail, so
    //   `passenger`/`pinterest` stand while `passcode`/
    //   `pincode`/`otpcode` mask;
    // - a glued qualified key (`recoverykey`, `deploykey`,
    //   `hostkey`): any alphabetic qualifier of four or
    //   more letters before `key`, or `key` before a tail
    //   (`keystore`, `keychain`, `keyfile`), with the
    //   benign glued neighbours (`sortkey`, `keyboard`,
    //   `keyvalue`, `monkey`/`donkey`/`hotkey` by the
    //   qualifier-length floor) standing.
    const VALUE_TAILS: &[&str] = &[
        "id", "code", "key", "value", "hash", "data", "string", "text", "phrase", "word",
    ];
    segments.iter().any(|segment| {
        if segment.len() > 3
            && segment.ends_with("key")
            && segment[..segment.len() - 3].len() >= 4
            && segment[..segment.len() - 3]
                .chars()
                .all(|c| c.is_ascii_alphabetic())
            && segment != "sortkey"
            && segment != "turnkey"
        {
            return true;
        }
        if let Some(tail) = segment.strip_prefix("key") {
            if tail.len() >= 3
                && tail.chars().all(|c| c.is_ascii_alphabetic())
                && !matches!(
                    segment.as_str(),
                    "keyboard" | "keyvalue" | "keyname" | "keytype"
                )
            {
                return true;
            }
        }
        SECRET_KEY_MARKERS.iter().any(|marker| {
            let marker: String = marker.chars().filter(|c| *c != '-' && *c != '_').collect();
            if marker != "pass" && segment.len() > marker.len() && segment.ends_with(&marker) {
                return true;
            }
            let Some(tail) = segment.strip_prefix(&marker) else {
                return false;
            };
            if tail.is_empty() || !tail.chars().all(|c| c.is_ascii_alphabetic()) {
                return false;
            }
            match marker.as_str() {
                // Short/ambiguous markers keep the finite
                // value-tail rule (plurals of a tail count).
                "pass" | "pin" | "otp" | "totp" | "pwd" => {
                    let singular = tail
                        .strip_suffix("es")
                        .or_else(|| tail.strip_suffix('s'))
                        .unwrap_or(tail);
                    VALUE_TAILS.contains(&tail) || VALUE_TAILS.contains(&singular)
                }
                // Derivational lookalikes stand.
                "auth" => !segment.starts_with("author") && !segment.starts_with("authentic"),
                "token" => !segment.starts_with("tokeniz") && !segment.starts_with("tokenis"),
                "secret" => !segment.starts_with("secretar"),
                _ => true,
            }
        })
    })
}

/// Bare credential values with well-known shapes, passed
/// positionally with no key name to match on: JWTs and the
/// prefixed token formats of common providers. Prefixes are
/// specific enough that ordinary arguments do not collide.
fn looks_like_bare_credential(token: &str) -> bool {
    let token = token.trim_matches(|c: char| c == '"' || c == '\'' || c == ',' || c == ';');
    if token.starts_with("eyJ") && token.matches('.').count() == 2 {
        return token.split('.').all(|part| {
            !part.is_empty()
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
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "sk-proj-",
        "sk-ant-",
        "AIza",
    ];
    if PREFIXES.iter().any(|prefix| token.starts_with(prefix)) && token.len() > 12 {
        return true;
    }
    // AWS access key id: AKIA + 16 upper/digits.
    token.len() == 20
        && token.starts_with("AKIA")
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
/// (`Authorization: Bearer <token>`). The scheme itself is
/// not secret; the token after it is.
const AUTH_SCHEMES: &[&str] = &[
    "bearer",
    "basic",
    "token",
    "apikey",
    "api-key",
    "digest",
    "negotiate",
];

fn is_auth_scheme(value: &str) -> bool {
    let value = value.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
    AUTH_SCHEMES.contains(&value.to_ascii_lowercase().as_str())
}

/// `user:pass` (curl `--user`/`-u` value) -> `user:•••`.
/// A bare user with no colon is not a credential.
fn redact_user_pass(value: &str) -> String {
    match value.split_once(':') {
        Some((user, _pass)) => format!("{user}:•••"),
        None => value.to_string(),
    }
}

/// An assignment whose separator itself is encoded inside
/// one token (`password%3Dhunter`, `password%3Ahunter`,
/// fullwidth `password\u{ff1d}hunter`, `password\\u003dhunter`):
/// normalising the token reveals a separator the literal
/// grammar cannot see, and the value glued after it in the
/// same token must be masked in-token, not pushed whole as
/// a bare key. Returns the masked token plus whether the
/// value is actually the *next* token (empty value, or an
/// auth scheme word whose credential follows) and whether
/// a Cookie header's pair mode should start. Only fires
/// when normalisation introduces a separator the literal
/// token does not have, so ordinary literal assignments
/// keep their original spelling through the main grammar.
fn encoded_separator_mask(token: &str) -> Option<(String, bool, bool)> {
    let normalized = normalize_key(token);
    let literal_seps = token.matches(['=', ':']).count();
    let normalized_seps = normalized.matches(['=', ':']).count();
    if normalized_seps <= literal_seps {
        return None;
    }
    for (at, sep) in normalized.char_indices() {
        if sep != '=' && sep != ':' {
            continue;
        }
        let prefix = &normalized[..at];
        let value = &normalized[at + sep.len_utf8()..];
        // The key is the last path/query/header segment
        // before the separator (`?token%3D`, `--header=
        // Authorization%3A`, `/password%3D`).
        let key = prefix
            .rsplit(['?', '&', ';', '#', '/'])
            .next()
            .unwrap_or(prefix);
        let key = if sep == ':' {
            key.rsplit('=').next().unwrap_or(key)
        } else {
            key
        };
        if !key_is_secret(key) {
            continue;
        }
        let is_cookie = key
            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
            .eq_ignore_ascii_case("cookie");
        if value.is_empty() {
            return Some((format!("{prefix}{sep}"), !is_cookie, is_cookie));
        }
        if is_auth_scheme(value) {
            return Some((format!("{prefix}{sep}{value}"), true, false));
        }
        // A following parameter list (`?token%3Dhunter&page=2`)
        // is not part of this value: mask this value, keep
        // the tail with its own secret-named parameters
        // masked by the same query grammar.
        if let Some(at) = value.find(['&', ';']) {
            let tail = &value[at + 1..];
            return Some((
                format!(
                    "{prefix}{sep}\u{2022}\u{2022}\u{2022}&{}",
                    mask_params(tail)
                ),
                false,
                false,
            ));
        }
        return Some((
            format!("{prefix}{sep}\u{2022}\u{2022}\u{2022}"),
            false,
            is_cookie && sep == ':' && value.ends_with(';'),
        ));
    }
    None
}

/// Semicolon connection strings (`Server=x;Password=y;`) and
/// cookie pairs: mask secret-named `k=v` segments. With
/// `mask_all`, every value is masked (Cookie header values).
/// Encoded separators inside a pair (`Password%3Dy`) mask
/// the same way; a cookie pair's value is masked whatever
/// separator spelling it used.
fn redact_semicolon_pairs(token: &str, mask_all: bool) -> String {
    token
        .split(';')
        .map(|pair| {
            if let Some((key, _value)) = pair.split_once('=') {
                if mask_all || key_is_secret(key) {
                    return format!("{key}=\u{2022}\u{2022}\u{2022}");
                }
            }
            if let Some((key, _value)) = pair.split_once(':') {
                if key_is_secret(key) {
                    return format!("{key}:\u{2022}\u{2022}\u{2022}");
                }
            }
            if let Some((masked, _, _)) = encoded_separator_mask(pair) {
                return masked;
            }
            if mask_all {
                let normalized = normalize_key(pair);
                if let Some(at) = normalized.find(['=', ':']) {
                    let sep = normalized[at..].chars().next().unwrap_or('=');
                    return format!("{}{sep}\u{2022}\u{2022}\u{2022}", &normalized[..at]);
                }
            }
            pair.to_string()
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// A PEM label whose body is public (`CERTIFICATE`,
/// `PUBLIC KEY`, `X509 CRL`) stands; a private label, and
/// any label we do not recognise as public, fails closed
/// and its body is masked.
fn pem_mask_body(label_lower: &str) -> bool {
    label_lower.contains("private")
        || !(label_lower.contains("certificate")
            || label_lower.contains("public")
            || label_lower.contains("crl")
            || label_lower.contains("request")
            || label_lower.contains("parameters"))
}

/// Mask credential-shaped values in a space-joined command
/// line. Handles `--key=value`, `--key value`, `KEY=value`,
/// `Key: value` headers (`x-api-key: …`, `Cookie: …`),
/// `Authorization: Bearer …` / bare `Bearer …`, URL userinfo
/// (`scheme://user:pass@host`) and credential-named URL
/// query parameters (`?token=…`). The key itself is kept so
/// the shape of the invocation stays recognisable; only the
/// value becomes `•••`.
pub fn redact_cmdline(cmdline: &str) -> String {
    // Bound first: callers truncate to this cap anyway, and an
    // injected unbounded cmdline must not make redaction itself
    // allocate without limit. A cut mid-token still masks: the
    // key survives the cut or the value is gone with it.
    let bounded = truncate_chars(cmdline, MAX_CMDLINE_CHARS);
    let mut out: Vec<String> = Vec::new();
    let mut mask_next = false;
    // `--user`/`-u` next token is `user:pass`: mask only the
    // password half, keep the user recognisable.
    let mut mask_next_user_pass = false;
    // Inside a `Cookie:` header value: every pair's value is a
    // credential, named or not, until a token not ending in `;`.
    let mut cookie_mode = false;
    // Inside a quoted masked value spanning several tokens.
    let mut quote_mask: Option<char> = None;
    // A `sshpass`/`mysql`-family program seen anywhere in
    // this argv, for context-sensitive short flags
    // (`sshpass -p`, `mysql -u root -p<pass>`). Sticky: the
    // program name is not necessarily the previous token.
    let mut pass_flag_context = false;
    let mut sshpass_context = false;
    // A bare secret-named key (`password`, `"password"`,
    // `DB_PASSWORD`) whose assignment separator has not
    // arrived yet: `password = hunter`, `password: hunter`
    // and `"password" : "hunter"` are the same assignment
    // grammar as `password=hunter` with the separator as its
    // own token, and must mask the same value.
    let mut pending_key = false;
    // PEM blocks: the header is not secret, a private (or
    // unrecognised) body is, however many tokens it spans.
    // Header state is bounded and fails closed (below): a
    // header that never closes cannot push its tail
    // visibly token by token.
    let mut pem_header = false;
    let mut pem_header_label = String::new();
    let mut pem_header_tokens = 0usize;
    let mut pem_header_start = 0usize;
    let mut pem_body = false;
    let mut pem_end_header = false;
    let mut pem_end_tokens = 0usize;
    // Tokenise on any whitespace (tab/newline/CR in a
    // startup Exec or an injected cmdline, not just the
    // space the sampler joins argv with). Invisible format
    // characters inside a token are resolved first, by what
    // they join: a format character inside a key name
    // (`pass\u{fe0f}word=hunter`, tag-encoded `w`) joins the
    // name, so the joined token goes through the grammar; a
    // format character after a complete secret key
    // (`--password\u{200b}hunter`) separates the value, so
    // the key stands, the glued value is masked, and the
    // next token is masked too in case the joined spelling
    // was the key name and its value follows. A benign word
    // with a format character stands as written.
    let mut tokens: Vec<String> = Vec::new();
    for raw in bounded.split(|c: char| c.is_whitespace()) {
        if raw.is_empty() {
            continue;
        }
        if !raw.chars().any(is_format_char) {
            tokens.push(raw.to_string());
            continue;
        }
        let joined: String = raw.chars().filter_map(decode_format_char).collect();
        let parts: Vec<String> = raw
            .split(is_format_char)
            .filter(|part| !part.is_empty())
            .map(|part| part.chars().filter_map(decode_format_char).collect())
            .collect();
        let joined_assignment = joined
            .split_once(['=', ':'])
            .is_some_and(|(key, _)| key_is_secret(key.rsplit('=').next().unwrap_or(key)));
        if joined_assignment || parts.len() <= 1 {
            tokens.push(joined);
        } else if key_is_secret(&parts[0]) {
            tokens.push(parts[0].clone());
            tokens.push("\u{1}format-masked-value".to_string());
        } else if key_is_secret(&joined) {
            tokens.push(joined);
        } else {
            tokens.push(raw.to_string());
        }
    }
    for token in &tokens {
        let token = token.as_str();
        if token == "\u{1}format-masked-value" {
            out.push("\u{2022}\u{2022}\u{2022}".to_string());
            mask_next = true;
            continue;
        }
        let bare = token.trim_matches(|c: char| c == '"' || c == '\'');
        let lower_bare = bare.to_ascii_lowercase();
        if pem_body {
            // Case-insensitive END, including a body token
            // glued to it (`<body>-----end ...`): the body
            // part is dropped, the END header stands, and
            // anything glued after its closing dashes is
            // masked rather than pushed whole.
            if let Some(at) = lower_bare.find("-----end") {
                pem_body = false;
                let end_token = &bare[at..];
                match end_token[5..].find("-----") {
                    Some(close) => {
                        let close = close + 5;
                        out.push(end_token[..close + 5].to_string());
                        if close + 5 < end_token.len() {
                            out.push("\u{2022}\u{2022}\u{2022}".to_string());
                        }
                    }
                    None => {
                        out.push(end_token.to_string());
                        pem_end_header = true;
                        pem_end_tokens = 0;
                    }
                }
            }
            // Body tokens are dropped; one mask was pushed
            // when the body began.
            continue;
        }
        if pem_end_header {
            pem_end_tokens += 1;
            if pem_end_tokens > 4 {
                // Bounded: a malformed END header cannot
                // swallow the rest of the line as "header";
                // process this token normally below.
                pem_end_header = false;
            } else {
                if let Some(close) = bare.find("-----") {
                    out.push(bare[..close + 5].to_string());
                    if close + 5 < bare.len() {
                        out.push("\u{2022}\u{2022}\u{2022}".to_string());
                    }
                    pem_end_header = false;
                } else {
                    out.push(token.to_string());
                }
                continue;
            }
        }
        if pem_header {
            pem_header_tokens += 1;
            if let Some(close) = bare.find("-----") {
                // Closing dashes, possibly with the body
                // glued after them in the same token
                // (`KEY-----hunter`): the header stands to
                // the dashes, a private/unknown glued tail
                // is masked and body masking begins, a
                // public glued tail stands as body text.
                let label = format!(
                    "{} {}",
                    pem_header_label,
                    bare[..close].to_ascii_lowercase()
                );
                out.push(bare[..close + 5].to_string());
                pem_header = false;
                let tail = &bare[close + 5..];
                if pem_mask_body(&label) {
                    pem_body = true;
                    out.push("\u{2022}\u{2022}\u{2022}".to_string());
                } else if !tail.is_empty() {
                    out.push(tail.to_string());
                }
                continue;
            }
            // Header tokens are released only while they are
            // recognised PEM label words: an unknown word in
            // label position (`PRIVATE KEY hunter -----`) is
            // treated as the secret it may be, not as label
            // text, however it is capitalised. The vocabulary
            // gates *release*; anything outside it fails
            // closed into body masking below.
            const PEM_LABEL_WORDS: &[&str] = &[
                "rsa",
                "ec",
                "dsa",
                "dh",
                "openssh",
                "ssh2",
                "encrypted",
                "private",
                "public",
                "key",
                "certificate",
                "request",
                "trusted",
                "x509",
                "crl",
                "pkcs7",
                "pkcs8",
                "pgp",
                "message",
                "signature",
                "block",
                "any",
                "attribute",
                "new",
                "parameters",
                "cms",
                "ssl",
                "session",
            ];
            let label_token = bare.chars().all(|c| c.is_ascii_alphanumeric())
                && PEM_LABEL_WORDS.contains(&lower_bare.as_str());
            if label_token && pem_header_tokens <= 4 {
                pem_header_label.push(' ');
                pem_header_label.push_str(&lower_bare);
                out.push(token.to_string());
                continue;
            }
            // Malformed header (over-long label, or a token
            // that cannot be label text): fail closed. The
            // tokens pushed as "header" may already include
            // the secret, so retract them to the BEGIN token,
            // mask, and treat the rest as body until an END
            // header. The same retraction runs at end of
            // input for a header that simply never closes.
            out.truncate(pem_header_start);
            out.push("-----BEGIN".to_string());
            out.push("\u{2022}\u{2022}\u{2022}".to_string());
            pem_header = false;
            pem_body = true;
            continue;
        }
        if lower_bare.starts_with("-----begin") {
            // A PEM block is a credential value wherever it
            // stands, including as the value of a masked flag
            // (`--key -----BEGIN ...`): it supersedes the
            // pending mask, which would otherwise consume
            // only the header and leak the body. Header
            // recognition is case-insensitive
            // (`-----begin private key-----` is the same
            // block), and a body glued after the closing
            // dashes in the header token itself is masked.
            mask_next = false;
            mask_next_user_pass = false;
            pending_key = false;
            cookie_mode = false;
            pem_header_start = out.len();
            pem_header_label = lower_bare.clone();
            pem_header_tokens = 0;
            match bare[5..].find("-----") {
                Some(close) => {
                    let close = close + 5;
                    out.push(bare[..close + 5].to_string());
                    let tail = &bare[close + 5..];
                    if pem_mask_body(&lower_bare) {
                        pem_body = true;
                        out.push("\u{2022}\u{2022}\u{2022}".to_string());
                    } else if !tail.is_empty() {
                        out.push(tail.to_string());
                    }
                }
                None => {
                    out.push(token.to_string());
                    pem_header = true;
                }
            }
            continue;
        }
        match token.rsplit('/').next().unwrap_or(token) {
            "sshpass" => {
                pass_flag_context = true;
                sshpass_context = true;
            }
            "mysql" | "mariadb" | "mysqldump" | "mariadb-dump" | "mysqladmin" => {
                pass_flag_context = true;
            }
            _ => {}
        }
        if let Some(q) = quote_mask {
            if token.ends_with(q) {
                quote_mask = None;
            }
            continue;
        }
        if pending_key {
            pending_key = false;
            // The separator as its own token, in any spelling
            // (`=`, `:`, fullwidth, percent/entity encoded).
            let normalized_token = normalize_key(token);
            if normalized_token == "=" || normalized_token == ":" {
                out.push(token.to_string());
                mask_next = true;
                continue;
            }
            if let Some(rest) = token
                .strip_prefix('=')
                .or_else(|| token.strip_prefix(':'))
                .filter(|rest| !rest.is_empty())
            {
                let _ = rest;
                out.push(format!("{}•••", &token[..1]));
                quote_mask = unclosed_quote(rest);
                continue;
            }
            if let Some(rest) = normalized_token
                .strip_prefix('=')
                .or_else(|| normalized_token.strip_prefix(':'))
                .filter(|rest| !rest.is_empty())
            {
                let _ = rest;
                out.push(format!("{}•••", &normalized_token[..1]));
                continue;
            }
            // No separator followed: the bare key was a word,
            // not an assignment; process this token normally.
        }
        if cookie_mode {
            // Pairs may be space-separated with no `;` at all
            // (`Cookie: a=b c=d https://…`): stay in cookie
            // mode while tokens still look like pairs, stop
            // at the first token that does not.
            if (token.contains('=') || normalize_key(token).contains('='))
                && !token.contains("://")
                && !token.starts_with('-')
            {
                out.push(redact_semicolon_pairs(token, true));
                continue;
            }
            cookie_mode = false;
        }
        if mask_next_user_pass {
            if token == "=" || token == ":" {
                out.push(token.to_string());
                continue;
            }
            out.push(redact_user_pass(token));
            mask_next_user_pass = false;
            quote_mask = unclosed_quote(token.trim_start_matches(|c| c != '"' && c != '\''));
            continue;
        }
        if mask_next {
            // `--password = hunter`: the separator is its own
            // token (any spelling); masking it and stopping
            // would leak the value after it.
            let normalized_token = normalize_key(token);
            if normalized_token == "=" || normalized_token == ":" {
                out.push(token.to_string());
                continue;
            }
            // `Authorization: Bearer <token>`: the scheme word
            // is not the credential — swallow it and keep
            // masking so the token after it is what is hidden.
            if is_auth_scheme(token) {
                continue;
            }
            out.push("•••".to_string());
            mask_next = false;
            quote_mask = unclosed_quote(token);
            continue;
        }
        let lower = token
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':')
            .to_ascii_lowercase();
        if lower == "bearer" || lower == "authorization:" || lower == "authorization" {
            out.push(token.to_string());
            mask_next = true;
            continue;
        }
        // curl-style basic-auth user: `--user=user:pass`,
        // `--user user:pass`, `-u user:pass`.
        if token == "--user" || token == "-u" {
            out.push(token.to_string());
            mask_next_user_pass = true;
            continue;
        }
        if let Some(value) = token.strip_prefix("--user=") {
            out.push(format!("--user={}", redact_user_pass(value)));
            quote_mask = unclosed_quote(value.trim_start_matches(|c| c != '"' && c != '\''));
            continue;
        }
        // Attached curl user: `-uuser:pass` / `-u=user:pass`.
        if let Some(value) = token
            .strip_prefix("-u=")
            .or_else(|| token.strip_prefix("-u").filter(|v| v.contains(':')))
        {
            out.push(format!("-u{}", redact_user_pass(value)));
            continue;
        }
        // `sshpass -p <pass>` / `-p<pass>`, and the MySQL
        // family's `-p<pass>`: `-p` alone is a port flag in
        // most tools, so only these contexts mask it.
        if pass_flag_context {
            if token == "-p" && sshpass_context {
                out.push(token.to_string());
                mask_next = true;
                continue;
            }
            if let Some(value) = token.strip_prefix("-p").filter(|v| !v.is_empty()) {
                let _ = value;
                out.push("-p•••".to_string());
                continue;
            }
        }
        // Semicolon connection string in one token:
        // `Server=db;User Id=x;Password=y` — the first `=` key
        // is innocent, so handle segments before the `=` rule.
        if token.contains(';')
            && (token.contains('=') || normalize_key(token).contains('='))
            && !token.contains("://")
        {
            out.push(redact_semicolon_pairs(token, false));
            continue;
        }
        if let Some((key, value)) = token.split_once('=') {
            // A `/` in the key means this is a URL or path
            // (`https://user:pass@host/?x-api-key=…`), not a
            // flag/env assignment; the URL handler below masks
            // its userinfo and query instead of only the part
            // after the first `=`.
            if !key.contains('/') && key_is_secret(key) {
                if value.is_empty() {
                    // `--password= hunter`: the value is the
                    // next token, exactly as with `key: value`.
                    out.push(token.to_string());
                    mask_next = true;
                } else if is_auth_scheme(value) {
                    // `--authorization=Bearer <token>`: the
                    // scheme word is not the credential — keep
                    // it visible and mask the token that follows.
                    out.push(format!("{key}={value}"));
                    mask_next = true;
                } else {
                    out.push(format!("{key}=•••"));
                    quote_mask = unclosed_quote(value);
                }
                continue;
            }
        }
        // `Authorization:Bearer` / `x-api-key:value` colon
        // form, and the `x-api-key: value` header form where
        // the colon ends the token and the value is the next
        // one. JSON-ish `{"password":"…"}` lands here too.
        if let Some((key, value)) = token.split_once(':') {
            // `--header=Authorization:Bearer`: the credential
            // name is the part after the last `=`.
            let name = key.rsplit('=').next().unwrap_or(key);
            if !key.contains('/') && key_is_secret(name) {
                if is_auth_scheme(value) {
                    // `Authorization:Bearer <token>`: keep the
                    // scheme word, mask what follows.
                    out.push(format!("{key}:{value}"));
                    mask_next = true;
                } else if value.is_empty() {
                    // `x-api-key: <value>`: the value is the
                    // next token; it becomes the `•••`. A Cookie
                    // header's whole value is credential pairs.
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
                    out.push(format!("{key}:•••"));
                    cookie_mode = value.ends_with(';')
                        && name
                            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                            .eq_ignore_ascii_case("cookie");
                }
                continue;
            }
        }
        // An assignment with an encoded separator glued in
        // one token (`password%3Dhunter`): mask the value
        // in-token (or the next token, for an empty value /
        // auth scheme) instead of pushing the token whole.
        if let Some((masked, next, cookie)) = encoded_separator_mask(token) {
            out.push(masked);
            mask_next = next;
            cookie_mode = cookie;
            continue;
        }
        // A bare credential value (JWT, provider token) is
        // masked before the bare-key rule below can mistake
        // one of its dotted segments (`signaturepart`) for a
        // secret-named key awaiting a separator.
        if looks_like_bare_credential(token) {
            out.push("\u{2022}\u{2022}\u{2022}".to_string());
            continue;
        }
        // A bare secret-named key: only an assignment if a
        // separator follows (handled by `pending_key` above),
        // so a program or subcommand named e.g. `token` keeps
        // its following argument visible.
        if !token.starts_with('-')
            && !token.contains('/')
            && normalize_key(token.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && key_is_secret(token)
        {
            out.push(token.to_string());
            pending_key = true;
            continue;
        }
        // `--token value` / `-password value`: a bare
        // secret-named flag masks the following token.
        if token.starts_with('-') && key_is_secret(token) {
            out.push(token.to_string());
            mask_next = true;
            continue;
        }
        if looks_like_bare_credential(token) {
            out.push("•••".to_string());
        } else {
            out.push(redact_url_userinfo(token));
        }
    }
    if pem_header {
        // Unterminated header at end of input: the tokens
        // pushed as label may be the secret itself
        // (`-----BEGIN PRIVATE KEY hunter run`), so retract
        // to the BEGIN token and mask the tail.
        out.truncate(pem_header_start);
        out.push("-----BEGIN".to_string());
        out.push("\u{2022}\u{2022}\u{2022}".to_string());
    }
    out.join(" ")
}

/// `scheme://user:pass@host/path` → `scheme://user:•••@host/path`,
/// plus credential-named query parameters in the tail.
///
/// The authority ends at the first `/`, `?` or `#`, and the
/// userinfo within it ends at the *last* `@`: a password may
/// itself contain `@` (raw or percent-encoded), so splitting
/// on the first `@` would leak the tail of the password as
/// part of the "host". Bounding the authority first also
/// keeps an `@` or `:` in the path/query from being mistaken
/// for userinfo. A username with no password is kept as-is.
fn redact_url_userinfo(token: &str) -> String {
    let Some((scheme, rest)) = token.split_once("://") else {
        // Scheme-less `user:pass@host/db` (DSNs, rsync-style
        // targets). The colon must precede the last `@` and
        // no `/` may precede the colon, so scp-style
        // `git@host:org/repo` and plain paths stay untouched.
        if let Some(at) = token.rfind('@') {
            let (userinfo, host) = token.split_at(at);
            if let Some((user, _pass)) = userinfo.split_once(':') {
                if !user.is_empty()
                    && !user.contains('/')
                    && host.len() > 1
                    && !host[1..].starts_with('/')
                {
                    return format!("{user}:•••{host}");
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
                // `host` still carries its leading `@`.
                Some((user, _pass)) => format!("{user}:•••{host}"),
                None => authority.to_string(),
            }
        }
        None => authority.to_string(),
    };
    format!("{scheme}://{authority}{}", redact_url_query(tail))
}

/// Mask credential-named parameters in a URL tail: query
/// (`/path?token=abc&page=2`) and fragment
/// (`/cb#access_token=abc`, the OAuth implicit flow) alike.
/// `;` is a legacy query separator and is honoured too.
/// Mask credential-named `k=v` parameters in a `&`/`;`
/// separated list (URL query/fragment, or the tail after an
/// encoded-separator value).
fn mask_params(params: &str) -> String {
    let mut out = String::new();
    for (i, pair) in params.split(['&', ';']).enumerate() {
        if i > 0 {
            // Separator spelling is not preserved (`;`
            // becomes `&`); the shape stays recognisable.
            out.push('&');
        }
        match pair.split_once('=') {
            Some((key, _value)) if key_is_secret(key) => {
                out.push_str(&format!("{key}=•••"));
            }
            _ => match encoded_separator_mask(pair) {
                Some((masked, _, _)) => out.push_str(&masked),
                None => out.push_str(pair),
            },
        }
    }
    out
}

fn redact_url_query(tail: &str) -> String {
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
        // No query: `query` here is the path, untouched.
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
    }

    #[test]
    fn redacts_common_credential_shapes() {
        assert_eq!(
            redact_cmdline("app --token=abc123 --verbose"),
            "app --token=••• --verbose"
        );
        assert_eq!(
            redact_cmdline("app --api-key abc123 run"),
            "app --api-key ••• run"
        );
        assert_eq!(
            redact_cmdline("env DB_PASSWORD=hunter2 app"),
            "env DB_PASSWORD=••• app"
        );
        assert_eq!(
            redact_cmdline("curl -H Authorization: Bearer xyz https://x.test"),
            "curl -H Authorization: ••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("git clone https://user:p4ss@host/repo.git"),
            "git clone https://user:•••@host/repo.git"
        );
        // Non-credentials survive untouched.
        assert_eq!(
            redact_cmdline("app --author=ada --output=/tmp/x"),
            "app --author=ada --output=/tmp/x"
        );
        assert_eq!(redact_cmdline(""), "");
    }

    #[test]
    fn redacts_api_key_header_and_flag_forms() {
        // Header forms: the value is the next token, or glued
        // to the colon. `x-api-key` has no single segment equal
        // to a marker, so this needs the contiguous-run match.
        assert_eq!(
            redact_cmdline("curl -H x-api-key: abc123 https://x.test"),
            "curl -H x-api-key: ••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -H X-Api-Key:abc123 https://x.test"),
            "curl -H X-Api-Key:••• https://x.test"
        );
        // Flag and env forms with a prefix on the key name.
        assert_eq!(
            redact_cmdline("app --x-api-key=abc123 run"),
            "app --x-api-key=••• run"
        );
        assert_eq!(
            redact_cmdline("app --x-api-key abc123 run"),
            "app --x-api-key ••• run"
        );
        assert_eq!(
            redact_cmdline("env X_API_KEY=abc123 app"),
            "env X_API_KEY=••• app"
        );
        assert_eq!(
            redact_cmdline("app --ssh-private-key=hunter2 run"),
            "app --ssh-private-key=••• run"
        );
        // Other header shapes whose value is the next token.
        assert_eq!(
            redact_cmdline("curl -H Cookie: session=abc123 https://x.test"),
            "curl -H Cookie: session=••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -H Authorization: Token abc123 https://x.test"),
            "curl -H Authorization: ••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl --header=Authorization:Bearer abc123 https://x.test"),
            "curl --header=Authorization:Bearer ••• https://x.test"
        );
        // Lookalike non-credentials survive untouched.
        assert_eq!(
            redact_cmdline("app --tokenizer=bert --keyboard=us --api-version=2"),
            "app --tokenizer=bert --keyboard=us --api-version=2"
        );
    }

    #[test]
    fn url_userinfo_uses_last_at_in_authority() {
        // `@` inside the password: splitting on the first `@`
        // would leak the `ss` tail as part of the host.
        assert_eq!(
            redact_cmdline("git clone https://user:p@ss@host/repo.git"),
            "git clone https://user:•••@host/repo.git"
        );
        assert_eq!(
            redact_cmdline("app https://user:p@ss@w0rd@host:8443/x"),
            "app https://user:•••@host:8443/x"
        );
        // Percent-encoded `@`/`:` in the password.
        assert_eq!(
            redact_cmdline("app https://user:p%40ss%3Aword@host/x"),
            "app https://user:•••@host/x"
        );
        // Username only, and `@`/`:` confined to the path or
        // query, are not credentials and survive untouched.
        assert_eq!(
            redact_cmdline("git clone https://user@host/repo.git"),
            "git clone https://user@host/repo.git"
        );
        assert_eq!(
            redact_cmdline("app https://host/p:q@x https://host/repo@2"),
            "app https://host/p:q@x https://host/repo@2"
        );
        // Credential-named query parameters are masked;
        // ordinary parameters and the fragment survive.
        assert_eq!(
            redact_cmdline("app https://host/x?token=abc123&page=2#frag"),
            "app https://host/x?token=•••&page=2#frag"
        );
        assert_eq!(
            redact_cmdline("app https://user:p@ss@host/x?x-api-key=abc123"),
            "app https://user:•••@host/x?x-api-key=•••"
        );
    }

    #[test]
    fn leap5_redacts_connection_cookie_json_and_fragment_shapes() {
        // Semicolon connection strings: first key is innocent.
        assert_eq!(
            redact_cmdline("app Server=db;User Id=x;Password=hunter2;Encrypt=true"),
            "app Server=db;User Id=x;Password=•••;Encrypt=true"
        );
        assert_eq!(
            redact_cmdline("env MYSQL_PWD=hunter2 app --passphrase=hunter2"),
            "env MYSQL_PWD=••• app --passphrase=•••"
        );
        // curl basic-auth user, both spellings; bare user kept.
        assert_eq!(
            redact_cmdline("curl --user=ada:hunter2 https://x.test"),
            "curl --user=ada:••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -u ada:hunter2 https://x.test"),
            "curl -u ada:••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -u ada https://x.test"),
            "curl -u ada https://x.test"
        );
        // Cookie header: every pair value masked, URL after kept.
        assert_eq!(
            redact_cmdline("curl -H Cookie: theme=dark; session=abc123 https://x.test"),
            "curl -H Cookie: theme=•••; session=••• https://x.test"
        );
        // JSON-ish and quoted shapes.
        assert_eq!(
            redact_cmdline("app {\"password\":\"hunter2\"}"),
            "app {\"password\":•••"
        );
        assert_eq!(
            redact_cmdline("app \"Bearer\" abc123"),
            "app \"Bearer\" •••"
        );
        // OAuth fragment + legacy `;` query separator.
        assert_eq!(
            redact_cmdline("app https://host/cb#access_token=abc123&state=ok"),
            "app https://host/cb#access_token=•••&state=ok"
        );
        assert_eq!(
            redact_cmdline("app https://host/x?page=2;token=abc123"),
            "app https://host/x?page=2&token=•••"
        );
        // Digest response hash.
        assert_eq!(
            redact_cmdline("curl -H Authorization: Digest username=ada, response=deadbeef"),
            "curl -H Authorization: ••• response=•••"
        );
        // Output is bounded even for an injected huge cmdline,
        // and a secret past the cut cannot leak its tail.
        let huge = format!("app {} --password=hunter2", "x".repeat(100_000));
        let out = redact_cmdline(&huge);
        assert!(
            out.chars().count() <= MAX_CMDLINE_CHARS + 1,
            "{}",
            out.len()
        );
        assert!(!out.contains("hunter2"));
    }

    #[test]
    fn resume1_redacts_glued_pass_and_attached_short_forms() {
        // Glued env names with no separator segment.
        assert_eq!(
            redact_cmdline("env PGPASSWORD=hunter2 psql"),
            "env PGPASSWORD=••• psql"
        );
        assert_eq!(
            redact_cmdline("app --pass=hunter2 --db-pass hunter2 run"),
            "app --pass=••• --db-pass ••• run"
        );
        // Attached curl user, both spellings.
        assert_eq!(
            redact_cmdline("curl -uada:hunter2 https://x.test"),
            "curl -uada:••• https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -u=ada:hunter2 https://x.test"),
            "curl -uada:••• https://x.test"
        );
        // sshpass / MySQL -p forms; -p stays a port elsewhere.
        assert_eq!(
            redact_cmdline("sshpass -p hunter2 ssh host"),
            "sshpass -p ••• ssh host"
        );
        assert_eq!(
            redact_cmdline("mysql -u root -phunter2 db"),
            "mysql -u root -p••• db"
        );
        assert_eq!(redact_cmdline("app -p 8080 serve"), "app -p 8080 serve");
        // Lookalikes survive.
        assert_eq!(
            redact_cmdline("app --compass=north --tokenizer=bert"),
            "app --compass=north --tokenizer=bert"
        );
    }

    #[test]
    fn resume1_redacts_quoted_cookie_and_bare_credentials() {
        // Quoted multi-word secret: no tail leak.
        assert_eq!(
            redact_cmdline("app --password \"hunter 2\" run"),
            "app --password ••• run"
        );
        assert_eq!(
            redact_cmdline("app --password=\"hunter 2\" run"),
            "app --password=••• run"
        );
        // Cookie pairs with no semicolons.
        assert_eq!(
            redact_cmdline("curl -H Cookie: session=abc theme=dark https://x.test"),
            "curl -H Cookie: session=••• theme=••• https://x.test"
        );
        // Scheme-less userinfo; scp-style target untouched.
        assert_eq!(
            redact_cmdline("app ada:hunter2@db.internal/app"),
            "app ada:•••@db.internal/app"
        );
        assert_eq!(
            redact_cmdline("git clone git@github.com:org/repo.git"),
            "git clone git@github.com:org/repo.git"
        );
        // Bare provider tokens / JWT / AWS key id.
        assert_eq!(
            redact_cmdline("app ghp_1234567890abcdef run"),
            "app ••• run"
        );
        assert_eq!(
            redact_cmdline("app eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart run"),
            "app ••• run"
        );
        assert_eq!(
            redact_cmdline("app AKIAIOSFODNN7EXAMPLE run"),
            "app ••• run"
        );
        // Signed-URL signature parameter.
        assert_eq!(
            redact_cmdline("app https://host/x?signature=abc123&page=2"),
            "app https://host/x?signature=•••&page=2"
        );
    }

    #[test]
    fn chief1041_redacts_assignment_grammar_and_encodings() {
        // Separator as its own token, in every spacing.
        for cmd in [
            "app password = hunter2 run",
            "app password= hunter2 run",
            "app password =hunter2 run",
            "app --password = hunter2 run",
            "app --password= hunter2 run",
            "app {\"password\" : \"hunter2\"} run",
            "app Password = hunter2; Server=db",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
        }
        // Tab/newline/format-char separated flag values.
        for cmd in [
            "app --password\thunter2 run",
            "app --password\nhunter2 run",
            "app --password\u{200b}hunter2 run",
            "curl -H Authorization:\tBearer hunter2 https://x.test",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd:?} -> {out}");
        }
        // Encoded key spellings are the same key.
        for cmd in [
            "app https://host/x?pass%77ord=hunter2&page=2",
            "app https://host/x?x%2Dapi%2Dkey=hunter2",
            "app https://host/x?a=1&amp;token=hunter2",
            "app {\"pass\\u0077ord\":\"hunter2\"}",
            "app --credentials=hunter2 --tokens hunter2 run",
            "app sessionid=hunter2 --signing-key hunter2 run",
            "app --encryption_key=hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
        }
        // PEM private-key body masked however it is tokenised;
        // a certificate (public) is not.
        let pem = redact_cmdline(
            "app --key -----BEGIN PRIVATE KEY----- MIIBsecretbody -----END PRIVATE KEY----- run",
        );
        assert!(!pem.contains("MIIBsecretbody"), "{pem}");
        assert!(pem.contains("run"), "{pem}");
        let cert = redact_cmdline(
            "app -----BEGIN CERTIFICATE----- MIIBpublicbody -----END CERTIFICATE----- run",
        );
        assert!(cert.contains("MIIBpublicbody"), "{cert}");
        // Benign neighbours survive: a bare key word with no
        // separator, lookalike names, a bare --key lookup.
        assert_eq!(redact_cmdline("app token list"), "app token list");
        assert_eq!(
            redact_cmdline("app --author=ada --tokenizer=bert --key keyboard"),
            "app --author=ada --tokenizer=bert --key keyboard"
        );
        assert_eq!(redact_cmdline("app --compass=north"), "app --compass=north");
    }

    #[test]
    fn remy_2588_generative_keys_encodings_and_pem_fail_closed() {
        // (1) Qualified-key and marker+tail morphology is
        // generative: qualifiers/tails nobody listed mask.
        for cmd in [
            "app --recovery-key hunter2 run",
            "app deploy-key=hunter2 host-key=hunter2 run",
            "app license-key=hunter2 product-key=hunter2 run",
            "app recoverykey=hunter2 deploykey=hunter2 hostkey=hunter2 run",
            "app authheader=hunter2 secretanswer=hunter2 run",
            "app passwordhashes=hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
        }
        // Benign neighbours stand.
        assert_eq!(redact_cmdline("app --key keyboard"), "app --key keyboard");
        assert_eq!(
            redact_cmdline("app --sort-key name --sort-key=name sortkey=name"),
            "app --sort-key name --sort-key=name sortkey=name"
        );
        assert_eq!(
            redact_cmdline("app --author=ada --tokenizer=bert --compass=north"),
            "app --author=ada --tokenizer=bert --compass=north"
        );
        assert_eq!(redact_cmdline("app token list"), "app token list");
        assert_eq!(
            redact_cmdline("app --keyboard=us monkey=banana hotkey=ctrl-k"),
            "app --keyboard=us monkey=banana hotkey=ctrl-k"
        );
        // (2) Encoding normalisation is repeated and
        // category-based, not one finite layer.
        for cmd in [
            "app pass%2577ord=hunter2 run",
            "app pass\\x77ord=hunter2 run",
            "app pass\\u{77}ord=hunter2 run",
            "app pass\\U00000077ord=hunter2 run",
            "app \\U00000070assword=hunter2 run",
            "app pass\u{fe0f}word=hunter2 run",
            "app pass\u{e0077}ord=hunter2 run",
            "app \u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}=hunter2 run",
            "app password%3Dhunter2 run",
            "app password%3Ahunter2 run",
            "app password%253Dhunter2 run",
            "app password\u{ff1d}hunter2 run",
            "app Server=db;Password%3Dhunter2 run",
            "app https://host/x?token%3Dhunter2&page=2 run",
            "curl --header=Authorization%3ABearer hunter2 https://x.test",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd:?} -> {out}");
        }
        assert!(redact_cmdline("app https://host/x?token%3Dhunter2&page=2").contains("page=2"));
        // Encoded benign neighbours stand.
        assert_eq!(
            redact_cmdline("app a%3Db time%3A1230"),
            "app a%3Db time%3A1230"
        );
        assert_eq!(
            redact_cmdline("app --sort%2Dkey=name"),
            "app --sort%2Dkey=name"
        );
        // (3) PEM fails closed on spelling variants.
        let lower =
            redact_cmdline("app -----begin private key----- hunter2 -----end private key----- run");
        assert!(!lower.contains("hunter2"), "{lower}");
        assert!(lower.contains("run"), "{lower}");
        let unclosed = redact_cmdline("app -----BEGIN PRIVATE KEY hunter2 run");
        assert!(!unclosed.contains("hunter2"), "{unclosed}");
        let glued =
            redact_cmdline("app -----BEGIN PRIVATE KEY-----hunter2 -----END PRIVATE KEY----- run");
        assert!(!glued.contains("hunter2"), "{glued}");
        assert!(glued.contains("run"), "{glued}");
        let glued_one =
            redact_cmdline("app -----BEGINPRIVATEKEY-----hunter2 -----ENDPRIVATEKEY----- run");
        assert!(!glued_one.contains("hunter2"), "{glued_one}");
        let label_secret =
            redact_cmdline("app -----BEGIN PRIVATE KEY hunter2 -----END PRIVATE KEY----- run");
        assert!(!label_secret.contains("hunter2"), "{label_secret}");
        assert!(label_secret.contains("run"), "{label_secret}");
        // A certificate body still stands.
        let cert = redact_cmdline(
            "app -----BEGIN CERTIFICATE----- MIIBpublicbody -----END CERTIFICATE----- run",
        );
        assert!(cert.contains("MIIBpublicbody"), "{cert}");
    }

    #[cfg(unix)]
    #[test]
    fn read_capped_refuses_fifo_without_blocking_and_oversize() {
        let dir = std::env::temp_dir().join(format!("crabby-tm-bounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        // Would hang forever on a blocking open.
        assert!(read_capped(&fifo, 1024).is_err());
        let big = dir.join("big");
        std::fs::write(&big, vec![b'x'; 2048]).unwrap();
        assert!(read_capped(&big, 1024).is_err());
        assert_eq!(read_capped(&big, 4096).unwrap().len(), 2048);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief1141_read_capped_max_cap_and_truncate_boundaries() {
        let dir = std::env::temp_dir().join(format!("chief1141-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("small.txt");
        std::fs::write(&file, b"abc").unwrap();
        // u64::MAX cap: no overflow panic, no wrap to take(0).
        assert_eq!(read_capped(&file, u64::MAX).unwrap(), b"abc");
        assert_eq!(read_capped(&file, 3).unwrap(), b"abc");
        assert!(read_capped(&file, 2).is_err());
        assert!(read_capped(&file, 0).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        // Exact-fit, one-over, zero cap, and usize::MAX cap.
        assert_eq!(truncate_chars("abcd", 4), "abcd");
        assert_eq!(truncate_chars("abcde", 4), "abcd…");
        assert_eq!(truncate_chars("a", 0), "…");
        assert_eq!(truncate_chars("", usize::MAX), "");
        assert_eq!(truncate_chars("héllo", usize::MAX), "héllo");
    }
}
